// tests/elf_static_and_shared_tests.grace — Tests for:
//   1. Direct Linux x86-64 ELF-64 `.o` object & GNU `ar` `.a` archive static linking
//      (selective member extraction, PLT/GOT/R_X86_64_64/PC32 relocations, C->Grace callbacks,
//      and cache invalidation when an input `.a` changes)
//   2. Direct Linux x86-64 `--emit shared` / `--emit cdylib` (`ET_DYN` `.so`) emission
//      (DT_INIT runtime + environ init, R_X86_64_RELATIVE, static `.a` inside `.so`,
//      std.thread inside `.so`, linking with `cc -l...`, and `dlopen`/`dlsym`)

use std.str
use std.fs
use std.io
use std.sys
use std.time
use compiler.x64_enc.*
use compiler.elf_obj.*
use compiler.elf_linker.*

fn test_grace_bin() -> str {
    sys.env("GRACE_TEST_BIN") ?? "./build/grace"
}

fn has_tool(name: str) -> bool {
    var args = StrVec.new()
    args.push(name)
    args.push("--version")
    sys.exec_capture(args) == 0
}

fn tmp_dir(tag: str) -> str with fs.Write {
    let d = fs.path_join(
        sys.temp_dir(),
        "grace_elf_" + tag + "_" + str.from_i64(sys.pid()) + "_" + str.from_i64(time.now_ns()),
    )
    assert fs.mkdir_all(d)
    d
}

fn run_ok(args: StrVec) {
    let rc = sys.exec_capture(args)
    if rc != 0 {
        io.eprintln(sys.last_stdout())
        io.eprintln(sys.last_stderr())
    }
    assert rc == 0
}

test "elf_link_bytes emits valid ET_DYN shared library structure and rejects corrupt static blobs" {
    var inp = elf_input_new(-1, -1)
    inp.shared = true
    inp.soname = "libunit.so"
    // Exported function 0: `mov rax, rdi; add rax, rsi; ret`
    x64_mark_fn(mut inp.asm, 0)
    mov_rr(mut inp.asm, RAX, RDI)
    add_rr(mut inp.asm, RAX, RSI)
    ret(mut inp.asm)
    inp.export_names.push("unit_add")
    inp.export_fids.push(0)

    let elf = elf_link_bytes(inp, false)
    assert elf.len() > 256
    // Verify ELF64 magic, ET_DYN (3), EM_X86_64 (62), zero entry, non-zero section headers
    assert elf[0] == 0x7F && elf[1] == 0x45 && elf[2] == 0x4C && elf[3] == 0x46
    assert elf.read_u16_le(16) == 3
    assert elf.read_u16_le(18) == 62
    assert elf.read_u64_le(24) == 0
    let shoff = elf.read_u64_le(40)
    let shnum = elf.read_u16_le(60)
    assert shoff > 0 && shnum == 13

    // Corrupt static blob must be cleanly rejected without trapping
    var bad = elf_input_new(0, -1)
    x64_mark_fn(mut bad.asm, 0)
    xor_rr(mut bad.asm, RAX, RAX)
    ret(mut bad.asm)
    var junk = Bytes.new()
    junk.push_str("not an elf or archive")
    elf_input_add_static(mut bad, junk)
    assert elf_link_bytes(bad, false).len() == 0
}

test "direct ELF-64 .o and .a static linking resolves C, libc/libm, callbacks, and cache invalidation" {
    if !str.eq(sys.os(), "linux") || !str.eq(sys.arch(), "x86_64") { return }
    if !has_tool("cc") || !has_tool("ar") { return }

    let tmp = tmp_dir("static")

    // Member 1: uses static data, bss, jump table, GOT (`stderr`), libm (`sqrt`), and calls back into Grace `@export`
    let c1 = """#include <stdint.h>
#include <stdio.h>
#include <math.h>

extern int64_t grace_callback_mul(int64_t x);
extern int64_t c_member2_helper(int64_t x);

static int64_t g_data_counter = 10;
static int64_t g_bss_accum;

static int64_t fn_a(int64_t x) { return x + 1; }
static int64_t fn_b(int64_t x) { return x * 2; }
static int64_t (*const g_ops[2])(int64_t) = { fn_a, fn_b };

int64_t c_compute(int64_t sel, int64_t x) {
    if (stderr == NULL) return -1;
    int64_t base = g_ops[sel & 1](x);
    int64_t sw = 0;
    switch (sel) {
        case 0: sw = 100; break;
        case 1: sw = 200; break;
        case 2: sw = 300; break;
        case 3: sw = 400; break;
        case 4: sw = 500; break;
        case 5: sw = 600; break;
        default: sw = 700; break;
    }
    g_data_counter += 1;
    g_bss_accum += base;
    int64_t h = c_member2_helper(base + sw);
    return grace_callback_mul(h) + g_data_counter + g_bss_accum;
}

int64_t c_sqrt_int(double v) {
    return (int64_t)sqrt(v);
}
"""
    // Member 2: pulled in transitively from archive by Member 1
    let c2 = """#include <stdint.h>
int64_t c_member2_helper(int64_t x) { return x + 5; }
"""
    // Member 3: unreferenced archive member with an intentionally unresolved symbol;
    // selective archive extraction must NOT pull it in!
    let c3 = """#include <stdint.h>
extern int64_t definitely_nonexistent_symbol_xyz(int64_t);
int64_t unused_member_fn(int64_t x) { return definitely_nonexistent_symbol_xyz(x); }
"""
    // Standalone `.o` object linked directly alongside `.a`
    let c_obj = """#include <stdint.h>
int64_t standalone_obj_val(void) { return 77; }
"""

    assert fs.write_text(fs.path_join(tmp, "m1.c"), c1)
    assert fs.write_text(fs.path_join(tmp, "m2.c"), c2)
    assert fs.write_text(fs.path_join(tmp, "m3.c"), c3)
    assert fs.write_text(fs.path_join(tmp, "obj.c"), c_obj)

    var cc_names = StrVec.new()
    cc_names.push("m1")
    cc_names.push("m2")
    cc_names.push("m3")
    cc_names.push("obj")
    for nm in cc_names {
        var cc_args = StrVec.new()
        cc_args.push("cc")
        cc_args.push("-c")
        cc_args.push("-O2")
        cc_args.push("-fPIC")
        cc_args.push(fs.path_join(tmp, nm + ".c"))
        cc_args.push("-o")
        cc_args.push(fs.path_join(tmp, nm + ".o"))
        run_ok(cc_args)
    }

    let ar_path = fs.path_join(tmp, "libmix.a")
    let obj_path = fs.path_join(tmp, "obj.o")
    var ar_args = StrVec.new()
    ar_args.push("ar")
    ar_args.push("rcs")
    ar_args.push(ar_path)
    ar_args.push(fs.path_join(tmp, "m1.o"))
    ar_args.push(fs.path_join(tmp, "m2.o"))
    ar_args.push(fs.path_join(tmp, "m3.o"))
    run_ok(ar_args)

    let g_src = """extern "C" {
    fn c_compute(sel: i64, x: i64) -> i64
    fn c_sqrt_int(v: f64) -> i64
    fn standalone_obj_val() -> i64
}

@export
pub fn grace_callback_mul(x: i64) -> i64 {
    x * 3
}

fn main() -> i64 {
    // sel=1 -> fn_b(4)=8, sw=200, member2(208)=213, grace_callback_mul(213)=639,
    // g_data_counter=11, g_bss_accum=8 => 639 + 11 + 8 = 658
    assert c_compute(1, 4) == 658
    // sel=2 -> fn_a(5)=6, sw=300, member2(306)=311, grace_callback_mul(311)=933,
    // g_data_counter=12, g_bss_accum=14 => 933 + 12 + 14 = 959
    assert c_compute(2, 5) == 959
    assert c_sqrt_int(81.0) == 9
    println(standalone_obj_val())
    0
}
"""
    let g_path = fs.path_join(tmp, "app.grace")
    let bin_path = fs.path_join(tmp, "app")
    assert fs.write_text(g_path, g_src)

    var bargs = StrVec.new()
    bargs.push(test_grace_bin())
    bargs.push("build")
    bargs.push(g_path)
    bargs.push("-l")
    bargs.push(ar_path)
    bargs.push("-l")
    bargs.push(obj_path)
    bargs.push("-l")
    bargs.push("m")
    bargs.push("--release")
    bargs.push("-o")
    bargs.push(bin_path)
    run_ok(bargs)

    var rargs = StrVec.new()
    rargs.push(bin_path)
    run_ok(rargs)
    assert str.eq(str.trim(sys.last_stdout()), "77")

    // Recompile `obj.o` with a different return value and verify native build cache invalidates!
    assert fs.write_text(fs.path_join(tmp, "obj.c"), "#include <stdint.h>\nint64_t standalone_obj_val(void) { return 99; }\n")
    var cc2 = StrVec.new()
    cc2.push("cc"); cc2.push("-c"); cc2.push("-O2"); cc2.push("-fPIC")
    cc2.push(fs.path_join(tmp, "obj.c")); cc2.push("-o"); cc2.push(obj_path)
    run_ok(cc2)

    run_ok(bargs)
    run_ok(rargs)
    assert str.eq(str.trim(sys.last_stdout()), "99")

    let _ = fs.remove_all(tmp)
}

test "emit shared builds Linux x64 .so usable via cc linking and dlopen (O0 and O3)" {
    if !str.eq(sys.os(), "linux") || !str.eq(sys.arch(), "x86_64") { return }
    if !has_tool("cc") || !has_tool("ar") { return }

    let tmp = tmp_dir("shared")

    // Static C archive linked INTO the Grace shared library
    let c_sub = """#include <stdint.h>
#include <math.h>
static int64_t g_bias = 1000;
int64_t sub_add(int64_t x) { g_bias += x; return g_bias; }
int64_t sub_hypot_i64(double a, double b) { return (int64_t)sqrt(a * a + b * b); }
"""
    assert fs.write_text(fs.path_join(tmp, "sub.c"), c_sub)
    var cc_sub = StrVec.new()
    cc_sub.push("cc"); cc_sub.push("-c"); cc_sub.push("-O2"); cc_sub.push("-fPIC")
    cc_sub.push(fs.path_join(tmp, "sub.c")); cc_sub.push("-o"); cc_sub.push(fs.path_join(tmp, "sub.o"))
    run_ok(cc_sub)
    let sub_a = fs.path_join(tmp, "libsub.a")
    var ar_sub = StrVec.new()
    ar_sub.push("ar"); ar_sub.push("rcs"); ar_sub.push(sub_a); ar_sub.push(fs.path_join(tmp, "sub.o"))
    run_ok(ar_sub)

    // Library source with NO `fn main()`, `@export` C API, static str global (R_X86_64_RELATIVE),
    // `sys.env` (DT_INIT + environ GOT), Grace heap allocations, and `std.thread`!
    let lib_src = """use std.str
use std.sys
use std.thread

static mut G_BANNER: str = "grace-so-banner"

extern "C" {
    fn sub_add(x: i64) -> i64
    fn sub_hypot_i64(a: f64, b: f64) -> i64
}

@export
pub fn so_add_via_static(x: i64) -> i64 {
    sub_add(x)
}

@export
pub fn so_banner_len() -> i64 {
    str.len(G_BANNER)
}

@export
pub fn so_env_match() -> i64 {
    let v = sys.env("GRACE_SHARED_ENV_KEY") ?? ""
    if str.eq(v, "ok-from-c-host") { 1 } else { 0 }
}

@export
pub fn so_vec_sum(n: i64) -> i64 {
    var xs = Vec[i64].with_capacity(n)
    var i: i64 = 0
    while i < n { xs.push(i * 2 + 1); i += 1 }
    var sum: i64 = 0
    for v in xs { sum += v }
    sum
}

@export
pub fn so_thread_work(base: i64) -> i64 {
    var h = thread.spawn(|| base + 42)
    h.join()
}

@export
pub fn so_hypot(a: f64, b: f64) -> i64 {
    sub_hypot_i64(a, b)
}
"""
    let lib_src_path = fs.path_join(tmp, "demo_lib.grace")
    assert fs.write_text(lib_src_path, lib_src)

    let host_c = """#include <stdint.h>
#include <assert.h>
#include <dlfcn.h>
#include <stdio.h>

extern int64_t so_add_via_static(int64_t x);
extern int64_t so_banner_len(void);
extern int64_t so_env_match(void);
extern int64_t so_vec_sum(int64_t n);
extern int64_t so_thread_work(int64_t base);
extern int64_t so_hypot(double a, double b);

int main(int argc, char **argv) {
    assert(so_add_via_static(25) == 1025);
    assert(so_add_via_static(5) == 1030);
    assert(so_banner_len() == 15);
    assert(so_env_match() == 1);
    assert(so_vec_sum(10) == 100);
    assert(so_thread_work(100) == 142);
    assert(so_hypot(6.0, 8.0) == 10);

    // Also verify dlopen + dlsym lookup through DT_HASH / .dynsym
    if (argc > 1) {
        void *h = dlopen(argv[1], RTLD_NOW);
        assert(h != NULL);
        typedef int64_t (*vec_fn)(int64_t);
        vec_fn f = (vec_fn)dlsym(h, "so_vec_sum");
        assert(f != NULL);
        assert(f(5) == 25);
        dlclose(h);
    }
    return 0;
}
"""
    let host_c_path = fs.path_join(tmp, "host.c")
    assert fs.write_text(host_c_path, host_c)

    var mode = 0
    while mode < 2 {
        let so_name = if mode == 0 { "libdemo_o0.so" } else { "libdemo_o3.so" }
        let lib_flag = if mode == 0 { "-ldemo_o0" } else { "-ldemo_o3" }
        let so_path = fs.path_join(tmp, so_name)
        let host_bin = fs.path_join(tmp, if mode == 0 { "host_o0" } else { "host_o3" })

        var bargs = StrVec.new()
        bargs.push(test_grace_bin())
        bargs.push("build")
        bargs.push(lib_src_path)
        bargs.push("--emit")
        bargs.push(if mode == 0 { "shared" } else { "cdylib" })
        bargs.push("-l")
        bargs.push(sub_a)
        bargs.push("-l")
        bargs.push("m")
        if mode == 1 { bargs.push("--release") }
        bargs.push("-o")
        bargs.push(so_path)
        run_ok(bargs)

        var cc_host = StrVec.new()
        cc_host.push("cc")
        cc_host.push("-O2")
        cc_host.push(host_c_path)
        cc_host.push("-L" + tmp)
        cc_host.push(lib_flag)
        cc_host.push("-ldl")
        cc_host.push("-Wl,-rpath," + tmp)
        cc_host.push("-o")
        cc_host.push(host_bin)
        run_ok(cc_host)

        let _ = sys.set_env("GRACE_SHARED_ENV_KEY", "ok-from-c-host")
        var run_host = StrVec.new()
        run_host.push(host_bin)
        run_host.push(so_path)
        run_ok(run_host)
        mode += 1
    }

    let _ = fs.remove_all(tmp)
}
