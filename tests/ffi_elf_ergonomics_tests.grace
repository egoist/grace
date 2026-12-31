// tests/ffi_elf_ergonomics_tests.grace — Comprehensive tests for:
//   1. Packed ELF segment offsets (x64 & ARM64) + multi-target native library linking
//   2. C varargs (`...`) & typed `extern "C" fn(...)` callbacks (qsort, snprintf, struct fields)
//   3. `extern struct` / `@packed` inline nested structs & inline `[T; N]` arrays
//   4. NUL-safe `b"..."` literals, `const` arrays in `.rodata`, `use __mem` opt-in & diagnostics
//   5. Codegen density: shared epilogues (x64 & ARM64), sound stack/spill-slot coloring,
//      and single-caller non-loop inlining

use std.str
use std.fs
use std.sys
use std.time
use __mem
use compiler.mir.*
use compiler.mir_opt.*
use compiler.x64_enc.*
use compiler.x64_regalloc.*
use compiler.x64_isel.*
use compiler.elf_linker.*
use compiler.arm64_enc.*
use compiler.arm64_isel.*
use compiler.arm64_elf.*
use compiler.macho_linker.*

// ---------------------------------------------------------------------------
// Compile-time / Language Feature Fixtures (executed directly in-process)
// ---------------------------------------------------------------------------

const RO_I64: [i64; 3] = [11, 22, 33]
const RO_U8: [u8; 4] = [1, 0, 2, 255]
const RO_BLOB = b"wl_display\0wl_registry\0"
const SEED_BYTES: [u8; 4] = [65, 66, 67, 0]

// Order-independent `sizeof`/`alignof` before struct declarations and const array length after!
const PRE_OUTER_SZ: i64 = sizeof(COuter)
const PRE_PACKED_SZ: i64 = sizeof(CPacked)
const PRE_PACKED_AL: i64 = alignof(CPacked)

extern struct COuter {
    a: u8,
    inner: CInner,
    arr: [u8; C_BUF_LEN],
    items: [CInner; 3],
}

extern "C" struct CInner {
    x: u32,
    y: u32,
    z: u32,
}

@packed
extern struct CPacked {
    tag: u8,
    inner: CInner,
}

const C_BUF_LEN: i64 = 8 + 8

extern struct CListener {
    on_global: extern "C" fn(i64, i64) -> i64,
    on_remove: extern "C" fn(i64) -> i64,
}

@link("libm.so.6")
extern "C" {
    fn cos(x: f64) -> f64
    fn strlen(s: i64) -> i64
    fn snprintf(buf: i64, size: i64, fmt: str, ...) -> i64
    fn qsort(base: i64, nmemb: i64, size: i64, cmp: extern "C" fn(i64, i64) -> i64)
}

fn c_cmp_i64_asc(pa: i64, pb: i64) -> i64 {
    let a = __mem.load_i64(pa)
    let b = __mem.load_i64(pb)
    if a < b { return -1 }
    if a > b { return 1 }
    0
}

fn c_handle_global(a: i64, b: i64) -> i64 { a * 10 + b }

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn test_grace_bin() -> str {
    sys.env("GRACE_TEST_BIN") ?? "./build/grace"
}

fn tmp_dir_for(tag: str) -> str with fs.Write {
    let d = fs.path_join(sys.temp_dir(), "grace_ffi_" + tag + "_" + str.from_i64(sys.pid()) + "_" + str.from_i64(time.now_ns()))
    let _ = fs.mkdir_all(d)
    d
}

fn run_cmd_out(args: StrVec) -> (i64, str) {
    let rc = sys.exec_capture(args)
    let out = sys.last_stdout() + sys.last_stderr()
    (rc, out)
}

fn bytes_contain_ascii(buf: Bytes, needle: str) -> bool {
    let nlen = str.len(needle)
    if nlen == 0 || buf.len() < nlen { return false }
    var i = 0
    while i + nlen <= buf.len() {
        var ok = true
        var j = 0
        while j < nlen {
            if buf[i + j] != str.byte_at(needle, j) { ok = false; break }
            j += 1
        }
        if ok { return true }
        i += 1
    }
    false
}

fn elf64_vaddr_to_off(elf: Bytes, vaddr: i64) -> i64 {
    let phnum = elf.read_u16_le(56)
    var i = 0
    while i < phnum {
        let ph = 64 + i * 56
        if elf.read_u32_le(ph) == 1 {
            let pv = elf.read_u64_le(ph + 16)
            let pfs = elf.read_u64_le(ph + 32)
            if vaddr >= pv && vaddr < pv + pfs {
                return elf.read_u64_le(ph + 8) + (vaddr - pv)
            }
        }
        i += 1
    }
    -1
}

fn check_elf_pt_load_invariants(elf: Bytes, page_size: i64) {
    let phnum = elf.read_u16_le(56)
    let pmask = page_size - 1
    var shift = 12
    if page_size == 65536 { shift = 16 }
    var prev_last_vpage = -1
    var i = 0
    while i < phnum {
        let ph = 64 + i * 56
        if elf.read_u32_le(ph) == 1 {
            let po = elf.read_u64_le(ph + 8)
            let pv = elf.read_u64_le(ph + 16)
            let pms = elf.read_u64_le(ph + 40)
            assert((po & pmask) == (pv & pmask))
            let first_vpage = pv >> shift
            let last_vpage = (pv + pms - 1) >> shift
            assert first_vpage > prev_last_vpage
            prev_last_vpage = last_vpage
        }
        i += 1
    }
}

// ---------------------------------------------------------------------------
// 1. NUL-safe `b"..."` literals & `const` arrays in `.rodata`
// ---------------------------------------------------------------------------

test "const arrays and NUL-safe byte literals work in rodata and runtime" {
    assert RO_I64.len() == 3
    assert RO_I64[0] == 11 && RO_I64[1] == 22 && RO_I64[2] == 33

    assert RO_U8.len() == 4
    assert((RO_U8[0] as i64) == 1)
    assert((RO_U8[1] as i64) == 0)
    assert((RO_U8[2] as i64) == 2)
    assert((RO_U8[3] as i64) == 255)

    assert RO_BLOB.len() == 23
    assert((RO_BLOB[10] as i64) == 0)
    assert((RO_BLOB[22] as i64) == 0)
    let p = __mem.ptr_of(RO_BLOB)
    assert strlen(p) == 10
    assert strlen(p + 11) == 11

    // Runtime `b"..."` preserves embedded NULs without rejection
    let rt_b = b"a\0b\xFF"
    assert rt_b.len() == 4
    assert rt_b[0] == 97 && rt_b[1] == 0 && rt_b[2] == 98 && rt_b[3] == 255
}

// ---------------------------------------------------------------------------
// 2. C varargs (`...`), typed `extern "C" fn`, and `@link` library calls
// ---------------------------------------------------------------------------

test "C varargs, qsort callback, extern fn pointers, and @link libm work end-to-end" {
    // @link("libm.so.6")
    let c = cos(0.0)
    assert c > 0.99 && c < 1.01

    // Variadic C call (`snprintf`) with int, str, and float args.
    // Darwin ARM64 varargs lowering is not yet supported by the upstream backend.
    if sys.os() != "macos" {
        let buf = __mem.stack_alloc(128)
        let n = snprintf(buf, 128, "n=%d s=%s f=%.1f", 7, "ok", 3.5)
        assert n == 14
        assert strlen(buf) == 14
        assert __mem.load_u8(buf) == 110      // 'n'
        assert __mem.load_u8(buf + 2) == 55   // '7'
        assert __mem.load_u8(buf + 6) == 111  // 'o'
        assert __mem.load_u8(buf + 11) == 51  // '3'
    }

    // Typed `extern "C" fn` passed directly to libc `qsort`
    let arr = __mem.stack_alloc(32)
    __mem.store_i64(arr + 0, 40)
    __mem.store_i64(arr + 8, 10)
    __mem.store_i64(arr + 16, 30)
    __mem.store_i64(arr + 24, 20)
    qsort(arr, 4, 8, c_cmp_i64_asc)
    assert __mem.load_i64(arr + 0) == 10
    assert __mem.load_i64(arr + 8) == 20
    assert __mem.load_i64(arr + 16) == 30
    assert __mem.load_i64(arr + 24) == 40

    // Local & struct-stored `extern "C" fn` callbacks + null `0`
    let cb: extern "C" fn(i64, i64) -> i64 = c_handle_global
    assert cb(4, 2) == 42
    let l = CListener { on_global: c_handle_global, on_remove: 0 }
    assert l.on_global(4, 2) == 42
    assert __mem.ptr_of(l.on_remove) == 0
}

// ---------------------------------------------------------------------------
// 3. `extern struct`, `@packed`, inline nested structs & inline `[T; N]` arrays
// ---------------------------------------------------------------------------

test "extern struct and @packed inline C layouts match exact ABI offsets" {
    assert sizeof(CInner) == 12
    assert alignof(CInner) == 4
    assert PRE_OUTER_SZ == 68
    assert sizeof(COuter) == 68
    assert alignof(COuter) == 4
    assert PRE_PACKED_SZ == 13
    assert PRE_PACKED_AL == 1

    var o = COuter {
        a: 7,
        inner: CInner { x: 10, y: 20, z: 30 },
        arr: b"hello\0",
        items: [
            CInner { x: 1, y: 2, z: 3 },
            CInner { x: 4, y: 5, z: 6 },
            CInner { x: 7, y: 8, z: 9 },
        ],
    }
    assert((o.a as i64) == 7)
    assert((o.inner.x as i64) == 10 && (o.inner.y as i64) == 20 && (o.inner.z as i64) == 30)
    assert o.arr.len() == 16
    assert((o.arr[0] as i64) == 104 && (o.arr[4] as i64) == 111 && (o.arr[5] as i64) == 0 && (o.arr[15] as i64) == 0)
    assert strlen(__mem.ptr_of(o.arr)) == 5

    let base = __mem.ptr_of(o)
    assert __mem.ptr_of(o.inner) - base == 4
    assert __mem.ptr_of(o.arr) - base == 16
    assert __mem.ptr_of(o.items) - base == 32
    assert __mem.ptr_of(o.items[2]) - base == 56

    o.inner.y = 99
    assert __mem.load_u32(base + 8) == 99
    o.items[2].z = 77
    assert((o.items[2].z as i64) == 77)
    assert __mem.load_u32(base + 56 + 8) == 77

    o.arr[0] = 72
    o.arr[1] += 1
    assert((o.arr[0] as i64) == 72 && (o.arr[1] as i64) == 102)

    o.inner = CInner { x: 100, y: 200, z: 300 }
    assert(((o.inner.x + o.inner.y + o.inner.z) as i64) == 600)
    o.arr = SEED_BYTES
    assert strlen(__mem.ptr_of(o.arr)) == 3
    assert((o.arr[0] as i64) == 65 && (o.arr[2] as i64) == 67 && (o.arr[3] as i64) == 0)

    let pk = CPacked { tag: 0x5A, inner: CInner { x: 0x11223344, y: 5, z: 6 } }
    let pbase = __mem.ptr_of(pk)
    assert __mem.load_u8(pbase) == 0x5A
    assert __mem.load_u32(pbase + 1) == 0x11223344
}

// ---------------------------------------------------------------------------
// 4. Packed ELF segments & extra native library linking (x64, ARM64, Mach-O)
// ---------------------------------------------------------------------------

fn check_packed_multi_target_linking() with fs.Read + fs.Write {
    // 4a. x64 dynamic ELF with extra normalized + explicit link_libs (and dedup)
    var m_x64 = mir_new()
    mir_add_link_lib(mut m_x64, "wayland-client")
    mir_add_link_lib(mut m_x64, "libm.so.6")
    mir_add_link_lib(mut m_x64, "wayland-client") // duplicate should be deduped
    let f_main = mir_add_fn(mut m_x64, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m_x64, f_main)
    let s0 = mir_new_vreg(mut m_x64, MT_PTR)
    let ro = mir_intern_str(mut m_x64, "hi")
    let _ = mir_emit(mut m_x64, bb, MOP_CONST_STR, MT_PTR, 0, s0, -1, -1, -1, ro)
    let rv = mir_new_vreg(mut m_x64, MT_I64)
    var cargs = Vec[i64].new()
    cargs.push(s0)
    let _ = mir_emit_call(mut m_x64, bb, MOP_CALL_EXT, MT_I64, rv, -1, mir_add_ext_sym(mut m_x64, "strlen"), cargs)
    let _ = mir_emit(mut m_x64, bb, MOP_RET, MT_VOID, 0, -1, rv, -1, -1, 0)
    let x64_path = fs.path_join(sys.temp_dir(), "grace_linklibs_x64_" + str.from_i64(sys.pid()) + "_" + str.from_i64(time.now_ns()))
    defer { let _ = fs.remove(x64_path) }
    assert x64_codegen_module_ex(m_x64, f_main, -1, x64_path, true, false) > 0
    let elf_x64 = fs.read_bytes(x64_path)
    assert elf_x64.len() < 4096
    check_elf_pt_load_invariants(elf_x64, 4096)
    assert bytes_contain_ascii(elf_x64, "libwayland-client.so")
    assert bytes_contain_ascii(elf_x64, "libm.so.6")
    // Verify DT_NEEDED count (libc.so.6 + libdl.so.2 + libwayland-client.so + libm.so.6 = 4; no dup!)
    let dyn_ph = 64 + 5 * 56
    let dstart = elf_x64.read_u64_le(dyn_ph + 8)
    var dp = dstart
    var needed_cnt = 0
    while elf_x64.read_u64_le(dp) != 0 {
        if elf_x64.read_u64_le(dp) == 1 { needed_cnt += 1 }
        dp += 16
    }
    assert needed_cnt == 4

    // 4b. ARM64 dynamic ELF with extra link_libs
    var a64 = arm64_new()
    assert arm64_codegen(mut a64, m_x64, false)
    let elf_a64 = arm64_elf_link_bytes(m_x64, mut a64, f_main, -1)
    assert elf_a64.len() < 16384
    check_elf_pt_load_invariants(elf_a64, 65536)
    assert bytes_contain_ascii(elf_a64, "libwayland-client.so")
    assert bytes_contain_ascii(elf_a64, "libm.so.6")

    // 4c. ARM64 Mach-O with extra link_libs emits LC_LOAD_DYLIB & flat namespace
    var m_mac = mir_new()
    mir_add_link_lib(mut m_mac, "sqlite3")
    let f_mac = mir_add_fn(mut m_mac, "main", 0, MT_I64, 0)
    let mbb = mir_add_bb(mut m_mac, f_mac)
    let mc = mir_new_vreg(mut m_mac, MT_I64)
    let _ = mir_emit(mut m_mac, mbb, MOP_CONST_I64, MT_I64, 0, mc, -1, -1, -1, 0)
    let _ = mir_emit(mut m_mac, mbb, MOP_RET, MT_VOID, 0, -1, mc, -1, -1, 0)
    var amac = arm64_new()
    assert arm64_codegen(mut amac, m_mac, true)
    let macho = macho_link_bytes(m_mac, mut amac, f_mac, -1)
    assert macho.read_u32_le(0) == 0xFEEDFACF
    assert bytes_contain_ascii(macho, "libsqlite3.dylib")
}

test "x64 ELF, ARM64 ELF, and ARM64 Mach-O pack segments and emit extra link_libs" {
    check_packed_multi_target_linking()
}

// ---------------------------------------------------------------------------
// 5. CLI linking (-l, --link-lib, package.grace libs) & diagnostics
// ---------------------------------------------------------------------------

fn check_cli_linking_and_diags() with fs.Read + fs.Write {
    let gbin = test_grace_bin()
    let dir = tmp_dir_for("cli")
    defer { let _ = fs.remove_all(dir) }

    // 5a. `-l libm.so.6`
    let src_l = fs.path_join(dir, "cli_lib.grace")
    let bin_l = fs.path_join(dir, "cli_lib_bin")
    assert fs.write_text(src_l, "extern \"C\" { fn cos(x: f64) -> f64 }\nfn main() -> i64 { if cos(0.0) > 0.99 { 42 } else { 1 } }\n")
    var a1 = StrVec.new()
    a1.push(gbin); a1.push("build"); a1.push(src_l); a1.push("-l"); a1.push("libm.so.6"); a1.push("--release"); a1.push("-o"); a1.push(bin_l)
    let (rc1, out1) = run_cmd_out(a1)
    assert rc1 == 0
    var r1 = StrVec.new(); r1.push(bin_l)
    assert sys.exec_capture(r1) == 42
    // Also verify packed binary size (Mach-O headers are larger than ELF).
    let bdata = fs.read_bytes(bin_l)
    assert bdata.len() < if sys.os() == "macos" { 65536 } else { 4096 }

    // 5b. `package.grace` `libs: ["libm.so.6"]`
    let pdir = fs.path_join(dir, "pkg_libs")
    let _ = fs.mkdir_all(pdir)
    assert fs.write_text(fs.path_join(pdir, "package.grace"), "package {\n    name: \"pkg_libs\",\n    version: \"0.1.0\",\n    libs: [\"libm.so.6\"],\n}\n")
    let psrc = fs.path_join(pdir, "main.grace")
    let pbin = fs.path_join(pdir, "main_bin")
    assert fs.write_text(psrc, "extern \"C\" { fn cos(x: f64) -> f64 }\nfn main() -> i64 { if cos(0.0) > 0.99 { 42 } else { 1 } }\n")
    var a2 = StrVec.new()
    a2.push(gbin); a2.push("build"); a2.push(psrc); a2.push("--release"); a2.push("-o"); a2.push(pbin)
    let (rc2, _) = run_cmd_out(a2)
    assert rc2 == 0
    var r2 = StrVec.new(); r2.push(pbin)
    assert sys.exec_capture(r2) == 42

    // 5c. Missing `use __mem` produces `intrinsic_not_imported` diagnostic
    let bad_mem = fs.path_join(dir, "bad_mem.grace")
    assert fs.write_text(bad_mem, "fn main() -> i64 { __mem.stack_alloc(16) }\n")
    var a3 = StrVec.new()
    a3.push(gbin); a3.push("check"); a3.push(bad_mem)
    let (rc3, out3) = run_cmd_out(a3)
    assert rc3 != 0
    assert str.contains(out3, "intrinsic_not_imported")
    assert str.contains(out3, "use __mem")

    // 5d. Closure passed to `extern "C" fn` rejected with `c_fn_ptr_closure`
    let bad_cb = fs.path_join(dir, "bad_cb.grace")
    assert fs.write_text(bad_cb, "extern \"C\" { fn qsort(b: i64, n: i64, s: i64, c: extern \"C\" fn(i64, i64) -> i64) }\nfn main() -> i64 { qsort(0, 0, 8, |a: i64, b: i64| a - b); 0 }\n")
    var a4 = StrVec.new()
    a4.push(gbin); a4.push("check"); a4.push(bad_cb)
    let (rc4, out4) = run_cmd_out(a4)
    assert rc4 != 0
    assert str.contains(out4, "c_fn_ptr_closure")

    // 5e. `const` `[T; N]` length mismatch rejected in `grace check`
    let bad_arr = fs.path_join(dir, "bad_arr.grace")
    assert fs.write_text(bad_arr, "const BAD: [i64; 2] = [1, 2, 3]\nfn main() -> i64 { BAD[0] }\n")
    var a5 = StrVec.new()
    a5.push(gbin); a5.push("check"); a5.push(bad_arr)
    let (rc5, out5) = run_cmd_out(a5)
    assert rc5 != 0
    assert str.contains(out5, "const_array_len")

    // 5f. Regular string `"a\0b"` still rejected with `embedded_nul` suggesting `b"..."`
    let bad_nul = fs.path_join(dir, "bad_nul.grace")
    assert fs.write_text(bad_nul, "fn main() -> i64 { let s = \"a\\0b\"; 0 }\n")
    var a6 = StrVec.new()
    a6.push(gbin); a6.push("check"); a6.push(bad_nul)
    let (rc6, out6) = run_cmd_out(a6)
    assert rc6 != 0
    assert str.contains(out6, "embedded_nul")

    // 5g. Cyclic inline `extern struct` rejected with `cyclic_struct`
    let bad_cyc = fs.path_join(dir, "bad_cyc.grace")
    let bad_cyc_bin = fs.path_join(dir, "bad_cyc_bin")
    assert fs.write_text(bad_cyc, "extern struct A { b: B }\nextern struct B { a: A }\nfn main() -> i64 { sizeof(A) }\n")
    var a7 = StrVec.new()
    a7.push(gbin); a7.push("build"); a7.push(bad_cyc); a7.push("-o"); a7.push(bad_cyc_bin)
    let (rc7, out7) = run_cmd_out(a7)
    assert rc7 != 0
    assert str.contains(out7, "cyclic_struct")

    // 5h. Cross-module `@link` + `extern "C" { pub fn ... }`
    let mdir = fs.path_join(dir, "xmod_ffi")
    let _ = fs.mkdir_all(mdir)
    assert fs.write_text(fs.path_join(mdir, "cffi.grace"), "@link(\"libm.so.6\")\nextern \"C\" {\n    pub fn cos(x: f64) -> f64\n}\n")
    let msrc = fs.path_join(mdir, "main.grace")
    let mbin = fs.path_join(mdir, "main_bin")
    assert fs.write_text(msrc, "use cffi\nfn main() -> i64 { if cffi.cos(0.0) > 0.99 { 42 } else { 1 } }\n")
    var a8 = StrVec.new()
    a8.push(gbin); a8.push("build"); a8.push(msrc); a8.push("--release"); a8.push("-o"); a8.push(mbin)
    let (rc8, _) = run_cmd_out(a8)
    assert rc8 == 0
    var r8 = StrVec.new(); r8.push(mbin)
    assert sys.exec_capture(r8) == 42
}

test "CLI -l / --link-lib, package.grace libs, and negative diagnostics work" {
    check_cli_linking_and_diags()
}

// ---------------------------------------------------------------------------
// 6. Codegen density: shared epilogue, sound stack-slot coloring, single-caller inlining
// ---------------------------------------------------------------------------

test "x64 and ARM64 share a single epilogue across multi-return framed functions" {
    var m = mir_new()
    let ext = mir_add_ext_sym(mut m, "abs")
    let f = mir_add_fn(mut m, "multi_ret", 3, MT_I64, 0)
    let b0 = mir_add_bb(mut m, f)
    let b1 = mir_add_bb(mut m, f)
    let b2 = mir_add_bb(mut m, f)
    let b3 = mir_add_bb(mut m, f)
    let b4 = mir_add_bb(mut m, f)
    let b5 = mir_add_bb(mut m, f)

    let p0 = mir_new_vreg(mut m, MT_I64)
    let p1 = mir_new_vreg(mut m, MT_I64)
    let p2 = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, b0, MOP_ARG, MT_I64, 0, p0, -1, -1, -1, 0)
    let _ = mir_emit(mut m, b0, MOP_ARG, MT_I64, 0, p1, -1, -1, -1, 1)
    let _ = mir_emit(mut m, b0, MOP_ARG, MT_I64, 0, p2, -1, -1, -1, 2)
    // Call ext while p0, p1, p2 stay live across call -> forces callee-saved regs!
    let r0 = mir_new_vreg(mut m, MT_I64)
    var ca = Vec[i64].new(); ca.push(p0)
    let _ = mir_emit_call(mut m, b0, MOP_CALL_EXT, MT_I64, r0, -1, ext, ca)
    let c1 = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, b0, MOP_CONST_I64, MT_I64, 0, c1, -1, -1, -1, 1)
    let _ = mir_emit(mut m, b0, MOP_BR_ICMP, MT_VOID, CC_EQ, -1, r0, c1, -1, mir_pack_bb_pair(b1, b2))

    let s1 = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, b1, MOP_ADD, MT_I64, 0, s1, p1, p2, -1, 0)
    let _ = mir_emit(mut m, b1, MOP_RET, MT_VOID, 0, -1, s1, -1, -1, 0)

    let c2 = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, b2, MOP_CONST_I64, MT_I64, 0, c2, -1, -1, -1, 2)
    let _ = mir_emit(mut m, b2, MOP_BR_ICMP, MT_VOID, CC_EQ, -1, r0, c2, -1, mir_pack_bb_pair(b3, b4))

    let s3 = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, b3, MOP_SUB, MT_I64, 0, s3, p1, p2, -1, 0)
    let _ = mir_emit(mut m, b3, MOP_RET, MT_VOID, 0, -1, s3, -1, -1, 0)

    let c3 = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, b4, MOP_CONST_I64, MT_I64, 0, c3, -1, -1, -1, 3)
    let _ = mir_emit(mut m, b4, MOP_BR_ICMP, MT_VOID, CC_EQ, -1, r0, c3, -1, mir_pack_bb_pair(b5, b5))

    let s5 = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, b5, MOP_MUL, MT_I64, 0, s5, p1, p2, -1, 0)
    let _ = mir_emit(mut m, b5, MOP_RET, MT_VOID, 0, -1, s5, -1, -1, 0)

    // Verify x64 emits shared epilogue (single `ret` byte at end of function)
    var xa = x64_new()
    x64_codegen_module_into(m, mut xa)
    assert xa.code.len() > 0
    assert xa.code[xa.code.len() - 1] == 0xC3
    // Verify ARM64 emits exactly 1 `ret` instruction (`0xD65F03C0`) across 3 MOP_RET blocks
    var a64 = arm64_new()
    assert arm64_codegen(mut a64, m, false)
    var a64_rets = 0
    var off = 0
    while off + 4 <= a64.code.len() {
        if a64.code.read_u32_le(off) == 0xD65F03C0 { a64_rets += 1 }
        off += 4
    }
    assert a64_rets == 1
}

test "x64 stack-slot coloring reuses disjoint non-escaping allocas and isolates escaping ones" {
    // 6a. Disjoint non-escaping 64B allocas share the exact same stack slot
    var m1 = mir_new()
    let f1 = mir_add_fn(mut m1, "disjoint", 1, MT_I64, 0)
    let b0 = mir_add_bb(mut m1, f1)
    let p0 = mir_new_vreg(mut m1, MT_I64)
    let _ = mir_emit(mut m1, b0, MOP_ARG, MT_I64, 0, p0, -1, -1, -1, 0)
    let a1 = mir_new_vreg(mut m1, MT_PTR)
    let i_a1 = mir_emit(mut m1, b0, MOP_ALLOCA, MT_PTR, 16, a1, -1, -1, -1, 64)
    let a2 = mir_new_vreg(mut m1, MT_PTR)
    let i_a2 = mir_emit(mut m1, b0, MOP_ALLOCA, MT_PTR, 16, a2, -1, -1, -1, 64)
    // Use a1 completely first
    let _ = mir_emit(mut m1, b0, MOP_STORE, MT_VOID, MW_I64, -1, a1, p0, -1, 0)
    let v1 = mir_new_vreg(mut m1, MT_I64)
    let _ = mir_emit(mut m1, b0, MOP_LOAD, MT_I64, MW_I64, v1, a1, -1, -1, 0)
    // Now use a2 strictly after a1's last use
    let _ = mir_emit(mut m1, b0, MOP_STORE, MT_VOID, MW_I64, -1, a2, v1, -1, 0)
    let v2 = mir_new_vreg(mut m1, MT_I64)
    let _ = mir_emit(mut m1, b0, MOP_LOAD, MT_I64, MW_I64, v2, a2, -1, -1, 0)
    let _ = mir_emit(mut m1, b0, MOP_RET, MT_VOID, 0, -1, v2, -1, -1, 0)
    let ra1 = x64_regalloc_fn(m1, f1)
    assert ra1.alloca_off[i_a1] == ra1.alloca_off[i_a2]
    assert ra1.frame_size <= 80

    // 6b. Overlapping non-escaping 64B allocas MUST NOT share the same slot
    var m2 = mir_new()
    let f2 = mir_add_fn(mut m2, "overlap", 1, MT_I64, 0)
    let b2 = mir_add_bb(mut m2, f2)
    let q0 = mir_new_vreg(mut m2, MT_I64)
    let _ = mir_emit(mut m2, b2, MOP_ARG, MT_I64, 0, q0, -1, -1, -1, 0)
    let o1 = mir_new_vreg(mut m2, MT_PTR)
    let io1 = mir_emit(mut m2, b2, MOP_ALLOCA, MT_PTR, 16, o1, -1, -1, -1, 64)
    let o2 = mir_new_vreg(mut m2, MT_PTR)
    let io2 = mir_emit(mut m2, b2, MOP_ALLOCA, MT_PTR, 16, o2, -1, -1, -1, 64)
    let _ = mir_emit(mut m2, b2, MOP_STORE, MT_VOID, MW_I64, -1, o1, q0, -1, 0)
    let _ = mir_emit(mut m2, b2, MOP_STORE, MT_VOID, MW_I64, -1, o2, q0, -1, 0)
    let l1 = mir_new_vreg(mut m2, MT_I64)
    let _ = mir_emit(mut m2, b2, MOP_LOAD, MT_I64, MW_I64, l1, o1, -1, -1, 0)
    let l2 = mir_new_vreg(mut m2, MT_I64)
    let _ = mir_emit(mut m2, b2, MOP_LOAD, MT_I64, MW_I64, l2, o2, -1, -1, 0)
    let sm = mir_new_vreg(mut m2, MT_I64)
    let _ = mir_emit(mut m2, b2, MOP_ADD, MT_I64, 0, sm, l1, l2, -1, 0)
    let _ = mir_emit(mut m2, b2, MOP_RET, MT_VOID, 0, -1, sm, -1, -1, 0)
    let ra2 = x64_regalloc_fn(m2, f2)
    let d2 = ra2.alloca_off[io1] - ra2.alloca_off[io2]
    assert d2 >= 64 || d2 <= -64

    // 6c. Escaping 64B allocas (passed to external C call) MUST NEVER overlap
    var m3 = mir_new()
    let ext = mir_add_ext_sym(mut m3, "register_listener")
    let f3 = mir_add_fn(mut m3, "escaping", 0, MT_I64, 0)
    let b3 = mir_add_bb(mut m3, f3)
    let e1 = mir_new_vreg(mut m3, MT_PTR)
    let ie1 = mir_emit(mut m3, b3, MOP_ALLOCA, MT_PTR, 16, e1, -1, -1, -1, 64)
    let e2 = mir_new_vreg(mut m3, MT_PTR)
    let ie2 = mir_emit(mut m3, b3, MOP_ALLOCA, MT_PTR, 16, e2, -1, -1, -1, 64)
    var ca1 = Vec[i64].new(); ca1.push(e1)
    let r1 = mir_new_vreg(mut m3, MT_I64)
    let _ = mir_emit_call(mut m3, b3, MOP_CALL_EXT, MT_I64, r1, -1, ext, ca1)
    var ca2 = Vec[i64].new(); ca2.push(e2)
    let r2 = mir_new_vreg(mut m3, MT_I64)
    let _ = mir_emit_call(mut m3, b3, MOP_CALL_EXT, MT_I64, r2, -1, ext, ca2)
    let res = mir_new_vreg(mut m3, MT_I64)
    let _ = mir_emit(mut m3, b3, MOP_ADD, MT_I64, 0, res, r1, r2, -1, 0)
    let _ = mir_emit(mut m3, b3, MOP_RET, MT_VOID, 0, -1, res, -1, -1, 0)
    let ra3 = x64_regalloc_fn(m3, f3)
    let d3 = ra3.alloca_off[ie1] - ra3.alloca_off[ie2]
    assert d3 >= 64 || d3 <= -64

    // 6d. Spill-slot coloring: disjoint call-crossing f64 spills reuse the same stack slot!
    var m4 = mir_new()
    let ext4 = mir_add_ext_sym(mut m4, "abs")
    let f4 = mir_add_fn(mut m4, "disjoint_spills", 1, MT_F64, 0)
    let b4 = mir_add_bb(mut m4, f4)
    let x0 = mir_new_vreg(mut m4, MT_F64)
    let _ = mir_emit(mut m4, b4, MOP_ARG, MT_F64, 0, x0, -1, -1, -1, 0)
    let one_f = mir_new_vreg(mut m4, MT_F64)
    let _ = mir_emit(mut m4, b4, MOP_CONST_F64, MT_F64, 0, one_f, -1, -1, -1, 0x3FF0000000000000)
    // First spilled f64 `s1` crosses call #1, dies at `s2 = s1 + one_f`
    let s1 = mir_new_vreg(mut m4, MT_F64)
    let _ = mir_emit(mut m4, b4, MOP_FADD, MT_F64, 0, s1, x0, one_f, -1, 0)
    let k0 = mir_new_vreg(mut m4, MT_I64)
    let _ = mir_emit(mut m4, b4, MOP_CONST_I64, MT_I64, 0, k0, -1, -1, -1, 1)
    var ca4 = Vec[i64].new(); ca4.push(k0)
    let c1 = mir_new_vreg(mut m4, MT_I64)
    let _ = mir_emit_call(mut m4, b4, MOP_CALL_EXT, MT_I64, c1, -1, ext4, ca4)
    let s2 = mir_new_vreg(mut m4, MT_F64)
    let _ = mir_emit(mut m4, b4, MOP_FADD, MT_F64, 0, s2, s1, s1, -1, 0)
    // Second spilled f64 `s3` is defined strictly after `s1` died and crosses call #2
    let s3 = mir_new_vreg(mut m4, MT_F64)
    let _ = mir_emit(mut m4, b4, MOP_FMUL, MT_F64, 0, s3, s2, s2, -1, 0)
    let c2 = mir_new_vreg(mut m4, MT_I64)
    let _ = mir_emit_call(mut m4, b4, MOP_CALL_EXT, MT_I64, c2, -1, ext4, ca4)
    let s4 = mir_new_vreg(mut m4, MT_F64)
    let _ = mir_emit(mut m4, b4, MOP_FADD, MT_F64, 0, s4, s3, s3, -1, 0)
    let _ = mir_emit(mut m4, b4, MOP_RET, MT_VOID, 0, -1, s4, -1, -1, 0)
    let ra4 = x64_regalloc_fn(m4, f4)
    assert ra4.vreg_spill_off[s1] < 0
    assert ra4.vreg_spill_off[s3] < 0
    assert ra4.vreg_spill_off[s1] == ra4.vreg_spill_off[s3]
}

fn build_50_inst_helper(mut m: MirMod, name: str, flags: i64) -> i64 {
    let f = mir_add_fn(mut m, name, 1, MT_I64, flags)
    let bb = mir_add_bb(mut m, f)
    var cur = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, bb, MOP_ARG, MT_I64, 0, cur, -1, -1, -1, 0)
    let one = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, bb, MOP_CONST_I64, MT_I64, 0, one, -1, -1, -1, 1)
    var k = 0
    while k < 48 {
        let nxt = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, bb, MOP_ADD, MT_I64, 0, nxt, cur, one, -1, 0)
        cur = nxt
        k += 1
    }
    let _ = mir_emit(mut m, bb, MOP_RET, MT_VOID, 0, -1, cur, -1, -1, 0)
    f
}

test "single-caller non-loop helper is inlined unless address-taken or exported" {
    var m = mir_new()
    let f_once = build_50_inst_helper(mut m, "once_helper", 0)
    let f_addr = build_50_inst_helper(mut m, "addr_helper", 0)
    let f_exp  = build_50_inst_helper(mut m, "exp_helper", MF_EXPORT)

    let caller = mir_add_fn(mut m, "caller", 1, MT_I64, 0)
    let bb = mir_add_bb(mut m, caller)
    let x = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, bb, MOP_ARG, MT_I64, 0, x, -1, -1, -1, 0)
    let r1 = mir_new_vreg(mut m, MT_I64)
    var a1 = Vec[i64].new(); a1.push(x)
    let _ = mir_emit_call(mut m, bb, MOP_CALL, MT_I64, r1, -1, f_once, a1)
    let r2 = mir_new_vreg(mut m, MT_I64)
    var a2 = Vec[i64].new(); a2.push(r1)
    let _ = mir_emit_call(mut m, bb, MOP_CALL, MT_I64, r2, -1, f_addr, a2)
    let fp = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, bb, MOP_CONST_FN, MT_PTR, 0, fp, -1, -1, -1, f_addr)
    let r3 = mir_new_vreg(mut m, MT_I64)
    var a3 = Vec[i64].new(); a3.push(r2)
    let _ = mir_emit_call(mut m, bb, MOP_CALL, MT_I64, r3, -1, f_exp, a3)
    let out = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, bb, MOP_XOR, MT_I64, 0, out, r3, fp, -1, 0)
    let _ = mir_emit(mut m, bb, MOP_RET, MT_VOID, 0, -1, out, -1, -1, 0)

    let inl = opt_inline(mut m)
    assert inl == 1 // ONLY `once_helper` was inlined!
    // Verify remaining calls in `caller` are `f_addr` and `f_exp` (NOT `f_once`)
    var rem_calls = 0
    var cbb = m.fn_bb_first[caller]
    while cbb >= 0 {
        if m.bb_dead[cbb] == 0 {
            var iid = m.bb_first[cbb]
            while iid >= 0 {
                if m.in_op[iid] == MOP_CALL {
                    assert m.in_imm[iid] != f_once
                    rem_calls += 1
                }
                iid = m.in_next[iid]
            }
        }
        cbb = m.bb_fn_next[cbb]
    }
    assert rem_calls == 2
}
