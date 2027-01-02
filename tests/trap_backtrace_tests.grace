// tests/trap_backtrace_tests.grace — Compile-time opt-in trap backtrace diagnostics.
// `backtrace: .None` (default) links zero backtrace code/strings, so even
// GRACE_BACKTRACE=1 cannot emit frames. `backtrace: .OnTrap` links the bounded
// frame-pointer chain, activated at runtime by GRACE_BACKTRACE=1 (gated by
// env.allow_keys / grace_cap_env_check).

use std.fs
use std.str
use std.sys

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

struct RunRes {
    exit_code: i64,
    stderr: str,
}

fn run_src_mode(
    gbin: str, dir: str, name: str, code: str, bt: str, manifest: str, release: bool
) -> RunRes with fs.Read + fs.Write {
    let path = fs.path_join(dir, name)
    let _ = fs.write_text(path, code)
    if str.len(manifest) > 0 {
        let _ = fs.write_text(fs.path_join(dir, "package.grace"), manifest)
    }
    let bin = fs.path_join(dir, if release { "prog_rel" } else { "prog_dev" })
    let _ = fs.remove(bin)
    let _ = fs.remove(bin + ".exe")
    let cache_dir = fs.path_join(dir, "cache")
    let _ = fs.mkdir_all(cache_dir)

    var argv = StrVec.new()
    argv.push(gbin)
    argv.push("build")
    if release { argv.push("--release") }
    argv.push("--checked-arith")
    argv.push(path)
    argv.push("-o")
    argv.push(bin)
    // Build with inherited OS environment (preserving TEMP/LOCALAPPDATA/USERPROFILE
    // on Windows so grace never falls back to C:\WINDOWS\grace-cache) plus an explicit
    // writable cache directory, and only clear the environment when running the binary.
    var bcmd = sys.Command.from_argv(argv)
    bcmd.env("GRACE_NO_CACHE", "1")
    bcmd.env("GRACE_CACHE_DIR", cache_dir)
    bcmd.stdout(sys.STDIO_NULL)
    bcmd.stderr(sys.STDIO_PIPE)
    var bchild = bcmd.spawn()
    assert bchild.is_valid()
    var bout = Bytes.new()
    while true {
        let _ = bchild.poll_stderr(5000)
        let chunk = bchild.read_stderr(4096)
        if chunk.len() == 0 { break }
        bout.push_bytes(chunk)
    }
    let brc = bchild.wait()
    bchild.close_pipes()
    if brc != 0 { return RunRes { exit_code: brc, stderr: bout.to_str() } }

    let run_bin = if fs.is_file(bin + ".exe") { bin + ".exe" } else { bin }
    var rargv = StrVec.new()
    rargv.push(run_bin)
    var rcmd = sys.Command.from_argv(rargv)
    rcmd.env_clear()
    if str.len(bt) > 0 { rcmd.env("GRACE_BACKTRACE", bt) }
    rcmd.stdout(sys.STDIO_NULL)
    rcmd.stderr(sys.STDIO_PIPE)
    var rchild = rcmd.spawn()
    assert rchild.is_valid()
    var rout = Bytes.new()
    while true {
        let _ = rchild.poll_stderr(5000)
        let chunk = rchild.read_stderr(4096)
        if chunk.len() == 0 { break }
        rout.push_bytes(chunk)
    }
    let rrc = rchild.wait()
    rchild.close_pipes()
    RunRes { exit_code: rrc, stderr: rout.to_str() }
}

fn run_src(gbin: str, dir: str, name: str, code: str, bt: str, manifest: str) -> RunRes with fs.Read + fs.Write {
    run_src_mode(gbin, dir, name, code, bt, manifest, false)
}

fn frame_lines(err: str) -> i64 {
    let lines = str.split(err, "\n")
    var n: i64 = 0
    var i: i64 = 0
    while i < lines.len() {
        if str.starts_with(lines.get(i), "  #") { n += 1 }
        i += 1
    }
    n
}

fn is_hex_prefix(line: str) -> bool {
    if !str.starts_with(line, "  #") { return false }
    let pos = str.find(line, " 0x")
    if pos < 0 { return false }
    let hex = str.slice(line, pos + 3, str.len(line))
    if str.len(hex) < 16 { return false }
    var i: i64 = 0
    while i < 16 {
        let c = str.byte_at(hex, i)
        let ok = (c >= 48 && c <= 57) || (c >= 97 && c <= 102)
        if !ok { return false }
        i += 1
    }
    true
}

fn is_hex_addr_line(line: str) -> bool {
    if !is_hex_prefix(line) { return false }
    let pos = str.find(line, " 0x")
    str.len(line) == pos + 3 + 16
}

fn is_symbolized_line(line: str) -> bool {
    if !is_hex_prefix(line) { return false }
    if !str.contains(line, " (+0x") || !str.ends_with(line, ")") { return false }
    let pos = str.find(line, " 0x")
    let after = str.slice(line, pos + 20, str.len(line))
    let sp = str.find(after, " (+0x")
    if sp <= 0 { return false }
    let name = str.slice(after, 0, sp)
    if !str.contains(name, ".") || str.contains(name, " ") { return false }
    let delta = str.slice(after, sp + 5, str.len(after) - 1)
    str.len(delta) >= 1
}

fn supports_symbol_bt() -> bool {
    let os = sys.os()
    let arch = sys.arch()
    str.eq(os, "macos") || str.eq(os, "ios") ||
        (str.eq(os, "linux") && str.eq(arch, "x86_64"))
}

fn binary_has_symtab_path(bin: str) -> bool with fs.Read {
    let data = fs.read_bytes(bin)
    let magic = 0x3154424543415247 // "GRACEBT1" little-endian
    var off = data.find_byte(71, 0)
    while off >= 0 && off + 56 <= data.len() {
        if data.read_u64_le(off) == magic {
            // The bare magic also appears as an immediate in `rt_bt_symtab`
            // code on every target. Require the structural invariants of a real
            // 56-byte header (including `text_end_vaddr`) so targets without
            // symbolized backtraces (e.g. PE) are not misreported.
            let anchor_va = data.read_u64_le(off + 8)
            let count = data.read_u64_le(off + 16) & 0xFFFFFFFF
            let esz = data.read_u64_le(off + 20) & 0xFFFFFFFF
            let eoff = data.read_u64_le(off + 24)
            let soff = data.read_u64_le(off + 32)
            let ssize = data.read_u64_le(off + 40) & 0xFFFFFFFF
            let text_end = data.read_u64_le(off + 48)
            if anchor_va != 0 && count >= 1 && count <= 100000 && esz == 16 && eoff == 56 &&
               soff >= 56 + count * 16 && soff <= 268435456 && ssize > 0 &&
               off + 56 + count * 16 <= data.len() {
                let first_fn = data.read_u64_le(off + 56)
                let last_fn = data.read_u64_le(off + 56 + (count - 1) * 16)
                if first_fn > 0 && last_fn >= first_fn && text_end > last_fn {
                    return true
                }
            }
        }
        off = data.find_byte(71, off + 1)
    }
    false
}

fn binary_has_symtab_mode(dir: str, release: bool) -> bool with fs.Read {
    let base = if release { "prog_rel" } else { "prog_dev" }
    let bin = fs.path_join(dir, if fs.is_file(fs.path_join(dir, base + ".exe")) {
        base + ".exe"
    } else { base })
    binary_has_symtab_path(bin)
}

fn binary_has_symtab(dir: str) -> bool with fs.Read {
    binary_has_symtab_mode(dir, false)
}

/// Builds a minimal valid ELF-64 x86-64 relocatable object (`.o`) exporting
/// `call_cb(cb: fn() -> i64)` with frame-pointer preservation:
///   push rbp; mov rbp, rsp; call rdi; pop rbp; ret
fn make_x64_call_cb_elf_obj() -> Bytes {
    var b = Bytes.new()
    // ELF64 header (64 bytes): ET_REL (1), EM_X86_64 (62), 5 sections, shstrndx=4
    b.push(0x7F); b.push(69); b.push(76); b.push(70) // \x7fELF
    b.push(2); b.push(1); b.push(1); b.push(0)       // 64-bit, LE, v1, SysV
    var zi: i64 = 0
    while zi < 8 { b.push(0); zi += 1 }
    b.push_u16_le(1)   // e_type = ET_REL
    b.push_u16_le(62)  // e_machine = EM_X86_64
    b.push_u32_le(1)   // e_version
    b.push_u64_le(0)   // e_entry
    b.push_u64_le(0)   // e_phoff
    let shoff_pos = b.len()
    b.push_u64_le(0)   // e_shoff (patched below)
    b.push_u32_le(0)   // e_flags
    b.push_u16_le(64)  // e_ehsize
    b.push_u16_le(0)   // e_phentsize
    b.push_u16_le(0)   // e_phnum
    b.push_u16_le(64)  // e_shentsize
    b.push_u16_le(5)   // e_shnum
    b.push_u16_le(4)   // e_shstrndx

    // [1] .text @ 64 (8 bytes): push rbp; mov rbp, rsp; call rdi; pop rbp; ret
    let text_off = b.len()
    b.push(0x55)
    b.push(0x48); b.push(0x89); b.push(0xE5)
    b.push(0xFF); b.push(0xD7)
    b.push(0x5D)
    b.push(0xC3)
    let text_sz = b.len() - text_off

    // [2] .symtab @ 72 (2 * 24 = 48 bytes)
    let symtab_off = b.len()
    // Symbol 0: STN_UNDEF
    zi = 0
    while zi < 24 { b.push(0); zi += 1 }
    // Symbol 1: global STT_FUNC `call_cb` at .text + 0, size 8
    b.push_u32_le(1)    // st_name = 1 ("call_cb")
    b.push(0x12)        // st_info = (STB_GLOBAL << 4) | STT_FUNC
    b.push(0)           // st_other
    b.push_u16_le(1)    // st_shndx = 1 (.text)
    b.push_u64_le(0)    // st_value = 0
    b.push_u64_le(text_sz) // st_size
    let symtab_sz = b.len() - symtab_off

    // [3] .strtab
    let strtab_off = b.len()
    b.push(0)
    b.push_str("call_cb")
    b.push(0)
    let strtab_sz = b.len() - strtab_off

    // [4] .shstrtab
    let shstr_off = b.len()
    b.push(0)
    let n_text = b.len() - shstr_off
    b.push_str(".text"); b.push(0)
    let n_symtab = b.len() - shstr_off
    b.push_str(".symtab"); b.push(0)
    let n_strtab = b.len() - shstr_off
    b.push_str(".strtab"); b.push(0)
    let n_shstr = b.len() - shstr_off
    b.push_str(".shstrtab"); b.push(0)
    let shstr_sz = b.len() - shstr_off

    while (b.len() & 7) != 0 { b.push(0) }
    let shoff = b.len()
    b.write_u64_le(shoff_pos, shoff)

    // Section [0]: SHT_NULL
    zi = 0
    while zi < 64 { b.push(0); zi += 1 }
    // Section [1]: .text (SHT_PROGBITS=1, SHF_ALLOC|SHF_EXECINSTR=6)
    b.push_u32_le(n_text); b.push_u32_le(1); b.push_u64_le(6); b.push_u64_le(0)
    b.push_u64_le(text_off); b.push_u64_le(text_sz); b.push_u32_le(0); b.push_u32_le(0)
    b.push_u64_le(16); b.push_u64_le(0)
    // Section [2]: .symtab (SHT_SYMTAB=2, sh_link=3, sh_info=1, sh_entsize=24)
    b.push_u32_le(n_symtab); b.push_u32_le(2); b.push_u64_le(0); b.push_u64_le(0)
    b.push_u64_le(symtab_off); b.push_u64_le(symtab_sz); b.push_u32_le(3); b.push_u32_le(1)
    b.push_u64_le(8); b.push_u64_le(24)
    // Section [3]: .strtab (SHT_STRTAB=3)
    b.push_u32_le(n_strtab); b.push_u32_le(3); b.push_u64_le(0); b.push_u64_le(0)
    b.push_u64_le(strtab_off); b.push_u64_le(strtab_sz); b.push_u32_le(0); b.push_u32_le(0)
    b.push_u64_le(1); b.push_u64_le(0)
    // Section [4]: .shstrtab (SHT_STRTAB=3)
    b.push_u32_le(n_shstr); b.push_u32_le(3); b.push_u64_le(0); b.push_u64_le(0)
    b.push_u64_le(shstr_off); b.push_u64_le(shstr_sz); b.push_u32_le(0); b.push_u32_le(0)
    b.push_u64_le(1); b.push_u64_le(0)
    b
}

fn trap_src() -> str {
    "fn inner(x: i64) -> i64 {\n" +
    "    10 / x\n" +
    "}\n" +
    "fn middle(x: i64) -> i64 {\n" +
    "    inner(x)\n" +
    "}\n" +
    "fn main() -> i64 {\n" +
    "    println(middle(0))\n" +
    "    0\n" +
    "}\n"
}

fn fresh_dir(tag: str) -> str with fs.Write {
    let dir = fs.path_join(sys.temp_dir(), "grace_bt_" + tag + "_" + str.from_i64(sys.pid()))
    let _ = fs.mkdir_all(dir)
    dir
}

test "default manifest links no backtrace support even with GRACE_BACKTRACE=1" {
    let dir = fresh_dir("default")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let code = trap_src()
    let default_manifest = "Package {\n    name: \"bt_default\"\n    backtrace: .None\n}\n"

    let def = run_src(gbin, dir, "div.grace", code, "", default_manifest)
    assert def.exit_code == 101, def.stderr
    assert str.eq(def.stderr, "grace trap [div_by_zero]: division by zero (at " +
        fs.path_join(dir, "div.grace") + ":2 | 10 / x)\n"), def.stderr
    assert !str.contains(def.stderr, "grace backtrace"), def.stderr
    // Zero Silent Cost: no symbol table, anchor, or backtrace strings in `.None`.
    assert !binary_has_symtab(dir), "default build linked a symbol table"

    let on_env = run_src(gbin, dir, "div.grace", code, "1", default_manifest)
    assert on_env.exit_code == 101, on_env.stderr
    assert str.eq(on_env.stderr, def.stderr), on_env.stderr

    // An absent `backtrace` field defaults to `.None`.
    let _ = fs.remove(fs.path_join(dir, "package.grace"))
    let absent = run_src(gbin, dir, "div.grace", code, "1", "")
    assert absent.exit_code == 101, absent.stderr
    assert str.eq(absent.stderr, def.stderr), absent.stderr
}

test "backtrace: .OnTrap with GRACE_BACKTRACE=1 prints validated symbolized frames" {
    let dir = fresh_dir("on")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_on\"\n    backtrace: .OnTrap\n}\n"

    // .OnTrap alone is not enough: runtime activation still requires GRACE_BACKTRACE=1.
    let off = run_src(gbin, dir, "div.grace", trap_src(), "", manifest)
    assert off.exit_code == 101, off.stderr
    assert !str.contains(off.stderr, "grace backtrace"), off.stderr
    let off0 = run_src(gbin, dir, "div.grace", trap_src(), "0", manifest)
    assert off0.exit_code == 101, off0.stderr
    assert str.eq(off0.stderr, off.stderr), off0.stderr
    // Exact "1" only: prefixes like "10" or "1foo" must fail closed.
    let off10 = run_src(gbin, dir, "div.grace", trap_src(), "10", manifest)
    assert off10.exit_code == 101, off10.stderr
    assert str.eq(off10.stderr, off.stderr), off10.stderr
    let off1foo = run_src(gbin, dir, "div.grace", trap_src(), "1foo", manifest)
    assert off1foo.exit_code == 101, off1foo.stderr
    assert str.eq(off1foo.stderr, off.stderr), off1foo.stderr

    let on = run_src(gbin, dir, "div.grace", trap_src(), "1", manifest)
    assert on.exit_code == 101, on.stderr
    assert str.contains(on.stderr, "grace trap [div_by_zero]"), on.stderr
    assert str.contains(on.stderr, "grace backtrace (GRACE_BACKTRACE=1"), on.stderr
    let lines = str.split(on.stderr, "\n")
    assert frame_lines(on.stderr) >= 3, on.stderr
    var sym_frames: i64 = 0
    var i: i64 = 0
    while i < lines.len() {
        if str.starts_with(lines.get(i), "  #") {
            assert is_hex_addr_line(lines.get(i)) || is_symbolized_line(lines.get(i)), lines.get(i)
            if is_symbolized_line(lines.get(i)) { sym_frames += 1 }
        }
        i += 1
    }
    if supports_symbol_bt() {
        assert binary_has_symtab(dir), "expected compact symbol table in .OnTrap image"
        assert str.contains(on.stderr, "symbolized)"), on.stderr
        assert sym_frames >= 3, on.stderr
        assert str.contains(on.stderr, "main.inner (+0x"), on.stderr
        assert str.contains(on.stderr, "main.middle (+0x"), on.stderr
        assert str.contains(on.stderr, "main.main (+0x"), on.stderr
        assert str.contains(on.stderr, "std.rt_alloc.grace_trap_bt_at (+0x"), on.stderr
    } else {
        assert !binary_has_symtab(dir), "unexpected symbol table on this target"
        assert str.contains(on.stderr, "unsymbolized return addresses"), on.stderr
        assert sym_frames == 0, on.stderr
    }
}

test "deep recursion truncates the frame chain without a secondary crash" {
    let dir = fresh_dir("deep")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_deep\"\n    backtrace: .OnTrap\n}\n"

    let deep = "fn rec(n: i64) -> i64 {\n" +
        "    if n <= 0 { return 10 / 0 }\n" +
        "    1 + rec(n - 1)\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    println(rec(64))\n" +
        "    0\n" +
        "}\n"
    let on = run_src(gbin, dir, "deep.grace", deep, "1", manifest)
    assert on.exit_code == 101, on.stderr
    assert str.contains(on.stderr, "grace trap [div_by_zero]"), on.stderr
    assert str.contains(on.stderr, "truncated at 32 frames"), on.stderr
    assert frame_lines(on.stderr) == 32, on.stderr
    let lines = str.split(on.stderr, "\n")
    var rec_frames: i64 = 0
    var i: i64 = 0
    while i < lines.len() {
        if str.starts_with(lines.get(i), "  #") {
            assert is_hex_addr_line(lines.get(i)) || is_symbolized_line(lines.get(i)), lines.get(i)
            if str.contains(lines.get(i), "main.rec (+0x") { rec_frames += 1 }
        }
        i += 1
    }
    if supports_symbol_bt() { assert rec_frames >= 10, on.stderr }
}

test "env.allow_keys attenuation gates GRACE_BACKTRACE" {
    let dir = fresh_dir("cap")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_cap\"\n    backtrace: .OnTrap\n}\n"

    let code = "use std.sys\n" +
        "fn inner(x: i64) -> i64 {\n" +
        "    10 / x\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    with env.allow_keys([\"SAFE_ONLY\"]) {\n" +
        "        println(inner(0))\n" +
        "    }\n" +
        "    0\n" +
        "}\n"
    let blocked = run_src(gbin, dir, "cap.grace", code, "1", manifest)
    assert blocked.exit_code == 101, blocked.stderr
    assert str.contains(blocked.stderr, "grace trap [div_by_zero]"), blocked.stderr
    assert !str.contains(blocked.stderr, "grace backtrace"), blocked.stderr
}

test "invalid backtrace manifest policy fails closed" {
    let dir = fresh_dir("invalid")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_bad\"\n    backtrace: .Always\n}\n"
    let bad = run_src(gbin, dir, "div.grace", trap_src(), "1", manifest)
    assert bad.exit_code != 101, bad.stderr
    assert str.contains(bad.stderr, "manifest_parse"), bad.stderr
}

test "release 6-arg GPR-pressure caller with backtrace: .OnTrap never SIGSEGVs" {
    let dir = fresh_dir("gpr6")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_gpr6\"\n    backtrace: .OnTrap\n}\n"

    // 6 live integer values across a call under --release would allocate RBP as
    // a 6th callee-saved GPR unless frame pointers are preserved for .OnTrap.
    let code = "use __cpu\n" +
        "fn sink(x: i64) -> i64 {\n" +
        "    if x == 0 { return 10 / x }\n" +
        "    x + 1\n" +
        "}\n" +
        "fn six_live(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64) -> i64 {\n" +
        "    let r = sink(a - a)\n" +
        "    a + b + c + d + e + f + r\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    let sp = __cpu.stack_ptr()\n" +
        "    let bad_fp = sp + 16384\n" +
        "    println(six_live(bad_fp, bad_fp + 8, bad_fp + 16, bad_fp + 24, bad_fp + 32, bad_fp + 40))\n" +
        "    0\n" +
        "}\n"
    let res = run_src_mode(gbin, dir, "gpr6.grace", code, "1", manifest, true)
    assert res.exit_code == 101, res.stderr
    assert str.contains(res.stderr, "grace trap [div_by_zero]"), res.stderr
    assert str.contains(res.stderr, "grace backtrace (GRACE_BACKTRACE=1"), res.stderr
    assert frame_lines(res.stderr) >= 2, res.stderr
}

test "return addresses outside the image stay plain hex with no fabricated names" {
    let dir = fresh_dir("unmatched")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_unmatched\"\n    backtrace: .OnTrap\n}\n"
    let code = "use __mem\n" +
        "extern \"C\" {\n" +
        "    fn qsort(base: i64, nmemb: i64, size: i64, cmp: extern \"C\" fn(i64, i64) -> i64)\n" +
        "}\n" +
        "extern \"C\" fn bad_cmp(a: i64, b: i64) -> i64 {\n" +
        "    10 / 0\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    let arr = __mem.stack_alloc(16)\n" +
        "    qsort(arr, 2, 8, bad_cmp)\n" +
        "    0\n" +
        "}\n"
    let res = run_src(gbin, dir, "qsort.grace", code, "1", manifest)
    assert res.exit_code == 101, res.stderr
    assert str.contains(res.stderr, "grace trap [div_by_zero]"), res.stderr
    let lines = str.split(res.stderr, "\n")
    var hex_frames: i64 = 0
    var sym_frames: i64 = 0
    var i: i64 = 0
    while i < lines.len() {
        if str.starts_with(lines.get(i), "  #") {
            assert is_hex_addr_line(lines.get(i)) || is_symbolized_line(lines.get(i)), lines.get(i)
            if is_hex_addr_line(lines.get(i)) { hex_frames += 1 }
            if is_symbolized_line(lines.get(i)) { sym_frames += 1 }
        }
        i += 1
    }
    if supports_symbol_bt() {
        assert str.contains(res.stderr, "main.bad_cmp (+0x"), res.stderr
        assert sym_frames >= 2, res.stderr
        // The return address inside libSystem's qsort is not in our symbol table.
        assert hex_frames >= 1, res.stderr
    }
}

test "trap inside 64 KiB fiber stack unwinds safely without faulting" {
    let dir = fresh_dir("fiber")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_fiber\"\n    backtrace: .OnTrap\n}\n"

    let code = "use std.task\n" +
        "fn boom(x: i64) -> i64 {\n" +
        "    10 / x\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    let v = with task.deterministic(1) {\n" +
        "        task.scope[i64](|mut s| {\n" +
        "            let t = s.spawn[i64](move || boom(0))\n" +
        "            t.join()\n" +
        "        })\n" +
        "    }\n" +
        "    println(v)\n" +
        "    0\n" +
        "}\n"
    let res = run_src_mode(gbin, dir, "fiber.grace", code, "1", manifest, true)
    assert res.exit_code == 101, res.stderr
    assert str.contains(res.stderr, "grace trap [div_by_zero]"), res.stderr
    assert str.contains(res.stderr, "grace backtrace (GRACE_BACKTRACE=1"), res.stderr
    assert frame_lines(res.stderr) >= 2, res.stderr
}

test "backtrace: .OnTrap --release prints validated symbolized frames" {
    let dir = fresh_dir("rel")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_rel\"\n    backtrace: .OnTrap\n}\n"
    let code = "fn rec_boom(n: i64) -> i64 {\n" +
        "    if n <= 0 { return 10 / n }\n" +
        "    1 + rec_boom(n - 1)\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    println(rec_boom(4))\n" +
        "    0\n" +
        "}\n"
    let on = run_src_mode(gbin, dir, "rel.grace", code, "1", manifest, true)
    assert on.exit_code == 101, on.stderr
    assert str.contains(on.stderr, "grace trap [div_by_zero]"), on.stderr
    assert str.contains(on.stderr, "grace backtrace (GRACE_BACKTRACE=1"), on.stderr
    assert frame_lines(on.stderr) >= 3, on.stderr
    if supports_symbol_bt() {
        assert binary_has_symtab_mode(dir, true), "expected compact symbol table in --release .OnTrap image"
        assert str.contains(on.stderr, "symbolized)"), on.stderr
        assert str.contains(on.stderr, "main.rec_boom (+0x"), on.stderr
        assert str.contains(on.stderr, "main.main (+0x"), on.stderr
        assert str.contains(on.stderr, "std.rt_alloc.grace_trap_bt_at (+0x"), on.stderr
    } else {
        assert !binary_has_symtab_mode(dir, true), "unexpected symbol table on this target"
        assert str.contains(on.stderr, "unsymbolized return addresses"), on.stderr
    }
}

test "backtrace: .OnTrap with >= 20 KiB rodata (split_ro) symbolizes at -O0 and --release" {
    let dir = fresh_dir("splitro")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_splitro\"\n    backtrace: .OnTrap\n}\n"
    // Build a 24 KiB constant string blob so mir_pack_cold_rodata triggers
    // hot/cold split `.rodata` (`split_ro == true`) in static Linux x64 ELF.
    var sb = StringBuilder.with_capacity(26000)
    sb.push_str("use std.str\nconst BIG_BLOB: str = \"")
    var bi: i64 = 0
    while bi < 384 {
        sb.push_str("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz+/")
        bi += 1
    }
    sb.push_str("\"\n")
    sb.push_str("fn boom(n: i64) -> i64 {\n")
    sb.push_str("    if n <= 0 { return str.len(BIG_BLOB) / n }\n")
    sb.push_str("    1 + boom(n - 1)\n")
    sb.push_str("}\n")
    sb.push_str("fn main() -> i64 {\n")
    sb.push_str("    println(boom(3))\n")
    sb.push_str("    0\n")
    sb.push_str("}\n")
    let code = sb.finish()

    let dev = run_src_mode(gbin, dir, "splitro.grace", code, "1", manifest, false)
    assert dev.exit_code == 101, dev.stderr
    assert str.contains(dev.stderr, "grace trap [div_by_zero]"), dev.stderr
    let rel = run_src_mode(gbin, dir, "splitro.grace", code, "1", manifest, true)
    assert rel.exit_code == 101, rel.stderr
    assert str.contains(rel.stderr, "grace trap [div_by_zero]"), rel.stderr

    if supports_symbol_bt() {
        assert binary_has_symtab_mode(dir, false), "expected symtab in -O0 split_ro image"
        assert binary_has_symtab_mode(dir, true), "expected symtab in --release split_ro image"
        assert str.contains(dev.stderr, "symbolized)"), dev.stderr
        assert str.contains(dev.stderr, "main.boom (+0x"), dev.stderr
        assert str.contains(dev.stderr, "main.main (+0x"), dev.stderr
        assert str.contains(dev.stderr, "std.rt_alloc.grace_trap_bt_at (+0x"), dev.stderr
        assert str.contains(rel.stderr, "symbolized)"), rel.stderr
        assert str.contains(rel.stderr, "main.boom (+0x"), rel.stderr
        assert str.contains(rel.stderr, "main.main (+0x"), rel.stderr
        assert str.contains(rel.stderr, "std.rt_alloc.grace_trap_bt_at (+0x"), rel.stderr
    }
}

test "backtrace: .None keeps user anchor-like literal intact with zero GRACEBT1 table" {
    let dir = fresh_dir("anchor_intact")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let none_manifest = "Package {\n    name: \"bt_none_anchor\"\n    backtrace: .None\n}\n"
    let code = "use std.str\n" +
        "const USER_ANCHOR: str = \"GRACE_BT_ANCHOR_V1\\x01\\x02ZZZZZZZZZZZZZZZZZZZZ\"\n" +
        "fn main() -> i64 {\n" +
        "    if str.len(USER_ANCHOR) != 40 { return 2 }\n" +
        "    var i: i64 = 20\n" +
        "    while i < 40 {\n" +
        "        if str.byte_at(USER_ANCHOR, i) != 90 { return 3 }\n" +
        "        i += 1\n" +
        "    }\n" +
        "    0\n" +
        "}\n"
    let res = run_src(gbin, dir, "anchor_none.grace", code, "1", none_manifest)
    assert res.exit_code == 0, res.stderr
    assert !binary_has_symtab(dir), "backtrace: .None must never emit GRACEBT1 table"

    // Even under .OnTrap, a user literal matching the anchor text must remain
    // untouched in its own rodata slot while trapping still symbolizes.
    let on_manifest = "Package {\n    name: \"bt_on_anchor\"\n    backtrace: .OnTrap\n}\n"
    let code_on = "use std.str\n" +
        "const USER_ANCHOR: str = \"GRACE_BT_ANCHOR_V1\\x01\\x02ZZZZZZZZZZZZZZZZZZZZ\"\n" +
        "fn check_and_trap(x: i64) -> i64 {\n" +
        "    if str.len(USER_ANCHOR) != 40 { return 2 }\n" +
        "    var i: i64 = 20\n" +
        "    while i < 40 {\n" +
        "        if str.byte_at(USER_ANCHOR, i) != 90 { return 3 }\n" +
        "        i += 1\n" +
        "    }\n" +
        "    10 / x\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    println(check_and_trap(0))\n" +
        "    0\n" +
        "}\n"
    let res_on = run_src(gbin, dir, "anchor_on.grace", code_on, "1", on_manifest)
    assert res_on.exit_code == 101, res_on.stderr
    assert str.contains(res_on.stderr, "grace trap [div_by_zero]"), res_on.stderr
    if supports_symbol_bt() {
        assert str.contains(res_on.stderr, "symbolized)"), res_on.stderr
        assert str.contains(res_on.stderr, "main.check_and_trap (+0x"), res_on.stderr
    }
}

test "text_end_vaddr rejects return addresses in static .o RX right after Grace .text" {
    if !(str.eq(sys.os(), "linux") && str.eq(sys.arch(), "x86_64")) { return }
    let dir = fresh_dir("text_end")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let obj_path = fs.path_join(dir, "call_cb.o")
    assert fs.write_bytes(obj_path, make_x64_call_cb_elf_obj())
    let manifest = "Package {\n    name: \"bt_text_end\"\n    backtrace: .OnTrap\n}\n"
    let code = "@link(\"" + obj_path + "\")\n" +
        "extern \"C\" {\n" +
        "    fn call_cb(cb: extern \"C\" fn() -> i64) -> i64\n" +
        "}\n" +
        "extern \"C\" fn boom_cb() -> i64 {\n" +
        "    10 / 0\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    let _ = call_cb(boom_cb)\n" +
        "    0\n" +
        "}\n"
    let res = run_src(gbin, dir, "text_end.grace", code, "1", manifest)
    assert res.exit_code == 101, res.stderr
    assert str.contains(res.stderr, "grace trap [div_by_zero]"), res.stderr
    assert str.contains(res.stderr, "symbolized)"), res.stderr
    assert binary_has_symtab(dir), "expected valid GRACEBT1 header with text_end_vaddr"
    assert str.contains(res.stderr, "main.boom_cb (+0x"), res.stderr
    assert str.contains(res.stderr, "main.main (+0x"), res.stderr
    // Frame inside `call_cb.o` sits immediately after Grace `.text`
    // (`ret - 1 >= text_end_vaddr`), so it must remain plain hex and never be
    // falsely attributed to the last Grace function.
    let lines = str.split(res.stderr, "\n")
    var saw_boom = false
    var saw_hex_between = false
    var saw_main = false
    var i: i64 = 0
    while i < lines.len() {
        let ln = lines.get(i)
        if str.starts_with(ln, "  #") {
            if str.contains(ln, "main.boom_cb (+0x") {
                saw_boom = true
            } else if saw_boom && !saw_main && is_hex_addr_line(ln) {
                saw_hex_between = true
            } else if saw_boom && str.contains(ln, "main.main (+0x") {
                saw_main = true
            }
        }
        i += 1
    }
    assert saw_boom && saw_hex_between && saw_main, res.stderr
}

test "non-sharded --release and cross-compiled macos-x64 emit patched GRACEBT1 with pruned trailing fns" {
    let dir = fresh_dir("pruned_tail")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_pruned_tail\"\n    backtrace: .OnTrap\n}\n"
    // `println(boom(0))` under `--release` prunes trailing runtime helpers
    // (such as `rt_digits2_u16`), leaving unemitted trailing `fn_names` slots.
    let code = "fn boom(x: i64) -> i64 {\n" +
        "    10 / x\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    println(boom(0))\n" +
        "    0\n" +
        "}\n"
    let path = fs.path_join(dir, "boom.grace")
    let _ = fs.write_text(path, code)
    let _ = fs.write_text(fs.path_join(dir, "package.grace"), manifest)
    let cache_dir = fs.path_join(dir, "cache")
    let _ = fs.mkdir_all(cache_dir)

    // 1. Single-core / non-sharded host `--release` build via GRACE_THREADS=1.
    let host_bin = fs.path_join(dir, "prog_single_rel")
    var bargv = StrVec.new()
    bargv.push(gbin)
    bargv.push("build")
    bargv.push("--release")
    bargv.push("--checked-arith")
    bargv.push(path)
    bargv.push("-o")
    bargv.push(host_bin)
    var bcmd = sys.Command.from_argv(bargv)
    bcmd.env("GRACE_NO_CACHE", "1")
    bcmd.env("GRACE_CACHE_DIR", cache_dir)
    bcmd.env("GRACE_THREADS", "1")
    bcmd.stdout(sys.STDIO_NULL)
    bcmd.stderr(sys.STDIO_PIPE)
    var bchild = bcmd.spawn()
    assert bchild.is_valid()
    var bout = Bytes.new()
    while true {
        let _ = bchild.poll_stderr(5000)
        let chunk = bchild.read_stderr(4096)
        if chunk.len() == 0 { break }
        bout.push_bytes(chunk)
    }
    let brc = bchild.wait()
    bchild.close_pipes()
    assert brc == 0, bout.to_str()

    let run_bin = if fs.is_file(host_bin + ".exe") { host_bin + ".exe" } else { host_bin }
    var rargv = StrVec.new()
    rargv.push(run_bin)
    var rcmd = sys.Command.from_argv(rargv)
    rcmd.env_clear()
    rcmd.env("GRACE_BACKTRACE", "1")
    rcmd.stdout(sys.STDIO_NULL)
    rcmd.stderr(sys.STDIO_PIPE)
    var rchild = rcmd.spawn()
    assert rchild.is_valid()
    var rout = Bytes.new()
    while true {
        let _ = rchild.poll_stderr(5000)
        let chunk = rchild.read_stderr(4096)
        if chunk.len() == 0 { break }
        rout.push_bytes(chunk)
    }
    let rrc = rchild.wait()
    rchild.close_pipes()
    let rerr = rout.to_str()
    assert rrc == 101, rerr
    assert str.contains(rerr, "grace trap [div_by_zero]"), rerr
    assert str.contains(rerr, "grace backtrace (GRACE_BACKTRACE=1"), rerr
    assert frame_lines(rerr) >= 2, rerr
    if supports_symbol_bt() {
        assert binary_has_symtab_path(run_bin), "non-sharded --release dropped GRACEBT1 table"
        assert str.contains(rerr, "symbolized)"), rerr
        assert str.contains(rerr, "main.main (+0x"), rerr
        assert str.contains(rerr, "std.rt_alloc.grace_trap_bt_at (+0x"), rerr
    }

    // 2. Cross-compiled `--target macos-x64 --release` Mach-O image (always uses
    // non-sharded `x64_codegen_module_into`).
    let mac_bin = fs.path_join(dir, "prog_macos_x64_rel")
    var margv = StrVec.new()
    margv.push(gbin)
    margv.push("build")
    margv.push("--target")
    margv.push("macos-x64")
    margv.push("--release")
    margv.push("--checked-arith")
    margv.push(path)
    margv.push("-o")
    margv.push(mac_bin)
    var mcmd = sys.Command.from_argv(margv)
    mcmd.env("GRACE_NO_CACHE", "1")
    mcmd.env("GRACE_CACHE_DIR", cache_dir)
    mcmd.env("GRACE_THREADS", "1")
    mcmd.stdout(sys.STDIO_NULL)
    mcmd.stderr(sys.STDIO_PIPE)
    var mchild = mcmd.spawn()
    assert mchild.is_valid()
    var mout = Bytes.new()
    while true {
        let _ = mchild.poll_stderr(5000)
        let chunk = mchild.read_stderr(4096)
        if chunk.len() == 0 { break }
        mout.push_bytes(chunk)
    }
    let mrc = mchild.wait()
    mchild.close_pipes()
    assert mrc == 0, mout.to_str()
    assert fs.is_file(mac_bin), "missing cross-compiled macos-x64 binary"
    assert binary_has_symtab_path(mac_bin), "cross-compiled macos-x64 --release dropped GRACEBT1 table"
}
