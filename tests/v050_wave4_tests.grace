// Wave 4 (v0.5.0) End-to-End Test Suite:
//   - std.crypto.blake3_{raw,bytes,str} (official vectors incl. multi-chunk Merkle)
//   - std.ffi (`NonNullPtr`, `NonNullMut`, `CStr`, linear `must PinnedBuf`)
//   - std.wasm_sandbox (`WasmSandbox`: SFI execution, linear memory, OOB & div0 traps)
//   - Attenuated non-escalatable capability handlers (`env.allow_keys`, `proc.allow_bins`, `net.allow_hosts`)
//   - Two-tier FFI isolation (`extern (sandbox: wasm)`, `extern (trusted: native)`),
//     `package.grace` `ffi:` policy, workspaces (`workspace.grace`), and `grace audit`
//   - Wasm Component Model (`--emit component` + embedded WIT interface)
//   - Definition-level signature-firewalled incremental BLAKE3 cache & reaching-test selection
//   - CLI tooling (`grace new --workspace`, `test -k/--seed`, `lint --fix`, `bench`, `profile`)

use std.str
use std.fs
use std.sys
use std.crypto
use std.ffi.{NonNullPtr, NonNullMut, CStr, PinnedBuf}
use std.wasm_sandbox.{WasmSandbox}
use std.collections.{Dict}
use compiler.parser.{parse_program}
use compiler.incr_cache.{incr_compute_def_digests, incr_compute_invalidated, incr_cache_store, incr_cache_load}

struct CmdRes {
    exit_code: i64,
    stdout: str,
    stderr: str,
}

fn grace_bin() -> str {
    let b = sys.env("GRACE_TEST_BIN")
    if str.len(b) > 0 { b } else { "./build/grace" }
}

fn run_grace(args: StrVec) -> CmdRes {
    var argv = StrVec.with_capacity(args.len() + 1)
    argv.push(grace_bin())
    var i: i64 = 0
    while i < args.len() {
        argv.push(args.get(i))
        i += 1
    }
    let code = sys.exec_capture(argv)
    CmdRes { exit_code: code, stdout: sys.last_stdout(), stderr: sys.last_stderr() }
}

fn run_grace2(a0: str, a1: str) -> CmdRes {
    var v = StrVec.with_capacity(2); v.push(a0); v.push(a1)
    run_grace(v)
}

fn run_grace3(a0: str, a1: str, a2: str) -> CmdRes {
    var v = StrVec.with_capacity(3); v.push(a0); v.push(a1); v.push(a2)
    run_grace(v)
}

fn run_grace4(a0: str, a1: str, a2: str, a3: str) -> CmdRes {
    var v = StrVec.with_capacity(4); v.push(a0); v.push(a1); v.push(a2); v.push(a3)
    run_grace(v)
}

fn run_grace6(a0: str, a1: str, a2: str, a3: str, a4: str, a5: str) -> CmdRes {
    var v = StrVec.with_capacity(6); v.push(a0); v.push(a1); v.push(a2); v.push(a3); v.push(a4); v.push(a5)
    run_grace(v)
}

fn b3_seq(n: i64) -> Bytes {
    var b = Bytes.zeroed(n)
    var i: i64 = 0
    while i < n { b[i] = i % 251; i += 1 }
    b
}

test "wave4: std.crypto.blake3 official test vectors" {
    assert str.eq(crypto.blake3_str(""), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
    assert str.eq(crypto.blake3_str("abc"), "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")
    assert str.eq(crypto.blake3_bytes(b3_seq(1024)), "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7")
    assert str.eq(crypto.blake3_bytes(b3_seq(1025)), "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444")
    assert str.eq(crypto.blake3_bytes(b3_seq(2048)), "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a")
    let raw = crypto.blake3_raw(b3_seq(3))
    assert raw.len() == 32
    assert raw[0] == 0xe1 && raw[1] == 0xbe
}

test "wave4: std.ffi NonNullPtr, NonNullMut, CStr, and linear must PinnedBuf" {
    assert NonNullPtr[i64].from_raw(0 as u64).is_none()
    let p_opt = NonNullPtr[i64].from_raw(0x2000 as u64)
    assert p_opt.is_some()
    let p = p_opt.unwrap()
    assert p.as_i64() == 0x2000
    assert p.byte_offset(16).as_i64() == 0x2010

    assert NonNullMut[u8].from_raw(0 as u64).is_none()
    let pm = NonNullMut[u8].from_raw(0x4000 as u64).unwrap()
    assert pm.as_const().as_u64() == (0x4000 as u64)
    assert pm.byte_offset(8).as_i64() == 0x4008

    let cs = CStr.from_str("hello-ffi").unwrap()
    assert cs.len() == 9
    assert cs.as_ptr() != 0
    assert str.eq(cs.to_str(), "hello-ffi")
    let cs2 = CStr.from_raw_ptr(cs.as_ptr())
    assert str.eq(cs2.to_str(), "hello-ffi")

    var bad_bytes = Bytes.new()
    bad_bytes.push(65); bad_bytes.push(0); bad_bytes.push(66)
    assert CStr.from_bytes(bad_bytes).is_none()
    var ok_bytes = Bytes.new()
    ok_bytes.push(65); ok_bytes.push(66)
    assert str.eq(CStr.from_bytes(ok_bytes).unwrap().to_str(), "AB")

    // Linear must PinnedBuf: pin -> read stable ptr/len/bytes -> unpin
    let raw_buf = Bytes.from_str("GRACE")
    let pinned = PinnedBuf.pin(take raw_buf)
    assert pinned.len() == 5
    assert pinned.as_ptr() != 0
    assert pinned.get_byte(0) == 71
    assert pinned.get_byte(4) == 69
    let restored = pinned.unpin()
    assert restored.len() == 5
    assert restored[0] == 71

    // Negative check: dropping PinnedBuf without `.unpin()` fails at compile time!
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_w4_ffi_neg_", str.from_i64(sys.pid())))
    let _ = fs.mkdir_all(dir)
    let bad_src = fs.path_join(dir, "leak_pin.grace")
    let _ = fs.write_text(bad_src,
        "use std.ffi.{PinnedBuf}\nfn main() {\n    let b = Bytes.from_str(\"abc\")\n    let p = PinnedBuf.pin(take b)\n    let _ = p.len()\n}\n")
    let res = run_grace2("check", bad_src)
    let _ = fs.remove_all(dir)
    assert res.exit_code != 0
    assert str.contains(res.stderr, "unconsumed_must")
}

// Builds a valid Wasm32 binary module with 1 memory page (64 KiB) and 4 exports:
//   0: add_mul(a: i64, b: i64) -> i64
//   1: mem_roundtrip(off: i32, val: i64) -> i64
//   2: div_i64(a: i64, b: i64) -> i64
//   3: trap_unreachable() -> i64
fn build_test_wasm_module() -> Bytes {
    var w = Bytes.new()
    w.push(0x00); w.push(0x61); w.push(0x73); w.push(0x6D)
    w.push(0x01); w.push(0x00); w.push(0x00); w.push(0x00)

    var sec1 = Bytes.new()
    sec1.push(3)
    sec1.push(0x60); sec1.push(2); sec1.push(0x7E); sec1.push(0x7E); sec1.push(1); sec1.push(0x7E)
    sec1.push(0x60); sec1.push(2); sec1.push(0x7F); sec1.push(0x7E); sec1.push(1); sec1.push(0x7E)
    sec1.push(0x60); sec1.push(0); sec1.push(1); sec1.push(0x7E)
    w.push(1); w.push(sec1.len()); w.push_bytes(sec1)

    w.push(3); w.push(5); w.push(4); w.push(0); w.push(1); w.push(0); w.push(2)
    w.push(5); w.push(4); w.push(1); w.push(1); w.push(1); w.push(1)

    var sec7 = Bytes.new()
    sec7.push(4)
    sec7.push(7); sec7.push_str("add_mul"); sec7.push(0); sec7.push(0)
    sec7.push(13); sec7.push_str("mem_roundtrip"); sec7.push(0); sec7.push(1)
    sec7.push(7); sec7.push_str("div_i64"); sec7.push(0); sec7.push(2)
    sec7.push(16); sec7.push_str("trap_unreachable"); sec7.push(0); sec7.push(3)
    w.push(7); w.push(sec7.len()); w.push_bytes(sec7)

    var b0 = Bytes.new()
    b0.push(0)
    b0.push(0x20); b0.push(0); b0.push(0x20); b0.push(1); b0.push(0x7C)
    b0.push(0x42); b0.push(3); b0.push(0x7E); b0.push(0x0B)

    var b1 = Bytes.new()
    b1.push(0)
    b1.push(0x20); b1.push(0); b1.push(0x20); b1.push(1); b1.push(0x37); b1.push(3); b1.push(0)
    b1.push(0x20); b1.push(0); b1.push(0x29); b1.push(3); b1.push(0); b1.push(0x0B)

    var b2 = Bytes.new()
    b2.push(0)
    b2.push(0x20); b2.push(0); b2.push(0x20); b2.push(1); b2.push(0x7F); b2.push(0x0B)

    var b3 = Bytes.new()
    b3.push(0)
    b3.push(0x00); b3.push(0x0B)

    var sec10 = Bytes.new()
    sec10.push(4)
    sec10.push(b0.len()); sec10.push_bytes(b0)
    sec10.push(b1.len()); sec10.push_bytes(b1)
    sec10.push(b2.len()); sec10.push_bytes(b2)
    sec10.push(b3.len()); sec10.push_bytes(b3)
    w.push(10); w.push(sec10.len()); w.push_bytes(sec10)
    w
}

test "wave4: std.wasm_sandbox SFI execution, memory isolation, and safe traps" {
    let wasm = build_test_wasm_module()
    var sb = WasmSandbox.load(wasm)
    assert !sb.trapped()
    assert sb.mem_len() == 65536

    let r1 = sb.call("add_mul", [10, 4])
    assert !sb.trapped()
    assert r1 == 42

    let r2 = sb.call("mem_roundtrip", [128, 0x1122334455667788])
    assert !sb.trapped()
    assert r2 == 0x1122334455667788
    let slice = sb.read_mem(128, 8)
    assert slice.len() == 8
    assert slice[0] == 0x88 && slice[7] == 0x11

    assert sb.write_mem(256, Bytes.from_str("OK"))
    assert str.eq(sb.read_mem(256, 2).to_str(), "OK")
    assert !sb.write_mem(65535, Bytes.from_str("TOO_BIG"))

    let _ = sb.call("mem_roundtrip", [65532, 99])
    assert sb.trapped()
    assert str.contains(sb.last_trap(), "out_of_bounds_memory_access")

    let _ = sb.call("div_i64", [10, 0])
    assert sb.trapped()
    assert str.contains(sb.last_trap(), "integer_divide_by_zero")

    let _ = sb.call("trap_unreachable", [])
    assert sb.trapped()
    assert str.contains(sb.last_trap(), "unreachable")

    let r3 = sb.call("add_mul", [2, 3])
    assert !sb.trapped()
    assert r3 == 15
}

test "wave4: attenuated non-escalatable capability handlers (env/proc/net)" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_w4_caps_", str.from_i64(sys.pid())))
    let _ = fs.mkdir_all(dir)
    defer { let _ = fs.remove_all(dir) }

    // 1. Allowed env key + allowed proc binary succeed!
    let p_ok = fs.path_join(dir, "cap_ok.grace")
    let proc_snippet = if str.eq(sys.os(), "windows") {
        "    with proc.allow_bins([\"cmd.exe\"]) {\n" +
        "        var av = StrVec.new(); av.push(\"cmd.exe\"); av.push(\"/c\"); av.push(\"exit\"); av.push(\"0\")\n" +
        "        let rc = sys.exec_argv(av)\n" +
        "        assert rc == 0\n" +
        "    }\n"
    } else {
        "    with proc.allow_bins([\"/bin/true\", \"true\"]) {\n" +
        "        var av = StrVec.new(); av.push(\"true\")\n" +
        "        let rc = sys.exec_argv(av)\n" +
        "        assert rc == 0\n" +
        "    }\n"
    }
    let _ = fs.write_text(p_ok,
        "use std.sys\nuse std.str\nfn main() with Env + Process {\n" +
        "    with env.allow_keys([\"PATH\"]) {\n" +
        "        let p = sys.env(\"PATH\")\n" +
        "        assert str.len(p) > 0\n" +
        "    }\n" +
        proc_snippet +
        "    println(\"CAPS_OK\")\n}\n")
    let r_ok = run_grace2("run", p_ok)
    assert r_ok.exit_code == 0
    assert str.contains(r_ok.stdout, "CAPS_OK")

    // 2. Disallowed env key traps capability_denied!
    let p_ed = fs.path_join(dir, "cap_env_deny.grace")
    let _ = fs.write_text(p_ed,
        "use std.sys\nfn main() with Env {\n" +
        "    with env.allow_keys([\"ALLOWED_ONLY\"]) {\n" +
        "        let _ = sys.env(\"HOME\")\n" +
        "    }\n}\n")
    let r_ed = run_grace2("run", p_ed)
    assert r_ed.exit_code != 0
    assert str.contains(r_ed.stderr, "capability_denied")

    // 3. Nested handler CANNOT escalate beyond outer allowlist (intersection semantics)!
    let p_ne = fs.path_join(dir, "cap_env_no_escalate.grace")
    let _ = fs.write_text(p_ne,
        "use std.sys\nfn main() with Env {\n" +
        "    with env.allow_keys([\"ALLOWED_ONLY\"]) {\n" +
        "        with env.allow_keys([\"ALLOWED_ONLY\", \"HOME\"]) {\n" +
        "            let _ = sys.env(\"HOME\")\n" +
        "        }\n" +
        "    }\n}\n")
    let r_ne = run_grace2("run", p_ne)
    assert r_ne.exit_code != 0
    assert str.contains(r_ne.stderr, "capability_denied")

    // 4. Disallowed process binary traps capability_denied!
    let p_pd = fs.path_join(dir, "cap_proc_deny.grace")
    let _ = fs.write_text(p_pd,
        "use std.sys\nfn main() with Process {\n" +
        "    with proc.allow_bins([\"true\"]) {\n" +
        "        var av = StrVec.new(); av.push(\"echo\"); av.push(\"nope\")\n" +
        "        let _ = sys.exec_argv(av)\n" +
        "    }\n}\n")
    let r_pd = run_grace2("run", p_pd)
    assert r_pd.exit_code != 0
    assert str.contains(r_pd.stderr, "capability_denied")

    // 5. Disallowed network host traps capability_denied!
    let p_nd = fs.path_join(dir, "cap_net_deny.grace")
    let _ = fs.write_text(p_nd,
        "use std.net.{TcpStream}\nfn main() with Net {\n" +
        "    with net.allow_hosts([\"127.0.0.1\"]) {\n" +
        "        let _ = TcpStream.connect(\"example.com\", 80)\n" +
        "    }\n}\n")
    let r_nd = run_grace2("run", p_nd)
    assert r_nd.exit_code != 0
    assert str.contains(r_nd.stderr, "capability_denied")
}

test "wave4: two-tier FFI policy, workspaces, and grace audit" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_w4_ffi_pol_", str.from_i64(sys.pid())))
    let p_deny = fs.path_join(dir, "pkg_deny")
    let p_wasm = fs.path_join(dir, "pkg_wasm")
    let _ = fs.mkdir_all(fs.path_join(p_deny, "src"))
    let _ = fs.mkdir_all(fs.path_join(p_wasm, "src"))
    defer { let _ = fs.remove_all(dir) }

    let _ = fs.write_text(fs.path_join(dir, "workspace.grace"),
        "workspace {\n    members: [\"pkg_deny\", \"pkg_wasm\"],\n}\n")

    let _ = fs.write_text(fs.path_join(p_deny, "package.grace"),
        "package \"pkg_deny\" {\n    version: \"0.1.0\",\n    ffi: .Deny,\n}\n")
    let f_deny = fs.path_join(p_deny, "src/main.grace")
    let _ = fs.write_text(f_deny,
        "extern \"C\" {\n    fn puts(s: i64) -> i64\n}\nfn main() {}\n")
    let r_deny = run_grace2("check", f_deny)
    assert r_deny.exit_code != 0
    assert str.contains(r_deny.stderr, "ffi_policy_denied")

    let _ = fs.write_text(fs.path_join(p_wasm, "package.grace"),
        "package \"pkg_wasm\" {\n    version: \"0.1.0\",\n    capabilities: [fs.Read],\n    ffi: .SandboxWasm,\n}\n")
    let f_ok = fs.path_join(p_wasm, "src/ok.grace")
    let _ = fs.write_text(f_ok,
        "extern (sandbox: wasm) \"plugin\" {\n    fn calc(x: i64) -> i64\n}\nfn main() {}\n")
    let r_ok = run_grace2("check", f_ok)
    assert r_ok.exit_code == 0

    let f_bad = fs.path_join(p_wasm, "src/bad.grace")
    let _ = fs.write_text(f_bad,
        "extern (trusted: native) \"libc\" {\n    fn getpid() -> i64\n}\nfn main() {}\n")
    let r_bad = run_grace2("check", f_bad)
    assert r_bad.exit_code != 0
    assert str.contains(r_bad.stderr, "ffi_policy_denied")

    let r_aud = run_grace2("audit", f_ok)
    assert r_aud.exit_code == 0
    assert str.contains(r_aud.stdout, "[WORKSPACE]")
    assert str.contains(r_aud.stdout, "[MANIFEST]")
    assert str.contains(r_aud.stdout, "sandbox: wasm")
}

test "wave4: Wasm Component Model (--emit component) with embedded WIT" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_w4_comp_", str.from_i64(sys.pid())))
    let _ = fs.mkdir_all(dir)
    defer { let _ = fs.remove_all(dir) }
    let src = fs.path_join(dir, "greeter.grace")
    let out = fs.path_join(dir, "greeter.component.wasm")
    let _ = fs.write_text(src,
        "pub fn double(x: i64) -> i64 { x * 2 }\nfn main() { let _ = double(21) }\n")
    let res = run_grace6("build", "--emit", "component", src, "-o", out)
    assert res.exit_code == 0
    assert fs.is_file(out)
    let raw = fs.read_bytes(out)
    assert raw.len() > 32
    assert raw[0] == 0x00 && raw[1] == 0x61 && raw[2] == 0x73 && raw[3] == 0x6D
    assert raw[4] == 0x0D && raw[5] == 0x00 && raw[6] == 0x01 && raw[7] == 0x00
    assert raw[8] == 0x01
    // Scan raw binary bytes for embedded "wit-interface" custom section and `world `
    var has_wit = false
    var has_world = false
    let wit_pat = Bytes.from_str("wit-interface")
    let wld_pat = Bytes.from_str("world ")
    var ri: i64 = 0
    while ri + wit_pat.len() <= raw.len() {
        var m = true
        var k: i64 = 0
        while k < wit_pat.len() {
            if raw[ri + k] != wit_pat[k] { m = false; break }
            k += 1
        }
        if m { has_wit = true; break }
        ri += 1
    }
    ri = 0
    while ri + wld_pat.len() <= raw.len() {
        var m = true
        var k: i64 = 0
        while k < wld_pat.len() {
            if raw[ri + k] != wld_pat[k] { m = false; break }
            k += 1
        }
        if m { has_world = true; break }
        ri += 1
    }
    assert has_wit
    assert has_world
}

test "wave4: definition-level incremental BLAKE3 signature firewall & reaching-test selection" {
    let src_v1 =
        "fn helper(x: i64) -> i64 { x + 1 }\n" +
        "fn caller(x: i64) -> i64 { helper(x) * 2 }\n" +
        "fn unrelated(y: i64) -> i64 { y * 3 }\n" +
        "test \"hits_helper\" { assert caller(2) == 6 }\n" +
        "test \"hits_unrelated\" { assert unrelated(2) == 6 }\n"

    let src_v2 =
        "fn helper(x: i64) -> i64 { x + 10 }\n" +
        "fn caller(x: i64) -> i64 { helper(x) * 2 }\n" +
        "fn unrelated(y: i64) -> i64 { y * 3 }\n" +
        "test \"hits_helper\" { assert caller(2) == 24 }\n" +
        "test \"hits_unrelated\" { assert unrelated(2) == 6 }\n"

    let m1 = parse_program("v1.grace", src_v1)
    var n1 = StrVec.new(); var s1 = StrVec.new(); var b1 = StrVec.new(); var e1 = StrVec.new()
    incr_compute_def_digests(m1, mut n1, mut s1, mut b1, mut e1)

    incr_cache_store("wave4_sig_firewall_test", n1, s1, b1)
    var prev_sigs = Dict.new()
    var prev_bodies = Dict.new()
    assert incr_cache_load("wave4_sig_firewall_test", mut prev_sigs, mut prev_bodies)

    let m2 = parse_program("v2.grace", src_v2)
    var n2 = StrVec.new(); var s2 = StrVec.new(); var b2 = StrVec.new(); var e2 = StrVec.new()
    incr_compute_def_digests(m2, mut n2, mut s2, mut b2, mut e2)

    assert str.eq(prev_sigs.get("helper"), s2.get(0))
    assert !str.eq(prev_bodies.get("helper"), b2.get(0))

    var recheck = StrVec.new()
    var aff_tests = StrVec.new()
    incr_compute_invalidated(n2, s2, b2, e2, prev_sigs, prev_bodies, mut recheck, mut aff_tests)

    var has_helper = false
    var has_caller = false
    var has_unrelated = false
    var i: i64 = 0
    while i < recheck.len() {
        let nm = recheck.get(i)
        if str.eq(nm, "helper") { has_helper = true }
        if str.eq(nm, "caller") { has_caller = true }
        if str.eq(nm, "unrelated") { has_unrelated = true }
        i += 1
    }
    assert has_helper
    assert !has_caller
    assert !has_unrelated

    var hits_h = false
    var hits_u = false
    i = 0
    while i < aff_tests.len() {
        let tn = aff_tests.get(i)
        if str.eq(tn, "hits_helper") { hits_h = true }
        if str.eq(tn, "hits_unrelated") { hits_u = true }
        i += 1
    }
    assert hits_h
    assert !hits_u
}

test "wave4: CLI tooling (new --workspace, test -k/--seed, lint --fix, bench, profile)" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_w4_cli_", str.from_i64(sys.pid())))
    let _ = fs.mkdir_all(dir)
    defer { let _ = fs.remove_all(dir) }

    // 1. `grace test -k <substr>` filters tests by name; `--seed 42` propagates cleanly
    let tfile = fs.path_join(dir, "filter_demo.grace")
    let _ = fs.write_text(tfile,
        "test \"alpha_case\" { assert 1 + 1 == 2 }\n" +
        "test \"beta_case\" { assert 2 + 2 == 4 }\n")
    let rt = run_grace6("test", "-k", "alpha", "--seed", "42", tfile)
    assert rt.exit_code == 0
    assert str.contains(rt.stdout, "alpha_case")
    assert !str.contains(rt.stdout, "beta_case")

    // 2. `grace lint --fix` rewrites autofixable `== true` / `== false`
    let lfile = fs.path_join(dir, "lint_demo.grace")
    let _ = fs.write_text(lfile, "fn check_it(x: bool) -> bool { if x == true { return true } else { return x == false } }\nfn main() { let _ = check_it(true) }\n")
    let rl = run_grace3("lint", "--fix", lfile)
    assert rl.exit_code == 0
    let fixed = fs.read_text(lfile)
    assert !str.contains(fixed, "== true")

    // 3. `grace bench` executes benchmark and reports timing
    let bfile = fs.path_join(dir, "bench_demo.grace")
    let _ = fs.write_text(bfile, "fn main() { var s: i64 = 0; var i: i64 = 0; while i < 10000 { s += i; i += 1 }; assert s > 0 }\n")
    let rb = run_grace4("bench", "-n", "2", bfile)
    assert rb.exit_code == 0
    assert str.contains(rb.stdout, "bench ")

    // 4. `grace profile` runs per-phase compiler profile
    let rp = run_grace2("profile", bfile)
    assert rp.exit_code == 0
    assert str.contains(rp.stdout, "profile") || str.contains(rp.stderr, "parse") || str.contains(rp.stdout, "built")

    // 5. `grace new --workspace` scaffolds workspace.grace + member packages
    let ws_dir = fs.path_join(dir, "myws")
    let rw = run_grace3("new", "--workspace", ws_dir)
    assert rw.exit_code == 0
    assert fs.is_file(fs.path_join(ws_dir, "workspace.grace"))
}

fn cap_slug(i: i64) -> str {
    if i == 0 { return "fs_read" }
    if i == 1 { return "fs_write" }
    if i == 2 { return "net_listen" }
    if i == 3 { return "net_http" }
    if i == 4 { return "net_tcp" }
    if i == 5 { return "clock" }
    if i == 6 { return "env" }
    "process"
}

fn cap_effect_name(i: i64) -> str {
    if i == 0 { return "fs.Read" }
    if i == 1 { return "fs.Write" }
    if i == 2 { return "net.Listen" }
    if i == 3 { return "net.Http" }
    if i == 4 { return "net.Tcp" }
    if i == 5 { return "Clock" }
    if i == 6 { return "Env" }
    "Process"
}

fn form_slug(f: i64) -> str {
    if f == 0 { return "keys" }
    if f == 1 { return "bins" }
    if f == 2 { return "hosts_http" }
    if f == 3 { return "hosts_tcp" }
    "quiet"
}

// Oracle for the rule, not for the checker: an attenuation form holds only the
// capability it is allowed to narrow. An unmapped handler holds none.
// 0 allow_keys -> Env, 1 allow_bins -> Process,
// 2 allow_hosts with only net.Http, 3 allow_hosts with only net.Tcp, 4 unmapped.
fn form_holds(f: i64) -> i64 {
    if f == 0 { return 6 }
    if f == 1 { return 7 }
    if f == 2 { return 3 }
    if f == 3 { return 4 }
    -1
}

fn form_wrap(f: i64, call: str) -> str {
    if f == 0 { return "with env.allow_keys([\"X\"]) { " + call + " }" }
    if f == 1 { return "with proc.allow_bins([\"true\"]) { " + call + " }" }
    if f == 2 || f == 3 { return "with net.allow_hosts([\"127.0.0.1\"]) { " + call + " }" }
    "with Quiet { " + call + " }"
}

fn write_pkg(dir: str, caps: str, test_caps: str) with fs.Write {
    var body = "Package {\n    name: \"cap_matrix\"\n    version: \"0.1.0\"\n    entry: \"probe.grace\"\n"
    if str.len(caps) > 0 { body = body + "    caps: " + caps + "\n" }
    if str.len(test_caps) > 0 { body = body + "    test_caps: " + test_caps + "\n" }
    body = body + "}\n"
    let _ = fs.write_text(fs.path_join(dir, "package.grace"), body)
}

fn check_named(dir: str, name: str, src: str) -> CmdRes with fs.Write {
    let p = fs.path_join(dir, name)
    let _ = fs.write_text(p, src)
    run_grace2("check", p)
}

fn quiet_header() -> str {
    "effect Note {\n    fn ping(n: i64)\n}\nhandler Quiet for Note {\n    fn ping(n: i64) {}\n}\n"
}

fn count_code(hay: str, code: str) -> i64 {
    let needle = "error[" + code + "]"
    var n: i64 = 0
    var i: i64 = 0
    let hl = str.len(hay)
    let nl = str.len(needle)
    while i + nl <= hl {
        if str.eq(str.slice(hay, i, i + nl), needle) {
            n += 1
            i += nl
        } else {
            i += 1
        }
    }
    n
}

test "wave4: attenuation and unmapped with handlers do not grant host capabilities" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_w4_cap_enf_", str.from_i64(sys.pid())))
    let _ = fs.mkdir_all(dir)
    defer { let _ = fs.remove_all(dir) }
    write_pkg(dir, "", "")

    // Bounded matrix: 5 forms x 8 host caps. A cell passes only when the probed
    // cap is the one that form is allowed to narrow. Expected answers come from
    // form_holds, not from the checker.
    var pass_src = quiet_header()
    var fail_src = quiet_header()
    var fail_names = StrVec.new()
    var f: i64 = 0
    while f < 5 {
        let held = form_holds(f)
        var c: i64 = 0
        while c < 8 {
            let slug = form_slug(f) + "_" + cap_slug(c)
            let callee = "need_" + slug
            let row = if held >= 0 { " with " + cap_effect_name(held) } else { "" }
            let fn_src = "fn " + callee + "() -> i64 with " + cap_effect_name(c) + " { 0 }\n" +
                "fn cell_" + slug + "() -> i64" + row + " {\n    " + form_wrap(f, callee + "()") + "\n}\n"
            if held == c {
                pass_src = pass_src + fn_src
            } else {
                fail_src = fail_src + fn_src
                fail_names.push(callee)
            }
            c += 1
        }
        f += 1
    }
    pass_src = pass_src + "fn ok_note() { with Quiet { Note.ping(1) } }\nfn main() {}\n"
    fail_src = fail_src +
        "fn bare_keys() { with env.allow_keys([\"X\"]) { let _ = 0 } }\n" +
        "fn bare_bins() { with proc.allow_bins([\"true\"]) { let _ = 0 } }\n" +
        "fn bare_hosts() { with net.allow_hosts([\"127.0.0.1\"]) { let _ = 0 } }\n" +
        "fn main() {}\n"

    let r_pass = check_named(dir, "matrix_pass.grace", pass_src)
    assert r_pass.exit_code == 0, r_pass.stderr

    let r_fail = check_named(dir, "matrix_fail.grace", fail_src)
    assert r_fail.exit_code != 0, "absent-cap matrix must fail"
    assert count_code(r_fail.stderr, "unhandled_effect") >= fail_names.len(), r_fail.stderr
    var ni: i64 = 0
    while ni < fail_names.len() {
        assert str.contains(r_fail.stderr, fail_names.get(ni)), fail_names.get(ni) + " missing from\n" + r_fail.stderr
        ni += 1
    }
    assert str.contains(r_fail.stderr, "env.allow_keys"), r_fail.stderr
    assert str.contains(r_fail.stderr, "proc.allow_bins"), r_fail.stderr
    assert str.contains(r_fail.stderr, "net.allow_hosts"), r_fail.stderr

    // Each probe is clean if that form grants the capability it must not grant.
    let keys_bypass = check_named(dir, "keys_bypass.grace",
        "fn need_only_env() -> i64 with Env { 0 }\n" +
        "fn sneak() { with env.allow_keys([\"X\"]) { let _ = need_only_env() } }\nfn main() {}\n")
    assert keys_bypass.exit_code != 0, keys_bypass.stderr
    assert str.contains(keys_bypass.stderr, "unhandled_effect"), keys_bypass.stderr
    assert str.contains(keys_bypass.stderr, "need_only_env"), keys_bypass.stderr
    let bins_bypass = check_named(dir, "bins_bypass.grace",
        "fn need_only_proc() -> i64 with Process { 0 }\n" +
        "fn sneak() { with proc.allow_bins([\"true\"]) { let _ = need_only_proc() } }\nfn main() {}\n")
    assert bins_bypass.exit_code != 0, bins_bypass.stderr
    assert str.contains(bins_bypass.stderr, "need_only_proc"), bins_bypass.stderr
    let hosts_bypass = check_named(dir, "hosts_bypass.grace",
        "fn need_only_tcp() -> i64 with net.Tcp { 0 }\n" +
        "fn sneak() -> i64 with net.Http { with net.allow_hosts([\"127.0.0.1\"]) { need_only_tcp() } }\nfn main() {}\n")
    assert hosts_bypass.exit_code != 0, hosts_bypass.stderr
    assert str.contains(hosts_bypass.stderr, "need_only_tcp"), hosts_bypass.stderr
    let quiet_bypass = check_named(dir, "quiet_bypass.grace",
        quiet_header() +
        "fn need_only_read() -> i64 with fs.Read { 0 }\n" +
        "fn sneak() { with Quiet { let _ = need_only_read() } }\nfn main() {}\n")
    assert quiet_bypass.exit_code != 0, quiet_bypass.stderr
    assert str.contains(quiet_bypass.stderr, "need_only_read"), quiet_bypass.stderr

    // A parser-wide effect parameter is not enclosing authority for a host capability.
    let param_bypass = check_named(dir, "param_bypass.grace",
        "fn sneaky[effect e]() { with env.allow_keys([\"X\"]) { let _ = 0 } }\nfn main() {}\n")
    assert param_bypass.exit_code != 0, param_bypass.stderr
    assert str.contains(param_bypass.stderr, "unhandled_effect"), param_bypass.stderr
    assert str.contains(param_bypass.stderr, "env.allow_keys"), param_bypass.stderr

    // Each root grant cell is its own check. The attenuation is the requirement,
    // so a passing row check cannot hide a missing grant.
    write_pkg(dir, "[]", "")
    let deny_keys = check_named(dir, "root_deny_keys.grace",
        "fn main() { with env.allow_keys([\"X\"]) { let _ = 0 } }\n")
    assert deny_keys.exit_code != 0, deny_keys.stderr
    assert str.contains(deny_keys.stderr, "undeclared_capability"), deny_keys.stderr
    assert str.contains(deny_keys.stderr, "env.allow_keys"), deny_keys.stderr
    let deny_bins = check_named(dir, "root_deny_bins.grace",
        "fn main() { with proc.allow_bins([\"true\"]) { let _ = 0 } }\n")
    assert deny_bins.exit_code != 0, deny_bins.stderr
    assert str.contains(deny_bins.stderr, "undeclared_capability"), deny_bins.stderr
    assert str.contains(deny_bins.stderr, "proc.allow_bins"), deny_bins.stderr
    let deny_hosts = check_named(dir, "root_deny_hosts.grace",
        "fn main() { with net.allow_hosts([\"127.0.0.1\"]) { let _ = 0 } }\n")
    assert deny_hosts.exit_code != 0, deny_hosts.stderr
    assert str.contains(deny_hosts.stderr, "undeclared_capability"), deny_hosts.stderr
    assert str.contains(deny_hosts.stderr, "net.allow_hosts"), deny_hosts.stderr
    let deny_quiet = check_named(dir, "root_deny_quiet.grace",
        quiet_header() +
        "fn main() { with Quiet { with env.allow_keys([\"X\"]) { let _ = 0 } } }\n")
    assert deny_quiet.exit_code != 0, deny_quiet.stderr
    assert str.contains(deny_quiet.stderr, "undeclared_capability"), deny_quiet.stderr
    assert str.contains(deny_quiet.stderr, "env.allow_keys"), deny_quiet.stderr

    write_pkg(dir, "[.Env, .NetHttp]", "")
    let allow_keys = check_named(dir, "root_allow_keys.grace",
        "fn main() { with env.allow_keys([\"X\"]) { let _ = 0 } }\n")
    assert allow_keys.exit_code == 0, allow_keys.stderr
    let allow_http = check_named(dir, "root_allow_http.grace",
        "fn need_http() -> i64 with net.Http { 0 }\n" +
        "fn main() { with net.allow_hosts([\"127.0.0.1\"]) { let _ = need_http() } }\n")
    assert allow_http.exit_code == 0, allow_http.stderr
    let deny_tcp = check_named(dir, "root_deny_tcp.grace",
        "fn need_tcp() -> i64 with net.Tcp { 0 }\n" +
        "fn main() { with net.allow_hosts([\"127.0.0.1\"]) { let _ = need_tcp() } }\n")
    assert deny_tcp.exit_code != 0, deny_tcp.stderr
    assert str.contains(deny_tcp.stderr, "undeclared_capability"), deny_tcp.stderr
    assert str.contains(deny_tcp.stderr, "net.Tcp"), deny_tcp.stderr

    write_pkg(dir, "[.NetTcp]", "")
    let deny_http = check_named(dir, "root_deny_http.grace",
        "fn need_http() -> i64 with net.Http { 0 }\n" +
        "fn main() { with net.allow_hosts([\"127.0.0.1\"]) { let _ = need_http() } }\n")
    assert deny_http.exit_code != 0, deny_http.stderr
    assert str.contains(deny_http.stderr, "undeclared_capability"), deny_http.stderr
    assert str.contains(deny_http.stderr, "net.Http"), deny_http.stderr
    let allow_tcp = check_named(dir, "root_allow_tcp.grace",
        "fn need_tcp() -> i64 with net.Tcp { 0 }\n" +
        "fn main() { with net.allow_hosts([\"127.0.0.1\"]) { let _ = need_tcp() } }\n")
    assert allow_tcp.exit_code == 0, allow_tcp.stderr

    write_pkg(dir, "[]", "[.Env]")
    let test_ok = check_named(dir, "test_caps_ok.grace",
        "test \"env via test_caps\" { with env.allow_keys([\"X\"]) { let _ = 0 } }\n")
    assert test_ok.exit_code == 0, test_ok.stderr
    let test_main = check_named(dir, "test_caps_main.grace",
        "fn main() { with env.allow_keys([\"X\"]) { let _ = 0 } }\n")
    assert test_main.exit_code != 0, test_main.stderr
    assert str.contains(test_main.stderr, "undeclared_capability"), test_main.stderr
    assert str.contains(test_main.stderr, "env.allow_keys"), test_main.stderr
}

test "wave4: named handler dependencies and colliding effect names stay in scope" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_w4_hnd_keep_", str.from_i64(sys.pid())))
    let _ = fs.mkdir_all(dir)
    defer { let _ = fs.remove_all(dir) }
    write_pkg(dir, "[]", "")

    let installed = check_named(dir, "installed.grace",
        "effect Outer { fn ping(n: i64) }\n" +
        "effect Inner { fn tick(n: i64) }\n" +
        "handler Quiet for Outer { fn ping(n: i64) {} }\n" +
        "handler Bridge for Inner with Outer { fn tick(n: i64) {} }\n" +
        "fn installed() { with Bridge, Quiet { Inner.tick(1) } }\n" +
        "fn main() { installed() }\n")
    assert installed.exit_code == 0, installed.stderr

    let main_omit = check_named(dir, "main_omit.grace",
        "effect Outer { fn ping(n: i64) }\n" +
        "effect Inner { fn tick(n: i64) }\n" +
        "handler Bridge for Inner with Outer { fn tick(n: i64) {} }\n" +
        "fn main() { with Bridge { Inner.tick(1) } }\n")
    assert main_omit.exit_code != 0, main_omit.stderr
    assert str.contains(main_omit.stderr, "unhandled_effect"), main_omit.stderr
    assert str.contains(main_omit.stderr, "Outer"), main_omit.stderr

    let self_dep = check_named(dir, "self_dep.grace",
        "effect Note { fn ping(n: i64) }\n" +
        "handler Loop for Note with Note { fn ping(n: i64) {} }\n" +
        "fn use() { with Loop { Note.ping(1) } }\n" +
        "fn main() { use() }\n")
    assert self_dep.exit_code != 0, self_dep.stderr
    assert str.contains(self_dep.stderr, "unhandled_effect"), self_dep.stderr
    assert str.contains(self_dep.stderr, "Note"), self_dep.stderr

    let omitted = check_named(dir, "omitted.grace",
        "effect Outer { fn ping(n: i64) }\n" +
        "effect Inner { fn tick(n: i64) }\n" +
        "handler Bridge for Inner with Outer { fn tick(n: i64) { Outer.ping(n) } }\n" +
        "fn omitted() { with Bridge { Inner.tick(1) } }\n" +
        "fn main() { omitted() }\n")
    assert omitted.exit_code != 0, omitted.stderr
    assert str.contains(omitted.stderr, "unhandled_effect"), omitted.stderr
    assert str.contains(omitted.stderr, "Outer"), omitted.stderr

    let row_clock = check_named(dir, "row_clock.grace",
        "effect Clock { fn tick() }\n" +
        "handler Live for Clock { fn tick() {} }\n" +
        "fn needs() with Clock { Clock.tick() }\n" +
        "fn caller() { with Live { needs() } }\n" +
        "fn main() { caller() }\n")
    assert row_clock.exit_code == 0, row_clock.stderr
    let row_host = check_named(dir, "row_host.grace",
        "effect Clock { fn tick() }\n" +
        "fn host_row() with Clock { let _ = Clock.now() }\n" +
        "fn main() {}\n")
    assert row_host.exit_code != 0, row_host.stderr
    assert str.contains(row_host.stderr, "unhandled_effect"), row_host.stderr
    assert str.contains(row_host.stderr, "Clock"), row_host.stderr

    let user_clock = check_named(dir, "user_clock.grace",
        "effect Clock { fn tick() }\n" +
        "handler Live for Clock { fn tick() {} }\n" +
        "fn use_clock() { with Live { Clock.tick() } }\n" +
        "fn main() { use_clock() }\n")
    assert user_clock.exit_code == 0, user_clock.stderr
    let clock_host = check_named(dir, "clock_host.grace",
        "effect Clock { fn tick() }\n" +
        "handler Live for Clock { fn tick() {} }\n" +
        "fn main() { with Live { let _ = Clock.now() } }\n")
    assert clock_host.exit_code != 0, clock_host.stderr
    assert str.contains(clock_host.stderr, "undeclared_capability"), clock_host.stderr
    assert str.contains(clock_host.stderr, "Clock"), clock_host.stderr

    let user_async = check_named(dir, "user_async.grace",
        "effect Async { fn go() }\n" +
        "handler Live for Async { fn go() {} }\n" +
        "fn use_async() { with Live { Async.go() } }\n" +
        "fn main() { use_async() }\n")
    assert user_async.exit_code == 0, user_async.stderr
    let inline_async = check_named(dir, "inline_async.grace",
        "effect Async { fn go() }\n" +
        "fn use_async() { handle { Async.go() } with Async { fn go() {} } }\n" +
        "fn main() { use_async() }\n")
    assert inline_async.exit_code == 0, inline_async.stderr
    let ctl_async = check_named(dir, "ctl_async.grace",
        "effect Async { ctl fn go() -> i64 }\n" +
        "fn use_async() -> i64 {\n" +
        "    handle { Async.go() } with Async {\n" +
        "        ctl fn go() -> i64 { resume(1) }\n" +
        "    }\n" +
        "}\n" +
        "fn main() { let _ = use_async() }\n")
    assert ctl_async.exit_code == 0, ctl_async.stderr

    // An unrelated module's user effect named Env must not rewrite another
    // module's host `with Env` row when that module has its own Env symbol.
    let other_env = fs.path_join(dir, "other_env.grace")
    let _ = fs.write_text(other_env, "pub effect Env { fn poke() }\n")
    let host_env_struct = check_named(dir, "host_env_struct.grace",
        "use other_env\n" +
        "struct Env { x: i64 }\n" +
        "fn need_env() with Env { let _ = 0 }\n" +
        "fn main() { need_env() }\n")
    assert host_env_struct.exit_code != 0, host_env_struct.stderr
    assert str.contains(host_env_struct.stderr, "undeclared_capability"), host_env_struct.stderr
    assert str.contains(host_env_struct.stderr, "Env"), host_env_struct.stderr

    // A named handler declaring a host capability must attach it to the
    // generated constructor and require it at every installation site.
    let hnd_host_missing = check_named(dir, "hnd_host_missing.grace",
        "use std.fs\n" +
        "effect Log { fn write_msg(s: str) }\n" +
        "handler FileLog for Log with fs.Write { fn write_msg(s: str) { let _ = fs.write_text(\"a\", s) } }\n" +
        "fn main() { with FileLog { Log.write_msg(\"hi\") } }\n")
    assert hnd_host_missing.exit_code != 0, hnd_host_missing.stderr
    assert str.contains(hnd_host_missing.stderr, "undeclared_capability"), hnd_host_missing.stderr
    assert str.contains(hnd_host_missing.stderr, "fs.Write"), hnd_host_missing.stderr

    write_pkg(dir, "[.FsWrite]", "")
    let hnd_host_ok = check_named(dir, "hnd_host_ok.grace",
        "use std.fs\n" +
        "effect Log { fn write_msg(s: str) }\n" +
        "handler FileLog for Log with fs.Write { fn write_msg(s: str) { let _ = fs.write_text(\"a\", s) } }\n" +
        "fn use_log() with fs.Write { with FileLog { Log.write_msg(\"hi\") } }\n" +
        "fn main() { use_log() }\n")
    assert hnd_host_ok.exit_code == 0, hnd_host_ok.stderr

    // A host capability clause (e.g. task.deterministic's Clock) must not
    // satisfy another module's user effect named Clock.
    write_pkg(dir, "[]", "")
    let other_clk = fs.path_join(dir, "other_clk.grace")
    let _ = fs.write_text(other_clk,
        "pub effect Clock { fn tick() }\n" +
        "pub fn use_user_clock() with Clock { Clock.tick() }\n")
    let det_vs_user_clk = check_named(dir, "det_vs_user_clk.grace",
        "use std.task\n" +
        "use other_clk\n" +
        "fn run() -> i64 { with task.deterministic(1) { other_clk.use_user_clock(); 0 } }\n" +
        "fn main() { let _ = run() }\n")
    assert det_vs_user_clk.exit_code != 0, det_vs_user_clk.stderr
    assert str.contains(det_vs_user_clk.stderr, "unhandled_effect"), det_vs_user_clk.stderr
    assert str.contains(det_vs_user_clk.stderr, "Clock"), det_vs_user_clk.stderr

    // Unenforced capability names (Stdio, Async, Random) on a named handler
    // remain installable in main and test blocks.
    write_pkg(dir, "[.Stdio]", "")
    let hnd_stdio_main = check_named(dir, "hnd_stdio_main.grace",
        "effect Log { fn write_msg(s: str) }\n" +
        "handler Console for Log with Stdio { fn write_msg(s: str) {} }\n" +
        "fn main() { with Console { Log.write_msg(\"hi\") } }\n")
    assert hnd_stdio_main.exit_code == 0, hnd_stdio_main.stderr
    let hnd_stdio_test = check_named(dir, "hnd_stdio_test.grace",
        "effect Log { fn write_msg(s: str) }\n" +
        "handler Console for Log with Stdio { fn write_msg(s: str) {} }\n" +
        "test \"stdio handler\" { with Console { Log.write_msg(\"hi\") } }\n")
    assert hnd_stdio_test.exit_code == 0, hnd_stdio_test.stderr
    let hnd_misc_test = check_named(dir, "hnd_misc_test.grace",
        "effect Log { fn write_msg(s: str) }\n" +
        "handler AsyncH for Log with Async { fn write_msg(s: str) {} }\n" +
        "handler RandH for Log with Random { fn write_msg(s: str) {} }\n" +
        "test \"async random handler\" { with AsyncH { Log.write_msg(\"hi\") }; with RandH { Log.write_msg(\"hi\") } }\n")
    assert hnd_misc_test.exit_code == 0, hnd_misc_test.stderr
}

test "wave4: MemFs, scoped_dir, Arena, deterministic, and user handlers still check" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_w4_cap_keep_", str.from_i64(sys.pid())))
    let _ = fs.mkdir_all(dir)
    defer { let _ = fs.remove_all(dir) }
    write_pkg(dir, "[]", "")

    let memfs = check_named(dir, "memfs_ok.grace",
        "use std.memfs.{MemFs}\nuse std.fs\n" +
        "fn main() {\n" +
        "    with MemFs.new() {\n" +
        "        let _ = fs.write_text(\"a\", \"b\")\n" +
        "        let _ = fs.read_text(\"a\")\n" +
        "    }\n}\n")
    assert memfs.exit_code == 0, memfs.stderr

    let arena = check_named(dir, "arena_ok.grace",
        "fn main() { with Arena.new() { let x = 1; let _ = x } }\n")
    assert arena.exit_code == 0, arena.stderr

    let det = check_named(dir, "det_ok.grace",
        "use std.task\nfn main() { let _ = with task.deterministic(1) { Clock.now(); 0 } }\n")
    assert det.exit_code == 0, det.stderr

    let note = check_named(dir, "note_ok.grace",
        "effect Note { fn ping(n: i64) }\n" +
        "handler Quiet for Note { fn ping(n: i64) {} }\n" +
        "fn main() { with Quiet { Note.ping(1) } }\n")
    assert note.exit_code == 0, note.stderr

    write_pkg(dir, "", "")
    let scoped_ro = check_named(dir, "scoped_ro.grace",
        "use std.fs\nfn read_only(d: str) -> str with fs.Read {\n" +
        "    with fs.scoped_dir(d, true) { fs.read_text(\"a\") }\n}\nfn main() {}\n")
    assert scoped_ro.exit_code == 0, scoped_ro.stderr
    let scoped_write = check_named(dir, "scoped_write.grace",
        "use std.fs\nfn ro_write(d: str) with fs.Read {\n" +
        "    with fs.scoped_dir(d, true) { let _ = fs.write_text(\"a\", \"b\") }\n}\nfn main() {}\n")
    assert scoped_write.exit_code != 0, scoped_write.stderr
    assert str.contains(scoped_write.stderr, "unhandled_effect"), scoped_write.stderr
}
