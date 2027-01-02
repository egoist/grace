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

use std.prelude.{Result}
use std.str
use std.fs
use std.sys
use std.task.{race_ok}
use std.crypto
use std.ffi.{NonNullPtr, NonNullMut, CStr, PinnedBuf}
use std.wasm_sandbox.{WasmSandbox}
use std.collections.{Dict}
use std.thread
use std.thread.{ThreadPool}
use std.sync.{AtomicI64, Semaphore}
use std.net.{TcpListener}
use std.rt_net_http.{UdpSocket}
use __mem
use std.rt_core.{
    grace_cap_env_push, grace_cap_env_pop, grace_cap_env_check,
    grace_cap_proc_push, grace_cap_proc_pop, grace_cap_proc_check,
    grace_cap_net_push, grace_cap_net_pop, grace_cap_net_check,
}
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

fn assert_capability_denied(res: CmdRes) {
    assert res.exit_code != 0
    assert str.contains(res.stderr, "capability_denied")
    assert !str.contains(res.stdout, "SHOULD_DENY")
}

// Bounded cases for the tested proc and net entry points, one program each.
// exec_replace, spawn_ex, and exec_capture_stdin are not covered here.
// Expected denial comes from the allowlist rule, not from the runtime's parser.
test "wave4: proc and net capability checks before resolution" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_w4_cap_paths_", str.from_i64(sys.pid())))
    let _ = fs.mkdir_all(dir)
    defer { let _ = fs.remove_all(dir) }

    let saved_filter = sys.env("GRACE_TEST_FILTER")
    let _ = sys.unset_env("GRACE_TEST_FILTER")
    defer {
        if str.len(saved_filter) > 0 { let _ = sys.set_env("GRACE_TEST_FILTER", saved_filter) }
    }
    let proc_head = "use std.sys\nfn main() with Process {\n    with proc.allow_bins([\"true\"]) {\n"
    let proc_tail = "        println(\"SHOULD_DENY\")\n    }\n}\n"
    let p_argv = fs.path_join(dir, "proc_argv.grace")
    let _ = fs.write_text(p_argv,
        "use std.sys\nfn main() with Process {\n" +
        "    with proc.allow_bins([\"true\"]) {\n" +
        "        var av = StrVec.new(); av.push(\"echo\"); av.push(\"nope\")\n" +
        "        let _ = sys.exec_argv(av)\n" +
        "    }\n}\n")
    assert_capability_denied(run_grace2("run", p_argv))
    let p_miss = fs.path_join(dir, "proc_missing.grace")
    let _ = fs.write_text(p_miss,
        "use std.sys\nfn main() with Process {\n" +
        "    with proc.allow_bins([\"true\"]) {\n" +
        "        var av = StrVec.new(); av.push(\"grace-no-such-bin\")\n" +
        "        let code = sys.exec_argv(av)\n" +
        "        let _ = code\n" +
        "        println(\"SHOULD_DENY\")\n" +
        "    }\n}\n")
    assert_capability_denied(run_grace2("run", p_miss))
    let p_cap = fs.path_join(dir, "proc_capture.grace")
    let _ = fs.write_text(p_cap,
        proc_head +
        "        var av = StrVec.new(); av.push(\"echo\"); av.push(\"nope\")\n" +
        "        let _ = sys.exec_capture(av)\n" +
        proc_tail)
    assert_capability_denied(run_grace2("run", p_cap))
    let p_cap_miss = fs.path_join(dir, "proc_capture_missing.grace")
    let _ = fs.write_text(p_cap_miss,
        proc_head +
        "        var av = StrVec.new(); av.push(\"grace-no-such-bin\")\n" +
        "        let _ = sys.exec_capture(av)\n" +
        proc_tail)
    assert_capability_denied(run_grace2("run", p_cap_miss))
    let p_par = fs.path_join(dir, "proc_parallel.grace")
    let _ = fs.write_text(p_par,
        proc_head +
        "        var cmds = StrVec.new(); cmds.push(\"echo\\nnope\")\n" +
        "        let _ = sys.exec_parallel(cmds, 1)\n" +
        proc_tail)
    assert_capability_denied(run_grace2("run", p_par))
    let p_par_miss = fs.path_join(dir, "proc_parallel_missing.grace")
    let _ = fs.write_text(p_par_miss,
        proc_head +
        "        var cmds = StrVec.new(); cmds.push(\"grace-no-such-bin\")\n" +
        "        let _ = sys.exec_parallel(cmds, 1)\n" +
        proc_tail)
    assert_capability_denied(run_grace2("run", p_par_miss))

    // Atomic pre-check in exec_parallel: when command 1 is denied, command 0 must NOT execute!
    let marker = fs.path_join(dir, "par_atomic_marker.txt")
    let p_par_atomic = fs.path_join(dir, "proc_parallel_atomic.grace")
    let p_par_atomic_ok = fs.path_join(dir, "proc_parallel_atomic_ok.grace")
    if str.eq(sys.os(), "windows") {
        let _ = fs.write_text(p_par_atomic,
            "use std.sys\nfn main() with Process {\n" +
            "    with proc.allow_bins([\"cmd.exe\"]) {\n" +
            "        var cmds = StrVec.new()\n" +
            "        cmds.push(\"cmd.exe\\n/c\\necho leaked > " + marker + "\")\n" +
            "        cmds.push(\"grace-no-such-bin\")\n" +
            "        let _ = sys.exec_parallel(cmds, 2)\n" +
            "        println(\"SHOULD_DENY\")\n" +
            "    }\n}\n")
        assert_capability_denied(run_grace2("run", p_par_atomic))
        assert !fs.exists(marker)
    } else {
        let _ = fs.write_text(p_par_atomic,
            "use std.sys\nfn main() with Process {\n" +
            "    with proc.allow_bins([\"/bin/sh\"]) {\n" +
            "        var cmds = StrVec.new()\n" +
            "        cmds.push(\"/bin/sh\\n-c\\nprintf x > \\\"$1\\\"\\n_\\n" + marker + "\")\n" +
            "        cmds.push(\"echo\\nnope\")\n" +
            "        let _ = sys.exec_parallel(cmds, 2)\n" +
            "        println(\"SHOULD_DENY\")\n" +
            "    }\n}\n")
        assert_capability_denied(run_grace2("run", p_par_atomic))
        assert !fs.exists(marker)

        // Positive control: command 0 alone succeeds and creates the marker file.
        let _ = fs.write_text(p_par_atomic_ok,
            "use std.sys\nfn main() with Process {\n" +
            "    with proc.allow_bins([\"/bin/sh\"]) {\n" +
            "        var cmds = StrVec.new()\n" +
            "        cmds.push(\"/bin/sh\\n-c\\nprintf x > \\\"$1\\\"\\n_\\n" + marker + "\")\n" +
            "        assert sys.exec_parallel(cmds, 1) == 0\n" +
            "    }\n}\n")
        let r_par_ok = run_grace2("run", p_par_atomic_ok)
        assert r_par_ok.exit_code == 0
        assert fs.exists(marker)
    }

    // Test std.sys.Command on all platforms (including Linux).
    let p_sys_cmd = fs.path_join(dir, "proc_sys_cmd.grace")
    let _ = fs.write_text(p_sys_cmd,
        "use std.sys\nfn main() with Process {\n" +
        "    with proc.allow_bins([\"true\"]) {\n" +
        "        var c = sys.Command.new(\"echo\")\n" +
        "        c.arg(\"nope\")\n" +
        "        let child = c.spawn()\n" +
        "        let _ = child\n" +
        "        println(\"SHOULD_DENY\")\n" +
        "    }\n}\n")
    assert_capability_denied(run_grace2("run", p_sys_cmd))
    let p_sys_cmd_miss = fs.path_join(dir, "proc_sys_cmd_missing.grace")
    let _ = fs.write_text(p_sys_cmd_miss,
        "use std.sys\nfn main() with Process {\n" +
        "    with proc.allow_bins([\"true\"]) {\n" +
        "        var c = sys.Command.new(\"grace-no-such-bin\")\n" +
        "        let child = c.spawn()\n" +
        "        let _ = child\n" +
        "        println(\"SHOULD_DENY\")\n" +
        "    }\n}\n")
    assert_capability_denied(run_grace2("run", p_sys_cmd_miss))

    let p_spawn = fs.path_join(dir, "proc_spawn.grace")
    let linux_rt = str.eq(sys.os(), "linux") || str.eq(sys.os(), "android")
    if linux_rt {
        let _ = fs.write_text(p_spawn,
            "use std.sys\nuse std.rt_fs_sys_time.{Command}\nfn main() with Process {\n" +
            "    with proc.allow_bins([\"true\"]) {\n" +
            "        var c = Command.new(\"echo\")\n" +
            "        c.arg(\"nope\")\n" +
            "        let child = c.spawn()\n" +
            "        let _ = child\n" +
            "        println(\"SHOULD_DENY\")\n" +
            "    }\n}\n")
        assert_capability_denied(run_grace2("run", p_spawn))
        let p_spawn_miss = fs.path_join(dir, "proc_spawn_missing.grace")
        let _ = fs.write_text(p_spawn_miss,
            "use std.sys\nuse std.rt_fs_sys_time.{Command}\nfn main() with Process {\n" +
            "    with proc.allow_bins([\"true\"]) {\n" +
            "        var c = Command.new(\"grace-no-such-bin\")\n" +
            "        let child = c.spawn()\n" +
            "        let _ = child\n" +
            "        println(\"SHOULD_DENY\")\n" +
            "    }\n}\n")
        assert_capability_denied(run_grace2("run", p_spawn_miss))
        let p_out = fs.path_join(dir, "proc_output.grace")
        let _ = fs.write_text(p_out,
            "use std.sys\nuse std.rt_fs_sys_time.{Command}\nfn main() with Process {\n" +
            "    with proc.allow_bins([\"true\"]) {\n" +
            "        var c = Command.new(\"echo\")\n" +
            "        c.arg(\"nope\")\n" +
            "        let out = c.output()\n" +
            "        let _ = out.status\n" +
            "        println(\"SHOULD_DENY\")\n" +
            "    }\n}\n")
        assert_capability_denied(run_grace2("run", p_out))
        let p_out_miss = fs.path_join(dir, "proc_output_missing.grace")
        let _ = fs.write_text(p_out_miss,
            "use std.sys\nuse std.rt_fs_sys_time.{Command}\nfn main() with Process {\n" +
            "    with proc.allow_bins([\"true\"]) {\n" +
            "        var c = Command.new(\"grace-no-such-bin\")\n" +
            "        let out = c.output()\n" +
            "        let _ = out.status\n" +
            "        println(\"SHOULD_DENY\")\n" +
            "    }\n}\n")
        assert_capability_denied(run_grace2("run", p_out_miss))
    }

    let allowed = if str.eq(sys.os(), "windows") {
        "use std.sys\nfn main() with Process {\n" +
        "    with proc.allow_bins([\"cmd.exe\"]) {\n" +
        "        var av = StrVec.new(); av.push(\"cmd.exe\"); av.push(\"/c\"); av.push(\"exit\"); av.push(\"0\")\n" +
        "        assert sys.exec_argv(av) == 0\n" +
        "    }\n    println(\"PROC_ALLOW_OK\")\n}\n"
    } else {
        "use std.sys\nfn main() with Process {\n" +
        "    with proc.allow_bins([\"/bin/true\", \"true\"]) {\n" +
        "        var av = StrVec.new(); av.push(\"true\")\n" +
        "        assert sys.exec_argv(av) == 0\n" +
        "    }\n    println(\"PROC_ALLOW_OK\")\n}\n"
    }
    let p_ok = fs.path_join(dir, "proc_allow.grace")
    let _ = fs.write_text(p_ok, allowed)
    let r_ok = run_grace2("run", p_ok)
    assert r_ok.exit_code == 0
    assert str.contains(r_ok.stdout, "PROC_ALLOW_OK")

    let net_head = "use std.rt_net_http.*\nuse std.str\nfn main() with Net {\n    with net.allow_hosts([\"127.0.0.1\"]) {\n"
    let net_tail = "        println(\"SHOULD_DENY\")\n    }\n}\n"
    let p_dns = fs.path_join(dir, "dns_resolve.grace")
    let _ = fs.write_text(p_dns, net_head + "        let _ = net_dns_resolve_v4(\"example.com\")\n" + net_tail)
    assert_capability_denied(run_grace2("run", p_dns))
    let p_look = fs.path_join(dir, "dns_lookup.grace")
    let _ = fs.write_text(p_look, net_head + "        let _ = net_dns_lookup(\"example.com\")\n" + net_tail)
    assert_capability_denied(run_grace2("run", p_look))
    let p_type = fs.path_join(dir, "dns_type.grace")
    let _ = fs.write_text(p_type, net_head + "        let _ = net_dns_lookup_type(\"example.com\", 16)\n" + net_tail)
    assert_capability_denied(run_grace2("run", p_type))
    let p_all = fs.path_join(dir, "dns_all.grace")
    let _ = fs.write_text(p_all, net_head + "        let _ = net_dns_lookup_all(\"example.com\")\n" + net_tail)
    assert_capability_denied(run_grace2("run", p_all))
    let p_lit = fs.path_join(dir, "dns_literal.grace")
    let _ = fs.write_text(p_lit, net_head + "        let _ = net_dns_resolve_v4(\"1.2.3.4\")\n" + net_tail)
    assert_capability_denied(run_grace2("run", p_lit))
    let p_empty = fs.path_join(dir, "dns_empty.grace")
    let _ = fs.write_text(p_empty,
        "use std.rt_net_http.*\nfn main() with Net {\n" +
        "    with net.allow_hosts([\"example.com\"]) {\n" +
        "        let _ = net_dns_resolve_v4(\"\")\n" +
        "        println(\"SHOULD_DENY\")\n" +
        "    }\n}\n")
    assert_capability_denied(run_grace2("run", p_empty))
    let p_udp = fs.path_join(dir, "udp_connect.grace")
    let _ = fs.write_text(p_udp,
        net_head +
        "        let sock = UdpSocket.bind(\"127.0.0.1\", 0)\n" +
        "        let _ = sock.connect(\"example.com\", 9)\n" + net_tail)
    assert_capability_denied(run_grace2("run", p_udp))
    let p_send = fs.path_join(dir, "udp_send.grace")
    let _ = fs.write_text(p_send,
        net_head +
        "        let sock = UdpSocket.bind(\"127.0.0.1\", 0)\n" +
        "        let _ = sock.send_to(Bytes.from_str(\"x\"), \"example.com\", 9)\n" + net_tail)
    assert_capability_denied(run_grace2("run", p_send))
    let p_http = fs.path_join(dir, "http_req.grace")
    let _ = fs.write_text(p_http,
        net_head +
        "        let _ = grace_http_client_request(\"GET\", \"http://example.com/\", \"\", \"\", \"\")\n" +
        net_tail)
    assert_capability_denied(run_grace2("run", p_http))
    let p_pool = fs.path_join(dir, "http_pool.grace")
    let _ = fs.write_text(p_pool,
        "use std.net.{TcpListener}\nuse std.rt_net_http.*\nuse std.str\nuse std.sync.{AtomicI64}\nuse std.thread\nfn main() with Net {\n" +
        "    let srv = TcpListener.bind(\"127.0.0.1\", 0)\n" +
        "    assert srv.is_valid()\n" +
        "    let port = srv.port\n" +
        "    let reqs = AtomicI64.new(0)\n" +
        "    var worker = thread.spawn(|| {\n" +
        "        var conn = srv.accept()\n" +
        "        if !conn.is_valid() { return 1 }\n" +
        "        conn.set_timeout_ms(2000)\n" +
        "        var n: i64 = 0\n" +
        "        while n < 2 {\n" +
        "            var req_buf = Bytes.new()\n" +
        "            if conn.read_into(mut req_buf, 512) <= 0 { return 2 }\n" +
        "            let _ = reqs.fetch_add(1)\n" +
        "            if !conn.write_all(Bytes.from_str(\"HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\nConnection: keep-alive\\r\\n\\r\\nok\")) { return 3 }\n" +
        "            n += 1\n" +
        "        }\n" +
        "        0\n" +
        "    })\n" +
        "    let url = \"http://127.0.0.1:\" + str.from_i64(port) + \"/ok\"\n" +
        "    with net.allow_hosts([\"127.0.0.1\"]) {\n" +
        "        let first = grace_http_client_request(\"GET\", url, \"\", \"\", \"\")\n" +
        "        let second = grace_http_client_request(\"GET\", url, \"\", \"\", \"\")\n" +
        "        if first == 0 || second == 0 { println(\"POOL_MISS\"); return }\n" +
        "        if worker.join() != 0 || reqs.load() != 2 { println(\"NO_REUSE\"); return }\n" +
        "        println(\"POOL_REUSED_OK\")\n" +
        "        with net.allow_hosts([\"example.com\"]) {\n" +
        "            let _ = grace_http_client_request(\"GET\", url, \"\", \"\", \"\")\n" +
        "            println(\"SHOULD_DENY\")\n" +
        "        }\n" +
        "    }\n}\n")
    let r_pool = run_grace2("run", p_pool)
    assert_capability_denied(r_pool)
    assert str.contains(r_pool.stdout, "POOL_REUSED_OK")

    // Parent-owned observers confirm denied UDP send and HTTP request never emit traffic.
    var udp_obs = UdpSocket.bind("127.0.0.1", 0)
    assert udp_obs.is_valid()
    udp_obs.set_timeout_ms(100)
    let p_udp_obs = fs.path_join(dir, "udp_obs_deny.grace")
    let _ = fs.write_text(p_udp_obs,
        "use std.rt_net_http.*\nfn main() with Net {\n" +
        "    with net.allow_hosts([\"example.com\"]) {\n" +
        "        let sock = UdpSocket.bind(\"127.0.0.1\", 0)\n" +
        "        let _ = sock.send_to(Bytes.from_str(\"x\"), \"127.0.0.1\", " + str.from_i64(udp_obs.port) + ")\n" +
        "        println(\"SHOULD_DENY\")\n" +
        "    }\n}\n")
    assert_capability_denied(run_grace2("run", p_udp_obs))
    var ubuf = Bytes.new()
    assert udp_obs.recv_from(mut ubuf, 16) <= 0
    udp_obs.close()

    var tcp_obs = TcpListener.bind("127.0.0.1", 0)
    assert tcp_obs.is_valid()
    let p_http_obs = fs.path_join(dir, "http_obs_deny.grace")
    let _ = fs.write_text(p_http_obs,
        "use std.rt_net_http.*\nfn main() with Net {\n" +
        "    with net.allow_hosts([\"example.com\"]) {\n" +
        "        let _ = grace_http_client_request(\"GET\", \"http://127.0.0.1:" + str.from_i64(tcp_obs.port) + "/\", \"\", \"\", \"\")\n" +
        "        println(\"SHOULD_DENY\")\n" +
        "    }\n}\n")
    assert_capability_denied(run_grace2("run", p_http_obs))
    let stale_conn = tcp_obs.try_accept()
    assert !stale_conn.is_valid()
    tcp_obs.close()

    let p_lh_deny = fs.path_join(dir, "localhost_deny.grace")
    let _ = fs.write_text(p_lh_deny,
        net_head + "        let _ = net_dns_resolve_v4(\"localhost\")\n" + net_tail)
    assert_capability_denied(run_grace2("run", p_lh_deny))

    let p_lh_allow = fs.path_join(dir, "localhost_allow.grace")
    let _ = fs.write_text(p_lh_allow,
        "use std.net.{TcpListener}\nuse std.rt_net_http.*\nuse std.str\nfn main() with Net {\n" +
        "    let srv = TcpListener.bind(\"127.0.0.1\", 0)\n" +
        "    assert srv.is_valid()\n" +
        "    with net.allow_hosts([\"localhost\"]) {\n" +
        "        let ip = net_dns_resolve_v4(\"localhost\")\n" +
        "        assert ip >= 0\n" +
        "        let looked = net_dns_lookup(\"localhost\")\n" +
        "        assert looked.len() == 1\n" +
        "        let all = net_dns_lookup_all(\"localhost\")\n" +
        "        assert all.len() >= 1\n" +
        "        var saw_v4 = false\n" +
        "        for addr in all { if str.eq(addr, \"127.0.0.1\") { saw_v4 = true } }\n" +
        "        assert saw_v4\n" +
        "        let fd = grace_net_tcp_connect_raw(\"localhost\", srv.port, 1000)\n" +
        "        assert fd >= 0\n" +
        "        grace_net_fd_close(fd)\n" +
        "    }\n    println(\"LOCALHOST_ALLOW_OK\")\n}\n")
    let r_lh = run_grace2("run", p_lh_allow)
    assert r_lh.exit_code == 0
    assert str.contains(r_lh.stdout, "LOCALHOST_ALLOW_OK")
    assert !str.contains(r_lh.stderr, "capability_denied")

    let p_net = fs.path_join(dir, "net_allow.grace")
    let _ = fs.write_text(p_net,
        "use std.rt_net_http.*\nuse std.str\nfn main() with Net {\n" +
        "    with net.allow_hosts([\"127.0.0.1\"]) {\n" +
        "        let ip = net_dns_resolve_v4(\"127.0.0.1\")\n" +
        "        assert ip >= 0\n" +
        "        let looked = net_dns_lookup(\"127.0.0.1\")\n" +
        "        assert looked.len() == 1\n" +
        "        let all = net_dns_lookup_all(\"127.0.0.1\")\n" +
        "        assert all.len() == 1\n" +
        "        let resp = grace_http_client_request(\"GET\", \"http://127.0.0.1:1/\", \"\", \"\", \"\")\n" +
        "        let _ = resp\n" +
        "        let empty = net_dns_resolve_v4(\"\")\n" +
        "        assert empty == ip\n" +
        "        let a = UdpSocket.bind(\"127.0.0.1\", 0)\n" +
        "        var b = UdpSocket.bind(\"127.0.0.1\", 0)\n" +
        "        assert a.is_valid() && b.is_valid()\n" +
        "        a.set_timeout_ms(1000)\n" +
        "        b.set_timeout_ms(1000)\n" +
        "        let sent = a.send_to(Bytes.from_str(\"hi\"), \"127.0.0.1\", b.port)\n" +
        "        assert sent == 2\n" +
        "        var got = Bytes.new()\n" +
        "        assert b.recv_from(mut got, 8) == 2\n" +
        "        assert str.eq(got.to_str(), \"hi\")\n" +
        "    }\n    println(\"NET_ALLOW_OK\")\n}\n")
    let r_net = run_grace2("run", p_net)
    assert r_net.exit_code == 0
    assert str.contains(r_net.stdout, "NET_ALLOW_OK")
    assert !str.contains(r_net.stderr, "capability_denied")
}

fn cap_tok(id: i64) -> i64 {
    if id == 1 { return __mem.ptr_of("t1") }
    if id == 2 { return __mem.ptr_of("t2") }
    if id == 3 { return __mem.ptr_of("t3") }
    if id == 4 { return __mem.ptr_of("t4") }
    if id == 5 { return __mem.ptr_of("t5") }
    if id == 6 { return __mem.ptr_of("t6") }
    __mem.ptr_of("t7")
}

fn cap_xorshift(s: i64) -> i64 {
    var x = s
    x = x ^ ((x << 13) & 0x7FFFFFFFFFFFFFFF)
    x = x ^ (x >> 7)
    x = x ^ ((x << 17) & 0x7FFFFFFFFFFFFFFF)
    if x == 0 { return 1 }
    x
}

// Expected answer is the intersection rule on this thread's own token list.
fn cap_hammer(seed: i64) -> i64 {
    var s = seed
    var frames = Vec[i64].new()
    var i: i64 = 0
    while i < 48 {
        s = cap_xorshift(s)
        let op = s % 3
        if op == 0 || frames.len() == 0 {
            let tok = (s % 7) + 1
            grace_cap_env_push(cap_tok(tok))
            frames.push(tok)
        } else if op == 1 {
            grace_cap_env_pop()
            let _ = frames.pop()
        } else {
            s = cap_xorshift(s)
            let tok = (s % 7) + 1
            var expect: i64 = 1
            var k: i64 = 0
            while k < frames.len() {
                if frames[k] != tok { expect = 0 }
                k += 1
            }
            if grace_cap_env_check(cap_tok(tok)) != expect { return 1 }
        }
        i += 1
    }
    while frames.len() > 0 {
        grace_cap_env_pop()
        let _ = frames.pop()
    }
    0
}

fn cap_stack_once() -> i64 {
    let phase = AtomicI64.new(0)
    let abort = AtomicI64.new(0)
    var sibling = thread.spawn(|| {
        while phase.load() == 0 && abort.load() == 0 { thread.yield_now() }
        if abort.load() != 0 { return 0 }
        grace_cap_proc_push(__mem.ptr_of("only-a"))
        let denied = grace_cap_proc_check(__mem.ptr_of("other"))
        let allowed = grace_cap_proc_check(__mem.ptr_of("only-a"))
        phase.store(2)
        while phase.load() != 3 && abort.load() == 0 { thread.yield_now() }
        grace_cap_proc_pop()
        if abort.load() != 0 { return 0 }
        if denied != 0 || allowed != 1 { return 1 }
        0
    })
    var idle = thread.spawn(|| {
        if abort.load() != 0 { return 0 }
        phase.store(1)
        while phase.load() != 2 && abort.load() == 0 { thread.yield_now() }
        if abort.load() != 0 { return 0 }
        let saw = grace_cap_proc_check(__mem.ptr_of("other"))
        phase.store(3)
        if saw != 1 { return 1 }
        0
    })
    if !sibling.is_valid() || !idle.is_valid() {
        abort.store(1)
        if sibling.is_valid() { let _ = sibling.join() }
        if idle.is_valid() { let _ = idle.join() }
        return 4
    }
    if sibling.join() != 0 || idle.join() != 0 { return 5 }

    grace_cap_proc_push(__mem.ptr_of("only-parent"))
    var child = thread.spawn(|| {
        if grace_cap_proc_check(__mem.ptr_of("other")) != 0 { return 1 }
        if grace_cap_proc_check(__mem.ptr_of("only-parent")) != 1 { return 2 }
        grace_cap_proc_push(__mem.ptr_of("only-parent"))
        grace_cap_proc_pop()
        if grace_cap_proc_check(__mem.ptr_of("other")) != 0 { return 3 }
        0
    })
    if !child.is_valid() { grace_cap_proc_pop(); return 6 }
    let child_rc = child.join()
    let parent_still = grace_cap_proc_check(__mem.ptr_of("other"))
    grace_cap_proc_pop()
    let parent_after = grace_cap_proc_check(__mem.ptr_of("other"))
    if child_rc != 0 || parent_still != 0 || parent_after != 1 { return 7 }

    // Parent explicitly leaves the frame before the child checks. The child must keep its snapshot.
    let parent_left = AtomicI64.new(0)
    grace_cap_proc_push(__mem.ptr_of("kept"))
    var held = thread.spawn(|| {
        while parent_left.load() == 0 { thread.yield_now() }
        if parent_left.load() < 0 { return 0 }
        if grace_cap_proc_check(__mem.ptr_of("other")) != 0 { return 1 }
        if grace_cap_proc_check(__mem.ptr_of("kept")) != 1 { return 2 }
        0
    })
    grace_cap_proc_pop()
    let released = grace_cap_proc_check(__mem.ptr_of("other"))
    if !held.is_valid() { return 11 }
    parent_left.store(1)
    if released != 1 {
        let _ = held.join()
        return 10
    }
    if held.join() != 0 { return 12 }

    // Fixed seed 12648430. Each case varies the push, pop, and check order on two threads.
    var round: i64 = 0
    var seed: i64 = 12648430
    while round < 8 {
        seed = cap_xorshift(seed)
        let seed_a = seed
        seed = cap_xorshift(seed)
        let seed_b = seed
        var ta = thread.spawn(|| { cap_hammer(seed_a) })
        var tb = thread.spawn(|| { cap_hammer(seed_b) })
        if !ta.is_valid() || !tb.is_valid() {
            if ta.is_valid() { let _ = ta.join() }
            if tb.is_valid() { let _ = tb.join() }
            return 8
        }
        if ta.join() != 0 || tb.join() != 0 { return 9 }
        round += 1
    }
    0
}

test "wave4: capability stacks isolate siblings and inherit parent frames" {
    let rc = cap_stack_once()
    assert rc == 0
    println("CAP_STACK_OK")
    println("CAP_INHERIT_OK")
}

effect CapAbortCtl {
    ctl fn suspend_here() -> i64
}

test "wave4: cooperative fiber capability isolation (task.all, race, race_ok, timeout, ctl)" {
    // 1. task.all: sibling fibers stay 100% isolated across yields, and caller is unaffected.
    with task.deterministic(seed: 1) {
        let f0_seen_a = AtomicI64.new(-1)
        let f0_seen_b = AtomicI64.new(-1)
        let f1_seen_a = AtomicI64.new(-1)
        let f1_seen_b = AtomicI64.new(-1)
        let (ra, rb) = task.all(
            {
                with net.allow_hosts(["only-a"]) {
                    task.sleep(20.ms)
                    f0_seen_a.store(grace_cap_net_check(__mem.ptr_of("only-a")))
                    f0_seen_b.store(grace_cap_net_check(__mem.ptr_of("only-b")))
                    11
                }
            },
            {
                with net.allow_hosts(["only-b"]) {
                    task.sleep(40.ms)
                    f1_seen_a.store(grace_cap_net_check(__mem.ptr_of("only-a")))
                    f1_seen_b.store(grace_cap_net_check(__mem.ptr_of("only-b")))
                    22
                }
            },
        )
        assert ra == 11 && rb == 22
        assert f0_seen_a.load() == 1
        assert f0_seen_b.load() == 0
        assert f1_seen_a.load() == 0
        assert f1_seen_b.load() == 1
        assert grace_cap_net_check(__mem.ptr_of("other")) == 1

        // Caller frames are inherited by both fibers and preserved when one fiber narrows further.
        with net.allow_hosts(["only-a", "only-b"]) {
            let inh_f0_b = AtomicI64.new(-1)
            let inh_f1_b = AtomicI64.new(-1)
            let inh_f1_other = AtomicI64.new(-1)
            let (ia, ib) = task.all(
                {
                    with net.allow_hosts(["only-a"]) {
                        task.sleep(10.ms)
                        inh_f0_b.store(grace_cap_net_check(__mem.ptr_of("only-b")))
                        1
                    }
                },
                {
                    task.sleep(20.ms)
                    inh_f1_b.store(grace_cap_net_check(__mem.ptr_of("only-b")))
                    inh_f1_other.store(grace_cap_net_check(__mem.ptr_of("other")))
                    2
                },
            )
            assert ia == 1 && ib == 2
            assert inh_f0_b.load() == 0
            assert inh_f1_b.load() == 1
            assert inh_f1_other.load() == 0
            assert grace_cap_net_check(__mem.ptr_of("only-b")) == 1
            assert grace_cap_net_check(__mem.ptr_of("other")) == 0
        }
        assert grace_cap_net_check(__mem.ptr_of("other")) == 1

        // 2. task.race: dropping a suspended fiber inside `with net.allow_hosts(...)`
        //    must never poison caller TLS or double-free across repeated rounds.
        var r: i64 = 0
        while r < 8 {
            let winner = task.race(
                {
                    with net.allow_hosts(["race-only"]) {
                        task.sleep(50.ms)
                        99
                    }
                },
                {
                    task.sleep(10.ms)
                    7
                },
            )
            assert winner == 7
            assert grace_cap_net_check(__mem.ptr_of("other")) == 1
            r += 1
        }

        // 3. task.timeout: dropping a timed-out fiber inside `with proc.allow_bins(...)`
        //    must never poison caller TLS.
        var t: i64 = 0
        while t < 8 {
            let (ok, val) = task.timeout(10.ms, {
                with proc.allow_bins(["timeout-only"]) {
                    task.sleep(50.ms)
                    123
                }
            })
            assert !ok && val == 0
            assert grace_cap_proc_check(__mem.ptr_of("other")) == 1
            t += 1
        }

        // 4. task.race_ok: dropping a losing fiber inside `with env.allow_keys(...)`
        //    must never poison caller TLS.
        let r_ok = race_ok[i64, i64](
            || -> Result[i64, i64] {
                with env.allow_keys(["race-ok-only"]) {
                    task.sleep(50.ms)
                    Result[i64, i64].Ok(99)
                }
            },
            || -> Result[i64, i64] {
                task.sleep(5.ms)
                Result[i64, i64].Ok(42)
            },
        )
        assert r_ok.is_ok()
        assert grace_cap_env_check(__mem.ptr_of("other")) == 1
    }

    // 5. ctl/resume early cancel: aborting a suspended `ctl` body inside
    //    `with net.allow_hosts(["ctl-only"])` must neither leak into the handler arm
    //    nor poison the caller after `handle` exits.
    var handler_saw_other: i64 = -1
    let aborted = handle {
        with net.allow_hosts(["ctl-only"]) {
            let _ = CapAbortCtl.suspend_here()
            0
        }
    } with CapAbortCtl {
        ctl fn suspend_here() -> i64 {
            handler_saw_other = grace_cap_net_check(__mem.ptr_of("other"))
            77
        }
    }
    assert aborted == 77
    assert handler_saw_other == 1
    assert grace_cap_net_check(__mem.ptr_of("other")) == 1
}

test "wave4: ThreadPool inherits caller capability snapshots and restores workers" {
    // Pool created OUTSIDE any `with net.allow_hosts(...)` scope.
    var pool = ThreadPool.with_capacity(1, 8)
    assert pool.size() == 1

    let gate = Semaphore.new(0)
    let job_allowed = AtomicI64.new(-1)
    let job_evil = AtomicI64.new(-1)

    // Submit inside `with net.allow_hosts(["127.0.0.1"])`, then exit the `with`
    // block before releasing the worker to verify snapshot lifetime outlives the caller scope.
    with net.allow_hosts(["127.0.0.1"]) {
        assert pool.submit(|| {
            gate.acquire()
            job_allowed.store(grace_cap_net_check(__mem.ptr_of("127.0.0.1")))
            job_evil.store(grace_cap_net_check(__mem.ptr_of("evil.example")))
        })
    }
    // Caller outside the scope is unrestricted.
    assert grace_cap_net_check(__mem.ptr_of("evil.example")) == 1
    gate.release()
    pool.wait()
    assert job_allowed.load() == 1
    assert job_evil.load() == 0

    // Subsequent job submitted outside the scope on the SAME worker is unaffected.
    let after_evil = AtomicI64.new(-1)
    assert pool.submit(|| {
        after_evil.store(grace_cap_net_check(__mem.ptr_of("evil.example")))
    })
    pool.wait()
    assert after_evil.load() == 1

    // A job that leaves an unpopped capability frame must not poison the worker for later jobs.
    assert pool.submit(|| {
        grace_cap_env_push(__mem.ptr_of("leaked-only"))
    })
    pool.wait()
    let after_leak = AtomicI64.new(-1)
    assert pool.submit(|| {
        after_leak.store(grace_cap_env_check(__mem.ptr_of("other")))
    })
    pool.wait()
    assert after_leak.load() == 1

    // Rejected try_submit inside an active capability scope must free its snapshot cleanly.
    let hold_start = Semaphore.new(0)
    let hold_done = Semaphore.new(0)
    var small = ThreadPool.with_capacity(1, 1)
    assert small.size() == 1
    assert small.submit(|| {
        hold_start.release()
        hold_done.acquire()
    })
    hold_start.acquire()
    with net.allow_hosts(["127.0.0.1"]) {
        assert small.try_submit(|| {})
        assert !small.try_submit(|| {})
    }
    hold_done.release()
    small.shutdown()
    pool.shutdown()

    // End-to-end subprocess check: real DNS lookup inside a ThreadPool job submitted
    // under `with net.allow_hosts(["127.0.0.1"])` traps with `capability_denied`.
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_w4_pool_cap_", str.from_i64(sys.pid())))
    let _ = fs.mkdir_all(dir)
    defer { let _ = fs.remove_all(dir) }
    let p_pool_deny = fs.path_join(dir, "pool_net_deny.grace")
    let _ = fs.write_text(p_pool_deny,
        "use std.thread.{ThreadPool}\n" +
        "use std.rt_net_http.{net_dns_resolve_v4}\n" +
        "fn main() with Net {\n" +
        "    var pool = ThreadPool.new(1)\n" +
        "    with net.allow_hosts([\"127.0.0.1\"]) {\n" +
        "        assert pool.submit(|| {\n" +
        "            let _ = net_dns_resolve_v4(\"example.com\")\n" +
        "            println(\"SHOULD_DENY\")\n" +
        "        })\n" +
        "        pool.wait()\n" +
        "    }\n" +
        "    pool.shutdown()\n" +
        "}\n")
    assert_capability_denied(run_grace2("run", p_pool_deny))
}
