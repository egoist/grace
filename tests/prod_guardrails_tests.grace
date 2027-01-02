// tests/prod_guardrails_tests.grace — production guardrails aligned with
// Grace's "Zero Silent Danger" law: strict manifest AST, explicit arith/hash
// policies, and `grace audit --strict-prod`.

use std.fs
use std.str
use std.sys

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

struct CmdRes {
    code: i64,
    out: str,
    err: str,
}

fn run_cmd(gbin: str, cwd: str, cache: str, args: StrVec) -> CmdRes with fs.Read + fs.Write {
    let old_cwd = sys.cwd()
    let had_cache = sys.has_env("GRACE_CACHE_DIR")
    let old_cache = sys.env("GRACE_CACHE_DIR")
    let _ = sys.chdir(cwd)
    let _ = sys.set_env("GRACE_CACHE_DIR", cache)
    var argv = StrVec.new()
    argv.push(gbin)
    var i: i64 = 0
    while i < args.len() {
        argv.push(args.get(i))
        i += 1
    }
    let rc = sys.exec_capture(argv)
    let out = sys.last_stdout()
    let err = sys.last_stderr()
    let _ = sys.chdir(old_cwd)
    if had_cache { let _ = sys.set_env("GRACE_CACHE_DIR", old_cache) }
    else { let _ = sys.unset_env("GRACE_CACHE_DIR") }
    CmdRes { code: rc, out: out, err: err }
}

fn mk_args(a: str, b: str) -> StrVec {
    var v = StrVec.new()
    v.push(a)
    if str.len(b) > 0 { v.push(b) }
    v
}

fn setup_app(dir: str, manifest: str, src: str) with fs.Write {
    let _ = fs.mkdir_all(fs.path_join(dir, "src"))
    let _ = fs.mkdir_all(fs.path_join(dir, "cache"))
    let _ = fs.write_text(fs.path_join(dir, "package.grace"), manifest)
    let _ = fs.write_text(fs.path_join(dir, "src/main.grace"), src)
}

test "malformed manifest fails closed instead of silently granting full authority" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_prod_badmanifest_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    setup_app(dir,
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    unknown_ambient_field: true\n}\n",
        "fn main() -> i64 { 0 }\n")

    let r = run_cmd(gbin, dir, cache, mk_args("check", "src/main.grace"))
    assert r.code != 0, r.err
    assert str.contains(r.err, "manifest_parse"), r.err
}

test "manifest arith: .Trap enables checked integer overflow" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_prod_arith_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    let src = "fn main() -> i64 {\n    var x: i64 = 9223372036854775807\n    x += 1\n    0\n}\n"
    setup_app(dir,
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    arith: .Trap\n}\n",
        src)
    let r_trap = run_cmd(gbin, dir, cache, mk_args("run", "src/main.grace"))
    assert r_trap.code != 0, r_trap.err
    assert str.contains(r_trap.err, "overflow"), r_trap.err
    assert str.contains(r_trap.err, "src/main.grace:"), r_trap.err

    let _ = fs.write_text(fs.path_join(dir, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    arith: .Wrap\n}\n")
    let r_wrap = run_cmd(gbin, dir, cache, mk_args("run", "src/main.grace"))
    assert r_wrap.code == 0, r_wrap.err
}

test "manifest hash: .Secure rejects unkeyed HashMap constructors" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_prod_hash_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    let manifest = "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    hash: .Secure\n}\n"
    setup_app(dir, manifest,
        "use std.collections.HashMap\nfn main() -> i64 { let _ = HashMap.new(); 0 }\n")
    let r_bad = run_cmd(gbin, dir, cache, mk_args("check", "src/main.grace"))
    assert r_bad.code != 0, r_bad.err
    assert str.contains(r_bad.err, "insecure_hash_default"), r_bad.err

    let _ = fs.write_text(fs.path_join(dir, "src/main.grace"),
        "use std.collections.SecureMap\nfn main() -> i64 { let _ = SecureMap.new(); 0 }\n")
    let r_ok = run_cmd(gbin, dir, cache, mk_args("check", "src/main.grace"))
    assert r_ok.code == 0, r_ok.err
}

test "grace audit --strict-prod enforces explicit production guardrails" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_prod_audit_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    let good = "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    revocation: .OCSPStaplingCRL\n    deps: {}\n}\n"
    setup_app(dir, good, "fn main() -> i64 { 0 }\n")

    var audit_args = StrVec.new()
    audit_args.push("audit")
    audit_args.push("src/main.grace")
    audit_args.push("--strict-prod")
    let r_ok = run_cmd(gbin, dir, cache, audit_args)
    assert r_ok.code == 0, str.concat(r_ok.err, r_ok.out)
    assert str.contains(r_ok.out, "arith: .Trap"), r_ok.out
    assert str.contains(r_ok.out, "hash: .Secure"), r_ok.out
    assert str.contains(r_ok.out, "revocation: .OCSPStaplingCRL"), r_ok.out
    assert str.contains(r_ok.err, "hint[revocation_policy]"), r_ok.err

    let _ = fs.write_text(fs.path_join(dir, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n}\n")
    let r_bad = run_cmd(gbin, dir, cache, audit_args)
    assert r_bad.code != 0, r_bad.out
    assert str.contains(r_bad.err, "strict_prod"), r_bad.err
}

test "legacy lowercase package manifest parses and malformed manifests fail closed in run/build" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_prod_legacy_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    setup_app(dir,
        "package {\n    name: \"legacy\"\n    version: \"0.1.0\"\n    libs: [\"libm.so.6\"],\n}\n",
        "fn main() -> i64 { 42 }\n")
    let r_ok = run_cmd(gbin, dir, cache, mk_args("check", "src/main.grace"))
    assert r_ok.code == 0, str.concat(r_ok.err, r_ok.out)
    assert !str.contains(r_ok.err, "manifest_parse"), r_ok.err

    let _ = fs.write_text(fs.path_join(dir, "package.grace"),
        "package {\n    name: \"legacy\"\n    unknown_field: 1\n}\n")
    let r_run = run_cmd(gbin, dir, cache, mk_args("run", "src/main.grace"))
    assert r_run.code != 0, r_run.out
    assert str.contains(r_run.err, "manifest_parse"), r_run.err
    let r_build = run_cmd(gbin, dir, cache, mk_args("build", "src/main.grace"))
    assert r_build.code != 0, r_build.out
    assert str.contains(r_build.err, "manifest_parse"), r_build.err
}

test "malformed manifests fail closed across test, lint, audit, and pkg without deleting grace.lock" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_prod_failclosed_all_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    setup_app(dir,
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    arith: .Trapp\n}\n",
        "fn main() -> i64 { 0 }\ntest \"t\" { assert 1 == 1 }\n")
    let lock_path = fs.path_join(dir, "grace.lock")
    let lock_body = "# sentinel lockfile\n"
    let _ = fs.write_text(lock_path, lock_body)

    let r_test = run_cmd(gbin, dir, cache, mk_args("test", "src/main.grace"))
    assert r_test.code != 0, r_test.out
    assert str.contains(r_test.err, "manifest_parse"), r_test.err

    let r_lint = run_cmd(gbin, dir, cache, mk_args("lint", "src/main.grace"))
    assert r_lint.code != 0, r_lint.out
    assert str.contains(r_lint.err, "manifest_parse"), r_lint.err

    let r_aud = run_cmd(gbin, dir, cache, mk_args("audit", "src/main.grace"))
    assert r_aud.code != 0, r_aud.out
    assert str.contains(r_aud.err, "manifest_parse"), r_aud.err

    var aud_ffi = StrVec.new()
    aud_ffi.push("audit")
    aud_ffi.push("src/main.grace")
    aud_ffi.push("--strict-ffi")
    let r_aud_ffi = run_cmd(gbin, dir, cache, aud_ffi)
    assert r_aud_ffi.code != 0, r_aud_ffi.out
    assert str.contains(r_aud_ffi.err, "manifest_parse"), r_aud_ffi.err

    let r_inst = run_cmd(gbin, dir, cache, mk_args("pkg", "install"))
    assert r_inst.code != 0, r_inst.out
    assert str.contains(r_inst.err, "manifest_parse"), r_inst.err
    // Must NEVER delete grace.lock when package.grace fails to parse!
    assert fs.is_file(lock_path), "grace.lock was deleted on manifest_parse failure"
    assert str.eq(fs.read_text(lock_path), lock_body), "grace.lock was modified on manifest_parse failure"

    let r_lock = run_cmd(gbin, dir, cache, mk_args("pkg", "lock"))
    assert r_lock.code != 0, r_lock.out
    assert str.contains(r_lock.err, "manifest_parse"), r_lock.err
    assert str.eq(fs.read_text(lock_path), lock_body), "grace.lock was overwritten by pkg lock"

    let r_list = run_cmd(gbin, dir, cache, mk_args("pkg", "list"))
    assert r_list.code != 0, r_list.out
    assert str.contains(r_list.err, "manifest_parse"), r_list.err

    var why_args = StrVec.new()
    why_args.push("pkg")
    why_args.push("why")
    why_args.push("std")
    let r_why = run_cmd(gbin, dir, cache, why_args)
    assert r_why.code != 0, r_why.out
    assert str.contains(r_why.err, "manifest_parse"), r_why.err

    // A malformed dependency manifest must NOT be clobbered by a valid root manifest!
    let dep = fs.path_join(dir, "baddep")
    let _ = fs.mkdir_all(fs.path_join(dep, "src"))
    let _ = fs.write_text(fs.path_join(dep, "package.grace"),
        "Package {\n    name: \"baddep\"\n    bogus_dep_field: 1\n}\n")
    let _ = fs.write_text(fs.path_join(dep, "src/lib.grace"), "pub fn ping() -> i64 { 1 }\n")
    let _ = fs.write_text(fs.path_join(dir, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    deps: {\n        \"baddep\": Dep { path: \"./baddep\", caps: [], ffi: .Deny }\n    }\n}\n")
    let _ = fs.write_text(fs.path_join(dir, "src/main.grace"), "use baddep\nfn main() -> i64 { baddep.ping() }\n")
    let r_dep_chk = run_cmd(gbin, dir, cache, mk_args("check", "src/main.grace"))
    assert r_dep_chk.code != 0, r_dep_chk.out
    assert str.contains(r_dep_chk.err, "manifest_parse"), r_dep_chk.err
    let r_dep_run = run_cmd(gbin, dir, cache, mk_args("run", "src/main.grace"))
    assert r_dep_run.code != 0, r_dep_run.out
    assert str.contains(r_dep_run.err, "manifest_parse"), r_dep_run.err
    let r_dep_aud = run_cmd(gbin, dir, cache, mk_args("audit", "src/main.grace"))
    assert r_dep_aud.code != 0, r_dep_aud.out
    assert str.contains(r_dep_aud.err, "manifest_parse"), r_dep_aud.err
}

test "strict manifest schema rejects trailing garbage, enum typos, anonymous roots, conflicting aliases, and NUL escapes" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_prod_schema_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    setup_app(dir, "Package { name: \"app\" }\n", "fn main() -> i64 { 0 }\n")

    var bad_manifests = StrVec.new()
    // Trailing garbage after semicolon
    bad_manifests.push("Package { name: \"app\" }; trailing_garbage\n")
    // Enum typos
    bad_manifests.push("Package { name: \"app\", arith: .Trapp }\n")
    bad_manifests.push("Package { name: \"app\", hash: .Secuer }\n")
    bad_manifests.push("Package { name: \"app\", ffi: .Bogus }\n")
    bad_manifests.push("Package { name: \"app\", ffi: .TrustedNative }\n")
    // Invalid revocation enum variants fail closed with error[manifest_parse]
    bad_manifests.push("Package { name: \"app\", revocation: .OCSP }\n")
    bad_manifests.push("Package { name: \"app\", revocation: .CRL }\n")
    bad_manifests.push("Package { name: \"app\", revocation: .NoneCRL }\n")
    bad_manifests.push("Package { name: \"app\", revocation: \"None\" }\n")
    bad_manifests.push("Package { name: \"app\", revocation: 1 }\n")
    // Anonymous root and wrong root type
    bad_manifests.push("{ name: \"app\" }\n")
    bad_manifests.push("Dep { path: \"../x\" }\n")
    bad_manifests.push("Workspace { name: \"ws\", members: [] }\n")
    // Anonymous dep value (must be Dep { ... })
    bad_manifests.push("Package { name: \"app\", deps: { \"x\": { path: \"../x\" } } }\n")
    // Conflicting aliases
    bad_manifests.push("Package { name: \"app\", caps: [], capabilities: [] }\n")
    bad_manifests.push("Package { name: \"app\", entry: \"src/main.grace\", main: \"src/main.grace\" }\n")
    // Embedded NUL escapes
    bad_manifests.push("Package { name: \"app\\0evil\" }\n")
    bad_manifests.push("Package { name: \"app\\x00evil\" }\n")
    // Missing `{` after `package "foo"`
    bad_manifests.push("package \"foo\"\n")

    var i: i64 = 0
    while i < bad_manifests.len() {
        let m = bad_manifests.get(i)
        let _ = fs.write_text(fs.path_join(dir, "package.grace"), m)
        let r = run_cmd(gbin, dir, cache, mk_args("check", "src/main.grace"))
        assert r.code != 0, str.concat("expected rejection for manifest: ", m)
        assert str.contains(r.err, "manifest_parse"), str.concat("missing manifest_parse for: ", m)
        i += 1
    }

    // Unterminated block comment reports its start line (line 2), not EOF line (line 5)
    let _ = fs.write_text(fs.path_join(dir, "package.grace"),
        "Package {\n/* unterminated\n    name: \"app\"\n}\n\n")
    let r_cmt = run_cmd(gbin, dir, cache, mk_args("check", "src/main.grace"))
    assert r_cmt.code != 0, r_cmt.out
    assert str.contains(r_cmt.err, ":2:"), r_cmt.err

    // `grace new --workspace` roundtrip with `shared_lock: true` and lowercase `workspace { ... }`
    let ws_dir = fs.path_join(dir, "myws")
    var ws_new = StrVec.new()
    ws_new.push("new")
    ws_new.push("--workspace")
    ws_new.push(ws_dir)
    let r_ws = run_cmd(gbin, dir, cache, ws_new)
    assert r_ws.code == 0, str.concat(r_ws.err, r_ws.out)
    let app_main = fs.path_join(ws_dir, "crates/app/src/main.grace")
    let r_ws_aud = run_cmd(gbin, ws_dir, cache, mk_args("audit", app_main))
    assert r_ws_aud.code == 0, str.concat(r_ws_aud.err, r_ws_aud.out)
    assert str.contains(r_ws_aud.out, "[WORKSPACE]"), r_ws_aud.out

    // Lowercase `workspace { ... }` with `shared_lock: true` also parses cleanly
    let _ = fs.write_text(fs.path_join(ws_dir, "workspace.grace"),
        "workspace {\n    name: \"myws\"\n    members: [\"crates/core\", \"crates/app\"]\n    shared_lock: true\n}\n")
    let r_ws_lc = run_cmd(gbin, ws_dir, cache, mk_args("audit", app_main))
    assert r_ws_lc.code == 0, str.concat(r_ws_lc.err, r_ws_lc.out)

    // `grace audit --strict-prod` allows built-in `std: Dep { source: .Std, caps: [] }` without `Dep.ffi`
    let _ = fs.write_text(fs.path_join(dir, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    deps: {\n        \"std\": Dep { source: .Std, caps: [] }\n    }\n}\n")
    var aud_prod = StrVec.new()
    aud_prod.push("audit")
    aud_prod.push("src/main.grace")
    aud_prod.push("--strict-prod")
    let r_std_prod = run_cmd(gbin, dir, cache, aud_prod)
    assert r_std_prod.code == 0, str.concat(r_std_prod.err, r_std_prod.out)
}

test "manifest arith: .Trap is honored in grace test" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_prod_arith_test_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    let src = "test \"overflows under arith Trap\" {\n    var x: i64 = 9223372036854775807\n    x += 1\n    assert x != 0\n}\n"
    setup_app(dir,
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    arith: .Trap\n}\n",
        src)
    let r_trap = run_cmd(gbin, dir, cache, mk_args("test", "src/main.grace"))
    assert r_trap.code != 0, r_trap.out
    assert str.contains(r_trap.err, "overflow"), r_trap.err

    let _ = fs.write_text(fs.path_join(dir, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    arith: .Wrap\n}\n")
    let r_wrap = run_cmd(gbin, dir, cache, mk_args("test", "src/main.grace"))
    assert r_wrap.code == 0, str.concat(r_wrap.err, r_wrap.out)
}

test "hash: .Secure catches generic, qualified, and aliased std containers, allows user structs, and is par_run safe" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_prod_hash_full_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    let manifest = "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    hash: .Secure\n}\n"
    setup_app(dir, manifest, "fn main() -> i64 { 0 }\n")

    var bad_cases = StrVec.new()
    bad_cases.push("use std.collections.{Map}\nfn main() -> i64 { let _ = Map[str, i64].new(); 0 }\n")
    bad_cases.push("use std.collections.{Map}\nfn main() -> i64 { let _m: Map[str, i64] = Map.new(); 0 }\n")
    bad_cases.push("use std.collections.{Set}\nfn main() -> i64 { let _ = Set[str].new(); 0 }\n")
    bad_cases.push("use std.collections.{IndexMap}\nfn main() -> i64 { let _ = IndexMap[str, i64].new(); 0 }\n")
    bad_cases.push("use std.collections.{IndexSet}\nfn main() -> i64 { let _ = IndexSet[str].new(); 0 }\n")
    bad_cases.push("use std.collections.{StrMap}\nfn main() -> i64 { let _ = StrMap.new(); 0 }\n")
    bad_cases.push("use std.collections.{Dict}\nfn main() -> i64 { let _ = Dict.new(); 0 }\n")
    bad_cases.push("use std.collections\nfn main() -> i64 { let _ = collections.HashMap.new(); 0 }\n")
    bad_cases.push("use std.collections.{HashMap as HM}\nfn main() -> i64 { let _ = HM.new(); 0 }\n")

    var i: i64 = 0
    while i < bad_cases.len() {
        let code = bad_cases.get(i)
        let _ = fs.write_text(fs.path_join(dir, "src/main.grace"), code)
        let r = run_cmd(gbin, dir, cache, mk_args("check", "src/main.grace"))
        assert r.code != 0, str.concat("expected insecure_hash_default for: ", code)
        assert str.contains(r.err, "insecure_hash_default"), str.concat("missing diagnostic for: ", code)
        assert !str.contains(r.err, "SecureSet"), r.err
        i += 1
    }

    // User-defined `struct Map` must NOT be falsely flagged under `hash: .Secure`!
    let user_map = "struct Map { v: i64 }\nimpl Map {\n    pub fn new() -> Map { Map { v: 7 } }\n}\nfn main() -> i64 { let m = Map.new(); m.v - 7 }\n"
    let _ = fs.write_text(fs.path_join(dir, "src/main.grace"), user_map)
    let r_user = run_cmd(gbin, dir, cache, mk_args("check", "src/main.grace"))
    assert r_user.code == 0, str.concat(r_user.err, r_user.out)

    // Large >200 KB module exercises parallel checker (`par_run`) under `hash: .Secure`
    // without data races or heap corruption.
    var big = StringBuilder.with_capacity(240000)
    big.push_str("use std.collections.{HashMap, SecureMap}\n")
    var fi: i64 = 0
    while fi < 900 {
        big.push_str("fn par_fn_")
        big.push_i64(fi)
        big.push_str("(x: i64) -> i64 {\n")
        big.push_str("    // padding comment to ensure total_wt well exceeds parallel par_run threshold\n")
        big.push_str("    // extra padding line 0123456789abcdef0123456789abcdef0123456789abcdef\n")
        if fi % 100 == 0 {
            big.push_str("    let _ = HashMap.new()\n")
        } else {
            big.push_str("    let _ = SecureMap.new()\n")
        }
        big.push_str("    x + ")
        big.push_i64(fi)
        big.push_str("\n}\n")
        fi += 1
    }
    big.push_str("fn main() -> i64 { par_fn_0(1) }\n")
    let big_src = big.finish()
    assert str.len(big_src) > 200000
    let _ = fs.write_text(fs.path_join(dir, "src/main.grace"), big_src)
    let r_par = run_cmd(gbin, dir, cache, mk_args("check", "src/main.grace"))
    assert r_par.code != 0, r_par.out
    assert str.contains(r_par.err, "insecure_hash_default"), r_par.err
}

test "manifest revocation policy: legal values, fail-closed enum validation, and strict-prod gap diagnostics" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_prod_revocation_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    let plain_src = "fn main() -> i64 { 0 }\n"
    let tls_src = "use std.tls\nfn main() -> i64 { let _ = tls.TlsConfig.default(); 0 }\n"
    let base = "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n"

    var audit_args = StrVec.new()
    audit_args.push("audit")
    audit_args.push("src/main.grace")
    audit_args.push("--strict-prod")

    // For programs using std.tls/std.http, BOTH omitted `revocation:` and explicit `.None`
    // fail closed under `--strict-prod` (omitting never bypasses the guardrail).
    setup_app(dir, base + "revocation: .None\n}\n", tls_src)
    let r_tls_none = run_cmd(gbin, dir, cache, audit_args)
    assert r_tls_none.code != 0, r_tls_none.out
    assert str.contains(r_tls_none.out, "revocation: .None"), r_tls_none.out
    assert str.contains(r_tls_none.err, "error[strict_prod]:"), r_tls_none.err
    assert str.contains(r_tls_none.err, "revocation: .OCSPStapling | .OCSPStaplingCRL"), r_tls_none.err
    assert str.contains(r_tls_none.err, "hint[revocation_policy]"), r_tls_none.err

    let _ = fs.write_text(fs.path_join(dir, "package.grace"), base + "}\n")
    let r_tls_omit = run_cmd(gbin, dir, cache, audit_args)
    assert r_tls_omit.code != 0, r_tls_omit.out
    assert str.contains(r_tls_omit.out, "revocation: .None"), r_tls_omit.out
    assert str.contains(r_tls_omit.err, "error[strict_prod]:"), r_tls_omit.err
    assert str.contains(r_tls_omit.err, "revocation: .OCSPStapling | .OCSPStaplingCRL"), r_tls_omit.err

    // Default `.None` costs nothing in normal check/run (no audit gate)
    let r_chk = run_cmd(gbin, dir, cache, mk_args("check", "src/main.grace"))
    assert r_chk.code == 0, str.concat(r_chk.err, r_chk.out)

    // Both opt-in policies satisfy strict-prod for TLS programs and are reported by audit
    let _ = fs.write_text(fs.path_join(dir, "package.grace"), base + "revocation: .OCSPStapling\n}\n")
    let r_stapling = run_cmd(gbin, dir, cache, audit_args)
    assert r_stapling.code == 0, str.concat(r_stapling.err, r_stapling.out)
    assert str.contains(r_stapling.out, "revocation: .OCSPStapling"), r_stapling.out
    assert str.contains(r_stapling.err, "hint[revocation_policy]"), r_stapling.err

    let _ = fs.write_text(fs.path_join(dir, "package.grace"), base + "revocation: .OCSPStaplingCRL\n}\n")
    let r_crl = run_cmd(gbin, dir, cache, audit_args)
    assert r_crl.code == 0, str.concat(r_crl.err, r_crl.out)
    assert str.contains(r_crl.out, "revocation: .OCSPStaplingCRL"), r_crl.out
    assert str.contains(r_crl.err, "with_crl_der"), r_crl.err

    // For non-TLS programs, omitted and explicit `.None` behave consistently (zero cost, non-fatal hint)
    let _ = fs.write_text(fs.path_join(dir, "src/main.grace"), plain_src)
    let _ = fs.write_text(fs.path_join(dir, "package.grace"), base + "}\n")
    let r_plain_omit = run_cmd(gbin, dir, cache, audit_args)
    assert r_plain_omit.code == 0, str.concat(r_plain_omit.err, r_plain_omit.out)
    assert str.contains(r_plain_omit.out, "revocation: .None"), r_plain_omit.out
    assert str.contains(r_plain_omit.err, "hint[revocation_policy]"), r_plain_omit.err

    let _ = fs.write_text(fs.path_join(dir, "package.grace"), base + "revocation: .None\n}\n")
    let r_plain_none = run_cmd(gbin, dir, cache, audit_args)
    assert r_plain_none.code == 0, str.concat(r_plain_none.err, r_plain_none.out)
    assert str.contains(r_plain_none.out, "revocation: .None"), r_plain_none.out
    assert str.contains(r_plain_none.err, "hint[revocation_policy]"), r_plain_none.err

    // Illegal revocation enum values fail closed on every command
    let bad = base + "revocation: .CRLActive\n}\n"
    let _ = fs.write_text(fs.path_join(dir, "package.grace"), bad)
    let r_bad = run_cmd(gbin, dir, cache, mk_args("check", "src/main.grace"))
    assert r_bad.code != 0, r_bad.out
    assert str.contains(r_bad.err, "manifest_parse"), r_bad.err
    assert str.contains(r_bad.err, "revocation"), r_bad.err
    let r_bad_aud = run_cmd(gbin, dir, cache, mk_args("audit", "src/main.grace"))
    assert r_bad_aud.code != 0 && str.contains(r_bad_aud.err, "manifest_parse"), r_bad_aud.err
}
