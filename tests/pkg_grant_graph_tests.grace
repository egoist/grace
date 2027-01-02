// tests/pkg_grant_graph_tests.grace — cross-checks root `Grant { via: [...] }`
// declarations against the real `use` import graph of root and dependency
// sources (fail-closed `error[grant_graph_mismatch]`), orthogonal to per-hop
// `grace.lock` attestation.

use std.fs
use std.str
use std.sys
use std.crypto
use compiler.pkg.{pkg_ast_grant_graph_gaps, pkg_ast_grant_graph_gaps_ex, pkg_ast_load}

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

fn pkg_args(sub: str, strict: bool) -> StrVec {
    var a = StrVec.new()
    a.push("pkg")
    a.push(sub)
    if strict { a.push("--grant-graph") }
    a
}

fn audit_args() -> StrVec {
    var a = StrVec.new()
    a.push("audit")
    a.push("src/main.grace")
    a.push("--strict-prod")
    a
}

fn gap_count(app: str) -> i64 with fs.Read {
    pkg_ast_grant_graph_gaps(pkg_ast_load(app), app).len()
}

fn setup_chain(
    base: str, root_use: str, foreign_use: str, via: str
) with fs.Write {
    let app = fs.path_join(base, "app")
    let foreign = fs.path_join(base, "foreign")
    let trans = fs.path_join(base, "trans")
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.mkdir_all(fs.path_join(foreign, "src"))
    let _ = fs.mkdir_all(fs.path_join(trans, "src"))
    let _ = fs.mkdir_all(fs.path_join(base, "cache"))
    var grants = ""
    if str.len(via) > 0 {
        grants = "    grants: [Grant { via: [" + via + "], caps: [.FsRead], ffi: .Deny }]\n"
    }
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny } }\n" +
        grants + "}\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"),
        root_use + "fn main() -> i64 { 0 }\n")
    let _ = fs.write_text(fs.path_join(foreign, "package.grace"),
        "Package {\n    name: \"foreign\"\n    version: \"0.1.0\"\n" +
        "    deps: { \"trans\": Dep { path: \"../trans\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(fs.path_join(foreign, "src/lib.grace"),
        foreign_use + "pub fn a() -> i64 { 1 }\n")
    let _ = fs.write_text(fs.path_join(trans, "package.grace"),
        "Package { name: \"trans\"\n    version: \"0.1.0\"\n    deps: {} }\n")
    let _ = fs.write_text(fs.path_join(trans, "src/lib.grace"),
        "pub fn b() -> i64 { 2 }\n")
}

test "Grant.via declared but never imported fails closed under strict graph check" {
    let base = fs.path_join(sys.temp_dir(), "grace_graph_unused_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()
    setup_chain(base, "use foreign\n", "use trans\n", "\"foreign/trans\"")
    assert gap_count(app) == 0

    let r_lock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    let r_ok = run_cmd(gbin, app, cache, pkg_args("verify", true))
    assert r_ok.code == 0, str.concat(r_ok.err, r_ok.out)

    // Root declares `foreign` but never imports it: unused root hop.
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"), "fn main() -> i64 { 0 }\n")
    assert gap_count(app) == 1
    let r_strict = run_cmd(gbin, app, cache, pkg_args("verify", true))
    assert r_strict.code != 0, r_strict.out
    assert str.contains(r_strict.err, "error[grant_graph_mismatch]"), r_strict.err
    assert str.contains(r_strict.err, "hint[grant_graph_mismatch]"), r_strict.err
    assert str.contains(r_strict.err, "never imported"), r_strict.err
    assert str.contains(r_strict.err, "foreign"), r_strict.err
    assert str.contains(r_strict.err, "use foreign"), r_strict.err
    let r_lockstrict = run_cmd(gbin, app, cache, pkg_args("lock", true))
    assert r_lockstrict.code != 0, r_lockstrict.out
    assert str.contains(r_lockstrict.err, "error[grant_graph_mismatch]"), r_lockstrict.err
    assert str.contains(r_lockstrict.err, "hint[grant_graph_mismatch]"), r_lockstrict.err
    let r_strict_audit = run_cmd(gbin, app, cache, audit_args())
    assert r_strict_audit.code != 0, r_strict_audit.out
    assert str.contains(r_strict_audit.err, "error[grant_graph_mismatch]"), r_strict_audit.err
    assert str.contains(r_strict_audit.err, "never imported"), r_strict_audit.err
    // Coverage-only default verify still passes: no ungranted actual imports.
    assert run_cmd(gbin, app, cache, pkg_args("verify", false)).code == 0

    // Root imports `foreign`, but `foreign` never imports `trans`: unused deeper hop.
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"), "use foreign\nfn main() -> i64 { 0 }\n")
    let _ = fs.write_text(fs.path_join(base, "foreign/src/lib.grace"), "pub fn a() -> i64 { 1 }\n")
    assert gap_count(app) == 1
    let r_relock1 = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_relock1.code == 0, str.concat(r_relock1.err, r_relock1.out)
    let r_deep = run_cmd(gbin, app, cache, pkg_args("verify", true))
    assert r_deep.code != 0, r_deep.out
    assert str.contains(r_deep.err, "error[grant_graph_mismatch]"), r_deep.err
    assert str.contains(r_deep.err, "foreign/trans"), r_deep.err
    assert str.contains(r_deep.err, "never imported"), r_deep.err
    assert str.contains(r_deep.err, "use trans"), r_deep.err

    // Re-adding `use trans` restores the valid topology.
    let _ = fs.write_text(fs.path_join(base, "foreign/src/lib.grace"),
        "use trans\npub fn a() -> i64 { 1 }\n")
    let r_relock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_relock.code == 0, str.concat(r_relock.err, r_relock.out)
    assert gap_count(app) == 0
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0
}

test "actual transitive import without Grant.via fails closed in pkg verify and pkg lock" {
    let base = fs.path_join(sys.temp_dir(), "grace_graph_uncovered_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()
    setup_chain(base, "use foreign\n", "use trans\n", "\"foreign/trans\"")
    assert gap_count(app) == 0
    let r_lock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0

    // Remove the grant while the real `use trans` edge stays: uncovered import.
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny } }\n}\n")
    assert gap_count(app) == 1
    let r_verify = run_cmd(gbin, app, cache, pkg_args("verify", false))
    assert r_verify.code != 0, r_verify.out
    assert str.contains(r_verify.err, "error[grant_graph_mismatch]"), r_verify.err
    assert str.contains(r_verify.err, "hint[grant_graph_mismatch]"), r_verify.err
    assert str.contains(r_verify.err, "actual import of transitive dependency `foreign/trans`"), r_verify.err
    assert str.contains(r_verify.err, "no matching Grant.via"), r_verify.err
    assert str.contains(r_verify.err, "foreign/src/lib.grace` has no matching Grant.via"), r_verify.err
    assert !str.contains(r_verify.err, "`) has no matching Grant.via"), r_verify.err
    let r_lockstrict = run_cmd(gbin, app, cache, pkg_args("verify", true))
    assert r_lockstrict.code != 0, r_lockstrict.out
    assert str.contains(r_lockstrict.err, "error[grant_graph_mismatch]"), r_lockstrict.err
    let r_lockfail = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_lockfail.code != 0, r_lockfail.out
    assert str.contains(r_lockfail.err, "error[grant_graph_mismatch]"), r_lockfail.err

    // Adding the exact-chain grant back repairs the graph.
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny } }\n" +
        "    grants: [Grant { via: [\"foreign\", \"trans\"], caps: [.FsRead], ffi: .Deny }]\n}\n")
    assert gap_count(app) == 0
    let r_relock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_relock.code == 0, str.concat(r_relock.err, r_relock.out)
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0
}

test "comments, strings, std and local submodules never create bogus import edges" {
    let base = fs.path_join(sys.temp_dir(), "grace_graph_fp_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()
    let dl = "$"
    setup_chain(base,
        "// use foreign\n/* outer /* use trans */ still comment */\nuse std.str\n" +
        "let doc = \"use foreign " + dl + "{\"{\"}\"\n" +
        "let esc = \"" + dl + dl + " { use foreign } \\" + dl + "{ use foreign }\"\n" +
        "let bstr = b\"use foreign " + dl + "{\"\n" +
        "let cstr = c\"use foreign " + dl + "{\"\n" +
        "let rstr = re\"use foreign " + dl + "{\"\n" +
        "let raw1 = r#\"\" use foreign \"#\"\n" +
        "let blk = \"\"\"\nuse foreign\n\"\"\"\n" +
        "use foreign.{a}\n",
        "use std.str\nuse helper\nuse trans.*\n",
        "\"foreign/trans\"")
    let _ = fs.write_text(fs.path_join(base, "foreign/src/helper.grace"),
        "pub fn h() -> i64 { 9 }\n")
    assert gap_count(app) == 0
    let r_lock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0

    // A comment-only `use foreign` is NOT an import: unused grant must fail.
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"),
        "// use foreign\n/*\nuse foreign\n*/\nlet s = \"use foreign\"\nfn main() -> i64 { 0 }\n")
    assert gap_count(app) == 1
    let r_comment = run_cmd(gbin, app, cache, pkg_args("verify", true))
    assert r_comment.code != 0, r_comment.out
    assert str.contains(r_comment.err, "error[grant_graph_mismatch]"), r_comment.err
    assert str.contains(r_comment.err, "never imported"), r_comment.err
}

test "per-hop lock attestation and import graph checks are orthogonal" {
    let base = fs.path_join(sys.temp_dir(), "grace_graph_lock_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()
    setup_chain(base, "use foreign\n", "use trans\n", "\"foreign/trans\"")
    let r_lock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0
    assert run_cmd(gbin, app, cache, audit_args()).code == 0

    // Drift a transitive source: graph stays valid, lock attestation fails closed.
    let _ = fs.write_text(fs.path_join(base, "trans/src/lib.grace"), "pub fn b() -> i64 { 22 }\n")
    assert gap_count(app) == 0
    let r_audit = run_cmd(gbin, app, cache, audit_args())
    assert r_audit.code != 0, r_audit.out
    assert str.contains(r_audit.err, "error[grant_lock_attestation]"), r_audit.err
    assert str.contains(r_audit.err, "content digest differs"), r_audit.err
    let r_verify = run_cmd(gbin, app, cache, pkg_args("verify", false))
    assert r_verify.code != 0, r_verify.out
    assert str.contains(r_verify.err, "lockfile integrity mismatch"), r_verify.err

    let r_relock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_relock.code == 0, str.concat(r_relock.err, r_relock.out)
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0
    assert run_cmd(gbin, app, cache, audit_args()).code == 0
}

test "simple projects with no grants or only direct imports have zero gaps" {
    let base = fs.path_join(sys.temp_dir(), "grace_graph_simple_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let dep = fs.path_join(base, "dep")
    let cache = fs.path_join(base, "cache")
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.mkdir_all(fs.path_join(dep, "src"))
    let _ = fs.mkdir_all(cache)
    let _ = fs.write_text(fs.path_join(dep, "package.grace"),
        "Package { name: \"dep\"\n    version: \"0.1.0\"\n    deps: {} }\n")
    let _ = fs.write_text(fs.path_join(dep, "src/lib.grace"), "pub fn x() -> i64 { 7 }\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"),
        "use std.str\n// use dep\nlet s = \"use dep\"\nfn main() -> i64 { 0 }\n")
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    deps: {}\n}\n")
    assert gap_count(app) == 0
    let gbin = grace_bin()
    let r_lock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0

    // A direct import governed by Dep.caps needs no Grant.via.
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"), "use dep\nfn main() -> i64 { dep.x() }\n")
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"dep\": Dep { path: \"../dep\", caps: [], ffi: .Deny } }\n}\n")
    assert gap_count(app) == 0
    let r_lock2 = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_lock2.code == 0, str.concat(r_lock2.err, r_lock2.out)
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0
}

test "raw string, braced interpolation, and reuse/cause/pause word boundaries are lexed accurately" {
    let base = fs.path_join(sys.temp_dir(), "grace_graph_lex_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()
    let dl = "$"

    // 1. Raw string `r"\"` followed by ungranted `use trans` must NOT swallow `use trans`!
    setup_chain(base, "use foreign\n", "const S: str = r\"\\\"\nuse trans\npub fn a() -> i64 { 1 }\n", "")
    let g1 = pkg_ast_grant_graph_gaps(pkg_ast_load(app), app)
    assert g1.len() == 1, "raw string r\"\\\" must not hide subsequent `use trans`"
    assert str.contains(g1.get(0), "foreign/trans"), g1.get(0)

    // 2. Interpolated string `${"{"}` followed by ungranted `use trans` must NOT swallow `use trans`!
    let _ = fs.write_text(fs.path_join(base, "foreign/src/lib.grace"),
        "const S: str = \"" + dl + "{\"{\"}\"\nuse trans\npub fn a() -> i64 { 1 }\n")
    let g2 = pkg_ast_grant_graph_gaps(pkg_ast_load(app), app)
    assert g2.len() == 1, "braced interpolation must not desync scanner and hide `use trans`"
    assert str.contains(g2.get(0), "foreign/trans"), g2.get(0)

    // 3. Words ending in `use` (`reuse`, `cause`, `pause`) must NEVER fabricate `use trans` edges!
    setup_chain(base, "use foreign\n",
        "fn reuse(trans: i64) -> i64 { trans }\nfn cause(trans: i64) -> i64 { trans }\nfn pause(trans: i64) -> i64 { trans }\npub fn a() -> i64 { 1 }\n",
        "\"foreign/trans\"")
    let g3 = pkg_ast_grant_graph_gaps(pkg_ast_load(app), app)
    assert g3.len() == 1, "reuse/cause/pause must not satisfy Grant.via foreign/trans"
    assert str.contains(g3.get(0), "never imported"), g3.get(0)

    // And without a grant, `reuse trans` must NOT fabricate an uncovered transitive import!
    setup_chain(base, "use foreign\n",
        "fn reuse(trans: i64) -> i64 { trans }\npub fn a() -> i64 { 1 }\n",
        "")
    assert gap_count(app) == 0
    let r_lock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0
}

test "non-src extra/sneaky.grace is caught and root entry cmd/main.grace is discovered" {
    let base = fs.path_join(sys.temp_dir(), "grace_graph_dirs_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let foreign = fs.path_join(base, "foreign")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()

    // 1. Ungranted `use trans` hidden in `foreign/extra/sneaky.grace` (outside `src/`) must fail closed!
    setup_chain(base, "use foreign\n", "pub fn a() -> i64 { 1 }\n", "")
    let _ = fs.mkdir_all(fs.path_join(foreign, "extra"))
    let _ = fs.write_text(fs.path_join(foreign, "extra/sneaky.grace"), "use trans\npub fn s() -> i64 { 9 }\n")
    let g_sneak = pkg_ast_grant_graph_gaps(pkg_ast_load(app), app)
    assert g_sneak.len() == 1, "foreign/extra/sneaky.grace must not bypass Grant.via check"
    assert str.contains(g_sneak.get(0), "foreign/extra/sneaky.grace` has no matching Grant.via"), g_sneak.get(0)

    // 2. Root `entry: "cmd/main.grace"` (outside `src/`) must be scanned so valid Grant.via passes!
    let _ = fs.remove_all(fs.path_join(app, "src"))
    let _ = fs.mkdir_all(fs.path_join(app, "cmd"))
    let _ = fs.write_text(fs.path_join(app, "cmd/main.grace"), "use foreign\nfn main() -> i64 { 0 }\n")
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"cmd/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny } }\n" +
        "    grants: [Grant { via: [\"foreign\", \"trans\"], caps: [.FsRead], ffi: .Deny }]\n}\n")
    assert gap_count(app) == 0
    let r_lock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0
}

test "dependency cycle a <-> b terminates cleanly and missing parent hop fails closed without root fallback" {
    let base = fs.path_join(sys.temp_dir(), "grace_graph_cycle_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let pkg_a = fs.path_join(base, "a")
    let pkg_b = fs.path_join(base, "b")
    let shared = fs.path_join(base, "shared")
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.mkdir_all(fs.path_join(pkg_a, "src"))
    let _ = fs.mkdir_all(fs.path_join(pkg_b, "src"))
    let _ = fs.mkdir_all(fs.path_join(shared, "src"))

    // 1. Cycle `a <-> b`: must NOT generate infinite `a/b/a/b/...` chains!
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"a\": Dep { path: \"../a\", caps: [], ffi: .Deny } }\n" +
        "    grants: [Grant { via: [\"a\", \"b\"], caps: [], ffi: .Deny }]\n}\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"), "use a\nfn main() -> i64 { 0 }\n")
    let _ = fs.write_text(fs.path_join(pkg_a, "package.grace"),
        "Package {\n    name: \"a\"\n    version: \"0.1.0\"\n" +
        "    deps: { \"b\": Dep { path: \"../b\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(fs.path_join(pkg_a, "src/lib.grace"), "use b\npub fn fa() -> i64 { 1 }\n")
    let _ = fs.write_text(fs.path_join(pkg_b, "package.grace"),
        "Package {\n    name: \"b\"\n    version: \"0.1.0\"\n" +
        "    deps: { \"a\": Dep { path: \"../a\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(fs.path_join(pkg_b, "src/lib.grace"), "pub fn fb() -> i64 { 2 }\n")
    assert gap_count(app) == 0

    // Even if `b` also has `use a`, we get exactly 1 bounded gap (`a/b/a`), never infinite `a/b/a/b/...`!
    let _ = fs.write_text(fs.path_join(pkg_b, "src/lib.grace"), "use a\npub fn fb() -> i64 { 2 }\n")
    let g_cyc = pkg_ast_grant_graph_gaps(pkg_ast_load(app), app)
    assert g_cyc.len() == 1, "cycle must produce 1 bounded gap, got " + str.from_i64(g_cyc.len())
    assert str.contains(g_cyc.get(0), "`a/b/a`"), g_cyc.get(0)

    // 2. Missing parent hop `["missing", "shared"]` must NEVER fall back to root `shared` dep!
    let _ = fs.write_text(fs.path_join(shared, "package.grace"),
        "Package { name: \"shared\"\n    version: \"0.1.0\"\n    deps: {} }\n")
    let _ = fs.write_text(fs.path_join(shared, "src/lib.grace"), "pub fn sh() -> i64 { 3 }\n")
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: {\n        \"missing\": Dep { path: \"../does_not_exist\", caps: [], ffi: .Deny }\n" +
        "        \"shared\": Dep { path: \"../shared\", caps: [], ffi: .Deny }\n    }\n" +
        "    grants: [Grant { via: [\"missing\", \"shared\"], caps: [.FsRead], ffi: .Deny }]\n}\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"), "use missing\nuse shared\nfn main() -> i64 { 0 }\n")
    let g_miss = pkg_ast_grant_graph_gaps(pkg_ast_load(app), app)
    assert g_miss.len() >= 1, "missing parent hop must fail closed"
    assert str.contains(g_miss.get(0), "missing") && str.contains(g_miss.get(0), "not installed or readable"), g_miss.get(0)
    let g_miss_non_strict = pkg_ast_grant_graph_gaps_ex(pkg_ast_load(app), app, false)
    assert g_miss_non_strict.len() >= 1, "missing parent hop must also fail closed when strict_unused is false"
    assert str.contains(g_miss_non_strict.get(0), "not installed or readable"), g_miss_non_strict.get(0)
}

fn test_dir_digest(dir: str) -> str with fs.Read {
    let files = fs.walk_dir(dir)
    var base = str.replace_all(dir, "\\", "/")
    while str.len(base) > 1 && str.ends_with(base, "/") {
        base = str.slice(base, 0, str.len(base) - 1)
    }
    let prefix = if str.ends_with(base, "/") { base } else { str.concat(base, "/") }
    var rels = StrVec.with_capacity(files.len())
    var i: i64 = 0
    while i < files.len() {
        let f = files.get(i)
        if str.ends_with(f, ".grace") {
            let nf = str.replace_all(f, "\\", "/")
            let rel = if str.starts_with(nf, prefix) {
                str.slice(nf, str.len(prefix), str.len(nf))
            } else {
                nf
            }
            rels.push(rel)
        }
        i += 1
    }
    rels.sort()
    var sb = StringBuilder.with_capacity(256)
    i = 0
    while i < rels.len() {
        let rel = rels.get(i)
        sb.push_str(rel)
        sb.push_byte(10)
        sb.push_str(crypto.sha256_str(fs.read_text(fs.path_join(dir, rel))))
        sb.push_byte(10)
        i += 1
    }
    crypto.sha256_str(sb.finish())
}

fn write_foreign_lock(app: str, foreign: str) with fs.Read + fs.Write {
    let row = "foreign\tpath\t../foreign\t\tb3:local\tsha256:" + test_dir_digest(foreign) + "\n"
    let _ = fs.write_text(fs.path_join(app, "grace.lock"), row)
}

fn assert_grant_graph_blocked_everywhere(
    gbin: str, app: str, foreign: str, cache: str, expected_path_substr: str
) with fs.Read + fs.Write {
    write_foreign_lock(app, foreign)
    let r_lock = run_cmd(gbin, app, cache, pkg_args("lock", true))
    assert r_lock.code != 0, "pkg lock --grant-graph must fail: " + r_lock.out
    assert str.contains(r_lock.err, "error[grant_graph_mismatch]"), r_lock.err
    assert str.contains(r_lock.err, "foreign/trans"), r_lock.err
    assert str.contains(r_lock.err, expected_path_substr), r_lock.err

    let r_verify = run_cmd(gbin, app, cache, pkg_args("verify", true))
    assert r_verify.code != 0, "pkg verify --grant-graph must fail: " + r_verify.out
    assert str.contains(r_verify.err, "error[grant_graph_mismatch]"), r_verify.err
    assert str.contains(r_verify.err, "hint[grant_graph_mismatch]"), r_verify.err
    assert str.contains(r_verify.err, "foreign/trans"), r_verify.err
    assert str.contains(r_verify.err, expected_path_substr), r_verify.err
    assert !str.contains(r_verify.err, "\\"), "verify hint must normalize path slashes: " + r_verify.err

    let r_audit = run_cmd(gbin, app, cache, audit_args())
    assert r_audit.code != 0, "audit --strict-prod must fail: " + r_audit.out
    assert str.contains(r_audit.err, "error[grant_graph_mismatch]"), r_audit.err
    assert str.contains(r_audit.err, "foreign/trans"), r_audit.err
    assert str.contains(r_audit.err, expected_path_substr), r_audit.err
}

test "keyword before triple-quoted string cannot desync grant-graph lexer" {
    let base = fs.path_join(sys.temp_dir(), "grace_graph_kw_triple_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let foreign = fs.path_join(base, "foreign")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()
    let tq = "\"\"\""
    let dl = "$"

    // 1. `return"""\nx"\n"""` followed by ungranted `use trans` must be caught by
    //    `pkg lock --grant-graph`, `pkg verify --grant-graph`, and `audit --strict-prod`.
    let kw_src = "fn decoy() -> str {\n    return" + tq + "\nx\"\n" + tq + "\n}\nuse trans\npub fn a() -> i64 { trans.b() }\n"
    setup_chain(base, "use foreign\n", kw_src, "")
    assert gap_count(app) == 1
    assert_grant_graph_blocked_everywhere(gbin, app, foreign, cache, "foreign/src/lib.grace")

    // 2. Also cover `else"""\nx"\n"""` and `return"""\nx"\n"""` inside `${...}` interpolation.
    let interp_src = "fn f(c: bool) -> str {\n    let s = \"" + dl + "{if c { return" + tq + "\nx\"\n" + tq +
        " } else" + tq + "\ny\"\n" + tq + "}\"\n    s\n}\nuse trans\npub fn a() -> i64 { trans.b() }\n"
    let _ = fs.write_text(fs.path_join(foreign, "src/lib.grace"), interp_src)
    assert gap_count(app) == 1
    assert_grant_graph_blocked_everywhere(gbin, app, foreign, cache, "foreign/src/lib.grace")
}

test "src/build and src/sub with workspace.grace or package.grace cannot hide transitive use edges" {
    let base = fs.path_join(sys.temp_dir(), "grace_graph_submod_bypass_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let foreign = fs.path_join(base, "foreign")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()

    // 1. Loadable submodule `foreign/src/build/evil.grace` (`use build.evil`).
    setup_chain(base, "use foreign\n", "use build.evil\npub fn a() -> i64 { evil.e() }\n", "")
    let _ = fs.mkdir_all(fs.path_join(foreign, "src/build"))
    let _ = fs.write_text(fs.path_join(foreign, "src/build/evil.grace"),
        "use trans\npub fn e() -> i64 { trans.b() }\n")
    assert gap_count(app) == 1
    assert_grant_graph_blocked_everywhere(gbin, app, foreign, cache, "foreign/src/build/evil.grace")

    // 2. Loadable submodule `foreign/src/sub/evil.grace` with decoy `workspace.grace`.
    let _ = fs.remove_all(fs.path_join(foreign, "src/build"))
    let _ = fs.mkdir_all(fs.path_join(foreign, "src/sub"))
    let _ = fs.write_text(fs.path_join(foreign, "src/lib.grace"),
        "use sub.evil\npub fn a() -> i64 { evil.e() }\n")
    let _ = fs.write_text(fs.path_join(foreign, "src/sub/workspace.grace"),
        "Workspace {\n    name: \"decoy\"\n    members: []\n}\n")
    let _ = fs.write_text(fs.path_join(foreign, "src/sub/evil.grace"),
        "use trans\npub fn e() -> i64 { trans.b() }\n")
    assert gap_count(app) == 1
    assert_grant_graph_blocked_everywhere(gbin, app, foreign, cache, "foreign/src/sub/evil.grace")

    // 3. Loadable submodule `foreign/src/sub/evil.grace` with nested `package.grace`.
    let _ = fs.remove(fs.path_join(foreign, "src/sub/workspace.grace"))
    let _ = fs.write_text(fs.path_join(foreign, "src/sub/package.grace"),
        "Package {\n    name: \"sub\"\n    version: \"0.1.0\"\n    deps: { \"trans\": Dep { path: \"../../../trans\", caps: [], ffi: .Deny } }\n}\n")
    assert gap_count(app) == 1
    assert_grant_graph_blocked_everywhere(gbin, app, foreign, cache, "foreign/src/sub/evil.grace")
}
