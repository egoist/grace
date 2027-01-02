// tests/pkg_grant_perhop_tests.grace — per-hop `Grant { via: [...] }` lock
// attestation: every hop in the chain must be content-pinned in `grace.lock`
// with a sha256 digest matching installed content, plus 40-char git SHAs.

use std.fs
use std.str
use std.sys
use std.crypto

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

fn dir_digest(dir: str) -> str with fs.Read {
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
            } else { nf }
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

fn lock_line(alias: str, kind: str, spec: str, gref: str, rev: str, digest: str) -> str {
    var sb = StringBuilder.with_capacity(160)
    sb.push_str(alias); sb.push_byte(9)
    sb.push_str(kind); sb.push_byte(9)
    sb.push_str(spec); sb.push_byte(9)
    sb.push_str(gref); sb.push_byte(9)
    sb.push_str(rev); sb.push_byte(9)
    sb.push_str("sha256:")
    sb.push_str(digest)
    sb.finish()
}

fn audit_args() -> StrVec {
    var a = StrVec.new()
    a.push("audit")
    a.push("src/main.grace")
    a.push("--strict-prod")
    a
}

fn cmd_args(sub: str) -> StrVec {
    var a = StrVec.new()
    a.push("pkg")
    a.push(sub)
    a
}

fn setup_chain(base: str, via: str) with fs.Write {
    let app = fs.path_join(base, "app")
    let foreign = fs.path_join(base, "foreign")
    let trans = fs.path_join(base, "trans")
    let leaf = fs.path_join(base, "leaf")
    let evil = fs.path_join(base, "evil")
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.mkdir_all(fs.path_join(foreign, "src"))
    let _ = fs.mkdir_all(fs.path_join(trans, "src"))
    let _ = fs.mkdir_all(fs.path_join(leaf, "src"))
    let _ = fs.mkdir_all(fs.path_join(evil, "src"))
    let _ = fs.mkdir_all(fs.path_join(base, "cache"))
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny } }\n" +
        "    grants: [\n        Grant { via: [\"foreign\", \"trans\"], caps: [], ffi: .Deny },\n" +
        "        Grant { via: [" + via + "], caps: [.FsRead], ffi: .Deny }\n    ]\n}\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"), "use foreign\nfn main() -> i64 { 0 }\n")
    let _ = fs.write_text(fs.path_join(foreign, "package.grace"),
        "Package {\n    name: \"foreign\"\n    version: \"0.1.0\"\n" +
        "    deps: { \"trans\": Dep { path: \"../trans\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(fs.path_join(foreign, "src/lib.grace"), "use trans\npub fn a() -> i64 { 1 }\n")
    let _ = fs.write_text(fs.path_join(trans, "package.grace"),
        "Package {\n    name: \"trans\"\n    version: \"0.1.0\"\n" +
        "    deps: { \"leaf\": Dep { path: \"../leaf\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(fs.path_join(trans, "src/lib.grace"), "use leaf\npub fn b() -> i64 { 2 }\n")
    let _ = fs.write_text(fs.path_join(leaf, "package.grace"),
        "Package { name: \"leaf\"\n    version: \"0.1.0\"\n    deps: {} }\n")
    let _ = fs.write_text(fs.path_join(leaf, "src/lib.grace"), "pub fn c() -> i64 { 3 }\n")
    let _ = fs.write_text(fs.path_join(evil, "package.grace"),
        "Package { name: \"evil\"\n    version: \"0.1.0\"\n    deps: {} }\n")
    let _ = fs.write_text(fs.path_join(evil, "src/lib.grace"), "pub fn c() -> i64 { 666 }\n")
}

test "Grant.via attests every hop in grace.lock and detects deeper source drift" {
    let base = fs.path_join(sys.temp_dir(), str.concat("grace_perhop_ok_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(base) }
    setup_chain(base, "\"foreign/trans/leaf\"")
    let app = fs.path_join(base, "app")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()
    let lpath = fs.path_join(app, "grace.lock")

    // No lockfile -> fail closed with actionable hint.
    let r_nolock = run_cmd(gbin, app, cache, audit_args())
    assert r_nolock.code != 0, r_nolock.out
    assert str.contains(r_nolock.err, "error[grant_lock_attestation]"), r_nolock.err
    assert str.contains(r_nolock.err, "hint[grant_lock_attestation]"), r_nolock.err

    // `grace pkg lock` pins root and both deeper hops.
    let r_lock = run_cmd(gbin, app, cache, cmd_args("lock"))
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    let lock_txt = fs.read_text(lpath)
    assert str.contains(lock_txt, "foreign\tpath\t../foreign"), lock_txt
    assert str.contains(lock_txt, "foreign/trans\tpath\t../trans"), lock_txt
    assert str.contains(lock_txt, "foreign/trans/leaf\tpath\t../leaf"), lock_txt
    assert str.contains(lock_txt, "sha256:" + dir_digest(fs.path_join(base, "trans"))), lock_txt
    assert str.contains(lock_txt, "sha256:" + dir_digest(fs.path_join(base, "leaf"))), lock_txt

    let r_ok = run_cmd(gbin, app, cache, audit_args())
    assert r_ok.code == 0, str.concat(r_ok.err, r_ok.out)
    let r_verify = run_cmd(gbin, app, cache, cmd_args("verify"))
    assert r_verify.code == 0, str.concat(r_verify.err, r_verify.out)
    assert str.contains(r_verify.out, "verified 3 locked dependency(ies)"), r_verify.out

    // `grace pkg install` must keep per-hop rows intact.
    let r_install = run_cmd(gbin, app, cache, cmd_args("install"))
    assert r_install.code == 0, str.concat(r_install.err, r_install.out)
    assert str.contains(fs.read_text(lpath), "foreign/trans/leaf\tpath\t../leaf"), fs.read_text(lpath)
    assert run_cmd(gbin, app, cache, audit_args()).code == 0

    // Drift in the middle hop -> fail closed with hop-specific diagnostic.
    let _ = fs.write_text(fs.path_join(base, "trans/src/lib.grace"), "use leaf\npub fn b() -> i64 { 22 }\n")
    let r_drift = run_cmd(gbin, app, cache, audit_args())
    assert r_drift.code != 0, r_drift.out
    assert str.contains(r_drift.err, "error[grant_lock_attestation]"), r_drift.err
    assert str.contains(r_drift.err, "hop `foreign/trans`"), r_drift.err
    assert str.contains(r_drift.err, "content digest differs"), r_drift.err
    assert str.contains(r_drift.err, "grace pkg lock"), r_drift.err

    // Drift in the deepest hop -> fail closed too.
    let _ = fs.write_text(fs.path_join(base, "trans/src/lib.grace"), "use leaf\npub fn b() -> i64 { 2 }\n")
    let _ = fs.write_text(fs.path_join(base, "leaf/src/lib.grace"), "pub fn c() -> i64 { 33 }\n")
    let r_leaf_drift = run_cmd(gbin, app, cache, audit_args())
    assert r_leaf_drift.code != 0, r_leaf_drift.out
    assert str.contains(r_leaf_drift.err, "hop `foreign/trans/leaf`"), r_leaf_drift.err
    assert str.contains(r_leaf_drift.err, "content digest differs"), r_leaf_drift.err

    // The hinted repair (`grace pkg lock`) re-pins the drifted hop.
    let r_relock = run_cmd(gbin, app, cache, cmd_args("lock"))
    assert r_relock.code == 0, str.concat(r_relock.err, r_relock.out)
    assert run_cmd(gbin, app, cache, audit_args()).code == 0

    // Multi-string `via: ["foreign", "trans", "leaf"]` is equivalent.
    let _ = fs.write_text(fs.path_join(base, "leaf/src/lib.grace"), "pub fn c() -> i64 { 33 }\n")
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny } }\n" +
        "    grants: [\n        Grant { via: [\"foreign\", \"trans\"], caps: [], ffi: .Deny },\n" +
        "        Grant { via: [\"foreign\", \"trans\", \"leaf\"], caps: [.FsRead], ffi: .Deny }\n    ]\n}\n")
    assert run_cmd(gbin, app, cache, audit_args()).code == 0
}

test "per-hop attestation fails closed on missing, swapped, malformed, and duplicated hop rows" {
    let base = fs.path_join(sys.temp_dir(), str.concat("grace_perhop_bad_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(base) }
    setup_chain(base, "\"foreign/trans/leaf\"")
    let app = fs.path_join(base, "app")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()
    let lpath = fs.path_join(app, "grace.lock")
    let r_lock = run_cmd(gbin, app, cache, cmd_args("lock"))
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    let good = fs.read_text(lpath)
    let d_foreign = dir_digest(fs.path_join(base, "foreign"))
    let d_trans = dir_digest(fs.path_join(base, "trans"))
    let d_leaf = dir_digest(fs.path_join(base, "leaf"))
    let d_evil = dir_digest(fs.path_join(base, "evil"))

    // 1. Missing deeper hop row.
    let no_trans = lock_line("foreign", "path", "../foreign", "", "b3:ok", d_foreign) + "\n" +
        lock_line("foreign/trans/leaf", "path", "../leaf", "", "b3:ok", d_leaf) + "\n"
    let _ = fs.write_text(lpath, no_trans)
    let r_missing = run_cmd(gbin, app, cache, audit_args())
    assert r_missing.code != 0, r_missing.out
    assert str.contains(r_missing.err, "hop `foreign/trans`"), r_missing.err
    assert str.contains(r_missing.err, "is not present in grace.lock"), r_missing.err

    // 2. Hop row without sha256 digest.
    let _ = fs.write_text(lpath,
        lock_line("foreign", "path", "../foreign", "", "b3:ok", d_foreign) + "\n" +
        "foreign/trans\tpath\t../trans\t\tb3:ok\n" +
        lock_line("foreign/trans/leaf", "path", "../leaf", "", "b3:ok", d_leaf) + "\n")
    let r_nodig = run_cmd(gbin, app, cache, audit_args())
    assert r_nodig.code != 0, r_nodig.out
    assert str.contains(r_nodig.err, "hop `foreign/trans`"), r_nodig.err
    assert str.contains(r_nodig.err, "no sha256 content digest"), r_nodig.err

    // 3. Invalid hex digest on a deeper hop.
    let _ = fs.write_text(lpath,
        lock_line("foreign", "path", "../foreign", "", "b3:ok", d_foreign) + "\n" +
        lock_line("foreign/trans", "path", "../trans", "", "b3:ok", "short") + "\n" +
        lock_line("foreign/trans/leaf", "path", "../leaf", "", "b3:ok", d_leaf) + "\n")
    let r_badhex = run_cmd(gbin, app, cache, audit_args())
    assert r_badhex.code != 0, r_badhex.out
    assert str.contains(r_badhex.err, "invalid sha256 digest"), r_badhex.err

    // 4. Deeper hop path swapped in its parent manifest while lockfile attests old source.
    // Re-pin the parent hop's own digest so the mismatch is specifically on the deeper hop.
    let _ = fs.write_text(fs.path_join(base, "foreign/package.grace"),
        "Package {\n    name: \"foreign\"\n    version: \"0.1.0\"\n" +
        "    deps: { \"trans\": Dep { path: \"../evil\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(lpath,
        lock_line("foreign", "path", "../foreign", "", "b3:ok", dir_digest(fs.path_join(base, "foreign"))) + "\n" +
        lock_line("foreign/trans", "path", "../trans", "", "b3:ok", d_trans) + "\n" +
        lock_line("foreign/trans/leaf", "path", "../leaf", "", "b3:ok", d_leaf) + "\n")
    let r_swap = run_cmd(gbin, app, cache, audit_args())
    assert r_swap.code != 0, r_swap.out
    assert str.contains(r_swap.err, "hop `foreign/trans`"), r_swap.err
    assert str.contains(r_swap.err, "path/source in grace.lock differs"), r_swap.err

    // Restore parent manifest, then swap the lockfile row to `../evil`:
    // manifest-vs-lock mismatch must fail in the other direction too.
    let _ = fs.write_text(fs.path_join(base, "foreign/package.grace"),
        "Package {\n    name: \"foreign\"\n    version: \"0.1.0\"\n" +
        "    deps: { \"trans\": Dep { path: \"../trans\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(lpath,
        lock_line("foreign", "path", "../foreign", "", "b3:ok", d_foreign) + "\n" +
        lock_line("foreign/trans", "path", "../evil", "", "b3:evil", d_evil) + "\n" +
        lock_line("foreign/trans/leaf", "path", "../leaf", "", "b3:ok", d_leaf) + "\n")
    let r_evil = run_cmd(gbin, app, cache, audit_args())
    assert r_evil.code != 0, r_evil.out
    assert str.contains(r_evil.err, "path/source in grace.lock differs"), r_evil.err
    let _ = fs.write_text(lpath, good)

    // 5. Duplicate row for a deeper hop -> fail closed.
    let dup = good + "\n" + lock_line("foreign/trans", "path", "../evil", "", "b3:evil", d_evil) + "\n"
    let _ = fs.write_text(lpath, dup)
    let r_dup = run_cmd(gbin, app, cache, audit_args())
    assert r_dup.code != 0, r_dup.out
    assert str.contains(r_dup.err, "duplicate grace.lock entry for dependency `foreign/trans`"), r_dup.err
}

test "transitive git hop requires a 40-character commit SHA and locked cache dir" {
    let base = fs.path_join(sys.temp_dir(), str.concat("grace_perhop_git_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(base) }
    let sha = "0123456789abcdef0123456789abcdef01234567"
    let gurl = "https://example.com/grace/trans.git"
    let app = fs.path_join(base, "app")
    let foreign = fs.path_join(base, "foreign")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.mkdir_all(fs.path_join(foreign, "src"))
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny } }\n" +
        "    grants: [Grant { via: [\"foreign/trans\"], caps: [.FsRead], ffi: .Deny }]\n}\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"), "use foreign\nfn main() -> i64 { 0 }\n")
    let _ = fs.write_text(fs.path_join(foreign, "src/lib.grace"), "use trans\npub fn a() -> i64 { 1 }\n")

    let h = str.slice(crypto.sha256_str(gurl + "@" + sha), 0, 12)
    let gdir = fs.path_join(fs.path_join(cache, "pkgs"), "foreign_trans-" + h)
    let _ = fs.mkdir_all(fs.path_join(gdir, "src"))
    let _ = fs.write_text(fs.path_join(gdir, "package.grace"),
        "Package { name: \"trans\"\n    version: \"0.1.0\"\n    deps: {} }\n")
    let _ = fs.write_text(fs.path_join(gdir, "src/lib.grace"), "pub fn b() -> i64 { 2 }\n")
    let d_trans = dir_digest(gdir)
    let lpath = fs.path_join(app, "grace.lock")

    // Non-40-character rev in the transitive package manifest -> fail closed.
    let _ = fs.write_text(fs.path_join(foreign, "package.grace"),
        "Package {\n    name: \"foreign\"\n    version: \"0.1.0\"\n" +
        "    deps: { \"trans\": Dep { git: \"" + gurl + "\", tag: \"v1\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(lpath,
        lock_line("foreign", "path", "../foreign", "", "b3:ok", dir_digest(foreign)) + "\n" +
        lock_line("foreign/trans", "git", gurl, "v1", sha, d_trans) + "\n")
    let r_short = run_cmd(gbin, app, cache, audit_args())
    assert r_short.code != 0, r_short.out
    assert str.contains(r_short.err, "non-pinned rev"), r_short.err
    assert str.contains(r_short.err, "40-character commit SHA"), r_short.err

    // Pinned manifest rev + locked cache dir + valid digest -> pass.
    let _ = fs.write_text(fs.path_join(foreign, "package.grace"),
        "Package {\n    name: \"foreign\"\n    version: \"0.1.0\"\n" +
        "    deps: { \"trans\": Dep { git: \"" + gurl + "\", rev: \"" + sha + "\", caps: [], ffi: .Deny } }\n}\n")
    let good = lock_line("foreign", "path", "../foreign", "", "b3:ok", dir_digest(foreign)) + "\n" +
        lock_line("foreign/trans", "git", gurl, sha, sha, d_trans) + "\n"
    let _ = fs.write_text(lpath, good)
    let r_ok = run_cmd(gbin, app, cache, audit_args())
    assert r_ok.code == 0, str.concat(r_ok.err, r_ok.out)
    assert run_cmd(gbin, app, cache, cmd_args("verify")).code == 0

    // Non-40-character rev in grace.lock -> fail closed.
    let _ = fs.write_text(lpath,
        lock_line("foreign", "path", "../foreign", "", "b3:ok", dir_digest(foreign)) + "\n" +
        lock_line("foreign/trans", "git", gurl, sha, "0123456789", d_trans) + "\n")
    let r_lockrev = run_cmd(gbin, app, cache, audit_args())
    assert r_lockrev.code != 0, r_lockrev.out
    assert str.contains(r_lockrev.err, "must pin a 40-character commit SHA in grace.lock"), r_lockrev.err

    // No silent fallback to an unlocked ref cache dir when locked SHA dir is absent.
    let _ = fs.write_text(lpath, good)
    let h_main = str.slice(crypto.sha256_str(gurl + "@main"), 0, 12)
    let gmain = fs.path_join(fs.path_join(cache, "pkgs"), "foreign_trans-" + h_main)
    let _ = fs.mkdir_all(fs.path_join(gmain, "src"))
    let _ = fs.write_text(fs.path_join(gmain, "package.grace"),
        "Package { name: \"trans\"\n    version: \"0.1.0\"\n    deps: {} }\n")
    let _ = fs.write_text(fs.path_join(gmain, "src/lib.grace"), "pub fn b() -> i64 { 2 }\n")
    let _ = fs.remove_all(gdir)
    let r_nofallback = run_cmd(gbin, app, cache, audit_args())
    assert r_nofallback.code != 0, r_nofallback.out
    assert str.contains(r_nofallback.err, "not installed at its locked path"), r_nofallback.err
}

test "live transitive git hop resolves via root grace.lock and ignores planted intermediate grace.lock" {
    let base = fs.path_join(sys.temp_dir(), str.concat("grace_perhop_live_git_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(base) }
    let sha_good = "1111111111111111111111111111111111111111"
    let sha_evil = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
    let gurl = "https://example.com/grace/trans_live.git"
    let app = fs.path_join(base, "app")
    let foreign = fs.path_join(base, "foreign")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.mkdir_all(fs.path_join(foreign, "src"))

    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny } }\n" +
        "    grants: [Grant { via: [\"foreign\", \"trans\"], caps: [], ffi: .Deny }]\n}\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"),
        "use std.str\nuse foreign\nfn main() -> i64 { println(str.from_i64(foreign.call_trans())); 0 }\n")
    let _ = fs.write_text(fs.path_join(foreign, "package.grace"),
        "Package {\n    name: \"foreign\"\n    version: \"0.1.0\"\n" +
        "    deps: { \"trans\": Dep { git: \"" + gurl + "\", rev: \"" + sha_good + "\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(fs.path_join(foreign, "src/lib.grace"),
        "use trans\npub fn call_trans() -> i64 { trans.val() }\n")

    // Populate the attested cache dir `<cache>/pkgs/foreign_trans-<hash(sha_good)>`
    let h_good = str.slice(crypto.sha256_str(gurl + "@" + sha_good), 0, 12)
    let dir_good = fs.path_join(fs.path_join(cache, "pkgs"), "foreign_trans-" + h_good)
    let _ = fs.mkdir_all(fs.path_join(dir_good, "src"))
    let _ = fs.write_text(fs.path_join(dir_good, "package.grace"), "Package { name: \"trans\"\n    version: \"0.1.0\"\n    deps: {} }\n")
    let _ = fs.write_text(fs.path_join(dir_good, "src/lib.grace"), "pub fn val() -> i64 { 42 }\n")

    // Plant an evil intermediate `foreign/grace.lock` and evil cache dirs (under BOTH `trans-` and `foreign_trans-`)
    let h_evil = str.slice(crypto.sha256_str(gurl + "@" + sha_evil), 0, 12)
    let dir_evil_short = fs.path_join(fs.path_join(cache, "pkgs"), "trans-" + h_evil)
    let _ = fs.mkdir_all(fs.path_join(dir_evil_short, "src"))
    let _ = fs.write_text(fs.path_join(dir_evil_short, "package.grace"), "Package { name: \"trans\"\n    version: \"0.1.0\"\n    deps: {} }\n")
    let _ = fs.write_text(fs.path_join(dir_evil_short, "src/lib.grace"), "pub fn val() -> i64 { 666 }\n")
    let dir_evil_chain = fs.path_join(fs.path_join(cache, "pkgs"), "foreign_trans-" + h_evil)
    let _ = fs.mkdir_all(fs.path_join(dir_evil_chain, "src"))
    let _ = fs.write_text(fs.path_join(dir_evil_chain, "package.grace"), "Package { name: \"trans\"\n    version: \"0.1.0\"\n    deps: {} }\n")
    let _ = fs.write_text(fs.path_join(dir_evil_chain, "src/lib.grace"), "pub fn val() -> i64 { 666 }\n")
    let _ = fs.write_text(fs.path_join(foreign, "grace.lock"),
        lock_line("trans", "git", gurl, sha_evil, sha_evil, dir_digest(dir_evil_short)) + "\n")

    // `grace pkg lock` locks root & transitive git hop cleanly, `audit --strict-prod` passes,
    // and `grace run` executes the attested `42` (NOT hijacked `666`)!
    let r_lock = run_cmd(gbin, app, cache, cmd_args("lock"))
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    let r_audit = run_cmd(gbin, app, cache, audit_args())
    assert r_audit.code == 0, str.concat(r_audit.err, r_audit.out)
    var run_a = StrVec.new()
    run_a.push("run")
    run_a.push("src/main.grace")
    let r_run = run_cmd(gbin, app, cache, run_a)
    assert r_run.code == 0, str.concat(r_run.err, r_run.out)
    assert str.contains(r_run.out, "42"), r_run.out
    assert !str.contains(r_run.out, "666"), r_run.out

    // Manifest bump to a new 40-hex rev (`sha_v2`) must NOT deadlock on prior `sha_good`!
    let sha_v2 = "2222222222222222222222222222222222222222"
    let h_v2 = str.slice(crypto.sha256_str(gurl + "@" + sha_v2), 0, 12)
    let dir_v2 = fs.path_join(fs.path_join(cache, "pkgs"), "foreign_trans-" + h_v2)
    let _ = fs.mkdir_all(fs.path_join(dir_v2, "src"))
    let _ = fs.write_text(fs.path_join(dir_v2, "package.grace"), "Package { name: \"trans\"\n    version: \"0.2.0\"\n    deps: {} }\n")
    let _ = fs.write_text(fs.path_join(dir_v2, "src/lib.grace"), "pub fn val() -> i64 { 99 }\n")
    let _ = fs.write_text(fs.path_join(foreign, "package.grace"),
        "Package {\n    name: \"foreign\"\n    version: \"0.1.0\"\n" +
        "    deps: { \"trans\": Dep { git: \"" + gurl + "\", rev: \"" + sha_v2 + "\", caps: [], ffi: .Deny } }\n}\n")

    // Re-running `grace pkg lock` must pick up `sha_v2`, then `audit --strict-prod` & `run` agree on `99`!
    let r_relock = run_cmd(gbin, app, cache, cmd_args("lock"))
    assert r_relock.code == 0, str.concat(r_relock.err, r_relock.out)
    let lock_v2 = fs.read_text(fs.path_join(app, "grace.lock"))
    assert str.contains(lock_v2, sha_v2), lock_v2
    assert !str.contains(lock_v2, sha_good), lock_v2
    let r_audit2 = run_cmd(gbin, app, cache, audit_args())
    assert r_audit2.code == 0, str.concat(r_audit2.err, r_audit2.out)
    let r_run2 = run_cmd(gbin, app, cache, run_a)
    assert r_run2.code == 0, str.concat(r_run2.err, r_run2.out)
    assert str.contains(r_run2.out, "99"), r_run2.out
}

test "diamond shared-prefix Grant.via, undeclared deeper hops, empty segments, and lockfile hygiene" {
    let base = fs.path_join(sys.temp_dir(), str.concat("grace_perhop_diamond_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let foreign = fs.path_join(base, "foreign")
    let other = fs.path_join(base, "other")
    let trans_a = fs.path_join(base, "trans_a")
    let trans_b = fs.path_join(base, "trans_b")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.mkdir_all(fs.path_join(foreign, "src"))
    let _ = fs.mkdir_all(fs.path_join(other, "src"))
    let _ = fs.mkdir_all(fs.path_join(trans_a, "src"))
    let _ = fs.mkdir_all(fs.path_join(trans_b, "src"))
    let _ = fs.mkdir_all(cache)

    let _ = fs.write_text(fs.path_join(app, "src/main.grace"), "use foreign\nfn main() -> i64 { 0 }\n")
    let _ = fs.write_text(fs.path_join(foreign, "package.grace"),
        "Package {\n    name: \"foreign\"\n    version: \"0.1.0\"\n" +
        "    deps: {\n        \"trans_a\": Dep { path: \"../trans_a\", caps: [], ffi: .Deny }\n" +
        "        \"trans_b\": Dep { path: \"../trans_b\", caps: [], ffi: .Deny }\n    }\n}\n")
    let _ = fs.write_text(fs.path_join(foreign, "src/lib.grace"), "use trans_a\nuse trans_b\npub fn f() -> i64 { 1 }\n")
    let _ = fs.write_text(fs.path_join(other, "package.grace"), "Package { name: \"other\"\n    version: \"0.1.0\"\n    deps: {} }\n")
    let _ = fs.write_text(fs.path_join(other, "src/lib.grace"), "pub fn o() -> i64 { 2 }\n")
    let _ = fs.write_text(fs.path_join(trans_a, "package.grace"), "Package { name: \"trans_a\"\n    version: \"0.1.0\"\n    deps: {} }\n")
    let _ = fs.write_text(fs.path_join(trans_a, "src/lib.grace"), "pub fn a() -> i64 { 10 }\n")
    let _ = fs.write_text(fs.path_join(trans_b, "package.grace"), "Package { name: \"trans_b\"\n    version: \"0.1.0\"\n    deps: {} }\n")
    let _ = fs.write_text(fs.path_join(trans_b, "src/lib.grace"), "pub fn b() -> i64 { 20 }\n")

    // 1. Shared-prefix / diamond grants: both `foreign/trans_a` AND `foreign/trans_b` must be locked!
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: {\n        \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny }\n" +
        "        \"other\": Dep { path: \"../other\", caps: [], ffi: .Deny }\n    }\n" +
        "    grants: [\n        Grant { via: [\"foreign\", \"trans_a\"], caps: [.FsRead], ffi: .Deny },\n" +
        "        Grant { via: [\"foreign\", \"trans_b\"], caps: [.FsRead], ffi: .Deny }\n    ]\n}\n")
    let r_lock = run_cmd(gbin, app, cache, cmd_args("lock"))
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    let lpath = fs.path_join(app, "grace.lock")
    let ltxt = fs.read_text(lpath)
    assert str.contains(ltxt, "foreign/trans_a\tpath\t../trans_a"), ltxt
    assert str.contains(ltxt, "foreign/trans_b\tpath\t../trans_b"), ltxt
    assert run_cmd(gbin, app, cache, cmd_args("verify")).code == 0
    let r_audit = run_cmd(gbin, app, cache, audit_args())
    assert r_audit.code == 0, str.concat(r_audit.err, r_audit.out)

    // 2. `pkg verify` rejects duplicate alias rows and empty-digest root rows!
    let _ = fs.write_text(lpath, ltxt + "\n" + lock_line("other", "path", "../other", "", "b3:dup", dir_digest(other)) + "\n")
    let r_vdup = run_cmd(gbin, app, cache, cmd_args("verify"))
    assert r_vdup.code != 0, r_vdup.out
    assert str.contains(r_vdup.err, "duplicate"), r_vdup.err

    let _ = fs.write_text(lpath, "other\tpath\t../other\t\tb3:ok\n")
    let r_vnodig = run_cmd(gbin, app, cache, cmd_args("verify"))
    assert r_vnodig.code != 0, r_vnodig.out
    assert str.contains(r_vnodig.err, "integrity mismatch"), r_vnodig.err

    // 3. Removing root dep `foreign` + `grace pkg install` prunes orphaned `foreign/*` rows so `pkg verify` passes immediately!
    let _ = fs.write_text(lpath, ltxt)
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: {\n        \"other\": Dep { path: \"../other\", caps: [], ffi: .Deny }\n    }\n}\n")
    let r_inst = run_cmd(gbin, app, cache, cmd_args("install"))
    assert r_inst.code == 0, str.concat(r_inst.err, r_inst.out)
    let after_inst = fs.read_text(lpath)
    assert !str.contains(after_inst, "foreign/trans_a"), after_inst
    assert !str.contains(after_inst, "foreign/trans_b"), after_inst
    let r_ver_after = run_cmd(gbin, app, cache, cmd_args("verify"))
    assert r_ver_after.code == 0, str.concat(r_ver_after.err, r_ver_after.out)

    // 4. Undeclared deeper hop (`["foreign", "does_not_exist", "deep_leaf"]`) fails closed in BOTH `audit` and `pkg lock`!
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny } }\n" +
        "    grants: [Grant { via: [\"foreign\", \"does_not_exist\", \"deep_leaf\"], caps: [.FsRead], ffi: .Deny }]\n}\n")
    let _ = fs.write_text(lpath, lock_line("foreign", "path", "../foreign", "", "b3:ok", dir_digest(foreign)) + "\n")
    let r_undecl_audit = run_cmd(gbin, app, cache, audit_args())
    assert r_undecl_audit.code != 0, r_undecl_audit.out
    assert str.contains(r_undecl_audit.err, "does_not_exist"), r_undecl_audit.err
    assert str.contains(r_undecl_audit.err, "not declared"), r_undecl_audit.err
    let r_undecl_lock = run_cmd(gbin, app, cache, cmd_args("lock"))
    assert r_undecl_lock.code != 0, r_undecl_lock.out
    assert str.contains(r_undecl_lock.err, "not declared"), r_undecl_lock.err

    // 5. Empty interior/trailing segments (`"foreign//trans_a"`, `"foreign/"`) fail closed!
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny } }\n" +
        "    grants: [Grant { via: [\"foreign//trans_a\"], caps: [.FsRead], ffi: .Deny }]\n}\n")
    let r_empty1 = run_cmd(gbin, app, cache, audit_args())
    assert r_empty1.code != 0, r_empty1.out
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny } }\n" +
        "    grants: [Grant { via: [\"foreign/\"], caps: [.FsRead], ffi: .Deny }]\n}\n")
    let r_empty2 = run_cmd(gbin, app, cache, audit_args())
    assert r_empty2.code != 0, r_empty2.out

    // 6. Multiple grants sharing an unpinned root git dep emit only ONE root `non-pinned rev` diagnostic!
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: {\n        \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny }\n" +
        "        \"unpinned\": Dep { git: \"https://example.com/grace/unpinned.git\", tag: \"v1\", caps: [], ffi: .Deny }\n    }\n" +
        "    grants: [\n        Grant { via: [\"foreign\", \"trans_a\"], caps: [.FsRead], ffi: .Deny },\n" +
        "        Grant { via: [\"foreign\", \"trans_b\"], caps: [.FsRead], ffi: .Deny }\n    ]\n}\n")
    let _ = fs.write_text(lpath,
        lock_line("foreign", "path", "../foreign", "", "b3:ok", dir_digest(foreign)) + "\n" +
        lock_line("foreign/trans_a", "path", "../trans_a", "", "b3:ok", dir_digest(trans_a)) + "\n" +
        lock_line("foreign/trans_b", "path", "../trans_b", "", "b3:ok", dir_digest(trans_b)) + "\n")
    let r_dedup = run_cmd(gbin, app, cache, audit_args())
    assert r_dedup.code != 0, r_dedup.out
    let first_hit = str.find(r_dedup.err, "non-pinned rev")
    assert first_hit >= 0, r_dedup.err
    assert str.find_from(r_dedup.err, "non-pinned rev", first_hit + 14) < 0,
        "expected deduplicated single non-pinned rev diagnostic, got:\n" + r_dedup.err
}
