// tests/pkg_grant_lock_tests.grace — P1 supply-chain attestation between
// `Grant { via: [...] }` and `grace.lock`, plus pinned git revisions.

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
        let full = fs.path_join(dir, rel)
        sb.push_str(rel)
        sb.push_byte(10)
        sb.push_str(crypto.sha256_str(fs.read_text(full)))
        sb.push_byte(10)
        i += 1
    }
    crypto.sha256_str(sb.finish())
}

fn lock_line(alias: str, kind: str, spec: str, gref: str, rev: str, digest: str) -> str {
    var sb = StringBuilder.with_capacity(128)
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

fn pkg_lock_args() -> StrVec {
    var a = StrVec.new()
    a.push("pkg")
    a.push("lock")
    a
}

fn setup(dir: str, manifest: str) with fs.Write {
    let _ = fs.mkdir_all(fs.path_join(dir, "src"))
    let _ = fs.mkdir_all(fs.path_join(dir, "cache"))
    let _ = fs.mkdir_all(fs.path_join(dir, "foreign/src"))
    let _ = fs.mkdir_all(fs.path_join(dir, "trans/src"))
    let _ = fs.write_text(fs.path_join(dir, "package.grace"), manifest)
    let _ = fs.write_text(fs.path_join(dir, "src/main.grace"), "use foreign\nfn main() -> i64 { 0 }\n")
    let _ = fs.write_text(fs.path_join(dir, "foreign/package.grace"),
        "Package {\n    name: \"foreign\"\n    deps: { \"trans\": Dep { path: \"../trans\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(fs.path_join(dir, "foreign/src/lib.grace"), "use trans\npub fn ping() -> i64 { 7 }\n")
    let _ = fs.write_text(fs.path_join(dir, "trans/package.grace"), "Package { name: \"trans\" }\n")
    let _ = fs.write_text(fs.path_join(dir, "trans/src/lib.grace"), "pub fn pong() -> i64 { 9 }\n")
}

test "Grant.via requires content-pinned lockfile attestation and detects digest drift" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_grant_lock_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    let manifest = "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    deps: {\n        \"foreign\": Dep { path: \"./foreign\", caps: [], ffi: .Deny }\n    }\n    grants: [Grant { via: [\"foreign/trans\"], caps: [.FsRead], ffi: .Deny }]\n}\n"
    setup(dir, manifest)
    let aa = audit_args()
    let lpath = fs.path_join(dir, "grace.lock")

    // No lockfile -> fail closed.
    let r_nolock = run_cmd(gbin, dir, cache, aa)
    assert r_nolock.code != 0, r_nolock.out
    assert str.contains(r_nolock.err, "grant_lock_attestation"), r_nolock.err

    // Lockfile without sha256 digest -> fail closed.
    let _ = fs.write_text(lpath, "foreign\tpath\t./foreign\t\tmain\n")
    let r_nodig = run_cmd(gbin, dir, cache, aa)
    assert r_nodig.code != 0, r_nodig.out
    assert str.contains(r_nodig.err, "grant_lock_attestation"), r_nodig.err
    assert str.contains(r_nodig.err, "sha256"), r_nodig.err

    // Invalid non-64-hex digest -> fail closed.
    let _ = fs.write_text(lpath, str.concat(lock_line("foreign", "path", "./foreign", "", "main", "not-64-hex"), "\n"))
    let r_badhex = run_cmd(gbin, dir, cache, aa)
    assert r_badhex.code != 0, r_badhex.out
    assert str.contains(r_badhex.err, "grant_lock_attestation"), r_badhex.err
    assert str.contains(r_badhex.err, "invalid sha256 digest"), r_badhex.err

    // End-to-end `grace pkg lock` -> `grace audit --strict-prod` must pass.
    let r_lock = run_cmd(gbin, dir, cache, pkg_lock_args())
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    assert str.contains(fs.read_text(lpath), "sha256:"), fs.read_text(lpath)
    let r_ok = run_cmd(gbin, dir, cache, aa)
    assert r_ok.code == 0, str.concat(r_ok.err, r_ok.out)

    // Canonical multi-segment `via: ["foreign", "trans"]` also passes with locked root.
    let multi_manifest = "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    deps: {\n        \"foreign\": Dep { path: \"./foreign\", caps: [], ffi: .Deny }\n    }\n    grants: [Grant { via: [\"foreign\", \"trans\"], caps: [.FsRead], ffi: .Deny }]\n}\n"
    let _ = fs.write_text(fs.path_join(dir, "package.grace"), multi_manifest)
    let r_multi = run_cmd(gbin, dir, cache, aa)
    assert r_multi.code == 0, str.concat(r_multi.err, r_multi.out)

    // Drift in dependency source -> fail closed on digest mismatch.
    let _ = fs.write_text(fs.path_join(dir, "foreign/src/lib.grace"), "use trans\npub fn ping() -> i64 { 8 }\n")
    let r_drift = run_cmd(gbin, dir, cache, aa)
    assert r_drift.code != 0, r_drift.out
    assert str.contains(r_drift.err, "grant_lock_attestation"), r_drift.err
    assert str.contains(r_drift.err, "content digest differs"), r_drift.err
}

test "Grant.via attestation rejects manifest-vs-lock mismatch, duplicates, undeclared aliases, and unlocked git fallbacks" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_grant_bypass_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    let aa = audit_args()
    let lpath = fs.path_join(dir, "grace.lock")

    let base_manifest = "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    deps: {\n        \"foreign\": Dep { path: \"./foreign\", caps: [], ffi: .Deny }\n    }\n    grants: [Grant { via: [\"foreign\", \"trans\"], caps: [.FsRead], ffi: .Deny }]\n}\n"
    setup(dir, base_manifest)
    let _ = fs.mkdir_all(fs.path_join(dir, "evil/src"))
    let _ = fs.write_text(fs.path_join(dir, "evil/package.grace"), "Package { name: \"evil\" }\n")
    let _ = fs.write_text(fs.path_join(dir, "evil/src/lib.grace"), "pub fn ping() -> i64 { 666 }\n")
    let good_digest = dir_digest(fs.path_join(dir, "foreign"))
    let evil_digest = dir_digest(fs.path_join(dir, "evil"))

    // 1. Manifest path swapped to `./evil` while lockfile still attests `./foreign` -> fail closed!
    let evil_manifest = "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    deps: {\n        \"foreign\": Dep { path: \"./evil\", caps: [], ffi: .Deny }\n    }\n    grants: [Grant { via: [\"foreign\", \"trans\"], caps: [.FsRead], ffi: .Deny }]\n}\n"
    let _ = fs.write_text(fs.path_join(dir, "package.grace"), evil_manifest)
    let _ = fs.write_text(lpath, str.concat(lock_line("foreign", "path", "./foreign", "", "b3:good", good_digest), "\n"))
    let r_path_mismatch = run_cmd(gbin, dir, cache, aa)
    assert r_path_mismatch.code != 0, r_path_mismatch.out
    assert str.contains(r_path_mismatch.err, "grant_lock_attestation"), r_path_mismatch.err
    assert str.contains(r_path_mismatch.err, "differs from package.grace"), r_path_mismatch.err

    // Restore base manifest.
    let _ = fs.write_text(fs.path_join(dir, "package.grace"), base_manifest)

    // 2. Duplicate lockfile rows for `foreign` -> fail closed (no first-vs-last differential)!
    let dup_lock = str.concat(
        str.concat("# comment\n", str.concat(lock_line("foreign", "path", "./foreign", "", "b3:good", good_digest), "\n")),
        str.concat(lock_line("foreign", "path", "./evil", "", "b3:evil", evil_digest), "\n")
    )
    let _ = fs.write_text(lpath, dup_lock)
    let r_dup = run_cmd(gbin, dir, cache, aa)
    assert r_dup.code != 0, r_dup.out
    assert str.contains(r_dup.err, "grant_lock_attestation"), r_dup.err
    assert str.contains(r_dup.err, "duplicate"), r_dup.err

    // 3. Undeclared `Grant.via` root alias -> fail closed even if present in grace.lock!
    let undecl_manifest = "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    deps: {\n        \"foreign\": Dep { path: \"./foreign\", caps: [], ffi: .Deny }\n    }\n    grants: [Grant { via: [\"ghost\", \"trans\"], caps: [.FsRead], ffi: .Deny }]\n}\n"
    let _ = fs.write_text(fs.path_join(dir, "package.grace"), undecl_manifest)
    let _ = fs.write_text(lpath, str.concat(lock_line("ghost", "path", "./foreign", "", "b3:good", good_digest), "\n"))
    let r_undecl = run_cmd(gbin, dir, cache, aa)
    assert r_undecl.code != 0, r_undecl.out
    assert str.contains(r_undecl.err, "grant_lock_attestation"), r_undecl.err
    assert str.contains(r_undecl.err, "not declared"), r_undecl.err

    // 3b. `Grant.via` targeting `std` -> fail closed!
    let std_via_manifest = "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    deps: {\n        \"std\": Dep { source: .Std, caps: [] }\n    }\n    grants: [Grant { via: [\"std\", \"trans\"], caps: [.FsRead], ffi: .Deny }]\n}\n"
    let _ = fs.write_text(fs.path_join(dir, "package.grace"), std_via_manifest)
    let _ = fs.write_text(lpath, str.concat(lock_line("std", "std", "", "", "b3:embedded-std", good_digest), "\n"))
    let r_std_via = run_cmd(gbin, dir, cache, aa)
    assert r_std_via.code != 0, r_std_via.out
    assert str.contains(r_std_via.err, "grant_lock_attestation"), r_std_via.err

    // 4. Git dep rev mismatch AND no silent fallback to an unlocked ref cache dir!
    let sha_a = "0123456789abcdef0123456789abcdef01234567"
    let sha_b = "fedcba9876543210fedcba9876543210fedcba98"
    let gurl = "https://example.com/grace/foreign.git"
    let git_manifest = str.concat(
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    deps: {\n        \"foreign\": Dep { git: \"",
        str.concat(gurl, str.concat("\", rev: \"", str.concat(sha_a, "\", caps: [], ffi: .Deny }\n    }\n    grants: [Grant { via: [\"foreign\", \"trans\"], caps: [.FsRead], ffi: .Deny }]\n}\n")))
    )
    let _ = fs.write_text(fs.path_join(dir, "package.grace"), git_manifest)
    // Populate cached directory ONLY for `sha_a` (and also an unlocked `main` ref dir), lockfile claims `sha_b` -> rejected!
    let h_a = str.slice(crypto.sha256_str(str.concat(gurl, str.concat("@", sha_a))), 0, 12)
    let cache_a = fs.path_join(fs.path_join(cache, "pkgs"), str.concat("foreign-", h_a))
    let _ = fs.mkdir_all(fs.path_join(cache_a, "src"))
    let trans_abs = str.replace_all(fs.abs_path(fs.path_join(dir, "trans")), "\\", "/")
    let _ = fs.write_text(fs.path_join(cache_a, "package.grace"),
        "Package {\n    name: \"foreign\"\n    deps: { \"trans\": Dep { path: \"" + trans_abs + "\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(fs.path_join(cache_a, "src/lib.grace"), "use trans\npub fn ping() -> i64 { 7 }\n")
    let git_digest = dir_digest(cache_a)
    let trans_digest = dir_digest(fs.path_join(dir, "trans"))

    let h_main = str.slice(crypto.sha256_str(str.concat(gurl, "@main")), 0, 12)
    let cache_main = fs.path_join(fs.path_join(cache, "pkgs"), str.concat("foreign-", h_main))
    let _ = fs.mkdir_all(fs.path_join(cache_main, "src"))
    let _ = fs.write_text(fs.path_join(cache_main, "package.grace"),
        "Package {\n    name: \"foreign\"\n    deps: { \"trans\": Dep { path: \"" + trans_abs + "\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(fs.path_join(cache_main, "src/lib.grace"), "pub fn ping() -> i64 { 7 }\n")

    let _ = fs.write_text(lpath,
        lock_line("foreign", "git", gurl, sha_a, sha_b, git_digest) + "\n" +
        lock_line("foreign/trans", "path", trans_abs, "", "b3:ok", trans_digest) + "\n")
    let r_rev_mismatch = run_cmd(gbin, dir, cache, aa)
    assert r_rev_mismatch.code != 0, r_rev_mismatch.out
    assert str.contains(r_rev_mismatch.err, "grant_lock_attestation"), r_rev_mismatch.err
    assert str.contains(r_rev_mismatch.err, "rev in grace.lock differs"), r_rev_mismatch.err

    // Matching git rev + installed locked cache dir + valid per-hop digest -> pass!
    let _ = fs.write_text(lpath,
        lock_line("foreign", "git", gurl, "main", sha_a, git_digest) + "\n" +
        lock_line("foreign/trans", "path", trans_abs, "", "b3:ok", trans_digest) + "\n")
    let r_git_ok = run_cmd(gbin, dir, cache, aa)
    assert r_git_ok.code == 0, str.concat(r_git_ok.err, r_git_ok.out)

    // Remove the locked `sha_a` cache dir while leaving unlocked `main` cache dir present:
    // must NOT silently fall back to the unlocked `main` dir!
    let _ = fs.remove_all(cache_a)
    let r_no_fallback = run_cmd(gbin, dir, cache, aa)
    assert r_no_fallback.code != 0, r_no_fallback.out
    assert str.contains(r_no_fallback.err, "grant_lock_attestation"), r_no_fallback.err
    assert str.contains(r_no_fallback.err, "not installed at its locked path"), r_no_fallback.err

    // 5. Strict-prod gaps must NOT hide grant_lock_attestation gaps in cmd_audit!
    let missing_both_manifest = "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    deps: {\n        \"foreign\": Dep { path: \"./foreign\", caps: [], ffi: .Deny }\n    }\n    grants: [Grant { via: [\"ghost\", \"trans\"], caps: [.FsRead], ffi: .Deny }]\n}\n"
    let _ = fs.write_text(fs.path_join(dir, "package.grace"), missing_both_manifest)
    let _ = fs.remove(lpath)
    let r_both = run_cmd(gbin, dir, cache, aa)
    assert r_both.code != 0, r_both.out
    assert str.contains(r_both.err, "error[strict_prod]:"), r_both.err
    assert str.contains(r_both.err, "error[grant_lock_attestation]:"), r_both.err
}

test "git dependencies must pin a full 40-character commit SHA under strict-prod" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_git_pin_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    let aa = audit_args()
    let sha40 = "0123456789abcdef0123456789abcdef01234567"

    let short_manifest = "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    deps: {\n        \"extra\": Dep { git: \"https://example.com/grace/extra.git\", rev: \"9f8e7d6c\", caps: [], ffi: .Deny }\n    }\n}\n"
    setup(dir, short_manifest)
    let _ = fs.write_text(fs.path_join(dir, "src/main.grace"), "fn main() -> i64 { 0 }\n")
    let r_short = run_cmd(gbin, dir, cache, aa)
    assert r_short.code != 0, r_short.out
    assert str.contains(r_short.err, "grant_lock_attestation"), r_short.err
    assert str.contains(r_short.err, "non-pinned rev"), r_short.err

    let pinned_manifest = str.concat(
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    deps: {\n        \"extra\": Dep { git: \"https://example.com/grace/extra.git\", rev: \"",
        str.concat(sha40, "\", caps: [], ffi: .Deny }\n    }\n}\n"))

    let _ = fs.write_text(fs.path_join(dir, "package.grace"), pinned_manifest)
    let r_pin = run_cmd(gbin, dir, cache, aa)
    assert r_pin.code == 0, str.concat(r_pin.err, r_pin.out)
}
