// tests/pkg_fetch_safety_tests.grace — Defensive checks for git dependency
// arguments. No network and no attack payload.

use std.fs
use std.str
use std.sys
use compiler.pkg.{
    pkg_ast_parse_kind, pkg_ast_format_path_error, pkg_git_url_ok, pkg_git_ref_ok,
    pkg_github_slug_ok, pkg_git_clone_argv, pkg_git_checkout_argv, pkg_fetch_git
}

fn grace_bin() -> str with fs.Read {
    let raw = sys.env("GRACE_TEST_BIN") ?? "./build/grace"
    let abs = fs.abs_path(raw)
    if fs.is_file(abs) { return abs }
    let exe = str.concat(abs, ".exe")
    if fs.is_file(exe) { return exe }
    abs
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

fn manifest(entry: str, dep_body: str) -> str {
    "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"" + entry + "\"\n    caps: []\n    ffi: .Deny\n    deps: {\n        \"extra\": " + dep_body + "\n    }\n}\n"
}

fn manifest_err(take src: str) -> str {
    pkg_ast_format_path_error("package.grace", pkg_ast_parse_kind(take src, "Package"))
}

fn argv_index(argv: StrVec, token: str) -> i64 {
    var i: i64 = 0
    while i < argv.len() {
        if str.eq(argv.get(i), token) { return i }
        i += 1
    }
    -1
}

fn argv_after_is(argv: StrVec, token: str, value: str) -> bool {
    let d = argv_index(argv, token)
    if d < 0 || d + 1 >= argv.len() { return false }
    let a = argv.get(d + 1)
    str.eq(a, value) && str.len(a) > 0 && str.byte_at(a, 0) != 45
}

fn checkout_argv_ok(argv: StrVec, gref: str) -> bool {
    let n = argv.len()
    n >= 2 && str.eq(argv.get(n - 1), "--") && str.eq(argv.get(n - 2), gref) &&
        argv_index(argv, "--") == n - 1 && str.byte_at(gref, 0) != 45
}

/// True when neither the authority nor the host after its last `@` can be read as an option.
fn authority_safe(auth: str) -> bool {
    var host_start: i64 = 0
    var i: i64 = 0
    while i < str.len(auth) {
        if str.byte_at(auth, i) == 64 { host_start = i + 1 }
        i += 1
    }
    if host_start >= str.len(auth) { return false }
    str.byte_at(auth, 0) != 45 && str.byte_at(auth, host_start) != 45
}

fn file_url(path: str) -> str with fs.Read {
    let norm = str.replace_all(fs.abs_path(path), "\\", "/")
    if str.starts_with(norm, "//") { return "file:" + norm }
    if str.starts_with(norm, "/") { return "file://" + norm }
    "file:///" + norm
}

fn git_at(repo: str, args: StrVec) -> CmdRes with fs.Read + fs.Write {
    var argv = StrVec.new()
    argv.push("git")
    argv.push("-C")
    argv.push(repo)
    var i: i64 = 0
    while i < args.len() {
        argv.push(args.get(i))
        i += 1
    }
    let rc = sys.exec_capture(argv)
    CmdRes { code: rc, out: sys.last_stdout(), err: sys.last_stderr() }
}

fn git_args(repo: str, a: str, b: str, c: str) -> CmdRes with fs.Read + fs.Write {
    var args = StrVec.new()
    if str.len(a) > 0 { args.push(a) }
    if str.len(b) > 0 { args.push(b) }
    if str.len(c) > 0 { args.push(c) }
    git_at(repo, args)
}

fn init_local_repo(repo: str) -> str with fs.Read + fs.Write {
    let _ = fs.mkdir_all(fs.path_join(repo, "src"))
    let _ = fs.write_text(fs.path_join(repo, "src/lib.grace"), "pub fn ping() -> i64 { 1 }\n")
    let _ = fs.write_text(fs.path_join(repo, "package.grace"),
        "Package {\n    name: \"extra\"\n    version: \"0.1.0\"\n    entry: \"src/lib.grace\"\n}\n")
    assert git_args(repo, "init", "-q", "").code == 0
    assert git_args(repo, "config", "user.email", "t@example.com").code == 0
    assert git_args(repo, "config", "user.name", "Grace").code == 0
    assert git_args(repo, "config", "commit.gpgsign", "false").code == 0
    assert git_args(repo, "config", "tag.gpgsign", "false").code == 0
    var add = StrVec.new()
    add.push("add")
    add.push(".")
    assert git_at(repo, add).code == 0
    var commit = StrVec.new()
    commit.push("commit")
    commit.push("-q")
    commit.push("-m")
    commit.push("v1")
    assert git_at(repo, commit).code == 0
    var tag = StrVec.new()
    tag.push("tag")
    tag.push("v1")
    assert git_at(repo, tag).code == 0
    var branch = StrVec.new()
    branch.push("branch")
    branch.push("topic")
    assert git_at(repo, branch).code == 0
    var rev = StrVec.new()
    rev.push("rev-parse")
    rev.push("HEAD")
    let parsed = git_at(repo, rev)
    assert parsed.code == 0, parsed.err
    let first = str.trim(parsed.out)
    let _ = fs.write_text(fs.path_join(repo, "src/lib.grace"), "pub fn ping() -> i64 { 2 }\n")
    assert git_at(repo, add).code == 0
    var later = StrVec.new()
    later.push("commit")
    later.push("-q")
    later.push("-m")
    later.push("later")
    assert git_at(repo, later).code == 0
    let tip = git_at(repo, rev)
    assert tip.code == 0, tip.err
    assert !str.eq(str.trim(tip.out), first), tip.out
    first
}

test "flag-shaped dependency fields fail closed with manifest_parse" {
    var bodies = StrVec.new()
    bodies.push("Dep { git: \"--upload-pack=calc\" }")
    bodies.push("Dep { git: \"-c\" }")
    bodies.push("Dep { git: \"ext::helper\" }")
    bodies.push("Dep { git: \"fd::7\" }")
    bodies.push("Dep { git: \"ftp://example.com/repo.git\" }")
    bodies.push("Dep { git: \"ssh://user@-bad.example/repo.git\" }")
    bodies.push("Dep { git: \"ssh://-oProxyCommand=calc@example.com/repo.git\" }")
    bodies.push("Dep { git: \"ssh://@example.com/repo.git\" }")
    bodies.push("Dep { git: \"ssh://user@a:b@-oProxyCommand=calc/repo.git\" }")
    bodies.push("Dep { git: \"git@a@-host:repo.git\" }")
    bodies.push("Dep { git: \"git@host::path\" }")
    bodies.push("Dep { github: \"-owner/repo\" }")
    bodies.push("Dep { github: \"owner/-repo\" }")
    bodies.push("Dep { github: \"owner/repo/extra\" }")
    bodies.push("Dep { github: \"noslash\" }")
    bodies.push("Dep { github: \"../evil\" }")
    bodies.push("Dep { git: \"https://example.com/grace/extra.git\", rev: \"--detach\" }")
    bodies.push("Dep { git: \"https://example.com/grace/extra.git\", tag: \"-b\" }")
    bodies.push("Dep { git: \"https://example.com/grace/extra.git\", branch: \"--orphan\" }")
    var i: i64 = 0
    while i < bodies.len() {
        let err = manifest_err(manifest("src/main.grace", bodies.get(i)))
        assert str.contains(err, "error[manifest_parse]"), err
        i += 1
    }
    assert !pkg_git_url_ok("--upload-pack=calc")
    assert !pkg_git_url_ok("ext::helper")
    assert !pkg_git_url_ok("ssh://user@-bad.example/repo.git")
    assert !pkg_git_url_ok("ssh://-oProxyCommand=calc@example.com/repo.git")
    assert !pkg_git_url_ok("ssh://@example.com/repo.git")
    assert !pkg_git_url_ok("ssh://user@a:b@-oProxyCommand=calc/repo.git")
    assert !pkg_git_url_ok("https://example.com:notaport/repo.git")
    assert !pkg_git_url_ok("git@a@-host:repo.git")
    assert !pkg_git_url_ok("git@host::path")
    assert !pkg_git_ref_ok("--detach")
    assert !pkg_github_slug_ok("-owner/repo")

    let base = fs.path_join(sys.temp_dir(), "grace_pkg_fetch_neg_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let _ = fs.mkdir_all(base)
    let had_cache = sys.has_env("GRACE_CACHE_DIR")
    let old_cache = if had_cache { sys.env("GRACE_CACHE_DIR") } else { "" }
    defer {
        if had_cache { let _ = sys.set_env("GRACE_CACHE_DIR", old_cache) }
        else { let _ = sys.unset_env("GRACE_CACHE_DIR") }
    }
    let cache = fs.path_join(base, "cache")
    let _ = sys.set_env("GRACE_CACHE_DIR", cache)
    let sha = pkg_fetch_git("extra", "--upload-pack=calc", "main", "")
    assert str.len(sha) == 0, sha
    assert !fs.is_dir(fs.path_join(cache, "pkgs")), "refused fetch must not create a git cache"
}

test "documented git and github forms parse and place urls and refs after option terminators" {
    let good_err = manifest_err(manifest("src/main.grace", "Dep { git: \"https://example.com/grace/extra.git\", rev: \"9f8e7d6c5b\", tag: \"v0.1.0\", branch: \"main\" }"))
    assert str.len(good_err) == 0, good_err
    let gh_err = manifest_err(manifest("src/lib.grace", "Dep { github: \"egoist/grace-slug\", tag: \"v0.1.0\" }"))
    assert str.len(gh_err) == 0, gh_err
    assert pkg_git_url_ok("https://example.com/grace/extra.git")
    assert pkg_git_url_ok("http://example.com/repo.git")
    assert pkg_git_url_ok("git://example.com/repo.git")
    assert pkg_git_url_ok("ssh://git@example.com/repo.git")
    assert pkg_git_url_ok("ssh://git@example.com:22/repo.git")
    assert pkg_git_url_ok("https://example.com:443/repo.git")
    assert pkg_git_url_ok("file:///tmp/repo.git")
    assert pkg_git_url_ok("git@github.com:egoist/grace.git")
    assert pkg_github_slug_ok("egoist/grace-slug")
    assert pkg_git_ref_ok("v0.1.0")
    assert pkg_git_ref_ok("v1")
    assert pkg_git_ref_ok("main")

    let url = "https://example.com/grace/extra.git"
    let clone_argv = pkg_git_clone_argv(url, "/tmp/grace-pkg-dest")
    assert argv_after_is(clone_argv, "--", url)
    let co_argv = pkg_git_checkout_argv("/tmp/grace-pkg-dest", "v0.1.0")
    assert checkout_argv_ok(co_argv, "v0.1.0")
}

test "local file git fetch checks out a branch, tag, and commit" {
    let base = fs.path_join(sys.temp_dir(), "grace_pkg_realgit_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let repo = fs.path_join(base, "repo")
    let expected = init_local_repo(repo)
    assert str.len(expected) == 40, expected
    let url = file_url(repo)
    assert pkg_git_url_ok(url), url
    let had_cache = sys.has_env("GRACE_CACHE_DIR")
    let old_cache = if had_cache { sys.env("GRACE_CACHE_DIR") } else { "" }
    defer {
        if had_cache { let _ = sys.set_env("GRACE_CACHE_DIR", old_cache) }
        else { let _ = sys.unset_env("GRACE_CACHE_DIR") }
    }
    let cache = fs.path_join(base, "cache")
    let _ = sys.set_env("GRACE_CACHE_DIR", cache)
    let by_tag = pkg_fetch_git("extra", url, "v1", "")
    assert str.eq(by_tag, expected), by_tag
    let pkgs = fs.list_dir(fs.path_join(cache, "pkgs"))
    assert pkgs.len() >= 2, "tag fetch should also fill the commit cache"
    var hi: i64 = 0
    while hi < pkgs.len() {
        let dir = fs.path_join(fs.path_join(cache, "pkgs"), pkgs.get(hi))
        var rev = StrVec.new()
        rev.push("rev-parse")
        rev.push("HEAD")
        let head = git_at(dir, rev)
        assert head.code == 0, head.err
        assert str.eq(str.trim(head.out), expected), head.out
        let fetched = fs.read_text(fs.path_join(dir, "src/lib.grace"))
        assert str.contains(fetched, "{ 1 }"), fetched
        assert !str.contains(fetched, "{ 2 }"), fetched
        hi += 1
    }
    let by_branch = pkg_fetch_git("extra", url, "topic", "")
    assert str.eq(by_branch, expected), by_branch
    let by_sha = pkg_fetch_git("extra", url, expected, "")
    assert str.eq(by_sha, expected), by_sha
}

test "no accepted url or ref can be read as a git option" {
    var schemes = StrVec.new()
    schemes.push("https")
    schemes.push("http")
    schemes.push("git")
    schemes.push("ssh")
    schemes.push("file")
    schemes.push("ext")
    schemes.push("fd")
    schemes.push("ftp")
    var si: i64 = 0
    while si < schemes.len() {
        let scheme = schemes.get(si)
        let url = scheme + "://example.com/repo.git"
        let allowed = str.eq(scheme, "https") || str.eq(scheme, "http") || str.eq(scheme, "git") ||
            str.eq(scheme, "ssh") || str.eq(scheme, "file")
        assert pkg_git_url_ok(url) == allowed, url
        if allowed {
            assert argv_after_is(pkg_git_clone_argv(url, "/tmp/grace-pkg-dest"), "--", url)
        }
        si += 1
    }
    // Every string of 1 to 5 characters over `alph`, as a ref, as a whole URL, and as the
    // authority of each network URL form.
    let alph = "-@:/.a"
    let base = str.len(alph)
    var tried: i64 = 0
    var refs_ok: i64 = 0
    var urls_ok: i64 = 0
    var size: i64 = 1
    var total = base
    while size <= 5 {
        var k: i64 = 0
        while k < total {
            var s: str = ""
            var rest = k
            var d: i64 = 0
            while d < size {
                let c = rest % base
                s = s + str.slice(alph, c, c + 1)
                rest = rest / base
                d += 1
            }
            if pkg_git_ref_ok(s) {
                assert checkout_argv_ok(pkg_git_checkout_argv("/tmp/grace-pkg-dest", s), s), s
                refs_ok += 1
            }
            assert !pkg_git_url_ok(s), s
            let slash = str.find(s, "/")
            let auth = if slash < 0 { str.concat(s, "") } else { str.slice(s, 0, slash) }
            var fi: i64 = 0
            while fi < 4 {
                let url = schemes.get(fi) + "://" + s + "/r"
                if pkg_git_url_ok(url) {
                    assert authority_safe(auth), url
                    assert argv_after_is(pkg_git_clone_argv(url, "/tmp/grace-pkg-dest"), "--", url)
                    urls_ok += 1
                }
                fi += 1
            }
            let scp = "git@" + s + ":r"
            if pkg_git_url_ok(scp) {
                let colon = str.find(s, ":")
                let host = if colon < 0 { str.concat(s, "") } else { str.slice(s, 0, colon) }
                assert authority_safe(host), scp
                assert argv_after_is(pkg_git_clone_argv(scp, "/tmp/grace-pkg-dest"), "--", scp)
                urls_ok += 1
            }
            tried += 1
            k += 1
        }
        size += 1
        total = total * base
    }
    assert tried == 9330
    assert refs_ok > 0 && urls_ok > 0
}

test "grace check and grace add reject flag-shaped manifests before git runs" {
    let gbin = grace_bin()
    let base = fs.path_join(sys.temp_dir(), "grace_pkg_cli_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let bad = fs.path_join(base, "bad")
    let good = fs.path_join(base, "good")
    let cache = fs.path_join(base, "cache")
    let _ = fs.mkdir_all(fs.path_join(bad, "src"))
    let _ = fs.mkdir_all(fs.path_join(good, "src"))
    let _ = fs.write_text(fs.path_join(bad, "src/main.grace"), "fn main() -> i64 { 0 }\n")
    let _ = fs.write_text(fs.path_join(good, "src/main.grace"), "fn main() -> i64 { 0 }\n")
    let bad_src = manifest("src/main.grace", "Dep { git: \"--upload-pack=calc\" }")
    let _ = fs.write_text(fs.path_join(bad, "package.grace"), bad_src)
    let _ = fs.write_text(fs.path_join(good, "package.grace"),
        manifest("src/main.grace", "Dep { git: \"https://example.com/grace/extra.git\", tag: \"v1\" }"))
    var args = StrVec.new()
    args.push("check")
    args.push("src/main.grace")
    let r_bad = run_cmd(gbin, bad, cache, args)
    assert r_bad.code != 0, r_bad.out
    assert str.contains(r_bad.err, "error[manifest_parse]"), r_bad.err
    let r_good = run_cmd(gbin, good, cache, args)
    assert r_good.code == 0, str.concat(r_good.err, r_good.out)

    let before = fs.read_text(fs.path_join(good, "package.grace"))
    var add_bad = StrVec.new()
    add_bad.push("add")
    add_bad.push("github:-owner/repo")
    let r_add = run_cmd(gbin, good, cache, add_bad)
    assert r_add.code != 0, r_add.out
    assert str.eq(fs.read_text(fs.path_join(good, "package.grace")), before)
    var add_scheme = StrVec.new()
    add_scheme.push("add")
    add_scheme.push("git://example.com/repo")
    add_scheme.push("--tag")
    add_scheme.push("-b")
    let r_scheme = run_cmd(gbin, good, cache, add_scheme)
    assert r_scheme.code != 0, r_scheme.out
    assert !str.contains(r_scheme.err, "local package path not found"), r_scheme.err
    assert str.eq(fs.read_text(fs.path_join(good, "package.grace")), before)
    var add_empty = StrVec.new()
    add_empty.push("add")
    add_empty.push("github:egoist/grace-slug")
    add_empty.push("--tag")
    add_empty.push("")
    let r_empty = run_cmd(gbin, good, cache, add_empty)
    assert r_empty.code != 0, r_empty.out
    assert str.eq(fs.read_text(fs.path_join(good, "package.grace")), before)
}
