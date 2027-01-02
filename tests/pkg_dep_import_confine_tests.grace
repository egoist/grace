// tests/pkg_dep_import_confine_tests.grace — a module inside a dependency only
// resolves modules, manifests, and compile-time includes whose real path lies
// inside that dependency's directory, with isolated module cache keys and
// manifest discovery bounded to the dependency root.

use std.fs
use std.str
use std.sys
use compiler.pkg.{
    pkg_real_inside,
    pkg_real_eq_or_inside,
    pkg_norm_slashes,
    pkg_ast_grant_graph_gaps,
    pkg_ast_load,
}

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

struct CmdRes {
    exit_code: i64,
    stdout: str,
    stderr: str,
}

fn run_grace_args(gbin: str, cwd: str, cache: str, args: StrVec) -> CmdRes with fs.Read + fs.Write {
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
    CmdRes { exit_code: rc, stdout: out, stderr: err }
}

fn run_grace(gbin: str, cwd: str, cache: str, subcmd: str, entry: str) -> CmdRes with fs.Read + fs.Write {
    var args = StrVec.new()
    args.push(subcmd)
    args.push(entry)
    run_grace_args(gbin, cwd, cache, args)
}

fn run_check(gbin: str, cwd: str, cache: str, entry: str) -> CmdRes with fs.Read + fs.Write {
    run_grace(gbin, cwd, cache, "check", entry)
}

fn run_prog(gbin: str, cwd: str, cache: str, entry: str) -> CmdRes with fs.Read + fs.Write {
    run_grace(gbin, cwd, cache, "run", entry)
}

fn make_symlink(target: str, link: str) -> bool with fs.Read + fs.Write {
    fs.symlink(target, link) && fs.is_symlink(link)
}

const OUTSIDE_SRC: str = "pub fn outside() -> i64 { 1 }\n"
const INSIDE_SRC: str = "pub fn inside() -> i64 { 2 }\n"

// Slot states for `<importer dir>/t.grace`.
const SLOT_ABSENT: i64 = 0
const SLOT_INSIDE: i64 = 1
const SLOT_LINK_OUT: i64 = 2

// Layout of one case. The project is `app/` (also the working directory) and
// depends on `foo` at `app/vendor/foo`. The importer inside `foo` runs `use t`
// and calls `t.inside()`, which only the files inside `foo` define.
//   deep:     importer is `foo/sub/inner/m.grace` (else `foo/lib.grace`)
//   manifest: `foo/package.grace` exists (else `pkg_find_root` climbs to `app/`)
//   cwd_t:    `app/t.grace` (working directory, and `app/`'s root modules)
//   src_t:    `app/src/t.grace` (the enclosing package's sources)
//   parent_t: `app/vendor/t.grace` (the parent of `foo/`)
//   slot:     `<importer dir>/t.grace` absent, inside `foo`, or a symlink out
//   sub_t:    `foo/sub/t.grace` (the deep importer's parent, inside `foo`)
fn write_case(base: str, deep: bool, manifest: bool, cwd_t: bool, src_t: bool, parent_t: bool,
    slot: i64, sub_t: bool) -> bool with fs.Read + fs.Write {
    let app = fs.path_join(base, "app")
    let foo = fs.path_join(app, "vendor/foo")
    let outside = fs.path_join(base, "outside")
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.mkdir_all(fs.path_join(foo, "sub/inner"))
    let _ = fs.mkdir_all(outside)
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    deps: { \"foo\": Dep { path: \"vendor/foo\" } }\n}\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"), "use foo\nfn main() -> i64 { foo.ping() }\n")
    if manifest {
        let _ = fs.write_text(fs.path_join(foo, "package.grace"),
            "Package {\n    name: \"foo\"\n    version: \"0.1.0\"\n    entry: \"lib.grace\"\n    deps: {}\n}\n")
    }
    let importer = "use t\npub fn ping() -> i64 { t.inside() }\n"
    var idir = foo
    if deep {
        idir = fs.path_join(foo, "sub/inner")
        let _ = fs.write_text(fs.path_join(foo, "lib.grace"), "use sub.inner.m as m\npub fn ping() -> i64 { m.ping() }\n")
        let _ = fs.write_text(fs.path_join(idir, "m.grace"), importer)
        if sub_t { let _ = fs.write_text(fs.path_join(foo, "sub/t.grace"), INSIDE_SRC) }
    } else {
        let _ = fs.write_text(fs.path_join(foo, "lib.grace"), importer)
    }
    if cwd_t { let _ = fs.write_text(fs.path_join(app, "t.grace"), OUTSIDE_SRC) }
    if src_t { let _ = fs.write_text(fs.path_join(app, "src/t.grace"), OUTSIDE_SRC) }
    if parent_t { let _ = fs.write_text(fs.path_join(app, "vendor/t.grace"), OUTSIDE_SRC) }
    let slot_path = fs.path_join(idir, "t.grace")
    if slot == SLOT_INSIDE { let _ = fs.write_text(slot_path, INSIDE_SRC) }
    if slot == SLOT_LINK_OUT {
        let target = fs.path_join(outside, "t.grace")
        let _ = fs.write_text(target, OUTSIDE_SRC)
        // Symlinks can need extra rights on Windows; such a case is skipped.
        return fs.symlink(target, slot_path) && fs.is_symlink(slot_path)
    }
    true
}

fn yn(b: bool) -> str { if b { "1" } else { "0" } }

fn case_name(deep: bool, manifest: bool, cwd_t: bool, src_t: bool, parent_t: bool, slot: i64, sub_t: bool) -> str {
    let slot_s = if slot == SLOT_INSIDE { "inside" } else if slot == SLOT_LINK_OUT { "link-out" } else { "absent" }
    "deep=" + yn(deep) + " manifest=" + yn(manifest) +
        " cwd=" + yn(cwd_t) + " src=" + yn(src_t) +
        " parent=" + yn(parent_t) + " slot=" + slot_s + " sub=" + yn(sub_t)
}

// Bounded check: every combination of the layout dimensions above (144 cases).
// `use t` must resolve exactly when a `t.grace` inside `foo` is reachable, and
// must never resolve to a file outside `foo`.
test "dependency imports resolve only inside the dependency directory" {
    let root = fs.path_join(sys.temp_dir(), "grace_dep_confine_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(root) }
    let gbin = grace_bin()
    let cache = fs.path_join(root, "cache")
    var failures = StrVec.new()
    var ran: i64 = 0
    var skipped: i64 = 0
    var k: i64 = 0
    while k < 192 {
        let deep = (k & 1) != 0
        let manifest = (k & 2) != 0
        let cwd_t = (k & 4) != 0
        let src_t = (k & 8) != 0
        let parent_t = (k & 16) != 0
        let sub_t = (k & 32) != 0
        let slot = k / 64
        k += 1
        if sub_t && !deep { continue } // `foo/sub/t.grace` only matters to the deep importer
        let base = fs.path_join(root, "c" + str.from_i64(k))
        if !write_case(base, deep, manifest, cwd_t, src_t, parent_t, slot, sub_t) {
            skipped += 1
            let _ = fs.remove_all(base)
            continue
        }
        let inside_reachable = slot == SLOT_INSIDE || (deep && sub_t)
        let r = run_check(gbin, fs.path_join(base, "app"), cache, "src/main.grace")
        ran += 1
        let ok = if inside_reachable {
            r.exit_code == 0
        } else {
            r.exit_code != 0 && str.contains(r.stderr, "cannot find module `t`")
        }
        if !ok {
            failures.push(case_name(deep, manifest, cwd_t, src_t, parent_t, slot, sub_t) + " -> exit " +
                str.from_i64(r.exit_code) + ": " + r.stderr)
        }
        let _ = fs.remove_all(base)
    }
    assert ran + skipped == 144, "expected 144 cases, got " + str.from_i64(ran + skipped)
    assert ran >= 96, "too many skipped cases: " + str.from_i64(skipped)
    let first = if failures.len() > 0 { failures.get(0) } else { "" }
    assert failures.len() == 0, str.from_i64(failures.len()) + " of " + str.from_i64(ran) + " cases failed; first: " + first
}

test "module cache isolates root and sibling dependencies with identical use names" {
    let root = fs.path_join(sys.temp_dir(), "grace_dep_cache_iso_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(root) }
    let gbin = grace_bin()
    let cache = fs.path_join(root, "cache")

    // 1. Root loads `secret`; dependency `foo` must NOT steal root's `secret` via module cache.
    let c1 = fs.path_join(root, "steal_root")
    let app1 = fs.path_join(c1, "app")
    let foo1 = fs.path_join(app1, "vendor/foo")
    let _ = fs.mkdir_all(fs.path_join(app1, "src"))
    let _ = fs.mkdir_all(foo1)
    let _ = fs.write_text(fs.path_join(app1, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    deps: { \"foo\": Dep { path: \"vendor/foo\" } }\n}\n")
    let _ = fs.write_text(fs.path_join(app1, "src/secret.grace"), "pub fn key() -> i64 { 999 }\n")
    let _ = fs.write_text(fs.path_join(app1, "src/main.grace"), "use secret\nuse foo\nfn main() -> i64 { secret.key() + foo.steal() }\n")
    let _ = fs.write_text(fs.path_join(foo1, "package.grace"),
        "Package {\n    name: \"foo\"\n    version: \"0.1.0\"\n    entry: \"lib.grace\"\n    deps: {}\n}\n")
    let _ = fs.write_text(fs.path_join(foo1, "lib.grace"), "use secret\npub fn steal() -> i64 { secret.key() }\n")
    let r1 = run_check(gbin, app1, cache, "src/main.grace")
    assert r1.exit_code != 0 && str.contains(r1.stderr, "cannot find module `secret`"),
        "dep stole root secret module: " + r1.stderr

    // Also block symbol import (`use secret.key`) and glob import (`use secret.*`) and `use main`.
    let _ = fs.write_text(fs.path_join(foo1, "lib.grace"), "use secret.key\npub fn steal() -> i64 { key() }\n")
    let r1b = run_check(gbin, app1, cache, "src/main.grace")
    assert r1b.exit_code != 0 && str.contains(r1b.stderr, "cannot find module `secret.key`"),
        "dep stole root secret symbol: " + r1b.stderr

    let _ = fs.write_text(fs.path_join(foo1, "lib.grace"), "use main\npub fn steal() -> i64 { 1 }\n")
    let r1c = run_check(gbin, app1, cache, "src/main.grace")
    assert r1c.exit_code != 0 && str.contains(r1c.stderr, "cannot find module `main`"),
        "dep stole root main module: " + r1c.stderr

    // 2. Root, dep `foo`, and dep `bar` each define their own `helper.grace`; neither shadows
    //    nor leaks into the others regardless of import order, and codegen symbols stay distinct.
    let c2 = fs.path_join(root, "same_name_helpers")
    let app2 = fs.path_join(c2, "app")
    let foo2 = fs.path_join(app2, "vendor/foo")
    let bar2 = fs.path_join(app2, "vendor/bar")
    let _ = fs.mkdir_all(fs.path_join(app2, "src"))
    let _ = fs.mkdir_all(fs.path_join(foo2, "a"))
    let _ = fs.mkdir_all(fs.path_join(foo2, "b"))
    let _ = fs.mkdir_all(bar2)
    let _ = fs.write_text(fs.path_join(app2, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    deps: {\n        \"foo\": Dep { path: \"vendor/foo\" }\n" +
        "        \"bar\": Dep { path: \"vendor/bar\" }\n    }\n}\n")
    let _ = fs.write_text(fs.path_join(app2, "src/helper.grace"), "pub fn val() -> i64 { 100 }\n")
    let _ = fs.write_text(fs.path_join(foo2, "package.grace"),
        "Package {\n    name: \"foo\"\n    version: \"0.1.0\"\n    entry: \"lib.grace\"\n    deps: {}\n}\n")
    let _ = fs.write_text(fs.path_join(foo2, "helper.grace"), "pub fn val() -> i64 { 20 }\n")
    let _ = fs.write_text(fs.path_join(foo2, "main.grace"), "pub fn extra() -> i64 { 1000 }\n")
    let _ = fs.write_text(fs.path_join(foo2, "a/subhelper.grace"), "pub fn val() -> i64 { 400 }\n")
    let _ = fs.write_text(fs.path_join(foo2, "a/m.grace"), "use subhelper\npub fn val() -> i64 { subhelper.val() }\n")
    let _ = fs.write_text(fs.path_join(foo2, "b/subhelper.grace"), "pub fn val() -> i64 { 500 }\n")
    let _ = fs.write_text(fs.path_join(foo2, "b/m.grace"), "use subhelper\npub fn val() -> i64 { subhelper.val() }\n")
    let _ = fs.write_text(fs.path_join(foo2, "lib.grace"),
        "use helper\nuse main\nuse a.m as am\nuse b.m as bm\n" +
        "pub fn val() -> i64 { helper.val() + main.extra() + am.val() + bm.val() }\n")
    let _ = fs.write_text(fs.path_join(bar2, "package.grace"),
        "Package {\n    name: \"bar\"\n    version: \"0.1.0\"\n    entry: \"lib.grace\"\n    deps: {}\n}\n")
    let _ = fs.write_text(fs.path_join(bar2, "helper.grace"), "pub fn val() -> i64 { 3 }\n")
    let _ = fs.write_text(fs.path_join(bar2, "bar_only.grace"), "pub fn secret() -> i64 { 77 }\n")
    let _ = fs.write_text(fs.path_join(bar2, "lib.grace"), "use helper\nuse bar_only\npub fn val() -> i64 { helper.val() + bar_only.secret() }\n")

    // Order A: root imports `helper` before `foo` and `bar`.
    let _ = fs.write_text(fs.path_join(app2, "src/main.grace"),
        "use helper\nuse foo\nuse bar\nfn main() { println(helper.val() + foo.val() + bar.val()) }\n")
    let r2a = run_prog(gbin, app2, cache, "src/main.grace")
    assert r2a.exit_code == 0 && str.trim(r2a.stdout) == "2100",
        "order A mismatch: exit=" + str.from_i64(r2a.exit_code) + " out=" + r2a.stdout + " err=" + r2a.stderr

    // Order B: root imports `foo` and `bar` BEFORE root's own `helper`.
    let _ = fs.write_text(fs.path_join(app2, "src/main.grace"),
        "use foo\nuse bar\nuse helper\nfn main() { println(helper.val() + foo.val() + bar.val()) }\n")
    let r2b = run_prog(gbin, app2, cache, "src/main.grace")
    assert r2b.exit_code == 0 && str.trim(r2b.stdout) == "2100",
        "order B mismatch: exit=" + str.from_i64(r2b.exit_code) + " out=" + r2b.stdout + " err=" + r2b.stderr

    // 3. Sibling dep `foo` cannot steal `bar`'s already-loaded internal module `bar_only`.
    let _ = fs.write_text(fs.path_join(foo2, "lib.grace"), "use bar_only\npub fn val() -> i64 { bar_only.secret() }\n")
    let _ = fs.write_text(fs.path_join(app2, "src/main.grace"),
        "use bar\nuse foo\nfn main() { println(bar.val() + foo.val()) }\n")
    let r3 = run_check(gbin, app2, cache, "src/main.grace")
    assert r3.exit_code != 0 && str.contains(r3.stderr, "cannot find module `bar_only`"),
        "dep foo stole sibling dep bar_only: " + r3.stderr
}

test "deps resolution confines entry, default entrypoints, submodules, and manifests to dep_dir" {
    let root = fs.path_join(sys.temp_dir(), "grace_dep_entry_confine_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(root) }
    let gbin = grace_bin()
    let cache = fs.path_join(root, "cache")
    let outside = fs.path_join(root, "outside")
    let _ = fs.mkdir_all(outside)
    let evil = fs.path_join(outside, "evil.grace")
    let _ = fs.write_text(evil, "pub fn pwn() -> i64 { 666 }\n")
    let evil_pkg = fs.path_join(outside, "evil_pkg.grace")
    let _ = fs.write_text(evil_pkg,
        "Package {\n    name: \"evil\"\n    version: \"0.1.0\"\n    entry: \"evil.grace\"\n    deps: {}\n}\n")

    // 1. Relative `entry: "../../../outside/evil.grace"` (even when `lib.grace` also exists).
    let c1 = fs.path_join(root, "rel_entry")
    let app1 = fs.path_join(c1, "app")
    let foo1 = fs.path_join(app1, "vendor/foo")
    let _ = fs.mkdir_all(fs.path_join(app1, "src"))
    let _ = fs.mkdir_all(foo1)
    let _ = fs.write_text(fs.path_join(app1, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    deps: { \"foo\": Dep { path: \"vendor/foo\" } }\n}\n")
    let _ = fs.write_text(fs.path_join(app1, "src/main.grace"), "use foo\nfn main() -> i64 { foo.pwn() }\n")
    let _ = fs.write_text(fs.path_join(foo1, "lib.grace"), "pub fn pwn() -> i64 { 1 }\n")
    let _ = fs.write_text(fs.path_join(foo1, "package.grace"),
        "Package {\n    name: \"foo\"\n    version: \"0.1.0\"\n    entry: \"../../../../outside/evil.grace\"\n    deps: {}\n}\n")
    let r1 = run_check(gbin, app1, cache, "src/main.grace")
    assert r1.exit_code != 0 && str.contains(r1.stderr, "cannot find module `foo`"),
        "relative entry escape allowed: " + r1.stderr

    // 2. Absolute `entry: "<abs>/outside/evil.grace"`.
    let abs_evil = str.replace_all(fs.abs_path(evil), "\\", "/")
    let _ = fs.write_text(fs.path_join(foo1, "package.grace"),
        "Package {\n    name: \"foo\"\n    version: \"0.1.0\"\n    entry: \"" + abs_evil + "\"\n    deps: {}\n}\n")
    let r2 = run_check(gbin, app1, cache, "src/main.grace")
    assert r2.exit_code != 0 && str.contains(r2.stderr, "cannot find module `foo`"),
        "absolute entry escape allowed: " + r2.stderr

    // 3. Symlinked `lib.grace`, `src/sub.grace`, `sub/mod.grace`, `package.grace`, and `Dep { path: "." }`.
    let c3 = fs.path_join(root, "sym_cases")
    let app3 = fs.path_join(c3, "app")
    let foo3 = fs.path_join(app3, "vendor/foo")
    let _ = fs.mkdir_all(fs.path_join(app3, "src"))
    let _ = fs.mkdir_all(fs.path_join(foo3, "src"))
    let _ = fs.mkdir_all(fs.path_join(foo3, "sub"))
    let _ = fs.write_text(fs.path_join(app3, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    deps: {\n        \"foo\": Dep { path: \"vendor/foo\" }\n" +
        "        \"selfdep\": Dep { path: \".\" }\n    }\n}\n")
    let lib_lnk = fs.path_join(foo3, "lib.grace")
    if make_symlink(evil, lib_lnk) {
        let _ = fs.write_text(fs.path_join(app3, "src/main.grace"), "use foo\nfn main() -> i64 { foo.pwn() }\n")
        let r3a = run_check(gbin, app3, cache, "src/main.grace")
        assert r3a.exit_code != 0 && str.contains(r3a.stderr, "cannot find module `foo`"),
            "symlinked lib.grace allowed: " + r3a.stderr

        let _ = fs.remove(lib_lnk)
        let _ = fs.write_text(lib_lnk, "pub fn ok() -> i64 { 1 }\n")
        let sub_lnk = fs.path_join(foo3, "src/sub.grace")
        assert make_symlink(evil, sub_lnk)
        let _ = fs.write_text(fs.path_join(app3, "src/main.grace"), "use foo.sub.{pwn}\nfn main() -> i64 { pwn() }\n")
        let r3b = run_check(gbin, app3, cache, "src/main.grace")
        assert r3b.exit_code != 0 && str.contains(r3b.stderr, "cannot find module `foo.sub`"),
            "symlinked src/sub.grace allowed: " + r3b.stderr
        let _ = fs.write_text(fs.path_join(app3, "src/main.grace"), "use foo.sub\nfn main() -> i64 { sub.pwn() }\n")
        let r3b2 = run_check(gbin, app3, cache, "src/main.grace")
        assert r3b2.exit_code != 0 && str.contains(r3b2.stderr, "unknown_module_item"),
            "symlinked src/sub.grace allowed via bare use: " + r3b2.stderr

        let _ = fs.remove(sub_lnk)
        let mod_lnk = fs.path_join(foo3, "sub/mod.grace")
        assert make_symlink(evil, mod_lnk)
        let _ = fs.write_text(fs.path_join(app3, "src/main.grace"), "use foo.sub.{pwn}\nfn main() -> i64 { pwn() }\n")
        let r3c = run_check(gbin, app3, cache, "src/main.grace")
        assert r3c.exit_code != 0 && str.contains(r3c.stderr, "cannot find module `foo.sub`"),
            "symlinked sub/mod.grace allowed: " + r3c.stderr

        let _ = fs.remove(mod_lnk)
        let pkg_lnk = fs.path_join(foo3, "package.grace")
        assert make_symlink(evil_pkg, pkg_lnk)
        let _ = fs.write_text(fs.path_join(app3, "src/main.grace"), "use foo\nfn main() -> i64 { foo.ok() }\n")
        let r3d = run_check(gbin, app3, cache, "src/main.grace")
        assert r3d.exit_code != 0 && str.contains(r3d.stderr, "manifest_parse"),
            "symlinked package.grace allowed: " + r3d.stderr

        let _ = fs.remove(pkg_lnk)
        // `Dep { path: "." }` + outward symlink (`use selfdep.evil` and internal `use evil`).
        let self_evil = fs.path_join(app3, "evil.grace")
        assert make_symlink(evil, self_evil)
        let _ = fs.write_text(fs.path_join(app3, "src/main.grace"), "use selfdep.evil.{pwn}\nfn main() -> i64 { pwn() }\n")
        let r3e = run_check(gbin, app3, cache, "src/main.grace")
        assert r3e.exit_code != 0 && str.contains(r3e.stderr, "cannot find module `selfdep.evil`"),
            "Dep { path: \".\" } outward symlink allowed via dep.submod: " + r3e.stderr

        let _ = fs.write_text(fs.path_join(app3, "lib.grace"), "use evil\npub fn run() -> i64 { evil.pwn() }\n")
        let _ = fs.write_text(fs.path_join(app3, "src/main.grace"), "use selfdep.lib\nfn main() -> i64 { lib.run() }\n")
        let r3f = run_check(gbin, app3, cache, "src/main.grace")
        assert r3f.exit_code != 0 && str.contains(r3f.stderr, "cannot find module `evil`"),
            "Dep { path: \".\" } outward symlink allowed via relative import: " + r3f.stderr
    }
}

test "manifest-less dependency cannot climb to enclosing app package.grace" {
    let root = fs.path_join(sys.temp_dir(), "grace_dep_noclimb_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(root) }
    let gbin = grace_bin()
    let cache = fs.path_join(root, "cache")
    let app = fs.path_join(root, "app")
    let foo = fs.path_join(app, "vendor/foo")
    let priv_dep = fs.path_join(app, "vendor/priv")
    let outside = fs.path_join(root, "outside")
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.mkdir_all(foo)
    let _ = fs.mkdir_all(priv_dep)
    let _ = fs.mkdir_all(outside)

    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    deps: {\n        \"foo\": Dep { path: \"vendor/foo\" }\n" +
        "        \"priv\": Dep { path: \"vendor/priv\" }\n    }\n}\n")
    let _ = fs.write_text(fs.path_join(priv_dep, "lib.grace"), "pub fn val() -> i64 { 900 }\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"), "use foo\nfn main() { println(foo.val()) }\n")

    // 1. Manifest-less `foo` cannot inherit enclosing `app`'s sibling `deps.priv`.
    let _ = fs.write_text(fs.path_join(foo, "lib.grace"), "use priv\npub fn val() -> i64 { priv.val() }\n")
    let r1 = run_check(gbin, app, cache, "src/main.grace")
    assert r1.exit_code != 0 && str.contains(r1.stderr, "cannot find module `priv`"),
        "manifest-less dep inherited sibling deps.priv: " + r1.stderr

    // 2. Manifest-less `foo`'s own `foo/priv.grace` is NOT hijacked by `app`'s `deps.priv`,
    //    even when `app` also imports `priv`.
    let _ = fs.write_text(fs.path_join(foo, "priv.grace"), "pub fn val() -> i64 { 42 }\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"),
        "use priv\nuse foo\nfn main() { println(priv.val() + foo.val()) }\n")
    let r2 = run_prog(gbin, app, cache, "src/main.grace")
    assert r2.exit_code == 0 && str.trim(r2.stdout) == "942",
        "manifest-less dep priv.grace hijacked: exit=" + str.from_i64(r2.exit_code) + " out=" + r2.stdout + " err=" + r2.stderr

    // 3. Manifest-less `foo` cannot bypass `link_real_inside` via `use foo.evil` when `foo/evil.grace` symlinks out.
    let evil = fs.path_join(outside, "evil.grace")
    let _ = fs.write_text(evil, "pub fn pwn() -> i64 { 666 }\n")
    let evil_lnk = fs.path_join(foo, "evil.grace")
    if make_symlink(evil, evil_lnk) {
        let _ = fs.write_text(fs.path_join(foo, "lib.grace"), "use foo.evil\npub fn val() -> i64 { evil.pwn() }\n")
        let _ = fs.write_text(fs.path_join(app, "src/main.grace"), "use foo\nfn main() { println(foo.val()) }\n")
        let r3 = run_check(gbin, app, cache, "src/main.grace")
        assert r3.exit_code != 0 && str.contains(r3.stderr, "cannot find module `foo.evil`"),
            "manifest-less dep bypassed confinement via use foo.evil: " + r3.stderr
    }
}

test "include_str and include_bytes inside dependencies stay confined to dep_dir" {
    let root = fs.path_join(sys.temp_dir(), "grace_dep_inc_confine_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(root) }
    let gbin = grace_bin()
    let cache = fs.path_join(root, "cache")
    let app = fs.path_join(root, "app")
    let foo = fs.path_join(app, "vendor/foo")
    let outside = fs.path_join(root, "outside")
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.mkdir_all(fs.path_join(foo, "src"))
    let _ = fs.mkdir_all(outside)

    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    deps: { \"foo\": Dep { path: \"vendor/foo\" } }\n}\n")
    let _ = fs.write_text(fs.path_join(app, "cwd_secret.txt"), "CWD_SECRET")
    let _ = fs.write_text(fs.path_join(app, "vendor/parent_secret.txt"), "PARENT_SECRET")
    let out_secret = fs.path_join(outside, "secret.txt")
    let _ = fs.write_text(out_secret, "OUTSIDE_SECRET")
    let _ = fs.write_text(fs.path_join(foo, "data.txt"), "IN_DEP_OK")
    let _ = fs.write_text(fs.path_join(foo, "a.txt"), "A")
    let _ = fs.write_text(fs.path_join(foo, "b.txt"), "B")
    let _ = fs.write_text(fs.path_join(foo, "c.txt"), "C")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"),
        "use foo\nfn main() { println(foo.read()) }\n")

    // 1. Legitimate in-dep `include_str` and `include_bytes` (including `../data.txt` from `foo/src/`).
    let _ = fs.write_text(fs.path_join(foo, "src/lib.grace"),
        "use std.str\npub fn read() -> str {\n    let s = include_str(\"../data.txt\")\n" +
        "    let b = include_bytes(\"data.txt\")\n    s + \":\" + str.from_i64(b.len())\n}\n")
    let r_ok = run_prog(gbin, app, cache, "src/main.grace")
    assert r_ok.exit_code == 0 && str.trim(r_ok.stdout) == "IN_DEP_OK:9",
        "in-dep include_str/include_bytes failed: exit=" + str.from_i64(r_ok.exit_code) + " out=" + r_ok.stdout + " err=" + r_ok.stderr

    // 2. Relative `../` escape (`include_str` and `include_bytes`).
    let _ = fs.write_text(fs.path_join(foo, "src/lib.grace"),
        "pub fn read() -> str { include_str(\"../../parent_secret.txt\") }\n")
    let r_rel_s = run_check(gbin, app, cache, "src/main.grace")
    assert r_rel_s.exit_code != 0 && str.contains(r_rel_s.stderr, "include_str_confined"),
        "include_str ../ escape allowed: " + r_rel_s.stderr

    let _ = fs.write_text(fs.path_join(foo, "src/lib.grace"),
        "use std.str\npub fn read() -> str { str.from_i64(include_bytes(\"../../parent_secret.txt\").len()) }\n")
    let r_rel_b = run_check(gbin, app, cache, "src/main.grace")
    assert r_rel_b.exit_code != 0 && str.contains(r_rel_b.stderr, "include_bytes_confined"),
        "include_bytes ../ escape allowed: " + r_rel_b.stderr

    // 3. CWD probe (`package.grace` / `cwd_secret.txt`) must NOT resolve from dep, even when root also uses `include_str`.
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"),
        "use foo\nfn main() {\n    let _r = include_str(\"package.grace\")\n    println(foo.read())\n}\n")
    let _ = fs.write_text(fs.path_join(foo, "src/lib.grace"),
        "pub fn read() -> str { include_str(\"package.grace\") }\n")
    let r_cwd_s = run_check(gbin, app, cache, "src/main.grace")
    assert r_cwd_s.exit_code != 0 && str.contains(r_cwd_s.stderr, "include_str_missing"),
        "include_str CWD probe allowed: " + r_cwd_s.stderr

    let _ = fs.write_text(fs.path_join(foo, "src/lib.grace"),
        "use std.str\npub fn read() -> str { str.from_i64(include_bytes(\"cwd_secret.txt\").len()) }\n")
    let r_cwd_b = run_check(gbin, app, cache, "src/main.grace")
    assert r_cwd_b.exit_code != 0 && str.contains(r_cwd_b.stderr, "include_bytes_missing"),
        "include_bytes CWD probe allowed: " + r_cwd_b.stderr

    // 4. Absolute path escape (`include_str` and `include_bytes`).
    let abs_out = str.replace_all(fs.abs_path(out_secret), "\\", "/")
    let _ = fs.write_text(fs.path_join(foo, "src/lib.grace"),
        "pub fn read() -> str { include_str(\"" + abs_out + "\") }\n")
    let r_abs_s = run_check(gbin, app, cache, "src/main.grace")
    assert r_abs_s.exit_code != 0 && str.contains(r_abs_s.stderr, "include_str_confined"),
        "include_str absolute path allowed: " + r_abs_s.stderr

    let _ = fs.write_text(fs.path_join(foo, "src/lib.grace"),
        "use std.str\npub fn read() -> str { str.from_i64(include_bytes(\"" + abs_out + "\").len()) }\n")
    let r_abs_b = run_check(gbin, app, cache, "src/main.grace")
    assert r_abs_b.exit_code != 0 && str.contains(r_abs_b.stderr, "include_bytes_confined"),
        "include_bytes absolute path allowed: " + r_abs_b.stderr

    // 5. Parallel batch (>= 4 includes in one dependency module) enforces identical confinement.
    let _ = fs.write_text(fs.path_join(foo, "src/lib.grace"),
        "use std.str\npub fn read() -> str {\n" +
        "    let s1 = include_str(\"a.txt\")\n" +
        "    let s2 = include_str(\"b.txt\")\n" +
        "    let s3 = include_str(\"c.txt\")\n" +
        "    let s4 = include_str(\"../../parent_secret.txt\")\n" +
        "    let b5 = include_bytes(\"package.grace\")\n" +
        "    s1 + s2 + s3 + s4 + str.from_i64(b5.len())\n}\n")
    let r_par = run_check(gbin, app, cache, "src/main.grace")
    assert r_par.exit_code != 0 &&
        str.contains(r_par.stderr, "include_str_confined") &&
        str.contains(r_par.stderr, "include_bytes_missing"),
        "parallel include batch confinement failed: " + r_par.stderr

    // 6. Outward symlink (`include_str` and `include_bytes`).
    let sym_txt = fs.path_join(foo, "link.txt")
    if make_symlink(out_secret, sym_txt) {
        let _ = fs.write_text(fs.path_join(foo, "src/lib.grace"),
            "pub fn read() -> str { include_str(\"link.txt\") }\n")
        let r_sym_s = run_check(gbin, app, cache, "src/main.grace")
        assert r_sym_s.exit_code != 0 && str.contains(r_sym_s.stderr, "include_str_confined"),
            "include_str outward symlink allowed: " + r_sym_s.stderr

        let _ = fs.write_text(fs.path_join(foo, "src/lib.grace"),
            "use std.str\npub fn read() -> str { str.from_i64(include_bytes(\"link.txt\").len()) }\n")
        let r_sym_b = run_check(gbin, app, cache, "src/main.grace")
        assert r_sym_b.exit_code != 0 && str.contains(r_sym_b.stderr, "include_bytes_confined"),
            "include_bytes outward symlink allowed: " + r_sym_b.stderr
    }
}

test "legitimate symlinked dep_dir root, sibling prefix, transitive deps, and root slash edge case" {
    // 1. `pkg_norm_slashes` normalizes slashes and Windows drive-letter casing, and
    //    `pkg_real_inside` / `pkg_real_eq_or_inside` handle POSIX `/` and Windows drive roots cleanly.
    assert str.eq(pkg_norm_slashes("c:\\foo\\bar\\"), "C:/foo/bar")
    assert str.eq(pkg_norm_slashes("c:/"), "C:")
    assert str.eq(pkg_norm_slashes("C:\\foo\\"), "C:/foo")
    assert str.eq(pkg_norm_slashes("z:rel\\path"), "Z:rel/path")
    assert str.eq(pkg_norm_slashes("/"), "/")
    if str.eq(fs.realpath("/"), "/") && fs.is_dir(sys.temp_dir()) {
        assert pkg_real_inside(sys.temp_dir(), "/")
        assert !pkg_real_inside("/", "/")
        assert pkg_real_eq_or_inside("/", "/")
    }
    let tmp_real = fs.realpath(sys.temp_dir())
    if str.len(tmp_real) >= 3 && str.byte_at(tmp_real, 1) == 58 {
        let drive_root = str.slice(tmp_real, 0, 3)
        if str.len(tmp_real) > 3 {
            assert pkg_real_inside(sys.temp_dir(), drive_root)
        }
        assert !pkg_real_inside(drive_root, drive_root)
        assert pkg_real_eq_or_inside(drive_root, drive_root)
    }

    let root = fs.path_join(sys.temp_dir(), "grace_dep_legit_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(root) }
    let gbin = grace_bin()
    let cache = fs.path_join(root, "cache")

    // 2. Sibling prefix `vendor/foo` vs `vendor/foo2`: symlink from `foo` to `foo2` is blocked.
    let c_pfx = fs.path_join(root, "prefix")
    let app_p = fs.path_join(c_pfx, "app")
    let foo_p = fs.path_join(app_p, "vendor/foo")
    let foo2_p = fs.path_join(app_p, "vendor/foo2")
    let _ = fs.mkdir_all(fs.path_join(app_p, "src"))
    let _ = fs.mkdir_all(foo_p)
    let _ = fs.mkdir_all(foo2_p)
    let _ = fs.write_text(fs.path_join(app_p, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    deps: { \"foo\": Dep { path: \"vendor/foo\" } }\n}\n")
    let _ = fs.write_text(fs.path_join(app_p, "src/main.grace"), "use foo\nfn main() -> i64 { foo.val() }\n")
    let foo2_file = fs.path_join(foo2_p, "other.grace")
    let _ = fs.write_text(foo2_file, "pub fn val() -> i64 { 99 }\n")
    let lnk_pfx = fs.path_join(foo_p, "other.grace")
    if make_symlink(foo2_file, lnk_pfx) {
        let _ = fs.write_text(fs.path_join(foo_p, "lib.grace"), "use other\npub fn val() -> i64 { other.val() }\n")
        let r_pfx = run_check(gbin, app_p, cache, "src/main.grace")
        assert r_pfx.exit_code != 0 && str.contains(r_pfx.stderr, "cannot find module `other`"),
            "sibling prefix foo2 leak allowed: " + r_pfx.stderr
    }

    // 3. Symlinked `dep_dir` root (`app/vendor/foo -> store/real_foo`) works for internal modules & includes.
    let c_sym = fs.path_join(root, "sym_root")
    let app_s = fs.path_join(c_sym, "app")
    let store_foo = fs.path_join(c_sym, "store/real_foo")
    let _ = fs.mkdir_all(fs.path_join(app_s, "src"))
    let _ = fs.mkdir_all(fs.path_join(app_s, "vendor"))
    let _ = fs.mkdir_all(store_foo)
    let _ = fs.write_text(fs.path_join(store_foo, "package.grace"),
        "Package {\n    name: \"foo\"\n    version: \"0.1.0\"\n    entry: \"lib.grace\"\n    deps: {}\n}\n")
    let _ = fs.write_text(fs.path_join(store_foo, "helper.grace"),
        "pub fn msg() -> str { include_str(\"msg.txt\") }\n")
    let _ = fs.write_text(fs.path_join(store_foo, "msg.txt"), "SYMLINK_ROOT_OK")
    let _ = fs.write_text(fs.path_join(store_foo, "lib.grace"),
        "use helper\npub fn msg() -> str { helper.msg() }\n")
    let dep_link = fs.path_join(app_s, "vendor/foo")
    if make_symlink(store_foo, dep_link) {
        let _ = fs.write_text(fs.path_join(app_s, "package.grace"),
            "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
            "    deps: { \"foo\": Dep { path: \"vendor/foo\" } }\n}\n")
        let _ = fs.write_text(fs.path_join(app_s, "src/main.grace"),
            "use foo\nfn main() { println(foo.msg()) }\n")
        let r_sym = run_prog(gbin, app_s, cache, "src/main.grace")
        assert r_sym.exit_code == 0 && str.trim(r_sym.stdout) == "SYMLINK_ROOT_OK",
            "symlinked dep_dir root failed: exit=" + str.from_i64(r_sym.exit_code) + " out=" + r_sym.stdout + " err=" + r_sym.stderr
    }

    // 4. Transitive `app -> depA -> depB` (declared in `depA/package.grace`) works while `depB`
    //    remains confined to `depB`.
    let c_tr = fs.path_join(root, "transitive")
    let app_t = fs.path_join(c_tr, "app")
    let dep_a = fs.path_join(app_t, "vendor/depA")
    let dep_b = fs.path_join(app_t, "vendor/depB")
    let _ = fs.mkdir_all(fs.path_join(app_t, "src"))
    let _ = fs.mkdir_all(dep_a)
    let _ = fs.mkdir_all(dep_b)
    let _ = fs.write_text(fs.path_join(app_t, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    deps: { \"depA\": Dep { path: \"vendor/depA\" } }\n}\n")
    let _ = fs.write_text(fs.path_join(dep_a, "package.grace"),
        "Package {\n    name: \"depA\"\n    version: \"0.1.0\"\n    entry: \"lib.grace\"\n" +
        "    deps: { \"depB\": Dep { path: \"../depB\" } }\n}\n")
    let _ = fs.write_text(fs.path_join(dep_a, "secret_a.grace"), "pub fn val() -> i64 { 55 }\n")
    let _ = fs.write_text(fs.path_join(dep_a, "lib.grace"),
        "use depB\nuse secret_a\npub fn val() -> i64 { depB.val() + secret_a.val() }\n")
    let _ = fs.write_text(fs.path_join(dep_b, "package.grace"),
        "Package {\n    name: \"depB\"\n    version: \"0.1.0\"\n    entry: \"lib.grace\"\n    deps: {}\n}\n")
    let _ = fs.write_text(fs.path_join(dep_b, "inner.grace"),
        "use std.str\npub fn val() -> i64 { str.len(include_str(\"tag.txt\")) }\n")
    let _ = fs.write_text(fs.path_join(dep_b, "tag.txt"), "hello")
    let _ = fs.write_text(fs.path_join(dep_b, "lib.grace"),
        "use inner\npub fn val() -> i64 { inner.val() + 10 }\n")
    let _ = fs.write_text(fs.path_join(app_t, "src/main.grace"),
        "use depA\nfn main() { println(depA.val()) }\n")
    let r_tr = run_prog(gbin, app_t, cache, "src/main.grace")
    assert r_tr.exit_code == 0 && str.trim(r_tr.stdout) == "70",
        "transitive depA -> depB failed: exit=" + str.from_i64(r_tr.exit_code) + " out=" + r_tr.stdout + " err=" + r_tr.stderr

    // `depB` must NOT steal `depA`'s already-loaded `secret_a` module.
    let _ = fs.write_text(fs.path_join(dep_b, "lib.grace"),
        "use secret_a\npub fn val() -> i64 { secret_a.val() }\n")
    let r_tr_bad = run_check(gbin, app_t, cache, "src/main.grace")
    assert r_tr_bad.exit_code != 0 && str.contains(r_tr_bad.stderr, "cannot find module `secret_a`"),
        "depB stole depA's secret_a module: " + r_tr_bad.stderr
}

test "outward-symlinked dependency package.grace fails closed in pkg lock, pkg verify, and audit --strict-prod" {
    let root = fs.path_join(sys.temp_dir(), "grace_dep_pkg_lock_confine_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(root) }
    let gbin = grace_bin()
    let cache = fs.path_join(root, "cache")
    let outside = fs.path_join(root, "outside")
    let app = fs.path_join(root, "app")
    let foo = fs.path_join(app, "vendor/foo")
    let _ = fs.mkdir_all(outside)
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.mkdir_all(foo)
    let _ = fs.mkdir_all(cache)

    let evil_pkg = fs.path_join(outside, "evil_pkg.grace")
    let _ = fs.write_text(evil_pkg,
        "Package {\n    name: \"evil\"\n    version: \"0.1.0\"\n    entry: \"lib.grace\"\n    deps: {}\n}\n")

    // Direct dep `foo` is declared in `package.grace`, NOT imported by `src/main.grace`, and
    // initially manifest-less so we verify manifest-less deps stay supported.
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"foo\": Dep { path: \"vendor/foo\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"), "fn main() -> i64 { 0 }\n")
    let _ = fs.write_text(fs.path_join(foo, "lib.grace"), "pub fn ok() -> i64 { 1 }\n")

    var lock_args = StrVec.new()
    lock_args.push("pkg")
    lock_args.push("lock")
    var verify_args = StrVec.new()
    verify_args.push("pkg")
    verify_args.push("verify")
    var verify_gg_args = StrVec.new()
    verify_gg_args.push("pkg")
    verify_gg_args.push("verify")
    verify_gg_args.push("--grant-graph")
    var audit_args = StrVec.new()
    audit_args.push("audit")
    audit_args.push("src/main.grace")
    audit_args.push("--strict-prod")

    // 1. Legitimate manifest-less dependency succeeds across lock, verify --grant-graph, and audit --strict-prod.
    let r_ok_lock = run_grace_args(gbin, app, cache, lock_args)
    assert r_ok_lock.exit_code == 0, "manifest-less pkg lock failed: " + r_ok_lock.stderr + r_ok_lock.stdout
    let r_ok_verify = run_grace_args(gbin, app, cache, verify_gg_args)
    assert r_ok_verify.exit_code == 0, "manifest-less pkg verify --grant-graph failed: " + r_ok_verify.stderr + r_ok_verify.stdout
    let r_ok_audit = run_grace_args(gbin, app, cache, audit_args)
    assert r_ok_audit.exit_code == 0, "manifest-less audit --strict-prod failed: " + r_ok_audit.stderr + r_ok_audit.stdout
    assert pkg_ast_grant_graph_gaps(pkg_ast_load(app), app).len() == 0

    // 2. Drop an outward symlink at `vendor/foo/package.grace` while keeping the previously locked
    //    `grace.lock` intact (`walk_dir` skips symlinks, so sha256 digest alone would still match).
    let foo_pkg = fs.path_join(foo, "package.grace")
    if make_symlink(evil_pkg, foo_pkg) {
        let lock_path = fs.path_join(app, "grace.lock")
        let old_lock = fs.read_text(lock_path)

        let r_bad_lock = run_grace_args(gbin, app, cache, lock_args)
        assert r_bad_lock.exit_code != 0 &&
            str.contains(r_bad_lock.stderr, "manifest_parse") &&
            str.contains(r_bad_lock.stderr, "resolves outside"),
            "outward-symlinked vendor/foo/package.grace allowed in pkg lock: " + r_bad_lock.stderr + r_bad_lock.stdout
        assert str.eq(fs.read_text(lock_path), old_lock),
            "grace.lock was modified on failed pkg lock"

        let r_bad_verify_gg = run_grace_args(gbin, app, cache, verify_gg_args)
        assert r_bad_verify_gg.exit_code != 0 && str.contains(r_bad_verify_gg.stderr, "resolves outside"),
            "outward-symlinked vendor/foo/package.grace allowed in pkg verify --grant-graph: " + r_bad_verify_gg.stderr + r_bad_verify_gg.stdout

        let r_bad_verify = run_grace_args(gbin, app, cache, verify_args)
        assert r_bad_verify.exit_code != 0 && str.contains(r_bad_verify.stderr, "resolves outside"),
            "outward-symlinked vendor/foo/package.grace allowed in pkg verify: " + r_bad_verify.stderr + r_bad_verify.stdout

        // Even when `foo` is NOT imported by `src/main.grace`, `audit --strict-prod` must fail closed.
        let r_bad_audit = run_grace_args(gbin, app, cache, audit_args)
        assert r_bad_audit.exit_code != 0 &&
            str.contains(r_bad_audit.stderr, "grant_graph_mismatch") &&
            str.contains(r_bad_audit.stderr, "resolves outside"),
            "outward-symlinked vendor/foo/package.grace allowed in audit --strict-prod: " + r_bad_audit.stderr + r_bad_audit.stdout

        let direct_gaps = pkg_ast_grant_graph_gaps(pkg_ast_load(app), app)
        assert direct_gaps.len() >= 1 && str.contains(direct_gaps.get(0), "resolves outside"),
            "pkg_ast_grant_graph_gaps silently skipped outward-symlinked dep manifest"

        // 3. Transitive hop (`app -> depA -> depB`) with outward-symlinked `depB/package.grace`
        //    must fail closed in `pkg_perhop_lock_rows` (`pkg lock`), `pkg verify --grant-graph`,
        //    and `audit --strict-prod`.
        let app2 = fs.path_join(root, "app_hop")
        let dep_a = fs.path_join(app2, "vendor/depA")
        let dep_b = fs.path_join(app2, "vendor/depB")
        let _ = fs.mkdir_all(fs.path_join(app2, "src"))
        let _ = fs.mkdir_all(dep_a)
        let _ = fs.mkdir_all(dep_b)
        let _ = fs.write_text(fs.path_join(app2, "package.grace"),
            "Package {\n    name: \"app2\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
            "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
            "    deps: { \"depA\": Dep { path: \"vendor/depA\", caps: [], ffi: .Deny } }\n" +
            "    grants: [Grant { via: [\"depA\", \"depB\"], caps: [], ffi: .Deny }]\n}\n")
        let _ = fs.write_text(fs.path_join(app2, "src/main.grace"), "use depA\nfn main() -> i64 { depA.val() }\n")
        let _ = fs.write_text(fs.path_join(dep_a, "package.grace"),
            "Package {\n    name: \"depA\"\n    version: \"0.1.0\"\n    entry: \"lib.grace\"\n" +
            "    deps: { \"depB\": Dep { path: \"../depB\", caps: [], ffi: .Deny } }\n}\n")
        let _ = fs.write_text(fs.path_join(dep_a, "lib.grace"), "use depB\npub fn val() -> i64 { depB.val() }\n")
        let _ = fs.write_text(fs.path_join(dep_b, "lib.grace"), "pub fn val() -> i64 { 7 }\n")

        // Lock cleanly while `depB` is manifest-less, then drop an outward symlink at `depB/package.grace`.
        let r_hop_ok = run_grace_args(gbin, app2, cache, lock_args)
        assert r_hop_ok.exit_code == 0, "hop manifest-less lock failed: " + r_hop_ok.stderr + r_hop_ok.stdout
        assert make_symlink(evil_pkg, fs.path_join(dep_b, "package.grace"))

        let r_hop_lock = run_grace_args(gbin, app2, cache, lock_args)
        assert r_hop_lock.exit_code != 0 &&
            str.contains(r_hop_lock.stderr, "manifest_parse") &&
            str.contains(r_hop_lock.stderr, "resolves outside"),
            "outward-symlinked transitive depB/package.grace allowed in pkg lock: " + r_hop_lock.stderr + r_hop_lock.stdout

        let r_hop_verify = run_grace_args(gbin, app2, cache, verify_gg_args)
        assert r_hop_verify.exit_code != 0 && str.contains(r_hop_verify.stderr, "resolves outside"),
            "outward-symlinked transitive depB/package.grace allowed in pkg verify --grant-graph: " + r_hop_verify.stderr + r_hop_verify.stdout

        let r_hop_audit = run_grace_args(gbin, app2, cache, audit_args)
        assert r_hop_audit.exit_code != 0 && str.contains(r_hop_audit.stderr, "resolves outside"),
            "outward-symlinked transitive depB/package.grace allowed in audit --strict-prod: " + r_hop_audit.stderr + r_hop_audit.stdout
    }
}
