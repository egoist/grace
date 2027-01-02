// tests/pkg_dep_import_confine_tests.grace — a module inside a dependency only
// imports files whose real path lies inside that dependency's directory: never
// the working directory, the dependency's parent directory, an enclosing
// package's sources, or a symlink that leads out.

use std.fs
use std.str
use std.sys

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

struct CheckRes {
    exit_code: i64,
    stderr: str,
}

fn run_check(gbin: str, cwd: str, cache: str, entry: str) -> CheckRes with fs.Read + fs.Write {
    let old_cwd = sys.cwd()
    let had_cache = sys.has_env("GRACE_CACHE_DIR")
    let old_cache = sys.env("GRACE_CACHE_DIR")
    let _ = sys.chdir(cwd)
    let _ = sys.set_env("GRACE_CACHE_DIR", cache)
    var argv = StrVec.new()
    argv.push(gbin)
    argv.push("check")
    argv.push(entry)
    let rc = sys.exec_capture(argv)
    let err = sys.last_stderr()
    let _ = sys.chdir(old_cwd)
    if had_cache { let _ = sys.set_env("GRACE_CACHE_DIR", old_cache) }
    else { let _ = sys.unset_env("GRACE_CACHE_DIR") }
    CheckRes { exit_code: rc, stderr: err }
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
