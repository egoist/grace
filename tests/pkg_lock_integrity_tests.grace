// Tests for `grace.lock` v2 content digests and `grace pkg verify`.

use std.fs
use std.str
use std.sys

fn run_pkg(grace_bin: str, sub: str, app: str) -> i64 {
    var argv = StrVec.new()
    argv.push(grace_bin)
    argv.push("pkg")
    argv.push(sub)
    argv.push(app)
    sys.exec_capture(argv)
}

test "grace.lock pins content digests and detects dependency tampering" {
    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"
    let base = fs.make_temp_dir("grace_pkg_lock_")
    assert str.len(base) > 0
    defer { let _ = fs.remove_all(base) }

    let app = fs.path_join(base, "app")
    let dep = fs.path_join(base, "dep")
    assert fs.mkdir_all(app) && fs.mkdir_all(dep)

    assert fs.write_text(fs.path_join(dep, "package.grace"),
        "Package {\n    name: \"dep\"\n    version: \"0.1.0\"\n    entry: \"lib.grace\"\n}\n")
    let lib = fs.path_join(dep, "lib.grace")
    assert fs.write_text(lib, "pub fn answer() -> i64 { 42 }\n")
    assert fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"main.grace\"\n    deps: {\n        \"mydep\": Dep { source: .Path, path: \"../dep\", caps: [] }\n    }\n}\n")
    assert fs.write_text(fs.path_join(app, "main.grace"), "fn main() -> i64 { 42 }\n")

    let lock = fs.path_join(app, "grace.lock")
    assert run_pkg(grace_bin, "install", app) == 0
    assert fs.is_file(lock)
    assert str.contains(fs.read_text(lock), "sha256:")

    assert run_pkg(grace_bin, "verify", app) == 0
    assert str.contains(sys.last_stdout(), "verified 1 locked dependency")

    // Tampering with a locked dependency is detected and cannot be re-signed.
    assert fs.write_text(lib, "pub fn answer() -> i64 { 43 }\n")
    assert run_pkg(grace_bin, "verify", app) != 0
    assert str.contains(sys.last_stderr(), "lockfile integrity mismatch")
    assert run_pkg(grace_bin, "install", app) != 0
    assert str.contains(sys.last_stderr(), "lockfile integrity mismatch")

    // Restoring the exact content makes verification pass again.
    assert fs.write_text(lib, "pub fn answer() -> i64 { 42 }\n")
    assert run_pkg(grace_bin, "verify", app) == 0
}
