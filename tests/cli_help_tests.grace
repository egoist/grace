// Asking for help, or mistyping an argument, must never start the command's real work.

use std.fs
use std.str
use std.sys
use std.sys.{Command, STDIO_PIPE}

struct CliRun { code: i64, out: str, err: str }

fn grace_bin() -> str with fs.Read { fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace") }

// Output is small enough to stay in the pipe until the child exits.
fn run_in(dir: str, line: str) -> CliRun with fs.Read {
    var cmd = Command.new(grace_bin())
    for a in line.split(" ") { cmd.arg(a) }
    cmd.cwd(dir)
    cmd.stdout(STDIO_PIPE)
    cmd.stderr(STDIO_PIPE)
    var child = cmd.spawn()
    let code = child.wait()
    CliRun { code: code, out: child.read_stdout(65536).to_str(), err: child.read_stderr(65536).to_str() }
}

test "grace install and grace pkg help or bad arguments leave grace.lock alone" {
    let base = fs.make_temp_dir("grace_cli_install_")
    assert str.len(base) > 0
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let dep = fs.path_join(base, "dep")
    assert fs.mkdir_all(app) && fs.mkdir_all(dep)
    assert fs.write_text(fs.path_join(dep, "package.grace"),
        "Package {\n    name: \"dep\"\n    version: \"0.1.0\"\n    entry: \"lib.grace\"\n}\n")
    assert fs.write_text(fs.path_join(dep, "lib.grace"), "pub fn answer() -> i64 { 42 }\n")
    assert fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"main.grace\"\n    deps: {\n        \"mydep\": Dep { source: .Path, path: \"../dep\", caps: [] }\n    }\n}\n")
    let lock = fs.path_join(app, "grace.lock")

    for line in ["install --help", "install -h", "pkg install --help", "pkg install . -h", "pkg --help"] {
        let r = run_in(app, line)
        assert r.code == 0
        assert r.out.contains("usage: grace ")
        assert !fs.exists(lock)
    }
    for line in ["install --hlep", "install some-package", "pkg install --hlep", "pkg install . extra"] {
        let r = run_in(app, line)
        assert r.code == 1
        assert r.err.contains("error: unexpected install argument `")
        assert !fs.exists(lock)
    }

    // `pkg update` removes the lockfile before reinstalling, so help must come first.
    assert fs.write_text(lock, "sentinel")
    assert run_in(app, "pkg update --help").code == 0
    assert fs.read_text(lock) == "sentinel"
    assert fs.remove(lock)

    // The normal forms still install, with and without an explicit directory.
    assert run_in(app, "install").code == 0
    assert fs.is_file(lock)
    assert fs.remove(lock)
    assert run_in(base, "pkg install app").code == 0
    assert fs.is_file(lock)
}

test "grace web help or bad arguments do not build the site" {
    let base = fs.make_temp_dir("grace_cli_web_")
    assert str.len(base) > 0
    defer { let _ = fs.remove_all(base) }
    let site = fs.path_join(base, "site")
    assert fs.mkdir_all(site)
    let dist = fs.path_join(site, "dist")

    for line in ["web --help", "web -h", "web build --help", "web dev -h", "web build site --help"] {
        let r = run_in(base, line)
        assert r.code == 0
        assert r.out.contains("usage: grace web <build|dev> [dir] [flags]")
        assert !fs.exists(dist)
    }
    for line in ["web build --sevrer", "web build site other"] {
        let r = run_in(base, line)
        assert r.code == 1
        assert r.err.contains("error: unexpected web argument `")
        assert !fs.exists(dist)
    }
}

test "grace test --list prints matching test names without compiling" {
    let base = fs.make_temp_dir("grace_cli_list_")
    assert str.len(base) > 0
    defer { let _ = fs.remove_all(base) }
    let f = fs.path_join(base, "sample.grace")
    assert fs.write_text(f, "fn add(a: i64, b: i64) -> i64 { a + b }\n\n" +
        "test \"adds numbers\" {\n    assert add(1, 2) == 3\n}\n\n" +
        "test \"rejects strings\" {\n    assert add(2, 3) == 5\n}\n\n" +
        "test \"would fail at runtime\" {\n    assert false\n}\n")

    // A failing test is still listed: --list never compiles or runs the file.
    let all = run_in(base, "test sample.grace --list")
    assert all.code == 0, all.err
    assert all.out == "adds numbers\nrejects strings\nwould fail at runtime\n", all.out
    assert !all.out.contains("ok:"), all.out
    assert !all.out.contains("test result"), all.out

    let one = run_in(base, "test sample.grace -k numbers --list")
    assert one.code == 0, one.err
    assert one.out == "adds numbers\n", one.out

    let none = run_in(base, "test sample.grace --list -k zzz")
    assert none.code == 0, none.err
    assert none.out == "", none.out

    let usage = run_in(base, "test --list")
    assert usage.code == 1
    assert usage.err.contains("[--list]"), usage.err

    let broken = fs.path_join(base, "broken.grace")
    assert fs.write_text(broken, "test \"broken\" {\n    let x =\n}\n")
    let rb = run_in(base, "test broken.grace --list")
    assert rb.code == 1, rb.err
    assert rb.err.contains("error["), rb.err
    assert rb.out == "", rb.out
}
