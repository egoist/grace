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

test "grace new help and unknown options never create a project" {
    let base = fs.make_temp_dir("grace_cli_new_")
    assert str.len(base) > 0
    defer { let _ = fs.remove_all(base) }

    for line in ["new --help", "new -h", "new --strict --help", "new myapp --help", "new --help --unknown", "new --unknown --help"] {
        let r = run_in(base, line)
        assert r.code == 0
        assert r.out.contains("usage: grace new [--lib | --workspace] [--strict] <name>")
        assert r.out.contains("--strict") && r.out.contains("--agent")
    }
    let missing = run_in(base, "new")
    assert missing.code == 1
    assert missing.err.contains("usage: grace new [--lib | --workspace] [--strict] <name>")
    for line in ["new --hlep myapp", "new --strict --hlep myapp"] {
        let r = run_in(base, line)
        assert r.code == 1
        assert r.err.contains("error: unknown new option `--hlep` (run `grace new --help`)")
    }
    let extra = run_in(base, "new app strict")
    assert extra.code == 1
    assert extra.err.contains("error: unexpected new argument `strict` (run `grace new --help`)")
    let both = run_in(base, "new --lib --workspace both")
    assert both.code == 1
    assert both.err.contains("error: cannot combine --lib and --workspace (run `grace new --help`)")
    // None of the invocations above may create a project directory.
    assert fs.list_dir(base).len() == 0
}
