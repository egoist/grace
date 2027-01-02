// tests/debug_policy_tests.grace — explicit manifest `debug` / `sanitize`
// policy and the machine-readable `grace debug capabilities` matrix.
//
// Zero Silent Cost / Zero Silent Danger: unsupported debug/sanitize requests
// fail closed instead of being silently ignored, and the capability report is
// deterministic and machine-readable for tools and AI coding assistants.

use std.fs
use std.str
use std.sys

fn dbg_bin() -> str {
    let b = sys.env("GRACE_TEST_BIN")
    if str.len(b) > 0 { b } else { "./build/grace" }
}

fn dbg_work_dir(name: str) -> str with fs.Write {
    let d = fs.path_join(sys.temp_dir(), "grace_dbg_policy_" + name + "_" + str.from_i64(sys.pid()))
    assert fs.mkdir_all(d)
    d
}

fn dbg_run(args: StrVec) -> i64 {
    var argv = StrVec.new()
    argv.push(dbg_bin())
    for a in args { argv.push(a) }
    sys.exec_capture(argv)
}

fn dbg_out() -> str {
    sys.last_stdout() + sys.last_stderr()
}

test "grace debug capabilities emits deterministic canonical JSON" {
    let rc1 = dbg_run(["debug", "capabilities"])
    let out1 = sys.last_stdout()
    assert(rc1 == 0, "expected exit 0:\n" + dbg_out())
    let rc2 = dbg_run(["debug", "capabilities"])
    assert(rc2 == 0 && sys.last_stdout() == out1, "capabilities output not deterministic")
    assert(str.contains(out1, "\"version\":1"), "version field:\n" + out1)
    assert(str.contains(out1, "\"trap_location\":true"), "trap_location capability:\n" + out1)
    assert(str.contains(out1, "\"dwarf_line_tables\":false"), "DWARF honestly reported false:\n" + out1)
    assert(str.contains(out1, "\"eh_frame\":false"), "eh_frame honestly reported false:\n" + out1)
    assert(str.contains(out1, "\"coverage\":false"), "coverage honestly reported false:\n" + out1)
    assert(str.contains(out1, "\"sanitizers\":[]"), "sanitizers honestly reported empty:\n" + out1)
    assert(str.contains(out1, "\"debug\":\".None\""), "manifest debug posture:\n" + out1)
    assert(str.contains(out1, "\"sanitize\":\".None\""), "manifest sanitize posture:\n" + out1)
    assert(str.contains(out1, "\"backtrace_symbols\":[\"ios-arm64\",\"ios-sim\",\"linux-x64\",\"macos-arm64\",\"macos-x64\"]"), "symbolized targets:\n" + out1)
    let rc_h = dbg_run(["debug", "capabilities", "--help"])
    assert(rc_h == 0 && str.contains(sys.last_stdout(), "usage: grace debug capabilities"), "capabilities --help exit 0")
    let d = dbg_work_dir("out")
    let out_file = fs.path_join(d, "caps.json")
    let rc3 = dbg_run(["debug", "capabilities", "--out", out_file])
    assert(rc3 == 0, "expected --out exit 0:\n" + dbg_out())
    assert(fs.read_text(out_file) == out1, "--out content differs from stdout")
}

test "unsupported debug: .LineTables fails closed" {
    let d = dbg_work_dir("dwarf")
    assert fs.write_text(fs.path_join(d, "package.grace"),
        "Package {\n    name: \"dbgline\"\n    debug: .LineTables\n}\n")
    let src = fs.path_join(d, "main.grace")
    assert fs.write_text(src, "fn main() -> i64 { 0 }\n")
    let rc = dbg_run(["check", src])
    let out = dbg_out()
    assert(rc != 0, "expected fail-closed for .LineTables")
    assert(str.contains(out, "error[manifest_parse]"), "manifest_parse diagnostic:\n" + out)
    assert(str.contains(out, "unsupported `debug: .LineTables`"), "explicit unsupported reason:\n" + out)
}

test "unsupported sanitize policies fail closed" {
    let d = dbg_work_dir("san")
    let src = fs.path_join(d, "main.grace")
    assert fs.write_text(src, "fn main() -> i64 { 0 }\n")
    let policies = [".Address", ".Undefined", ".Thread"]
    var i = 0
    while i < policies.len() {
        let pkg_dir = fs.path_join(d, "case_" + str.from_i64(i))
        assert fs.mkdir_all(pkg_dir)
        assert fs.write_text(fs.path_join(pkg_dir, "package.grace"),
            "Package {\n    name: \"san\"\n    sanitize: " + policies[i] + "\n}\n")
        let f = fs.path_join(pkg_dir, "main.grace")
        assert fs.write_text(f, "fn main() -> i64 { 0 }\n")
        let rc = dbg_run(["check", f])
        let out = dbg_out()
        assert(rc != 0, "expected fail-closed for " + policies[i])
        assert(str.contains(out, "error[manifest_parse]"), "manifest_parse for " + policies[i] + ":\n" + out)
        assert(str.contains(out, "ASan/UBSan/TSan instrumentation is not implemented"), "explicit reason:\n" + out)
        i += 1
    }
}

test "invalid debug/sanitize enum values fail closed" {
    let d = dbg_work_dir("invalid")
    let bad = [
        "Package {\n    name: \"x\"\n    debug: .Bogus\n}\n",
        "Package {\n    name: \"x\"\n    sanitize: .Bogus\n}\n",
        "Package {\n    name: \"x\"\n    debug: \"LineTables\"\n}\n"
    ]
    var i = 0
    while i < bad.len() {
        let sub = fs.path_join(d, "case_" + str.from_i64(i))
        assert fs.mkdir_all(sub)
        assert fs.write_text(fs.path_join(sub, "package.grace"), bad[i])
        let f = fs.path_join(sub, "main.grace")
        assert fs.write_text(f, "fn main() -> i64 { 0 }\n")
        let rc = dbg_run(["check", f])
        let out = dbg_out()
        assert(rc != 0 && str.contains(out, "error[manifest_parse]"), "expected manifest_parse:\n" + out)
        i += 1
    }
}

test "explicit .None debug/sanitize with backtrace .OnTrap remains accepted" {
    let d = dbg_work_dir("accepted")
    assert fs.write_text(fs.path_join(d, "package.grace"),
        "Package {\n    name: \"ok\"\n    debug: .None\n    sanitize: .None\n    backtrace: .OnTrap\n}\n")
    let src = fs.path_join(d, "main.grace")
    assert fs.write_text(src, "fn main() -> i64 { 0 }\n")
    let rc = dbg_run(["check", src])
    assert(rc == 0, "expected check exit 0:\n" + dbg_out())
}

test "grace debug capabilities finds parent package.grace from subdir and fails closed on invalid manifest (H10)" {
    let grace_abs = fs.abs_path(dbg_bin())
    let saved_cwd = sys.cwd()
    defer { let _ = sys.chdir(saved_cwd) }

    // 1. Running from src/ reads parent package.grace manifest postures.
    let d_ok = dbg_work_dir("subdir_ok")
    let sub_ok = fs.path_join(d_ok, "src")
    assert fs.mkdir_all(sub_ok)
    assert fs.write_text(fs.path_join(d_ok, "package.grace"),
        "Package {\n    name: \"subok\"\n    arith: .Trap\n    backtrace: .OnTrap\n    debug: .None\n    sanitize: .None\n}\n")
    assert sys.chdir(sub_ok)
    var argv1 = StrVec.new()
    argv1.push(grace_abs)
    argv1.push("debug")
    argv1.push("capabilities")
    let rc1 = sys.exec_capture(argv1)
    let out1 = sys.last_stdout()
    assert(rc1 == 0, "expected exit 0 from subdir:\n" + dbg_out())
    assert(str.contains(out1, "\"arith\":\".Trap\""), "parent arith read from subdir:\n" + out1)
    assert(str.contains(out1, "\"backtrace\":\".OnTrap\""), "parent backtrace read from subdir:\n" + out1)

    // 2. Invalid/unsupported package.grace in parent fails closed with exit 1 + manifest_parse (never silently .None).
    let d_bad = dbg_work_dir("subdir_bad")
    let sub_bad = fs.path_join(d_bad, "src")
    assert fs.mkdir_all(sub_bad)
    assert fs.write_text(fs.path_join(d_bad, "package.grace"),
        "Package {\n    name: \"subbad\"\n    debug: .LineTables\n}\n")
    assert sys.chdir(sub_bad)
    var argv2 = StrVec.new()
    argv2.push(grace_abs)
    argv2.push("debug")
    argv2.push("capabilities")
    let rc2 = sys.exec_capture(argv2)
    let err2 = sys.last_stderr()
    assert(rc2 != 0, "invalid manifest must fail closed in debug capabilities")
    assert(str.contains(err2, "error[manifest_parse]"), "manifest_parse on stderr:\n" + err2)
}
