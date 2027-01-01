// tests/std_os_proc_term_sandbox_tests.grace — Tests for extended std.fs,
// std.sys (Command/Child, self_exe, env_entries, kill_group, sigint, exec_replace),
// std.term (size, is_tty_fd, StdioCapture), and std.sandbox (Landlock & Seatbelt).

use std.str
use std.fs
use std.io
use std.sys
use std.term
use std.sandbox
use std.time

fn test_tmp(tag: str) -> str with fs.Write {
    let d = fs.path_join(
        sys.temp_dir(),
        "grace_os_" + tag + "_" + str.from_i64(sys.pid()) + "_" + str.from_i64(time.now_ns()),
    )
    assert fs.mkdir_all(d)
    d
}

test "std.fs extended permissions, symlinks, mtime_ns, and d_type read_dir_entries" {
    let is_win = str.eq(sys.os(), "windows")
    let tmp = test_tmp("fs")
    let f1 = fs.path_join(tmp, "secret.txt")
    let f2 = fs.path_join(tmp, "script.sh")
    let sub = fs.path_join(tmp, "subdir")
    let lnk = fs.path_join(tmp, "secret.link")

    assert fs.write_text_mode(f1, "top-secret", 0o600)
    assert str.eq(fs.read_text(f1), "top-secret")
    assert fs.write_bytes_mode(f2, Bytes.from_str("#!/bin/sh\necho ok\n"), 0o755)
    assert fs.mkdir_all(sub)

    if !is_win {
        assert !fs.is_executable(f1)
        assert fs.is_executable(f2)
        assert fs.chmod(f2, 0o644)
        assert !fs.is_executable(f2)
        assert fs.chmod(f2, 0o755)
        assert fs.is_executable(f2)

        assert fs.symlink(f1, lnk)
        assert fs.is_symlink(lnk)
        assert !fs.is_symlink(f1)
        assert str.eq(fs.readlink(lnk), f1)
        assert str.eq(fs.realpath(lnk), fs.realpath(f1))
    }

    let mns = fs.mtime_ns(f1)
    assert mns > 1000000000000000000

    let entries = fs.read_dir_entries(tmp)
    assert entries.len() == (if is_win { 3 } else { 4 })
    var seen_file: i64 = 0
    var seen_dir: i64 = 0
    var seen_link: i64 = 0
    var i: i64 = 0
    while i < entries.len() {
        let nm = entries.name(i)
        if str.eq(nm, "secret.txt") || str.eq(nm, "script.sh") {
            assert entries.is_file(i)
            seen_file += 1
        } else if str.eq(nm, "subdir") {
            assert entries.is_dir(i)
            seen_dir += 1
        } else if str.eq(nm, "secret.link") {
            assert entries.is_symlink(i)
            seen_link += 1
        }
        i += 1
    }
    assert seen_file == 2 && seen_dir == 1 && seen_link == (if is_win { 0 } else { 1 })

    let _ = fs.remove_all(tmp)
}

test "std.sys Command, Child streaming pipes, env_entries, self_exe, kill_group, and sigint" {
    let is_win = str.eq(sys.os(), "windows")
    let exe = sys.self_exe()
    assert str.len(exe) > 0 && (if is_win { fs.exists(exe) } else { fs.is_executable(exe) })

    let _ = sys.set_env("GRACE_OS_TEST_ENV", "visible_val")
    let all_env = sys.env_entries()
    var found_env = false
    var ei: i64 = 0
    while ei < all_env.len() {
        if str.eq(all_env.get(ei), "GRACE_OS_TEST_ENV=visible_val") { found_env = true; break }
        ei += 1
    }
    assert found_env

    // Attenuated `env.allow_keys` must filter `env_entries()` too
    with env.allow_keys(["GRACE_OS_TEST_ENV"]) {
        let filtered = sys.env_entries()
        assert filtered.len() == 1
        assert str.eq(filtered.get(0), "GRACE_OS_TEST_ENV=visible_val")
    }

    if is_win { return }

    let tmp = test_tmp("cmd")
    // Spawn shell with custom cwd, custom env, stdin pipe, merged stdout+stderr, and new session
    var cmd = sys.Command.new("/bin/sh")
    cmd.arg("-c")
    cmd.arg("read line; pwd; echo \"env=\$CUSTOM_K\"; echo \"err_line\" >&2; echo \"in=\$line\"")
    cmd.cwd(tmp)
    cmd.env("CUSTOM_K", "hello_cmd")
    cmd.stdin(sys.STDIO_PIPE)
    cmd.stdout(sys.STDIO_PIPE)
    cmd.stderr(sys.STDIO_MERGE)
    cmd.new_session(true)
    var child = cmd.spawn()
    assert child.is_valid()
    assert child.write_stdin("from_parent\n") == 12
    child.close_stdin()

    var out = Bytes.new()
    while true {
        let _ = child.poll_stdout(5000)
        let chunk = child.read_stdout(4096)
        if chunk.len() == 0 { break }
        out.push_bytes(chunk)
    }
    let rc = child.wait()
    child.close_pipes()
    assert rc == 0
    let out_s = out.to_str()
    assert str.contains(out_s, fs.realpath(tmp)) || str.contains(out_s, tmp)
    assert str.contains(out_s, "env=hello_cmd")
    assert str.contains(out_s, "err_line")
    assert str.contains(out_s, "in=from_parent")

    // env_clear strips inherited vars
    var clean_cmd = sys.Command.new("/bin/sh")
    clean_cmd.arg("-c")
    clean_cmd.arg("echo \"a=\$GRACE_OS_TEST_ENV b=\$ONLY_K\"")
    clean_cmd.env_clear()
    clean_cmd.env("ONLY_K", "clean42")
    clean_cmd.stdin(sys.STDIO_NULL)
    clean_cmd.stdout(sys.STDIO_PIPE)
    clean_cmd.stderr(sys.STDIO_NULL)
    var c2 = clean_cmd.spawn()
    assert c2.is_valid()
    var out2 = Bytes.new()
    while true {
        let chunk = c2.read_stdout(1024)
        if chunk.len() == 0 { break }
        out2.push_bytes(chunk)
    }
    assert c2.wait() == 0
    c2.close_pipes()
    assert str.eq(str.trim(out2.to_str()), "a= b=clean42")

    // try_wait (-2 while running) + kill_group terminates background session leader
    var sleeper = sys.Command.new("/bin/sh")
    sleeper.arg("-c")
    sleeper.arg("sleep 30")
    sleeper.stdin(sys.STDIO_NULL)
    sleeper.stdout(sys.STDIO_NULL)
    sleeper.stderr(sys.STDIO_NULL)
    sleeper.new_session(true)
    var sc = sleeper.spawn()
    assert sc.is_valid()
    assert sc.try_wait() == -2
    assert sc.kill_group(sys.SIGKILL)
    let krc = sc.wait()
    sc.close_pipes()
    assert krc == 128 + sys.SIGKILL

    // SIGPIPE ignore & non-blocking SIGINT delivery polling
    sys.ignore_sigpipe()
    assert sys.sigint_enable()
    assert !sys.sigint_poll()
    assert sys.kill(sys.pid(), sys.SIGINT)
    assert sys.sigint_poll()
    assert !sys.sigint_poll()
    sys.sigint_disable()

    let _ = fs.remove_all(tmp)
}

test "std.term.is_tty_fd rejects invalid descriptors" {
    assert !term.is_tty_fd(-1)
    assert !term.is_tty_fd(4294967296)
}

test "std.term size and StdioCapture redirect stdout and stderr cleanly" {
    let sz = term.size()
    assert sz.cols > 0 && sz.rows > 0

    if str.eq(sys.os(), "windows") { return }

    var cap = term.StdioCapture.start()
    assert cap.is_active()
    println("hello_from_stdout")
    io.eprintln("hello_from_stderr")
    assert cap.poll(1000)
    let data = cap.read(4096)
    cap.stop()
    assert !cap.is_active()

    let captured = data.to_str()
    assert str.contains(captured, "hello_from_stdout")
    assert str.contains(captured, "hello_from_stderr")
}

test "std.sandbox Seatbelt profile generation and live Linux Landlock enforcement" {
    assert str.len(sandbox.describe()) > 0
    var roots = StrVec.new()
    roots.push("/tmp/allowed")
    let sbpl = sandbox.build_seatbelt_profile(roots, false)
    assert str.contains(sbpl, "(subpath \"/tmp/allowed\")")
    assert str.contains(sbpl, "(deny network-outbound (remote ip))")

    // On Linux with Landlock support, run a real confined helper binary!
    if !str.eq(sys.os(), "linux") || sandbox.landlock_abi() < 1 { return }

    let tmp = test_tmp("sandbox")
    let allow_dir = fs.path_join(tmp, "allowed")
    let deny_dir = fs.path_join(tmp, "denied")
    assert fs.mkdir_all(allow_dir)
    assert fs.mkdir_all(deny_dir)

    let helper_src = """use std.str
use std.fs
use std.sys
use std.sandbox

fn main() -> i64 with fs.Read {
    var roots = StrVec.new()
    roots.push(sys.arg(1))
    var cmd = StrVec.new()
    var i: i64 = 2
    while i < sys.argc() { cmd.push(sys.arg(i)); i += 1 }
    let err = sandbox.confine_and_exec(roots, false, true, cmd)
    if str.len(err) > 0 { return 99 }
    0
}
"""
    let helper_grace = fs.path_join(tmp, "helper.grace")
    let helper_bin = fs.path_join(tmp, "helper")
    assert fs.write_text(helper_grace, helper_src)

    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"
    var bargs = StrVec.new()
    bargs.push(grace_bin)
    bargs.push("build")
    bargs.push(helper_grace)
    bargs.push("-o")
    bargs.push(helper_bin)
    assert sys.exec_capture(bargs) == 0

    // 1. Writing inside `allow_dir` MUST succeed
    let ok_file = fs.path_join(allow_dir, "ok.txt")
    var run_ok = StrVec.new()
    run_ok.push(helper_bin)
    run_ok.push(allow_dir)
    run_ok.push("/bin/sh")
    run_ok.push("-c")
    run_ok.push("echo allowed > '" + ok_file + "'")
    assert sys.exec_capture(run_ok) == 0
    assert str.eq(str.trim(fs.read_text(ok_file)), "allowed")

    // 2. Writing inside `deny_dir` MUST be blocked by Landlock
    let bad_file = fs.path_join(deny_dir, "escape.txt")
    var run_bad = StrVec.new()
    run_bad.push(helper_bin)
    run_bad.push(allow_dir)
    run_bad.push("/bin/sh")
    run_bad.push("-c")
    run_bad.push("echo escaped > '" + bad_file + "'")
    assert sys.exec_capture(run_bad) != 0
    assert !fs.exists(bad_file)

    let _ = fs.remove_all(tmp)
}
