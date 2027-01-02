// tests/sys_limits_tests.grace — Explicit opt-in process resource quotas
// (`sys.ResourceLimits` + `sys.set_resource_limits`).
//
// Zero Silent Cost / Zero Silent Danger: no OS limit is touched until the API
// is called explicitly with non-zero fields; negative values, unsupported
// platforms and failing syscalls fail closed with `false`. Assertions are
// gated on `sys.os()` rather than assuming a fixed host platform.
//
// Irreversible hard-limit lowering tests run inside isolated child processes
// (re-execing this test binary with `GRACE_SYS_LIMITS_SUBTEST`) so lowering a
// hard limit in one test never poisons subsequent tests or the test runner.

use std.sys
use std.sys.{ResourceLimits}
use std.str

fn sys_limits_is_posix() -> bool {
    let name = sys.os()
    name == "linux" || name == "android" || name == "macos" || name == "ios"
}

fn sys_limits_is_linux() -> bool {
    let name = sys.os()
    name == "linux" || name == "android"
}

fn sys_limits_is_unsupported() -> bool {
    let name = sys.os()
    name == "windows" || name == "web"
}

fn subtest_mode() -> str {
    sys.env("GRACE_SYS_LIMITS_SUBTEST")
}

fn run_isolated_subtest(mode: str) {
    var exe = sys.self_exe()
    if str.len(exe) == 0 {
        exe = sys.arg(0)
    }
    assert str.len(exe) > 0, "cannot locate test executable for isolated quota child"
    var argv = StrVec.new()
    argv.push(exe)
    var cmd = sys.Command.from_argv(argv)
    cmd.env("GRACE_SYS_LIMITS_SUBTEST", mode)
    cmd.stdout(sys.STDIO_PIPE)
    cmd.stderr(sys.STDIO_MERGE)
    var child = cmd.spawn()
    assert child.is_valid(), "failed to spawn isolated quota child: " + mode
    var out = Bytes.new()
    while true {
        let _ = child.poll_stdout(10000)
        let chunk = child.read_stdout(4096)
        if chunk.len() == 0 { break }
        out.push_bytes(chunk)
    }
    let rc = child.wait()
    child.close_pipes()
    let msg = out.to_str()
    assert rc == 0, "isolated quota subtest `" + mode + "` failed (exit " + str.from_i64(rc) + "):\n" + msg
}

test "ResourceLimits.new leaves every quota unset and touches no OS limit" {
    if str.len(subtest_mode()) > 0 { return }
    let empty = ResourceLimits.new()
    assert empty.max_rss_bytes == 0, "default max_rss_bytes is 0"
    assert empty.max_cpu_seconds == 0, "default max_cpu_seconds is 0"
    assert empty.max_open_files == 0, "default max_open_files is 0"
    assert sys.set_resource_limits(empty), "all-zero limits are an explicit no-op on every platform"

    // Ordinary work still behaves normally after the no-op call.
    var items = Vec[i64].with_capacity(16)
    items.push(7)
    assert items.len() == 1 && items[0] == 7, "process can still allocate after zero limits"
}

test "negative quota values fail closed on every platform" {
    if str.len(subtest_mode()) > 0 { return }
    assert !sys.set_resource_limits(ResourceLimits {
        max_rss_bytes: -1, max_cpu_seconds: 0, max_open_files: 0
    }), "negative max_rss_bytes rejected"
    assert !sys.set_resource_limits(ResourceLimits {
        max_rss_bytes: 0, max_cpu_seconds: -1, max_open_files: 0
    }), "negative max_cpu_seconds rejected"
    assert !sys.set_resource_limits(ResourceLimits {
        max_rss_bytes: 0, max_cpu_seconds: 0, max_open_files: -1
    }), "negative max_open_files rejected"
    assert !sys.set_resource_limits(ResourceLimits {
        max_rss_bytes: -1, max_cpu_seconds: -1, max_open_files: -1
    }), "all-negative limits rejected"
    assert sys.set_resource_limits(ResourceLimits.new()), "negative rejections leave process intact"
}

test "unsupported platforms reject every non-zero quota without pretending success" {
    if str.len(subtest_mode()) > 0 { return }
    if sys_limits_is_unsupported() {
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: 4294967296, max_cpu_seconds: 0, max_open_files: 0
        }), "unsupported memory quota returns false"
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: 0, max_cpu_seconds: 3600, max_open_files: 0
        }), "unsupported CPU quota returns false"
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: 0, max_cpu_seconds: 0, max_open_files: 512
        }), "unsupported fd quota returns false"
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: 4294967296, max_cpu_seconds: 3600, max_open_files: 512
        }), "combined quota returns false on unsupported platforms"
    }
    assert sys.set_resource_limits(ResourceLimits.new()), "zero limits still succeed on unsupported platforms"
}

test "POSIX CPU and open-file quotas apply and refuse raising past the hard cap" {
    let mode = subtest_mode()
    if str.len(mode) == 0 {
        if sys_limits_is_posix() {
            run_isolated_subtest("posix_cpu_fd")
        }
        return
    }
    if mode != "posix_cpu_fd" { return }
    assert sys.set_resource_limits(ResourceLimits {
        max_rss_bytes: 0, max_cpu_seconds: 3600, max_open_files: 512
    }), "safe POSIX CPU + fd limits applied"
    assert !sys.set_resource_limits(ResourceLimits {
        max_rss_bytes: 0, max_cpu_seconds: 7200, max_open_files: 0
    }), "raising CPU above lowered hard limit fails closed"
    assert !sys.set_resource_limits(ResourceLimits {
        max_rss_bytes: 0, max_cpu_seconds: 0, max_open_files: 1024
    }), "raising fd cap above lowered hard limit fails closed"
    assert sys.set_resource_limits(ResourceLimits {
        max_rss_bytes: 0, max_cpu_seconds: 1800, max_open_files: 256
    }), "lowering already-installed limits further succeeds"
}

test "memory quota succeeds on Linux RLIMIT_AS and fails closed on macOS RLIMIT_DATA" {
    let mode = subtest_mode()
    if str.len(mode) == 0 {
        if sys_limits_is_posix() {
            run_isolated_subtest("posix_mem")
        }
        return
    }
    if mode != "posix_mem" { return }
    let mem = 4294967296 // 4 GiB, well above the test runner footprint
    if sys_limits_is_linux() {
        assert sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: mem, max_cpu_seconds: 0, max_open_files: 0
        }), "Linux RLIMIT_AS installed"
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: mem * 2, max_cpu_seconds: 0, max_open_files: 0
        }), "raising RLIMIT_AS above lowered hard limit fails closed"
        assert sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: mem, max_cpu_seconds: 3600, max_open_files: 512
        }), "combined Linux quotas installed in isolated process"
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: 0, max_cpu_seconds: 0, max_open_files: 1024
        }), "raising NOFILE above combined hard limit fails closed"
    } else if sys.os() == "macos" || sys.os() == "ios" {
        // Modern macOS refuses to lower RLIMIT_DATA from RLIM_INFINITY (EINVAL).
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: mem, max_cpu_seconds: 0, max_open_files: 0
        }), "macOS RLIMIT_DATA lowering fails closed"
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: mem, max_cpu_seconds: 3600, max_open_files: 512
        }), "combined quota with unsupported memory limit fails closed"
    }
}
