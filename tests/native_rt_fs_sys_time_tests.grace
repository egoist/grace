// @platform(linux)
// Linux only. Run with grace test --backend native.
// Exercise the public modules and their Grace runtime entry points.
use std.rt_fs_sys_time.*
use std.rt_linux_abi.{LINUX_ARM64}
use std.rt_posix_paths.{grace_fs_path_join}
use std.rt_calendar.{grace_time_format_iso8601, grace_time_format_http_date}
use std.str
use std.fs
use std.sys
use std.term
use std.time

test "term.is_tty_fd distinguishes a pseudoterminal from a wrapped descriptor" {
    var master = File.open("/dev/ptmx")
    if master.fd >= 0 {
        assert term.is_tty_fd(master.fd)
        assert !term.is_tty_fd(master.fd + 4294967296)
        master.close()
    }
}

test "term.is_tty_fd rejects a non-terminal device" {
    var file = File.open("/dev/null")
    assert file.fd >= 0
    assert !term.is_tty_fd(file.fd)
    file.close()
}

test "standard modules resolve the native runtime entry points" {
    assert sys.argc() == grace_sys_argc()
    assert str.eq(sys.arg(0), grace_sys_arg(0))
    let expected_arch = if LINUX_ARM64 != 0 { "aarch64" } else { "x86_64" }
    assert str.eq(sys.os(), "linux") && str.eq(sys.arch(), expected_arch)
    assert time.now_ns() > 0
    assert str.eq(time.format_iso8601(0), "1970-01-01T00:00:00Z")
    let dir = fs_temp_dir_create("grace_fs_std_")
    assert str.len(dir) > 0
    let path = fs.path_join(dir, "item.txt")
    assert fs.write_text(path, "native")
    assert fs.is_file(path) && fs.file_size(path) == 6
    assert str.eq(fs.read_text(path), "native")
    assert str.eq(fs.path_parent(path), dir)
    assert str.eq(fs.path_stem(path), "item")
    assert str.eq(fs.path_ext(path), "txt")
    assert fs.glob_match("**/item.[a-z]xt", path)
    assert fs.remove_all(dir)
    assert !fs.exists(path)
}

test "startup arguments, environment overlay and child execve" {
    assert grace_sys_argc() > 0
    assert str.len(grace_sys_arg(0)) > 0
    assert str.eq(grace_sys_arg(-1), "")
    assert str.eq(grace_sys_arg(grace_sys_argc()), "")
    assert grace_sys_pid() > 0
    assert grace_sys_cpu_count() >= 1
    assert grace_sys_set_env("bad=name", "x") == 0
    let key = "GRACE_NATIVE_RT_FS_TEST_VALUE"
    assert grace_sys_set_env(key, "") == 1
    assert grace_sys_has_env(key) == 1
    assert grace_sys_set_env(key, "from parent") == 1
    assert str.eq(grace_sys_env(key), "from parent")
    var argv = StrVec.new()
    argv.push("/bin/sh")
    argv.push("-c")
    argv.push("printf '%s' \"\$GRACE_NATIVE_RT_FS_TEST_VALUE\"; printf err >&2; exit 7")
    assert grace_sys_exec_capture(argv) == 7
    assert str.eq(grace_sys_last_stdout(), "from parent")
    assert str.eq(grace_sys_last_stderr(), "err")
    assert grace_sys_unset_env(key) == 1
    assert grace_sys_has_env(key) == 0
    assert str.eq(grace_sys_env(key), "")
    assert grace_sys_exec_capture(argv) == 7
    assert str.eq(grace_sys_last_stdout(), "")
}

test "file metadata, directory traversal and symlink handling" {
    let dir = fs_temp_dir_create("grace_fs_tree_")
    assert str.len(dir) > 0
    let sub = grace_fs_path_join(dir, "sub")
    let path = grace_fs_path_join(sub, "file.txt")
    assert grace_fs_mkdir_all(sub) == 1
    assert grace_fs_is_dir(sub) == 1
    assert grace_fs_write_text(path, "one\r\n") == 1
    assert grace_fs_append_text(path, "two\n") == 1
    assert grace_fs_mkdir_all(path) == 0
    assert grace_fs_is_file(path) == 1
    assert grace_fs_file_size(path) == 9
    assert grace_fs_mtime_sec(path) > 0
    let lines = grace_fs_read_lines(path)
    assert lines.len() == 2
    assert str.eq(lines.get(0), "one")
    assert str.eq(lines.get(1), "two")
    let alias = grace_fs_path_join(dir, "hard")
    assert grace_fs_hard_link(path, alias) == 1
    assert grace_fs_copy_file(path, alias) == 0
    assert grace_fs_remove(alias) == 1
    let copied = grace_fs_path_join(dir, "copied")
    assert grace_fs_copy_file(path, copied) == 1
    assert str.eq(grace_fs_read_text(copied), "one\r\ntwo\n")
    let link = grace_fs_path_join(dir, "alias")
    assert fs_symlink("sub", link)
    assert str.eq(fs_read_link(link), "sub")
    assert str.eq(grace_fs_abs_path(link), grace_fs_abs_path(sub))
    let entries = grace_fs_list_dir(dir)
    assert entries.len() == 3
    assert str.eq(entries.get(0), "alias")
    let files = grace_fs_walk_dir(dir)
    assert files.len() == 2
    assert str.eq(files.get(0), copied)
    assert str.eq(files.get(1), path)
    assert grace_fs_remove_all(str.concat(link, "/")) == 1
    assert grace_fs_exists(path) == 1
    assert grace_fs_remove_all(dir) == 1
    assert grace_fs_file_size(path) == -1
    assert str.eq(grace_fs_read_text(path), "")
}

test "binary data, fd offsets and shared mappings" {
    let dir = fs_temp_dir_create("grace_fs_map_")
    assert str.len(dir) > 0
    let path = grace_fs_path_join(dir, "data")
    var data = Bytes.new()
    data.push(0)
    data.push(255)
    data.push(65)
    data.push(66)
    assert grace_fs_write_bytes(path, data) == 1
    let raw = grace_fs_read_bytes(path)
    assert raw.len() == 4 && raw[0] == 0 && raw[1] == 255
    var file = File.open_rw(path)
    assert file.is_valid()
    assert file.size() == 4
    assert file.seek(1, 0) == 1
    var dst = Bytes.new()
    dst.push(10)
    assert file.read_into(mut dst, 16) == 3
    assert dst.len() == 4 && dst[0] == 10 && dst[1] == 255 && dst[3] == 66
    file.close()
    assert !file.is_valid()
    var map = MemoryMap.mmap_readwrite(path)
    assert map.is_valid()
    assert map.read_u16_le(0) == 65280
    assert !map.write_u32_le(1, 0)
    assert !map.write_u32_le(9223372036854775807, 0)
    assert map.write_u32_le(0, 0x44434241)
    map.unmap()
    assert !map.is_valid()
    assert str.eq(grace_fs_read_text(path), "ABCD")
    assert grace_fs_remove_all(dir) == 1
}

test "poll drains stdin and stdout beyond pipe capacity" {
    var argv = StrVec.new()
    argv.push("/bin/cat")
    let input = str.repeat("pipe-data\n", 16384)
    assert grace_sys_exec_capture_stdin(argv, input) == 0
    assert str.eq(grace_sys_last_stdout(), input)
    assert str.eq(grace_sys_last_stderr(), "")
    assert grace_sys_exec_capture_stdin(argv, "") == 0
    assert str.eq(grace_sys_last_stdout(), "")
}

test "monotonic and realtime clocks plus UTC date boundaries" {
    let before = grace_time_now_ns()
    assert before > 0
    grace_time_sleep_ns(100000)
    grace_time_sleep_ms(1)
    assert grace_time_now_ns() - before >= 1000000
    let sec = grace_time_unix_sec()
    assert sec > 0
    assert grace_time_unix_ms() >= sec * 1000
    assert str.eq(grace_time_format_iso8601(-1), "1969-12-31T23:59:59Z")
    assert str.eq(grace_time_format_iso8601(951782400), "2000-02-29T00:00:00Z")
    assert str.eq(grace_time_format_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT")
    assert str.eq(grace_time_format_http_date(784111777), "Sun, 06 Nov 1994 08:49:37 GMT")
}

test "buffered I/O and inotify handle multiple events per read" {
    let dir = fs_temp_dir_create("grace_fs_watch_")
    assert str.len(dir) > 0
    var watcher = FsWatcher.new()
    assert watcher.is_valid()
    let wd = watcher.watch(dir, IN_CREATE | IN_CLOSE_WRITE)
    assert wd >= 0
    let path = grace_fs_path_join(dir, "lines")
    var writer = BufWriter.with_capacity(File.create(path), 64)
    let line = str.repeat("a", 63)
    assert writer.write_str(line)
    assert writer.write_str("\r\ntail")
    assert writer.close()
    let created = watcher.poll_event(1000)
    assert created.valid && created.wd == wd
    assert str.eq(created.name, "lines") && (created.mask & IN_CREATE) != 0
    let closed = watcher.poll_event(1000)
    assert closed.valid && (closed.mask & IN_CLOSE_WRITE) != 0
    assert watcher.unwatch(wd)
    watcher.close()
    var reader = BufReader.with_capacity(File.open(path), 64)
    assert str.eq(reader.read_line(), line)
    assert str.eq(reader.read_line(), "tail")
    assert reader.is_eof()
    reader.close()
    assert grace_fs_remove_all(dir) == 1
}

test "parallel execution preserves other child handles and captures failures" {
    let command = Command.new("/bin/true")
    var child = command.spawn()
    assert child.is_valid()
    child.close()
    var jobs = StrVec.new()
    jobs.push("/bin/true")
    jobs.push("/bin/sh\n-c\nprintf failure >&2; exit 13")
    assert grace_sys_exec_parallel(jobs, 2) == 13
    assert str.eq(grace_sys_last_stderr(), "failure")
    assert child.wait() == 0
}
