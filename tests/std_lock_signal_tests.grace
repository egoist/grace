// Tests for std.fs advisory file locks and std.sys.kill.

use std.fs
use std.sys
use std.str

test "std.fs.lock_file exclusive and shared locks" {
    let dir = fs.make_temp_dir("grace_lock_")
    assert str.len(dir) > 0
    let path = fs.path_join(dir, "guard.lock")

    let fd1 = fs.lock_file(path, true)
    assert fd1 >= 0
    // A second exclusive lock on a different descriptor must not succeed.
    let blocked = fs.lock_file(path, true)
    assert blocked < 0
    fs.unlock_file(fd1)

    let shared1 = fs.lock_file(path, false)
    assert shared1 >= 0
    let shared2 = fs.lock_file(path, false)
    assert shared2 >= 0
    fs.unlock_file(shared1)
    fs.unlock_file(shared2)

    assert fs.remove_all(dir)
}

test "std.sys.kill checks process existence with signal 0" {
    assert sys.kill(sys.pid(), 0)
    assert !sys.kill(-1, 0)
}
