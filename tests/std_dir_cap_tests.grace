// Tests for the attenuated `std.fs.DirCap` capability.

use std.fs
use std.str

test "std.fs.DirCap allows in-root reads and writes" {
    let root = fs.make_temp_dir("grace_dir_cap_")
    assert str.len(root) > 0
    let cap = fs.dir(root)

    assert cap.mkdir("notes")
    assert cap.write_text("notes/a.txt", "hello")
    assert cap.exists("notes/a.txt")
    assert cap.read_text("notes/a.txt") == "hello"

    let listed = cap.list_dir("notes")
    var found = false
    var i = 0
    while i < listed.len() {
        if str.eq(listed.get(i), "a.txt") { found = true }
        i += 1
    }
    assert found
    assert cap.remove("notes/a.txt")
    assert !cap.exists("notes/a.txt")
    assert fs.remove_all(root)
}

test "std.fs.DirCap rejects traversal, absolute paths and drives" {
    let root = fs.make_temp_dir("grace_dir_cap_")
    assert str.len(root) > 0
    let cap = fs.dir(root)
    assert cap.write_text("ok.txt", "inside")

    assert str.len(cap.resolve("")) == 0
    assert str.len(cap.resolve("..")) == 0
    assert str.len(cap.resolve("../outside.txt")) == 0
    assert str.len(cap.resolve("notes/../../outside.txt")) == 0
    assert str.len(cap.resolve("/etc/passwd")) == 0
    assert str.len(cap.resolve("C:windows/system32")) == 0
    assert str.len(cap.resolve("\\server\\share")) == 0

    assert cap.read_text("../outside.txt") == ""
    assert !cap.write_text("../outside.txt", "escaped")
    assert !cap.remove("../outside.txt")
    assert cap.list_dir("..").len() == 0
    assert cap.read_text("ok.txt") == "inside"

    assert fs.remove_all(root)
}
