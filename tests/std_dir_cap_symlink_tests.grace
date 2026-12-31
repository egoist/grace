// @platform(macos, linux)
// Verifies kernel-enforced DirCap isolation: symlinks inside the root cannot
// escape to read or overwrite files outside it.

use __mem
use std.fs
use std.str

extern (trusted: native) "C" {
    fn symlink(target: i64, linkpath: i64) -> i64
}

test "DirCap blocks symlink escapes via openat O_NOFOLLOW" {
    let root = fs.make_temp_dir("grace_dir_cap_sym_")
    let outside = fs.make_temp_dir("grace_dir_cap_out_")
    assert str.len(root) > 0 && str.len(outside) > 0
    let cap = fs.dir(root)
    defer {
        cap.close()
        let _ = fs.remove_all(root)
        let _ = fs.remove_all(outside)
    }

    let secret = fs.path_join(outside, "secret.txt")
    assert fs.write_text(secret, "TOP SECRET")

    // File symlink pointing outside the capability root.
    assert symlink(__mem.ptr_of(secret), __mem.ptr_of(fs.path_join(root, "link"))) == 0
    assert cap.read_text("link") == ""
    assert cap.read_bytes("link").len() == 0
    assert !cap.exists("link")
    assert !cap.write_text("link", "OVERWRITTEN")
    assert !cap.mkdir("link/sub")
    assert fs.read_text(secret) == "TOP SECRET"

    // Directory symlink pointing outside the capability root.
    assert symlink(__mem.ptr_of(outside), __mem.ptr_of(fs.path_join(root, "linkdir"))) == 0
    assert cap.read_text("linkdir/secret.txt") == ""
    assert !cap.write_text("linkdir/secret.txt", "OVERWRITTEN")
    assert cap.list_dir("linkdir").len() == 0
    assert !cap.mkdir("linkdir/sub")
    assert cap.read_text("linkdir/secret.txt") == ""
    assert fs.read_text(secret) == "TOP SECRET"

    // Legitimate in-root paths still work, including nested directories.
    assert cap.mkdir("notes")
    assert cap.write_text("notes/ok.txt", "inside")
    assert cap.read_text("notes/ok.txt") == "inside"
    assert cap.exists("notes/ok.txt")
    assert cap.list_dir("notes").len() == 1
    assert cap.remove("notes/ok.txt")
    assert !cap.exists("notes/ok.txt")
}
