// @platform(linux, macos)
// `fs_glob` tries a pattern against each path relative to the walked directory,
// however that directory is spelled.
use std.fs
use std.rt_fs_sys_time.{fs_glob, fs_temp_dir_create}
use std.rt_posix_paths.{grace_fs_path_join, grace_fs_walk_rel}
use std.str

test "paths found below / are relative without losing their first byte" {
    // Walking the real / would read the whole disk, so build the path the walk reports.
    assert grace_fs_walk_rel("/", grace_fs_path_join("/", "etc/hosts")) == "etc/hosts"
    assert grace_fs_walk_rel("//", grace_fs_path_join("//", "etc/hosts")) == "etc/hosts"
}

test "fs_glob matches relative patterns with any number of trailing slashes" {
    let dir = fs_temp_dir_create("grace_fs_glob_")
    assert str.len(dir) > 0
    defer { let _ = fs.remove_all(dir) }
    assert fs.mkdir_all(fs.path_join(dir, "etc"))
    assert fs.write_text(fs.path_join(dir, "etc/hosts"), "x")
    for tail in ["", "/", "//", "///"] {
        let root = dir + tail
        let hits = fs_glob(root, "etc/*")
        assert hits.len() == 1, "trailing: " + tail
        assert hits.get(0) == fs.path_join(root, "etc/hosts")
        assert fs_glob(root, "tc/*").len() == 0
    }
    // A file as the root is matched by its own path.
    let file = fs.path_join(dir, "etc/hosts")
    assert fs_glob(file, file).len() == 1
}
