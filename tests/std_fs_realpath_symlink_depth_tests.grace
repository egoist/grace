// @platform(linux)
// std.fs.realpath follows at most 40 symbolic links, the Linux kernel's own
// limit. Past it, it returns "" instead of a path that still names a link.

use std.fs
use std.rt_sqlite_pager.{pager_read}
use std.sqlite
use std.sqlite.{Sqlite}
use std.str
use std.sys

// Links `<dir>/<prefix>0 -> <prefix>1 -> ... -> <prefix><count-1> -> target`, each link
// naming the next by its absolute path or by its name, and returns the first link's
// path, or `target` itself when `count` is 0.
fn link_chain(dir: str, prefix: str, count: i64, target: str, absolute: bool) -> str with fs.Write {
    var next = target
    var i = count - 1
    while i >= 0 {
        let name = prefix + str.from_i64(i)
        let link = fs.path_join(dir, name)
        assert fs.symlink(next, link)
        next = if absolute { link } else { name }
        i -= 1
    }
    if count == 0 { str.concat(target, "") } else { fs.path_join(dir, prefix + "0") }
}

// True when no leading part of the absolute path `path` is a symbolic link.
fn holds_no_link(path: str) -> bool with fs.Read {
    let parts = str.split(path, "/")
    var prefix = ""
    var i = 0
    while i < parts.len() {
        let part = parts.get(i)
        i += 1
        if str.len(part) == 0 { continue }
        prefix = prefix + "/" + part
        if fs.is_symlink(prefix) { return false }
    }
    true
}

// realpath must give `want` when the kernel follows the links of `path`, and "" when it cannot.
fn agrees_with_kernel(path: str, kernel_follows: bool, want: str) -> bool with fs.Read {
    let got = fs.realpath(path)
    if !holds_no_link(got) { return false }
    if kernel_follows { str.eq(got, want) } else { str.eq(got, "") }
}

test "realpath refuses a chain longer than 40 links instead of naming its last link" {
    let root = fs.make_temp_dir("grace_realpath_root_")
    let outside = fs.make_temp_dir("grace_realpath_out_")
    assert str.len(root) > 0 && str.len(outside) > 0
    let cap = fs.dir(root)
    defer {
        cap.close()
        let _ = fs.remove_all(root)
        let _ = fs.remove_all(outside)
    }
    let secret = fs.path_join(outside, "secret.txt")
    assert fs.write_text(secret, "outside")
    let want = fs.realpath(secret)
    assert str.len(want) > 0

    let forty = link_chain(root, "ok", 40, secret, false)
    assert fs.read_text(forty) == "outside"
    assert str.eq(fs.realpath(forty), want)

    // The kernel refuses 41 links. A path naming the 41st link would open the secret.
    let deep = link_chain(root, "l", 41, secret, false)
    assert fs.read_text(deep) == ""
    assert str.eq(fs.realpath(deep), "")
    assert str.eq(fs.abs_path(deep), "")
    assert str.eq(fs.realpath(fs.path_join(deep, "new.txt")), "")
    assert str.eq(cap.resolve("l0"), "")
    assert str.eq(cap.resolve("l0/new.txt"), "")

    let loop_a = fs.path_join(root, "loop_a")
    assert fs.symlink("loop_b", loop_a)
    assert fs.symlink("loop_a", fs.path_join(root, "loop_b"))
    assert str.eq(fs.realpath(loop_a), "")
    assert str.eq(cap.resolve("loop_a"), "")
}

// Bounded check: every chain of 0 to 45 links to a file and to a directory, and every
// split of 39 to 42 links across two parts of one path, each with relative and with
// absolute link targets. The kernel's own answer for each path is the expected one.
test "realpath agrees with the kernel for every chain length around the 40-link limit" {
    let root = fs.make_temp_dir("grace_realpath_bound_")
    assert str.len(root) > 0
    defer { let _ = fs.remove_all(root) }
    var cases = 0
    for absolute in [false, true] {
        let kind = if absolute { "abs" } else { "rel" }
        var n: i64 = 0
        while n <= 45 {
            let case_dir = fs.path_join(root, kind + "_chain_" + str.from_i64(n))
            let target_dir = fs.path_join(case_dir, "target")
            assert fs.mkdir_all(target_dir)
            let file = fs.path_join(target_dir, "file.txt")
            assert fs.write_text(file, "here")
            let want_dir = fs.realpath(target_dir)
            let want_file = fs.path_join(want_dir, "file.txt")

            let to_file = link_chain(case_dir, "f", n, file, absolute)
            let file_ok = fs.read_text(to_file) == "here"
            assert file_ok == (n <= 40)
            assert agrees_with_kernel(to_file, file_ok, want_file)

            let to_dir = link_chain(case_dir, "d", n, target_dir, absolute)
            let dir_ok = fs.is_file(fs.path_join(to_dir, "file.txt"))
            assert dir_ok == (n <= 40)
            assert agrees_with_kernel(fs.path_join(to_dir, "missing.txt"), dir_ok, fs.path_join(want_dir, "missing.txt"))
            cases += 2
            n += 1
        }
        var total: i64 = 39
        while total <= 42 {
            var first: i64 = 1
            while first < total {
                let second = total - first
                let case_dir = fs.path_join(root, kind + "_split_" + str.from_i64(first) + "_" + str.from_i64(second))
                let target_dir = fs.path_join(case_dir, "target")
                assert fs.mkdir_all(target_dir)
                assert fs.write_text(fs.path_join(target_dir, "file.txt"), "here")
                let want = fs.path_join(fs.realpath(target_dir), "file.txt")
                let head = link_chain(case_dir, "a", first, target_dir, absolute)
                let _ = link_chain(target_dir, "b", second, "file.txt", false)
                let path = fs.path_join(head, "b0")
                let ok = fs.read_text(path) == "here"
                assert ok == (total <= 40)
                assert agrees_with_kernel(path, ok, want)
                cases += 1
                first += 1
            }
            total += 1
        }
    }
    assert cases == 2 * (46 * 2 + 38 + 39 + 40 + 41)
}

test "sqlite fails closed when realpath returns empty without touching CWD sidecars" {
    let root = fs.make_temp_dir("grace_realpath_sql_root_")
    let outside = fs.make_temp_dir("grace_realpath_sql_out_")
    let work = fs.make_temp_dir("grace_realpath_sql_cwd_")
    assert str.len(root) > 0 && str.len(outside) > 0 && str.len(work) > 0
    let orig_cwd = sys.cwd()
    assert str.len(orig_cwd) > 0 && sys.chdir(work)
    defer {
        let _ = sys.chdir(orig_cwd)
        let _ = fs.remove_all(root)
        let _ = fs.remove_all(outside)
        let _ = fs.remove_all(work)
    }

    let db_file = fs.path_join(outside, "secret.db")
    var seed = Sqlite.open(db_file)
    assert seed.is_valid()
    assert seed.exec("CREATE TABLE t(v TEXT); INSERT INTO t VALUES('ok')")
    seed.close()

    let forty = link_chain(root, "s40_", 40, db_file, false)
    var ok_db = Sqlite.open(forty)
    assert ok_db.is_valid() && ok_db.query_str("SELECT v FROM t") == "ok"
    ok_db.close()

    let deep = link_chain(root, "s41_", 41, db_file, false)
    let loop_a = fs.path_join(root, "sql_loop_a")
    assert fs.symlink("sql_loop_b", loop_a)
    assert fs.symlink("sql_loop_a", fs.path_join(root, "sql_loop_b"))

    for bad_path in [deep, loop_a] {
        assert str.eq(fs.abs_path(bad_path), "")

        var db = Sqlite.open(bad_path)
        assert !db.valid && !db.is_valid() && db.last_code == sqlite.SQLITE_CANTOPEN
        assert !db.exec("CREATE TABLE leak(x INT)")
        db.close()

        var fast = Sqlite.open_fast(bad_path)
        assert !fast.valid && !fast.is_valid() && fast.last_code == sqlite.SQLITE_CANTOPEN
        fast.close()

        var ro = Sqlite.open_readonly(bad_path)
        assert !ro.valid && !ro.is_valid() && ro.last_code == sqlite.SQLITE_CANTOPEN
        ro.close()

        var snap = Sqlite.open_snapshot(bad_path)
        assert !snap.valid && !snap.is_valid() && snap.last_code == sqlite.SQLITE_CANTOPEN
        snap.close()
    }

    var img = Bytes.new()
    assert pager_read("", false, 0, Bytes.new(), mut img) == sqlite.SQLITE_CANTOPEN
    assert pager_read("", true, 0, Bytes.new(), mut img) == sqlite.SQLITE_CANTOPEN

    // In-memory empty-path constructors still work; read-only empty-path still fails with SQLITE_CANTOPEN.
    var mem = Sqlite.open("")
    assert mem.is_valid() && mem.is_memory && mem.last_code == sqlite.SQLITE_OK
    assert mem.exec("CREATE TABLE m(v INT); INSERT INTO m VALUES(42)")
    assert mem.query_i64("SELECT v FROM m") == 42
    assert !mem.backup_to(deep)
    assert !mem.backup_to(loop_a)
    mem.close()

    var mem_fast = Sqlite.open_fast("")
    assert mem_fast.is_valid() && mem_fast.is_memory && mem_fast.last_code == sqlite.SQLITE_OK
    assert mem_fast.exec("CREATE TABLE m(v INT); INSERT INTO m VALUES(7)")
    assert mem_fast.query_i64("SELECT v FROM m") == 7
    mem_fast.close()

    var empty_ro = Sqlite.open_readonly("")
    assert !empty_ro.valid && !empty_ro.is_valid() && empty_ro.last_code == sqlite.SQLITE_CANTOPEN
    empty_ro.close()

    var empty_snap = Sqlite.open_snapshot("")
    assert !empty_snap.valid && !empty_snap.is_valid() && empty_snap.last_code == sqlite.SQLITE_CANTOPEN
    empty_snap.close()

    assert !fs.exists("-journal") && !fs.exists("-wal") && !fs.exists("-shm")
    assert fs.list_dir(work).len() == 0

    // Even if sidecar-named files already exist in CWD, failing opens must leave them untouched.
    assert fs.write_text("-journal", "sentinel-j")
    assert fs.write_text("-wal", "sentinel-w")
    assert fs.write_text("-shm", "sentinel-s")
    var deep_with_sidecars = Sqlite.open(deep)
    assert !deep_with_sidecars.valid && deep_with_sidecars.last_code == sqlite.SQLITE_CANTOPEN
    deep_with_sidecars.close()
    assert fs.read_text("-journal") == "sentinel-j"
    assert fs.read_text("-wal") == "sentinel-w"
    assert fs.read_text("-shm") == "sentinel-s"
}
