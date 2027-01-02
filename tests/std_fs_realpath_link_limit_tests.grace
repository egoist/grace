// @platform(macos, windows)
// When the system gives up on the links of a path, std.fs.realpath returns ""
// instead of a path that still names a link.

use std.fs
use std.sqlite
use std.sqlite.{Sqlite}
use std.str
use std.sys

// More links than macOS (32) or Windows (63) follows in one path.
const CHAIN: i64 = 70

fn link_dir(target: str, link: str) -> bool with fs.Read + fs.Write {
    if !str.eq(sys.os(), "windows") { return fs.symlink(target, link) }
    let win_link = str.replace_all(link, "/", "\\")
    let win_target = str.replace_all(target, "/", "\\")
    var argv = StrVec.new()
    argv.push("cmd")
    argv.push("/c")
    argv.push("mklink")
    argv.push("/J")
    argv.push(win_link)
    argv.push(win_target)
    sys.exec_capture(argv) == 0
}

// Links `<dir>/l70 -> l69 -> ... -> l1 -> target`, so that `l<n>` needs n links.
// Build from the outer link inward so `next` is never already an over-limit chain:
// on Windows, `mklink /J` resolves the target's volume (via GetVolumePathName), which
// follows existing junctions and fails once `next` exceeds Windows' reparse limit.
fn link_chain(dir: str, target: str) with fs.Read + fs.Write {
    var n: i64 = CHAIN
    while n >= 1 {
        let link = nth(dir, target, n)
        let next = nth(dir, target, n - 1)
        assert(link_dir(next, link), "link_dir failed at n=" + str.from_i64(n) + ": " + sys.last_stderr() + sys.last_stdout())
        n -= 1
    }
}

fn nth(dir: str, target: str, n: i64) -> str {
    if n == 0 { str.concat(target, "") } else { fs.path_join(dir, "l" + str.from_i64(n)) }
}

// realpath must give `want` while the system opens paths with that many links, and "" past
// that. The C library on macOS follows one link more than the kernel, so either is right there.
fn right(path: str, links: i64, limit: i64, want: str) -> bool with fs.Read {
    let got = fs.realpath(path)
    if links <= limit { return str.eq(got, want) }
    str.eq(got, "") || (links == limit + 1 && str.eq(got, want))
}

test "realpath refuses links the system gives up on" {
    let root = fs.realpath(fs.make_temp_dir("grace_link_limit_"))
    let outside = fs.realpath(fs.make_temp_dir("grace_link_limit_out_"))
    assert str.len(root) > 0 && str.len(outside) > 0
    let cap = fs.dir(root)
    defer {
        cap.close()
        let _ = fs.remove_all(root)
        let _ = fs.remove_all(outside)
    }
    let file = fs.path_join(outside, "file.txt")
    assert fs.write_text(file, "outside")
    link_chain(root, outside)
    let deep = nth(root, outside, CHAIN)

    assert str.eq(fs.realpath(deep), "")
    assert str.eq(fs.abs_path(deep), "")
    assert str.eq(fs.realpath(fs.path_join(deep, "file.txt")), "")
    assert str.eq(fs.realpath(fs.path_join(deep, "new/file.txt")), "")
    // Only the walk over the single parts meets these links
    assert str.eq(fs.realpath(fs.path_join(root, "none/../l70/new.txt")), "")
    assert str.eq(cap.resolve("l70"), "")
    assert str.eq(cap.resolve("l70/new.txt"), "")

    let a = fs.path_join(root, "circle_a")
    let b = fs.path_join(root, "circle_b")
    assert(link_dir(b, a), "link_dir(b, a) failed: " + sys.last_stderr() + sys.last_stdout())
    assert(link_dir(a, b), "link_dir(a, b) failed: " + sys.last_stderr() + sys.last_stdout())
    assert str.eq(fs.realpath(a), "")
    assert str.eq(fs.realpath(fs.path_join(a, "new.txt")), "")

    // Sqlite must fail closed when realpath/abs_path returns "" on a link-limit or loop path.
    let db_file = fs.path_join(outside, "secret.db")
    var seed = Sqlite.open(db_file)
    assert seed.is_valid()
    assert seed.exec("CREATE TABLE t(v TEXT); INSERT INTO t VALUES('ok')")
    seed.close()

    for bad_db in [fs.path_join(deep, "secret.db"), fs.path_join(a, "secret.db")] {
        assert str.eq(fs.abs_path(bad_db), "")
        var db = Sqlite.open(bad_db)
        assert !db.valid && !db.is_valid() && db.last_code == sqlite.SQLITE_CANTOPEN
        assert !db.exec("CREATE TABLE leak(x INT)")
        db.close()

        var ro = Sqlite.open_readonly(bad_db)
        assert !ro.valid && !ro.is_valid() && ro.last_code == sqlite.SQLITE_CANTOPEN
        ro.close()

        var snap = Sqlite.open_snapshot(bad_db)
        assert !snap.valid && !snap.is_valid() && snap.last_code == sqlite.SQLITE_CANTOPEN
        snap.close()
    }

    // Such a link can still be removed, and only the link goes
    let before = fs.list_dir(root).len()
    assert fs.remove_all(a) && fs.remove_all(deep)
    assert fs.list_dir(root).len() == before - 2
    assert fs.read_text(file) == "outside"
}

// Bounded check: every chain of 0 to 70 links, and every split of 3 links below to
// 4 above the system's limit over two parts of one path, each to an existing and to a missing file.
test "realpath never names a link for any chain length around the system limit" {
    let root = fs.realpath(fs.make_temp_dir("grace_link_bound_"))
    assert str.len(root) > 0
    defer { let _ = fs.remove_all(root) }
    let first = fs.path_join(root, "first")
    let second = fs.path_join(root, "second")
    let target = fs.path_join(root, "target")
    assert fs.mkdir_all(first) && fs.mkdir_all(second) && fs.mkdir_all(target)
    let file = fs.path_join(target, "file.txt")
    let missing = fs.path_join(target, "missing.txt")
    assert fs.write_text(file, "here")
    link_chain(first, second)
    link_chain(second, target)

    // The system itself says how many links it follows
    var limit: i64 = 0
    while limit < CHAIN && fs.read_text(fs.path_join(nth(second, target, limit + 1), "file.txt")) == "here" { limit += 1 }
    assert limit > 1 && limit + 1 < CHAIN

    var n: i64 = 0
    while n <= CHAIN {
        let link = nth(second, target, n)
        assert right(link, n, limit, target)
        assert right(fs.path_join(link, "file.txt"), n, limit, file)
        assert right(fs.path_join(link, "missing.txt"), n, limit, missing)
        n += 1
    }

    var total = limit - 3
    while total <= limit + 4 {
        var head: i64 = 1
        while head < total {
            let link = fs.path_join(nth(first, second, head), "l" + str.from_i64(total - head))
            assert right(fs.path_join(link, "file.txt"), total, limit, file)
            assert right(fs.path_join(link, "missing.txt"), total, limit, missing)
            head += 1
        }
        total += 1
    }
}
