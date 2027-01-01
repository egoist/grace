// Database files that stay on disk: what is in memory, and what survives.
use std.fs
use std.sqlite.{Sqlite}
use std.str
use std.sys

fn resident_kb() -> i64 with fs.Read {
    let lines = str.split(fs.read_text("/proc/self/status"), "\n")
    for i in 0..lines.len() {
        let line = lines.get(i)
        if str.starts_with(line, "VmRSS:") { return str.parse_i64_or(str.trim(str.slice(line, 6, str.len(line) - 3)), 0) }
    }
    0
}

// A row proves its own text: it depends on the id, the version and the length.
fn body(id: i64, ver: i64, n: i64) -> str {
    let unit = "<" + str.from_i64(id) + ":" + str.from_i64(ver) + ">"
    str.slice(str.repeat(unit, n / str.len(unit) + 1), 0, n)
}

const SCHEMA: str = "CREATE TABLE t(id INTEGER PRIMARY KEY, ver INT, n INT, tag TEXT, body TEXT); CREATE INDEX t_tag ON t(tag)"

fn add(mut db: Sqlite, id: i64, n: i64) {
    var st = db.prepare("INSERT INTO t VALUES(?,0,?,?,?)")
    assert(st.arg_i64(id).arg_i64(n).arg_str("t" + str.from_i64(id % 7)).arg_str(body(id, 0, n)).run(), db.last_error())
}

fn change(mut db: Sqlite, id: i64, ver: i64, n: i64) {
    var st = db.prepare("UPDATE t SET ver=?, n=?, body=? WHERE id=?")
    assert(st.arg_i64(ver).arg_i64(n).arg_str(body(id, ver, n)).arg_i64(id).run(), db.last_error())
}

fn check_rows(mut db: Sqlite, count: i64) {
    var rows = db.query("SELECT id, ver, n, body FROM t ORDER BY id")
    assert(rows.len() == count, db.last_error() + " rows " + str.from_i64(rows.len()))
    for r in 0..rows.len() {
        assert(rows.str(r, 3) == body(rows.i64(r, 0), rows.i64(r, 1), rows.i64(r, 2)), "row " + str.from_i64(rows.i64(r, 0)))
    }
    assert(db.query_str("PRAGMA integrity_check") == "ok")
}

fn check_file(path: str, count: i64) {
    var db = Sqlite.open(path)
    assert(db.is_valid(), db.last_error())
    check_rows(mut db, count)
    db.close()
}

test "a checkpoint after the database became smaller copies every page" {
    let dir = fs.make_temp_dir("grace-shrink-")
    defer { assert(fs.remove_all(dir)) }
    for auto in 0..2 {
        let path = fs.path_join(dir, "shrink" + str.from_i64(auto) + ".db")
        var db = Sqlite.open(path)
        assert(db.exec(SCHEMA) && db.wal_mode() && db.exec("PRAGMA synchronous=NORMAL"))
        for i in 1..30 { add(mut db, i, 9000) }
        assert(db.checkpoint())
        // The first transaction of a new log needs fewer overflow pages than the
        // old row, so the whole file is laid out anew. Later ones touch few pages.
        change(mut db, 2, 1, 10)
        for i in 30..40 { add(mut db, i, 50) }
        if auto == 1 {
            assert(db.exec("PRAGMA wal_autocheckpoint=1"))
            add(mut db, 40, 50)
        } else {
            add(mut db, 40, 50)
            assert(db.checkpoint())
        }
        assert(!fs.exists(path + "-wal"))
        check_file(path, 40)
        check_rows(mut db, 40)
        db.close()
    }
}

test "values on disk follow updates, rollbacks and deletes" {
    let dir = fs.make_temp_dir("grace-cold-rows-")
    defer { assert(fs.remove_all(dir)) }
    for mode in 0..2 {
        let path = fs.path_join(dir, "rows" + str.from_i64(mode) + ".db")
        var db = Sqlite.open(path)
        assert(db.exec(SCHEMA) && (mode == 0 || db.wal_mode()))
        for i in 1..101 { add(mut db, i, if i % 3 == 0 { 300 } else { 1000 + i * 90 }) }
        db.close()
        db = Sqlite.open(path)
        check_rows(mut db, 100)

        assert(db.begin_immediate())
        change(mut db, 5, 1, 12000)
        add(mut db, 200, 7000)
        check_rows(mut db, 101)
        assert(db.rollback())
        check_rows(mut db, 100)

        assert(db.exec("SAVEPOINT a; UPDATE t SET body = 'x', n = 1 WHERE id < 50"))
        assert(db.exec("ROLLBACK TO a; RELEASE a"), db.last_error())
        change(mut db, 7, 2, 15000)
        change(mut db, 8, 2, 4)
        assert(db.exec("UPDATE t SET tag = body WHERE id = 11"))
        change(mut db, 11, 3, 2000)
        assert(db.query_str("SELECT tag FROM t WHERE id = 11") == body(11, 0, 1990))
        assert(db.exec("DELETE FROM t WHERE id % 10 = 0"), db.last_error())
        check_rows(mut db, 90)
        assert(db.exec("UPDATE t SET id = id + 1000, ver = ver, body = body WHERE id = 13"))
        assert(db.query_str("SELECT body FROM t WHERE id = 1013") == body(13, 0, 2170))
        assert(db.exec("UPDATE t SET id = 13 WHERE id = 1013"))
        assert(db.exec("VACUUM"), db.last_error())
        check_rows(mut db, 90)
        db.close()
        check_file(path, 90)
    }
}

test "a pinned snapshot keeps the values that another connection replaces" {
    let dir = fs.make_temp_dir("grace-cold-pin-")
    defer { assert(fs.remove_all(dir)) }
    let path = fs.path_join(dir, "pin.db")
    var a = Sqlite.open(path)
    assert(a.exec(SCHEMA) && a.wal_mode())
    for i in 1..61 { add(mut a, i, 9000) }
    var b = Sqlite.open(path)
    assert(b.begin())
    for i in 1..61 { change(mut a, i, 1, 8000) }
    assert(a.checkpoint())
    for i in 1..61 { assert(b.query_str("SELECT body FROM t WHERE id = " + str.from_i64(i)) == body(i, 0, 9000)) }
    assert(b.rollback())
    check_rows(mut b, 60)
    assert(b.query_i64("SELECT min(ver) FROM t") == 1)

    // A cursor that is half way through its rows
    var st = b.prepare("SELECT id, body FROM t")
    assert(st.step() && st.col_str(1) == body(1, 1, 8000))
    for i in 1..61 { change(mut a, i, 2, 7000) }
    assert(a.checkpoint())
    for i in 2..61 { assert(st.step() && st.col_str(1) == body(i, 1, 8000), "cursor row " + str.from_i64(i)) }
    a.close()
    b.close()
}

fn next(mut s: Vec[i64], n: i64) -> i64 {
    var x = s[0]
    x = x ^ (x << 13)
    x = x ^ ((x >> 7) & 0x1ffffffffffffff)
    x = x ^ (x << 17)
    s[0] = x
    (x & 0x7fffffffffff) % n
}

test "random writes, checkpoints and restarts lose nothing" {
    let dir = fs.make_temp_dir("grace-random-")
    defer { assert(fs.remove_all(dir)) }
    for mode in 0..3 {
        let path = fs.path_join(dir, "r" + str.from_i64(mode) + ".db")
        var db = Sqlite.open(path)
        assert(db.exec(SCHEMA) && (mode == 0 || db.wal_mode()))
        var seed = Vec[i64].new()
        seed.push(88172645463325252 + mode)
        var vers = Vec[i64].new()
        vers.push(-1) // ids start at 1, and -1 is a deleted row
        var live = 0
        for op in 0..350 {
            if op % 50 == 0 {
                let _ = db.exec("PRAGMA synchronous=NORMAL; PRAGMA wal_autocheckpoint=" + (if mode == 2 { "40" } else { "0" }))
            }
            let n = if next(mut seed, 2) == 0 { next(mut seed, 400) } else { next(mut seed, 30000) }
            let k = next(mut seed, 100)
            let id = next(mut seed, vers.len())
            if k < 45 || live == 0 {
                add(mut db, vers.len(), n)
                vers.push(0)
                live += 1
            } else if k < 75 {
                if vers[id] < 0 { continue }
                vers[id] += 1
                assert(db.begin_immediate())
                change(mut db, id, vers[id], n)
                if k % 4 == 0 { assert(db.rollback()); vers[id] -= 1 } else { assert(db.commit(), db.last_error()) }
            } else if k < 80 {
                if vers[id] < 0 { continue }
                assert(db.exec("DELETE FROM t WHERE id = " + str.from_i64(id)), db.last_error())
                vers[id] = -1
                live -= 1
            } else if k < 84 {
                assert(db.exec("PRAGMA wal_checkpoint"))
            } else if k < 88 {
                db.close()
                db = Sqlite.open(path)
                assert(db.is_valid(), db.last_error())
            } else if vers[id] >= 0 {
                var st = db.prepare("SELECT ver, n, body FROM t WHERE id = ?")
                let r = st.arg_i64(id).query()
                assert(r.len() == 1 && r.i64(0, 0) == vers[id] && r.str(0, 2) == body(id, vers[id], r.i64(0, 1)), "row " + str.from_i64(id))
            }
        }
        check_rows(mut db, live)
        db.close()
        check_file(path, live)
    }
}

// A program that opens the database creates the WAL-index empty and fills it a moment
// later. Until then no page can be read, and when it closes the file is the same again.
test "a value that could not be read is read again later" {
    let dir = fs.make_temp_dir("grace-unread-")
    defer { assert(fs.remove_all(dir)) }
    let path = fs.path_join(dir, "unread.db")
    var db = Sqlite.open(path)
    assert(db.exec(SCHEMA) && db.wal_mode())
    for i in 1..101 { add(mut db, i, 1000 + i * 90) }
    assert(db.checkpoint())
    db.close()
    assert(!fs.exists(path + "-wal") && !fs.exists(path + "-shm"))

    db = Sqlite.open(path)
    let _ = db.exec("PRAGMA busy_timeout = 50")
    assert(db.begin_immediate())
    assert(fs.write_bytes(path + "-shm", Bytes.zeroed(32768)))
    assert(db.query("SELECT body FROM t WHERE id = 50").len() == 0 && db.last_err != "")
    assert(fs.remove(path + "-shm"))
    assert(db.rollback())
    assert(db.query_str("SELECT body FROM t WHERE id = 50") == body(50, 0, 5500), "the value is lost: " + db.last_error())
    assert(db.exec("UPDATE t SET tag = 'x' WHERE id = 50"), db.last_error())
    check_rows(mut db, 100)
    check_file(path, 100)
    db.close()
}

test "large values and pages stay on disk" {
    let dir = fs.make_temp_dir("grace-cold-")
    defer { assert(fs.remove_all(dir)) }
    let path = fs.path_join(dir, "cold.db")
    var db = Sqlite.open(path)
    assert(db.exec(SCHEMA) && db.wal_mode() && db.exec("PRAGMA synchronous=NORMAL"))
    let base = resident_kb()
    for i in 1..1501 { add(mut db, i, 20000) }
    assert(db.query_i64("SELECT count(*) FROM t WHERE length(body) = 20000") == 1500)
    // 30 MB of text, which used to be there twice
    assert(resident_kb() - base < 20000, "while writing: " + str.from_i64(resident_kb() - base) + " KB")
    db.close()

    var again = Sqlite.open(path)
    let opened = resident_kb()
    for i in 1..1501 {
        var st = again.prepare("SELECT body FROM t WHERE id = ?")
        let want = body(i, 0, 20000)
        var rows = st.arg_i64(i).query()
        assert(rows.len() == 1 && rows.str_eq(0, 0, want))
    }
    assert(resident_kb() - opened < 8000, "while reading: " + str.from_i64(resident_kb() - opened) + " KB")
    again.close()
}
