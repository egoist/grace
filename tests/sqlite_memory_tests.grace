// Results, replaced file images and exited threads give their memory back.
use std.fs
use std.sqlite
use std.sqlite.{Sqlite}
use std.str
use std.sys
use std.thread

struct Keep { s: str }

// Resident memory in KiB, or 0 where /proc is not available.
fn resident_kb() -> i64 with fs.Read {
    let status = fs.read_text("/proc/self/status")
    let at = str.find(status, "VmRSS:")
    if at < 0 { return 0 }
    str.parse_i64_or(str.trim(str.slice(status, at + 6, str.find(str.slice(status, at, str.len(status)), " kB") + at)), 0)
}

fn rows_of(mut db: Sqlite, sql: str) -> i64 {
    var rows = db.query(sql)
    let n = rows.len()
    rows.free()
    assert(rows.len() == 0, "a freed result is empty")
    n
}

test "a freed query result leaves nothing behind" {
    var db = sqlite.open_memory()
    assert(db.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, p INTEGER, a TEXT)"))
    for i in 0..10 {
        var add = db.prepare("INSERT INTO t VALUES(?,?,?)")
        assert(add.arg_i64(i).arg_i64(i - 1).arg_str(str.repeat("x", 10000)).run())
    }
    var queries = StrVec.new()
    queries.push("SELECT id, a FROM t")
    queries.push("SELECT id, a FROM t ORDER BY p DESC")
    queries.push("SELECT id, a FROM t ORDER BY p LIMIT 8 OFFSET 1")
    queries.push("SELECT a FROM t UNION SELECT a || id FROM t")
    queries.push("SELECT id, a FROM t UNION ALL SELECT id, a FROM t ORDER BY id LIMIT 9")
    queries.push("SELECT id, a FROM t EXCEPT SELECT id, a FROM t WHERE id < 3")
    queries.push("WITH RECURSIVE w(i, d) AS (SELECT 9, 0 UNION ALL SELECT t.p, d + 1 FROM t JOIN w ON t.id = i WHERE t.p >= 0) SELECT a FROM t JOIN w ON t.id = i ORDER BY d DESC")
    for q in 0..queries.len() {
        let sql = queries.get(q)
        for k in 0..20 { assert(rows_of(mut db, sql) > 0, sql) }
        let base = resident_kb()
        for k in 0..300 { let _ = rows_of(mut db, sql) }
        assert(resident_kb() - base < 8000, sql)
    }
    var text = db.prepare("SELECT a FROM t WHERE id = 3 ORDER BY p")
    assert(str.len(text.query_str()) == 10000)
    db.close()
}

test "rewriting a file database keeps one image of it" {
    let path = sys.temp_dir() + "/grace-sqlite-memory-" + str.from_i64(sys.pid()) + ".db"
    var db = Sqlite.open(path)
    assert(db.is_valid() && db.wal_mode() && db.exec("PRAGMA synchronous=NORMAL"))
    assert(db.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT); CREATE TABLE h(id TEXT PRIMARY KEY, v TEXT)"))
    for i in 0..60 {
        var add = db.prepare("INSERT INTO t(a) VALUES(?)")
        assert(add.arg_str(str.repeat("x", 30000)).run())
    }
    var base: i64 = 0
    for i in 0..120 {
        if i == 20 { base = resident_kb() }
        var put = db.prepare("INSERT OR REPLACE INTO h VALUES('k', ?)")
        assert(put.arg_str(str.from_i64(i)).run(), db.last_error())
    }
    // About 2 MB each. Without the release this grows by 200 MB.
    assert(resident_kb() - base < 40000, "one image")
    assert(db.query_i64("SELECT count(*) FROM t") == 60 && db.query_str("SELECT v FROM h") == "119")
    db.close()
    let _ = fs.remove(path); let _ = fs.remove(path + "-wal"); let _ = fs.remove(path + "-shm")
}

test "short threads share medium chunks" {
    var base: i64 = 0
    for i in 0..220 {
        if i == 20 { base = resident_kb() }
        // Text in a struct is never freed, so each thread leaves 80 KB in its chunk
        var h = thread.spawn(move || {
            let a = Keep { s: str.repeat("a", 40000) }
            let b = Keep { s: str.repeat("b", 40000) }
            str.len(a.s) + str.len(b.s)
        })
        let p = h.join()
        assert(p == 80000)
    }
    assert(resident_kb() - base < 60000, "one chunk per thread")
}

test "statements leave nothing behind" {
    var db = sqlite.open_memory()
    assert(db.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, p INTEGER, a TEXT); CREATE INDEX tp ON t(p)"))
    for i in 0..50 {
        var add = db.prepare("INSERT INTO t VALUES(?,?,'row')")
        assert(add.arg_i64(i).arg_i64(i - 1).run())
    }
    var base: i64 = 0
    for i in 0..30000 {
        if i == 3000 { base = resident_kb() }
        var put = db.prepare("UPDATE t SET a = ? WHERE id = ?")
        assert(put.arg_str("text").arg_i64(i % 50).run())
        var get = db.prepare("SELECT a FROM t WHERE p = ? ORDER BY id LIMIT 1")
        assert(get.arg_i64(i % 40).query().len() == 1)
        assert(db.exec("DELETE FROM t WHERE id = 1000"))
    }
    // About 9 KB each without the release, 240 MB
    assert(resident_kb() - base < 40000, str.from_i64(resident_kb() - base) + " KB")
    db.close()
}

test "sys.release_memory gives free memory back and keeps the rest" {
    let keep = str.repeat("kept ", 50000)
    for i in 0..6 {
        let big = str.repeat("x", 3000000 + i)
        assert(str.len(big) == 3000000 + i)
    }
    let before = resident_kb()
    sys.release_memory()
    assert(resident_kb() <= before)
    if before > 0 { assert(resident_kb() < 30000, str.from_i64(resident_kb()) + " KB") }
    assert(keep == str.repeat("kept ", 50000))
}
