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

test "lazy table loading and index-only correlated count leave big tables on disk" {
    let dir = fs.make_temp_dir("grace-lazy-")
    defer { assert(fs.remove_all(dir)) }
    let path = fs.path_join(dir, "lazy.db")
    var db = Sqlite.open(path)
    assert(db.exec(
        "CREATE TABLE sessions(id TEXT PRIMARY KEY, title TEXT);" +
        "CREATE TABLE events(id TEXT PRIMARY KEY, session_id TEXT NOT NULL, payload TEXT);" +
        "CREATE INDEX idx_ev_sid ON events(session_id);" +
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;"
    ), db.last_error())
    assert(db.begin_immediate())
    for s in 1..6 {
        let sid = "s_" + str.from_i64(s)
        var st = db.prepare("INSERT INTO sessions VALUES(?, ?)")
        assert(st.arg_str(sid).arg_str("title " + str.from_i64(s)).run(), db.last_error())
        for e in 0..(s * 10) {
            var se = db.prepare("INSERT INTO events VALUES(?, ?, ?)")
            let eid = "e_" + str.from_i64(s) + "_" + str.from_i64(e)
            assert(se.arg_str(eid).arg_str(sid).arg_str(body(s * 100 + e, 0, 8000)).run(), db.last_error())
        }
    }
    assert(db.commit(), db.last_error())
    assert(db.checkpoint())
    db.close()

    // Read-only open + correlated COUNT(*) walks only sessions + idx_ev_sid, never loading events
    var ro = Sqlite.open_readonly(path)
    assert(ro.is_valid(), ro.last_error())
    let before_kb = resident_kb()
    var rows = ro.query("SELECT id, title, (SELECT COUNT(*) FROM events WHERE session_id = sessions.id) FROM sessions ORDER BY id")
    assert(rows.len() == 5, ro.last_error())
    for r in 0..5 {
        let s = r + 1
        assert(rows.str(r, 0) == "s_" + str.from_i64(s))
        assert(rows.i64(r, 2) == s * 10, "count mismatch for s_" + str.from_i64(s))
    }
    assert(resident_kb() - before_kb < 2000, "lazy count used " + str.from_i64(resident_kb() - before_kb) + " KB")
    // Now actually touch events on demand and verify payload integrity
    assert(ro.query_str("SELECT payload FROM events WHERE id = 'e_3_7'") == body(307, 0, 8000))
    ro.close()

    // Mid-transaction lazy load + rollback must not corrupt or lose data
    var rw = Sqlite.open(path)
    assert(rw.is_valid(), rw.last_error())
    assert(rw.begin_immediate())
    // Touch sessions first, then lazily load events inside the active transaction
    assert(rw.exec("UPDATE sessions SET title = 'changed' WHERE id = 's_1'"), rw.last_error())
    assert(rw.query_i64("SELECT COUNT(*) FROM events WHERE session_id = 's_2'") == 20)
    assert(rw.exec("INSERT INTO events VALUES('e_new', 's_1', 'hello')"), rw.last_error())
    assert(rw.rollback())
    assert(rw.query_str("SELECT title FROM sessions WHERE id = 's_1'") == "title 1")
    assert(rw.query_i64("SELECT COUNT(*) FROM events WHERE session_id = 's_1'") == 10)
    assert(rw.query_str("PRAGMA integrity_check") == "ok")
    rw.close()
}

test "deferred on-disk B-tree index seek covers PK, secondary index, ORDER BY, LIMIT, overflow, and transactions" {
    let dir = fs.make_temp_dir("grace-seek-")
    defer { assert(fs.remove_all(dir)) }
    let path = fs.path_join(dir, "seek.db")
    var db = Sqlite.open(path)
    assert(db.exec(
        "CREATE TABLE items(" +
        "  pk INTEGER PRIMARY KEY," +
        "  code TEXT UNIQUE NOT NULL," +
        "  grp TEXT NOT NULL," +
        "  parent TEXT," +
        "  seq INTEGER NOT NULL," +
        "  body TEXT NOT NULL" +
        ");" +
        "CREATE INDEX idx_grp_parent ON items(grp, parent);" +
        "CREATE INDEX idx_grp_code ON items(grp, code);" +
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;"
    ), db.last_error())
    assert(db.begin_immediate())
    // 20 groups x 25 rows with 6 KB overflow payloads (~3 MB DB)
    var pk: i64 = 1
    for g in 1..21 {
        let gs = "g_" + (if g < 10 { "0" } else { "" }) + str.from_i64(g)
        for j in 0..25 {
            let cs = "c_" + gs + "_" + (if j < 10 { "0" } else { "" }) + str.from_i64(j)
            var st = db.prepare("INSERT INTO items VALUES(?, ?, ?, ?, ?, ?)")
            let pay = body(pk, 0, 6200)
            let _ = st.arg_i64(pk).arg_str(cs).arg_str(gs)
            if j == 0 { let _ = st.arg_null() } else { let _ = st.arg_str("p_" + str.from_i64(j - 1)) }
            assert(st.arg_i64(25 - j).arg_str(pay).run(), db.last_error())
            pk += 1
        }
    }
    assert(db.commit(), db.last_error())
    assert(db.checkpoint())
    db.close()

    // Read-only handle: deferred seeks must return exact rows without materializing the 3 MB table
    var ro = Sqlite.open_readonly(path)
    assert(ro.is_valid(), ro.last_error())
    let base_kb = resident_kb()

    // 1. INTEGER PRIMARY KEY point seek with >4 KB overflow payload
    var st_pk = ro.prepare("SELECT code, grp, seq, body FROM items WHERE pk = ?")
    var r_pk = st_pk.arg_i64(260).query()
    assert(r_pk.len() == 1 && r_pk.str(0, 0) == "c_g_11_09" && r_pk.str(0, 1) == "g_11" && r_pk.i64(0, 2) == 16)
    assert(r_pk.str_eq(0, 3, body(260, 0, 6200)))

    // 2. TEXT UNIQUE index point seek (FP_IDX_SELECT)
    var st_code = ro.prepare("SELECT pk, grp, body FROM items WHERE code = ?")
    var r_code = st_code.arg_str("c_g_07_24").query()
    assert(r_code.len() == 1 && r_code.i64(0, 0) == 175 && r_code.str(0, 1) == "g_07")
    assert(r_code.str_eq(0, 2, body(175, 0, 6200)))

    // 3. Covered composite index ORDER BY (prefers idx_grp_code over idx_grp_parent) + LIMIT
    var st_ord = ro.prepare("SELECT pk, code, body FROM items WHERE grp = ? ORDER BY code LIMIT 5")
    var r_ord = st_ord.arg_str("g_05").query()
    assert(r_ord.len() == 5, ro.last_error())
    for k in 0..5 {
        let want_pk = 4 * 25 + k + 1
        let want_code = "c_g_05_0" + str.from_i64(k)
        assert(r_ord.i64(k, 0) == want_pk && r_ord.str(k, 1) == want_code)
        assert(r_ord.str_eq(k, 2, body(want_pk, 0, 6200)))
    }

    // 4. Non-covered ORDER BY column DESC + LIMIT (must sort matching group rows properly)
    var st_desc = ro.prepare("SELECT pk, seq FROM items WHERE grp = ? ORDER BY seq DESC LIMIT 3")
    var r_desc = st_desc.arg_str("g_03").query()
    assert(r_desc.len() == 3 && r_desc.i64(0, 1) == 25 && r_desc.i64(1, 1) == 24 && r_desc.i64(2, 1) == 23)
    assert(r_desc.i64(0, 0) == 51 && r_desc.i64(1, 0) == 52 && r_desc.i64(2, 0) == 53)

    // 5. Empty match & NULL probe
    var r_miss = st_code.arg_str("c_does_not_exist").query()
    assert(r_miss.len() == 0)
    var st_null = ro.prepare("SELECT pk FROM items WHERE code = ?")
    var r_null = st_null.arg_null().query()
    assert(r_null.len() == 0)
    var r_pk_miss = st_pk.arg_i64(999999).query()
    assert(r_pk_miss.len() == 0)

    // Verify RSS stayed flat (deferred table stayed on disk)
    assert(resident_kb() - base_kb < 2500, "deferred seek used " + str.from_i64(resident_kb() - base_kb) + " KB")
    ro.close()

    // 6. Transaction INSERT OR IGNORE via stmt.exec() (FP_INSERT_FAST) + UPDATE / DELETE on deferred table
    var rw = Sqlite.open(path)
    assert(rw.is_valid(), rw.last_error())
    // Verify stmt.query_str / stmt.query_i64 / stmt.step on deferred table
    var st_qstr = rw.prepare("SELECT code FROM items WHERE pk = ?")
    assert(st_qstr.arg_i64(10).query_str() == "c_g_01_09")
    var st_qi64 = rw.prepare("SELECT seq FROM items WHERE pk = ?")
    assert(st_qi64.arg_i64(10).query_i64() == 16)
    assert(rw.begin_immediate())
    // First write on deferred table uses stmt.exec() FP_INSERT_FAST inside active tx!
    var st_dup = rw.prepare("INSERT OR IGNORE INTO items(pk, code, grp, parent, seq, body) VALUES(?, ?, ?, ?, ?, ?)")
    assert(st_dup.arg_i64(1).arg_str("c_g_01_00").arg_str("g_01").arg_null().arg_i64(25).arg_str("dup").exec() == 0, rw.last_error())
    var st_new = rw.prepare("INSERT OR IGNORE INTO items(pk, code, grp, parent, seq, body) VALUES(?, ?, ?, ?, ?, ?)")
    assert(st_new.arg_i64(501).arg_str("c_g_05_99").arg_str("g_05").arg_str("p_24").arg_i64(99).arg_str("fresh").exec() == 1, rw.last_error())
    assert(rw.exec("UPDATE items SET seq = 777 WHERE code = 'c_g_05_00'"), rw.last_error())
    assert(rw.exec("DELETE FROM items WHERE pk = 102"), rw.last_error())
    var r_tx = rw.query("SELECT pk, code, seq FROM items WHERE grp = 'g_05' ORDER BY code LIMIT 3")
    assert(r_tx.len() == 3 && r_tx.i64(0, 0) == 101 && r_tx.i64(0, 2) == 777 && r_tx.i64(1, 0) == 103)
    assert(rw.query_str("SELECT body FROM items WHERE pk = 501") == "fresh")
    assert(rw.commit(), rw.last_error())
    assert(rw.query_str("PRAGMA integrity_check") == "ok")
    rw.close()

    // Read-only BEGIN pins the OS snapshot without eagerly loading deferred tables,
    // and releases the lock on COMMIT so a subsequent writer succeeds immediately.
    var ro_tx = Sqlite.open_readonly(path)
    assert(ro_tx.is_valid(), ro_tx.last_error())
    assert(ro_tx.begin(), ro_tx.last_error())
    var r_ro = ro_tx.query("SELECT pk, seq FROM items WHERE grp = 'g_05' ORDER BY code LIMIT 2")
    assert(r_ro.len() == 2 && r_ro.i64(0, 0) == 101 && r_ro.i64(0, 1) == 777 && r_ro.i64(1, 0) == 103)
    assert(ro_tx.commit(), ro_tx.last_error())
    ro_tx.close()

    var rw2 = Sqlite.open(path)
    assert(rw2.is_valid(), rw2.last_error())
    assert(rw2.exec("UPDATE items SET seq = 888 WHERE pk = 101"), rw2.last_error())
    assert(rw2.query_i64("SELECT seq FROM items WHERE pk = 101") == 888)
    rw2.close()
}
