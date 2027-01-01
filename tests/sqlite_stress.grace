// One writer of tests/sqlite_stress.py: <file> <writer 0-7> <operations> <solo|many> <seed> [journal mode] [checkpoint frames]
// Every row proves its own text.
use std.sqlite.{Sqlite}
use std.str
use std.sys

fn rnd(mut s: Vec[i64], n: i64) -> i64 {
    var x = s[0]
    x = x ^ (x << 13); x = x ^ ((x >> 7) & 0x1ffffffffffffff); x = x ^ (x << 17)
    s[0] = x
    (x & 0x7fffffffffff) % n
}
fn body(id: i64, ver: i64, n: i64) -> str {
    let unit = "<" + str.from_i64(id) + ":" + str.from_i64(ver) + ">"
    str.slice(str.repeat(unit, n / str.len(unit) + 1), 0, n)
}
fn pick(mut s: Vec[i64]) -> i64 {
    let k = rnd(mut s, 10)
    if k < 4 { return rnd(mut s, 300) }
    if k < 8 { return 1000 + rnd(mut s, 9000) }
    rnd(mut s, 60000)
}
fn die(db: Sqlite, what: str) { println("FAIL " + what + ": " + db.last_error()); sys.exit(3) }

fn main() {
    var args = StrVec.new()
    for i in 0..sys.argc() { args.push(sys.arg(i)) }
    let path = args.get(1)
    let me = str.parse_i64_or(args.get(2), 0) // which process, rows are id % 8 == me
    let ops = str.parse_i64_or(args.get(3), 100)
    let solo = args.get(4) == "solo"
    var s = Vec[i64].new()
    s.push(88172645463325252 + me * 7919 + str.parse_i64_or(args.get(5), 0) * 104729)
    var db = Sqlite.open(path)
    let _ = db.exec("PRAGMA busy_timeout = 20000")
    if !db.exec("PRAGMA journal_mode = " + (if args.len() > 6 { args.get(6) } else { "WAL" })) { die(db, "mode") }
    let _ = db.exec("PRAGMA synchronous = NORMAL")
    if args.len() > 7 { let _ = db.exec("PRAGMA wal_autocheckpoint = " + args.get(7)) }
    if !db.exec("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY, ver INT, n INT, tag TEXT, body TEXT)") { die(db, "create") }
    let _ = db.exec("CREATE INDEX IF NOT EXISTS t_tag ON t(tag)")
    var next = db.query_i64("SELECT coalesce(max(id),0) FROM t WHERE id % 8 = " + str.from_i64(me)) / 8 + 1
    var busy = 0
    for op in 0..ops {
        let k = rnd(mut s, 100)
        let id = (1 + rnd(mut s, next)) * 8 + me
        let n = pick(mut s)
        if k < 40 {
            let nid = next * 8 + me
            var st = db.prepare("INSERT INTO t VALUES(?,?,?,?,?)")
            if st.arg_i64(nid).arg_i64(0).arg_i64(n).arg_str("t" + str.from_i64(nid % 97)).arg_str(body(nid, 0, n)).exec() >= 0 { next += 1 } else { busy += 1; if db.last_err != "database busy or snapshot changed" { die(db, "insert") } }
        } else if k < 48 {
            if !db.begin_immediate() { busy += 1; continue }
            let first = next
            for j in 0..5 {
                let nid = next * 8 + me
                var st = db.prepare("INSERT INTO t VALUES(?,?,?,?,?)")
                if st.arg_i64(nid).arg_i64(0).arg_i64(n).arg_str("x").arg_str(body(nid, 0, n)).exec() < 0 { die(db, "batch") }
                next += 1
            }
            let v = db.query_i64("SELECT ver FROM t WHERE id = " + str.from_i64(id)) + 1
            var up = db.prepare("UPDATE t SET ver=?, n=?, body=? WHERE id=?")
            if up.arg_i64(v).arg_i64(n).arg_str(body(id, v, n)).arg_i64(id).exec() < 0 { die(db, "batch update") }
            if rnd(mut s, 3) == 0 { let _ = db.rollback(); next = first } else if !db.commit() { let _ = db.rollback(); next = first; busy += 1 }
        } else if k < 60 {
            if !db.begin_immediate() { busy += 1; continue }
            let v = db.query_i64("SELECT ver FROM t WHERE id = " + str.from_i64(id)) + 1
            var up = db.prepare("UPDATE t SET ver=?, n=?, body=? WHERE id=?")
            if up.arg_i64(v).arg_i64(n).arg_str(body(id, v, n)).arg_i64(id).exec() < 0 { die(db, "update") }
            if !db.commit() { let _ = db.rollback(); busy += 1 }
        } else if k < 64 {
            if db.exec("UPDATE t SET tag = 'u" + str.from_i64(k) + "' WHERE id = " + str.from_i64(id)) == false { busy += 1 }
        } else if k < 66 && solo {
            if !db.exec("DELETE FROM t WHERE id = " + str.from_i64(id)) { die(db, "delete") }
        } else if k < 67 && solo {
            if !db.exec("SAVEPOINT a; UPDATE t SET body = 'zz', n = 2 WHERE id = " + str.from_i64(id) + "; ROLLBACK TO a; RELEASE a") { die(db, "savepoint") }
        } else if k < 68 {
            let _ = db.exec("PRAGMA wal_checkpoint(PASSIVE)")
        } else if k < 70 {
            db.close()
            db = Sqlite.open(path)
            let _ = db.exec("PRAGMA busy_timeout = 20000")
            let _ = db.exec("PRAGMA synchronous = NORMAL")
        } else if k < 75 {
            var all = db.query("SELECT id, ver, n, body FROM t WHERE id % 64 = " + str.from_i64(id % 64))
            if db.last_err != "" { if db.last_err == "database busy or snapshot changed" { busy += 1; continue }; die(db, "scan") }
            for r in 0..all.len() { if all.str(r, 3) != body(all.i64(r, 0), all.i64(r, 1), all.i64(r, 2)) { die(db, "scan mismatch at " + str.from_i64(all.i64(r, 0))) } }
        } else if k < 80 {
            let want = db.query_i64("SELECT n FROM t WHERE id = " + str.from_i64(id))
            let _ = db.query_str("SELECT body FROM t WHERE id = " + str.from_i64(id))
            let m = db.query_i64("SELECT count(*) FROM t WHERE length(body) <> n")
            if m != 0 { die(db, "length mismatch") }
            let _ = want
        } else {
            var st = db.prepare("SELECT ver, n, body FROM t WHERE id = ?")
            var r = st.arg_i64(id).query()
            if db.last_err != "" { if db.last_err == "database busy or snapshot changed" { busy += 1; continue }; die(db, "select") }
            if r.len() == 1 && r.str(0, 2) != body(id, r.i64(0, 0), r.i64(0, 1)) { die(db, "mismatch at " + str.from_i64(id)) }
        }
    }
    db.close()
    println("ok " + str.from_i64(next) + " rows, busy " + str.from_i64(busy))
}
