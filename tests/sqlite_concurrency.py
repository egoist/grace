"""Run with python3 tests/sqlite_concurrency.py, optionally setting GRACE_BIN."""

import argparse
import json
import os
import signal
import sqlite3
import sys
import time
import subprocess
from contextlib import closing, contextmanager
from pathlib import Path
from queue import Queue
from tempfile import TemporaryDirectory
from threading import Thread

ROOT = Path(__file__).resolve().parents[1]
COMPILER = Path(os.environ.get("GRACE_BIN", ROOT / "build" / "grace")).resolve()
TIMEOUT = 15

# A process holding a reservation waits for the parent on stdin. The other
# writer signals after opening the old snapshot, before begin_immediate().
HELPER = r'''
use std.fs
use std.str
use std.sys
use std.time
use std.sqlite.{Sqlite, SQLITE_BUSY}

fn main() with fs.Read + fs.Write {
    let path = sys.arg(1)
    let op = sys.arg(2)
    if op == "read" {
        var ro = Sqlite.open_readonly(path)
        assert ro.is_valid(), ro.last_error()
        let rows = ro.query_json("SELECT id, payload FROM events ORDER BY id")
        assert ro.ok(), ro.last_error()
        println(rows)
        ro.close()
        return
    }
    var db = Sqlite.open(path)
    assert db.is_valid(), db.last_error()
    defer { db.close() }
    if op == "bulk" {
        assert db.exec("INSERT INTO events VALUES(2, zeroblob(16000000))"), db.last_error()
        return
    }
    if op == "recover" {
        println(db.query_i64("SELECT count(*) FROM events"))
        return
    }
    if op == "many" {
        // One transaction per row, each retried like any SQLite client would.
        let from = str.parse_i64_or(sys.arg(3), 0)
        let to = str.parse_i64_or(sys.arg(4), 0)
        db.busy_timeout(10000)
        assert db.exec("PRAGMA synchronous=NORMAL")
        for id in from..to {
            var tries = 0
            while true {
                var insert = db.prepare("INSERT INTO events(id,payload) VALUES(?,?)")
                if insert.arg_i64(id).arg_str("grace-" + str.from_i64(id) + str.repeat("x", 5000)).run() { break }
                assert db.last_code() == SQLITE_BUSY && tries < 200, db.last_error()
                tries += 1
            }
        }
        println("committed")
        return
    }
    let id = str.parse_i64_or(sys.arg(3), 0)
    let ms = str.parse_i64_or(sys.arg(4), 0)
    db.busy_timeout(ms)
    assert db.query_i64("PRAGMA busy_timeout") == ms
    if op == "wal" {
        assert db.wal_mode(), db.last_error()
        println(db.query_str("PRAGMA journal_mode"))
        return
    }
    if op == "status" {
        println(db.query_json("PRAGMA wal_checkpoint(NOOP)"))
        return
    }
    if op == "checkpoint" {
        if db.checkpoint() { println("checkpointed"); return }
        assert db.last_code() == SQLITE_BUSY, db.last_error()
        println("busy")
        return
    }
    if op == "wait" { println("opened") }
    let start = time.now_ns()
    if !db.begin_immediate() {
        let elapsed = (time.now_ns() - start) / 1000000
        assert db.last_code() == SQLITE_BUSY, db.last_error()
        assert !db.in_transaction()
        println("busy " + str.from_i64(elapsed))
        return
    }
    var insert = db.prepare("INSERT INTO events(id,payload) VALUES(?,?)")
    let text = "grace-" + str.from_i64(id) + str.repeat("x", 5000)
    assert insert.arg_i64(id).arg_str(text).exec() == 1, db.last_error()
    if op == "hold" {
        println("reserved")
        let decision = sys.read_stdin_line()
        if decision == "rollback" {
            assert db.rollback()
            println("rolled back")
            return
        }
        assert decision == "commit"
    }
    if !db.commit() {
        assert db.last_code() == SQLITE_BUSY, db.last_error()
        assert db.in_transaction() && db.rollback()
        println("commit busy")
        return
    }
    println("committed")
}
'''


def run(*args, timeout=TIMEOUT):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    assert result.returncode == 0, (args, result.returncode, result.stdout, result.stderr)
    return result.stdout.strip()


@contextmanager
def writer(helper, path, action, row, ms=0):
    proc = subprocess.Popen(
        [helper, path, action, str(row), str(ms)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    with proc:
        try:
            # A timeout on readiness also works for anonymous pipes on Windows.
            ready = Queue()
            Thread(target=lambda: ready.put(proc.stdout.readline()), daemon=True).start()
            line = ready.get(timeout=TIMEOUT)
            if not line:
                raise AssertionError((action, proc.communicate(timeout=TIMEOUT)))
            assert line.strip() == ("reserved" if action == "hold" else "opened"), line
            yield proc
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=TIMEOUT)


def finish(proc, decision=""):
    out, err = proc.communicate(decision, timeout=TIMEOUT)
    assert proc.returncode == 0, (proc.returncode, out, err)
    return out.strip()


def connect(path):
    return closing(sqlite3.connect(path, timeout=0, isolation_level=None))


def expected(ids):
    return [(i, f"grace-{i}" + "x" * 5000 if i > 0 else f"python{i}") for i in ids]


def verify_python(conn, ids):
    assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    assert conn.execute("SELECT id,payload FROM events ORDER BY id").fetchall() == expected(ids)


def verify_grace(helper, path, ids):
    data = json.loads(run(helper, path, "read"))
    assert [(row["id"], row["payload"]) for row in data] == expected(ids)


def seed(path):
    with connect(path) as conn:
        assert conn.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
        conn.execute("CREATE TABLE events(id INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
        conn.execute("INSERT INTO events VALUES(0,'python0')")


def test_writers(helper, path, wal):
    seed(path)
    if wal:
        assert run(helper, path, "wal") == "wal"
    # Holding one transaction open makes the timeout deterministic. Measure
    # time inside begin_immediate, excluding process and database startup.
    with writer(helper, path, "hold", 1) as owner:
        verify_grace(helper, path, [0])
        status, elapsed = run(helper, path, "write", "3", "75").split()
        assert status == "busy" and int(elapsed) >= 74, (status, elapsed)
        with writer(helper, path, "wait", 2, 5000) as waiter:
            assert finish(owner, "commit\n") == "committed"
            assert finish(waiter) == "committed"
    verify_grace(helper, path, [0, 1, 2])
    with writer(helper, path, "hold", 3) as owner:
        assert finish(owner, "rollback\n") == "rolled back"
    # An abruptly terminated process releases its reservation. Its pending
    # row was never published and the next writer can commit immediately.
    with writer(helper, path, "hold", 3) as owner:
        owner.kill()
        owner.wait(timeout=TIMEOUT)
    verify_grace(helper, path, [0, 1, 2])
    assert run(helper, path, "write", "4") == "committed"
    with connect(path) as conn:
        verify_python(conn, [0, 1, 2, 4])


def test_rollback_locks(helper, path):
    seed(path)
    with connect(path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        assert run(helper, path, "write", "1").startswith("busy ")
        conn.rollback()
        with writer(helper, path, "hold", 1) as owner:
            verify_python(conn, [0])
            try:
                conn.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as exc:
                assert "locked" in str(exc).lower(), exc
            else:
                raise AssertionError("SQLite acquired a second reserved writer lock")
            assert finish(owner, "commit\n") == "committed"
        conn.execute("INSERT INTO events VALUES(-1,'python-1')")
        verify_python(conn, [-1, 0, 1])
    verify_grace(helper, path, [-1, 0, 1])
    assert not Path(str(path) + "-journal").exists()


def test_wal(helper, path):
    seed(path)
    assert run(helper, path, "wal") == "wal"
    original = path.read_bytes()
    assert run(helper, path, "write", "1") == "committed"
    wal = Path(str(path) + "-wal")
    shm = Path(str(path) + "-shm")
    frames = wal.read_bytes()
    assert len(frames) > len(original) and path.read_bytes() == original
    # Preserve an independent crash fixture before Python opens the WAL.
    torn = path.with_name("interrupted.db")
    torn_wal = Path(str(torn) + "-wal")
    torn_wal.write_bytes(frames)
    torn.write_bytes(bytes(512) + original[512:len(original) // 2 + 75])

    with connect(path) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        conn.execute("PRAGMA wal_autocheckpoint=0")
        verify_python(conn, [0, 1])
        conn.execute("INSERT INTO events VALUES(-1,'python-1')")
        assert wal.stat().st_size > len(frames) and shm.is_file()
        conn.execute("BEGIN")
        verify_python(conn, [-1, 0, 1])
        # A live SQLite reader pins the WAL. Grace may read and append frames
        # but must not retire or overwrite the sidecars behind the reader.
        verify_grace(helper, path, [-1, 0, 1])
        assert run(helper, path, "checkpoint") == "busy"
        assert run(helper, path, "write", "2") == "committed"
        assert wal.is_file() and shm.is_file()
        verify_python(conn, [-1, 0, 1])
        # SQLite normally checkpoints on last close. Capture its committed
        # frames before that happens, without copying a live shared index.
        mixed = path.with_name("mixed.db")
        mixed_wal = Path(str(mixed) + "-wal")
        mixed.write_bytes(original)
        mixed_wal.write_bytes(wal.read_bytes())
        conn.rollback()
        verify_python(conn, [-1, 0, 1, 2])
        # Keep the SQLite connection open so its shared index reports how
        # much of this generation has actually been copied to the main file.
        before_status, = json.loads(run(helper, path, "status"))
        assert before_status["log"] > 0 and before_status["checkpointed"] == 0
        busy, log, done = conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
        assert not busy and log == done and log == before_status["log"]
        after_status, = json.loads(run(helper, path, "status"))
        assert after_status == {"busy": 0, "log": log, "checkpointed": done}

    assert run(helper, mixed, "checkpoint") == "checkpointed"
    assert not mixed_wal.exists()
    with connect(mixed) as conn:
        verify_python(conn, [-1, 0, 1, 2])

    # A complete committed WAL can reconstruct even a torn page-one header.
    damaged = torn.read_bytes()
    verify_grace(helper, torn, [0, 1])
    assert torn.read_bytes() == damaged and torn_wal.read_bytes() == frames
    assert run(helper, torn, "checkpoint") == "checkpointed"
    assert not torn_wal.exists() and not Path(str(torn) + "-shm").exists()
    assert torn.read_bytes().startswith(b"SQLite format 3\0")
    with connect(torn) as conn:
        verify_python(conn, [0, 1])


PEER = r"""
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1], timeout=20, isolation_level=None)
conn.execute("PRAGMA synchronous=NORMAL")
for i in range(int(sys.argv[2]), int(sys.argv[3])):
    conn.execute("INSERT INTO events VALUES(?,?)", (-i, f"python{-i}"))
    if i % 10 == 0: assert conn.execute("PRAGMA quick_check").fetchall() == [("ok",)]
"""


def wal_seed(helper, path):
    seed(path)
    assert run(helper, path, "wal") == "wal"


def test_wal_peers(helper, path):
    """Grace and SQLite take turns while SQLite connections stay open."""
    wal = Path(str(path) + "-wal")
    wal_seed(helper, path)
    ids = [0]

    def grace(*rows):
        assert run(helper, path, "many", str(rows[0]), str(rows[-1] + 1), timeout=60) == "committed"
        ids.extend(rows)

    with connect(path) as idle, connect(path) as conn:
        verify_python(idle, ids)
        # An idle connection is enough to hold SQLite's shared lock.
        for i in range(1, 6):
            grace(i)
            verify_python(idle, sorted(ids))
            conn.execute("INSERT INTO events VALUES(?,?)", (-i, f"python{-i}"))
            ids.append(-i)
            verify_grace(helper, path, sorted(ids))
        # An uncommitted transaction holds the write lock.
        conn.execute("BEGIN IMMEDIATE")
        assert run(helper, path, "write", "99").startswith("busy ")
        # Spilling pages and rolling back leaves dead frames in the log and
        # dead entries in its index. The next writer has to replace both.
        conn.execute("PRAGMA cache_size=1")
        conn.execute("PRAGMA cache_spill=1")
        conn.executemany("INSERT INTO events VALUES(?,zeroblob(9000))", [(i,) for i in range(5000, 5100)])
        size = wal.stat().st_size
        conn.rollback()
        grace(6)
        assert wal.stat().st_size <= size
        verify_python(idle, sorted(ids))
        verify_grace(helper, path, sorted(ids))
        # Start a new generation after a checkpoint reset the log.
        for mode in ("RESTART", "TRUNCATE"):
            assert conn.execute(f"PRAGMA wal_checkpoint({mode})").fetchone()[0] == 0
            grace(ids[-1] + 1)
            verify_python(idle, sorted(ids))
        # Idle peers never checkpoint, so Grace has to bound the log itself.
        grace(*range(ids[-1] + 1, ids[-1] + 601))
        assert wal.stat().st_size < 1400 * 4120
        verify_python(idle, sorted(ids))
        # A reader pins the log past the first block of the index, and keeps
        # seeing its own snapshot.
        idle.execute("BEGIN")
        before = sorted(ids)
        verify_python(idle, before)
        grace(*range(ids[-1] + 1, ids[-1] + 1301))
        assert wal.stat().st_size > 4400 * 4120
        verify_python(idle, before)
        idle.rollback()
        verify_python(idle, sorted(ids))
        with connect(path) as late:
            verify_python(late, sorted(ids))
        conn.execute("INSERT INTO events VALUES(-50,'python-50')")
        ids.append(-50)
        verify_grace(helper, path, sorted(ids))
    # The last SQLite connection checkpoints everything Grace appended.
    # Apple's build keeps the emptied log instead of deleting it.
    assert not wal.exists() or wal.stat().st_size == 0
    verify_grace(helper, path, sorted(ids))


def test_wal_contention(helper, path):
    """Several writers of both kinds at once: every commit survives."""
    wal_seed(helper, path)
    with connect(path) as idle:
        verify_python(idle, [0])
        procs = [subprocess.Popen([helper, path, "many", str(a), str(a + 60)]) for a in (1, 101)]
        procs += [subprocess.Popen([sys.executable, "-c", PEER, str(path), str(a), str(a + 60)]) for a in (1, 101)]
        for proc in procs:
            assert proc.wait(timeout=90) == 0, proc.args
        ids = [s * i for a in (1, 101) for i in range(a, a + 60) for s in (1, -1)]
        verify_python(idle, sorted(ids + [0]))
        verify_grace(helper, path, sorted(ids + [0]))


def test_wal_killed_peer(helper, path):
    """Sidecars left by killed processes of either kind are recovered."""
    wal_seed(helper, path)
    top = 0
    for step in range(6):
        hold = subprocess.Popen([sys.executable, "-c", "import sqlite3,sys,time\nc=sqlite3.connect(sys.argv[1]);c.execute('select count(*) from events').fetchone();print(flush=True);time.sleep(60)", str(path)], stdout=subprocess.PIPE)
        hold.stdout.readline()
        proc = subprocess.Popen([helper, path, "many", str(top + 1), str(top + 2001)])
        time.sleep(0.05 + step * 0.03)
        for victim in ((proc, hold) if step % 2 else (hold, proc)):
            victim.kill()
            victim.wait(timeout=TIMEOUT)
        hold.stdout.close()
        with connect(path) as conn:
            top = conn.execute("SELECT max(id) FROM events").fetchone()[0]
            verify_python(conn, range(top + 1))
        verify_grace(helper, path, range(top + 1))
    assert top > 0


def test_interrupted_write(helper, path):
    """Kill only the test child, after page one changed but before commit."""
    journal = Path(str(path) + "-journal")
    with connect(path) as conn:
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.execute("CREATE TABLE events(id INTEGER PRIMARY KEY, payload BLOB)")
        conn.execute("INSERT INTO events VALUES(1,zeroblob(8000000))")
    original = path.read_bytes()
    for reader in ("grace", "sqlite"):
        # The scheduler can miss this short interval. Never count a clean
        # exit or a kill before the first modified page as a recovery test.
        for attempt in range(3):
            path.write_bytes(original)
            with path.open("rb", buffering=0) as db, subprocess.Popen([helper, path, "bulk"]) as proc:
                deadline = time.monotonic() + TIMEOUT
                try:
                    while proc.poll() is None and time.monotonic() < deadline:
                        if journal.exists() and os.pread(db.fileno(), 4, 24) != original[24:28]:
                            break
                finally:
                    if proc.poll() is None:
                        proc.kill()
                    proc.wait(timeout=TIMEOUT)
            if proc.returncode == -signal.SIGKILL and journal.exists() and path.read_bytes() != original:
                break
            if journal.exists():
                journal.unlink()
        else:
            raise AssertionError("missed journal write interval")
        if reader == "grace":
            assert run(helper, path, "recover") == "1"
        with connect(path) as conn:
            assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert conn.execute("SELECT count(*) FROM events").fetchone() == (1,)
        assert original == path.read_bytes() and not journal.exists()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kill-during-write", action="store_true", help="exercise SIGKILL during a rollback-mode commit on POSIX")
    args = parser.parse_args()
    if args.kill_during_write and os.name != "posix":
        parser.error("--kill-during-write requires POSIX")
    with TemporaryDirectory(prefix="grace-sqlite-") as tmp:
        root = Path(tmp)
        source = root / "writer.grace"
        helper = root / ("writer.exe" if os.name == "nt" else "writer")
        source.write_text(HELPER, encoding="utf-8")
        run(COMPILER, "build", source, "--release", "-o", helper, timeout=120)
        if args.kill_during_write:
            test_interrupted_write(helper, root / "interrupted-write.db")
            print("ok: Grace and SQLite recovered the exact original after SIGKILL during writes")
        test_rollback_locks(helper, root / "rollback locks.db")
        print("ok: rollback lock interoperability")
        for mode in ("delete", "wal"):
            test_writers(helper, root / f"{mode}.db", mode == "wal")
            print(f"ok: {mode} concurrent Grace writers and busy timeout")
        test_wal(helper, root / "wal recovery.db")
        print("ok: WAL interoperability, torn database recovery and checkpoint")
        test_wal_peers(helper, root / "wal peers.db")
        print("ok: Grace commits while SQLite connections stay open")
        test_wal_contention(helper, root / "wal contention.db")
        print("ok: simultaneous Grace and SQLite writers")
        test_wal_killed_peer(helper, root / "wal killed.db")
        print("ok: recovery after killed WAL connections")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run this test without Python's -O flag to enable assertions")
    main()
