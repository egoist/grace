// tests/language_soundness_v044_tests.grace — Comprehensive v0.4.4 Language Soundness,
// Ownership, Resource Obligation, Concurrency, Collection & Capability Tests.

use std.str
use std.fs
use std.sys
use std.thread
use std.sync.{Mutex, RwLock, LockGuard, Shared, AtomicI64}
use std.collections.{Map, Set}
use std.prelude.{Option, Result}
use std.memfs.{MemFs}

// ---------------------------------------------------------------------------
// Helpers & Fixtures
// ---------------------------------------------------------------------------

static mut g_v044_drops: i64 = 0
static mut g_v044_log: str = ""

struct TrackDrop {
    id: i64,
}
impl TrackDrop {
    fn __drop(take self) {
        g_v044_drops += self.id
    }
}

enum PayloadBox {
    Empty,
    One(TrackDrop),
    Two(TrackDrop, TrackDrop),
}

struct Point2 {
    x: i64,
    y: i64,
}
impl Point2 {
    fn hash_u64(self) -> i64 {
        self.x * 1000003 + self.y
    }
    fn eq(self, other: Point2) -> bool {
        self.x == other.x && self.y == other.y
    }
}

struct SplitPair {
    a: i64,
    b: i64,
}
impl SplitPair {
    fn bump_a(mut self.{a}, delta: i64) {
        self.a += delta
    }
    fn bump_a_with_b(mut self.{a}, mut other: i64) {
        self.a += other
        other += 1
    }
}

must struct MustToken {
    val: i64,
}
impl MustToken {
    fn commit(take self) -> i64 {
        self.val * 2
    }
}

must enum MustJob {
    Pending(i64),
    Done,
}
impl MustJob {
    fn finish(take self) -> i64 {
        match self {
            .Pending(v) => v + 1,
            .Done => 0,
        }
    }
}

must struct ScopedRes {
    tag: str,
    fail_close: bool,
}
impl ScopedRes {
    fn close(take self) throws str {
        g_v044_log = str.concat(g_v044_log, str.concat("close:", str.concat(self.tag, ";")))
        if self.fail_close { throw str.concat("err:", self.tag) }
    }
}

fn resolve_test_bin() -> str with fs.Read {
    let env_bin = sys.env("GRACE_TEST_BIN")
    if str.len(env_bin) > 0 { return env_bin }
    if fs.is_file("build/grace") { return "build/grace" }
    ""
}

fn check_neg(grace_bin: str, dir: str, name: str, src: str, expected_code: str) -> bool with fs.Read + fs.Write {
    let fpath = fs.path_join(dir, name)
    let _ = fs.write_text(fpath, src)
    var argv = StrVec.with_capacity(3)
    argv.push(grace_bin)
    argv.push("check")
    argv.push(fpath)
    let rc = sys.exec_capture(argv)
    let err = sys.last_stderr()
    rc != 0 && str.contains(err, expected_code)
}

fn run_expect_trap(grace_bin: str, dir: str, name: str, src: str, expected_msg: str) -> bool with fs.Read + fs.Write {
    let fpath = fs.path_join(dir, name)
    let _ = fs.write_text(fpath, src)
    var argv = StrVec.with_capacity(3)
    argv.push(grace_bin)
    argv.push("run")
    argv.push(fpath)
    let rc = sys.exec_capture(argv)
    let out = str.concat(sys.last_stdout(), sys.last_stderr())
    rc != 0 && str.contains(out, expected_msg)
}

// ---------------------------------------------------------------------------
// 1. Enum Payload RAII, Direct Pointer Niche & Option/Result Methods
// ---------------------------------------------------------------------------

fn make_opt_track(flag: bool, id: i64) -> Option[TrackDrop] {
    if flag { Option[TrackDrop].Some(TrackDrop { id: id }) } else { Option[TrackDrop].None }
}

test "enum payload RAII, direct pointer niche, Option/Result methods, and let-else" {
    g_v044_drops = 0
    {
        let o1 = make_opt_track(true, 10)
        let o2 = make_opt_track(false, 99)
        assert o1.is_some()
        assert o2.is_none()
        // unwrap transfers ownership cleanly
        let t = o1.unwrap()
        assert t.id == 10
        assert g_v044_drops == 0
    }
    assert g_v044_drops == 10

    g_v044_drops = 0
    {
        let r1 = Result[TrackDrop, i64].Ok(TrackDrop { id: 20 })
        let r2 = Result[TrackDrop, i64].Err(404)
        assert r1.is_ok()
        assert r2.is_err()
        let v1 = r1.unwrap_or(TrackDrop { id: 3 })
        let v2 = r2.unwrap_or(TrackDrop { id: 5 })
        assert v1.id == 20 && v2.id == 5
        // Default TrackDrop(3) dropped immediately when r1 was Ok!
        assert g_v044_drops == 3
    }
    assert g_v044_drops == 28

    g_v044_drops = 0
    {
        let kept = match PayloadBox.Two(TrackDrop { id: 100 }, TrackDrop { id: 200 }) {
            .Two(a, _b) => a,
            .One(a) => a,
            .Empty => TrackDrop { id: 0 },
        }
        // Unmoved second payload (200) of temporary dropped at match exit; moved `a` (100) stays live
        assert g_v044_drops == 200
        assert kept.id == 100
    }
    assert g_v044_drops == 300

    // let pat = expr else { ... } with droppable enum payload
    g_v044_drops = 0
    {
        let .Some(item) = make_opt_track(true, 42) else { assert false; return }
        assert item.id == 42
        assert g_v044_drops == 0
    }
    assert g_v044_drops == 42

    // Direct pointer niche on Option[LockGuard[i64]] (RAII unlocks on scope exit)
    var mu = Mutex[i64].new(7)
    {
        let og = Option[LockGuard[i64]].Some(mu.lock())
        if og is .Some(mut g) && g.get() == 7 {
            g.set(19)
        } else {
            assert false
        }
    }
    assert mu.with_lock(|x| x) == 19
}

// ---------------------------------------------------------------------------
// 2. Moving Closures (`move ||`) & Structural Thread Safety
// ---------------------------------------------------------------------------

test "move closures transfer RAII ownership and conditional non-move drops in parent" {
    g_v044_drops = 0
    let done = Shared[AtomicI64].new(AtomicI64.new(0))
    {
        let td = TrackDrop { id: 77 }
        let done_c = done.clone()
        var h = thread.spawn(move || {
            let v = td.id
            done_c.get().store(v)
            0
        })
        let _ = h.join()
        assert done.get().load() == 77
        assert g_v044_drops == 77
    }
    assert g_v044_drops == 77

    // Conditional non-move branch still drops local in parent without leaking
    g_v044_drops = 0
    {
        let td = TrackDrop { id: 33 }
        if false {
            var h = thread.spawn(move || { let _ = td.id; 0 })
            let _ = h.join()
        }
        assert g_v044_drops == 0
    }
    assert g_v044_drops == 33
}

// ---------------------------------------------------------------------------
// 3. Signature-Level Split Borrows (`mut self.{fields}`)
// ---------------------------------------------------------------------------

test "signature-level split borrows allow disjoint sibling borrows and mut args" {
    var p = SplitPair { a: 10, b: 20 }
    {
        let &rb = p.b
        p.bump_a(5)
        assert p.a == 15
        assert rb == 20
    }
    p.bump_a_with_b(mut p.b)
    assert p.a == 35
    assert p.b == 21
}

// ---------------------------------------------------------------------------
// 4. `must struct`/`must enum` Obligations & Checked `use` Scopes
// ---------------------------------------------------------------------------

fn run_use_scope_ok() throws str {
    use r1 = ScopedRes { tag: "first", fail_close: false }
    use r2 = ScopedRes { tag: "second", fail_close: false }
    g_v044_log = str.concat(g_v044_log, "body;")
    let _ = r1.tag
    let _ = r2.tag
}

fn run_use_on_close() {
    use r = ScopedRes { tag: "boom", fail_close: true } on_close { e =>
        g_v044_log = str.concat(g_v044_log, str.concat("caught:", str.concat(e, ";")))
    }
    g_v044_log = str.concat(g_v044_log, "work;")
    let _ = r.tag
}

test "must struct, must enum, LIFO use scopes, and on_close handlers" {
    let tok = MustToken { val: 21 }
    assert tok.commit() == 42

    let job = MustJob.Pending(9)
    assert job.finish() == 10

    g_v044_log = ""
    let ok = try { run_use_scope_ok(); true } catch _e => false
    assert ok
    assert str.eq(g_v044_log, "body;close:second;close:first;")

    g_v044_log = ""
    run_use_on_close()
    assert str.eq(g_v044_log, "work;close:boom;caught:err:boom;")
}

// ---------------------------------------------------------------------------
// 5. Generic `Map[K, V]` & `Set[T]`
// ---------------------------------------------------------------------------

test "generic Map[K, V] and Set[T] with strings, custom keys, fold, and RAII drops" {
    var m = Map[str, i64].new()
    m.insert("one", 1)
    m.insert("two", 2)
    m.insert("two", 20)
    assert m.len() == 2
    assert m.get_or("two", 0) == 20
    assert m.get("missing").is_none()
    let total = m.fold(0, |acc, _k, v| -> i64 { acc + v })
    assert total == 21
    assert m.remove("one").unwrap() == 1
    assert m.len() == 1

    var pm = Map[Point2, Vec[i64]].new()
    var v = Vec[i64].new()
    v.push(7)
    pm.insert(Point2 { x: 1, y: 2 }, take v)
    assert pm.with_get_mut(Point2 { x: 1, y: 2 }, |mut xs| { xs.push(8) })
    let sopt = pm.with_get(Point2 { x: 1, y: 2 }, |xs| -> i64 { xs[0] + xs[1] })
    assert sopt.unwrap() == 15

    g_v044_drops = 0
    {
        var dm = Map[str, TrackDrop].new()
        dm.insert("a", TrackDrop { id: 1 })
        dm.insert("b", TrackDrop { id: 10 })
        dm.insert("b", TrackDrop { id: 20 })
        assert g_v044_drops == 10
        {
            let got = dm.remove("a")
            assert got.is_some()
        }
        assert g_v044_drops == 11
    }
    assert g_v044_drops == 31

    var ps = Set[Point2].new()
    assert ps.insert(Point2 { x: 2, y: 3 })
    assert !ps.insert(Point2 { x: 2, y: 3 })
    assert ps.insert(Point2 { x: 4, y: 5 })
    assert ps.len() == 2
    assert ps.fold(0, |acc, p| -> i64 { acc + p.x + p.y }) == 14
}

// ---------------------------------------------------------------------------
// 6. Structured Concurrency: `task.all` & `task.timeout`
// ---------------------------------------------------------------------------

test "task.all and task.timeout under deterministic virtual time and real time" {
    with task.deterministic(seed: 7) {
        let (a, b) = task.all(
            { task.sleep(15.ms); 11 },
            { task.sleep(30.ms); 22 }
        )
        assert a == 11 && b == 22

        let (ok1, v1) = task.timeout(50.ms, { task.sleep(10.ms); 77 })
        assert ok1 && v1 == 77

        let (ok2, v2) = task.timeout(10.ms, { task.sleep(50.ms); 99 })
        assert !ok2 && v2 == 0
    }
    let (ra, rb) = task.all({ 3 }, { 4 })
    assert ra == 3 && rb == 4
}

// ---------------------------------------------------------------------------
// 7. Attenuated `fs.scoped_dir` & Manifest `caps` / `test_caps`
// ---------------------------------------------------------------------------

fn read_from_scoped(dir: str) -> str with fs.Read {
    with fs.scoped_dir(dir, true) {
        assert fs.exists("sub/doc.txt")
        assert fs.is_file("sub/doc.txt")
        assert fs.is_dir("sub")
        assert fs.list_dir("sub").len() == 1
        fs.read_text("sub/doc.txt")
    }
}

test "attenuated fs.scoped_dir allows confined ops and blocks escapes/writes" {
    let root = fs.make_temp_dir("grace_v044_sd_")
    defer { let _ = fs.remove_all(root) }
    with fs.scoped_dir(root, false) {
        assert fs.mkdir_all("sub")
        assert fs.write_text("sub/doc.txt", "confined")
        assert fs.append_text("sub/doc.txt", "!")
        assert str.eq(fs.read_text("sub/doc.txt"), "confined!")
    }
    assert str.eq(read_from_scoped(root), "confined!")

    let grace_bin = resolve_test_bin()
    if str.len(grace_bin) == 0 { return }

    let tmp = fs.make_temp_dir("grace_v044_neg_")
    defer { let _ = fs.remove_all(tmp) }

    // Manifest `caps: []` rejects ambient fs.read_text, allows MemFs, and `test_caps` grants test-only writes
    let _ = fs.write_text(fs.path_join(tmp, "package.grace"), "Package {\n  name: \"neg\"\n  version: \"0.1.0\"\n  caps: [.FsRead]\n  test_caps: [.FsWrite]\n}\n")
    assert check_neg(grace_bin, tmp, "cap_write.grace",
        "use std.fs\nfn main() { let _ = fs.write_text(\"x\", \"y\") }\n",
        "undeclared_capability")
    assert check_neg(grace_bin, tmp, "cap_esc.grace",
        "use std.fs\nfn main() { with fs.scoped_dir(\"/tmp\", false) { let _ = fs.write_text(\"x\", \"y\") } }\n",
        "undeclared_capability")

    // Relax package caps for the remaining runtime/compile negative checks
    let _ = fs.write_text(fs.path_join(tmp, "package.grace"), "Package {\n  name: \"neg\"\n  version: \"0.1.0\"\n  caps: [.FsRead, .FsWrite]\n}\n")

    // Runtime traps for `fs.scoped_dir` escape and read-only write
    assert run_expect_trap(grace_bin, tmp, "sd_esc.grace",
        "use std.fs\nfn main() { let d = fs.make_temp_dir(\"g_\"); defer { let _ = fs.remove_all(d) }; with fs.scoped_dir(d, false) { let _ = fs.read_text(\"../etc\") } }\n",
        "path escapes root directory")
    assert run_expect_trap(grace_bin, tmp, "sd_ro.grace",
        "use std.fs\nfn main() { let d = fs.make_temp_dir(\"g_\"); defer { let _ = fs.remove_all(d) }; with fs.scoped_dir(d, true) { let _ = fs.write_text(\"x\", \"y\") } }\n",
        "write denied on read-only directory")
}

// ---------------------------------------------------------------------------
// 8. Negative Compiler Diagnostics for All v0.4.4 Soundness Checks
// ---------------------------------------------------------------------------

test "negative compiler diagnostics for visibility, !Send, move, split borrows, must, let-else, captured-var, and locks" {
    let grace_bin = resolve_test_bin()
    if str.len(grace_bin) == 0 { return }

    let tmp = fs.make_temp_dir("grace_v044_diag_")
    defer { let _ = fs.remove_all(tmp) }

    // 1. Cross-module struct field visibility (`private_field` and `pub(read)`)
    let _ = fs.write_text(fs.path_join(tmp, "mvis.grace"),
        "pub struct Boxed {\n  secret: i64,\n  pub(read) ro: i64,\n  pub open: i64,\n}\npub fn mk() -> Boxed { Boxed { secret: 1, ro: 2, open: 3 } }\n")
    assert check_neg(grace_bin, tmp, "neg_vis_read.grace",
        "use mvis\nfn main() { let b = mvis.mk(); let _ = b.secret }\n", "private_field")
    assert check_neg(grace_bin, tmp, "neg_vis_ro_write.grace",
        "use mvis\nfn main() { var b = mvis.mk(); b.ro = 9 }\n", "private_field")

    // 2. Recursive structural `!Send` + un-moved owned capture + move closure use-after-move
    assert check_neg(grace_bin, tmp, "neg_struct_nonsend.grace",
        "use std.sync.{Mutex, LockGuard}\nuse std.thread\nstruct Wrap { g: LockGuard[i64] }\nfn main() { var m = Mutex[i64].new(1); let w = Wrap { g: m.lock() }; let _ = thread.spawn(move || { let _ = w.g.get() }) }\n",
        "non_send_capture")
    assert check_neg(grace_bin, tmp, "neg_unmoved_vec.grace",
        "use std.thread\nfn main() { var v = Vec[i64].new(); v.push(1); let _ = thread.spawn(|| { let _ = v.len() }) }\n",
        "non_send_capture")
    assert check_neg(grace_bin, tmp, "neg_move_uam.grace",
        "use std.thread\nfn main() { var v = Vec[i64].new(); v.push(1); let _ = thread.spawn(move || { let _ = v.len() }); let _ = v.len() }\n",
        "use_after_move")

    // 3. Silent captured outer scalar mutation inside closure
    assert check_neg(grace_bin, tmp, "neg_cap_mut.grace",
        "use std.collections.{Map}\nfn main() { var m = Map[str, i64].new(); var s: i64 = 0; m.for_each(|_k, v| { s += v }) }\n",
        "cannot_mutate_captured_var")

    // 4. `mut` handle rebinding + split-borrow violations
    assert check_neg(grace_bin, tmp, "neg_rebind.grace",
        "struct S { x: i64 }\nfn bad(mut s: S) { s = S { x: 2 } }\nfn main() {}\n",
        "cannot_rebind_mut_handle")
    assert check_neg(grace_bin, tmp, "neg_split_body.grace",
        "struct P { a: i64, b: i64 }\nimpl P { fn bad(mut self.{a}) { self.b += 1 } }\nfn main() {}\n",
        "split_borrow_violation")
    assert check_neg(grace_bin, tmp, "neg_split_call.grace",
        "struct P { a: i64, b: i64 }\nimpl P { fn bump_a(mut self.{a}) { self.a += 1 } }\nfn main() { var p = P { a: 1, b: 2 }; let &ra = p.a; p.bump_a(); let _ = ra }\n",
        "borrow_conflict")

    // 5. `must struct`, `let ... else`, and `use` missing `.close()`
    assert check_neg(grace_bin, tmp, "neg_must_drop.grace",
        "must struct Tx { id: i64 }\nfn main() { let _t = Tx { id: 1 } }\n",
        "unconsumed_must")
    assert check_neg(grace_bin, tmp, "neg_let_else.grace",
        "use std.prelude.{Option}\nfn main() { let .Some(v) = Option[i64].Some(1) else { let _ = 0 }; let _ = v }\n",
        "let_else_must_diverge")
    assert check_neg(grace_bin, tmp, "neg_use_noclose.grace",
        "struct Plain { x: i64 }\nfn main() { use p = Plain { x: 1 }; let _ = p.x }\n",
        "undefined_method")

    // 6. Suspending `task.all` / `task.timeout` inside synchronous lock
    assert check_neg(grace_bin, tmp, "neg_lock_all.grace",
        "use std.sync.{Mutex}\nfn main() { var m = Mutex[i64].new(1); m.with_lock(|x| { let (a, b) = task.all({ 1 }, { 2 }); a + b + x }) }\n",
        "cannot_suspend_under_lock")
    assert check_neg(grace_bin, tmp, "neg_lock_to.grace",
        "use std.sync.{Mutex}\nfn main() { var m = Mutex[i64].new(1); m.with_lock(|x| { let (ok, v) = task.timeout(5.ms, { 2 }); if ok { v + x } else { x } }) }\n",
        "cannot_suspend_under_lock")

    // 7. Static `fs.Write` rejection inside `with fs.scoped_dir(dir, true)`
    assert check_neg(grace_bin, tmp, "neg_sd_static.grace",
        "use std.fs\nfn f(d: str) with fs.Read { with fs.scoped_dir(d, true) { let _ = fs.write_text(\"a\", \"b\") } }\nfn main() {}\n",
        "unhandled_effect")
}
