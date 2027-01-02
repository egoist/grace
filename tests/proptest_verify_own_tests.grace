// tests/proptest_verify_own_tests.grace — Comprehensive verification of:
//   1. `std.prop`: deterministic PRNG Tape, generators, shortlex shrinking, --seed & replay
//   2. `std.verify`: bounded BFS model checker, shortest counterexample traces,
//      state packing/hashing, concurrent interleaving & deadlock detection
//   3. `compiler/mir_own.grace`: CFG/MIR stack-escape, UAF/double-free, and
//      container borrow-invalidation verification (synthetic MIR + end-to-end Grace)

use std.fs
use std.prop
use std.prop.{Tape, PropResult}
use std.sort
use std.str
use std.sys
use std.verify
use std.verify.{ModelResult, NextStates, NextStrStates}
use compiler.ast.*
use compiler.checker.{check_module}
use compiler.mir.*
use compiler.mir_lower.{mir_lower_module}
use compiler.mir_own.{mir_own_verify, mir_own_verify_full_cfg, mir_check_ownership}
use compiler.native_target.{native_host}
use compiler.parser.{parse_program_for_target}

// ===========================================================================
// 1. std.prop — Property-Based Testing & Choice-Tape Shrinking
// ===========================================================================

fn page_count_buggy(rows: i64) -> i64 {
    rows / 25
}

fn page_count_fixed(rows: i64) -> i64 {
    (rows + 24) / 25
}

fn prop_pagination_buggy(mut tape: Tape) -> bool {
    let rows = tape.pick(1000)
    page_count_buggy(rows) * 25 >= rows
}

fn prop_pagination_fixed(mut tape: Tape) -> bool {
    let rows = tape.pick(1000)
    page_count_fixed(rows) * 25 >= rows
}

fn prop_threshold_non_mono(mut tape: Tape) -> bool {
    let x = tape.pick(1000)
    // Non-monotonic predicate: passes for x < 17 and all multiples of 25, fails otherwise.
    if x < 17 { return true }
    (x % 25) == 0
}

fn prop_vec_no_42(mut tape: Tape) -> bool {
    let v = tape.vec_i64(12, 0, 100)
    var i: i64 = 0
    while i < v.len() {
        if v[i] >= 42 { return false }
        i += 1
    }
    true
}

fn prop_signed_nonneg(mut tape: Tape) -> bool {
    let x = tape.range(-100, 100)
    x >= 0
}

fn prop_str_short(mut tape: Tape) -> bool {
    let s = tape.ascii_str(20)
    str.len(s) < 3
}

fn prop_sort_valid(mut tape: Tape) -> bool {
    var v = tape.vec_i64(32, -500, 500)
    let n = v.len()
    var sum_before: i64 = 0
    var i: i64 = 0
    while i < n { sum_before += v[i]; i += 1 }
    sort.asc(mut v)
    if v.len() != n { return false }
    var sum_after: i64 = 0
    i = 0
    while i < n {
        sum_after += v[i]
        if i > 0 && v[i - 1] > v[i] { return false }
        i += 1
    }
    sum_before == sum_after
}

test "std.prop shrinks Blood pagination bug to rows == 1 across many seeds" {
    var seed: i64 = 1
    while seed <= 12 {
        let res = prop.check_with_seed("pagination_buggy", seed * 104729, 200, prop_pagination_buggy)
        assert !res.passed
        assert res.trials >= 1
        assert res.seed == seed * 104729
        assert res.shrunk_choices.len() == 1
        assert res.shrunk_choices[0] == 1
        // Replaying the shrunk choice tape reproduces the exact failure!
        assert !prop.replay("pagination_buggy", res.shrunk_choices, prop_pagination_buggy)
        // Replaying the original choice tape also reproduces the failure!
        assert !prop.replay("pagination_buggy", res.original_choices, prop_pagination_buggy)
        seed += 1
    }

    let ok_res = prop.check_with_seed("pagination_fixed", 42, 500, prop_pagination_fixed)
    assert ok_res.passed
    assert ok_res.trials == 500
    assert ok_res.shrunk_choices.len() == 0
}

test "std.prop shrinks non-monotonic predicates, vectors, signed ranges, and strings" {
    // Non-monotonic threshold (holes at multiples of 25): must shrink to exact 17!
    let r_thresh = prop.check_with_seed("threshold", 1337, 200, prop_threshold_non_mono)
    assert !r_thresh.passed
    assert r_thresh.shrunk_choices.len() == 1
    assert r_thresh.shrunk_choices[0] == 17
    assert !prop.replay("threshold", r_thresh.shrunk_choices, prop_threshold_non_mono)

    // Vector containing element >= 42: must shrink to 1-element vector [42] (choices [1, 42])!
    let r_vec = prop.check_with_seed("vec_42", 99, 200, prop_vec_no_42)
    assert !r_vec.passed
    assert r_vec.shrunk_choices.len() == 2
    assert r_vec.shrunk_choices[0] == 1
    assert r_vec.shrunk_choices[1] == 42
    assert !prop.replay("vec_42", r_vec.shrunk_choices, prop_vec_no_42)

    // Signed range [-100, 100] failing on negative values: shrinks to -1 (choice 2)!
    let r_neg = prop.check_with_seed("signed_nonneg", 77, 200, prop_signed_nonneg)
    assert !r_neg.passed
    assert r_neg.shrunk_choices.len() == 1
    var replay_t = Tape.from_choices(r_neg.shrunk_choices)
    assert replay_t.range(-100, 100) == -1

    // String length >= 3: shrinks to "aaa" (choices [3, 0, 0, 0])!
    let r_str = prop.check_with_seed("str_short", 55, 200, prop_str_short)
    assert !r_str.passed
    var rt_str = Tape.from_choices(r_str.shrunk_choices)
    assert str.eq(rt_str.ascii_str(20), "aaa")

    // Closure property test + assert_holds on valid sorting invariant
    prop.assert_holds("sort_valid", 150, prop_sort_valid)
    let r_clos = prop.check("closure_add_comm", 100, |mut t: Tape| -> bool {
        let a = t.range(-1000, 1000)
        let b = t.range(-1000, 1000)
        a + b == b + a
    })
    assert r_clos.passed
    assert r_clos.trials == 100
}

test "std.prop Tape determinism, generators, env seed parsing, and failure formatting" {
    // Determinism: identical seeds yield identical generated values
    var t1 = Tape.from_seed(123456)
    var t2 = Tape.from_seed(123456)
    var saw_true = false
    var saw_false = false
    var i: i64 = 0
    while i < 64 {
        let p1 = t1.pick(97)
        let p2 = t2.pick(97)
        assert p1 == p2 && p1 >= 0 && p1 < 97
        let r1 = t1.range(-15, 25)
        let r2 = t2.range(-15, 25)
        assert r1 == r2 && r1 >= -15 && r1 <= 25
        let b1 = t1.bool()
        let b2 = t2.bool()
        assert b1 == b2
        if b1 { saw_true = true } else { saw_false = true }
        i += 1
    }
    assert saw_true && saw_false

    // Edge ranges & ASCII string characters
    assert t1.pick(0) == 0
    assert t1.pick(1) == 0
    assert t1.range(7, 7) == 7
    let neg_v = t1.range(-20, -10)
    assert neg_v >= -20 && neg_v <= -10
    let s = t1.ascii_str(16)
    assert str.len(s) <= 16
    var si: i64 = 0
    while si < str.len(s) {
        let ch = str.byte_at(s, si)
        assert ch >= 32 && ch <= 126
        si += 1
    }

    // GRACE_PROP_SEED override
    let _ = sys.set_env("GRACE_PROP_SEED", "987654321")
    defer { let _ = sys.unset_env("GRACE_PROP_SEED") }
    assert prop.parse_seed_flag(111) == 987654321

    // Failure report formatting contains replay info
    let fail_res = prop.check_with_seed("fmt_demo", 777, 100, prop_pagination_buggy)
    let report = prop.format_failure("fmt_demo", fail_res)
    assert str.contains(report, "fmt_demo")
    assert str.contains(report, "--seed 777")
    assert str.contains(report, "[1]")

    // End-to-end `--seed` CLI flag + `prop.assert_holds` trap reporting via GRACE_TEST_BIN
    let gbin = sys.env("GRACE_TEST_BIN")
    if str.len(gbin) > 0 {
        let fpath = fs.path_join(sys.temp_dir(), "grace_prop_seed_cli.grace")
        let opath = fs.path_join(sys.temp_dir(), "grace_prop_seed_cli.out")
        let cli_src = "use std.prop\nuse std.prop.{Tape}\n" +
            "fn bad_pages(mut t: Tape) -> bool { let rows = t.pick(1000); (rows / 25) * 25 >= rows }\n" +
            "pub fn main() -> i64 { prop.assert_holds(\"cli_pages\", 100, bad_pages); 0 }\n"
        let _ = fs.write_text(fpath, cli_src)
        defer {
            let _ = fs.remove(fpath)
            let _ = fs.remove(opath)
        }
        var bargs = StrVec.with_capacity(5)
        bargs.push(gbin); bargs.push("build"); bargs.push(fpath); bargs.push("-o"); bargs.push(opath)
        assert sys.exec_capture(bargs) == 0
        var rargs = StrVec.with_capacity(3)
        rargs.push(opath); rargs.push("--seed"); rargs.push("424242")
        let rc = sys.exec_capture(rargs)
        assert rc != 0
        let err = sys.last_stderr()
        assert str.contains(err, "cli_pages")
        assert str.contains(err, "--seed 424242")
        assert str.contains(err, "[1]")
    }
}

// ===========================================================================
// 2. std.verify — Bounded Finite-State BFS Model Checker
// ===========================================================================

// Bounded queue (capacity 3): state = len
fn queue_buggy_step(s: i64, mut out: NextStates) {
    // Bug: missing `s < 3` guard on enqueue!
    out.add("enqueue", s + 1)
    if s > 0 {
        out.add("dequeue", s - 1)
    }
}

fn queue_fixed_step(s: i64, mut out: NextStates) {
    if s < 3 { out.add("enqueue", s + 1) }
    if s > 0 { out.add("dequeue", s - 1) }
}

fn queue_inv(s: i64) -> str {
    if s < 0 { return "underflow" }
    if s > 3 { return "capacity_overflow" }
    ""
}

// Concurrent lock model: state = pack4(lock, pc0, pc1, 0)
// Broken lock: pc=0 (idle) -> read_free (requires lock==0) -> pc=1 -> enter_cs (lock=1) -> pc=2 -> release -> pc=0
fn broken_lock_actor(s: i64, aid: i64, mut out: NextStates) {
    let lock = verify.unpack4(s, 0)
    let pc = verify.unpack4(s, 1 + aid)
    if pc == 0 {
        if lock == 0 {
            out.add("read_free", verify.set_lane16(s, 1 + aid, 1))
        }
    } else if pc == 1 {
        var ns = verify.set_lane16(s, 0, 1)
        ns = verify.set_lane16(ns, 1 + aid, 2)
        out.add("enter_cs", ns)
    } else if pc == 2 {
        var ns = verify.set_lane16(s, 0, 0)
        ns = verify.set_lane16(ns, 1 + aid, 0)
        out.add("release", ns)
    }
}

fn broken_lock_inv(s: i64) -> str {
    if verify.unpack4(s, 1) == 2 && verify.unpack4(s, 2) == 2 {
        return "mutual_exclusion"
    }
    ""
}

// Fixed atomic CAS lock: pc=0 -> try_acquire (atomic lock==0 => lock=1, pc=1) -> release (lock=0, pc=0)
fn atomic_lock_actor(s: i64, aid: i64, mut out: NextStates) {
    let lock = verify.unpack4(s, 0)
    let pc = verify.unpack4(s, 1 + aid)
    if pc == 0 {
        if lock == 0 {
            var ns = verify.set_lane16(s, 0, 1)
            ns = verify.set_lane16(ns, 1 + aid, 1)
            out.add("cas_acquire", ns)
        }
    } else if pc == 1 {
        var ns = verify.set_lane16(s, 0, 0)
        ns = verify.set_lane16(ns, 1 + aid, 0)
        out.add("release", ns)
    }
}

fn atomic_lock_inv(s: i64) -> str {
    if verify.unpack4(s, 1) == 1 && verify.unpack4(s, 2) == 1 {
        return "mutual_exclusion"
    }
    ""
}

// AB-BA Deadlock model: state = pack4(lockA, lockB, pc0, pc1)
// Actor 0 acquires A then B; Actor 1 acquires B then A -> deadlocks in 2 steps!
fn abba_actor(s: i64, aid: i64, mut out: NextStates) {
    let la = verify.unpack4(s, 0)
    let lb = verify.unpack4(s, 1)
    let pc = verify.unpack4(s, 2 + aid)
    if aid == 0 {
        if pc == 0 && la == 0 {
            out.add("lock_A", verify.set_lane16(verify.set_lane16(s, 0, 1), 2, 1))
        } else if pc == 1 && lb == 0 {
            out.add("lock_B", verify.set_lane16(verify.set_lane16(s, 1, 1), 2, 2))
        } else if pc == 2 {
            out.add("unlock_both", verify.set_lane16(verify.set_lane16(verify.set_lane16(s, 0, 0), 1, 0), 2, 3))
        }
    } else {
        if pc == 0 && lb == 0 {
            out.add("lock_B", verify.set_lane16(verify.set_lane16(s, 1, 1), 3, 1))
        } else if pc == 1 && la == 0 {
            out.add("lock_A", verify.set_lane16(verify.set_lane16(s, 0, 1), 3, 2))
        } else if pc == 2 {
            out.add("unlock_both", verify.set_lane16(verify.set_lane16(verify.set_lane16(s, 0, 0), 1, 0), 3, 3))
        }
    }
}

// Ordered lock acquisition (both acquire A then B): deadlock-free!
fn ordered_lock_actor(s: i64, aid: i64, mut out: NextStates) {
    let la = verify.unpack4(s, 0)
    let lb = verify.unpack4(s, 1)
    let pc = verify.unpack4(s, 2 + aid)
    if pc == 0 && la == 0 {
        out.add("lock_A", verify.set_lane16(verify.set_lane16(s, 0, 1), 2 + aid, 1))
    } else if pc == 1 && lb == 0 {
        out.add("lock_B", verify.set_lane16(verify.set_lane16(s, 1, 1), 2 + aid, 2))
    } else if pc == 2 {
        out.add("unlock_both", verify.set_lane16(verify.set_lane16(verify.set_lane16(s, 0, 0), 1, 0), 2 + aid, 3))
    }
}

fn abba_inv(_s: i64) -> str { "" }

fn abba_terminal(s: i64) -> bool {
    verify.unpack4(s, 2) == 3 && verify.unpack4(s, 3) == 3
}

// Two-Phase Commit (string-encoded state: "<coord><p0><p1>", each char in W/P/C/A)
fn tpc_valid_step(s: str, mut out: NextStrStates) {
    let c = str.byte_at(s, 0)
    let p0 = str.byte_at(s, 1)
    let p1 = str.byte_at(s, 2)
    // W=87, P=80, C=67, A=65
    if p0 == 87 {
        out.add("p0_prepare", str.concat(str.from_byte(c), str.concat("P", str.from_byte(p1))))
        out.add("p0_abort", str.concat(str.from_byte(c), str.concat("A", str.from_byte(p1))))
    }
    if p1 == 87 {
        out.add("p1_prepare", str.concat(str.from_byte(c), str.concat(str.from_byte(p0), "P")))
        out.add("p1_abort", str.concat(str.from_byte(c), str.concat(str.from_byte(p0), "A")))
    }
    if c == 87 && p0 == 80 && p1 == 80 {
        out.add("coord_commit", "CPP")
    }
    if c == 87 && (p0 == 65 || p1 == 65) {
        out.add("coord_abort", str.concat("A", str.slice(s, 1, 3)))
    }
    if c == 67 && p0 == 80 {
        out.add("p0_commit", str.concat("CC", str.from_byte(p1)))
    }
    if c == 67 && p1 == 80 {
        out.add("p1_commit", str.concat("C", str.concat(str.from_byte(p0), "C")))
    }
    if c == 65 && p0 != 65 {
        out.add("p0_recv_abort", str.concat("AA", str.from_byte(p1)))
    }
    if c == 65 && p1 != 65 {
        out.add("p1_recv_abort", str.concat("A", str.concat(str.from_byte(p0), "A")))
    }
}

fn tpc_buggy_step(s: str, mut out: NextStrStates) {
    tpc_valid_step(s, mut out)
    // Bug: participant 0 commits unilaterally as soon as it is prepared!
    if str.byte_at(s, 1) == 80 {
        out.add("p0_unilateral_commit", str.concat(str.from_byte(str.byte_at(s, 0)), str.concat("C", str.from_byte(str.byte_at(s, 2)))))
    }
}

fn tpc_inv(s: str) -> str {
    let p0 = str.byte_at(s, 1)
    let p1 = str.byte_at(s, 2)
    if (p0 == 67 && p1 == 65) || (p0 == 65 && p1 == 67) {
        return "atomic_agreement"
    }
    ""
}

fn unbounded_step(s: i64, mut out: NextStates) {
    out.add("inc", s + 1)
}

fn always_ok_inv(_s: i64) -> str { "" }

test "std.verify finds shortest counterexample for buggy bounded queue and passes fixed queue" {
    let bad = verify.check_model(0, 1000, queue_buggy_step, queue_inv)
    assert !bad.ok
    assert str.eq(bad.violated_invariant, "capacity_overflow")
    // Shortest path from 0 to 4 is 4 enqueues!
    assert bad.trace.len() == 4
    assert str.eq(bad.trace.get(0), "enqueue")
    assert str.eq(bad.trace.get(3), "enqueue")

    let good = verify.check_model(0, 1000, queue_fixed_step, queue_inv)
    verify.assert_model_ok("bounded_queue", good)
    assert good.ok
    assert !good.truncated
    assert good.states_explored == 4
    assert good.transitions == 6
    assert good.trace.len() == 0
}

test "std.verify explores concurrent lock interleavings and detects AB-BA deadlocks" {
    // Broken non-atomic lock violates mutual exclusion in 4 interleaved steps
    let race = verify.check_interleaving(verify.pack4(0, 0, 0, 0), 2, 1000, broken_lock_actor, broken_lock_inv)
    assert !race.ok
    assert str.eq(race.violated_invariant, "mutual_exclusion")
    assert race.trace.len() == 4
    let trace_s = race.format_trace()
    assert str.contains(trace_s, "A0:") && str.contains(trace_s, "A1:")

    // Fixed atomic CAS lock satisfies mutual exclusion across all interleavings
    let safe_lock = verify.check_interleaving(verify.pack4(0, 0, 0, 0), 2, 1000, atomic_lock_actor, atomic_lock_inv)
    verify.assert_model_ok("atomic_cas_lock", safe_lock)
    assert safe_lock.states_explored == 3

    // AB-BA lock inversion deadlocks in 2 steps: A0:lock_A -> A1:lock_B
    let dl = verify.check_interleaving_deadlock(verify.pack4(0, 0, 0, 0), 2, 1000, abba_actor, abba_inv, abba_terminal)
    assert !dl.ok
    assert str.eq(dl.violated_invariant, "deadlock")
    assert dl.trace.len() == 2

    // Canonical lock ordering is deadlock-free
    let dl_free = verify.check_interleaving_deadlock(verify.pack4(0, 0, 0, 0), 2, 1000, ordered_lock_actor, abba_inv, abba_terminal)
    verify.assert_model_ok("ordered_locks", dl_free)
}

test "std.verify verifies 2PC string-encoded protocol, truncation bound, and state helpers" {
    let ok_2pc = verify.check_str_model("WWW", 1000, tpc_valid_step, tpc_inv)
    verify.assert_model_ok("two_phase_commit_valid", ok_2pc)
    assert ok_2pc.states_explored > 5

    let bad_2pc = verify.check_str_model("WWW", 1000, tpc_buggy_step, tpc_inv)
    assert !bad_2pc.ok
    assert str.eq(bad_2pc.violated_invariant, "atomic_agreement")
    assert bad_2pc.trace.len() == 3

    // Bounded max_states truncation
    let trunc = verify.check_model(0, 25, unbounded_step, always_ok_inv)
    assert trunc.ok
    assert trunc.truncated
    assert trunc.states_explored == 25

    // Packing & hashing utilities
    let p2 = verify.pack2(12345, 67890)
    assert verify.unpack2_0(p2) == 12345 && verify.unpack2_1(p2) == 67890
    let p8 = verify.pack8(1, 2, 3, 4, 5, 6, 7, 8)
    assert verify.unpack8(p8, 0) == 1 && verify.unpack8(p8, 7) == 8
    let p8_mod = verify.set_lane8(p8, 3, 99)
    assert verify.unpack8(p8_mod, 3) == 99 && verify.unpack8(p8_mod, 2) == 3

    var v1 = Vec[i64].new()
    v1.push(10); v1.push(20)
    var v2 = Vec[i64].new()
    v2.push(10); v2.push(21)
    assert verify.hash_state_vec(v1) != verify.hash_state_vec(v2)
    assert verify.hash_state_str("WWW") != verify.hash_state_str("CPP")
}

// ===========================================================================
// 3. compiler/mir_own.grace — CFG/MIR Ownership & Borrow Verifier
// ===========================================================================

fn msgs_contain(msgs: StrVec, needle: str) -> bool {
    var i: i64 = 0
    while i < msgs.len() {
        if str.contains(msgs.get(i), needle) { return true }
        i += 1
    }
    false
}

fn lower_and_verify_own(src: str) -> StrVec with fs.Read {
    let path = "mir_own_case.grace"
    let root = parse_program_for_target(path, src, false, "mir", native_host())
    let errs = check_module(root)
    assert(errs == 0, diag_render_all(src, path))
    diag_clear()
    let m = mir_lower_module(root, false, false)
    assert(diag_error_count() == 0, diag_render_all(src, path))
    mir_own_verify(m)
}

// Defense-in-depth helper: lowers to MIR bypassing frontend checker errors
// so mir_own's independent backend guarantees can be verified directly.
fn lower_and_verify_own_bypass_checker(src: str) -> StrVec with fs.Read {
    let path = "mir_own_bypass.grace"
    let root = parse_program_for_target(path, src, false, "mir", native_host())
    let _ = check_module(root)
    diag_clear()
    let m = mir_lower_module(root, false, false)
    assert(diag_error_count() == 0, diag_render_all(src, path))
    mir_own_verify(m)
}

fn own_loop_fixture(use_op: i64, after: bool) -> MirMod {
    var m = mir_new()
    let free_fn = mir_add_fn(mut m, "grace_free", 1, MT_VOID, 0)
    let sink = mir_add_fn(mut m, "sink", 1, MT_VOID, 0)
    let fid = mir_add_fn(mut m, "loop_fixture", 2, MT_VOID, 0)
    let entry = mir_add_bb(mut m, fid)
    let body = mir_add_bb(mut m, fid)
    let exit = mir_add_bb(mut m, fid)
    let p = mir_new_vreg(mut m, MT_PTR)
    let cond = mir_new_vreg(mut m, MT_BOOL)
    let n = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, entry, MOP_ARG, MT_PTR, 0, p, -1, -1, -1, 0)
    let _ = mir_emit(mut m, entry, MOP_ARG, MT_BOOL, 0, cond, -1, -1, -1, 1)
    let _ = mir_emit(mut m, entry, MOP_CONST_I64, MT_I64, 0, n, -1, -1, -1, 8)
    let _ = mir_emit(mut m, entry, MOP_JMP, MT_VOID, 0, -1, -1, -1, -1, body)
    if !after && use_op == 1 {
        let _ = mir_emit(mut m, body, MOP_MEMSET, MT_VOID, 0, -1, p, n, n, 0)
    } else if !after && use_op == 2 {
        var arg = Vec[i64].new(); arg.push(p)
        let _ = mir_emit_call(mut m, body, MOP_CALL, MT_VOID, -1, -1, sink, arg)
    }
    var args = Vec[i64].new(); args.push(p)
    let _ = mir_emit_call(mut m, body, MOP_CALL, MT_VOID, -1, -1, free_fn, args)
    if after && use_op == 1 {
        let _ = mir_emit(mut m, body, MOP_MEMSET, MT_VOID, 0, -1, p, n, n, 0)
    } else if after && use_op == 2 {
        var arg = Vec[i64].new(); arg.push(p)
        let _ = mir_emit_call(mut m, body, MOP_CALL, MT_VOID, -1, -1, sink, arg)
    }
    let _ = mir_emit(mut m, body, MOP_BR, MT_VOID, 0, -1, cond, body, exit, 0)
    let _ = mir_emit(mut m, exit, MOP_RET, MT_VOID, 0, -1, -1, -1, -1, 0)
    m
}

fn own_derived_fixture(choice: i64, flip: bool) -> MirMod {
    var m = mir_new()
    let grow = mir_add_fn(mut m, "grace_vec_grow", 2, MT_VOID, 0)
    let fid = mir_add_fn(mut m, "derived_fixture", 0, MT_VOID, 0)
    let entry = mir_add_bb(mut m, fid)
    let next = mir_add_bb(mut m, fid)
    let container = mir_new_vreg(mut m, MT_PTR)
    let p = mir_new_vreg(mut m, MT_PTR)
    let zero = mir_new_vreg(mut m, MT_I64)
    let cond = mir_new_vreg(mut m, MT_BOOL)
    let derived = mir_new_vreg(mut m, MT_PTR)
    let value = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, entry, MOP_ALLOCA, MT_PTR, 8, container, -1, -1, -1, 24)
    let _ = mir_emit(mut m, entry, MOP_LOAD, MT_PTR, MW_I64, p, container, -1, -1, 0)
    let _ = mir_emit(mut m, entry, MOP_CONST_I64, MT_I64, 0, zero, -1, -1, -1, 0)
    let _ = mir_emit(mut m, entry, MOP_CONST_I64, MT_BOOL, 0, cond, -1, -1, -1, 1)
    var args = Vec[i64].new(); args.push(container); args.push(zero)
    let _ = mir_emit_call(mut m, entry, MOP_CALL, MT_VOID, -1, -1, grow, args)
    let _ = mir_emit(mut m, entry, MOP_JMP, MT_VOID, 0, -1, -1, -1, -1, next)
    if choice == 0 {
        let _ = mir_emit(mut m, next, MOP_COPY, MT_PTR, 0, derived, p, -1, -1, 0)
    } else if choice == 1 {
        let _ = mir_emit(mut m, next, MOP_LEA, MT_PTR, 0, derived, p, zero, 1, 0)
    } else if choice == 2 {
        let _ = mir_emit(mut m, next, MOP_ADD, MT_PTR, 0, derived, if flip { zero } else { p }, if flip { p } else { zero }, -1, 0)
    } else if choice == 3 {
        let _ = mir_emit(mut m, next, MOP_SUB, MT_PTR, 0, derived, p, zero, -1, 0)
    } else {
        let _ = mir_emit(mut m, next, MOP_SELECT, MT_PTR, 0, derived, cond, if flip { p } else { container }, if flip { container } else { p }, 0)
    }
    let _ = mir_emit(mut m, next, MOP_LOAD, MT_I64, MW_I64, value, derived, -1, -1, 0)
    let _ = mir_emit(mut m, next, MOP_RET, MT_VOID, 0, -1, -1, -1, -1, 0)
    m
}

fn own_arena_fixture(choice: i64, expired: bool, second: bool) -> MirMod {
    var m = mir_new()
    let push = mir_add_fn(mut m, "grace_arena_push", 1, MT_VOID, 0)
    let alloc = mir_add_fn(mut m, "grace_arena_alloc", 1, MT_PTR, 0)
    let pop = mir_add_fn(mut m, "grace_arena_pop", 0, MT_VOID, 0)
    let sink = mir_add_fn(mut m, "sink", 1, MT_VOID, 0)
    let fid = mir_add_fn(mut m, "arena_fixture", 2, MT_VOID, 0)
    let bb = mir_add_bb(mut m, fid)
    let arena = mir_new_vreg(mut m, MT_PTR)
    let other = mir_new_vreg(mut m, MT_PTR)
    let n = mir_new_vreg(mut m, MT_I64)
    let p = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, bb, MOP_ARG, MT_PTR, 0, arena, -1, -1, -1, 0)
    let _ = mir_emit(mut m, bb, MOP_ARG, MT_PTR, 0, other, -1, -1, -1, 1)
    let _ = mir_emit(mut m, bb, MOP_CONST_I64, MT_I64, 0, n, -1, -1, -1, 8)
    var a = Vec[i64].new(); a.push(arena)
    let _ = mir_emit_call(mut m, bb, MOP_CALL, MT_VOID, -1, -1, push, a)
    var sizes = Vec[i64].new(); sizes.push(n)
    let _ = mir_emit_call(mut m, bb, MOP_CALL, MT_PTR, p, -1, alloc, sizes)
    let empty = Vec[i64].new()
    if expired { let _ = mir_emit_call(mut m, bb, MOP_CALL, MT_VOID, -1, -1, pop, empty) }
    if choice < 3 {
        let op = if choice == 0 { MOP_MEMCPY } else if choice == 1 { MOP_MEMMOVE } else { MOP_MEMSET }
        let x = if second && choice != 2 { other } else { p }
        let y = if choice == 2 { n } else if second { p } else { other }
        let _ = mir_emit(mut m, bb, op, MT_VOID, 0, -1, x, y, n, 0)
    } else {
        let op = if choice == 3 { MOP_TAILCALL } else { MOP_TAILCALL_IND }
        var args = Vec[i64].new(); args.push(p)
        let _ = mir_emit_call(mut m, bb, op, MT_VOID, -1, if choice == 4 { other } else { -1 }, sink, args)
    }
    if choice < 3 {
        if !expired { let _ = mir_emit_call(mut m, bb, MOP_CALL, MT_VOID, -1, -1, pop, empty) }
        let _ = mir_emit(mut m, bb, MOP_RET, MT_VOID, 0, -1, -1, -1, -1, 0)
    }
    m
}

test "MIR loop frees retain CFG diagnostics" {
    var i: i64 = 0
    while i < 3 {
        let m = own_loop_fixture(i, false)
        let err = mir_verify(m); assert(str.eq(err, ""), err)
        let full = mir_own_verify_full_cfg(m)
        assert msgs_contain(full, "mir_double_free")
        if i > 0 { assert msgs_contain(full, "mir_use_after_free") }
        assert(str.eq(mir_own_verify(m).join("\n"), full.join("\n")), "loop parity")
        i += 1
    }
}

test "MIR cross-block borrow derivation retains CFG diagnostics" {
    var i: i64 = 0
    while i < 5 {
        let m = own_derived_fixture(i, false)
        let err = mir_verify(m); assert(str.eq(err, ""), err)
        let full = mir_own_verify_full_cfg(m)
        assert msgs_contain(full, "mir_borrow_invalidated")
        assert(str.eq(mir_own_verify(m).join("\n"), full.join("\n")), "derived borrow parity")
        i += 1
    }
}

test "MIR arena transfers and tail calls check expired operands" {
    var i: i64 = 0
    while i < 5 {
        var side: i64 = 0
        while side < 2 {
            let bad = own_arena_fixture(i, true, side == 1)
            let err = mir_verify(bad); assert(str.eq(err, ""), err)
            assert msgs_contain(mir_own_verify(bad), "mir_arena_escape")
            let good = own_arena_fixture(i, false, side == 1)
            assert !msgs_contain(mir_own_verify(good), "mir_arena_escape")
            side += 1
        }
        i += 1
    }
}

fn own_tail_free_fixture() -> MirMod {
    var m = mir_new()
    let free = mir_add_fn(mut m, "grace_free", 1, MT_VOID, 0)
    let fid = mir_add_fn(mut m, "tail_fixture", 1, MT_VOID, 0)
    let bb = mir_add_bb(mut m, fid)
    let p = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, bb, MOP_ARG, MT_PTR, 0, p, -1, -1, -1, 0)
    var args = Vec[i64].new(); args.push(p)
    let _ = mir_emit_call(mut m, bb, MOP_CALL, MT_VOID, -1, -1, free, args)
    let _ = mir_emit_call(mut m, bb, MOP_TAILCALL, MT_VOID, -1, -1, free, args)
    m
}

test "MIR direct free tail calls retain double-free diagnostics" {
    let m = own_tail_free_fixture()
    let err = mir_verify(m); assert(str.eq(err, ""), err)
    assert msgs_contain(mir_own_verify(m), "mir_double_free")
    assert msgs_contain(mir_own_verify_full_cfg(m), "mir_double_free")
}

fn own_fixture(borrow: bool, op_choice: i64, second: bool, before: bool, split: bool, alias: bool) -> MirMod {
    var m = mir_new()
    let f_free = mir_add_fn(mut m, "grace_free", 1, MT_VOID, 0)
    let f_grow = mir_add_fn(mut m, "grace_vec_grow", 2, MT_VOID, 0)
    let f_call = mir_add_fn(mut m, "consume", 1, MT_VOID, 0)
    let ext_call = mir_add_ext_sym(mut m, "consume_external")
    let fid = mir_add_fn(mut m, "fixture", 2, MT_VOID, 0)
    let bb = mir_add_bb(mut m, fid)
    let ptr = mir_new_vreg(mut m, MT_PTR)
    let other = mir_new_vreg(mut m, MT_PTR)
    let container = mir_new_vreg(mut m, MT_PTR)
    let arg = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, bb, MOP_ARG, MT_PTR, 0, other, -1, -1, -1, 0)
    let _ = mir_emit(mut m, bb, MOP_ALLOCA, MT_PTR, 8, container, -1, -1, -1, 24)
    let _ = mir_emit(mut m, bb, MOP_CONST_I64, MT_I64, 0, arg, -1, -1, -1, 8)
    if borrow {
        let _ = mir_emit(mut m, bb, MOP_LOAD, MT_PTR, MW_I64, ptr, container, -1, -1, 0)
    } else {
        let _ = mir_emit(mut m, bb, MOP_ARG, MT_PTR, 0, ptr, -1, -1, -1, 1)
    }
    let derived = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, bb, MOP_COPY, MT_PTR, 0, derived, ptr, -1, -1, 0)
    let used = if alias { derived } else { ptr }
    var invalidator = Vec[i64].new()
    if borrow { invalidator.push(container); invalidator.push(arg) }
    else { invalidator.push(ptr) }
    if !before {
        let _ = mir_emit_call(mut m, bb, MOP_CALL, MT_VOID, -1, -1, if borrow { f_grow } else { f_free }, invalidator)
    }
    var use_bb = bb
    if split && !before {
        use_bb = mir_add_bb(mut m, fid)
        let _ = mir_emit(mut m, bb, MOP_JMP, MT_VOID, 0, -1, -1, -1, -1, use_bb)
    }
    if op_choice < 3 {
        let op = if op_choice == 0 { MOP_MEMCPY } else if op_choice == 1 { MOP_MEMMOVE } else { MOP_MEMSET }
        let a = if second && op_choice != 2 { other } else { used }
        let b = if op_choice == 2 { arg } else if second { used } else { other }
        let _ = mir_emit(mut m, use_bb, op, MT_VOID, 0, -1, a, b, arg, 0)
    } else {
        let op = if op_choice == 3 { MOP_CALL } else if op_choice == 4 { MOP_CALL_IND } else if op_choice == 5 { MOP_CALL_EXT } else if op_choice == 6 { MOP_TAILCALL } else { MOP_TAILCALL_IND }
        var args = Vec[i64].new(); args.push(used)
        let target = if op_choice == 4 || op_choice == 7 { other } else { -1 }
        let callee = if op_choice == 5 { ext_call } else { f_call }
        let _ = mir_emit_call(mut m, use_bb, op, MT_VOID, -1, target, callee, args)
    }
    if before {
        let _ = mir_emit_call(mut m, bb, MOP_CALL, MT_VOID, -1, -1, if borrow { f_grow } else { f_free }, invalidator)
    }
    if op_choice < 6 {
        let _ = mir_emit(mut m, use_bb, MOP_RET, MT_VOID, 0, -1, -1, -1, -1, 0)
    }
    m
}

fn own_parity_fixture(mut tape: Tape) -> bool {
    let shape = tape.pick(4)
    var m = mir_new()
    if shape == 0 {
        let borrow = tape.pick(2) == 1
        let op_choice = tape.pick(8)
        let second = tape.pick(2) == 1
        let before = tape.pick(2) == 1 && op_choice < 6
        let split = tape.pick(2) == 1
        let alias = tape.pick(2) == 1
        m = own_fixture(borrow, op_choice, second, before, split, alias)
    } else if shape == 1 {
        m = own_loop_fixture(tape.pick(3), tape.pick(2) == 1)
    } else if shape == 2 {
        m = own_derived_fixture(tape.pick(5), tape.pick(2) == 1)
    } else {
        m = own_tail_free_fixture()
    }
    let invalid = mir_verify(m)
    assert(str.eq(invalid, ""), invalid)
    let fast = mir_own_verify(m)
    let full = mir_own_verify_full_cfg(m)
    fast.join("\n") == full.join("\n")
}

test "non-exit slot call is checked before nulling" {
    var m = mir_new()
    let free = mir_add_fn(mut m, "grace_free", 1, MT_VOID, 0)
    let vec_free = mir_add_fn(mut m, "grace_vec_free", 1, MT_VOID, 0)
    let fid = mir_add_fn(mut m, "slot_fixture", 1, MT_VOID, 0)
    let bb = mir_add_bb(mut m, fid)
    let next = mir_add_bb(mut m, fid)
    let slot = mir_new_vreg(mut m, MT_PTR)
    let p = mir_new_vreg(mut m, MT_PTR)
    let loaded = mir_new_vreg(mut m, MT_PTR)
    let zero = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, bb, MOP_ARG, MT_PTR, 0, p, -1, -1, -1, 0)
    let _ = mir_emit(mut m, bb, MOP_ALLOCA, MT_PTR, 8, slot, -1, -1, -1, 8)
    let _ = mir_emit(mut m, bb, MOP_CONST_I64, MT_PTR, 0, zero, -1, -1, -1, 0)
    let _ = mir_emit(mut m, bb, MOP_STORE, MT_VOID, MW_I64, -1, slot, p, -1, 0)
    let _ = mir_emit(mut m, bb, MOP_LOAD, MT_PTR, MW_I64, loaded, slot, -1, -1, 0)
    var arg = Vec[i64].new(); arg.push(loaded)
    let _ = mir_emit_call(mut m, bb, MOP_CALL, MT_VOID, -1, -1, free, arg)
    var slot_arg = Vec[i64].new(); slot_arg.push(slot)
    let _ = mir_emit_call(mut m, bb, MOP_CALL, MT_VOID, -1, -1, vec_free, slot_arg)
    let _ = mir_emit(mut m, bb, MOP_STORE, MT_VOID, MW_I64, -1, slot, zero, -1, 0)
    let _ = mir_emit(mut m, bb, MOP_JMP, MT_VOID, 0, -1, -1, -1, -1, next)
    let _ = mir_emit(mut m, next, MOP_RET, MT_VOID, 0, -1, -1, -1, -1, 0)
    let err = mir_verify(m); assert(str.eq(err, ""), err)
    assert msgs_contain(mir_own_verify(m), "mir_double_free")
}

test "MIR ownership fast paths match full CFG checks on generated fixtures" {
    let result = prop.check_with_seed("own_parity", 104729, 512, own_parity_fixture)
    assert(result.passed, "fast-path diagnostics differ from full CFG diagnostics")
}


test "MIR ownership diagnostics retain their error codes" {
    var kind: i64 = 0
    while kind < 2 {
        diag_clear()
        let m = own_fixture(kind == 1, 0, false, false, false, false)
        assert mir_check_ownership(m) > 0
        let expected = if kind == 1 { "error[mir_borrow_invalidated]" } else { "error[mir_use_after_free]" }
        assert(str.contains(diag_render_all("", "fixture"), expected), expected)
        diag_clear()
        kind += 1
    }
}

test "MIR transfer and call diagnostics are retained on both paths" {
    var kind: i64 = 0
    while kind < 2 {
        var op: i64 = 0
        while op < 8 {
            var side: i64 = 0
            while side < 2 {
                let m = own_fixture(kind == 1, op, side == 1, false, false, false)
                let code = if kind == 1 { "mir_borrow_invalidated" } else { "mir_use_after_free" }
                assert(msgs_contain(mir_own_verify(m), code), "missing diagnostic for operation " + str.from_i64(op))
                assert(msgs_contain(mir_own_verify_full_cfg(m), code), "missing full CFG diagnostic")
                if op < 6 {
                    let safe = own_fixture(kind == 1, op, side == 1, true, false, false)
                    assert !msgs_contain(mir_own_verify(safe), code)
                    assert !msgs_contain(mir_own_verify_full_cfg(safe), code)
                }
                side += 1
            }
            op += 1
        }
        kind += 1
    }
}


test "mir_own rejects local stack-alloca escape across branches/phis/slots and accepts safe returns" {
    // 1. Synthetic MIR: phi merging local alloca and caller param -> mir_stack_escape
    {
        var m = mir_new()
        let fid = mir_add_fn(mut m, "phi_escape", 2, MT_PTR, 0)
        let b0 = mir_add_bb(mut m, fid)
        let b1 = mir_add_bb(mut m, fid)
        let b2 = mir_add_bb(mut m, fid)
        let b3 = mir_add_bb(mut m, fid)
        let cond = mir_new_vreg(mut m, MT_BOOL)
        let param = mir_new_vreg(mut m, MT_PTR)
        let loc = mir_new_vreg(mut m, MT_PTR)
        let lea_p = mir_new_vreg(mut m, MT_PTR)
        let res = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, b0, MOP_ARG, MT_BOOL, 0, cond, -1, -1, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_ARG, MT_PTR, 0, param, -1, -1, -1, 1)
        let _ = mir_emit(mut m, b0, MOP_ALLOCA, MT_PTR, 8, loc, -1, -1, -1, 16)
        let _ = mir_emit(mut m, b0, MOP_BR, MT_VOID, 0, -1, cond, b1, b2, 0)
        let _ = mir_emit(mut m, b1, MOP_LEA, MT_PTR, 0, lea_p, loc, -1, 1, 8)
        let _ = mir_emit(mut m, b1, MOP_JMP, MT_VOID, 0, -1, -1, -1, -1, b3)
        let _ = mir_emit(mut m, b2, MOP_JMP, MT_VOID, 0, -1, -1, -1, -1, b3)
        var pbbs = Vec[i64].new(); pbbs.push(b1); pbbs.push(b2)
        var pvals = Vec[i64].new(); pvals.push(lea_p); pvals.push(param)
        let _ = mir_emit_phi(mut m, b3, MT_PTR, res, pbbs, pvals)
        let _ = mir_emit(mut m, b3, MOP_RET, MT_VOID, 0, -1, res, -1, -1, 0)
        let msgs = mir_own_verify(m)
        assert msgs_contain(msgs, "mir_stack_escape")
    }

    // 2. Synthetic MIR: slot overwritten with caller param before return -> SAFE
    {
        var m = mir_new()
        let fid = mir_add_fn(mut m, "overwrite_safe", 1, MT_PTR, 0)
        let b0 = mir_add_bb(mut m, fid)
        let param = mir_new_vreg(mut m, MT_PTR)
        let loc = mir_new_vreg(mut m, MT_PTR)
        let slot = mir_new_vreg(mut m, MT_PTR)
        let loaded = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, b0, MOP_ARG, MT_PTR, 0, param, -1, -1, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_ALLOCA, MT_PTR, 8, loc, -1, -1, -1, 8)
        let _ = mir_emit(mut m, b0, MOP_ALLOCA, MT_PTR, 8, slot, -1, -1, -1, 8)
        let _ = mir_emit(mut m, b0, MOP_STORE, MT_VOID, MW_I64, -1, slot, loc, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_STORE, MT_VOID, MW_I64, -1, slot, param, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_LOAD, MT_PTR, MW_I64, loaded, slot, -1, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_RET, MT_VOID, 0, -1, loaded, -1, -1, 0)
        let msgs = mir_own_verify(m)
        assert msgs.len() == 0
    }

    // 3. End-to-end Grace source: branch stack escape caught by BOTH checker and mir_own!
    let bad_src = "fn bad_escape(cond: bool, p: ref i64) -> ref i64 {\n" +
        "    let x = 42\n" +
        "    if cond { x } else { p }\n" +
        "}\n" +
        "pub fn main() -> i64 { var k = 1; let _ = bad_escape(false, k); 0 }\n"
    let bad_msgs = lower_and_verify_own_bypass_checker(bad_src)
    assert msgs_contain(bad_msgs, "mir_stack_escape")

    // 4. End-to-end Grace source: returning caller-passed ref across branches -> SAFE
    let ok_src = "fn ok_ref(cond: bool, p: ref i64, q: ref i64) -> ref i64 {\n" +
        "    if cond { p } else { q }\n" +
        "}\n" +
        "pub fn main() -> i64 { var a = 1; var b = 2; let _ = ok_ref(true, a, b); 0 }\n"
    let ok_msgs = lower_and_verify_own(ok_src)
    assert ok_msgs.len() == 0

    // 5. Interprocedural stack escape via identity helper -> caught by mir_own!
    let interp_esc_src = "fn id_ref(p: ref i64) -> ref i64 of(p) { p }\n" +
        "fn bad_interp() -> ref i64 {\n" +
        "    let x = 42\n" +
        "    id_ref(x)\n" +
        "}\n" +
        "pub fn main() -> i64 { let _ = bad_interp(); 0 }\n"
    assert msgs_contain(lower_and_verify_own_bypass_checker(interp_esc_src), "mir_stack_escape")
}

test "mir_own detects CFG use-after-free & double-free while accepting reinit and null-guarded drops" {
    // 1. Direct UAF after conditional free along merge path
    {
        var m = mir_new()
        let f_alloc = mir_add_fn(mut m, "grace_alloc", 1, MT_PTR, 0)
        let f_free = mir_add_fn(mut m, "grace_free", 1, MT_VOID, 0)
        let fid = mir_add_fn(mut m, "branch_uaf", 1, MT_I64, 0)
        let b0 = mir_add_bb(mut m, fid)
        let b_free = mir_add_bb(mut m, fid)
        let b_mrg = mir_add_bb(mut m, fid)
        let cond = mir_new_vreg(mut m, MT_BOOL)
        let sz = mir_new_vreg(mut m, MT_I64)
        let ptr = mir_new_vreg(mut m, MT_PTR)
        let val = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, b0, MOP_ARG, MT_BOOL, 0, cond, -1, -1, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_CONST_I64, MT_I64, 0, sz, -1, -1, -1, 64)
        var a0 = Vec[i64].new(); a0.push(sz)
        let _ = mir_emit_call(mut m, b0, MOP_CALL, MT_PTR, ptr, -1, f_alloc, a0)
        let _ = mir_emit(mut m, b0, MOP_BR, MT_VOID, 0, -1, cond, b_free, b_mrg, 0)
        var f0 = Vec[i64].new(); f0.push(ptr)
        let _ = mir_emit_call(mut m, b_free, MOP_CALL, MT_VOID, -1, -1, f_free, f0)
        let _ = mir_emit(mut m, b_free, MOP_JMP, MT_VOID, 0, -1, -1, -1, -1, b_mrg)
        let _ = mir_emit(mut m, b_mrg, MOP_LOAD, MT_I64, MW_I64, val, ptr, -1, -1, 0)
        let _ = mir_emit(mut m, b_mrg, MOP_RET, MT_VOID, 0, -1, val, -1, -1, 0)
        let msgs = mir_own_verify(m)
        assert msgs_contain(msgs, "mir_use_after_free")
    }

    // 2. Loop double-free on slot that is NOT nulled or re-initialized
    {
        var m = mir_new()
        let f_alloc = mir_add_fn(mut m, "grace_alloc", 1, MT_PTR, 0)
        let f_free = mir_add_fn(mut m, "grace_free", 1, MT_VOID, 0)
        let fid = mir_add_fn(mut m, "loop_dfree", 1, MT_VOID, 0)
        let b0 = mir_add_bb(mut m, fid)
        let b_loop = mir_add_bb(mut m, fid)
        let b_exit = mir_add_bb(mut m, fid)
        let cond = mir_new_vreg(mut m, MT_BOOL)
        let slot = mir_new_vreg(mut m, MT_PTR)
        let sz = mir_new_vreg(mut m, MT_I64)
        let p0 = mir_new_vreg(mut m, MT_PTR)
        let p1 = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, b0, MOP_ARG, MT_BOOL, 0, cond, -1, -1, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_ALLOCA, MT_PTR, 8, slot, -1, -1, -1, 8)
        let _ = mir_emit(mut m, b0, MOP_CONST_I64, MT_I64, 0, sz, -1, -1, -1, 64)
        var a0 = Vec[i64].new(); a0.push(sz)
        let _ = mir_emit_call(mut m, b0, MOP_CALL, MT_PTR, p0, -1, f_alloc, a0)
        let _ = mir_emit(mut m, b0, MOP_STORE, MT_VOID, MW_I64, -1, slot, p0, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_JMP, MT_VOID, 0, -1, -1, -1, -1, b_loop)
        let _ = mir_emit(mut m, b_loop, MOP_LOAD, MT_PTR, MW_I64, p1, slot, -1, -1, 0)
        var f1 = Vec[i64].new(); f1.push(p1)
        let _ = mir_emit_call(mut m, b_loop, MOP_CALL, MT_VOID, -1, -1, f_free, f1)
        let _ = mir_emit(mut m, b_loop, MOP_BR, MT_VOID, 0, -1, cond, b_loop, b_exit, 0)
        let _ = mir_emit(mut m, b_exit, MOP_RET, MT_VOID, 0, -1, -1, -1, -1, 0)
        let msgs = mir_own_verify(m)
        assert msgs_contain(msgs, "mir_double_free")
    }

    // 3. Re-initialized slot after free AND compiler null-after-free drop pattern -> SAFE
    {
        var m = mir_new()
        let f_alloc = mir_add_fn(mut m, "grace_alloc", 1, MT_PTR, 0)
        let f_free = mir_add_fn(mut m, "grace_free", 1, MT_VOID, 0)
        let fid = mir_add_fn(mut m, "reinit_and_null_safe", 0, MT_I64, 0)
        let b0 = mir_add_bb(mut m, fid)
        let slot = mir_new_vreg(mut m, MT_PTR)
        let sz = mir_new_vreg(mut m, MT_I64)
        let zero = mir_new_vreg(mut m, MT_PTR)
        let p0 = mir_new_vreg(mut m, MT_PTR)
        let p1 = mir_new_vreg(mut m, MT_PTR)
        let p2 = mir_new_vreg(mut m, MT_PTR)
        let p3 = mir_new_vreg(mut m, MT_PTR)
        let v = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, b0, MOP_ALLOCA, MT_PTR, 8, slot, -1, -1, -1, 8)
        let _ = mir_emit(mut m, b0, MOP_CONST_I64, MT_I64, 0, sz, -1, -1, -1, 64)
        let _ = mir_emit(mut m, b0, MOP_CONST_I64, MT_PTR, 0, zero, -1, -1, -1, 0)
        var a0 = Vec[i64].new(); a0.push(sz)
        let _ = mir_emit_call(mut m, b0, MOP_CALL, MT_PTR, p0, -1, f_alloc, a0)
        let _ = mir_emit(mut m, b0, MOP_STORE, MT_VOID, MW_I64, -1, slot, p0, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_LOAD, MT_PTR, MW_I64, p1, slot, -1, -1, 0)
        var f1 = Vec[i64].new(); f1.push(p1)
        let _ = mir_emit_call(mut m, b0, MOP_CALL, MT_VOID, -1, -1, f_free, f1)
        // Re-initialize slot with fresh allocation
        let _ = mir_emit_call(mut m, b0, MOP_CALL, MT_PTR, p2, -1, f_alloc, a0)
        let _ = mir_emit(mut m, b0, MOP_STORE, MT_VOID, MW_I64, -1, slot, p2, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_LOAD, MT_PTR, MW_I64, p3, slot, -1, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_LOAD, MT_I64, MW_I64, v, p3, -1, -1, 0)
        var f2 = Vec[i64].new(); f2.push(p3)
        let _ = mir_emit_call(mut m, b0, MOP_CALL, MT_VOID, -1, -1, f_free, f2)
        let _ = mir_emit(mut m, b0, MOP_STORE, MT_VOID, MW_I64, -1, slot, zero, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_RET, MT_VOID, 0, -1, v, -1, -1, 0)
        let msgs = mir_own_verify(m)
        assert msgs.len() == 0
    }
}

test "mir_own catches container borrow invalidation across realloc/loop/return and accepts safe patterns" {
    // 1. Synthetic MIR: borrow ep across grace_vec_grow -> mir_borrow_invalidated
    {
        var m = mir_new()
        let f_grow = mir_add_fn(mut m, "grace_vec_grow", 2, MT_VOID, 0)
        let fid = mir_add_fn(mut m, "vec_realloc_bug", 0, MT_I64, 0)
        let b0 = mir_add_bb(mut m, fid)
        let vec_a = mir_new_vreg(mut m, MT_PTR)
        let dp = mir_new_vreg(mut m, MT_PTR)
        let idx = mir_new_vreg(mut m, MT_I64)
        let ep = mir_new_vreg(mut m, MT_PTR)
        let c99 = mir_new_vreg(mut m, MT_I64)
        let out = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, b0, MOP_ALLOCA, MT_PTR, 8, vec_a, -1, -1, -1, 24)
        let _ = mir_emit(mut m, b0, MOP_LOAD, MT_PTR, MW_I64, dp, vec_a, -1, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_CONST_I64, MT_I64, 0, idx, -1, -1, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_LEA, MT_PTR, 0, ep, dp, idx, 8, 0)
        let _ = mir_emit(mut m, b0, MOP_CONST_I64, MT_I64, 0, c99, -1, -1, -1, 99)
        var gargs = Vec[i64].new(); gargs.push(vec_a); gargs.push(c99)
        let _ = mir_emit_call(mut m, b0, MOP_CALL, MT_VOID, -1, -1, f_grow, gargs)
        let _ = mir_emit(mut m, b0, MOP_LOAD, MT_I64, MW_I64, out, ep, -1, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_RET, MT_VOID, 0, -1, out, -1, -1, 0)
        let msgs = mir_own_verify(m)
        assert msgs_contain(msgs, "mir_borrow_invalidated")
    }

    // 2. Synthetic MIR: mutating a DIFFERENT vec_b does NOT invalidate borrow of vec_a -> SAFE
    {
        var m = mir_new()
        let f_grow = mir_add_fn(mut m, "grace_vec_grow", 2, MT_VOID, 0)
        let fid = mir_add_fn(mut m, "two_vecs_safe", 0, MT_I64, 0)
        let b0 = mir_add_bb(mut m, fid)
        let vec_a = mir_new_vreg(mut m, MT_PTR)
        let vec_b = mir_new_vreg(mut m, MT_PTR)
        let dp_a = mir_new_vreg(mut m, MT_PTR)
        let idx = mir_new_vreg(mut m, MT_I64)
        let ep_a = mir_new_vreg(mut m, MT_PTR)
        let c99 = mir_new_vreg(mut m, MT_I64)
        let out = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, b0, MOP_ALLOCA, MT_PTR, 8, vec_a, -1, -1, -1, 24)
        let _ = mir_emit(mut m, b0, MOP_ALLOCA, MT_PTR, 8, vec_b, -1, -1, -1, 24)
        let _ = mir_emit(mut m, b0, MOP_LOAD, MT_PTR, MW_I64, dp_a, vec_a, -1, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_CONST_I64, MT_I64, 0, idx, -1, -1, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_LEA, MT_PTR, 0, ep_a, dp_a, idx, 8, 0)
        let _ = mir_emit(mut m, b0, MOP_CONST_I64, MT_I64, 0, c99, -1, -1, -1, 99)
        var gargs = Vec[i64].new(); gargs.push(vec_b); gargs.push(c99)
        let _ = mir_emit_call(mut m, b0, MOP_CALL, MT_VOID, -1, -1, f_grow, gargs)
        let _ = mir_emit(mut m, b0, MOP_LOAD, MT_I64, MW_I64, out, ep_a, -1, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_RET, MT_VOID, 0, -1, out, -1, -1, 0)
        let msgs = mir_own_verify(m)
        assert msgs.len() == 0
    }

    // 3. End-to-end Grace: branch-merged Vec element ref used after push -> mir_borrow_invalidated!
    let bad_if_src = "fn vec_borrow_if(cond: bool) -> i64 {\n" +
        "    var v = Vec[i64].new()\n" +
        "    v.push(10); v.push(20)\n" +
        "    let &r = if cond { v[0] } else { v[1] }\n" +
        "    v.push(30)\n" +
        "    r\n" +
        "}\n" +
        "pub fn main() -> i64 { vec_borrow_if(true) }\n"
    assert msgs_contain(lower_and_verify_own(bad_if_src), "mir_borrow_invalidated")

    // 4. End-to-end Grace: returning element ref into local Vec dropped on exit -> mir_borrow_invalidated!
    let bad_ret_src = "fn dangling_vec_ret() -> ref i64 {\n" +
        "    var v = Vec[i64].new()\n" +
        "    v.push(10)\n" +
        "    v[0]\n" +
        "}\n" +
        "pub fn main() -> i64 { let _ = dangling_vec_ret(); 0 }\n"
    assert msgs_contain(lower_and_verify_own_bypass_checker(bad_ret_src), "mir_borrow_invalidated")

    // 5. End-to-end Grace: loop-carried Vec element ref invalidated by push on backedge!
    let bad_loop_src = "fn loop_vec_inval(cond: bool) -> i64 {\n" +
        "    var v = Vec[i64].new()\n" +
        "    v.push(10); v.push(20)\n" +
        "    let &r = if cond { v[0] } else { v[1] }\n" +
        "    var acc = 0\n" +
        "    var i = 0\n" +
        "    while i < 4 {\n" +
        "        acc += r\n" +
        "        v.push(i)\n" +
        "        i += 1\n" +
        "    }\n" +
        "    acc\n" +
        "}\n" +
        "pub fn main() -> i64 { loop_vec_inval(true) }\n"
    assert msgs_contain(lower_and_verify_own(bad_loop_src), "mir_borrow_invalidated")

    // 6. End-to-end Grace: safe value copy and re-indexing across pushes -> SAFE (0 errors)
    let safe_src = "fn safe_vec_loop() -> i64 {\n" +
        "    var v = Vec[i64].new()\n" +
        "    v.push(10)\n" +
        "    var acc = 0\n" +
        "    for i in 0..8 {\n" +
        "        let val = v[0]\n" +
        "        v.push(val + i)\n" +
        "        acc += v[v.len() - 1]\n" +
        "    }\n" +
        "    acc\n" +
        "}\n" +
        "pub fn main() -> i64 { safe_vec_loop() }\n"
    assert lower_and_verify_own(safe_src).len() == 0

    // 7. End-to-end compiler build rejection check via GRACE_TEST_BIN (if set)
    let gbin = sys.env("GRACE_TEST_BIN")
    if str.len(gbin) > 0 {
        let fpath = fs.path_join(sys.temp_dir(), "grace_mir_own_e2e_bad.grace")
        let opath = fs.path_join(sys.temp_dir(), "grace_mir_own_e2e_bad.out")
        let _ = fs.write_text(fpath, bad_if_src)
        defer {
            let _ = fs.remove(fpath)
            let _ = fs.remove(opath)
        }
        var argv = StrVec.with_capacity(5)
        argv.push(gbin)
        argv.push("build")
        argv.push(fpath)
        argv.push("-o")
        argv.push(opath)
        let rc = sys.exec_capture(argv)
        assert rc != 0
        assert str.contains(sys.last_stderr(), "mir_borrow_invalidated")
    }

    // 8. Synthetic MIR: path-sensitive PHI (safe reload on grow branch) vs invalid PHI merge
    {
        var m = mir_new()
        let f_grow = mir_add_fn(mut m, "grace_buf_grow", 2, MT_VOID, 0)
        let fid = mir_add_fn(mut m, "phi_reload_safe", 1, MT_I64, 0)
        let b0 = mir_add_bb(mut m, fid)
        let b_a = mir_add_bb(mut m, fid)
        let b_b = mir_add_bb(mut m, fid)
        let b_m = mir_add_bb(mut m, fid)
        let cond = mir_new_vreg(mut m, MT_BOOL)
        let vec_a = mir_new_vreg(mut m, MT_PTR)
        let idx = mir_new_vreg(mut m, MT_I64)
        let dp1 = mir_new_vreg(mut m, MT_PTR)
        let ep1 = mir_new_vreg(mut m, MT_PTR)
        let dp2 = mir_new_vreg(mut m, MT_PTR)
        let ep2 = mir_new_vreg(mut m, MT_PTR)
        let phi_ep = mir_new_vreg(mut m, MT_PTR)
        let out = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, b0, MOP_ARG, MT_BOOL, 0, cond, -1, -1, -1, 0)
        let _ = mir_emit(mut m, b0, MOP_ALLOCA, MT_PTR, 8, vec_a, -1, -1, -1, 24)
        let _ = mir_emit(mut m, b0, MOP_CONST_I64, MT_I64, 0, idx, -1, -1, -1, 8)
        let _ = mir_emit(mut m, b0, MOP_BR, MT_VOID, 0, -1, cond, b_a, b_b, 0)
        // Branch A: borrows without growing
        let _ = mir_emit(mut m, b_a, MOP_LOAD, MT_PTR, MW_I64, dp1, vec_a, -1, -1, 0)
        let _ = mir_emit(mut m, b_a, MOP_LEA, MT_PTR, 0, ep1, dp1, idx, 1, 0)
        let _ = mir_emit(mut m, b_a, MOP_JMP, MT_VOID, 0, -1, -1, -1, -1, b_m)
        // Branch B: grows, then reloads fresh buffer pointer!
        var gargs = Vec[i64].new(); gargs.push(vec_a); gargs.push(idx)
        let _ = mir_emit_call(mut m, b_b, MOP_CALL, MT_VOID, -1, -1, f_grow, gargs)
        let _ = mir_emit(mut m, b_b, MOP_LOAD, MT_PTR, MW_I64, dp2, vec_a, -1, -1, 0)
        let _ = mir_emit(mut m, b_b, MOP_LEA, MT_PTR, 0, ep2, dp2, idx, 1, 0)
        let _ = mir_emit(mut m, b_b, MOP_JMP, MT_VOID, 0, -1, -1, -1, -1, b_m)
        var pbbs = Vec[i64].new(); pbbs.push(b_a); pbbs.push(b_b)
        var pvals = Vec[i64].new(); pvals.push(ep1); pvals.push(ep2)
        let _ = mir_emit_phi(mut m, b_m, MT_PTR, phi_ep, pbbs, pvals)
        let _ = mir_emit(mut m, b_m, MOP_LOAD, MT_I64, MW_I64, out, phi_ep, -1, -1, 0)
        let _ = mir_emit(mut m, b_m, MOP_RET, MT_VOID, 0, -1, out, -1, -1, 0)
        assert mir_own_verify(m).len() == 0
    }

    // 9. Synthetic MIR: grace_str_free double-free & grace_vec_free borrow invalidation
    {
        var m = mir_new()
        let f_sfree = mir_add_fn(mut m, "grace_str_free", 1, MT_VOID, 0)
        let fid = mir_add_fn(mut m, "str_double_free", 1, MT_VOID, 0)
        let b0 = mir_add_bb(mut m, fid)
        let s = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, b0, MOP_ARG, MT_PTR, 0, s, -1, -1, -1, 0)
        var a0 = Vec[i64].new(); a0.push(s)
        let _ = mir_emit_call(mut m, b0, MOP_CALL, MT_VOID, -1, -1, f_sfree, a0)
        let _ = mir_emit_call(mut m, b0, MOP_CALL, MT_VOID, -1, -1, f_sfree, a0)
        let _ = mir_emit(mut m, b0, MOP_RET, MT_VOID, 0, -1, -1, -1, -1, 0)
        assert msgs_contain(mir_own_verify(m), "mir_double_free")
    }

    // 10. Verify mir_check_ownership returns exact diagnostic count on synthetic bug
    {
        diag_clear()
        var m = mir_new()
        let fid = mir_add_fn(mut m, "direct_escape", 0, MT_PTR, 0)
        let b0 = mir_add_bb(mut m, fid)
        let loc = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, b0, MOP_ALLOCA, MT_PTR, 8, loc, -1, -1, -1, 8)
        let _ = mir_emit(mut m, b0, MOP_RET, MT_VOID, 0, -1, loc, -1, -1, 0)
        let cnt = mir_check_ownership(m)
        assert cnt == 1
        assert diag_error_count() == 1
        diag_clear()
    }
}

test "mir_own interprocedural ichor#7 UAF, container borrow, and arena escape verification" {
    // 1. Interprocedural UAF (ichor#7 at MIR level): s.me() aliases s, s dropped -> mir_use_after_free!
    let ichor7_src = "struct Cell { b: Bytes }\n" +
        "impl Cell {\n" +
        "    fn me(self) -> Cell { self }\n" +
        "    fn __drop(mut self) { self.b.clear() }\n" +
        "}\n" +
        "fn make_uaf() -> Cell {\n" +
        "    let s = Cell { b: Bytes.from_str(\"hi\") }\n" +
        "    s.me()\n" +
        "}\n" +
        "pub fn main() -> i64 { let _ = make_uaf(); 0 }\n"
    assert msgs_contain(lower_and_verify_own_bypass_checker(ichor7_src), "mir_use_after_free")

    // 2. Interprocedural container borrow invalidation through identity ref helper
    let interp_borrow_src = "fn id_ref(p: ref i64) -> ref i64 of(p) { p }\n" +
        "fn bad_borrow() -> i64 {\n" +
        "    var v = Vec[i64].new()\n" +
        "    v.push(10)\n" +
        "    let &r = id_ref(v[0])\n" +
        "    v.push(20)\n" +
        "    r\n" +
        "}\n" +
        "pub fn main() -> i64 { bad_borrow() }\n"
    assert msgs_contain(lower_and_verify_own_bypass_checker(interp_borrow_src), "mir_borrow_invalidated")

    // 3. Synthetic MIR: arena allocation escaping grace_arena_pop -> mir_arena_escape!
    {
        var m = mir_new()
        let f_push = mir_add_fn(mut m, "grace_arena_push", 1, MT_VOID, 0)
        let f_alloc = mir_add_fn(mut m, "grace_arena_alloc", 1, MT_PTR, 0)
        let f_pop = mir_add_fn(mut m, "grace_arena_pop", 0, MT_VOID, 0)
        let fid = mir_add_fn(mut m, "arena_leak_ret", 1, MT_PTR, 0)
        let b0 = mir_add_bb(mut m, fid)
        let ar = mir_new_vreg(mut m, MT_PTR)
        let sz = mir_new_vreg(mut m, MT_I64)
        let obj = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, b0, MOP_ARG, MT_PTR, 0, ar, -1, -1, -1, 0)
        var pa = Vec[i64].new(); pa.push(ar)
        let _ = mir_emit_call(mut m, b0, MOP_CALL, MT_VOID, -1, -1, f_push, pa)
        let _ = mir_emit(mut m, b0, MOP_CONST_I64, MT_I64, 0, sz, -1, -1, -1, 16)
        var aa = Vec[i64].new(); aa.push(sz)
        let _ = mir_emit_call(mut m, b0, MOP_CALL, MT_PTR, obj, -1, f_alloc, aa)
        let empty = Vec[i64].new()
        let _ = mir_emit_call(mut m, b0, MOP_CALL, MT_VOID, -1, -1, f_pop, empty)
        let _ = mir_emit(mut m, b0, MOP_RET, MT_VOID, 0, -1, obj, -1, -1, 0)
        let msgs = mir_own_verify(m)
        assert msgs_contain(msgs, "mir_arena_escape")
    }

    // 4. End-to-end Grace: returning arena-allocated struct across `with Arena.new()` -> mir_arena_escape!
    let arena_bad_src = "struct Node { x: i64 }\n" +
        "fn bad_arena() -> Node {\n" +
        "    with Arena.new() {\n" +
        "        Node { x: 7 }\n" +
        "    }\n" +
        "}\n" +
        "pub fn main() -> i64 { let n = bad_arena(); n.x }\n"
    assert msgs_contain(lower_and_verify_own_bypass_checker(arena_bad_src), "mir_arena_escape")

    // 5. End-to-end Grace: scoped `with Arena.new()` returning scalar -> SAFE (0 errors)
    let arena_ok_src = "struct Node { x: i64 }\n" +
        "fn ok_arena() -> i64 {\n" +
        "    with Arena.new() {\n" +
        "        let n = Node { x: 7 }\n" +
        "        n.x + 1\n" +
        "    }\n" +
        "}\n" +
        "pub fn main() -> i64 { ok_arena() }\n"
    assert lower_and_verify_own(arena_ok_src).len() == 0
}
