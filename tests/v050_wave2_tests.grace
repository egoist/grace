//! Grace v0.5.0 Wave 2 Tests:
//! - Full one-shot delimited continuations (`ctl fn` + linear `resume(val)` + `return x => expr`)
//!   * Multi-yield generator (`Yield`)
//!   * Non-tail post-resume transformation (`let r = resume(10); r * 2`)
//!   * Early termination / cancellation (dropping `resume` without calling it)
//!   * Static `error[continuation_already_resumed]` and `error[resume_outside_ctl]`
//! - Effect polymorphism (`[T, effect e]` + `with e`) & topological `with H1, H2` ordering
//! - Structural multi-error unions (`throws E1 | E2`), auto-widening `?` / `throw`,
//!   exhaustive multi-arm `catch { ... }`, `try expr -> Result[T, E]`, `??` on `Option` & `throws`
//! - Structured concurrency (`task.scope`, `s.spawn -> must Task[T]`, `task.race_ok`,
//!   `with task.multi_thread()`, `with task.deterministic(seed)`)

use std.prelude.{Option, Result}
use std.str
use std.task
use std.fs
use std.sys

// ---------------------------------------------------------------------------
// 1. One-Shot Delimited Continuations (`ctl` / `resume` / `return x => expr`)
// ---------------------------------------------------------------------------
effect YieldI64 {
    ctl fn yield_val(x: i64)
}

effect AskVal {
    ctl fn ask() -> i64
}

fn gen_three() -> i64 with YieldI64 {
    YieldI64.yield_val(10)
    YieldI64.yield_val(20)
    YieldI64.yield_val(30)
    100
}

fn ask_twice() -> i64 with AskVal {
    let a = AskVal.ask()
    let b = AskVal.ask()
    a + b
}

test "ctl/resume: multi-yield generator, post-resume transform, early cancel, return arm" {
    // 1. Generator summing all yielded values + `return x => expr` value transform!
    var sum: i64 = 0
    let final_v = handle {
        gen_three()
    } with YieldI64 {
        ctl fn yield_val(x: i64) -> i64 {
            sum += x
            resume(0)
        }
        return v => v + 7
    }
    assert sum == 60
    assert final_v == 107

    // 2. Non-tail delimited continuation: transform value AFTER `resume(...)`!
    // ask_twice returns 10 + 10 = 20 -> inner resume returns 20*2 = 40 -> outer returns 40*2 = 80!
    let transformed = handle {
        ask_twice()
    } with AskVal {
        ctl fn ask() -> i64 {
            let r = resume(10)
            r * 2
        }
    }
    assert transformed == 80

    // 3. Early cancellation: return without resuming (cleanly returns fiber stack to pool)
    var seen: i64 = 0
    let stopped = handle {
        YieldI64.yield_val(1)
        YieldI64.yield_val(2)
        YieldI64.yield_val(999)
        0
    } with YieldI64 {
        ctl fn yield_val(x: i64) -> i64 {
            seen += 1
            if x == 2 { return 42 }
            resume(0)
        }
    }
    assert seen == 2
    assert stopped == 42
}

// ---------------------------------------------------------------------------
// 2. Effect Polymorphism (`effect e`) & Topological `with H1, H2` Ordering
// ---------------------------------------------------------------------------
effect TraceEff {
    sync fn log(code: i64)
}

effect AuditEff {
    sync fn record(n: i64)
}

handler AuditViaTrace for AuditEff with TraceEff {
    sync fn record(n: i64) {
        TraceEff.log(n * 10)
    }
}

fn apply_poly[T, effect e](x: T, f: fn(T) -> T with e) -> T with e {
    f(x)
}

fn pure_double(n: i64) -> i64 with {} {
    apply_poly[i64](n, |x| x * 2)
}

test "effect polymorphism and topological with ordering" {
    // Pure caller invokes polymorphic `apply_poly` with pure closure -> succeeds!
    assert pure_double(21) == 42

    // Effectful closure propagates `TraceEff` to caller and runs under handler!
    var log_sum: i64 = 0
    let res = handle {
        apply_poly[i64](5, |x| {
            TraceEff.log(x)
            x + 1
        })
    } with TraceEff {
        sync fn log(code: i64) { log_sum += code }
    }
    assert res == 6
    assert log_sum == 5

    // Topological `with`: AuditViaTrace depends on TraceEff; works even when listed FIRST!
    var trace_acc: i64 = 0
    handle {
        with AuditViaTrace {
            AuditEff.record(7)
        }
    } with TraceEff {
        sync fn log(code: i64) { trace_acc += code }
    }
    assert trace_acc == 70
}

// ---------------------------------------------------------------------------
// 3. Structural Multi-Error Unions, `try -> Result`, Exhaustive `catch`, `??`
// ---------------------------------------------------------------------------
struct IoErr {
    pub code: i64,
}

struct ParseErr {
    pub line: i64,
}

fn step_io(fail: bool) -> i64 throws IoErr {
    if fail { throw IoErr { code: 404 } }
    10
}

fn step_parse(fail: bool) -> i64 throws ParseErr {
    if fail { throw ParseErr { line: 9 } }
    32
}

fn load_config(fail_io: bool, fail_parse: bool) -> i64 throws IoErr | ParseErr {
    let a = step_io(fail_io)?
    let b = step_parse(fail_parse)?
    a + b
}

test "structural multi-error unions, try->Result, exhaustive catch, and ?? on Option/throws" {
    // Success path
    let ok_v = load_config(false, false) catch {
        .IoErr(e) => -e.code,
        .ParseErr(p) => -p.line,
    }
    assert ok_v == 42

    // IoErr widened automatically by `?`
    let io_v = load_config(true, false) catch {
        .IoErr(e) => -e.code,
        .ParseErr(p) => -p.line,
    }
    assert io_v == -404

    // ParseErr widened automatically by `?`
    let parse_v = load_config(false, true) catch {
        .IoErr(e) => -e.code,
        .ParseErr(p) => -p.line,
    }
    assert parse_v == -9

    // `try expr` converts throwing call to `Result[T, E]`!
    let r_ok = try step_io(false)
    assert r_ok.is_ok()
    assert r_ok.unwrap() == 10
    let r_err = try step_io(true)
    assert r_err.is_err()
    let err_code = match r_err {
        .Ok(_) => 0,
        .Err(e) => e.code,
    }
    assert err_code == 404

    // `??` on `Option[T]` (unwraps Some, lazily evaluates RHS on None!)
    let some_n = Option[i64].Some(77)
    let none_n = Option[i64].None
    var rhs_evals: i64 = 0
    let u1 = some_n ?? { rhs_evals += 1; 99 }
    assert u1 == 77
    assert rhs_evals == 0
    let u2 = none_n ?? { rhs_evals += 1; 99 }
    assert u2 == 99
    assert rhs_evals == 1

    // `??` on throwing expression!
    let f1 = step_io(false) ?? 123
    assert f1 == 10
    let f2 = step_io(true) ?? 123
    assert f2 == 123
}

// ---------------------------------------------------------------------------
// 4. Library-Level Structured Concurrency (`task.scope`, `Task[T]`, `race_ok`, `multi_thread`)
// ---------------------------------------------------------------------------
test "task.scope, linear must Task[T], task.race_ok, and multi_thread vs deterministic" {
    // Deterministic scope execution
    let det_sum = with task.deterministic(42) {
        assert task.is_deterministic()
        task.scope[i64](|mut s| {
            let t1 = s.spawn[i64](move || 15 + 5)
            let t2 = s.spawn[i64](move || 11 * 2)
            t1.join() + t2.join()
        })
    }
    assert det_sum == 42

    // Multi-threaded OS execution using the exact same `task.scope` code!
    let mt_sum = with task.multi_thread() {
        assert task.is_multi_thread()
        task.scope[i64](|mut s| {
            let t1 = s.spawn[i64](move || 100 + 23)
            let t2 = s.spawn[i64](move || 200 + 45)
            let t3 = s.spawn[i64](move || 999)
            t3.cancel()
            t1.join() + t2.join()
        })
    }
    assert mt_sum == 368

    // `task.race_ok`: first branch fails fast, second succeeds after sleep -> returns Ok(777)!
    let r_ok = with task.deterministic(7) {
        task.race_ok[i64, i64](
            || -> Result[i64, i64] { Result[i64, i64].Err(1) },
            || -> Result[i64, i64] { task.sleep(5.ms); Result[i64, i64].Ok(777) },
        )
    }
    assert r_ok.is_ok()
    assert r_ok.unwrap() == 777
}

// ---------------------------------------------------------------------------
// 5. Negative Compile-Time Diagnostics (double resume, resume outside ctl, unconsumed Task)
// ---------------------------------------------------------------------------
test "negative diagnostics for Wave 2 (double resume, resume outside ctl, unconsumed Task)" {
    let eb = sys.env("GRACE_TEST_BIN")
    let bin = if str.len(eb) > 0 { eb } else { "./build/grace" }

    let tmp = fs.path_join(sys.temp_dir(), str.concat("grace_w2_neg_", str.from_i64(sys.pid())))
    let _ = fs.mkdir_all(tmp)
    defer { let _ = fs.remove_all(tmp) }

    // 1. Double resume -> continuation_already_resumed
    let p1 = fs.path_join(tmp, "double_resume.grace")
    fs.write_text(p1, "effect E {\n    ctl fn step() -> i64\n}\nfn main() {\n    let _ = handle { E.step() } with E {\n        ctl fn step() -> i64 {\n            let a = resume(1)\n            let b = resume(2)\n            a + b\n        }\n    }\n}\n")
    var a1 = StrVec.new(); a1.push(bin); a1.push("check"); a1.push(p1)
    let _ = sys.exec_capture(a1)
    let out1 = str.concat(sys.last_stdout(), sys.last_stderr())
    assert str.contains(out1, "continuation_already_resumed")

    // 2. resume outside ctl -> resume_outside_ctl
    let p2 = fs.path_join(tmp, "resume_outside.grace")
    fs.write_text(p2, "fn main() {\n    let _ = resume(1)\n}\n")
    var a2 = StrVec.new(); a2.push(bin); a2.push("check"); a2.push(p2)
    let _ = sys.exec_capture(a2)
    let out2 = str.concat(sys.last_stdout(), sys.last_stderr())
    assert str.contains(out2, "resume_outside_ctl")

    // 3. Unconsumed must Task[T] -> unconsumed_must
    let p3 = fs.path_join(tmp, "unconsumed_task.grace")
    fs.write_text(p3, "use std.task\nfn main() {\n    let _ = task.scope[i64](|mut s| {\n        let t = s.spawn[i64](move || 42)\n        0\n    })\n}\n")
    var a3 = StrVec.new(); a3.push(bin); a3.push("check"); a3.push(p3)
    let _ = sys.exec_capture(a3)
    let out3 = str.concat(sys.last_stdout(), sys.last_stderr())
    assert str.contains(out3, "unconsumed_must")
}
