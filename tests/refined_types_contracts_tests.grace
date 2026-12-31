use std.fs
use std.str
use std.sys

type Percent = { p: i64 | p >= 0 && p <= 100 }

fn half(p: Percent) -> Percent {
    let h: Percent = p / 2
    h
}

fn checked_div(a: i64, b: i64) -> i64
    requires b != 0
    ensures result >= 0
{
    if a >= 0 && b > 0 { a / b } else { 0 }
}

test "integer refinement types are checked at construction and composition" {
    let x: Percent = 42
    assert half(x) == 21
    let y: Percent = 100
    assert half(y) == 50
}

test "requires and ensures contracts are proved at call sites" {
    assert checked_div(84, 2) == 42
}

test "refinement and precondition violations are diagnosed" {
    let base = fs.path_join(sys.temp_dir(), "grace_refine_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)
    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"

    let refine_f = fs.path_join(base, "refine.grace")
    assert fs.write_text(refine_f,
        "type Percent = { p: i64 | p >= 0 && p <= 100 }\n" +
        "fn main() { let x: Percent = 150\n println(x) }\n")
    var argv = StrVec.new()
    argv.push(grace_bin)
    argv.push("check")
    argv.push(refine_f)
    assert sys.exec_capture(argv) != 0
    assert sys.last_stderr().contains("refinement_violated")

    let pre_f = fs.path_join(base, "pre.grace")
    assert fs.write_text(pre_f,
        "fn clamp(p: i64) -> i64 requires p >= 0 && p <= 100 { p }\n" +
        "fn main() { println(clamp(-1)) }\n")
    var argv2 = StrVec.new()
    argv2.push(grace_bin)
    argv2.push("check")
    argv2.push(pre_f)
    assert sys.exec_capture(argv2) != 0
    assert sys.last_stderr().contains("precondition_violated")
}
