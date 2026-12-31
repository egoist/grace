// Tests for static `requires` / `ensures` contracts on trait and effect methods.

use std.fs
use std.sys
use std.str

pub trait DivContract {
    fn checked_div(self, d: i64) -> i64
        requires d != 0
        ensures true
}

pub effect LogContract {
    sync fn info(msg: str)
        requires str.len(msg) > 0
}

struct Calc {}

impl DivContract for Calc {
    fn checked_div(self, d: i64) -> i64
        requires d != 0
        ensures true
    {
        100 / d
    }
}

test "trait method contracts are enforced at call sites" {
    let c = Calc {}
    assert c.checked_div(4) == 25
    assert c.checked_div(10) == 10
}

test "violating a trait method precondition is rejected statically" {
    let base = fs.path_join(sys.temp_dir(), "grace_trait_contract_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)
    let f = fs.path_join(base, "bad.grace")
    assert fs.write_text(f, "pub trait Div {\n    fn div10(self, d: i64) -> i64 requires d != 0\n}\nstruct C {}\nimpl Div for C {\n    fn div10(self, d: i64) -> i64 requires d != 0 { 10 / d }\n}\nfn main() { let c = C {}; let _ = c.div10(0) }\n")

    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"
    var argv = StrVec.new()
    argv.push(grace_bin)
    argv.push("check")
    argv.push(f)
    assert sys.exec_capture(argv) != 0
    assert sys.last_stderr().contains("precondition_violated")
}
