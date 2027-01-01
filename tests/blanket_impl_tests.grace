// Tests for blanket trait impls (`impl[T] Trait for T` and bounded variants).

use std.fs
use std.sys
use std.str

pub trait Show {
    fn show(self) -> str
}

pub trait Display {
    fn fmt(self) -> str
}

impl[T] Show for T {
    fn show(self) -> str { "any" }
}

impl[T: Show] Display for T {
    fn fmt(self) -> str { "wrapped:" + self.show() }
}

struct Box[T] { val: T }
struct Point { x: i64 }

impl Show for Point {
    fn show(self) -> str { "point" }
}

test "unconstrained blanket impl applies to any type" {
    let b = Box[i64] { val: 1 }
    assert b.show() == "any"
}

test "bounded blanket impl resolves through concrete trait impl" {
    let p = Point { x: 7 }
    assert p.show() == "point"
    assert p.fmt() == "wrapped:point"
}

test "bounded blanket impl is not applied when bound is missing" {
    let base = fs.path_join(sys.temp_dir(), "grace_blanket_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)
    let f = fs.path_join(base, "bad.grace")
    assert fs.write_text(f, "pub trait Show { fn show(self) -> str }\npub trait Display { fn fmt(self) -> str }\nimpl[T: Show] Display for T { fn fmt(self) -> str { self.show() } }\nstruct Rock {}\nfn main() { let r = Rock {}; let _ = r.fmt() }\n")

    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"
    var argv = StrVec.new()
    argv.push(grace_bin)
    argv.push("run")
    argv.push(f)
    assert sys.exec_capture(argv) != 0
    assert sys.last_stderr().contains("`Rock` has no method `fmt`")
}
