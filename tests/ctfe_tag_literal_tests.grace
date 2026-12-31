// Tests for user-defined `@tag_literal` handlers and bounded CTFE.

use std.fs
use std.str
use std.sys

@tag_literal("upper")
@budget(max_steps: 5000, max_allocs: 64)
pub comptime fn upper_tag(s: str) -> str {
    var out = s.to_upper()
    return out
}

@tag_literal("repeat")
@budget(max_steps: 5000, max_allocs: 128)
pub comptime fn repeat_tag(s: str) -> str {
    var out = ""
    var i = 0
    let n = str.len(s)
    while i < n {
        let c = s.slice(i, i + 1)
        out = out + c + c
        i += 1
    }
    if str.contains(out, "zzz") {
        return "invalid"
    }
    return out
}

@tag_literal("tight")
@budget(max_steps: 3, max_allocs: 4)
pub comptime fn tight_tag(s: str) -> str {
    var out = s.to_upper()
    var i = 0
    while i < 5 {
        out = out + "x"
        i += 1
    }
    return out
}

comptime fn shout(s: str) -> str {
    return str.to_upper(s) + "!"
}

comptime fn wrap(s: str) -> str {
    return "[" + shout(s) + "]"
}

@tag_literal("shout")
@budget(max_steps: 2000, max_allocs: 100)
pub comptime fn shout_tag(s: str) -> str {
    return wrap(s)
}

comptime fn route_id(n: i64) -> i64 { n * 16 }

const CONST_UPPER = upper"compile time"
const CONST_WRAP = shout"const"
const ROUTE_IDS = [route_id(1), route_id(2), route_id(3)]

test "custom tag literals are evaluated at compile time" {
    assert upper"hello grace" == "HELLO GRACE"
    assert repeat"ab" == "aabb"
    assert repeat"" == ""
    assert shout"hello" == "[HELLO!]"
    // Built-in tagged literals still work alongside custom ones.
    assert re"^grace-[0-9]+$" == "^grace-[0-9]+$"
}

test "custom comptime values feed const declarations and compile-time tables" {
    assert CONST_UPPER == "COMPILE TIME"
    assert CONST_WRAP == "[CONST!]"
    assert ROUTE_IDS[0] == 16
    assert ROUTE_IDS[1] == 32
    assert ROUTE_IDS[2] == 48
}

test "CTFE budget exhaustion and unknown tags are diagnosed" {
    let base = fs.path_join(sys.temp_dir(), "grace_ctfe_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)
    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"

    let tight_f = fs.path_join(base, "tight.grace")
    assert fs.write_text(tight_f, "@tag_literal(\"tight\")\n@budget(max_steps: 3, max_allocs: 4)\npub comptime fn tight_tag(s: str) -> str { var out = s\n var i = 0\n while i < 5 { out = out + \"x\"\n i += 1 }\n return out }\nfn main() { println(tight\"hi\") }\n")
    var argv = StrVec.new()
    argv.push(grace_bin)
    argv.push("build")
    argv.push(tight_f)
    argv.push("-o")
    argv.push(fs.path_join(base, "tight_bin"))
    assert sys.exec_capture(argv) != 0
    assert sys.last_stderr().contains("ctfe_budget_exceeded")

    let unknown_f = fs.path_join(base, "unknown.grace")
    assert fs.write_text(unknown_f, "fn main() { println(foo\"abc\") }\n")
    var argv2 = StrVec.new()
    argv2.push(grace_bin)
    argv2.push("check")
    argv2.push(unknown_f)
    assert sys.exec_capture(argv2) != 0
    assert sys.last_stderr().contains("unknown_tag_literal")

    let rec_f = fs.path_join(base, "rec.grace")
    assert fs.write_text(rec_f, "use std.str\ncomptime fn rec(n: i64) -> i64 { if n <= 0 { return 0 }\n return rec(n - 1) + 1 }\n@tag_literal(\"deep\")\n@budget(max_steps: 5000, max_allocs: 100)\npub comptime fn deep_tag(s: str) -> str { return str.from_i64(rec(100)) }\nfn main() { println(deep\"x\") }\n")
    var argv3 = StrVec.new()
    argv3.push(grace_bin)
    argv3.push("build")
    argv3.push(rec_f)
    argv3.push("-o")
    argv3.push(fs.path_join(base, "rec_bin"))
    assert sys.exec_capture(argv3) != 0
    assert sys.last_stderr().contains("recursion depth limit")
}
