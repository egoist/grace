use std.fs
use std.str
use std.sys

@ast_macro("emit")
@budget(max_steps: 20000, max_allocs: 256)
pub comptime fn emit_tag(spec: str) -> str {
    let c = str.find(spec, ",")
    let a = str.trim(str.slice(spec, 0, c))
    let b = str.trim(str.slice(spec, c + 1, str.len(spec)))
    var out = "const ROUTE_COUNT: i64 = 2\n"
    out = out + "fn route_" + a + "() -> str { return \"/" + a + "\" }\n"
    out = out + "fn route_" + b + "() -> str { return \"/" + b + "\" }\n"
    return out
}

emit"users,orders"

test "@ast_macro generates declarations from a compile-time spec" {
    assert ROUTE_COUNT == 2
    assert route_users() == "/users"
    assert route_orders() == "/orders"
}

test "@ast_macro diagnoses budget exhaustion, unknown tags and nested misuse" {
    let base = fs.path_join(sys.temp_dir(), "grace_astmacro_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)
    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"

    let tight_f = fs.path_join(base, "tight.grace")
    assert fs.write_text(tight_f,
        "@ast_macro(\"tight\")\n@budget(max_steps: 3, max_allocs: 4)\n" +
        "pub comptime fn tight_tag(s: str) -> str { var out = s\n var i = 0\n" +
        " while i < 5 { out = out + \"x\"\n i += 1 }\n return out }\n" +
        "tight\"hi\"\nfn main() {}\n")
    var argv = StrVec.new()
    argv.push(grace_bin)
    argv.push("check")
    argv.push(tight_f)
    assert sys.exec_capture(argv) != 0
    assert sys.last_stderr().contains("ctfe_budget_exceeded")

    let unknown_f = fs.path_join(base, "unknown.grace")
    assert fs.write_text(unknown_f, "fn main() { foo\"abc\" }\nfoo\"abc\"\n")
    var argv2 = StrVec.new()
    argv2.push(grace_bin)
    argv2.push("check")
    argv2.push(unknown_f)
    assert sys.exec_capture(argv2) != 0
    assert sys.last_stderr().contains("unknown_ast_macro")

    let nested_f = fs.path_join(base, "nested.grace")
    assert fs.write_text(nested_f,
        "@ast_macro(\"emit\")\npub comptime fn emit_tag(s: str) -> str { return \"const X: i64 = 1\" }\n" +
        "fn main() { println(emit\"bad\") }\n")
    var argv3 = StrVec.new()
    argv3.push(grace_bin)
    argv3.push("check")
    argv3.push(nested_f)
    assert sys.exec_capture(argv3) != 0
    assert sys.last_stderr().contains("ast_macro_top_level_only")
}
