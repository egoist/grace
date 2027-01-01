// Unit return type checking (issue #67):
// - Named `fn` declarations without `-> Type` default to unit `()` (never body-inferred).
// - Returning a non-unit value from a unit function, or using a `()` value where another type is
//   expected, fails with `error[type_mismatch]`.
// - Block-bodied unit functions discard trailing non-`must` expressions; `fn main()` always exits
//   `0`, while `fn main() -> i64` returns an explicit exit code; void `throws` returns `0` on ok.

use std.fs
use std.str
use std.sys
use std.wasm_sandbox.{WasmSandbox}

fn grace_bin() -> str {
    let b = sys.env("GRACE_TEST_BIN")
    if str.len(b) > 0 { b } else { "./build/grace" }
}

fn work_dir(name: str) -> str with fs.Write {
    let d = fs.path_join(sys.temp_dir(), "grace_unit_ret_" + name + "_" + str.from_i64(sys.pid()))
    assert fs.mkdir_all(d)
    d
}

fn run_grace(args: StrVec) -> i64 {
    var argv = StrVec.new()
    argv.push(grace_bin())
    for a in args { argv.push(a) }
    sys.exec_capture(argv)
}

fn expect_type_mismatch(dir: str, name: str, src: str, extra_substr: str) with fs.Write {
    let path = fs.path_join(dir, name + ".grace")
    assert fs.write_text(path, src)
    let rc = run_grace(["check", path])
    let out = sys.last_stderr() + sys.last_stdout()
    assert(rc != 0, name + ": expected failure, got ok")
    assert(str.contains(out, "error[type_mismatch]"), name + ": expected error[type_mismatch], got:\n" + out)
    if str.len(extra_substr) > 0 {
        assert(str.contains(out, extra_substr), name + ": expected `" + extra_substr + "` in:\n" + out)
    }
}

fn build_and_check_exit(dir: str, name: str, src: str, want_rc: i64) with fs.Write {
    let path = fs.path_join(dir, name + ".grace")
    assert fs.write_text(path, src)
    for opt in ["-O0", "--release"] {
        let out_bin = fs.path_join(dir, name + "_" + str.replace_all(opt, "-", ""))
        let brc = run_grace(["build", path, opt, "-o", out_bin])
        let bout = sys.last_stderr() + sys.last_stdout()
        assert(brc == 0, name + " (" + opt + ") build failed:\n" + bout)
        let rrc = sys.exec_capture([out_bin])
        assert(rrc == want_rc, name + " (" + opt + "): expected exit " + str.from_i64(want_rc) + ", got " + str.from_i64(rrc))
    }
}

test "negative: unit return mismatches and invalid unit value uses" {
    let d = work_dir("neg")
    defer { let _ = fs.remove_all(d) }

    // Explicit return in omitted / explicit `-> ()` functions
    expect_type_mismatch(d, "omit_ret_str", "fn message() {\n    return \"hello\"\n}\nfn main() {}\n", "add `-> str`")
    expect_type_mismatch(d, "explicit_unit_ret_str", "fn message() -> () {\n    return \"hello\"\n}\nfn main() {}\n", "change the return type to `-> str`")
    expect_type_mismatch(d, "omit_ret_vec_help", "fn items() {\n    return [1, 2]\n}\nfn main() {}\n", "add `-> Type`")
    expect_type_mismatch(d, "main_ret_i64", "fn main() {\n    return 2\n}\n", "add `-> i64`")
    expect_type_mismatch(d, "nested_ret_in_unit", "fn bad() {\n    if true { return \"hello\" }\n}\nfn main() {}\n", "expected `()`, found `str`")

    // Expression-bodied unit functions
    expect_type_mismatch(d, "expr_body_omit", "fn message() = \"hello\"\nfn main() {}\n", "add `-> str`")
    expect_type_mismatch(d, "expr_body_unit", "fn message() -> () = \"hello\"\nfn main() {}\n", "change the return type to `-> str`")

    // Calling unit-returning functions where concrete types are expected
    expect_type_mismatch(d, "call_to_str", "fn message() {}\nfn main() {\n    let s: str = message()\n    println(s)\n}\n", "expected `str`, found `()`")
    expect_type_mismatch(d, "call_to_i64", "fn message() -> () {}\nfn main() {\n    let x: i64 = message()\n    println(x)\n}\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "call_to_point_sigsegv", "struct Point { x: i64 }\nfn make_point() { return Point { x: 42 } }\nfn main() {\n    let p: Point = make_point()\n    println(p.x)\n}\n", "expected `Point`, found `()`")
    expect_type_mismatch(d, "call_empty_to_point", "struct Point { x: i64 }\nfn make_point() {}\nfn main() {\n    let p: Point = make_point()\n    println(p.x)\n}\n", "expected `Point`, found `()`")
    expect_type_mismatch(d, "local_unit_to_i64", "fn side_effect() {}\nfn main() {\n    let u = side_effect()\n    let x: i64 = u\n    println(x)\n}\n", "expected `i64`, found `()`")

    // Methods, traits, dyn Trait, generic fns, extern fns, and effect ops
    expect_type_mismatch(d, "impl_ret_str", "struct S { x: i64 }\nimpl S {\n    fn get(self) {\n        return \"hi\"\n    }\n}\nfn main() {}\n", "expected `()`, found `str`")
    expect_type_mismatch(d, "impl_call_to_i64", "struct S { x: i64 }\nimpl S {\n    fn touch(self) {}\n}\nfn main() {\n    let s = S { x: 1 }\n    let x: i64 = s.touch()\n    println(x)\n}\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "dyn_trait_unit", "trait Ping { fn ping(self) }\nstruct S { x: i64 }\nimpl Ping for S { fn ping(self) {} }\nfn f(d: ref dyn Ping) {\n    let x: i64 = d.ping()\n    println(x)\n}\nfn main() {}\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "trait_default_ret", "trait T { fn ping(self) { return 1 } }\nstruct S { x: i64 }\nimpl T for S {}\nfn main() { let s = S { x: 1 }; s.ping() }\n", "expected `()`, found `i64`")
    expect_type_mismatch(d, "generic_unit_call", "fn noop[T](x: T) {}\nfn main() {\n    let a: i64 = noop(42)\n    println(a)\n}\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "extern_unit_call", "extern \"C\" { fn abort() }\nfn main() {\n    let x: i64 = abort()\n    println(x)\n}\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "effect_op_unit", "effect Log { sync fn emit(msg: str) }\nfn work() with Log {\n    let x: i64 = Log.emit(\"hi\")\n    println(x)\n}\nfn main() {}\n", "expected `i64`, found `()`")

    // Function values, struct fn fields, var/field/global/index reassignment, and closures
    expect_type_mismatch(d, "fn_val_mismatch", "fn message() {}\nfn main() {\n    let f: fn() -> str = message\n    println(f())\n}\n", "expected `fn(...) -> str`, found `fn(...) -> ()`")
    expect_type_mismatch(d, "fn_arg_mismatch", "fn message() {}\nfn run(f: fn() -> i64) -> i64 { f() }\nfn main() { println(run(message)) }\n", "expected `fn(...) -> i64`, found `fn(...) -> ()`")
    expect_type_mismatch(d, "fn_alias_call", "fn message() {}\nfn main() {\n    let f = message\n    let x: i64 = f()\n    println(x)\n}\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "fn_typed_unit_call", "fn message() {}\nfn main() {\n    let f: fn() = message\n    let x: i64 = f()\n    println(x)\n}\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "struct_fn_field_unit", "struct BoxCb { cb: fn() }\nfn noop() {}\nfn main() {\n    let b = BoxCb { cb: noop }\n    let x: i64 = b.cb()\n    println(x)\n}\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "struct_fn_field_val_mismatch", "struct BoxCb { cb: fn() }\nfn noop() {}\nfn main() {\n    let b = BoxCb { cb: noop }\n    let f: fn() -> i64 = b.cb\n    println(f())\n}\n", "expected `fn(...) -> i64`, found `fn(...) -> ()`")
    expect_type_mismatch(d, "var_fn_ann_reassign", "struct Point { x: i64 }\nfn make_point() -> Point { Point { x: 42 } }\nfn noop() {}\nfn main() {\n    var f: fn() -> Point = make_point\n    f = noop\n    let p = f()\n    println(p.x)\n}\n", "expected `fn(...) -> Point`, found `fn(...) -> ()`")
    expect_type_mismatch(d, "var_fn_unann_noop_to_str", "fn noop() {}\nfn get_str() -> str { \"hi\" }\nfn main() {\n    var f = noop\n    f = get_str\n    f()\n}\n", "expected `fn(...) -> ()`, found `fn(...) -> str`")
    expect_type_mismatch(d, "var_fn_unann_str_to_noop", "fn noop() {}\nfn get_str() -> str { \"hi\" }\nfn main() {\n    var f = get_str\n    f = noop\n    println(f())\n}\n", "expected `fn(...) -> str`, found `fn(...) -> ()`")
    expect_type_mismatch(d, "var_fn_closure_reassign", "fn noop() {}\nfn main() {\n    var f = || -> i64 { 42 }\n    f = noop\n    println(f())\n}\n", "expected `fn(...) -> i64`, found `fn(...) -> ()`")
    expect_type_mismatch(d, "struct_field_fn_assign", "struct BoxCb { cb: fn() -> i64 }\nfn get_i64() -> i64 { 1 }\nfn noop() {}\nfn main() {\n    var s = BoxCb { cb: get_i64 }\n    s.cb = noop\n    println(s.cb())\n}\n", "expected `fn(...) -> i64`, found `fn(...) -> ()`")
    expect_type_mismatch(d, "global_fn_assign", "fn get_i64() -> i64 { 1 }\nfn noop() {}\nstatic mut G_CB: fn() -> i64 = get_i64\nfn main() {\n    G_CB = noop\n    println(G_CB())\n}\n", "expected `fn(...) -> i64`, found `fn(...) -> ()`")
    expect_type_mismatch(d, "index_fn_assign", "fn get_i64() -> i64 { 1 }\nfn noop() {}\nfn main() {\n    var arr: Vec[fn() -> i64] = [get_i64]\n    arr[0] = noop\n    println(arr[0]())\n}\n", "expected `fn(...) -> i64`, found `fn(...) -> ()`")
    expect_type_mismatch(d, "method_ret_fn_val_mismatch", "struct Maker { x: i64 }\nfn noop() {}\nimpl Maker {\n    fn get_cb(self) -> fn() { noop }\n}\nfn main() {\n    let m = Maker { x: 1 }\n    let f: fn() -> i64 = m.get_cb()\n    println(f())\n}\n", "expected `fn(...) -> i64`, found `fn(...) -> ()`")
    expect_type_mismatch(d, "if_ret_fn_val_mismatch", "fn noop() {}\nfn main() {\n    let f: fn() -> i64 = if true { noop } else { noop }\n    println(f())\n}\n", "expected `fn(...) -> i64`, found `fn(...) -> ()`")
    expect_type_mismatch(d, "closure_unit_ret", "fn main() { let f = |x: i64| -> () { return x }; f(1) }\n", "expected `()`, found `i64`")
    expect_type_mismatch(d, "closure_unit_expr", "fn main() { let f = |x: i64| -> () x; f(1) }\n", "expected `()`, found `i64`")

    // Help hint must not suggest invalid `-> fn`, `-> (i64, fn)`, or mangled `__mono_` when returning from a void function
    let fn_hint_path = fs.path_join(d, "ret_fn_help.grace")
    assert fs.write_text(fn_hint_path,
        "use std.prelude.{Option}\n" +
        "fn noop() {}\n" +
        "fn f() { return noop }\n" +
        "fn g() { return (1, noop) }\n" +
        "fn h() { return Option[i64].Some(5) }\n" +
        "fn g2() = (1, noop)\n" +
        "fn h2() = Option[i64].Some(5)\n" +
        "fn main() {}\n"
    )
    let fn_hint_rc = run_grace(["check", fn_hint_path])
    let fn_hint_out = sys.last_stderr() + sys.last_stdout()
    assert(fn_hint_rc != 0, "ret_fn_help: expected failure")
    assert(count_substr(fn_hint_out, "error[type_mismatch]") == 5, "ret_fn_help: expected 5 error[type_mismatch] in:\n" + fn_hint_out)
    assert(count_substr(fn_hint_out, "add `-> Type`") == 5, "ret_fn_help: expected 5 `add -> Type` in:\n" + fn_hint_out)
    assert(!str.contains(fn_hint_out, "-> fn`") && !str.contains(fn_hint_out, "-> (i64, fn)") && !str.contains(fn_hint_out, "-> __mono_"),
        "ret_fn_help: must not suggest invalid return type in:\n" + fn_hint_out)

    // Operators, compound assignments, range bounds, conditions, indexing, field access, arguments, returns, tuples, Option/Result
    expect_type_mismatch(d, "add_unit", "fn side_effect() {}\nfn main() { let x = side_effect() + 1; println(x) }\n", "()")
    expect_type_mismatch(d, "not_unit", "fn side_effect() {}\nfn main() { let b = !side_effect(); println(b) }\n", "()")
    expect_type_mismatch(d, "compound_local_unit", "fn v() {}\nfn main() { var x: i64 = 1; x += v(); println(x) }\n", "()")
    expect_type_mismatch(d, "compound_field_unit", "struct S { x: i64 }\nfn v() {}\nfn main() { var s = S { x: 1 }; s.x += v(); println(s.x) }\n", "()")
    expect_type_mismatch(d, "compound_index_unit", "fn v() {}\nfn main() { var a = [1, 2]; a[0] += v(); println(a[0]) }\n", "()")
    expect_type_mismatch(d, "compound_global_unit", "static mut G: i64 = 1\nfn v() {}\nfn main() { G += v(); println(G) }\n", "()")
    expect_type_mismatch(d, "range_hi_unit", "fn v() {}\nfn main() { for i in 0..v() { println(i) } }\n", "()")
    expect_type_mismatch(d, "range_lo_unit", "fn v() {}\nfn main() { for i in v()..10 { println(i) } }\n", "()")
    expect_type_mismatch(d, "if_cond_unit", "fn side_effect() {}\nfn main() { if side_effect() { println(1) } }\n", "()")
    expect_type_mismatch(d, "while_cond_unit", "fn side_effect() {}\nfn main() { while side_effect() { break } }\n", "()")
    expect_type_mismatch(d, "eq_unit_int", "fn side_effect() {}\nfn main() { let b = side_effect() == 1; println(b) }\n", "()")
    expect_type_mismatch(d, "field_on_unit", "fn side_effect() {}\nfn main() { let x = side_effect().x; println(x) }\n", "()")
    expect_type_mismatch(d, "index_unit", "fn side_effect() {}\nfn main() { let x = side_effect()[0]; println(x) }\n", "()")
    expect_type_mismatch(d, "index_by_unit", "fn side_effect() {}\nfn main() { let a = [1, 2]; let x = a[side_effect()]; println(x) }\n", "()")
    expect_type_mismatch(d, "arg_unit", "fn side_effect() {}\nfn take_i64(x: i64) { println(x) }\nfn main() { take_i64(side_effect()) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "ret_unit_from_i64", "fn side_effect() {}\nfn g() -> i64 { return side_effect() }\nfn main() { println(g()) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "tail_unit_from_i64", "fn side_effect() {}\nfn g() -> i64 { side_effect() }\nfn main() { println(g()) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "bare_ret_in_i64", "fn foo() -> i64 {\n    return\n}\nfn main() { println(foo()) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "missing_ret_empty", "fn f() -> i64 {}\nfn main() { println(f()) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "missing_ret_let", "struct Point { x: i64 }\nfn make_point() -> Point { let p = Point { x: 42 } }\nfn main() { let p = make_point(); println(p.x) }\n", "expected `Point`, found `()`")
    expect_type_mismatch(d, "missing_ret_semi", "fn f() -> i64 { 42; }\nfn main() { println(f()) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "match_const_pat_semi", "const A: i64 = 1\nfn f(x: i64) -> i64 { match x { A => { return 1 } }; }\nfn main() { println(f(1)) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "match_const_pat_tail", "const A: i64 = 1\nfn f(x: i64) -> i64 { match x { A => { return 1 } } }\nfn main() { println(f(1)) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "match_bool_incomplete", "fn f(b: bool) -> i64 { match b { true => { return 1 } }; }\nfn main() { println(f(true)) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "match_bool_guarded", "fn f(b: bool, g: bool) -> i64 { match b { true if g => { return 1 }, false => { return 2 } }; }\nfn main() { println(f(true, true)) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "match_tuple_refutable", "fn f(p: (i64, i64)) -> i64 { match p { (0, _) => { return 1 } }; }\nfn main() { println(f((0, 1))) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "loop_with_break_ret", "fn f(c: bool) -> i64 { loop { if c { break }; return 42 } }\nfn main() { println(f(false)) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "loop_with_break_else_ret", "fn g(c: bool) -> i64 { loop { if c { break } else { return 1 } } }\nfn main() { println(g(false)) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "loop_mixed_val_and_bare_break", "fn g(c: bool) -> i64 { loop { if c { break 42 } else { break } } }\nfn main() { println(g(true)) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "while_fallthrough_ret", "fn h(c: bool) -> i64 { while c { return 1 } }\nfn main() { println(h(true)) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "for_fallthrough_ret", "fn k() -> i64 { for i in 0..3 { println(i) } }\nfn main() { println(k()) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "assign_tail_struct", "struct Point { x: i64 }\nfn make_point() -> Point { var x: i64 = 1; x = 2 }\nfn main() { let p = make_point(); println(p.x) }\n", "expected `Point`, found `()`")
    expect_type_mismatch(d, "assign_expr_to_i64", "fn main() { var x: i64 = 1; let y: i64 = (x = 2); println(y) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "closure_ret_does_not_diverge_outer", "fn f() -> i64 { let cb = || { return 1 }; cb(); }\nfn main() { println(f()) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "if_mixed_unit", "fn side_effect() {}\nfn main() { let x = if true { side_effect() } else { 1 }; println(x) }\n", "expected `()`, found `i64`")
    expect_type_mismatch(d, "if_no_else_unit", "fn main() { let x: i64 = if true { 1 }; println(x) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "match_unit", "fn side_effect() {}\nfn main() {\n    let x: i64 = match 1 { 1 => side_effect(), _ => side_effect() }\n    println(x)\n}\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "tuple_elem_unit", "fn side_effect() {}\nfn main() { let p = (1, side_effect()); let x: i64 = p.1; println(x) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "opt_unit_unwrap", "use std.prelude.{Option}\nfn main() { let o = Option[()].Some(()); let x: i64 = o.unwrap(); println(x) }\n", "expected `i64`, found `()`")
    expect_type_mismatch(d, "res_unit_unwrap", "use std.prelude.{Result}\nfn main() { let r = Result[(), i64].Ok(()); let x: i64 = r.unwrap(); println(x) }\n", "expected `i64`, found `()`")

    // Void throws functions
    expect_type_mismatch(d, "void_throws_ret", "fn bad() throws i64 {\n    return \"hello\"\n}\nfn main() {}\n", "expected `()`, found `str`")
    expect_type_mismatch(d, "explicit_unit_throws_ret", "fn bad() -> () throws i64 {\n    return \"hello\"\n}\nfn main() {}\n", "expected `()`, found `str`")
    expect_type_mismatch(d, "void_throws_assign", "fn step() throws i64 {}\nfn caller() throws i64 {\n    let x: i64 = step()?\n    println(x)\n}\nfn main() {}\n", "expected `i64`, found `()`")

    // Module-qualified unit call and function value
    let mod_dir = fs.path_join(d, "mod_test")
    assert fs.mkdir_all(mod_dir)
    assert fs.write_text(fs.path_join(mod_dir, "helper.grace"), "pub fn say() {}\n")
    expect_type_mismatch(mod_dir, "mod_call", "use helper\nfn main() {\n    let s: str = helper.say()\n    println(s)\n}\n", "expected `str`, found `()`")
    expect_type_mismatch(mod_dir, "mod_fn_val", "use helper\nfn main() {\n    let f: fn() -> str = helper.say\n    println(f())\n}\n", "expected `fn(...) -> str`, found `fn(...) -> ()`")
}

test "positive: unit returns, discarded tails, throws, Option/Result, closures, and dyn Trait" {
    let d = work_dir("pos")
    defer { let _ = fs.remove_all(d) }

    let src = "use std.prelude.{Option, Result}\n" +
        "use std.sys\n" +
        "static mut g_hits: i64 = 0\n" +
        "fn helper() -> i64 { g_hits += 1; 42 }\n" +
        "fn bare_ret() { g_hits += 1; return }\n" +
        "fn unit_ret() { g_hits += 1; return () }\n" +
        "fn noop2() { g_hits += 1 }\n" +
        "fn explicit_unit_ret() -> () { g_hits += 1; return () }\n" +
        "fn discarded_tail() { helper() }\n" +
        "fn explicit_discarded_tail() -> () { helper() }\n" +
        "fn id_unit(u: ()) -> () { return u }\n" +
        "fn id_gen[T](x: T) -> T { x }\n" +
        "fn diverge_or_val(b: bool) -> i64 { if b { return 10 } else { 20 } }\n" +
        "fn exit_in_if(c: bool) -> i64 { if c { sys.exit(1) } else { 42 } }\n" +
        "fn exit_in_else(c: bool) -> i64 { if c { 42 } else { sys.exit(1) } }\n" +
        "fn exit_in_str_if(c: bool) -> str { if c { sys.exit(1) } else { \"ok\" } }\n" +
        "fn exit_in_struct_if(c: bool) -> S { if c { sys.exit(1) } else { S { id: 7 } } }\n" +
        "fn exit_in_match(x: i64) -> i64 { match x { 0 => sys.exit(1), _ => 42 } }\n" +
        "fn exit_in_match_alt(x: i64) -> i64 { match x { 0 => 42, _ => sys.exit(1) } }\n" +
        "fn match_all_ret_semi(x: i64) -> i64 { match x { 0 => return 11, _ => return 22 }; }\n" +
        "fn with_ret_semi() -> i64 { with Arena.new() { return 33 }; }\n" +
        "fn assert_false_ret(c: bool) -> i64 { if c { return 44 }; assert false }\n" +
        "fn step_ok(fail: bool) throws i64 {\n" +
        "    if fail { throw 7 }\n" +
        "    helper()\n" +
        "}\n" +
        "fn step_explicit(fail: bool) -> () throws i64 {\n" +
        "    if fail { throw 8 }\n" +
        "    return ()\n" +
        "}\n" +
        "fn run_steps(fail: bool) throws i64 {\n" +
        "    let u: () = step_ok(fail)?\n" +
        "    let _: () = u\n" +
        "    step_explicit(fail)?\n" +
        "}\n" +
        "trait Ping { fn ping(self) }\n" +
        "struct S { id: i64 }\n" +
        "impl Ping for S { fn ping(self) { g_hits += self.id } }\n" +
        "fn call_dyn(d: ref dyn Ping) {\n" +
        "    let u: () = d.ping()\n" +
        "    let _ = u\n" +
        "}\n" +
        "fn main() {\n" +
        "    let _ = bare_ret()\n" +
        "    let u: () = unit_ret()\n" +
        "    let u2: () = id_unit(u)\n" +
        "    let u3: () = id_gen(u2)\n" +
        "    assert u3 == ()\n" +
        "    explicit_unit_ret()\n" +
        "    discarded_tail()\n" +
        "    explicit_discarded_tail()\n" +
        "    var vf = bare_ret\n" +
        "    vf = noop2\n" +
        "    vf()\n" +
        "    assert g_hits == 6\n" +
        "    assert diverge_or_val(true) == 10 && diverge_or_val(false) == 20\n" +
        "    assert exit_in_if(false) == 42 && exit_in_else(true) == 42\n" +
        "    assert exit_in_str_if(false) == \"ok\" && exit_in_struct_if(false).id == 7\n" +
        "    assert exit_in_match(1) == 42 && exit_in_match_alt(0) == 42\n" +
        "    assert match_all_ret_semi(0) == 11 && match_all_ret_semi(1) == 22\n" +
        "    assert with_ret_semi() == 33 && assert_false_ret(true) == 44\n" +
        "    let a: () = if true { bare_ret() } else { unit_ret() }\n" +
        "    let b: () = if false { bare_ret() }\n" +
        "    assert a == () && b == ()\n" +
        "    let p = (9, bare_ret())\n" +
        "    let p1: () = p.1\n" +
        "    assert p.0 == 9 && p1 == ()\n" +
        "    let f = || { return \"hi\" }\n" +
        "    let g = || \"ok\"\n" +
        "    assert f() == \"hi\" && g() == \"ok\"\n" +
        "    let o = Option[()].Some(())\n" +
        "    assert o.is_some()\n" +
        "    let _: () = o.unwrap()\n" +
        "    let r = Result[(), i64].Ok(())\n" +
        "    assert r.is_ok()\n" +
        "    let _: () = r.unwrap()\n" +
        "    var caught: i64 = 0\n" +
        "    let _: () = run_steps(false) catch e => { caught = e }\n" +
        "    assert caught == 0\n" +
        "    let _: () = run_steps(true) catch e => { caught = e }\n" +
        "    assert caught == 7\n" +
        "    let tr = try step_ok(false)\n" +
        "    assert tr.is_ok()\n" +
        "    let s = S { id: 3 }\n" +
        "    call_dyn(s)\n" +
        "    assert g_hits == 13\n" +
        "}\n"

    build_and_check_exit(d, "unit_positive", src, 0)
    build_and_check_exit(d, "sys_exit_branch_taken", "use std.sys\nfn pick(c: bool) -> i64 { if c { sys.exit(9) } else { 42 } }\nfn main() -> i64 { pick(true) }\n", 9)
    build_and_check_exit(d, "sys_exit_match_taken", "use std.sys\nfn pick(x: i64) -> i64 { match x { 0 => sys.exit(13), _ => 42 } }\nfn main() -> i64 { pick(0) }\n", 13)

    let div_src = "use std.prelude.{Option, Result}\n" +
        "use std.sys\n" +
        "enum Color { Red, Green, Blue }\n" +
        "fn enum_match_semi(c: Color) -> i64 {\n" +
        "    match c {\n" +
        "        .Red => return 1,\n" +
        "        .Green | .Blue => return 2,\n" +
        "    };\n" +
        "}\n" +
        "fn enum_match_dead_stmt(c: Color) -> i64 {\n" +
        "    match c {\n" +
        "        .Red => return 10,\n" +
        "        .Green => return 20,\n" +
        "        .Blue => return 30,\n" +
        "    };\n" +
        "    println(\"unreachable\")\n" +
        "}\n" +
        "fn enum_match_in_if(flag: bool, c: Color) -> i64 {\n" +
        "    if flag {\n" +
        "        match c {\n" +
        "            .Red => return 3,\n" +
        "            .Green => return 4,\n" +
        "            .Blue => return 5,\n" +
        "        };\n" +
        "    } else {\n" +
        "        42\n" +
        "    }\n" +
        "}\n" +
        "fn enum_match_in_with(c: Color) -> i64 {\n" +
        "    with Arena.new() {\n" +
        "        match c {\n" +
        "            .Red => return 6,\n" +
        "            .Green | .Blue => return 7,\n" +
        "        };\n" +
        "    };\n" +
        "}\n" +
        "fn opt_match_semi(o: Option[i64]) -> i64 {\n" +
        "    match o {\n" +
        "        .Some(v) => return v,\n" +
        "        .None => return 0,\n" +
        "    };\n" +
        "}\n" +
        "fn res_match_semi(r: Result[i64, str]) -> i64 {\n" +
        "    match r {\n" +
        "        .Ok(v) => return v,\n" +
        "        .Err(_) => return -1,\n" +
        "    };\n" +
        "}\n" +
        "fn bool_match_semi(b: bool) -> i64 {\n" +
        "    match b {\n" +
        "        true => return 100,\n" +
        "        false => return 200,\n" +
        "    };\n" +
        "}\n" +
        "fn bool_or_match_semi(b: bool) -> i64 {\n" +
        "    match b { true | false => return 250 };\n" +
        "}\n" +
        "fn or_wild_match_semi(x: i64) -> i64 {\n" +
        "    match x { 0 | _ => return x + 1 };\n" +
        "}\n" +
        "fn tuple_wild_match_semi(p: (i64, i64)) -> i64 {\n" +
        "    match p { (_, _) => return p.0 + p.1 };\n" +
        "}\n" +
        "fn die() -> ! { sys.exit(1) }\n" +
        "struct Fatal { code: i64 }\n" +
        "trait Aborter { fn abort_now(self) -> ! }\n" +
        "impl Fatal {\n" +
        "    fn halt(self) -> ! { sys.exit(self.code) }\n" +
        "}\n" +
        "impl Aborter for Fatal {\n" +
        "    fn abort_now(self) -> ! { sys.exit(self.code) }\n" +
        "}\n" +
        "fn exit_match_arm_semi(x: i64) -> i64 {\n" +
        "    match x {\n" +
        "        0 => { eprintln(\"fatal\"); sys.exit(1); },\n" +
        "        _ => 42,\n" +
        "    }\n" +
        "}\n" +
        "fn exit_if_semi(c: bool) -> i64 {\n" +
        "    if c { sys.exit(1); } else { 42 }\n" +
        "}\n" +
        "fn exit_after_if(c: bool) -> i64 {\n" +
        "    if c { return 42 };\n" +
        "    sys.exit(1);\n" +
        "}\n" +
        "fn exit_else_semi(c: bool) -> i64 {\n" +
        "    if c { return 1 } else { sys.exit(1) };\n" +
        "}\n" +
        "fn die_stmt(c: bool) -> i64 {\n" +
        "    if c { return 77 };\n" +
        "    die();\n" +
        "}\n" +
        "fn die_only() -> i64 { die(); }\n" +
        "fn exit_only() -> i64 { sys.exit(1); }\n" +
        "fn die_in_match_arm(x: i64) -> i64 {\n" +
        "    match x {\n" +
        "        0 => { die(); },\n" +
        "        _ => 88,\n" +
        "    }\n" +
        "}\n" +
        "fn die_in_if_branch(c: bool) -> i64 {\n" +
        "    if c { die(); } else { 89 }\n" +
        "}\n" +
        "fn die_fn_val(c: bool) -> i64 {\n" +
        "    if c { return 90 };\n" +
        "    let f: fn() -> ! = die;\n" +
        "    f();\n" +
        "}\n" +
        "fn die_method(c: bool) -> i64 {\n" +
        "    if c { return 91 };\n" +
        "    let ft = Fatal { code: 2 };\n" +
        "    ft.halt();\n" +
        "}\n" +
        "fn die_dyn(c: bool, a: ref dyn Aborter) -> i64 {\n" +
        "    if c { return 92 };\n" +
        "    a.abort_now();\n" +
        "}\n" +
        "fn let_else_exit(o: Option[i64]) -> i64 {\n" +
        "    let .Some(v) = o else { sys.exit(1); }\n" +
        "    v\n" +
        "}\n" +
        "fn loop_ret_semi() -> i64 {\n" +
        "    loop { return 42 };\n" +
        "}\n" +
        "fn loop_count_ret_semi() -> i64 {\n" +
        "    var i: i64 = 0\n" +
        "    loop {\n" +
        "        if i > 10 { return i }\n" +
        "        i += 1\n" +
        "    };\n" +
        "}\n" +
        "fn loop_nested_breaks(c: bool) -> i64 {\n" +
        "    loop {\n" +
        "        while c { break }\n" +
        "        for i in 0..3 { if i == 1 { break } }\n" +
        "        return 55\n" +
        "    };\n" +
        "}\n" +
        "fn loop_break_value(n: i64) -> i64 {\n" +
        "    var i: i64 = 0\n" +
        "    loop {\n" +
        "        if i >= n { break i * 2 }\n" +
        "        i += 1\n" +
        "    }\n" +
        "}\n" +
        "fn main() {\n" +
        "    assert enum_match_semi(Color.Red) == 1 && enum_match_semi(Color.Blue) == 2\n" +
        "    assert enum_match_dead_stmt(Color.Green) == 20\n" +
        "    assert enum_match_in_if(true, Color.Red) == 3 && enum_match_in_if(false, Color.Red) == 42\n" +
        "    assert enum_match_in_with(Color.Green) == 7\n" +
        "    assert opt_match_semi(Option[i64].Some(19)) == 19 && opt_match_semi(Option[i64].None) == 0\n" +
        "    assert res_match_semi(Result[i64, str].Ok(21)) == 21 && res_match_semi(Result[i64, str].Err(\"e\")) == -1\n" +
        "    assert bool_match_semi(true) == 100 && bool_match_semi(false) == 200\n" +
        "    assert bool_or_match_semi(true) == 250\n" +
        "    assert or_wild_match_semi(9) == 10\n" +
        "    assert tuple_wild_match_semi((3, 4)) == 7\n" +
        "    assert exit_match_arm_semi(1) == 42\n" +
        "    assert exit_if_semi(false) == 42\n" +
        "    assert exit_after_if(true) == 42\n" +
        "    assert exit_else_semi(true) == 1\n" +
        "    assert die_stmt(true) == 77\n" +
        "    assert die_in_match_arm(1) == 88\n" +
        "    assert die_in_if_branch(false) == 89\n" +
        "    assert die_fn_val(true) == 90\n" +
        "    assert die_method(true) == 91\n" +
        "    let ft = Fatal { code: 2 }\n" +
        "    assert die_dyn(true, ft) == 92\n" +
        "    assert let_else_exit(Option[i64].Some(61)) == 61\n" +
        "    assert loop_ret_semi() == 42\n" +
        "    assert loop_count_ret_semi() == 11\n" +
        "    assert loop_nested_breaks(true) == 55\n" +
        "    assert loop_break_value(6) == 12\n" +
        "}\n"
    build_and_check_exit(d, "divergence_exhaustive_positive", div_src, 0)
}

test "fn main() exits 0 while fn main() -> i64 returns exit code (native & wasm32)" {
    let d = work_dir("exit")
    defer { let _ = fs.remove_all(d) }

    // Native (-O0 and --release): fn main() never leaks tail expression values as exit code
    build_and_check_exit(d, "main_bool_tail", "fn ok() -> bool { true }\nfn main() { ok() }\n", 0)
    build_and_check_exit(d, "main_str_tail", "fn main() { \"hello\" }\n", 0)
    build_and_check_exit(d, "main_i64_tail", "fn main() { 42 }\n", 0)
    build_and_check_exit(d, "main_bare_ret", "fn main() { return }\n", 0)
    build_and_check_exit(d, "main_unit_ret", "fn main() { return () }\n", 0)
    build_and_check_exit(d, "main_explicit_unit", "fn ok() -> bool { true }\nfn main() -> () { ok() }\n", 0)

    // Native (-O0 and --release): fn main() -> i64 returns its exit code
    build_and_check_exit(d, "main_i64_ret", "fn main() -> i64 { return 2 }\n", 2)
    build_and_check_exit(d, "main_i64_expr", "fn main() -> i64 { 3 }\n", 3)

    // WASM32 parity via std.wasm_sandbox
    let w_unit_src = fs.path_join(d, "w_unit.grace")
    let w_unit_out = fs.path_join(d, "w_unit.wasm")
    assert fs.write_text(w_unit_src, "fn ok() -> bool { true }\nfn main() { ok() }\n")
    assert run_grace(["build", w_unit_src, "--target", "wasm32", "-o", w_unit_out]) == 0
    var sb1 = WasmSandbox.load(fs.read_bytes(w_unit_out))
    assert(!sb1.trapped(), sb1.last_trap())
    assert sb1.call("main", []) == 0

    let w_i64_src = fs.path_join(d, "w_i64.grace")
    let w_i64_out = fs.path_join(d, "w_i64.wasm")
    assert fs.write_text(w_i64_src, "fn main() -> i64 { return 2 }\n")
    assert run_grace(["build", w_i64_src, "--target", "wasm32", "-o", w_i64_out]) == 0
    var sb2 = WasmSandbox.load(fs.read_bytes(w_i64_out))
    assert(!sb2.trapped(), sb2.last_trap())
    assert sb2.call("main", []) == 2

    let w_throws_src = fs.path_join(d, "w_throws.grace")
    let w_throws_out = fs.path_join(d, "w_throws.wasm")
    assert fs.write_text(w_throws_src, "fn helper() -> i64 { 99 }\nfn step(fail: bool) throws i64 { if fail { throw 7 }; helper() }\npub fn check_ok() -> i64 { var c: i64 = 0; let _: () = step(false) catch e => { c = e }; c }\npub fn check_err() -> i64 { var c: i64 = 0; let _: () = step(true) catch e => { c = e }; c }\n")
    assert run_grace(["build", w_throws_src, "--target", "wasm32", "-o", w_throws_out]) == 0
    var sb3 = WasmSandbox.load(fs.read_bytes(w_throws_out))
    assert(!sb3.trapped(), sb3.last_trap())
    assert sb3.call("check_ok", []) == 0
    assert sb3.call("check_err", []) == 7
}

fn count_substr(hay: str, needle: str) -> i64 {
    let nlen = str.len(needle)
    if nlen == 0 { return 0 }
    var cnt: i64 = 0
    var pos: i64 = 0
    while true {
        let hit = str.find_from(hay, needle, pos)
        if hit < 0 { break }
        cnt += 1
        pos = hit + nlen
    }
    cnt
}

fn expect_unused_warn(dir: str, name: str, src: str, want_count: i64, extra_substr: str) with fs.Write {
    let path = fs.path_join(dir, name + ".grace")
    assert fs.write_text(path, src)
    let rc = run_grace(["check", path])
    let out = sys.last_stderr() + sys.last_stdout()
    assert(rc == 0, name + ": expected check exit 0, got " + str.from_i64(rc) + ":\n" + out)
    let got = count_substr(out, "warning[unused_value]")
    assert(got == want_count, name + ": expected " + str.from_i64(want_count) + " warning[unused_value], got " + str.from_i64(got) + ":\n" + out)
    if str.len(extra_substr) > 0 {
        assert(str.contains(out, extra_substr), name + ": expected `" + extra_substr + "` in:\n" + out)
    }
}

fn expect_no_warn(dir: str, name: str, src: str) with fs.Write {
    let path = fs.path_join(dir, name + ".grace")
    assert fs.write_text(path, src)
    let rc = run_grace(["check", path])
    let out = sys.last_stderr() + sys.last_stdout()
    assert(rc == 0, name + ": expected check exit 0, got " + str.from_i64(rc) + ":\n" + out)
    assert(!str.contains(out, "warning["), name + ": expected 0 warnings, got:\n" + out)
}

test "warning[unused_value]: discarded pure values, tailored hints, suppression, and non-warnings" {
    let d = work_dir("unused_val")
    defer { let _ = fs.remove_all(d) }

    // 1. Omitted return type: fn calculate() { 6 * 7 } warns with `add -> i64` and exits 0 on check & build
    let calc_path = fs.path_join(d, "calc_omit.grace")
    let calc_src = "fn calculate() { 6 * 7 }\nfn main() { calculate() }\n"
    assert fs.write_text(calc_path, calc_src)
    let crc = run_grace(["check", calc_path])
    let cout = sys.last_stderr() + sys.last_stdout()
    assert(crc == 0, "calc_omit check failed:\n" + cout)
    assert(count_substr(cout, "warning[unused_value]") == 1, "calc_omit expected 1 warning:\n" + cout)
    assert(str.contains(cout, "functions without `-> Type` return `()`; add `-> i64` to return this value, or bind with `let _ = ...` to discard it"), "calc_omit hint mismatch:\n" + cout)
    let calc_bin = fs.path_join(d, "calc_omit_bin")
    let brc = run_grace(["build", calc_path, "-o", calc_bin])
    let bout = sys.last_stderr() + sys.last_stdout()
    assert(brc == 0, "calc_omit build failed:\n" + bout)
    assert(count_substr(bout, "warning[unused_value]") == 1, "calc_omit build expected 1 warning:\n" + bout)
    assert(sys.exec_capture([calc_bin]) == 0, "calc_omit binary should exit 0")

    // 2. Explicit `-> ()`: warns with `change the return type to -> i64`
    expect_unused_warn(d, "calc_explicit_unit",
        "fn calculate() -> () { 6 * 7 }\nfn main() { calculate() }\n",
        1,
        "change the return type to `-> i64` to return this value, or bind with `let _ = ...` to discard it"
    )

    // 3. Non-syntax type labels (`fn`, `struct/container`, monomorphized generics, tuples with `fn`) map cleanly to `-> Type`
    let fn_tail_path = fs.path_join(d, "fn_tail_hint.grace")
    assert fs.write_text(fn_tail_path,
        "use std.prelude.{Option}\n" +
        "fn noop() {}\n" +
        "fn f() { noop }\n" +
        "fn g() { [1, 2] }\n" +
        "fn h() { let o = Option[i64].Some(5); o }\n" +
        "fn j() { Option[i64].None }\n" +
        "fn k() { (1, noop) }\n" +
        "fn m() { (noop, 1) }\n" +
        "fn main() { f(); g(); h(); j(); k(); m() }\n"
    )
    let ft_rc = run_grace(["check", fn_tail_path])
    let ft_out = sys.last_stderr() + sys.last_stdout()
    assert(ft_rc == 0, "fn_tail_hint failed:\n" + ft_out)
    assert(count_substr(ft_out, "warning[unused_value]") == 6, "fn_tail_hint expected 6 warnings:\n" + ft_out)
    assert(count_substr(ft_out, "add `-> Type`") == 6, "fn_tail_hint expected 6 add -> Type:\n" + ft_out)
    assert(!str.contains(ft_out, "unused expression value of type"), "fn_tail_hint should use clean message without raw type:\n" + ft_out)
    assert(!str.contains(ft_out, "__mono_") && !str.contains(ft_out, "-> fn`") &&
        !str.contains(ft_out, "-> struct/container`") && !str.contains(ft_out, "-> (i64, fn)") &&
        !str.contains(ft_out, "-> (fn, i64)"), "fn_tail_hint invalid type suggestion:\n" + ft_out)

    // 4. Semicolon-terminated, mid-block, if, match (non-block & block arm without double warn), loops, with, closure `-> ()`
    expect_unused_warn(d, "semi_expr",
        "fn f() { 6 * 7; }\nfn main() { f() }\n",
        1,
        "bind with `let _ = ...` to explicitly discard this value, or remove it"
    )
    expect_unused_warn(d, "mid_block_expr",
        "fn f(x: i64) {\n    x + 1\n    println(x)\n}\nfn main() { f(5) }\n",
        1,
        "bind with `let _ = ...`"
    )
    expect_unused_warn(d, "void_match_nonblock",
        "fn f(x: i64) {\n    match x { 0 => 42, _ => 0 }\n}\nfn main() { f(0) }\n",
        2,
        "bind with `let _ = ...`"
    )
    expect_unused_warn(d, "void_match_block_no_double",
        "fn f(x: i64) {\n    match x { 0 => { 42 }, _ => () }\n}\nfn main() { f(0) }\n",
        1,
        "bind with `let _ = ...`"
    )
    expect_unused_warn(d, "if_no_else_pure",
        "fn f(cond: bool) {\n    if cond { 42 }\n}\nfn main() { f(true) }\n",
        1,
        "bind with `let _ = ...`"
    )
    expect_unused_warn(d, "if_else_void_pure",
        "fn f(cond: bool) {\n    if cond { 42 } else { 99 }\n}\nfn main() { f(true) }\n",
        2,
        "bind with `let _ = ...`"
    )
    expect_unused_warn(d, "closure_explicit_unit_tail",
        "fn main() {\n    let cb = |x: i64| -> () { x * 2 }\n    cb(3)\n}\n",
        1,
        "bind with `let _ = ...`"
    )
    expect_unused_warn(d, "pure_expr_kinds",
        "use std.prelude.{Option}\n" +
        "struct Pt { x: i64 }\n" +
        "fn main() {\n" +
        "    let p = Pt { x: 1 }\n" +
        "    let v = [10, 20]\n" +
        "    let o = Option[i64].Some(5)\n" +
        "    let a = true\n" +
        "    let b = false\n" +
        "    p.x;\n" +
        "    v[0];\n" +
        "    -p.x;\n" +
        "    !a;\n" +
        "    a && b;\n" +
        "    a || b;\n" +
        "    p.x as f64;\n" +
        "    o is .Some(_);\n" +
        "    0..5;\n" +
        "    Pt { x: 2 };\n" +
        "    (1, 2);\n" +
        "    |z: i64| z + 1;\n" +
        "    println(p.x)\n" +
        "}\n",
        12,
        "bind with `let _ = ...`"
    )

    // 5. Suppression via `let _ = ...` produces 0 warnings
    expect_no_warn(d, "suppress_let_wild",
        "fn calculate() { let _ = 6 * 7 }\n" +
        "fn mid(x: i64) { let _ = x + 1; println(x) }\n" +
        "fn main() { calculate(); mid(2) }\n"
    )

    // 6. Non-warnings: (), unit-typed vars, calls, short-circuit with calls, assignments, control flow
    expect_no_warn(d, "non_warnings",
        "use std.prelude.{Option}\n" +
        "fn noop() {}\n" +
        "fn do_work() -> bool { println(1); true }\n" +
        "fn get_i64() -> i64 { 42 }\n" +
        "fn unit_var() {\n" +
        "    let u = noop()\n" +
        "    u\n" +
        "}\n" +
        "fn unit_lit() {\n" +
        "    ();\n" +
        "    ()\n" +
        "}\n" +
        "fn calls_and_short_circuit(cond: bool) {\n" +
        "    var x: i64 = 0\n" +
        "    x = 1\n" +
        "    x += 2\n" +
        "    var v = [1, 2]\n" +
        "    v.push(x)\n" +
        "    get_i64()\n" +
        "    cond && do_work()\n" +
        "    cond || do_work()\n" +
        "    do_work() && cond\n" +
        "    let o = Option[bool].None\n" +
        "    o ?? do_work()\n" +
        "    if cond { return }\n" +
        "    match x {\n" +
        "        0 => noop(),\n" +
        "        _ => (),\n" +
        "    }\n" +
        "}\n" +
        "fn main() {\n" +
        "    unit_var()\n" +
        "    unit_lit()\n" +
        "    calls_and_short_circuit(false)\n" +
        "}\n"
    )

    // 7. `must` types only emit `error[unconsumed_must]`, never a duplicate `warning[unused_value]`
    let must_path = fs.path_join(d, "must_no_dup_warn.grace")
    assert fs.write_text(must_path,
        "must struct Tok { id: i64 }\n" +
        "impl Tok { fn close(take self) {} }\n" +
        "fn bad_tail() { Tok { id: 1 } }\n" +
        "fn bad_stmt() { Tok { id: 2 }; }\n" +
        "fn main() { bad_tail(); bad_stmt() }\n"
    )
    let mrc = run_grace(["check", must_path])
    let mout = sys.last_stderr() + sys.last_stdout()
    assert(mrc != 0, "must_no_dup_warn expected failure")
    assert(str.contains(mout, "error[unconsumed_must]"), "must_no_dup_warn expected unconsumed_must:\n" + mout)
    assert(!str.contains(mout, "warning[unused_value]"), "must_no_dup_warn must not duplicate warning[unused_value]:\n" + mout)

    // 8. Error-cascade suppression: an expression that already produced an error must not also emit warning[unused_value]
    let err_path = fs.path_join(d, "err_no_warn_cascade.grace")
    assert fs.write_text(err_path, "fn bad() { 1 + \"oops\" }\nfn main() { bad() }\n")
    let erc = run_grace(["check", err_path])
    let eout = sys.last_stderr() + sys.last_stdout()
    assert(erc != 0, "err_no_warn_cascade expected failure")
    assert(str.contains(eout, "error["), "err_no_warn_cascade expected error:\n" + eout)
    assert(!str.contains(eout, "warning[unused_value]"), "err_no_warn_cascade must not cascade warning[unused_value]:\n" + eout)

    // 9. Generic function instantiated multiple times emits only 1 warning (no duplicate per monomorphization)
    expect_unused_warn(d, "generic_single_warn",
        "fn calc[T](x: T) {\n" +
        "    6 * 7\n" +
        "}\n" +
        "fn main() {\n" +
        "    calc(1)\n" +
        "    calc(\"hello\")\n" +
        "    calc(true)\n" +
        "}\n",
        1,
        "add `-> i64`"
    )

    // 10. Local imported module in root package IS warned, while third-party `Dep` is NOT warned
    let mod_dir = fs.path_join(d, "local_mod")
    assert fs.mkdir_all(mod_dir)
    assert fs.write_text(fs.path_join(mod_dir, "helper.grace"), "pub fn calc() { 6 * 7 }\n")
    expect_unused_warn(mod_dir, "use_local_mod",
        "use helper\nfn main() { helper.calc() }\n",
        1,
        "helper.grace"
    )
    let dep_root = fs.path_join(d, "pkg_dep_test")
    let dep_dir = fs.path_join(dep_root, "third_party")
    let app_dir = fs.path_join(dep_root, "app")
    assert fs.mkdir_all(fs.path_join(dep_dir, "src")) && fs.mkdir_all(fs.path_join(app_dir, "src"))
    assert fs.write_text(fs.path_join(dep_dir, "package.grace"),
        "Package {\n    name: \"third_party\"\n    version: \"0.1.0\"\n    entry: \"src/lib.grace\"\n}\n")
    assert fs.write_text(fs.path_join(dep_dir, "src/lib.grace"), "pub fn dep_calc() { 6 * 7 }\n")
    assert fs.write_text(fs.path_join(app_dir, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    deps: {\n        \"third_party\": Dep { path: \"../third_party\", caps: [] }\n    }\n}\n")
    let app_main = fs.path_join(app_dir, "src/main.grace")
    assert fs.write_text(app_main, "use third_party\nfn main() { third_party.dep_calc() }\n")
    let drc = run_grace(["check", app_main])
    let dout = sys.last_stderr() + sys.last_stdout()
    assert(drc == 0, "third_party dep check failed:\n" + dout)
    assert(!str.contains(dout, "warning[unused_value]"), "third-party dep must not emit warning[unused_value]:\n" + dout)

    // 11. Parallel checker path (nw > 1): large module + multi-instantiated generic emits warnings cleanly without failing
    var par_sb = StringBuilder.with_capacity(24576)
    par_sb.push_str("fn target() { 6 * 7 }\n")
    par_sb.push_str("fn gtarget[T](x: T) { 2 + 3 }\n")
    var pi: i64 = 0
    while pi < 24 {
        par_sb.push_str("fn pad_")
        par_sb.push_i64(pi)
        par_sb.push_str("(a: i64) -> i64 {\n")
        var pj: i64 = 0
        while pj < 25 {
            par_sb.push_str("    let v_")
            par_sb.push_i64(pj)
            par_sb.push_str(" = a + ")
            par_sb.push_i64(pj)
            par_sb.push_str("\n")
            pj += 1
        }
        par_sb.push_str("    a + v_24\n}\n")
        pi += 1
    }
    par_sb.push_str("fn main() { target(); gtarget(1); gtarget(\"a\"); let _ = pad_0(1) }\n")
    expect_unused_warn(d, "parallel_checker_warn", par_sb.finish(), 2, "add `-> i64`")
}

test "warning[unused_value]: grace lint warning count and repeated check/build cache behavior" {
    let d = work_dir("lint_cache")
    defer { let _ = fs.remove_all(d) }

    let p = fs.path_join(d, "warn_prog.grace")
    assert fs.write_text(p, "fn calculate() { 6 * 7 }\nfn main() { calculate() }\n")

    // grace lint must report the checker warning accurately (not `0 warnings`)
    let lrc = run_grace(["lint", p])
    let lout = sys.last_stderr() + sys.last_stdout()
    assert(lrc == 0, "lint expected exit 0:\n" + lout)
    assert(count_substr(lout, "warning[unused_value]") == 1, "lint expected 1 warning[unused_value]:\n" + lout)
    assert(str.contains(lout, "(0 errors, 1 warnings)"), "lint expected `(0 errors, 1 warnings)` in:\n" + lout)

    // grace lint on a generic empty function called 3 times must report 1 deduplicated warning (not 3)
    let gen_empty = fs.path_join(d, "generic_empty.grace")
    assert fs.write_text(gen_empty,
        "fn empty[T](x: T) {}\n" +
        "fn main() { empty(1); empty(\"a\"); empty(true) }\n"
    )
    let glrc = run_grace(["lint", gen_empty])
    let glout = sys.last_stderr() + sys.last_stdout()
    assert(glrc == 0, "lint generic empty expected exit 0:\n" + glout)
    assert(count_substr(glout, "warning[empty_fn_body]") == 1, "lint generic empty expected 1 warning[empty_fn_body]:\n" + glout)
    assert(str.contains(glout, "(0 errors, 1 warnings)"), "lint generic empty expected `(0 errors, 1 warnings)` in:\n" + glout)

    // Repeated `grace check` must re-emit the warning (never hidden by check cache)
    let c1 = run_grace(["check", p])
    let o1 = sys.last_stderr() + sys.last_stdout()
    assert(c1 == 0 && count_substr(o1, "warning[unused_value]") == 1, "first check failed:\n" + o1)
    let c2 = run_grace(["check", p])
    let o2 = sys.last_stderr() + sys.last_stdout()
    assert(c2 == 0 && count_substr(o2, "warning[unused_value]") == 1, "second check hid warning via cache:\n" + o2)

    // Repeated `grace build` must re-emit the warning (never hidden by native cache)
    let out_bin = fs.path_join(d, "warn_prog_bin")
    let b1 = run_grace(["build", p, "-o", out_bin])
    let bo1 = sys.last_stderr() + sys.last_stdout()
    assert(b1 == 0 && count_substr(bo1, "warning[unused_value]") == 1, "first build failed:\n" + bo1)
    let b2 = run_grace(["build", p, "-o", out_bin])
    let bo2 = sys.last_stderr() + sys.last_stdout()
    assert(b2 == 0 && count_substr(bo2, "warning[unused_value]") == 1, "second build hid warning via cache:\n" + bo2)
}
