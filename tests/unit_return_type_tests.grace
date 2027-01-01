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
    expect_type_mismatch(d, "closure_unit_ret", "fn main() { let f = |x: i64| -> () { return x }; f(1) }\n", "expected `()`, found `i64`")
    expect_type_mismatch(d, "closure_unit_expr", "fn main() { let f = |x: i64| -> () x; f(1) }\n", "expected `()`, found `i64`")

    // Help hint must not suggest invalid `-> fn` when returning a fn value from a void function
    let fn_hint_path = fs.path_join(d, "ret_fn_help.grace")
    assert fs.write_text(fn_hint_path, "fn noop() {}\nfn f() { return noop }\nfn main() {}\n")
    let fn_hint_rc = run_grace(["check", fn_hint_path])
    let fn_hint_out = sys.last_stderr() + sys.last_stdout()
    assert(fn_hint_rc != 0, "ret_fn_help: expected failure")
    assert(str.contains(fn_hint_out, "error[type_mismatch]"), "ret_fn_help: expected error[type_mismatch]")
    assert(str.contains(fn_hint_out, "add `-> Type`"), "ret_fn_help: expected `add -> Type` in:\n" + fn_hint_out)
    assert(!str.contains(fn_hint_out, "-> fn`"), "ret_fn_help: must not suggest invalid `-> fn` in:\n" + fn_hint_out)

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
