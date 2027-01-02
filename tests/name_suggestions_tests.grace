// tests/name_suggestions_tests.grace — "did you mean" suggestions for
// unresolved names: undefined identifiers/functions, unknown methods, enum
// variants, module items and `use` imports.
//
// Rules under test:
//   - suggestions come only from names actually in scope (locals, module
//     declarations, `use` aliases/imports/globs, ambient prelude names, impl
//     methods, enum variants, public items of a foreign module)
//   - private items of another module are never suggested
//   - adjacent transpositions count as one edit (`nrom` -> `norm`)
//   - ties prefer the candidate sharing the longest prefix (`printl` -> `println`)
//   - no close candidate, or a name shorter than 3 bytes, keeps the generic help

use std.fs
use std.str
use std.sys

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

struct ProbeResult {
    code: i64,
    out: str,
    err: str,
}

fn check_src(gbin: str, dir: str, name: str, src: str) -> ProbeResult with fs.Read + fs.Write {
    let f = fs.path_join(dir, name)
    let _ = fs.write_text(f, src)
    var argv = StrVec.new()
    argv.push(gbin)
    argv.push("check")
    argv.push(f)
    let rc = sys.exec_capture(argv)
    ProbeResult { code: rc, out: sys.last_stdout(), err: sys.last_stderr() }
}

test "did you mean suggestions cover unresolved identifiers, functions, methods and variants" {
    let dir = fs.path_join(sys.temp_dir(), "grace_suggest_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()

    // 1. Local typo -> nearest local in scope.
    let r_local = check_src(gbin, dir, "local.grace",
        "fn main() -> i64 {\n    let count = 1\n    let total = 2\n    count + tota\n}\n")
    assert r_local.code == 1, r_local.err
    assert r_local.err.contains("error[undefined_name]: undefined identifier `tota`"), r_local.err
    assert r_local.err.contains("= help: did you mean `total`?"), r_local.err
    assert !r_local.err.contains("`count`?"), r_local.err

    // 2. Module-level function typo -> declared fn; ambient prelude fn wins ties by prefix.
    let r_fn = check_src(gbin, dir, "fn.grace",
        "fn helper_name() -> i64 { 1 }\n\nfn main() -> i64 {\n    helper_nam()\n}\n")
    assert r_fn.code == 1, r_fn.err
    assert r_fn.err.contains("error[undefined_function]: undefined function `helper_nam`"), r_fn.err
    assert r_fn.err.contains("= help: did you mean `helper_name`?"), r_fn.err

    let r_builtin = check_src(gbin, dir, "builtin.grace",
        "fn main() -> i64 {\n    printl(\"hi\")\n    0\n}\n")
    assert r_builtin.code == 1, r_builtin.err
    assert r_builtin.err.contains("error[undefined_function]: undefined function `printl`"), r_builtin.err
    assert r_builtin.err.contains("= help: did you mean `println`?"), r_builtin.err

    // 3. Method typo -> impl methods of the receiver type (transposition = 1 edit).
    let r_method = check_src(gbin, dir, "method.grace",
        "struct Point {\n    pub x: i64,\n    pub y: i64,\n}\n\n" +
        "impl Point {\n    pub fn norm(self) -> i64 { self.x + self.y }\n}\n\n" +
        "fn main() -> i64 {\n    let p = Point { x: 1, y: 2 }\n    p.nrom()\n}\n")
    assert r_method.code == 1, r_method.err
    assert r_method.err.contains("error[undefined_method]: `Point` has no method `nrom`"), r_method.err
    assert r_method.err.contains("= help: did you mean `norm`?"), r_method.err

    // 4. Enum variant typo -> variants of the enum.
    let r_variant = check_src(gbin, dir, "variant.grace",
        "enum Color { Red, Green, Blue }\n\nfn main() -> i64 {\n    let c = Color.Grene\n    0\n}\n")
    assert r_variant.code == 1, r_variant.err
    assert r_variant.err.contains("error[unknown_variant]: enum `Color` has no variant `Grene`"), r_variant.err
    assert r_variant.err.contains("= help: did you mean `Green`?"), r_variant.err
}

test "did you mean suggestions honor use-imports, glob imports and module visibility" {
    let dir = fs.path_join(sys.temp_dir(), "grace_suggest_scope_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    assert fs.write_text(fs.path_join(dir, "helpers.grace"),
        "pub fn public_helper() -> i64 { 1 }\n\nfn hidden_helper() -> i64 { 2 }\n")

    // 1. Module-qualified access: std module item typo -> public item suggestion.
    let r_mod = check_src(gbin, dir, "mod_item.grace",
        "use std.fs\n\nfn main() -> i64 {\n    let s = fs.read_txt(\"x\")\n    str.len(s)\n}\n")
    assert r_mod.code == 1, r_mod.err
    assert r_mod.err.contains("error[unknown_module_item]: module `std.fs` has no item `read_txt`"), r_mod.err
    assert r_mod.err.contains("= help: did you mean `read_text`?"), r_mod.err

    // 2. `use std.fs.{read_txt}` (parser import binding) suggests the real item.
    let r_use = check_src(gbin, dir, "use_item.grace",
        "use std.fs.{read_txt}\n\nfn main() -> i64 { 0 }\n")
    assert r_use.code == 1, r_use.err
    assert r_use.err.contains("error[unknown_module_item]: module `std.fs` has no item `read_txt`"), r_use.err
    assert r_use.err.contains("= help: did you mean `read_text`?"), r_use.err

    // 3. Module alias typo -> the alias; aliased symbol typo -> the local alias name.
    let r_alias = check_src(gbin, dir, "alias.grace",
        "use helpers as hlp\n\nfn main() -> i64 {\n    hlpx.public_helper()\n}\n")
    assert r_alias.code == 1, r_alias.err
    assert r_alias.err.contains("error[undefined_name]: undefined identifier `hlpx`"), r_alias.err
    assert r_alias.err.contains("= help: did you mean `hlp`?"), r_alias.err

    let r_sym_alias = check_src(gbin, dir, "sym_alias.grace",
        "use std.fs.{read_text as rd}\n\nfn main() -> i64 {\n    let x = rde(\"f\")\n    str.len(x)\n}\n")
    assert r_sym_alias.code == 1, r_sym_alias.err
    assert r_sym_alias.err.contains("error[undefined_function]: undefined function `rde`"), r_sym_alias.err
    assert r_sym_alias.err.contains("= help: did you mean `rd`?"), r_sym_alias.err

    // 4. Glob imports bring the target module's public items into scope.
    let r_glob = check_src(gbin, dir, "glob.grace",
        "use std.fs.*\n\nfn main() -> i64 {\n    let x = read_txt(\"f\")\n    str.len(x)\n}\n")
    assert r_glob.code == 1, r_glob.err
    assert r_glob.err.contains("error[undefined_function]: undefined function `read_txt`"), r_glob.err
    assert r_glob.err.contains("= help: did you mean `read_text`?"), r_glob.err

    // 5. Public member of a local module is suggested; a private one is not.
    let r_pub = check_src(gbin, dir, "pub_member.grace",
        "use helpers\n\nfn main() -> i64 {\n    helpers.public_helpr()\n}\n")
    assert r_pub.code == 1, r_pub.err
    assert r_pub.err.contains("error[unknown_module_item]: module `helpers` has no item `public_helpr`"), r_pub.err
    assert r_pub.err.contains("= help: did you mean `public_helper`?"), r_pub.err

    let r_priv = check_src(gbin, dir, "priv_member.grace",
        "use helpers\n\nfn main() -> i64 {\n    helpers.hidden_helpr()\n}\n")
    assert r_priv.code == 1, r_priv.err
    assert r_priv.err.contains("error[unknown_module_item]: module `helpers` has no item `hidden_helpr`"), r_priv.err
    assert !r_priv.err.contains("did you mean"), r_priv.err
    assert !r_priv.err.contains("hidden_helper"), r_priv.err
}

test "did you mean stays silent when nothing is close" {
    let dir = fs.path_join(sys.temp_dir(), "grace_suggest_none_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()

    // Far-away name keeps the generic help unchanged.
    let r_far = check_src(gbin, dir, "far.grace",
        "fn main() -> i64 {\n    let x = zzzzzqqqq\n    0\n}\n")
    assert r_far.code == 1, r_far.err
    assert r_far.err.contains("error[undefined_name]: undefined identifier `zzzzzqqqq`"), r_far.err
    assert r_far.err.contains("= help: declare it locally or import it with `use`"), r_far.err
    assert !r_far.err.contains("did you mean"), r_far.err

    // Names shorter than 3 bytes get no suggestion even when a close name exists.
    let r_short = check_src(gbin, dir, "short.grace",
        "fn main() -> i64 {\n    let ab = 1\n    ab + zz\n}\n")
    assert r_short.code == 1, r_short.err
    assert r_short.err.contains("error[undefined_name]: undefined identifier `zz`"), r_short.err
    assert !r_short.err.contains("did you mean"), r_short.err
}

test "did you mean never leaks private cross-module fields or methods" {
    let dir = fs.path_join(sys.temp_dir(), "grace_suggest_priv_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    assert fs.write_text(fs.path_join(dir, "other.grace"),
        "pub struct Secret {\n" +
        "    secret_token: str,\n" +
        "    pub public_id: i64,\n" +
        "}\n\n" +
        "impl Secret {\n" +
        "    pub fn make() -> Secret {\n" +
        "        Secret { secret_token: \"k\", public_id: 1 }\n" +
        "    }\n" +
        "    pub fn verify_token(self) -> bool {\n" +
        "        self.public_id > 0\n" +
        "    }\n" +
        "    fn private_helper(self) -> i64 {\n" +
        "        self.public_id\n" +
        "    }\n" +
        "}\n")

    // Private cross-module struct field is never suggested in struct literal or method call.
    let r_lit_priv = check_src(gbin, dir, "lit_priv.grace",
        "use other\n\nfn main() -> i64 {\n    let s = other.Secret { secret_toke: \"x\", public_id: 1 }\n    0\n}\n")
    assert r_lit_priv.code == 1, r_lit_priv.err
    assert r_lit_priv.err.contains("error[unknown_field]: struct `Secret` has no field `secret_toke`"), r_lit_priv.err
    assert !r_lit_priv.err.contains("did you mean"), r_lit_priv.err

    // Public cross-module struct field IS suggested in struct literal.
    let r_lit_pub = check_src(gbin, dir, "lit_pub.grace",
        "use other\n\nfn main() -> i64 {\n    let s = other.Secret { public_i: 1 }\n    0\n}\n")
    assert r_lit_pub.code == 1, r_lit_pub.err
    assert r_lit_pub.err.contains("error[unknown_field]: struct `Secret` has no field `public_i`"), r_lit_pub.err
    assert r_lit_pub.err.contains("= help: did you mean `public_id`?"), r_lit_pub.err
    assert !r_lit_pub.err.contains("did you mean `secret_token`"), r_lit_pub.err

    // Method call on foreign struct never suggests private field or private helper method.
    let r_m_priv = check_src(gbin, dir, "m_priv.grace",
        "use other\n\nfn main() -> i64 {\n    let s = other.Secret.make()\n    s.secret_toke()\n    0\n}\n")
    assert r_m_priv.code == 1, r_m_priv.err
    assert r_m_priv.err.contains("error[undefined_method]: `Secret` has no method `secret_toke`"), r_m_priv.err
    assert !r_m_priv.err.contains("did you mean"), r_m_priv.err
    assert !r_m_priv.err.contains("secret_token"), r_m_priv.err

    let r_m_helper = check_src(gbin, dir, "m_helper.grace",
        "use other\n\nfn main() -> i64 {\n    let s = other.Secret.make()\n    s.private_helpr()\n    0\n}\n")
    assert r_m_helper.code == 1, r_m_helper.err
    assert r_m_helper.err.contains("error[undefined_method]: `Secret` has no method `private_helpr`"), r_m_helper.err
    assert !r_m_helper.err.contains("did you mean"), r_m_helper.err
    assert !r_m_helper.err.contains("private_helper"), r_m_helper.err

    let r_m_pub = check_src(gbin, dir, "m_pub.grace",
        "use other\n\nfn main() -> i64 {\n    let s = other.Secret.make()\n    let _ = s.verify_toke()\n    0\n}\n")
    assert r_m_pub.code == 1, r_m_pub.err
    assert r_m_pub.err.contains("error[undefined_method]: `Secret` has no method `verify_toke`"), r_m_pub.err
    assert r_m_pub.err.contains("= help: did you mean `verify_token`?"), r_m_pub.err

    // std.cli.Cli.slab is private and must never be suggested on method call or struct literal.
    let r_cli_m = check_src(gbin, dir, "cli_m.grace",
        "use std.cli\n\nfn main() -> i64 {\n    let c = cli.Cli.new(\"app\", \"1.0\", \"desc\")\n    c.slb()\n    0\n}\n")
    assert r_cli_m.code == 1, r_cli_m.err
    assert r_cli_m.err.contains("error[undefined_method]: `Cli` has no method `slb`"), r_cli_m.err
    assert !r_cli_m.err.contains("did you mean"), r_cli_m.err
    assert !r_cli_m.err.contains("slab"), r_cli_m.err

    let r_cli_f = check_src(gbin, dir, "cli_f.grace",
        "use std.cli\n\nfn main() -> i64 {\n    let c = cli.Cli { slb: Bytes.new() }\n    0\n}\n")
    assert r_cli_f.code == 1, r_cli_f.err
    assert r_cli_f.err.contains("error[unknown_field]: struct `Cli` has no field `slb`"), r_cli_f.err
    assert !r_cli_f.err.contains("did you mean"), r_cli_f.err
    assert !r_cli_f.err.contains("did you mean `slab`"), r_cli_f.err
}

test "did you mean never suggests internal double-underscore symbols" {
    let dir = fs.path_join(sys.temp_dir(), "grace_suggest_internal_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()

    // __drop on std.cli.Cli and on a local RAII struct is never suggested.
    let r_cli_drop = check_src(gbin, dir, "cli_m_internal.grace",
        "use std.cli\n\nfn main() -> i64 {\n    let c = cli.Cli.new(\"app\", \"1.0\", \"desc\")\n    c._drop()\n    0\n}\n")
    assert r_cli_drop.code == 1, r_cli_drop.err
    assert r_cli_drop.err.contains("error[undefined_method]: `Cli` has no method `_drop`"), r_cli_drop.err
    assert !r_cli_drop.err.contains("did you mean"), r_cli_drop.err
    assert !r_cli_drop.err.contains("__drop"), r_cli_drop.err

    let r_local_drop = check_src(gbin, dir, "local_m_internal.grace",
        "struct Res { pub v: i64 }\n\n" +
        "impl Res {\n    pub fn __drop(mut self) {}\n}\n\n" +
        "fn main() -> i64 {\n    var r = Res { v: 1 }\n    r.__drp()\n    0\n}\n")
    assert r_local_drop.code == 1, r_local_drop.err
    assert r_local_drop.err.contains("error[undefined_method]: `Res` has no method `__drp`"), r_local_drop.err
    assert !r_local_drop.err.contains("did you mean"), r_local_drop.err
    assert !r_local_drop.err.contains("__drop"), r_local_drop.err

    // __item synthesized by tuple-destructuring `for` is never suggested.
    let r_item = check_src(gbin, dir, "for_loop_internal.grace",
        "fn main() -> i64 {\n" +
        "    let pairs = [(1, 2)]\n" +
        "    for (a, b) in pairs {\n" +
        "        let _ = _item + a + b\n" +
        "    }\n" +
        "    0\n" +
        "}\n")
    assert r_item.code == 1, r_item.err
    assert r_item.err.contains("error[undefined_name]: undefined identifier `_item`"), r_item.err
    assert !r_item.err.contains("did you mean"), r_item.err
    assert !r_item.err.contains("__item"), r_item.err

    // __catch_err synthesized by `catch { ... }` match arms is never suggested.
    let r_catch = check_src(gbin, dir, "catch_internal.grace",
        "fn fallible() -> i64 throws i64 { throw 1 }\n\n" +
        "fn main() -> i64 {\n" +
        "    let x = fallible() catch {\n" +
        "        _ => catch_err\n" +
        "    }\n" +
        "    x\n" +
        "}\n")
    assert r_catch.code == 1, r_catch.err
    assert r_catch.err.contains("error[undefined_name]: undefined identifier `catch_err`"), r_catch.err
    assert !r_catch.err.contains("did you mean"), r_catch.err
    assert !r_catch.err.contains("__catch_err"), r_catch.err
}

test "did you mean preserves SYMF_MOD_OWNED_RT import hints" {
    let dir = fs.path_join(sys.temp_dir(), "grace_suggest_rt_hint_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()

    // Even when a close local exists, SYMF_MOD_OWNED_RT keeps its std.* import hint.
    let r_json = check_src(gbin, dir, "rt_json.grace",
        "fn main() -> i64 {\n    let JsonDo = 1\n    let _ = JsonDoc.parse(\"{}\")\n    JsonDo\n}\n")
    assert r_json.code == 1, r_json.err
    assert r_json.err.contains("error[undefined_name]: undefined identifier `JsonDoc`"), r_json.err
    assert r_json.err.contains("= help: import it from its `std.*` module with `use`"), r_json.err
    assert !r_json.err.contains("did you mean"), r_json.err

    let r_map = check_src(gbin, dir, "rt_map.grace",
        "fn main() -> i64 {\n    let HashMa = 1\n    let _ = HashMap.new()\n    HashMa\n}\n")
    assert r_map.code == 1, r_map.err
    assert r_map.err.contains("error[undefined_name]: undefined identifier `HashMap`"), r_map.err
    assert r_map.err.contains("= help: import it from its `std.*` module with `use`"), r_map.err
    assert !r_map.err.contains("did you mean"), r_map.err
}

test "did you mean separates variants, methods, fields, types and callables" {
    let dir = fs.path_join(sys.temp_dir(), "grace_suggest_cats_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    assert fs.write_text(fs.path_join(dir, "mod_types.grace"),
        "pub fn make_widget() -> i64 { 1 }\n\n" +
        "pub struct Widget {\n    pub id: i64,\n}\n\n" +
        "struct HiddenWidget {\n    id: i64,\n}\n")

    // 1. unknown_variant must NOT suggest impl methods (both unit and call syntax).
    let r_var_unit = check_src(gbin, dir, "var_not_method.grace",
        "enum Mode { Fast, Slow }\n\n" +
        "impl Mode {\n    pub fn describe(self) -> i64 { 1 }\n}\n\n" +
        "fn main() -> i64 {\n    let m = Mode.describ\n    0\n}\n")
    assert r_var_unit.code == 1, r_var_unit.err
    assert r_var_unit.err.contains("error[unknown_variant]: enum `Mode` has no variant `describ`"), r_var_unit.err
    assert !r_var_unit.err.contains("did you mean"), r_var_unit.err
    assert !r_var_unit.err.contains("describe"), r_var_unit.err

    let r_var_call = check_src(gbin, dir, "var_call_not_method.grace",
        "enum Mode { Fast(i64), Slow }\n\n" +
        "impl Mode {\n    pub fn describe(self) -> i64 { 1 }\n}\n\n" +
        "fn main() -> i64 {\n    let m = Mode.describ(1)\n    0\n}\n")
    assert r_var_call.code == 1, r_var_call.err
    assert r_var_call.err.contains("error[unknown_variant]: enum `Mode` has no variant `describ`"), r_var_call.err
    assert !r_var_call.err.contains("did you mean"), r_var_call.err
    assert !r_var_call.err.contains("describe"), r_var_call.err

    // 2. undefined_method must NOT suggest plain (non-callable) fields.
    let r_m_not_field = check_src(gbin, dir, "method_not_field.grace",
        "struct Boxed {\n    pub counter: i64,\n}\n\n" +
        "impl Boxed {\n    pub fn reset(mut self) { self.counter = 0 }\n}\n\n" +
        "fn main() -> i64 {\n    var b = Boxed { counter: 1 }\n    b.countr()\n    0\n}\n")
    assert r_m_not_field.code == 1, r_m_not_field.err
    assert r_m_not_field.err.contains("error[undefined_method]: `Boxed` has no method `countr`"), r_m_not_field.err
    assert !r_m_not_field.err.contains("did you mean"), r_m_not_field.err
    assert !r_m_not_field.err.contains("`counter`?"), r_m_not_field.err

    // 3. unknown_field must NOT suggest impl methods.
    let r_f_not_method = check_src(gbin, dir, "field_not_method.grace",
        "struct Boxed {\n    pub counter: i64,\n}\n\n" +
        "impl Boxed {\n    pub fn reset_all(mut self) { self.counter = 0 }\n}\n\n" +
        "fn main() -> i64 {\n    let b = Boxed { reset_al: 1 }\n    0\n}\n")
    assert r_f_not_method.code == 1, r_f_not_method.err
    assert r_f_not_method.err.contains("error[unknown_field]: struct `Boxed` has no field `reset_al`"), r_f_not_method.err
    assert !r_f_not_method.err.contains("did you mean"), r_f_not_method.err
    assert !r_f_not_method.err.contains("reset_all"), r_f_not_method.err

    // 4. check_type_node must suggest ONLY public types, never functions or private types.
    let r_ty_fn = check_src(gbin, dir, "type_not_fn.grace",
        "use mod_types\n\nfn take_it(x: mod_types.make_widge) -> i64 { 0 }\n\nfn main() -> i64 { 0 }\n")
    assert r_ty_fn.code == 1, r_ty_fn.err
    assert r_ty_fn.err.contains("error[unknown_module_item]: module `mod_types` has no type `make_widge`"), r_ty_fn.err
    assert !r_ty_fn.err.contains("did you mean"), r_ty_fn.err
    assert !r_ty_fn.err.contains("make_widget"), r_ty_fn.err

    let r_ty_priv = check_src(gbin, dir, "type_not_priv.grace",
        "use mod_types\n\nfn take_it(x: mod_types.HiddenWidge) -> i64 { 0 }\n\nfn main() -> i64 { 0 }\n")
    assert r_ty_priv.code == 1, r_ty_priv.err
    assert r_ty_priv.err.contains("error[unknown_module_item]: module `mod_types` has no type `HiddenWidge`"), r_ty_priv.err
    assert !r_ty_priv.err.contains("did you mean"), r_ty_priv.err
    assert !r_ty_priv.err.contains("HiddenWidget"), r_ty_priv.err

    let r_ty_pub = check_src(gbin, dir, "type_pub.grace",
        "use mod_types\n\nfn take_it(x: mod_types.Widge) -> i64 { 0 }\n\nfn main() -> i64 { 0 }\n")
    assert r_ty_pub.code == 1, r_ty_pub.err
    assert r_ty_pub.err.contains("error[unknown_module_item]: module `mod_types` has no type `Widge`"), r_ty_pub.err
    assert r_ty_pub.err.contains("= help: did you mean `Widget`?"), r_ty_pub.err

    // 5. undefined_function restricts to callables (skips non-callable scalar locals).
    let r_fn_scalar = check_src(gbin, dir, "fn_vs_scalar.grace",
        "fn compute(x: i64) -> i64 { x }\n\n" +
        "fn main() -> i64 {\n    let compu = 42\n    comput(compu)\n}\n")
    assert r_fn_scalar.code == 1, r_fn_scalar.err
    assert r_fn_scalar.err.contains("error[undefined_function]: undefined function `comput`"), r_fn_scalar.err
    assert r_fn_scalar.err.contains("= help: did you mean `compute`?"), r_fn_scalar.err
    assert !r_fn_scalar.err.contains("`compu`?"), r_fn_scalar.err

    let r_fn_only_scalar = check_src(gbin, dir, "fn_only_scalar.grace",
        "fn main() -> i64 {\n    let total = 42\n    tota(total)\n}\n")
    assert r_fn_only_scalar.code == 1, r_fn_only_scalar.err
    assert r_fn_only_scalar.err.contains("error[undefined_function]: undefined function `tota`"), r_fn_only_scalar.err
    assert !r_fn_only_scalar.err.contains("did you mean"), r_fn_only_scalar.err
    assert !r_fn_only_scalar.err.contains("`total`?"), r_fn_only_scalar.err

    let r_fn_closure = check_src(gbin, dir, "fn_closure.grace",
        "fn main() -> i64 {\n    let apply = |x: i64| x + 1\n    aply(1)\n}\n")
    assert r_fn_closure.code == 1, r_fn_closure.err
    assert r_fn_closure.err.contains("error[undefined_function]: undefined function `aply`"), r_fn_closure.err
    assert r_fn_closure.err.contains("= help: did you mean `apply`?"), r_fn_closure.err
}

test "did you mean skips broken use imports and bounds long identifiers" {
    let dir = fs.path_join(sys.temp_dir(), "grace_suggest_bound_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    assert fs.write_text(fs.path_join(dir, "helpers.grace"),
        "pub fn public_helper() -> i64 { 1 }\n\nfn hidden_helper() -> i64 { 2 }\n")

    // Unresolved module or missing/private `use` symbol is never suggested.
    let r_bad_mod = check_src(gbin, dir, "bad_mod_use.grace",
        "use nonexistent_mod.{ghost_helper}\n\nfn main() -> i64 {\n    ghost_helpr()\n}\n")
    assert r_bad_mod.code == 1, r_bad_mod.err
    assert r_bad_mod.err.contains("error[undefined_function]: undefined function `ghost_helpr`"), r_bad_mod.err
    assert !r_bad_mod.err.contains("did you mean `ghost_helper`"), r_bad_mod.err

    let r_bad_sym = check_src(gbin, dir, "bad_sym_use.grace",
        "use std.fs.{bogus_symbol}\n\nfn main() -> i64 {\n    bogus_symbl()\n}\n")
    assert r_bad_sym.code == 1, r_bad_sym.err
    assert r_bad_sym.err.contains("error[undefined_function]: undefined function `bogus_symbl`"), r_bad_sym.err
    assert !r_bad_sym.err.contains("did you mean `bogus_symbol`"), r_bad_sym.err

    let r_priv_sym = check_src(gbin, dir, "priv_sym_use.grace",
        "use helpers.{hidden_helper}\n\nfn main() -> i64 {\n    hidden_helpr()\n}\n")
    assert r_priv_sym.code == 1, r_priv_sym.err
    assert r_priv_sym.err.contains("error[undefined_function]: undefined function `hidden_helpr`"), r_priv_sym.err
    assert !r_priv_sym.err.contains("did you mean `hidden_helper`"), r_priv_sym.err

    // 500-char unresolved identifier finishes instantly without hanging or suggesting.
    var sb = StringBuilder.with_capacity(512)
    var i: i64 = 0
    while i < 499 {
        sb.push_byte(97)
        i += 1
    }
    let prefix = sb.finish()
    let long_decl = prefix + "x"
    let long_typo = prefix + "y"
    let r_long = check_src(gbin, dir, "long_ident.grace",
        "fn main() -> i64 {\n    let " + long_decl + " = 1\n    " + long_typo + "\n}\n")
    assert r_long.code == 1, r_long.err
    assert r_long.err.contains("error[undefined_name]: undefined identifier `" + long_typo + "`"), r_long.err
    assert r_long.err.contains("= help: declare it locally or import it with `use`"), r_long.err
    assert !r_long.err.contains("did you mean"), r_long.err
}
