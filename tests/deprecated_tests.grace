// tests/deprecated_tests.grace — `@deprecated` attribute parsing and checker diagnostics
// (docs/api-stability.md §3, GRACE.md §3.2).
//
// - `@deprecated` / `@deprecated("reason")` on fn, struct, enum, trait, const and methods
// - `warning[deprecated]: <name> is deprecated` at exact use-site file:line (incl. cross-module)
// - `grace lint` reuses checker diagnostics; warnings never block check/build/run
// - invalid placement or format fails closed with `error[deprecated_attr]` and a help hint

use std.fs
use std.str
use std.sys

fn grace_bin() -> str {
    let b = sys.env("GRACE_TEST_BIN")
    if str.len(b) > 0 { b } else { "./build/grace" }
}

fn work_dir(name: str) -> str with fs.Write {
    let d = fs.path_join(sys.temp_dir(), "grace_deprecated_" + name + "_" + str.from_i64(sys.pid()))
    assert fs.mkdir_all(d)
    d
}

fn run_grace(args: StrVec) -> i64 {
    var argv = StrVec.new()
    argv.push(grace_bin())
    for a in args { argv.push(a) }
    sys.exec_capture(argv)
}

fn count_substr(haystack: str, needle: str) -> i64 {
    var cnt: i64 = 0
    var pos: i64 = 0
    let nlen = str.len(needle)
    while nlen > 0 {
        let hit = str.find_from(haystack, needle, pos)
        if hit < 0 { break }
        cnt += 1
        pos = hit + nlen
    }
    cnt
}

fn expect_deprecated(dir: str, name: str, src: str, want_count: i64, extra_substr: str) with fs.Write {
    let path = fs.path_join(dir, name + ".grace")
    assert fs.write_text(path, src)
    let rc = run_grace(["check", path])
    let out = sys.last_stderr() + sys.last_stdout()
    assert(rc == 0, name + ": expected check exit 0, got " + str.from_i64(rc) + ":\n" + out)
    let got = count_substr(out, "warning[deprecated]")
    assert(got == want_count, name + ": expected " + str.from_i64(want_count) + " warning[deprecated], got " + str.from_i64(got) + ":\n" + out)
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

fn expect_attr_error(dir: str, name: str, src: str, want_line: i64, extra_substr: str) with fs.Write {
    let path = fs.path_join(dir, name + ".grace")
    assert fs.write_text(path, src)
    let rc = run_grace(["check", path])
    let out = sys.last_stderr() + sys.last_stdout()
    assert(rc != 0, name + ": expected fail-closed check, got exit 0:\n" + out)
    assert(str.contains(out, "error[deprecated_attr]"), name + ": expected error[deprecated_attr], got:\n" + out)
    let loc = path + ":" + str.from_i64(want_line)
    assert(str.contains(out, loc), name + ": expected diagnostic at " + loc + ":\n" + out)
    assert(str.contains(out, "= help:"), name + ": expected correction hint in:\n" + out)
    if str.len(extra_substr) > 0 {
        assert(str.contains(out, extra_substr), name + ": expected `" + extra_substr + "` in:\n" + out)
    }
}

test "@deprecated: no-arg and reason attributes on fn, type, const, method, enum and trait" {
    let d = work_dir("forms")
    defer { let _ = fs.remove_all(d) }

    // No reason -> default help; reason with escapes -> rendered verbatim in `= help:`
    expect_deprecated(d, "fn_and_const",
        "@deprecated\n" +
        "fn old_fn() -> i64 { 1 }\n" +
        "@deprecated(\"use \\`new_const\\` instead\\n\")\n" +
        "const OLD_CONST: i64 = 7\n" +
        "fn main() {\n" +
        "    let a = old_fn()\n" +
        "    let b = OLD_CONST\n" +
        "    println(a + b)\n" +
        "}\n",
        2,
        "old_fn is deprecated")
    let p = fs.path_join(d, "fn_and_const.grace")
    let out = sys.last_stderr() + sys.last_stdout()
    assert(str.contains(out, "= help: replace this use of deprecated `old_fn`"), "missing default help:\n" + out)
    assert(str.contains(out, "= help: use `new_const` instead\n"), "escaped reason not decoded:\n" + out)

    // `pub` declarations, struct/enum/trait types and impl methods
    expect_deprecated(d, "types_and_methods",
        "@deprecated(\"use NewType\")\n" +
        "pub struct OldType { pub x: i64 }\n" +
        "@deprecated(\"use NewEnum\")\n" +
        "pub enum OldEnum { A, B(i64) }\n" +
        "@deprecated(\"use NewTrait\")\n" +
        "pub trait OldTrait { fn ping(self) -> i64 }\n" +
        "pub struct Holder { x: i64 }\n" +
        "impl Holder {\n" +
        "    @deprecated(\"use fresh\")\n" +
        "    pub fn stale(self) -> i64 { self.x }\n" +
        "}\n" +
        "impl OldTrait for Holder { fn ping(self) -> i64 { self.x } }\n" +
        "fn use_dyn(t: ref dyn OldTrait, e: OldEnum) -> i64 {\n" +
        "    let ev = match e { .A => 0, .B(n) => n }\n" +
        "    t.ping() + ev\n" +
        "}\n" +
        "fn main() {\n" +
        "    let s: OldType = OldType { x: 1 }\n" +
        "    let h = Holder { x: s.x }\n" +
        "    println(h.stale() + h.ping())\n" +
        "    let _ = use_dyn(&h, OldEnum.A)\n" +
        "}\n",
        7,
        "stale is deprecated")
    let tout = sys.last_stderr() + sys.last_stdout()
    assert(str.contains(tout, "OldType is deprecated"), "missing OldType warning:\n" + tout)
    assert(str.contains(tout, "OldEnum is deprecated"), "missing OldEnum warning:\n" + tout)
    assert(str.contains(tout, "OldTrait is deprecated"), "missing OldTrait warning:\n" + tout)
    assert(str.contains(tout, "= help: use NewType"), "missing reason:\n" + tout)
    assert(str.contains(tout, "types_and_methods.grace:18:12"), "wrong use-site line for type annotation:\n" + tout)
    assert(str.contains(tout, "types_and_methods.grace:20:13"), "wrong use-site line for method call:\n" + tout)

    // Exact use-site line for a function call and a const read
    expect_deprecated(d, "exact_lines",
        "@deprecated(\"use new_fn\")\n" +
        "fn old_fn() -> i64 { 1 }\n" +
        "const K: i64 = 2\n" +
        "fn main() {\n" +
        "    let x = old_fn()\n" +
        "    println(x + K)\n" +
        "}\n",
        1,
        "exact_lines.grace:5:13")
}

test "@deprecated: cross-module references and clean uses emit no warning" {
    let d = work_dir("modules")
    defer { let _ = fs.remove_all(d) }

    assert fs.write_text(fs.path_join(d, "helper.grace"),
        "@deprecated(\"use new_fn\")\n" +
        "pub fn old_fn() -> i64 { 1 }\n" +
        "pub fn new_fn() -> i64 { 2 }\n" +
        "@deprecated(\"use NewBox\")\n" +
        "pub struct OldBox { pub x: i64 }\n" +
        "@deprecated(\"use NEW_LIMIT\")\n" +
        "pub const OLD_LIMIT: i64 = 9\n" +
        "pub struct Service { pub x: i64 }\n" +
        "impl Service {\n" +
        "    @deprecated(\"use current\")\n" +
        "    pub fn legacy(self) -> i64 { self.x }\n" +
        "}\n")

    // Imported deprecated fn, struct, const and method are all warned at the use site
    let main_src =
        "use helper\n" +
        "fn main() {\n" +
        "    let a = helper.old_fn()\n" +
        "    let b = helper.OldBox { x: 2 }\n" +
        "    let c = helper.OLD_LIMIT\n" +
        "    let s = helper.Service { x: 3 }\n" +
        "    println(a + b.x + c + s.legacy())\n" +
        "}\n"
    let main_path = fs.path_join(d, "main.grace")
    assert fs.write_text(main_path, main_src)
    let rc = run_grace(["check", main_path])
    let out = sys.last_stderr() + sys.last_stdout()
    assert(rc == 0, "cross-module check failed:\n" + out)
    assert(count_substr(out, "warning[deprecated]") == 4, "expected 4 cross-module warnings:\n" + out)
    assert(str.contains(out, "old_fn is deprecated") && str.contains(out, "OldBox is deprecated") &&
           str.contains(out, "OLD_LIMIT is deprecated") && str.contains(out, "legacy is deprecated"),
           "missing cross-module warning names:\n" + out)
    assert(str.contains(out, "= help: use new_fn"), "missing cross-module reason:\n" + out)
    assert(str.contains(out, "main.grace:3:13") && str.contains(out, "main.grace:7:27"),
           "cross-module warnings must point at use-site lines:\n" + out)

    // `use helper.{old_fn}` explicit symbol import is also warned
    expect_deprecated(d, "imported_sym",
        "use helper.{old_fn}\n" +
        "fn main() { println(old_fn()) }\n",
        1,
        "imported_sym.grace:2:21")

    // Declaring and defining deprecated items, plus calling their replacements, produces no warning
    expect_no_warn(d, "clean",
        "@deprecated(\"use new_fn\")\n" +
        "fn old_fn() -> i64 { 1 }\n" +
        "fn new_fn() -> i64 { 2 }\n" +
        "@deprecated(\"use NewType\")\n" +
        "struct OldType { x: i64 }\n" +
        "struct NewType { x: i64 }\n" +
        "struct Holder { x: i64 }\n" +
        "impl Holder {\n" +
        "    @deprecated(\"use fresh\")\n" +
        "    fn stale(self) -> i64 { self.x }\n" +
        "    fn fresh(self) -> i64 { self.x }\n" +
        "}\n" +
        "fn main() {\n" +
        "    let h = Holder { x: 3 }\n" +
        "    let t = NewType { x: 1 }\n" +
        "    println(new_fn() + t.x + h.fresh())\n" +
        "}\n")
}

test "@deprecated: invalid attribute position and format fail closed" {
    let d = work_dir("invalid")
    defer { let _ = fs.remove_all(d) }

    let msg = "`@deprecated` is only supported on"
    expect_attr_error(d, "on_let",
        "fn main() {\n    @deprecated let x = 1\n}\n",
        2, msg)
    expect_attr_error(d, "on_field",
        "struct S {\n    @deprecated x: i64\n}\nfn main() {}\n",
        2, msg)
    expect_attr_error(d, "on_use",
        "@deprecated\nuse std.str\nfn main() {}\n",
        1, msg)
    expect_attr_error(d, "inner_attr",
        "@!deprecated\nfn main() {}\n",
        1, "`@!deprecated` is not an inner attribute")
    expect_attr_error(d, "duplicate_attr",
        "@deprecated\n@deprecated(\"again\")\nfn main() {}\n",
        2, "duplicate `@deprecated` attribute")
    expect_attr_error(d, "non_string_reason",
        "@deprecated(123)\nfn main() {}\n",
        1, "reason must be a plain string literal")
    expect_attr_error(d, "empty_parens",
        "@deprecated()\nfn main() {}\n",
        1, "reason must be a plain string literal")
    expect_attr_error(d, "two_reasons",
        "@deprecated(\"a\", \"b\")\nfn main() {}\n",
        1, "at most one string literal reason")
    expect_attr_error(d, "interpolated_reason",
        "@deprecated(\"use " + "$" + "{new_fn}\")\nfn main() {}\n",
        1, "reason must be a plain string literal")
    expect_attr_error(d, "bracket_args",
        "@deprecated[T]\nfn main() {}\n",
        1, "does not take bracket arguments")
    expect_attr_error(d, "reason_too_long",
        "@deprecated(\"" + str.repeat("x", 257) + "\")\nfn main() {}\n",
        1, "reason exceeds 256 bytes")
    expect_attr_error(d, "unclosed_paren",
        "@deprecated(\"use new_fn\"\nfn main() {}\n",
        1, "")

    // Exactly 256 bytes is accepted
    expect_no_warn(d, "reason_max_len",
        "@deprecated(\"" + str.repeat("y", 256) + "\")\nfn main() {}\n")
}

test "@deprecated: warning does not block build/run and is visible in grace lint" {
    let d = work_dir("build_lint")
    defer { let _ = fs.remove_all(d) }

    let src =
        "@deprecated(\"use new_fn\")\n" +
        "fn old_fn() -> i64 { 40 }\n" +
        "fn new_fn() -> i64 { 2 }\n" +
        "fn main() -> i64 {\n" +
        "    let a = old_fn()\n" +
        "    a + new_fn()\n" +
        "}\n"
    let path = fs.path_join(d, "prog.grace")
    assert fs.write_text(path, src)

    let crc = run_grace(["check", path])
    let cout = sys.last_stderr() + sys.last_stdout()
    assert(crc == 0 && count_substr(cout, "warning[deprecated]") == 1, "check failed:\n" + cout)
    assert(str.contains(cout, "= help: use new_fn"), "check lost reason:\n" + cout)

    let bin = fs.path_join(d, "prog_bin")
    let brc = run_grace(["build", path, "-o", bin])
    let bout = sys.last_stderr() + sys.last_stdout()
    assert(brc == 0 && count_substr(bout, "warning[deprecated]") == 1, "build failed:\n" + bout)
    assert(sys.exec_capture([bin]) == 42, "deprecated warning must not change program semantics")

    let lrc = run_grace(["lint", path])
    let lout = sys.last_stderr() + sys.last_stdout()
    assert(lrc == 0, "lint failed:\n" + lout)
    assert(count_substr(lout, "warning[deprecated]") == 1, "lint must show checker warning[deprecated]:\n" + lout)
    assert(str.contains(lout, "lint ok:") && str.contains(lout, "(0 errors, 1 warnings)"),
           "lint warning count mismatch:\n" + lout)
}

test "@deprecated: generic fn, struct, enum, and impl methods warn with unmangled names (H1)" {
    let d = work_dir("generics")
    defer { let _ = fs.remove_all(d) }

    expect_deprecated(d, "generic_items",
        "@deprecated(\"use new_id\")\n" +
        "fn old_id[T](x: T) -> T { x }\n" +
        "@deprecated(\"use NewBox\")\n" +
        "struct OldBox[T] { val: T }\n" +
        "@deprecated(\"use NewMaybe\")\n" +
        "enum OldMaybe[T] { None, Some(T) }\n" +
        "struct Wrap[T] { val: T }\n" +
        "impl[T] Wrap[T] {\n" +
        "    @deprecated(\"use unwrap2\")\n" +
        "    fn stale_get(self) -> T { self.val }\n" +
        "    @deprecated(\"use map2\")\n" +
        "    fn stale_map[U](self, u: U) -> U { u }\n" +
        "}\n" +
        "fn main() {\n" +
        "    let a = old_id(1)\n" +
        "    let b: OldBox[i64] = OldBox { val: a }\n" +
        "    let m: OldMaybe[i64] = OldMaybe[i64].Some(b.val)\n" +
        "    let mv = match m { .None => 0, .Some(v) => v }\n" +
        "    let w = Wrap { val: mv }\n" +
        "    println(w.stale_get() + w.stale_map(2))\n" +
        "}\n",
        9,
        "old_id is deprecated")
    let out = sys.last_stderr() + sys.last_stdout()
    assert(str.contains(out, "old_id is deprecated") && !str.contains(out, "__mono_old_id"), "generic fn name mangled:\n" + out)
    assert(str.contains(out, "OldBox is deprecated") && !str.contains(out, "__mono_OldBox"), "generic struct name mangled:\n" + out)
    assert(str.contains(out, "OldMaybe is deprecated") && !str.contains(out, "__mono_OldMaybe"), "generic enum name mangled:\n" + out)
    assert(str.contains(out, "stale_get is deprecated"), "generic impl method missing:\n" + out)
    assert(str.contains(out, "stale_map is deprecated") && !str.contains(out, "__mono_mth_stale_map"), "generic method name mangled:\n" + out)
}

test "@deprecated: nested item does not steal outer @deprecated (H2), enum variant attr fails closed without hang (H3), and M1 has no cascading syntax errors" {
    let d = work_dir("parser_fixes")
    defer { let _ = fs.remove_all(d) }

    // H2: nested `fn inner` inside `@deprecated fn outer` must NOT steal outer's @deprecated
    expect_deprecated(d, "nested_fn",
        "@deprecated(\"use new_outer\")\n" +
        "fn outer() -> i64 {\n" +
        "    fn inner() -> i64 { 1 }\n" +
        "    42\n" +
        "}\n" +
        "fn main() {\n" +
        "    println(outer())\n" +
        "}\n",
        1,
        "outer is deprecated")
    let hout = sys.last_stderr() + sys.last_stdout()
    assert(!str.contains(hout, "inner is deprecated"), "nested inner fn stole @deprecated:\n" + hout)

    // H3: `@deprecated` on an enum variant must fail closed cleanly with `error[deprecated_attr]` (no infinite loop!)
    expect_attr_error(d, "on_enum_variant",
        "enum E {\n    @deprecated(\"old\") A,\n    B,\n}\nfn main() {}\n",
        2, "`@deprecated` is only supported on")

    // M1: `@!deprecated("reason")` and duplicate `@deprecated("again")` must NOT produce cascading `unexpected_token` errors
    let p_inner = fs.path_join(d, "inner_with_arg.grace")
    assert fs.write_text(p_inner, "@!deprecated(\"bad\")\nfn main() {}\n")
    assert(run_grace(["check", p_inner]) != 0)
    let inner_out = sys.last_stderr() + sys.last_stdout()
    assert(str.contains(inner_out, "error[deprecated_attr]"), inner_out)
    assert(!str.contains(inner_out, "unexpected_token"), "cascading syntax error on @!deprecated(...):\n" + inner_out)

    let p_dup = fs.path_join(d, "dup_with_arg.grace")
    assert fs.write_text(p_dup, "@deprecated(\"first\")\n@deprecated(\"second\")\nfn main() {}\n")
    assert(run_grace(["check", p_dup]) != 0)
    let dup_out = sys.last_stderr() + sys.last_stdout()
    assert(str.contains(dup_out, "error[deprecated_attr]"), dup_out)
    assert(!str.contains(dup_out, "unexpected_token"), "cascading syntax error on duplicate @deprecated(...):\n" + dup_out)
}

test "@deprecated: extern, dyn Trait methods, short aliases, bare tuple variants, enum patterns (H4), single warning on mod.E.B(x) (M2), and self-deprecation (L1)" {
    let d = work_dir("h4_m2_l1")
    defer { let _ = fs.remove_all(d) }

    assert fs.write_text(fs.path_join(d, "helper.grace"),
        "@deprecated(\"use NewLongType\")\n" +
        "pub struct VeryLongDeprecatedStruct { pub v: i64 }\n" +
        "@deprecated(\"use NewE\")\n" +
        "pub enum OldE { A, B(i64) }\n" +
        "@deprecated(\"use NewTrait\")\n" +
        "pub trait OldCrossTrait {\n" +
        "    @deprecated(\"use ping2\")\n" +
        "    fn ping(self) -> i64\n" +
        "}\n")

    // H4a: extern "C" fn, @deprecated extern "C" { ... }, extern "C" { @deprecated fn ... }
    expect_deprecated(d, "extern_dep",
        "@deprecated(\"use abs2\")\n" +
        "extern \"C\" fn c_old_one(x: i64) -> i64\n" +
        "@deprecated(\"use block2\")\n" +
        "extern \"C\" {\n" +
        "    fn c_old_blk(x: i64) -> i64\n" +
        "}\n" +
        "extern \"C\" {\n" +
        "    @deprecated(\"use mem2\")\n" +
        "    fn c_old_mem(x: i64) -> i64\n" +
        "    fn c_fresh(x: i64) -> i64\n" +
        "}\n" +
        "fn use_all(run: bool) -> i64 {\n" +
        "    if run { c_old_one(1) + c_old_blk(2) + c_old_mem(3) + c_fresh(4) } else { 0 }\n" +
        "}\n" +
        "fn main() { println(use_all(false)) }\n",
        3,
        "c_old_one is deprecated")
    let eout = sys.last_stderr() + sys.last_stdout()
    assert(str.contains(eout, "c_old_blk is deprecated") && str.contains(eout, "= help: use block2"), eout)
    assert(str.contains(eout, "c_old_mem is deprecated") && str.contains(eout, "= help: use mem2"), eout)
    assert(!str.contains(eout, "c_fresh is deprecated"), eout)

    // H4b: dyn Trait deprecated method + cross-module dyn helper.OldCrossTrait + short alias S
    expect_deprecated(d, "dyn_and_alias",
        "use helper\n" +
        "use helper.{VeryLongDeprecatedStruct as S}\n" +
        "trait LiveTrait {\n" +
        "    @deprecated(\"use fresh_op\")\n" +
        "    fn old_op(self) -> i64\n" +
        "}\n" +
        "struct Impl { x: i64 }\n" +
        "impl LiveTrait for Impl { fn old_op(self) -> i64 { self.x } }\n" +
        "impl helper.OldCrossTrait for Impl { fn ping(self) -> i64 { self.x } }\n" +
        "fn call_live(t: ref dyn LiveTrait) -> i64 { t.old_op() }\n" +
        "fn call_cross(t: ref dyn helper.OldCrossTrait) -> i64 { t.ping() }\n" +
        "fn take_short(a: S) -> i64 { a.v }\n" +
        "fn main() {\n" +
        "    let imp = Impl { x: 5 }\n" +
        "    let s = S { v: 1 }\n" +
        "    println(call_live(&imp) + call_cross(&imp) + take_short(s))\n" +
        "}\n",
        6,
        "old_op is deprecated")
    let daout = sys.last_stderr() + sys.last_stdout()
    assert(str.contains(daout, "VeryLongDeprecatedStruct is deprecated"), "short alias S suppressed warning:\n" + daout)
    assert(str.contains(daout, "OldCrossTrait is deprecated"), "cross-module dyn trait missing:\n" + daout)
    assert(str.contains(daout, "ping is deprecated") && str.contains(daout, "= help: use ping2"), "dyn trait method missing:\n" + daout)

    // H4c + M2: bare tuple enum constructor B(1), enum patterns OldEnum.A, and single warning on helper.OldE.B(2)
    expect_deprecated(d, "enum_ctor_pat",
        "use helper\n" +
        "@deprecated(\"use NewLocalE\")\n" +
        "enum LocalE { LA, LB(i64) }\n" +
        "fn main() {\n" +
        "    let x = LB(1)\n" +
        "    let v1 = match x { LocalE.LA => 0, LocalE.LB(n) => n }\n" +
        "    let y = helper.OldE.B(2)\n" +
        "    let v2 = match y { helper.OldE.A => 0, helper.OldE.B(n) => n }\n" +
        "    println(v1 + v2)\n" +
        "}\n",
        6,
        "LocalE is deprecated")
    // Verify specifically that `helper.OldE.B(2)` on line 7 emits ONLY ONE warning (M2)
    let epout = sys.last_stderr() + sys.last_stdout()
    assert(count_substr(epout, "enum_ctor_pat.grace:7:") == 1, "M2 duplicate warning on helper.OldE.B(2):\n" + epout)
    assert(count_substr(epout, "enum_ctor_pat.grace:5:") == 1, "H4 missing warning on bare tuple variant LB(1):\n" + epout)
    assert(count_substr(epout, "enum_ctor_pat.grace:6:") == 2, "H4 missing warnings on LocalE patterns:\n" + epout)
    assert(count_substr(epout, "enum_ctor_pat.grace:8:") == 2, "H4 missing warnings on helper.OldE patterns:\n" + epout)

    // L1: self-deprecation suppression — @deprecated item calling itself or another @deprecated item emits 0 warnings
    expect_no_warn(d, "self_dep",
        "@deprecated(\"use new_rec\")\n" +
        "fn old_rec(n: i64) -> i64 {\n" +
        "    if n <= 0 { 0 } else { 1 + old_rec(n - 1) }\n" +
        "}\n" +
        "@deprecated(\"use NewNode\")\n" +
        "struct OldNode { v: i64 }\n" +
        "impl OldNode {\n" +
        "    fn make(v: i64) -> OldNode { OldNode { v: v } }\n" +
        "}\n" +
        "fn main() {}\n")
}
