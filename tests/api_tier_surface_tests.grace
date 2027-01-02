// tests/api_tier_surface_tests.grace — `@stable` / `@experimental` / `@internal`
// fail-closed attributes and the machine-readable `grace api surface` / `grace api diff`
// contract (docs/api-stability.md §2–§5, GRACE.md §3.2).
//
// Zero Silent Cost / Zero Silent Danger: tier attributes and snapshots add zero
// runtime cost, warnings never block compilation, invalid tier attributes fail
// closed, and `--strict` refuses breaking changes to Stable API items.

use std.fs
use std.str
use std.sys

fn api_bin() -> str {
    let b = sys.env("GRACE_TEST_BIN")
    if str.len(b) > 0 { b } else { "./build/grace" }
}

fn api_work_dir(name: str) -> str with fs.Write {
    let d = fs.path_join(sys.temp_dir(), "grace_api_tier_" + name + "_" + str.from_i64(sys.pid()))
    assert fs.mkdir_all(d)
    d
}

fn api_run(args: StrVec) -> i64 {
    var argv = StrVec.new()
    argv.push(api_bin())
    for a in args { argv.push(a) }
    sys.exec_capture(argv)
}

fn api_out() -> str {
    sys.last_stdout() + sys.last_stderr()
}

fn api_count(haystack: str, needle: str) -> i64 {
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

const BASE_SRC = "@stable\npub fn stable_fn() -> i64 { 1 }\n@experimental\npub fn exp_fn() -> i64 { 2 }\n@internal\npub fn int_fn() -> i64 { 3 }\npub fn caller() -> i64 { stable_fn() + exp_fn() + int_fn() }\n"

test "API tier attributes warn at use sites without blocking check" {
    let d = api_work_dir("warnings")
    let path = fs.path_join(d, "tiers.grace")
    assert fs.write_text(path, BASE_SRC)
    let rc = api_run(["check", path])
    let out = api_out()
    assert(rc == 0, "expected check exit 0:\n" + out)
    assert(api_count(out, "warning[experimental_api]") == 1, "one experimental warning:\n" + out)
    assert(api_count(out, "warning[internal_api]") == 1, "one internal warning:\n" + out)
    assert(str.contains(out, "exp_fn is @experimental"), "experimental name in warning")
    assert(str.contains(out, "int_fn is @internal"), "internal name in warning")
    assert(!str.contains(out, "warning[experimental_api]: stable_fn"), "stable_fn has no warning")
    assert(str.contains(out, "tiers.grace:7:"), "exact use-site line reported")
}

test "API tier attributes work on structs, methods and consts" {
    let d = api_work_dir("items")
    let path = fs.path_join(d, "items.grace")
    let src = "@experimental\npub struct Exp { pub x: i64 }\n@stable\npub struct Ok { pub y: i64 }\n@internal\npub const INTERNAL_C: i64 = 7\nimpl Ok {\n    @experimental\n    pub fn new_exp(self) -> i64 { self.y }\n}\npub fn use_all() -> i64 {\n    let a = Exp { x: 1 }\n    let b = Ok { y: 2 }\n    b.new_exp() + INTERNAL_C + a.x\n}\n"
    assert fs.write_text(path, src)
    let rc = api_run(["check", path])
    let out = api_out()
    assert(rc == 0, "expected check exit 0:\n" + out)
    assert(api_count(out, "warning[experimental_api]") == 2, "two experimental use warnings:\n" + out)
    assert(api_count(out, "warning[internal_api]") == 1, "one internal const warning:\n" + out)
}

test "invalid API tier attributes fail closed with error[api_tier_attr]" {
    let d = api_work_dir("errors")
    var i = 0
    let cases = [
        "@!stable\npub fn f() {}\n",
        "@stable\n@experimental\npub fn f() {}\n",
        "@experimental\n@experimental\npub fn f() {}\n",
        "@stable(\"x\")\npub fn f() {}\n",
        "pub struct S {\n    @internal\n    pub x: i64\n}\n"
    ]
    while i < cases.len() {
        let path = fs.path_join(d, "bad_" + str.from_i64(i) + ".grace")
        assert fs.write_text(path, cases[i])
        let rc = api_run(["check", path])
        let out = api_out()
        assert(rc != 0, "case " + str.from_i64(i) + " must fail closed")
        assert(str.contains(out, "error[api_tier_attr]"), "case " + str.from_i64(i) + " must report api_tier_attr:\n" + out)
        i += 1
    }
}

test "grace api surface emits sorted canonical JSONL with tier and deprecated metadata" {
    let d = api_work_dir("surface")
    let path = fs.path_join(d, "mod_a.grace")
    let src = "@deprecated(\"use stable_fn\")\n@stable\npub fn old_fn() -> i64 { 1 }\n@experimental\npub fn exp_fn() -> i64 { 2 }\npub fn stable_fn() -> i64 { 3 }\n"
    assert fs.write_text(path, src)
    let out_file = fs.path_join(d, "surface.jsonl")
    let rc = api_run(["api", "surface", d, "--out", out_file])
    assert(rc == 0, "surface exit 0: " + api_out())
    let text = fs.read_text(out_file)
    let lines = str.split(text, "\n")
    var count = 0
    var prev = ""
    var li = 0
    while li < lines.len() {
        let ln = str.trim(lines.get(li))
        if str.len(ln) > 0 {
            assert(str.starts_with(ln, "{\"module\":"), "canonical JSONL line")
            assert(str.contains(ln, "\"tier\":"), "tier field present")
            assert(str.contains(ln, "\"deprecated\":"), "deprecated field present")
            if str.len(prev) > 0 { assert(str.cmp(prev, ln) < 0, "deterministic sorted order") }
            prev = ln
            count += 1
        }
        li += 1
    }
    assert(count == 3, "three public items: " + text)
    assert(str.contains(text, "\"name\":\"exp_fn\",\"signature\":\"pub fn exp_fn() -> i64\",\"tier\":\"experimental\",\"deprecated\":false"), "experimental item metadata")
    assert(str.contains(text, "\"name\":\"old_fn\",\"signature\":\"pub fn old_fn() -> i64\",\"tier\":\"stable\",\"deprecated\":true"), "deprecated stable item metadata")
    assert(str.contains(text, "\"module\":\"mod_a\""), "module derived from path")
}

test "grace api diff --strict blocks Stable breaks and allows Experimental churn" {
    let d = api_work_dir("diff")
    let old_dir = fs.path_join(d, "before")
    let new_dir = fs.path_join(d, "after")
    assert fs.mkdir_all(old_dir)
    assert fs.mkdir_all(new_dir)
    let old_path = fs.path_join(old_dir, "api.grace")
    let new_path = fs.path_join(new_dir, "api.grace")
    let old_src = "@stable\npub fn stable_fn() -> i64 { 1 }\n@experimental\npub fn exp_fn() -> i64 { 2 }\n"
    let new_src = "@stable\npub fn stable_fn() -> str { \"x\" }\n"
    assert fs.write_text(old_path, old_src)
    assert fs.write_text(new_path, new_src)
    let old_snap = fs.path_join(d, "before.jsonl")
    let new_snap = fs.path_join(d, "after.jsonl")
    assert api_run(["api", "surface", old_path, "--out", old_snap]) == 0
    assert api_run(["api", "surface", new_path, "--out", new_snap]) == 0

    assert api_run(["api", "diff", old_snap, old_snap, "--strict"]) == 0, "identical snapshots are clean"

    let rc_loose = api_run(["api", "diff", old_snap, new_snap])
    let out_loose = api_out()
    assert(rc_loose == 0, "non-strict diff is informational:\n" + out_loose)
    assert(str.contains(out_loose, "- removed [experimental]"), "experimental removal reported")

    let rc_strict = api_run(["api", "diff", old_snap, new_snap, "--strict"])
    let out_strict = api_out()
    assert(rc_strict != 0, "strict diff fails on Stable signature change")
    assert(str.contains(out_strict, "error[api_surface_diff]: ~ changed [stable]"), "stable breaking diagnostic")

    let bad_snap = fs.path_join(d, "bad.jsonl")
    assert fs.write_text(bad_snap, "not json\n")
    assert api_run(["api", "diff", bad_snap, old_snap]) != 0, "malformed snapshot fails closed"
    assert(str.contains(api_out(), "error[api_surface_parse]"), "malformed snapshot diagnostic")
}

test "nested item preserves enclosing API tier (C3) and expression-position tier fails closed (M14)" {
    let d = api_work_dir("nested_expr")
    // Nested helper fn inside @experimental outer fn must NOT steal @experimental from outer.
    let nested_path = fs.path_join(d, "nested.grace")
    let nested_src = "@experimental\npub fn outer() -> i64 {\n    fn inner() -> i64 { 41 }\n    42\n}\npub fn caller() -> i64 { outer() }\n"
    assert fs.write_text(nested_path, nested_src)
    let rc = api_run(["check", nested_path])
    let out = api_out()
    assert(rc == 0, "nested check exit 0:\n" + out)
    assert(api_count(out, "warning[experimental_api]") == 1, "outer must keep @experimental tier:\n" + out)
    assert(str.contains(out, "outer is @experimental"), "outer name in warning:\n" + out)

    // Expression-position @stable / @experimental / @internal fail closed with error[api_tier_attr].
    let expr_cases = [
        "pub fn f() -> i64 { let x = @experimental 1; x }\n",
        "pub fn f() -> i64 { let x = @internal 1; x }\n",
        "pub fn f() -> i64 { let x = @stable 1; x }\n"
    ]
    var i = 0
    while i < expr_cases.len() {
        let ep = fs.path_join(d, "expr_" + str.from_i64(i) + ".grace")
        assert fs.write_text(ep, expr_cases[i])
        let erc = api_run(["check", ep])
        let eout = api_out()
        assert(erc != 0, "expr case " + str.from_i64(i) + " must fail closed")
        assert(str.contains(eout, "error[api_tier_attr]"), "expr case " + str.from_i64(i) + " must emit api_tier_attr:\n" + eout)
        i += 1
    }
}

test "generic @experimental/@internal items propagate tiers with unmangled names (H7)" {
    let d = api_work_dir("generics")
    let path = fs.path_join(d, "gen_tiers.grace")
    let src = "@experimental\npub fn exp_id[T](x: T) -> T { x }\n@experimental\npub struct ExpBox[T] { pub v: T }\n@internal\npub enum IntOpt[T] { None, Some(T) }\nimpl[T] ExpBox[T] {\n    @internal\n    pub fn unwrap(self) -> T { self.v }\n}\npub fn caller() -> i64 {\n    let a = exp_id(7)\n    let b = ExpBox { v: a }\n    let c: IntOpt[i64] = .Some(b.unwrap())\n    match c { .Some(v) => v, .None => 0 }\n}\n"
    assert fs.write_text(path, src)
    let rc = api_run(["check", path])
    let out = api_out()
    assert(rc == 0, "generic tier check exit 0:\n" + out)
    assert(str.contains(out, "warning[experimental_api]: exp_id is @experimental"), "generic fn warns with unmangled name:\n" + out)
    assert(str.contains(out, "warning[experimental_api]: ExpBox is @experimental"), "generic struct warns with unmangled name:\n" + out)
    assert(str.contains(out, "warning[internal_api]: IntOpt is @internal"), "generic enum warns with unmangled name:\n" + out)
    assert(str.contains(out, "warning[internal_api]: unwrap is @internal"), "generic impl method warns with unmangled name:\n" + out)
}

test "self-recursive and same/lower-tier enclosing items suppress API tier warnings (L20)" {
    let d = api_work_dir("self_tier")
    let path = fs.path_join(d, "self_tier.grace")
    let src = "@experimental\npub fn exp_fact(n: i64) -> i64 {\n    if n <= 1 { return 1 }\n    n * exp_fact(n - 1)\n}\n@internal\npub fn int_helper(n: i64) -> i64 {\n    if n <= 0 { return 0 }\n    exp_fact(n) + int_helper(n - 1)\n}\n@experimental\npub fn exp_calls_both() -> i64 {\n    exp_fact(3) + int_helper(1)\n}\n@stable\npub fn stable_caller() -> i64 { exp_fact(2) }\n"
    assert fs.write_text(path, src)
    let rc = api_run(["check", path])
    let out = api_out()
    assert(rc == 0, "self/enclosing tier check exit 0:\n" + out)
    // Only stable_caller -> exp_fact warns experimental_api (NOT exp_fact self-recursion, NOT int_helper, NOT exp_calls_both -> exp_fact).
    assert(api_count(out, "warning[experimental_api]") == 1, "only stable caller warns experimental_api:\n" + out)
    // Only exp_calls_both -> int_helper warns internal_api (NOT int_helper self-recursion).
    assert(api_count(out, "warning[internal_api]") == 1, "experimental calling internal warns once:\n" + out)
}

test "grace api diff detects @deprecated transitions (H4), @stable demotion (H8), empty source removal (M11), and --strict arg order (L22)" {
    let d = api_work_dir("diff_edges")
    let d1 = fs.path_join(d, "d1")
    let d2 = fs.path_join(d, "d2")
    let d3 = fs.path_join(d, "d3")
    let de = fs.path_join(d, "de")
    assert fs.mkdir_all(d1)
    assert fs.mkdir_all(d2)
    assert fs.mkdir_all(d3)
    assert fs.mkdir_all(de)
    let v1 = fs.path_join(d1, "api.grace")
    let v2 = fs.path_join(d2, "api.grace")
    let v3 = fs.path_join(d3, "api.grace")
    let empty_src = fs.path_join(de, "api.grace")
    let empty_snap = fs.path_join(d, "empty.jsonl")

    assert fs.write_text(v1, "@stable\npub fn keep_fn() -> i64 { 1 }\n")
    assert fs.write_text(v2, "@deprecated(\"use keep_v2\")\n@stable\npub fn keep_fn() -> i64 { 1 }\n")
    assert fs.write_text(v3, "@experimental\npub fn keep_fn() -> i64 { 1 }\n")
    assert fs.write_text(empty_src, "fn private_only() -> i64 { 0 }\n")
    assert fs.write_text(empty_snap, "\n")

    // H4: @deprecated false -> true transition detected via JsonDoc.get_bool.
    let s1 = fs.path_join(d, "v1.jsonl")
    let s2 = fs.path_join(d, "v2.jsonl")
    let s3 = fs.path_join(d, "v3.jsonl")
    assert api_run(["api", "surface", v1, "--out", s1]) == 0
    assert api_run(["api", "surface", v2, "--out", s2]) == 0
    assert api_run(["api", "surface", v3, "--out", s3]) == 0
    let rc_dep = api_run(["api", "diff", "--strict", s1, s2])
    let out_dep = api_out()
    assert(rc_dep == 0, "deprecation transition alone is non-breaking:\n" + out_dep)
    assert(str.contains(out_dep, "~ deprecated [stable]"), "deprecated transition must be reported:\n" + out_dep)

    // H8 + L22: @stable -> @experimental demotion fails closed under --strict (in leading position too) on stderr.
    let rc_dem = api_run(["api", "diff", "--strict", s1, s3])
    let err_dem = sys.last_stderr()
    assert(rc_dem != 0, "@stable demotion must fail closed under --strict")
    assert(str.contains(err_dem, "error[api_surface_diff]:"), "demotion diagnostic on stderr:\n" + err_dem)
    assert(str.contains(err_dem, "1 stable-breaking"), "stable-breaking count:\n" + err_dem)
    assert(api_run(["api", "diff", s1, s3]) == 0, "demotion without --strict is informational")

    // M11: removing the last public item from a valid .grace file reports `- removed [stable]`, NOT api_surface_parse.
    let rc_rm_last = api_run(["api", "diff", "--strict", v1, empty_src])
    let out_rm_last = api_out()
    assert(rc_rm_last != 0, "removing last stable item fails strict diff")
    assert(str.contains(out_rm_last, "error[api_surface_diff]: - removed [stable]"), "reports removed stable item:\n" + out_rm_last)
    assert(!str.contains(out_rm_last, "api_surface_parse"), "valid empty source is not a parse error:\n" + out_rm_last)

    // M11: empty JSONL snapshot file still fails closed with error[api_surface_parse].
    let rc_empty_snap = api_run(["api", "diff", s1, empty_snap])
    assert(rc_empty_snap != 0 && str.contains(sys.last_stderr(), "error[api_surface_parse]"), "empty jsonl snapshot must fail closed")

    // L22: --help exits 0 for api diff and api surface.
    assert(api_run(["api", "diff", "--help"]) == 0 && str.contains(sys.last_stdout(), "usage: grace api diff"), "api diff --help")
    assert(api_run(["api", "surface", "--help"]) == 0 && str.contains(sys.last_stdout(), "usage: grace api surface"), "api surface --help")
}

test "grace api surface fails closed on syntax errors (H9), handles tab/comment signatures (M12), pub extern and trait impls (M13)" {
    let d = api_work_dir("surface_edges")
    // H9: malformed .grace file fails closed with diagnostics on stderr.
    let bad = fs.path_join(d, "bad.grace")
    assert fs.write_text(bad, "pub fn broken( -> {\n")
    let rc_bad = api_run(["api", "surface", bad])
    assert(rc_bad != 0, "malformed source must fail api surface")
    assert(str.len(sys.last_stderr()) > 0, "malformed source writes diagnostic to stderr")

    // M12 + M13: literal tab inside string const, inline comments, pub extern, single-line impl, and impl Trait for Type.
    let dr1 = fs.path_join(d, "r1")
    let dr2 = fs.path_join(d, "r2")
    assert fs.mkdir_all(dr1)
    assert fs.mkdir_all(dr2)
    let rich1 = fs.path_join(dr1, "rich.grace")
    let rich2 = fs.path_join(dr2, "rich.grace")
    let r1_src = "pub const TAB_C: str = \"a\tb\" // inline comment\npub trait Show { pub fn show(self) -> str }\npub struct S { pub x: i64 }\nimpl S { pub fn show(self) -> str { \"inherent\" } }\nimpl Show for S { pub fn show(self) -> str { \"trait\" } }\npub extern \"C\" {\n    fn ext_ping(v: i64) -> i64\n}\n"
    let r2_src = "pub const TAB_C: str = \"a\tc\"\npub trait Show { pub fn show(self) -> str }\npub struct S { pub x: i64 }\nimpl S { pub fn show(self) -> str { \"inherent\" } }\nimpl Show for S { pub fn show(self) -> str { \"trait\" } }\npub extern \"C\" {\n    fn ext_ping(v: i64) -> i64\n}\n"
    assert fs.write_text(rich1, r1_src)
    assert fs.write_text(rich2, r2_src)

    let rc_r1 = api_run(["api", "surface", rich1])
    let snap1 = sys.last_stdout()
    assert(rc_r1 == 0, "rich surface exit 0:\n" + api_out())
    // M12: string with tab preserved, inline comment stripped.
    assert(str.contains(snap1, "\\\"a\\tb\\\""), "tab literal preserved in JSONL signature:\n" + snap1)
    assert(!str.contains(snap1, "inline comment"), "inline comment stripped:\n" + snap1)
    // M13: pub extern included, trait impl disambiguated, single-line impl prefix stripped.
    assert(str.contains(snap1, "\"name\":\"ext_ping\""), "pub extern fn included:\n" + snap1)
    assert(str.contains(snap1, "\"name\":\"S.show\",\"signature\":\"pub fn show(self) -> str\""), "single-line inherent impl strips prefix:\n" + snap1)
    assert(str.contains(snap1, "\"name\":\"<S as Show>.show\",\"signature\":\"pub fn show(self) -> str\""), "trait impl disambiguated and strips prefix:\n" + snap1)

    // M12: diffing signatures containing literal tabs does not truncate or miss changes after \t!
    let rc_tab_diff = api_run(["api", "diff", "--strict", rich1, rich2])
    assert(rc_tab_diff != 0, "change after tab in signature must be caught by strict diff")
    assert(str.contains(sys.last_stderr(), "error[api_surface_diff]: ~ changed [stable]"), "tab signature change reported:\n" + sys.last_stderr())
}
