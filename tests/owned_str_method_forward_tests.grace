// Regression tests for owned `str` forwarding through instance methods (`ml_owned_result`),
// covering Issue #89: single-hop, multi-hop (forward & reverse declaration order), enums,
// generic structs, non-`self` receivers, mixed literal/owned branches, borrowed-field/static/
// shadowing soundness, `dyn Trait` conservatism, `--emit-mir` cleanup verification, and RSS stability.

use std.cli.{Cli}
use std.csv
use std.ffi.{CStr}
use std.fs
use std.memfs.{MemFs}
use std.prelude.{Option}
use std.str
use std.sys

static mut g_borrowed_heap: str = ""

// Reuses recently freed heap slots so any premature free corrupts live strings immediately.
fn churn() {
    for _ in 0..48 {
        let z = str.repeat("ZZZZZZZZ", 8)
        assert z.len() == 64
    }
}

fn expected_64() -> str {
    "abcdefghabcdefghabcdefghabcdefghabcdefghabcdefghabcdefghabcdefgh"
}

// ---------------------------------------------------------------------------
// 1. Structs: single-hop, multi-hop (forward & reverse declaration order), locals, early return
// ---------------------------------------------------------------------------

struct Label {
    base: i64,
}

impl Label {
    pub fn make_static(n: i64) -> str {
        str.from_i64(n)
    }

    pub fn render(self, i: i64) -> str {
        str.from_i64(self.base + i)
    }

    pub fn fwd1(self, i: i64) -> str {
        self.render(i)
    }

    pub fn fwd2(self, i: i64) -> str {
        self.fwd1(i)
    }

    pub fn fwd3(self, i: i64) -> str {
        self.fwd2(i)
    }

    pub fn via_local(self, i: i64) -> str {
        let s = self.render(i)
        s
    }

    pub fn via_early_return(self, i: i64) -> str {
        if i < 0 {
            return ""
        }
        let s = self.fwd1(i)
        return s
    }

    pub fn mixed_if(self, flag: bool, i: i64) -> str {
        if flag {
            ""
        } else {
            self.fwd1(i)
        }
    }

    pub fn mixed_match(self, k: i64) -> str {
        match k {
            0 => "zero"
            _ => self.fwd1(k)
        }
    }

    pub fn mixed_match_local(self, k: i64) -> str {
        let s = match k {
            0 => "zero"
            _ => self.fwd1(k)
        }
        s
    }
}

// Reverse declaration order: callers appear before callees to exercise fixed-point propagation.
struct RevLabel {
    base: i64,
}

impl RevLabel {
    pub fn top(self, i: i64) -> str {
        self.mid(i)
    }

    pub fn mid(self, i: i64) -> str {
        self.leaf(i)
    }

    pub fn leaf(self, i: i64) -> str {
        str.from_i64(self.base + i)
    }
}

// ---------------------------------------------------------------------------
// 2. Enums: multi-hop forwarding & `match self` mixing owned and literal arms
// ---------------------------------------------------------------------------

enum Tag {
    Num(i64),
    Prefix(str),
    Empty,
}

impl Tag {
    pub fn fwd_top(self) -> str {
        self.fwd_mid()
    }

    pub fn fwd_mid(self) -> str {
        self.render()
    }

    pub fn render(self) -> str {
        match self {
            Tag.Num(n) => str.from_i64(n)
            Tag.Prefix(p) => str.concat("p:", p)
            Tag.Empty => ""
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Generics & trait-bounded forwarding (owned vs borrowed implementors)
// ---------------------------------------------------------------------------

struct Wrap[T] {
    val: T,
}

impl[T] Wrap[T] {
    pub fn get_str(self) -> str {
        self.inner_str()
    }

    pub fn inner_str(self) -> str {
        str.from_i64(100000)
    }
}

trait Renderable {
    fn render_val(self, i: i64) -> str
}

struct OwnedItem {
    base: i64,
}

impl Renderable for OwnedItem {
    fn render_val(self, i: i64) -> str {
        str.from_i64(self.base + i)
    }
}

struct BorrowedItem {
    tag: i64,
}

impl Renderable for BorrowedItem {
    fn render_val(self, _i: i64) -> str {
        g_borrowed_heap
    }
}

struct Holder[T: Renderable] {
    item: T,
}

impl[T: Renderable] Holder[T] {
    pub fn fwd(self, i: i64) -> str {
        self.item.render_val(i)
    }
}

// ---------------------------------------------------------------------------
// 4. Non-`self` receivers, fields, chains, static methods, Vec indexing & `for`
// ---------------------------------------------------------------------------

fn free_forward(other: Label, i: i64) -> str {
    other.fwd2(i)
}

fn local_forward(i: i64) -> str {
    let l = Label { base: 100000 }
    l.fwd1(i)
}

struct Outer {
    child: Label,
}

impl Outer {
    pub fn via_field(self, i: i64) -> str {
        self.child.fwd1(i)
    }

    pub fn get_child(self) -> Label {
        Label { base: self.child.base }
    }

    pub fn via_chain(self, i: i64) -> str {
        self.get_child().fwd1(i)
    }

    pub fn via_static(self, i: i64) -> str {
        Label.make_static(self.child.base + i)
    }

    pub fn via_vec_idx(self, items: Vec[Label], i: i64) -> str {
        items[0].fwd1(i)
    }

    pub fn via_for(self, items: Vec[Label], i: i64) -> str {
        for it in items {
            return it.fwd1(i)
        }
        ""
    }
}

// ---------------------------------------------------------------------------
// 5. Soundness: borrowed fields (`of(self)`), borrowed static heap `str`,
//    mixed borrowed/owned, shadowing, `CStr.to_str`, and `dyn Trait`
// ---------------------------------------------------------------------------

struct Named {
    name: str,
    base: i64,
}

impl Named {
    pub fn borrow_name(self) -> str of(self) {
        self.name
    }

    pub fn fwd_borrow(self) -> str of(self) {
        self.borrow_name()
    }

    pub fn borrow_static(self) -> str {
        g_borrowed_heap
    }

    pub fn fwd_borrow_static(self) -> str {
        self.borrow_static()
    }

    pub fn to_str(self) -> str {
        g_borrowed_heap
    }

    pub fn fwd_to_str(self) -> str {
        self.to_str()
    }

    pub fn mixed_borrow(self, flag: bool, i: i64) -> str {
        if flag {
            g_borrowed_heap
        } else {
            str.from_i64(self.base + i)
        }
    }

    pub fn coalesce_borrow_early(self, opt: Option[i64]) -> str {
        let n = opt ?? return g_borrowed_heap
        str.from_i64(self.base + n)
    }

    pub fn shadow_take_param(self, take s: str) -> str {
        let _ = s.len()
        let s = g_borrowed_heap
        s
    }

    pub fn shadow_helper_local(self, i: i64) -> str {
        let h = BorrowedItem { tag: 1 }
        let s = h.render_val(i)
        let h = OwnedItem { base: self.base }
        let _ = h.render_val(i)
        s
    }
}

fn wrap_cstr_to_str(c: CStr) -> str {
    c.to_str()
}

fn fwd_dyn(d: dyn Renderable, i: i64) -> str {
    d.render_val(i)
}

// ---------------------------------------------------------------------------
// 6. `Option[str]` forwarding through instance methods
// ---------------------------------------------------------------------------

struct OptHolder {
    base: i64,
}

impl OptHolder {
    pub fn fwd_or_empty(self, i: i64) -> str {
        self.fwd_opt(i) ?? ""
    }

    pub fn fwd_opt(self, i: i64) -> Option[str] {
        self.raw_opt(i)
    }

    pub fn raw_opt(self, i: i64) -> Option[str] {
        if i < 0 {
            Option.None
        } else {
            Option.Some(str.from_i64(self.base + i))
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers for MIR & RSS verification
// ---------------------------------------------------------------------------

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

fn resident_kb() -> i64 with fs.Read {
    let status = fs.read_text("/proc/self/status")
    let at = str.find(status, "VmRSS:")
    if at < 0 {
        return 0
    }
    let end = str.find_from(status, " kB", at)
    if end < 0 {
        return 0
    }
    str.parse_i64_or(str.trim(str.slice(status, at + 6, end)), 0)
}

fn mir_fn_body(mir_text: str, fn_name: str) -> str {
    let header = str.concat("fn @", str.concat(fn_name, "("))
    let start = str.find(mir_text, header)
    if start < 0 {
        return ""
    }
    let next = str.find_from(mir_text, "\nfn @", start + header.len())
    if next < 0 {
        str.slice(mir_text, start, mir_text.len())
    } else {
        str.slice(mir_text, start, next)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "single-hop, multi-hop, reverse-order, and enum owned-str forwarding" {
    let label = Label { base: 100000 }
    let rev = RevLabel { base: 200000 }
    for i in 0..200 {
        let s1 = label.fwd1(i)
        let s3 = label.fwd3(i)
        let sl = label.via_local(i)
        let se = label.via_early_return(i)
        let sr = rev.top(i)
        assert s1.len() == 6
        assert str.eq(s1, s3)
        assert str.eq(s1, sl)
        assert str.eq(s1, se)
        assert sr.len() == 6
        // Inline temporaries (discarded / consumed directly)
        assert label.fwd3(i).len() == 6
        assert Label { base: 100000 }.fwd2(i).len() == 6
        assert RevLabel { base: 300000 }.top(i).len() == 6
    }
    assert str.eq(label.via_early_return(-1), "")
    assert str.eq(label.mixed_if(true, 1), "")
    assert str.eq(label.mixed_if(false, 1), "100001")
    assert str.eq(label.mixed_match(0), "zero")
    assert str.eq(label.mixed_match(2), "100002")
    assert str.eq(label.mixed_match_local(0), "zero")
    assert str.eq(label.mixed_match_local(3), "100003")

    // Enum multi-hop forwarding & mixed literal arm
    let t_num = Tag.Num(123456)
    let t_pfx = Tag.Prefix("abc")
    let t_empty = Tag.Empty
    for _ in 0..100 {
        let a = t_num.fwd_top()
        let b = t_pfx.fwd_top()
        let c = t_empty.fwd_top()
        assert str.eq(a, "123456")
        assert str.eq(b, "p:abc")
        assert str.eq(c, "")
        assert Tag.Num(654321).fwd_top().len() == 6
    }
}

test "generic structs, non-self receivers, chains, and Option[str] forwarding" {
    g_borrowed_heap = str.repeat("abcdefgh", 8)
    let w = Wrap[i64] { val: 7 }
    assert str.eq(w.get_str(), "100000")

    let ho = Holder[OwnedItem] { item: OwnedItem { base: 100000 } }
    let hb = Holder[BorrowedItem] { item: BorrowedItem { tag: 1 } }
    for i in 0..100 {
        let so = ho.fwd(i)
        assert so.len() == 6
        let sb = hb.fwd(i)
        assert str.eq(sb, expected_64())
    }
    churn()
    assert str.eq(g_borrowed_heap, expected_64())

    let label = Label { base: 100000 }
    let outer = Outer { child: label }
    var items: Vec[Label] = Vec.new()
    items.push(Label { base: 100000 })
    for i in 0..50 {
        assert str.eq(free_forward(label, i), label.render(i))
        assert str.eq(local_forward(i), label.render(i))
        assert str.eq(outer.via_field(i), label.render(i))
        assert str.eq(outer.via_chain(i), label.render(i))
        assert str.eq(outer.via_static(i), label.render(i))
        assert str.eq(outer.via_vec_idx(items, i), label.render(i))
        assert str.eq(outer.via_for(items, i), label.render(i))
    }

    let oh = OptHolder { base: 100000 }
    for i in 0..100 {
        assert oh.fwd_or_empty(i).len() == 6
        assert str.eq(oh.fwd_or_empty(-1), "")
    }
}

test "soundness: borrowed fields, mixed branches, shadowing, CStr.to_str, and dyn Trait never double-free" {
    g_borrowed_heap = str.repeat("abcdefgh", 8)
    let heap_name = str.repeat("abcdefgh", 8)
    let named = Named { name: heap_name, base: 100000 }
    let cs = CStr.from_str(expected_64()).unwrap()

    for i in 0..32 {
        let b1 = named.borrow_name()
        let b2 = named.fwd_borrow()
        let b3 = named.borrow_static()
        let b4 = named.fwd_borrow_static()
        let b5 = named.to_str()
        let b6 = named.fwd_to_str()
        let b7 = named.mixed_borrow(true, i)
        let b8 = named.mixed_borrow(false, i)
        let b9 = named.coalesce_borrow_early(Option.None)
        let b10 = named.coalesce_borrow_early(Option.Some(i))
        let b11 = named.shadow_take_param(str.repeat("XXXXXXXX", 8))
        let b12 = named.shadow_helper_local(i)
        let b13 = wrap_cstr_to_str(cs)
        assert str.eq(b1, expected_64())
        assert str.eq(b2, expected_64())
        assert str.eq(b3, expected_64())
        assert str.eq(b4, expected_64())
        assert str.eq(b5, expected_64())
        assert str.eq(b6, expected_64())
        assert str.eq(b7, expected_64())
        assert b8.len() == 6
        assert str.eq(b9, expected_64())
        assert b10.len() == 6
        assert str.eq(b11, expected_64())
        assert str.eq(b12, expected_64())
        assert str.eq(b13, expected_64())
    }
    churn()
    assert str.eq(named.name, expected_64())
    assert str.eq(g_borrowed_heap, expected_64())
    assert str.eq(cs.to_str(), expected_64())

    // Dynamic dispatch (`dyn Trait`) mixing owned and borrowed implementors
    let d_own: dyn Renderable = OwnedItem { base: 100000 }
    let d_bor: dyn Renderable = BorrowedItem { tag: 1 }
    for i in 0..32 {
        let r1 = fwd_dyn(d_own, i)
        let r2 = fwd_dyn(d_bor, i)
        assert r1.len() == 6
        assert str.eq(r2, expected_64())
    }
    churn()
    assert str.eq(g_borrowed_heap, expected_64())

    // Stdlib method forwarding sanity (Cli, MemFs, CsvDoc)
    var cli = Cli.new("app", "1.0", "desc")
    var args = StrVec.new()
    args.push("build")
    let _ = cli.parse_args(args)
    var mfs = MemFs.new()
    mfs.write("/hello.txt", "world")
    let doc = csv.parse_with_headers("a,b\n1,hello\n")
    for _ in 0..100 {
        assert str.eq(cli.subcommand(), "build")
        assert str.eq(cli.pos(0), "build")
        assert str.eq(mfs.read("/hello.txt"), "world")
        assert str.eq(doc.get_by_header(0, "b"), "hello")
    }
}

test "emit-mir confirms grace_str_free on forwarded owned methods and omits it on borrowed/dyn" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_issue89_mir_", str.from_i64(sys.pid())))
    let _ = fs.mkdir_all(dir)
    let helper_path = fs.path_join(dir, "helper.grace")
    let src_path = fs.path_join(dir, "probe.grace")
    let mir_path = fs.path_join(dir, "probe.mir")
    let cache_dir = fs.path_join(dir, "cache")
    let _ = fs.mkdir_all(cache_dir)

    let helper_src =
        "use std.str\n" +
        "pub struct CrossHelper { base: i64 }\n" +
        "impl CrossHelper {\n" +
        "    pub fn new(base: i64) -> CrossHelper { CrossHelper { base: base } }\n" +
        "    pub fn make_static(n: i64) -> str { str.from_i64(n) }\n" +
        "    pub fn fwd(self, i: i64) -> str { self.render(i) }\n" +
        "    pub fn render(self, i: i64) -> str { str.from_i64(self.base + i) }\n" +
        "}\n"

    let probe =
        "use std.str\n" +
        "use std.ffi.{CStr}\n" +
        "use helper\n" +
        "static mut g_bor: str = \"abc\"\n" +
        "struct RevLabel { base: i64 }\n" +
        "impl RevLabel {\n" +
        "    pub fn top(self, i: i64) -> str { self.mid(i) }\n" +
        "    pub fn mid(self, i: i64) -> str { self.leaf(i) }\n" +
        "    pub fn leaf(self, i: i64) -> str { str.from_i64(self.base + i) }\n" +
        "}\n" +
        "struct CrossWrap { h: helper.CrossHelper }\n" +
        "impl CrossWrap {\n" +
        "    pub fn fwd_inst(self, i: i64) -> str { self.h.fwd(i) }\n" +
        "    pub fn fwd_static(self, i: i64) -> str { helper.CrossHelper.make_static(i) }\n" +
        "}\n" +
        "enum Tag { Num(i64), Empty }\n" +
        "impl Tag {\n" +
        "    pub fn fwd(self) -> str { self.render() }\n" +
        "    pub fn render(self) -> str { match self { Tag.Num(n) => str.from_i64(n), Tag.Empty => \"\" } }\n" +
        "}\n" +
        "trait Renderable { fn render_val(self, i: i64) -> str }\n" +
        "struct OwnedItem { base: i64 }\n" +
        "impl Renderable for OwnedItem { fn render_val(self, i: i64) -> str { str.from_i64(self.base + i) } }\n" +
        "struct BorrowedItem { tag: i64 }\n" +
        "impl Renderable for BorrowedItem { fn render_val(self, _i: i64) -> str { g_bor } }\n" +
        "struct Holder[T: Renderable] { item: T }\n" +
        "impl[T: Renderable] Holder[T] { pub fn fwd(self, i: i64) -> str { self.item.render_val(i) } }\n" +
        "struct Named { name: str, base: i64 }\n" +
        "impl Named {\n" +
        "    pub fn borrow_name(self) -> str of(self) { self.name }\n" +
        "    pub fn fwd_borrow(self) -> str of(self) { self.borrow_name() }\n" +
        "    pub fn borrow_static(self) -> str { g_bor }\n" +
        "    pub fn fwd_borrow_static(self) -> str { self.borrow_static() }\n" +
        "    pub fn mixed_borrow(self, flag: bool, i: i64) -> str { if flag { g_bor } else { str.from_i64(self.base + i) } }\n" +
        "    pub fn shadow_helper(self, i: i64) -> str { let h = BorrowedItem { tag: 1 }; let s = h.render_val(i); let h = OwnedItem { base: self.base }; let _ = h.render_val(i); s }\n" +
        "}\n" +
        "fn free_fwd(other: RevLabel, i: i64) -> str { other.top(i) }\n" +
        "fn fwd_cstr(c: CStr) -> str { c.to_str() }\n" +
        "fn fwd_dyn(d: dyn Renderable, i: i64) -> str { d.render_val(i) }\n" +
        "@noinline fn caller_fwd(l: RevLabel, i: i64) -> i64 { let s = l.top(i); s.len() }\n" +
        "@noinline fn caller_cross_inst(w: CrossWrap, i: i64) -> i64 { let s = w.fwd_inst(i); s.len() }\n" +
        "@noinline fn caller_cross_static(w: CrossWrap, i: i64) -> i64 { let s = w.fwd_static(i); s.len() }\n" +
        "@noinline fn caller_enum(t: Tag) -> i64 { let s = t.fwd(); s.len() }\n" +
        "@noinline fn caller_gen_owned(h: Holder[OwnedItem], i: i64) -> i64 { let s = h.fwd(i); s.len() }\n" +
        "@noinline fn caller_gen_borrow(h: Holder[BorrowedItem], i: i64) -> i64 { let s = h.fwd(i); s.len() }\n" +
        "@noinline fn caller_other(l: RevLabel, i: i64) -> i64 { let s = free_fwd(l, i); s.len() }\n" +
        "@noinline fn caller_borrow(n: Named) -> i64 { let s = n.fwd_borrow(); s.len() }\n" +
        "@noinline fn caller_borrow_static(n: Named) -> i64 { let s = n.fwd_borrow_static(); s.len() }\n" +
        "@noinline fn caller_mixed_borrow(n: Named, flag: bool, i: i64) -> i64 { let s = n.mixed_borrow(flag, i); s.len() }\n" +
        "@noinline fn caller_shadow_helper(n: Named, i: i64) -> i64 { let s = n.shadow_helper(i); s.len() }\n" +
        "@noinline fn caller_cstr(c: CStr) -> i64 { let s = fwd_cstr(c); s.len() }\n" +
        "@noinline fn caller_dyn(d: dyn Renderable, i: i64) -> i64 { let s = fwd_dyn(d, i); s.len() }\n" +
        "fn main() {\n" +
        "    let l = RevLabel { base: 100000 }\n" +
        "    let w = CrossWrap { h: helper.CrossHelper.new(100000) }\n" +
        "    let n = Named { name: \"abc\", base: 100000 }\n" +
        "    let c = CStr.from_str(\"abc\").unwrap()\n" +
        "    let ho = Holder[OwnedItem] { item: OwnedItem { base: 100000 } }\n" +
        "    let hb = Holder[BorrowedItem] { item: BorrowedItem { tag: 1 } }\n" +
        "    let d1: dyn Renderable = OwnedItem { base: 100000 }\n" +
        "    let d2: dyn Renderable = BorrowedItem { tag: 1 }\n" +
        "    let total = caller_fwd(l, 1) + caller_cross_inst(w, 1) + caller_cross_static(w, 1) + caller_enum(Tag.Num(100)) + caller_gen_owned(ho, 1) + caller_gen_borrow(hb, 1) + caller_other(l, 1) + caller_borrow(n) + caller_borrow_static(n) + caller_mixed_borrow(n, true, 1) + caller_shadow_helper(n, 1) + caller_cstr(c) + caller_dyn(d1, 1) + caller_dyn(d2, 1)\n" +
        "    assert total > 0\n" +
        "}\n"

    let _ = fs.write_text(helper_path, helper_src)
    let _ = fs.write_text(src_path, probe)
    var argv = StrVec.new()
    argv.push(grace_bin())
    argv.push("build")
    argv.push("--emit-mir")
    argv.push(src_path)
    argv.push("-o")
    argv.push(mir_path)
    var cmd = sys.Command.from_argv(argv)
    cmd.env("GRACE_NO_CACHE", "1")
    cmd.env("GRACE_CACHE_DIR", cache_dir)
    cmd.stdout(sys.STDIO_NULL)
    cmd.stderr(sys.STDIO_NULL)
    var child = cmd.spawn()
    assert child.is_valid()
    let rc = child.wait()
    child.close_pipes()
    assert rc == 0

    let mir_text = fs.read_text(mir_path)
    assert mir_text.len() > 0

    // Forwarded owned-str callers MUST emit grace_str_free
    assert str.contains(mir_fn_body(mir_text, "caller_fwd"), "grace_str_free")
    assert str.contains(mir_fn_body(mir_text, "caller_cross_inst"), "grace_str_free")
    assert str.contains(mir_fn_body(mir_text, "caller_cross_static"), "grace_str_free")
    assert str.contains(mir_fn_body(mir_text, "caller_enum"), "grace_str_free")
    assert str.contains(mir_fn_body(mir_text, "caller_gen_owned"), "grace_str_free")
    assert str.contains(mir_fn_body(mir_text, "caller_other"), "grace_str_free")

    // Borrowed, mixed-borrowed, shadowed-borrowed, CStr.to_str, and dyn Trait callers MUST NOT emit grace_str_free
    assert !str.contains(mir_fn_body(mir_text, "caller_gen_borrow"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_borrow"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_borrow_static"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_mixed_borrow"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_shadow_helper"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_cstr"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_dyn"), "grace_str_free")

    let _ = fs.remove_all(dir)
}

test "sustained 120k-iteration forwarded owned-str loop has bounded RSS" {
    let label = Label { base: 100000 }
    let rev = RevLabel { base: 100000 }
    let outer = Outer { child: label }
    let ho = Holder[OwnedItem] { item: OwnedItem { base: 100000 } }
    let tag = Tag.Num(100000)
    let oh = OptHolder { base: 100000 }
    var sum: i64 = 0
    var before: i64 = 0
    for i in 0..125000 {
        if i == 5000 {
            before = resident_kb()
        }
        let s1 = label.fwd3(i)
        let s2 = rev.top(i)
        let s3 = outer.via_chain(i)
        let s4 = ho.fwd(i)
        let s5 = free_forward(label, i)
        let s6 = tag.fwd_top()
        let s7 = oh.fwd_or_empty(i)
        sum += s1.len() + s2.len() + s3.len() + s4.len() + s5.len() + s6.len() + s7.len() + label.fwd1(i).len()
    }
    assert sum == 125000 * 48
    if before > 0 {
        let delta = resident_kb() - before
        assert delta <= 256
    }
}
