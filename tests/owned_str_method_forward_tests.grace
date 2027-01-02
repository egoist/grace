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

impl OwnedItem {
    pub fn opt_val(self, i: i64) -> Option[str] {
        Option.Some(str.from_i64(self.base + i))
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

impl BorrowedItem {
    pub fn opt_val(self, _i: i64) -> Option[str] {
        Option.Some(g_borrowed_heap)
    }
}

struct StaticBorrowedItem {
    tag: i64,
}

impl Renderable for StaticBorrowedItem {
    fn render_val(self, _i: i64) -> str {
        "static_rodata_item_payload_0123456789abcdef0123456789abcdef"
    }
}

impl StaticBorrowedItem {
    pub fn opt_val(self, _i: i64) -> Option[str] {
        Option.Some("static_rodata_opt_payload_0123456789abcdef0123456789abcdef")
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

    pub fn borrow_name_via_var(self) -> str of(self) {
        var s = self.name
        s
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
// 7. Adversarial memory-safety regression helpers (Findings #1-#8)
// ---------------------------------------------------------------------------

// Finding #2: two enums sharing unqualified variant name `Wrap`, iterated via custom `next()`
enum AdvE1 {
    Wrap(OwnedItem),
}

enum AdvE2 {
    Wrap(BorrowedItem),
}

enum AdvE3 {
    Wrap(StaticBorrowedItem),
}

// Reverse declaration order: `BorrowedItem` enum first, `OwnedItem` enum last,
// exercising both `g_ml_var_fb_enum` (first-wins) and `g_mod_var_i` (last-wins).
enum AdvE4 {
    WrapRev(StaticBorrowedItem),
}

enum AdvE5 {
    WrapRev(OwnedItem),
}

struct AdvE4Iter {
    done: bool,
}

impl AdvE4Iter {
    pub fn next(mut self) -> Option[AdvE4] {
        if self.done {
            return Option.None
        }
        self.done = true
        Option.Some(AdvE4.WrapRev(StaticBorrowedItem { tag: 1 }))
    }
}

struct AdvE2Iter {
    done: bool,
}

impl AdvE2Iter {
    pub fn next(mut self) -> Option[AdvE2] {
        if self.done {
            return Option.None
        }
        self.done = true
        Option.Some(AdvE2.Wrap(BorrowedItem { tag: 1 }))
    }
}

struct AdvE3Iter {
    done: bool,
}

impl AdvE3Iter {
    pub fn next(mut self) -> Option[AdvE3] {
        if self.done {
            return Option.None
        }
        self.done = true
        Option.Some(AdvE3.Wrap(StaticBorrowedItem { tag: 1 }))
    }
}

// Zero-shadowing (no outer `h`): unqualified `.Wrap(h)` on `scr_en == 0` must NOT fall back to `AdvE1`.
fn adv_zero_shadow_heap_iter() -> str {
    let _keep_e1 = AdvE1.Wrap(OwnedItem { base: 100000 })
    var it = AdvE2Iter { done: false }
    for e in it {
        match e {
            .Wrap(h) => return h.render_val(0)
        }
    }
    str.from_i64(100000)
}

fn adv_zero_shadow_rodata_iter() -> str {
    let _keep_e1 = AdvE1.Wrap(OwnedItem { base: 100000 })
    var it = AdvE3Iter { done: false }
    for e in it {
        match e {
            .Wrap(h) => return h.render_val(0)
        }
    }
    str.from_i64(100000)
}

fn adv_zero_shadow_rev_rodata_iter() -> str {
    let _keep_e5 = AdvE5.WrapRev(OwnedItem { base: 100000 })
    var it = AdvE4Iter { done: false }
    for e in it {
        match e {
            .WrapRev(h) => return h.render_val(0)
        }
    }
    str.from_i64(100000)
}

fn adv_opt_zero_shadow_rodata_iter() -> Option[str] {
    let _keep_e1 = AdvE1.Wrap(OwnedItem { base: 100000 })
    var it = AdvE3Iter { done: false }
    for e in it {
        match e {
            .Wrap(h) => return h.opt_val(0)
        }
    }
    Option.Some(str.from_i64(100000))
}

// Outer `let h = OwnedItem` shadowed by unresolved `.Wrap(h)` must fail closed.
fn adv_outer_shadow_heap_iter() -> str {
    let h = OwnedItem { base: 100000 }
    var it = AdvE2Iter { done: false }
    for e in it {
        match e {
            .Wrap(h) => return h.render_val(0)
        }
    }
    h.render_val(0)
}

fn adv_outer_shadow_rodata_iter() -> str {
    let h = OwnedItem { base: 100000 }
    var it = AdvE3Iter { done: false }
    for e in it {
        match e {
            .Wrap(h) => return h.render_val(0)
        }
    }
    h.render_val(0)
}

// Finding #3: `while is`, `try ... catch h`, and `if is && rhs` shadowing
fn eat_str(_s: str) -> bool {
    true
}

fn eat_opt(_o: Option[str]) -> bool {
    true
}

fn throw_borrowed_item() -> i64 throws BorrowedItem {
    throw BorrowedItem { tag: 1 }
}

fn throw_static_item() -> i64 throws StaticBorrowedItem {
    throw StaticBorrowedItem { tag: 1 }
}

fn adv_while_is_borrowed(opt: Option[BorrowedItem]) -> str {
    let h = OwnedItem { base: 100000 }
    while opt is Option.Some(h) {
        return h.render_val(0)
    }
    h.render_val(0)
}

fn adv_while_is_rodata(opt: Option[StaticBorrowedItem]) -> str {
    let h = OwnedItem { base: 100000 }
    while opt is Option.Some(h) {
        return h.render_val(0)
    }
    h.render_val(0)
}

fn adv_catch_borrowed() -> str {
    let h = OwnedItem { base: 100000 }
    let _ = throw_borrowed_item() catch h => {
        return h.render_val(0)
    }
    h.render_val(0)
}

fn adv_catch_rodata() -> str {
    let h = OwnedItem { base: 100000 }
    let _ = throw_static_item() catch h => {
        return h.render_val(0)
    }
    h.render_val(0)
}

fn adv_if_and_rhs_borrowed(opt: Option[BorrowedItem]) -> str {
    let h = OwnedItem { base: 100000 }
    if opt is Option.Some(h) && eat_str(return h.render_val(0)) {
        return h.render_val(0)
    }
    h.render_val(0)
}

fn adv_if_and_rhs_rodata(opt: Option[StaticBorrowedItem]) -> str {
    let h = OwnedItem { base: 100000 }
    if opt is Option.Some(h) && eat_str(return h.render_val(0)) {
        return h.render_val(0)
    }
    h.render_val(0)
}

// Finding #4: `Option[str]` shadowing across match arm, match guard, if is, if is && rhs, for, while is, catch
fn adv_opt_match_arm_borrowed(opt: Option[BorrowedItem]) -> Option[str] {
    let h = OwnedItem { base: 100000 }
    match opt {
        Option.Some(h) => return h.opt_val(0)
        Option.None => {}
    }
    h.opt_val(0)
}

fn adv_opt_match_arm_rodata(opt: Option[StaticBorrowedItem]) -> Option[str] {
    let h = OwnedItem { base: 100000 }
    match opt {
        Option.Some(h) => return h.opt_val(0)
        Option.None => {}
    }
    h.opt_val(0)
}

fn adv_opt_match_guard_borrowed(opt: Option[BorrowedItem]) -> Option[str] {
    let h = OwnedItem { base: 100000 }
    match opt {
        Option.Some(h) if eat_opt(return h.opt_val(0)) => {}
        _ => {}
    }
    h.opt_val(0)
}

fn adv_opt_match_guard_rodata(opt: Option[StaticBorrowedItem]) -> Option[str] {
    let h = OwnedItem { base: 100000 }
    match opt {
        Option.Some(h) if eat_opt(return h.opt_val(0)) => {}
        _ => {}
    }
    h.opt_val(0)
}

fn adv_opt_match_guard_is_rodata(flag: bool, opt: Option[StaticBorrowedItem]) -> Option[str] {
    let h = OwnedItem { base: 100000 }
    match flag {
        true if opt is Option.Some(h) => return h.opt_val(0)
        _ => {}
    }
    h.opt_val(0)
}

fn adv_opt_if_is_borrowed(opt: Option[BorrowedItem]) -> Option[str] {
    let h = OwnedItem { base: 100000 }
    if opt is Option.Some(h) {
        return h.opt_val(0)
    }
    h.opt_val(0)
}

fn adv_opt_if_is_rodata(opt: Option[StaticBorrowedItem]) -> Option[str] {
    let h = OwnedItem { base: 100000 }
    if opt is Option.Some(h) {
        return h.opt_val(0)
    }
    h.opt_val(0)
}

fn adv_opt_if_and_borrowed(opt: Option[BorrowedItem]) -> Option[str] {
    let h = OwnedItem { base: 100000 }
    if opt is Option.Some(h) && eat_opt(return h.opt_val(0)) {
        return h.opt_val(0)
    }
    h.opt_val(0)
}

fn adv_opt_if_and_rodata(opt: Option[StaticBorrowedItem]) -> Option[str] {
    let h = OwnedItem { base: 100000 }
    if opt is Option.Some(h) && eat_opt(return h.opt_val(0)) {
        return h.opt_val(0)
    }
    h.opt_val(0)
}

fn adv_opt_for_borrowed(items: Vec[BorrowedItem]) -> Option[str] {
    let h = OwnedItem { base: 100000 }
    for h in items {
        return h.opt_val(0)
    }
    h.opt_val(0)
}

fn adv_opt_for_rodata(items: Vec[StaticBorrowedItem]) -> Option[str] {
    let h = OwnedItem { base: 100000 }
    for h in items {
        return h.opt_val(0)
    }
    h.opt_val(0)
}

fn adv_opt_while_is_borrowed(opt: Option[BorrowedItem]) -> Option[str] {
    let h = OwnedItem { base: 100000 }
    while opt is Option.Some(h) {
        return h.opt_val(0)
    }
    h.opt_val(0)
}

fn adv_opt_while_is_rodata(opt: Option[StaticBorrowedItem]) -> Option[str] {
    let h = OwnedItem { base: 100000 }
    while opt is Option.Some(h) {
        return h.opt_val(0)
    }
    h.opt_val(0)
}

fn adv_opt_catch_borrowed() -> Option[str] {
    let h = OwnedItem { base: 100000 }
    let _ = throw_borrowed_item() catch h => {
        return h.opt_val(0)
    }
    h.opt_val(0)
}

fn adv_opt_catch_rodata() -> Option[str] {
    let h = OwnedItem { base: 100000 }
    let _ = throw_static_item() catch h => {
        return h.opt_val(0)
    }
    h.opt_val(0)
}

// Finding #5: `with sim.seed(opt ?? return ...)` and `html { span { {opt ?? return ...} } }`
fn adv_with_seed_borrowed(opt: Option[i64]) -> str {
    with sim.seed(opt ?? return g_borrowed_heap) {
        let _ = 1
    }
    str.from_i64(100000)
}

fn adv_with_seed_rodata(opt: Option[i64]) -> str {
    with sim.seed(opt ?? return "static_rodata_with_seed_0123456789abcdef0123456789abcdef") {
        let _ = 1
    }
    str.from_i64(100000)
}

fn adv_html_interp_borrowed(opt: Option[i64]) -> str {
    let _ = html {
        span {
            {opt ?? return g_borrowed_heap}
        }
    }
    str.from_i64(100000)
}

fn adv_html_interp_rodata(opt: Option[i64]) -> str {
    let _ = html {
        span {
            {opt ?? return "static_rodata_html_interp_0123456789abcdef0123456789abcdef"}
        }
    }
    str.from_i64(100000)
}

fn adv_opt_with_seed_borrowed(opt: Option[i64]) -> Option[str] {
    let b = BorrowedItem { tag: 1 }
    with sim.seed(opt ?? return b.opt_val(0)) {
        let _ = 1
    }
    Option.Some(str.from_i64(100000))
}

fn adv_opt_html_interp_borrowed(opt: Option[i64]) -> Option[str] {
    let b = BorrowedItem { tag: 1 }
    let _ = html {
        span {
            {opt ?? return b.opt_val(0)}
        }
    }
    Option.Some(str.from_i64(100000))
}

// Finding #6: custom struct `slice` (`self[0..3]`) & `add` (`self + other`) returning borrowed `str`
struct BorrowedOps {
    tag: i64,
}

impl BorrowedOps {
    pub fn slice(self, _lo: i64, _hi: i64) -> str {
        g_borrowed_heap
    }

    pub fn add(self, _other: BorrowedOps) -> str {
        g_borrowed_heap
    }
}

struct StaticOps {
    tag: i64,
}

impl StaticOps {
    pub fn slice(self, _lo: i64, _hi: i64) -> str {
        "static_rodata_custom_slice_0123456789abcdef0123456789abcdef"
    }

    pub fn add(self, _other: StaticOps) -> str {
        "static_rodata_custom_add_0123456789abcdef0123456789abcdef"
    }
}

fn adv_custom_slice_borrowed(x: BorrowedOps) -> str {
    x[0..3]
}

fn adv_custom_add_borrowed(a: BorrowedOps, b: BorrowedOps) -> str {
    a + b
}

fn adv_custom_slice_rodata(x: StaticOps) -> str {
    x[0..3]
}

fn adv_custom_add_rodata(a: StaticOps, b: StaticOps) -> str {
    a + b
}

fn adv_custom_slice_local_rodata(x: StaticOps) -> str {
    let s = x[0..3]
    s
}

fn adv_custom_add_local_rodata(a: StaticOps, b: StaticOps) -> str {
    let s = a + b
    s
}

fn adv_custom_slice_opt_borrowed(x: BorrowedOps) -> Option[str] {
    Option.Some(x[0..3])
}

fn adv_custom_add_opt_borrowed(a: BorrowedOps, b: BorrowedOps) -> Option[str] {
    Option.Some(a + b)
}

// Finding #7: pure-literal local and `of(self)` + `var s = self.name; s`
fn adv_pure_lit_local() -> str {
    let s = "static_pure_literal_local"
    s
}

fn adv_pure_lit_opt_local() -> Option[str] {
    let s = "static_pure_literal_opt_local"
    Option.Some(s)
}

// ---------------------------------------------------------------------------
// 8. Adversarial re-review regression helpers (Findings #1-#6, e1-e14)
// ---------------------------------------------------------------------------

enum BoxOwn {
    Val(OwnedItem),
}

enum BoxBor {
    Val(BorrowedItem),
    Alt(BorrowedItem),
}

enum BoxStat {
    Val(StaticBorrowedItem),
    Alt(StaticBorrowedItem),
}

fn throw_owned_str_borrowed(do_throw: bool) -> str throws BorrowedItem {
    if do_throw {
        throw BorrowedItem { tag: 1 }
    }
    str.from_i64(100000)
}

fn throw_owned_str_static(do_throw: bool) -> str throws StaticBorrowedItem {
    if do_throw {
        throw StaticBorrowedItem { tag: 1 }
    }
    str.from_i64(100000)
}

// e1: `if` then-block / else-block `let` shadowing outer `OwnedItem`
// Note: `s` is a non-returned local so `ml_emit_let` emits `grace_str_free(s)` immediately on scope exit
// if lowering ever mis-infers `s` as owned (instantly crashing on `.rodata` or corrupting `g_borrowed_heap`).
fn e1_rodata(flag: bool, expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let s = if flag {
        let h = StaticBorrowedItem { tag: 1 }
        h.render_val(0)
    } else {
        "static"
    }
    assert str.eq(s, expect)
    let _ = h.base
    s.len()
}

fn e1_bor(flag: bool, expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let s = if flag {
        let h = BorrowedItem { tag: 1 }
        h.render_val(0)
    } else {
        "static"
    }
    assert str.eq(s, expect)
    let _ = h.base
    s.len()
}

fn e1_else_rodata(flag: bool, expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let s = if flag {
        "static"
    } else {
        let h = StaticBorrowedItem { tag: 1 }
        h.render_val(0)
    }
    assert str.eq(s, expect)
    let _ = h.base
    s.len()
}

// e2: `if opt is Option.Some(h)` shadowing outer `OwnedItem`
fn e2_rodata(opt: Option[StaticBorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let s = if opt is Option.Some(h) {
        h.render_val(0)
    } else {
        "static"
    }
    assert str.eq(s, expect)
    let _ = h.base
    s.len()
}

fn e2_bor(opt: Option[BorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let s = if opt is Option.Some(h) {
        h.render_val(0)
    } else {
        "static"
    }
    assert str.eq(s, expect)
    let _ = h.base
    s.len()
}

// e3: `match` guard `if opt is Option.Some(h)` shadowing outer `OwnedItem`
fn e3_rodata(flag: bool, opt: Option[StaticBorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let s = match flag {
        true if opt is Option.Some(h) => h.render_val(0)
        _ => "static"
    }
    assert str.eq(s, expect)
    let _ = h.base
    s.len()
}

fn e3_bor(flag: bool, opt: Option[BorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let s = match flag {
        true if opt is Option.Some(h) => h.render_val(0)
        _ => "static"
    }
    assert str.eq(s, expect)
    let _ = h.base
    s.len()
}

// e4: inner block `let opt = BoxBor/BoxStat.Val(...)` consumed only in `if opt is Box*.Val(v)`
fn e4_rodata(expect: str) -> i64 {
    let opt = BoxOwn.Val(OwnedItem { base: 100000 })
    let v = OwnedItem { base: 100000 }
    let s = {
        let opt = BoxStat.Val(StaticBorrowedItem { tag: 1 })
        if opt is BoxStat.Val(v) {
            v.render_val(0)
        } else {
            "static"
        }
    }
    assert str.eq(s, expect)
    let _ = opt
    let _ = v.base
    s.len()
}

fn e4_bor(expect: str) -> i64 {
    let opt = BoxOwn.Val(OwnedItem { base: 100000 })
    let v = OwnedItem { base: 100000 }
    let s = {
        let opt = BoxBor.Val(BorrowedItem { tag: 1 })
        if opt is BoxBor.Val(v) {
            v.render_val(0)
        } else {
            "static"
        }
    }
    assert str.eq(s, expect)
    let _ = opt
    let _ = v.base
    s.len()
}

fn e4_opt_rodata(expect: str) -> i64 {
    let opt = BoxOwn.Val(OwnedItem { base: 100000 })
    let v = OwnedItem { base: 100000 }
    let res = {
        let opt = BoxStat.Val(StaticBorrowedItem { tag: 1 })
        if opt is BoxStat.Val(v) {
            v.opt_val(0)
        } else {
            Option[str].None
        }
    }
    let text = res ?? ""
    assert str.eq(text, expect)
    let _ = opt
    let _ = v.base
    text.len()
}

fn e4_opt_bor(expect: str) -> i64 {
    let opt = BoxOwn.Val(OwnedItem { base: 100000 })
    let v = OwnedItem { base: 100000 }
    let res = {
        let opt = BoxBor.Val(BorrowedItem { tag: 1 })
        if opt is BoxBor.Val(v) {
            v.opt_val(0)
        } else {
            Option[str].None
        }
    }
    let text = res ?? ""
    assert str.eq(text, expect)
    let _ = opt
    let _ = v.base
    text.len()
}

// e5: inner block `let opt = BoxStat/BoxBor.Val(...)` consumed only in `match` guard
fn e5_rodata(expect: str) -> i64 {
    let opt = BoxOwn.Val(OwnedItem { base: 100000 })
    let v = OwnedItem { base: 100000 }
    let s = {
        let opt = BoxStat.Val(StaticBorrowedItem { tag: 1 })
        match true {
            true if opt is BoxStat.Val(v) => v.render_val(0)
            _ => "static"
        }
    }
    assert str.eq(s, expect)
    let _ = opt
    let _ = v.base
    s.len()
}

fn e5_bor(expect: str) -> i64 {
    let opt = BoxOwn.Val(OwnedItem { base: 100000 })
    let v = OwnedItem { base: 100000 }
    let s = {
        let opt = BoxBor.Val(BorrowedItem { tag: 1 })
        match true {
            true if opt is BoxBor.Val(v) => v.render_val(0)
            _ => "static"
        }
    }
    assert str.eq(s, expect)
    let _ = opt
    let _ = v.base
    s.len()
}

// e6: `catch h => { h.render_val(0) }` with owned `str` try-branch and outer `OwnedItem`
fn e6_rodata(do_throw: bool, expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let s = throw_owned_str_static(do_throw) catch h => {
        h.render_val(0)
    }
    assert str.eq(s, expect)
    let _ = h.base
    s.len()
}

fn e6_bor(do_throw: bool, expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let s = throw_owned_str_borrowed(do_throw) catch h => {
        h.render_val(0)
    }
    assert str.eq(s, expect)
    let _ = h.base
    s.len()
}

// e7: `let opt = { let h = Static/BorrowedItem...; h.opt_val(0) }` (ml_opt_bits f < 0 NK_BLOCK)
fn e7_rodata(expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let opt = {
        let h = StaticBorrowedItem { tag: 1 }
        h.opt_val(0)
    }
    let text = opt ?? ""
    assert str.eq(text, expect)
    let _ = h.base
    text.len()
}

fn e7_bor(expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let opt = {
        let h = BorrowedItem { tag: 1 }
        h.opt_val(0)
    }
    let text = opt ?? ""
    assert str.eq(text, expect)
    let _ = h.base
    text.len()
}

fn e7_discard_rodata() {
    let h = OwnedItem { base: 100000 }
    let opt = {
        let h = StaticBorrowedItem { tag: 1 }
        h.opt_val(0)
    }
    let _ = h.base
    let _ = opt
}

fn e7_discard_bor() {
    let h = OwnedItem { base: 100000 }
    let opt = {
        let h = BorrowedItem { tag: 1 }
        h.opt_val(0)
    }
    let _ = h.base
    let _ = opt
}

// e8: `let opt = if opt_item is Option.Some(h) { h.opt_val(0) } else { Option[str].None }` (ml_opt_bits f < 0 NK_IF)
fn e8_rodata(opt_item: Option[StaticBorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let opt = if opt_item is Option.Some(h) {
        h.opt_val(0)
    } else {
        Option[str].None
    }
    let text = opt ?? ""
    assert str.eq(text, expect)
    let _ = h.base
    text.len()
}

fn e8_bor(opt_item: Option[BorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let opt = if opt_item is Option.Some(h) {
        h.opt_val(0)
    } else {
        Option[str].None
    }
    let text = opt ?? ""
    assert str.eq(text, expect)
    let _ = h.base
    text.len()
}

fn e8_discard_rodata(opt_item: Option[StaticBorrowedItem]) {
    let h = OwnedItem { base: 100000 }
    let opt = if opt_item is Option.Some(h) {
        h.opt_val(0)
    } else {
        Option[str].None
    }
    let _ = h.base
    let _ = opt
}

fn e8_discard_bor(opt_item: Option[BorrowedItem]) {
    let h = OwnedItem { base: 100000 }
    let opt = if opt_item is Option.Some(h) {
        h.opt_val(0)
    } else {
        Option[str].None
    }
    let _ = h.base
    let _ = opt
}

// e10: tuple inference with shadowing in `match` (arm pattern, diverging first arm, guard is-pat)
fn e10_tkinds_match_rodata(opt: Option[StaticBorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let tup = match opt {
        Option.Some(h) => (h, 1)
        Option.None => (StaticBorrowedItem { tag: 1 }, 2)
    }
    let s = tup.0.render_val(0)
    assert str.eq(s, expect)
    let _ = h.base
    let _ = tup.1
    s.len()
}

fn e10_tkinds_match_bor(opt: Option[BorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let tup = match opt {
        Option.None => return 0
        Option.Some(h) => (h, 1)
    }
    let s = tup.0.render_val(0)
    assert str.eq(s, expect)
    let _ = h.base
    let _ = tup.1
    s.len()
}

fn e10_tkinds_match_guard_rodata(flag: bool, opt: Option[StaticBorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let tup = match flag {
        true if opt is Option.Some(h) => (h, 1)
        _ => return 0
    }
    let s = tup.0.render_val(0)
    assert str.eq(s, expect)
    let _ = h.base
    let _ = tup.1
    s.len()
}

// e11: tuple inference with shadowing in `if is`
fn e11_tkinds_if_is_rodata(opt: Option[StaticBorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let tup = if opt is Option.Some(h) {
        (h, 1)
    } else {
        (StaticBorrowedItem { tag: 1 }, 2)
    }
    let s = tup.0.render_val(0)
    assert str.eq(s, expect)
    let _ = h.base
    let _ = tup.1
    s.len()
}

fn e11_tkinds_if_is_bor(opt: Option[BorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let tup = if opt is Option.Some(h) {
        (h, 1)
    } else {
        (BorrowedItem { tag: 1 }, 2)
    }
    let s = tup.0.render_val(0)
    assert str.eq(s, expect)
    let _ = h.base
    let _ = tup.1
    s.len()
}

// e12: Vec element type inference with shadowing in `if is` and `match` guard
fn e12_velem_if_is_rodata(opt: Option[StaticBorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let items = if opt is Option.Some(h) {
        [h]
    } else {
        [StaticBorrowedItem { tag: 1 }]
    }
    let s = items[0].render_val(0)
    assert str.eq(s, expect)
    let _ = h.base
    s.len()
}

fn e12_velem_if_is_bor(opt: Option[BorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let items = if opt is Option.Some(h) {
        [h]
    } else {
        [BorrowedItem { tag: 1 }]
    }
    let s = items[0].render_val(0)
    assert str.eq(s, expect)
    let _ = h.base
    s.len()
}

fn e12_velem_match_guard_rodata(flag: bool, opt: Option[StaticBorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let items = match flag {
        true if opt is Option.Some(h) => [h]
        _ => return 0
    }
    let s = items[0].render_val(0)
    assert str.eq(s, expect)
    let _ = h.base
    s.len()
}

// e13: `Option.Some(if ...)` payload with `then`-block `let` and `if is`
fn e13_opt_payload_let_rodata(flag: bool, expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let opt = Option.Some(
        if flag {
            let h = StaticBorrowedItem { tag: 1 }
            h.render_val(0)
        } else {
            "static"
        }
    )
    let text = opt ?? ""
    assert str.eq(text, expect)
    let _ = h.base
    text.len()
}

fn e13_opt_payload_let_bor(flag: bool, expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let opt = Option.Some(
        if flag {
            let h = BorrowedItem { tag: 1 }
            h.render_val(0)
        } else {
            "static"
        }
    )
    let text = opt ?? ""
    assert str.eq(text, expect)
    let _ = h.base
    text.len()
}

fn e13_opt_payload_if_is_rodata(opt_item: Option[StaticBorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let opt = Option.Some(
        if opt_item is Option.Some(h) {
            h.render_val(0)
        } else {
            "static"
        }
    )
    let text = opt ?? ""
    assert str.eq(text, expect)
    let _ = h.base
    text.len()
}

fn e13_opt_payload_discard_rodata(flag: bool, opt_item: Option[StaticBorrowedItem]) {
    let h = OwnedItem { base: 100000 }
    let o1 = Option.Some(
        if flag {
            let h = StaticBorrowedItem { tag: 1 }
            h.render_val(0)
        } else {
            "static"
        }
    )
    let o2 = Option.Some(
        if opt_item is Option.Some(h) {
            h.render_val(0)
        } else {
            "static"
        }
    )
    let _ = h.base
    let _ = o1
    let _ = o2
}

// e14: type tag inference with shadowing in `if is` and `match` guard + OR-pattern
fn e14_type_tag_if_is_rodata(opt: Option[StaticBorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let picked = if opt is Option.Some(h) {
        h
    } else {
        StaticBorrowedItem { tag: 1 }
    }
    let s = picked.render_val(0)
    assert str.eq(s, expect)
    let _ = h.base
    s.len()
}

fn e14_type_tag_if_is_bor(opt: Option[BorrowedItem], expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let picked = if opt is Option.Some(h) {
        h
    } else {
        BorrowedItem { tag: 1 }
    }
    let s = picked.render_val(0)
    assert str.eq(s, expect)
    let _ = h.base
    s.len()
}

fn e14_or_pat_match_rodata(b: BoxStat, expect: str) -> i64 {
    let h = OwnedItem { base: 100000 }
    let s = match b {
        BoxStat.Val(h) | BoxStat.Alt(h) => h.render_val(0)
    }
    assert str.eq(s, expect)
    let _ = h.base
    s.len()
}

// ---------------------------------------------------------------------------
// 9. Final 3 critical findings: ml_share_text (coalesce/try/with/match-ident),
//    escaping `take tmp: str` separate oslot, and guarded MF_OWNED_STR_MTH
// ---------------------------------------------------------------------------

struct StrBox {
    val: str,
}

fn id_borrow(s: str) -> str of(s) {
    s
}

fn always_fail_str() -> str throws i64 {
    throw 1
}

fn maybe_fail_str(do_throw: bool) -> str throws i64 {
    if do_throw {
        throw 1
    }
    "ok"
}

fn make_borrowed_opt(some: bool) -> Option[str] {
    if some {
        Option.Some(g_borrowed_heap)
    } else {
        Option.None
    }
}

// Bug #1: `ml_share_text` across BOP_COALESCE, match, if, try, with, and match-ident scrutinee
fn f1_coalesce_rhs_let() -> StrBox {
    let tmp = str.repeat("abcdefgh", 8)
    let s = "" ?? tmp
    StrBox { val: s }
}

fn f1_coalesce_rhs_direct() -> str {
    let tmp = str.repeat("abcdefgh", 8)
    id_borrow("" ?? tmp)
}

fn f1_coalesce_lhs_let() -> StrBox {
    let tmp = str.repeat("abcdefgh", 8)
    let s = tmp ?? "fallback"
    StrBox { val: s }
}

fn f1_coalesce_lhs_direct() -> str {
    let tmp = str.repeat("abcdefgh", 8)
    id_borrow(tmp ?? "fallback")
}

fn f1_coalesce_fail_let() -> StrBox {
    let tmp = str.repeat("abcdefgh", 8)
    let s = always_fail_str() ?? tmp
    StrBox { val: s }
}

fn f1_coalesce_fail_direct() -> str {
    let tmp = str.repeat("abcdefgh", 8)
    id_borrow(always_fail_str() ?? tmp)
}

fn f1_coalesce_opt_bor_let(some: bool) -> StrBox {
    let opt_borrowed = make_borrowed_opt(some)
    let tmp = str.repeat("abcdefgh", 8)
    let s = opt_borrowed ?? tmp
    StrBox { val: s }
}

fn f1_coalesce_opt_bor_direct(some: bool) -> str {
    let opt_borrowed = make_borrowed_opt(some)
    let tmp = str.repeat("abcdefgh", 8)
    id_borrow(opt_borrowed ?? tmp)
}

fn f1_match_coalesce() -> StrBox {
    let tmp = str.repeat("abcdefgh", 8)
    let s = match 0 {
        0 => "" ?? tmp
        _ => "static"
    }
    StrBox { val: s }
}

fn f1_if_coalesce(flag: bool) -> StrBox {
    let tmp = str.repeat("abcdefgh", 8)
    let s = if flag {
        "" ?? tmp
    } else {
        "static"
    }
    StrBox { val: s }
}

fn f1_match_ident_let() -> StrBox {
    let tmp = str.repeat("abcdefgh", 8)
    let s = match tmp {
        "nope" => "nope"
        x => x
    }
    StrBox { val: s }
}

fn f1_match_ident_direct() -> str {
    let tmp = str.repeat("abcdefgh", 8)
    match tmp {
        "nope" => "nope"
        x => x
    }
}

fn f1_match_ident_id() -> str {
    let tmp = str.repeat("abcdefgh", 8)
    id_borrow(
        match tmp {
            "nope" => "nope"
            x => x
        }
    )
}

fn f1_match_ident_box() -> StrBox {
    let tmp = str.repeat("abcdefgh", 8)
    StrBox {
        val: match tmp {
            "nope" => "nope"
            x => x
        },
    }
}

fn f1_try_wrap() -> StrBox throws i64 {
    let tmp = str.repeat("abcdefgh", 8)
    let s = try {
        let _ = maybe_fail_str(false)
        tmp
    }
    StrBox { val: s }
}

fn f1_with_wrap() -> StrBox {
    let tmp = str.repeat("abcdefgh", 8)
    let s = with sim.seed(7) {
        tmp
    }
    StrBox { val: s }
}

fn f1_non_aliasing_match() -> StrBox {
    let tmp = str.repeat("abcdefgh", 8)
    let s = match tmp {
        "a" => "1"
        _ => "2"
    }
    StrBox { val: s }
}

fn f1_non_aliasing_match_var() -> StrBox {
    var tmp = str.repeat("abcdefgh", 8)
    tmp = str.repeat("12345678", 8)
    let s = match tmp {
        "a" => "1"
        _ => "2"
    }
    StrBox { val: s }
}

// Bug #2: escaping `take tmp: str` parameters via match, if, catch, coalesce, and StrBox
fn f2_take_match(take tmp: str, k: i64) -> str {
    id_borrow(
        match k {
            0 => tmp
            _ => "static"
        }
    )
}

fn f2_take_if(take tmp: str, flag: bool) -> str {
    id_borrow(
        if flag {
            tmp
        } else {
            "static"
        }
    )
}

fn f2_take_catch(take tmp: str, do_throw: bool) -> str {
    id_borrow(
        maybe_fail_str(do_throw) catch _e => {
            tmp
        }
    )
}

fn f2_take_box_match(take tmp: str, k: i64) -> StrBox {
    let s = match k {
        0 => tmp
        _ => "static"
    }
    StrBox { val: s }
}

fn f2_take_box_if(take tmp: str, flag: bool) -> StrBox {
    let s = if flag {
        tmp
    } else {
        "static"
    }
    StrBox { val: s }
}

fn f2_take_box_catch(take tmp: str, do_throw: bool) -> StrBox {
    let s = maybe_fail_str(do_throw) catch _e => {
        tmp
    }
    StrBox { val: s }
}

fn f2_take_box_coalesce(take tmp: str) -> StrBox {
    let s = "" ?? tmp
    StrBox { val: s }
}

fn f2_take_direct_id(take tmp: str) -> str {
    id_borrow("" ?? tmp)
}

fn f2_take_match_ident(take tmp: str) -> StrBox {
    let s = match tmp {
        "nope" => "nope"
        x => x
    }
    StrBox { val: s }
}

fn f2_take_no_escape(take tmp: str) -> i64 {
    tmp.len()
}

// Bug #3: `catch e { e.to_str() }` and `catch e { e.finish() }` returning borrowed / `.rodata` str
struct BorMethodErr {
    tag: i64,
}

impl BorMethodErr {
    pub fn to_str(self) -> str {
        g_borrowed_heap
    }

    pub fn finish(self) -> str {
        g_borrowed_heap
    }
}

struct StaticMethodErr {
    tag: i64,
}

impl StaticMethodErr {
    pub fn to_str(self) -> str {
        "static_rodata_err_to_str_0123456789abcdef0123456789abcdef"
    }

    pub fn finish(self) -> str {
        "static_rodata_err_finish_0123456789abcdef0123456789abcdef"
    }
}

fn fail_bor_err(do_throw: bool) -> str throws BorMethodErr {
    if do_throw {
        throw BorMethodErr { tag: 1 }
    }
    str.from_i64(100000)
}

fn fail_static_err(do_throw: bool) -> str throws StaticMethodErr {
    if do_throw {
        throw StaticMethodErr { tag: 1 }
    }
    str.from_i64(100000)
}

fn f3_catch_bor_to_str(do_throw: bool, expect: str) -> i64 {
    let s = fail_bor_err(do_throw) catch e => {
        e.to_str()
    }
    assert str.eq(s, expect)
    s.len()
}

fn f3_catch_bor_finish(do_throw: bool, expect: str) -> i64 {
    let s = fail_bor_err(do_throw) catch e => {
        e.finish()
    }
    assert str.eq(s, expect)
    s.len()
}

fn f3_catch_static_to_str(do_throw: bool, expect: str) -> i64 {
    let s = fail_static_err(do_throw) catch e => {
        e.to_str()
    }
    assert str.eq(s, expect)
    s.len()
}

fn f3_catch_static_finish(do_throw: bool, expect: str) -> i64 {
    let s = fail_static_err(do_throw) catch e => {
        e.finish()
    }
    assert str.eq(s, expect)
    s.len()
}

fn f3_opt_catch_bor_to_str(do_throw: bool, expect: str) -> i64 {
    let opt = Option.Some(
        fail_bor_err(do_throw) catch e => {
            e.to_str()
        }
    )
    let text = opt ?? ""
    assert str.eq(text, expect)
    text.len()
}

fn f3_opt_catch_bor_discard(do_throw: bool) {
    let opt = Option.Some(
        fail_bor_err(do_throw) catch e => {
            e.to_str()
        }
    )
    let _ = opt
}

fn f3_opt_catch_static_to_str(do_throw: bool, expect: str) -> i64 {
    let opt = Option.Some(
        fail_static_err(do_throw) catch e => {
            e.to_str()
        }
    )
    let text = opt ?? ""
    assert str.eq(text, expect)
    text.len()
}

fn f3_opt_catch_static_discard(do_throw: bool) {
    let opt = Option.Some(
        fail_static_err(do_throw) catch e => {
            e.to_str()
        }
    )
    let _ = opt
}

fn f3_nested_catch_bor_to_str(do_throw: bool, expect: str) -> i64 {
    let s = fail_bor_err(do_throw) catch e => {
        let _ = e.tag
        fail_bor_err(true) catch e => {
            e.to_str()
        }
    }
    assert str.eq(s, expect)
    s.len()
}

fn f3_nested_catch_static_to_str(do_throw: bool, expect: str) -> i64 {
    let s = fail_static_err(do_throw) catch e => {
        let _ = e.tag
        fail_static_err(true) catch e => {
            e.to_str()
        }
    }
    assert str.eq(s, expect)
    s.len()
}

fn f3_nested_catch_bor_finish(do_throw: bool, expect: str) -> i64 {
    let s = fail_bor_err(do_throw) catch e => {
        let _ = e.tag
        fail_bor_err(true) catch e => {
            e.finish()
        }
    }
    assert str.eq(s, expect)
    s.len()
}

// ---------------------------------------------------------------------------
// Helpers for MIR & RSS verification
// ---------------------------------------------------------------------------

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

fn resident_kb() -> i64 with fs.Read {
    if !fs.exists("/proc/self/status") {
        return 0
    }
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
        "use std.prelude.{Option}\n" +
        "pub struct CrossHelper { base: i64 }\n" +
        "impl CrossHelper {\n" +
        "    pub fn new(base: i64) -> CrossHelper { CrossHelper { base: base } }\n" +
        "    pub fn make_static(n: i64) -> str { str.from_i64(n) }\n" +
        "    pub fn make_opt_static(n: i64) -> Option[str] { if n < 0 { Option.None } else { Option.Some(str.from_i64(n)) } }\n" +
        "    pub fn fwd(self, i: i64) -> str { self.render(i) }\n" +
        "    pub fn render(self, i: i64) -> str { str.from_i64(self.base + i) }\n" +
        "}\n"

    let probe =
        "use std.str\n" +
        "use std.ffi.{CStr}\n" +
        "use std.prelude.{Option}\n" +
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
        "    pub fn fwd_static_opt(self, i: i64) -> Option[str] { helper.CrossHelper.make_opt_static(i) }\n" +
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
        "    pub fn borrow_name_via_var(self) -> str of(self) { var s = self.name; s }\n" +
        "    pub fn fwd_borrow(self) -> str of(self) { self.borrow_name() }\n" +
        "    pub fn borrow_static(self) -> str { g_bor }\n" +
        "    pub fn fwd_borrow_static(self) -> str { self.borrow_static() }\n" +
        "    pub fn mixed_borrow(self, flag: bool, i: i64) -> str { if flag { g_bor } else { str.from_i64(self.base + i) } }\n" +
        "    pub fn shadow_helper(self, i: i64) -> str { let h = BorrowedItem { tag: 1 }; let s = h.render_val(i); let h = OwnedItem { base: self.base }; let _ = h.render_val(i); s }\n" +
        "}\n" +
        "struct BorrowedOps { tag: i64 }\n" +
        "impl BorrowedOps {\n" +
        "    pub fn slice(self, _lo: i64, _hi: i64) -> str { g_bor }\n" +
        "    pub fn add(self, _other: BorrowedOps) -> str { g_bor }\n" +
        "}\n" +
        "@noinline fn pure_lit_local() -> str { let s = \"static\"; s }\n" +
        "@noinline fn pure_lit_opt_local() -> Option[str] { let s = \"static\"; Option.Some(s) }\n" +
        "@noinline fn pure_lit_opt_direct() -> Option[str] { Option.Some(\"static\") }\n" +
        "fn custom_slice_bor(x: BorrowedOps) -> str { x[0..3] }\n" +
        "fn custom_add_bor(a: BorrowedOps, b: BorrowedOps) -> str { a + b }\n" +
        "fn free_fwd(other: RevLabel, i: i64) -> str { other.top(i) }\n" +
        "fn fwd_cstr(c: CStr) -> str { c.to_str() }\n" +
        "fn fwd_dyn(d: dyn Renderable, i: i64) -> str { d.render_val(i) }\n" +
        "@noinline fn caller_fwd(l: RevLabel, i: i64) -> i64 { let s = l.top(i); s.len() }\n" +
        "@noinline fn caller_cross_inst(w: CrossWrap, i: i64) -> i64 { let s = w.fwd_inst(i); s.len() }\n" +
        "@noinline fn caller_cross_static(w: CrossWrap, i: i64) -> i64 { let s = w.fwd_static(i); s.len() }\n" +
        "@noinline fn caller_cross_static_opt(w: CrossWrap, i: i64) -> i64 { let s = w.fwd_static_opt(i) ?? \"\"; s.len() }\n" +
        "@noinline fn caller_enum(t: Tag) -> i64 { let s = t.fwd(); s.len() }\n" +
        "@noinline fn caller_gen_owned(h: Holder[OwnedItem], i: i64) -> i64 { let s = h.fwd(i); s.len() }\n" +
        "@noinline fn caller_gen_borrow(h: Holder[BorrowedItem], i: i64) -> i64 { let s = h.fwd(i); s.len() }\n" +
        "@noinline fn caller_other(l: RevLabel, i: i64) -> i64 { let s = free_fwd(l, i); s.len() }\n" +
        "@noinline fn caller_borrow(n: Named) -> i64 { let s = n.fwd_borrow(); s.len() }\n" +
        "@noinline fn caller_borrow_via_var(n: Named) -> i64 { let s = n.borrow_name_via_var(); s.len() }\n" +
        "@noinline fn caller_borrow_static(n: Named) -> i64 { let s = n.fwd_borrow_static(); s.len() }\n" +
        "@noinline fn caller_mixed_borrow(n: Named, flag: bool, i: i64) -> i64 { let s = n.mixed_borrow(flag, i); s.len() }\n" +
        "@noinline fn caller_shadow_helper(n: Named, i: i64) -> i64 { let s = n.shadow_helper(i); s.len() }\n" +
        "@noinline fn caller_pure_lit() -> i64 { let s = pure_lit_local(); s.len() }\n" +
        "@noinline fn caller_pure_lit_opt() -> i64 { let s = pure_lit_opt_local() ?? \"\"; s.len() }\n" +
        "@noinline fn caller_pure_lit_opt_direct() -> i64 { let s = pure_lit_opt_direct() ?? \"\"; s.len() }\n" +
        "@noinline fn caller_custom_slice(x: BorrowedOps) -> i64 { let s = custom_slice_bor(x); s.len() }\n" +
        "@noinline fn caller_custom_add(a: BorrowedOps, b: BorrowedOps) -> i64 { let s = custom_add_bor(a, b); s.len() }\n" +
        "@noinline fn caller_cstr(c: CStr) -> i64 { let s = fwd_cstr(c); s.len() }\n" +
        "@noinline fn caller_dyn(d: dyn Renderable, i: i64) -> i64 { let s = fwd_dyn(d, i); s.len() }\n" +
        "@noinline fn caller_match_borrows_tmp(i: i64) -> i64 { let tmp = str.repeat(\"abcdefgh\", 8); let s = match 0 { 0 => tmp, _ => \"static\" }; s.len() + i }\n" +
        "@noinline fn caller_discard_if_lit(flag: bool) { let _ = if flag { str.from_i64(100000) } else { \"static\" } }\n" +
        "struct StrBox { val: str }\n" +
        "struct BorErr { tag: i64 }\n" +
        "impl BorErr {\n" +
        "    pub fn to_str(self) -> str { g_bor }\n" +
        "    pub fn finish(self) -> str { g_bor }\n" +
        "}\n" +
        "fn fail_bor_err(do_throw: bool) -> str throws BorErr { if do_throw { throw BorErr { tag: 1 } }; str.from_i64(100000) }\n" +
        "@noinline fn caller_non_aliasing_match_frees() -> StrBox { let tmp = str.repeat(\"abcdefgh\", 8); let s = match tmp { \"a\" => \"1\", _ => \"2\" }; StrBox { val: s } }\n" +
        "@noinline fn caller_non_aliasing_match_var_frees() -> StrBox { var tmp = str.repeat(\"abcdefgh\", 8); tmp = str.repeat(\"12345678\", 8); let s = match tmp { \"a\" => \"1\", _ => \"2\" }; StrBox { val: s } }\n" +
        "@noinline fn caller_take_no_escape_frees(take tmp: str) -> i64 { tmp.len() }\n" +
        "@noinline fn caller_catch_bor_to_str(do_throw: bool) -> i64 { let s = fail_bor_err(do_throw) catch e => { e.to_str() }; s.len() }\n" +
        "@noinline fn caller_catch_bor_finish(do_throw: bool) -> i64 { let s = fail_bor_err(do_throw) catch e => { e.finish() }; s.len() }\n" +
        "@noinline fn caller_opt_catch_bor_to_str(do_throw: bool) { let opt = Option.Some(fail_bor_err(do_throw) catch e => { e.to_str() }); let _ = opt }\n" +
        "@noinline fn caller_nested_catch_bor_to_str(do_throw: bool) -> i64 { let s = fail_bor_err(do_throw) catch e => { let _ = e.tag; fail_bor_err(true) catch e => { e.to_str() } }; s.len() }\n" +
        "@noinline fn caller_sb_finish_frees() -> i64 { var sb = StringBuilder.new(); sb.push_str(\"abc\"); let s = sb.finish(); s.len() }\n" +
        "fn main() {\n" +
        "    let l = RevLabel { base: 100000 }\n" +
        "    let w = CrossWrap { h: helper.CrossHelper.new(100000) }\n" +
        "    let n = Named { name: \"abc\", base: 100000 }\n" +
        "    let bo = BorrowedOps { tag: 1 }\n" +
        "    let c = CStr.from_str(\"abc\").unwrap()\n" +
        "    let ho = Holder[OwnedItem] { item: OwnedItem { base: 100000 } }\n" +
        "    let hb = Holder[BorrowedItem] { item: BorrowedItem { tag: 1 } }\n" +
        "    let d1: dyn Renderable = OwnedItem { base: 100000 }\n" +
        "    let d2: dyn Renderable = BorrowedItem { tag: 1 }\n" +
        "    let total = caller_fwd(l, 1) + caller_cross_inst(w, 1) + caller_cross_static(w, 1) + caller_cross_static_opt(w, 1) + caller_enum(Tag.Num(100)) + caller_gen_owned(ho, 1) + caller_gen_borrow(hb, 1) + caller_other(l, 1) + caller_borrow(n) + caller_borrow_via_var(n) + caller_borrow_static(n) + caller_mixed_borrow(n, true, 1) + caller_shadow_helper(n, 1) + caller_pure_lit() + caller_pure_lit_opt() + caller_pure_lit_opt_direct() + caller_custom_slice(bo) + caller_custom_add(bo, bo) + caller_cstr(c) + caller_dyn(d1, 1) + caller_dyn(d2, 1) + caller_match_borrows_tmp(1) + caller_non_aliasing_match_frees().val.len() + caller_non_aliasing_match_var_frees().val.len() + caller_take_no_escape_frees(str.repeat(\"abcdefgh\", 8)) + caller_catch_bor_to_str(true) + caller_catch_bor_finish(true) + caller_nested_catch_bor_to_str(true) + caller_sb_finish_frees()\n" +
        "    caller_discard_if_lit(false)\n" +
        "    caller_opt_catch_bor_to_str(true)\n" +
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
    assert str.contains(mir_fn_body(mir_text, "caller_cross_static_opt"), "grace_str_free")
    assert str.contains(mir_fn_body(mir_text, "caller_enum"), "grace_str_free")
    assert str.contains(mir_fn_body(mir_text, "caller_gen_owned"), "grace_str_free")
    assert str.contains(mir_fn_body(mir_text, "caller_other"), "grace_str_free")

    // Borrowed, mixed-borrowed, shadowed-borrowed, custom slice/add, pure-literal, CStr.to_str, and dyn Trait callers MUST NOT emit grace_str_free
    assert !str.contains(mir_fn_body(mir_text, "caller_gen_borrow"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_borrow"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_borrow_via_var"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_borrow_static"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_mixed_borrow"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_shadow_helper"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_pure_lit"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_pure_lit_opt"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_pure_lit_opt_direct"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_custom_slice"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_custom_add"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_cstr"), "grace_str_free")
    assert !str.contains(mir_fn_body(mir_text, "caller_dyn"), "grace_str_free")

    // Medium #7: pure-literal locals and `of(self)` `var s = self.name; s` MUST NOT emit spurious `grace_str_dup` / `grace_str_own`
    let pure_lit_mir = mir_fn_body(mir_text, "pure_lit_local")
    assert pure_lit_mir.len() > 0
    assert !str.contains(pure_lit_mir, "grace_str_dup")
    assert !str.contains(pure_lit_mir, "grace_str_own")

    let pure_lit_opt_mir = mir_fn_body(mir_text, "pure_lit_opt_local")
    assert pure_lit_opt_mir.len() > 0
    assert !str.contains(pure_lit_opt_mir, "grace_str_dup")

    let pure_lit_opt_dir_mir = mir_fn_body(mir_text, "pure_lit_opt_direct")
    assert pure_lit_opt_dir_mir.len() > 0
    assert !str.contains(pure_lit_opt_dir_mir, "grace_str_dup")

    let borrow_var_mir = mir_fn_body(mir_text, "Named_borrow_name_via_var")
    assert borrow_var_mir.len() > 0
    assert !str.contains(borrow_var_mir, "grace_str_dup")
    assert !str.contains(borrow_var_mir, "grace_str_own")

    // Re-review #5 & #6: `match` borrowing outer owned `tmp` still frees `tmp`, and discarded `if` never dups literal
    let match_tmp_mir = mir_fn_body(mir_text, "caller_match_borrows_tmp")
    assert match_tmp_mir.len() > 0
    assert str.contains(match_tmp_mir, "grace_str_free")
    assert !str.contains(match_tmp_mir, "grace_str_dup")

    let discard_if_mir = mir_fn_body(mir_text, "caller_discard_if_lit")
    assert discard_if_mir.len() > 0
    assert str.contains(discard_if_mir, "grace_str_free")
    assert !str.contains(discard_if_mir, "grace_str_dup")

    // Final findings MIR verification:
    // 1. Non-aliasing `match tmp { "a" => "1", _ => "2" }` still frees `tmp` (both `let` and `var` with `ml_text_entry >= 0`).
    let non_alias_match_mir = mir_fn_body(mir_text, "caller_non_aliasing_match_frees")
    assert non_alias_match_mir.len() > 0
    assert str.contains(non_alias_match_mir, "grace_str_free")
    let non_alias_match_var_mir = mir_fn_body(mir_text, "caller_non_aliasing_match_var_frees")
    assert non_alias_match_var_mir.len() > 0
    assert str.contains(non_alias_match_var_mir, "grace_str_free")

    // 2. Non-escaping `take tmp: str` still frees `tmp`.
    let take_no_esc_mir = mir_fn_body(mir_text, "caller_take_no_escape_frees")
    assert take_no_esc_mir.len() > 0
    assert str.contains(take_no_esc_mir, "grace_str_free")

    // 3. `catch e { e.to_str() }`, `catch e { e.finish() }`, `Option.Some(catch ...)`, and nested catch
    //    MUST NOT infer owned string or emit `grace_str_free` on unknown catch error receiver.
    let catch_to_str_mir = mir_fn_body(mir_text, "caller_catch_bor_to_str")
    assert catch_to_str_mir.len() > 0
    assert !str.contains(catch_to_str_mir, "grace_str_free")

    let catch_finish_mir = mir_fn_body(mir_text, "caller_catch_bor_finish")
    assert catch_finish_mir.len() > 0
    assert !str.contains(catch_finish_mir, "grace_str_free")

    let opt_catch_mir = mir_fn_body(mir_text, "caller_opt_catch_bor_to_str")
    assert opt_catch_mir.len() > 0
    assert !str.contains(opt_catch_mir, "grace_str_free")

    let nested_catch_mir = mir_fn_body(mir_text, "caller_nested_catch_bor_to_str")
    assert nested_catch_mir.len() > 0
    assert !str.contains(nested_catch_mir, "grace_str_free")

    // Genuine built-in `StringBuilder.finish()` MUST still be inferred as owned and freed.
    let sb_finish_mir = mir_fn_body(mir_text, "caller_sb_finish_frees")
    assert sb_finish_mir.len() > 0
    assert str.contains(sb_finish_mir, "grace_str_free")

    let _ = fs.remove_all(dir)
}

test "adversarial #1: match mixing outer owned str local and static never steals drop slot" {
    // Inner-block scope: `s` exits before `tmp` is read after heap churn.
    for k in [0, 1] {
        let tmp = str.repeat("abcdefgh", 8)
        {
            let s = match k {
                0 => tmp
                _ => "static"
            }
            if k == 0 {
                assert str.eq(s, expected_64())
            } else {
                assert str.eq(s, "static")
            }
        }
        churn()
        assert str.eq(tmp, expected_64())
    }

    // Flat same-block NLL: `s` has its last use before `churn()`, `tmp` is read after `churn()`.
    for k in [0, 1] {
        let tmp = str.repeat("abcdefgh", 8)
        let s = match k {
            0 => tmp
            _ => "static"
        }
        if k == 0 {
            assert str.eq(s, expected_64())
        } else {
            assert str.eq(s, "static")
        }
        churn()
        assert str.eq(tmp, expected_64())
    }

    // Mixing outer owned `str` local with fresh owned `str` arm.
    for k in [0, 1] {
        let tmp = str.repeat("abcdefgh", 8)
        {
            let s = match k {
                0 => tmp
                _ => str.repeat("12345678", 8)
            }
            assert s.len() == 64
        }
        churn()
        assert str.eq(tmp, expected_64())
    }
}

test "adversarial #2-#3: strict variant prescan, while-is, catch, and if-is-and shadowing" {
    g_borrowed_heap = str.repeat("abcdefgh", 8)
    let rodata_item = "static_rodata_item_payload_0123456789abcdef0123456789abcdef"

    for _ in 0..32 {
        // Finding #2: zero-shadowing & outer-shadowing on custom iterator + ambiguous `.Wrap(h)`
        let z_heap = adv_zero_shadow_heap_iter()
        let z_ro = adv_zero_shadow_rodata_iter()
        let z_rev_ro = adv_zero_shadow_rev_rodata_iter()
        let o_heap = adv_outer_shadow_heap_iter()
        let o_ro = adv_outer_shadow_rodata_iter()
        assert str.eq(z_heap, expected_64())
        assert str.eq(z_ro, rodata_item)
        assert str.eq(z_rev_ro, rodata_item)
        assert str.eq(o_heap, expected_64())
        assert str.eq(o_ro, rodata_item)

        // Finding #3: `while is`, `try ... catch h`, `if is && rhs`
        let w_heap = adv_while_is_borrowed(Option.Some(BorrowedItem { tag: 1 }))
        let w_ro = adv_while_is_rodata(Option.Some(StaticBorrowedItem { tag: 1 }))
        let c_heap = adv_catch_borrowed()
        let c_ro = adv_catch_rodata()
        let a_heap = adv_if_and_rhs_borrowed(Option.Some(BorrowedItem { tag: 1 }))
        let a_ro = adv_if_and_rhs_rodata(Option.Some(StaticBorrowedItem { tag: 1 }))
        assert str.eq(w_heap, expected_64())
        assert str.eq(w_ro, rodata_item)
        assert str.eq(c_heap, expected_64())
        assert str.eq(c_ro, rodata_item)
        assert str.eq(a_heap, expected_64())
        assert str.eq(a_ro, rodata_item)
    }
    churn()
    assert str.eq(g_borrowed_heap, expected_64())
}

test "adversarial #4: Option[str] shadowing across match, guard, if-is, &&, for, while-is, and catch" {
    g_borrowed_heap = str.repeat("abcdefgh", 8)
    let rodata_opt = "static_rodata_opt_payload_0123456789abcdef0123456789abcdef"
    var b_items: Vec[BorrowedItem] = Vec.new()
    b_items.push(BorrowedItem { tag: 1 })
    var s_items: Vec[StaticBorrowedItem] = Vec.new()
    s_items.push(StaticBorrowedItem { tag: 1 })

    for _ in 0..32 {
        assert str.eq(adv_opt_match_arm_borrowed(Option.Some(BorrowedItem { tag: 1 })) ?? "", expected_64())
        assert str.eq(adv_opt_match_arm_rodata(Option.Some(StaticBorrowedItem { tag: 1 })) ?? "", rodata_opt)
        assert str.eq(adv_opt_match_guard_borrowed(Option.Some(BorrowedItem { tag: 1 })) ?? "", expected_64())
        assert str.eq(adv_opt_match_guard_rodata(Option.Some(StaticBorrowedItem { tag: 1 })) ?? "", rodata_opt)
        assert str.eq(adv_opt_match_guard_is_rodata(true, Option.Some(StaticBorrowedItem { tag: 1 })) ?? "", rodata_opt)
        assert str.eq(adv_opt_zero_shadow_rodata_iter() ?? "", rodata_opt)
        assert str.eq(adv_opt_if_is_borrowed(Option.Some(BorrowedItem { tag: 1 })) ?? "", expected_64())
        assert str.eq(adv_opt_if_is_rodata(Option.Some(StaticBorrowedItem { tag: 1 })) ?? "", rodata_opt)
        assert str.eq(adv_opt_if_and_borrowed(Option.Some(BorrowedItem { tag: 1 })) ?? "", expected_64())
        assert str.eq(adv_opt_if_and_rodata(Option.Some(StaticBorrowedItem { tag: 1 })) ?? "", rodata_opt)
        assert str.eq(adv_opt_for_borrowed(b_items) ?? "", expected_64())
        assert str.eq(adv_opt_for_rodata(s_items) ?? "", rodata_opt)
        assert str.eq(adv_opt_while_is_borrowed(Option.Some(BorrowedItem { tag: 1 })) ?? "", expected_64())
        assert str.eq(adv_opt_while_is_rodata(Option.Some(StaticBorrowedItem { tag: 1 })) ?? "", rodata_opt)
        assert str.eq(adv_opt_catch_borrowed() ?? "", expected_64())
        assert str.eq(adv_opt_catch_rodata() ?? "", rodata_opt)

        // Direct discard paths (would call `grace_str_free` on borrowed / `.rodata` if wrongly promoted!)
        let _ = adv_opt_match_arm_borrowed(Option.Some(BorrowedItem { tag: 1 }))
        let _ = adv_opt_match_arm_rodata(Option.Some(StaticBorrowedItem { tag: 1 }))
        let _ = adv_opt_match_guard_borrowed(Option.Some(BorrowedItem { tag: 1 }))
        let _ = adv_opt_match_guard_rodata(Option.Some(StaticBorrowedItem { tag: 1 }))
        let _ = adv_opt_match_guard_is_rodata(true, Option.Some(StaticBorrowedItem { tag: 1 }))
        let _ = adv_opt_zero_shadow_rodata_iter()
        let _ = adv_opt_if_is_borrowed(Option.Some(BorrowedItem { tag: 1 }))
        let _ = adv_opt_if_is_rodata(Option.Some(StaticBorrowedItem { tag: 1 }))
        let _ = adv_opt_if_and_borrowed(Option.Some(BorrowedItem { tag: 1 }))
        let _ = adv_opt_if_and_rodata(Option.Some(StaticBorrowedItem { tag: 1 }))
        let _ = adv_opt_for_borrowed(b_items)
        let _ = adv_opt_for_rodata(s_items)
        let _ = adv_opt_while_is_borrowed(Option.Some(BorrowedItem { tag: 1 }))
        let _ = adv_opt_while_is_rodata(Option.Some(StaticBorrowedItem { tag: 1 }))
        let _ = adv_opt_catch_borrowed()
        let _ = adv_opt_catch_rodata()
    }
    churn()
    assert str.eq(g_borrowed_heap, expected_64())
}

test "adversarial #5-#7: with handler, html interp, custom slice/add, pure-lit local, and of(self) var" {
    g_borrowed_heap = str.repeat("abcdefgh", 8)
    let bo = BorrowedOps { tag: 1 }
    let so = StaticOps { tag: 1 }
    let named = Named { name: str.repeat("abcdefgh", 8), base: 100000 }

    for _ in 0..32 {
        // Finding #5: `with sim.seed(opt ?? return ...)` and `html { span { {opt ?? return ...} } }`
        assert str.eq(adv_with_seed_borrowed(Option.None), expected_64())
        assert str.eq(adv_with_seed_borrowed(Option.Some(1)), "100000")
        assert str.eq(adv_with_seed_rodata(Option.None), "static_rodata_with_seed_0123456789abcdef0123456789abcdef")
        assert str.eq(adv_with_seed_rodata(Option.Some(1)), "100000")
        assert str.eq(adv_html_interp_borrowed(Option.None), expected_64())
        assert str.eq(adv_html_interp_borrowed(Option.Some(1)), "100000")
        assert str.eq(adv_html_interp_rodata(Option.None), "static_rodata_html_interp_0123456789abcdef0123456789abcdef")
        assert str.eq(adv_html_interp_rodata(Option.Some(1)), "100000")
        assert str.eq(adv_opt_with_seed_borrowed(Option.None) ?? "", expected_64())
        assert str.eq(adv_opt_html_interp_borrowed(Option.None) ?? "", expected_64())

        // Finding #6: custom struct `self[0..3]` (`slice`) & `self + other` (`add`) returning borrowed `str`
        assert str.eq(adv_custom_slice_borrowed(bo), expected_64())
        assert str.eq(adv_custom_add_borrowed(bo, bo), expected_64())
        assert str.eq(adv_custom_slice_rodata(so), "static_rodata_custom_slice_0123456789abcdef0123456789abcdef")
        assert str.eq(adv_custom_add_rodata(so, so), "static_rodata_custom_add_0123456789abcdef0123456789abcdef")
        assert str.eq(adv_custom_slice_local_rodata(so), "static_rodata_custom_slice_0123456789abcdef0123456789abcdef")
        assert str.eq(adv_custom_add_local_rodata(so, so), "static_rodata_custom_add_0123456789abcdef0123456789abcdef")
        assert str.eq(adv_custom_slice_opt_borrowed(bo) ?? "", expected_64())
        assert str.eq(adv_custom_add_opt_borrowed(bo, bo) ?? "", expected_64())

        // Finding #7: pure-literal locals and `of(self)` + `var s = self.name; s`
        assert str.eq(adv_pure_lit_local(), "static_pure_literal_local")
        assert str.eq(adv_pure_lit_opt_local() ?? "", "static_pure_literal_opt_local")
        assert str.eq(named.borrow_name_via_var(), expected_64())
    }
    churn()
    assert str.eq(g_borrowed_heap, expected_64())
    assert str.eq(named.name, expected_64())
}

test "sustained 120k-iteration forwarded owned-str loop has bounded RSS" {
    let label = Label { base: 100000 }
    let rev = RevLabel { base: 100000 }
    let outer = Outer { child: label }
    let ho = Holder[OwnedItem] { item: OwnedItem { base: 100000 } }
    let tag = Tag.Num(100000)
    let oh = OptHolder { base: 100000 }
    let named = Named { name: str.repeat("abcdefgh", 8), base: 100000 }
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
        let s8 = named.borrow_name_via_var()
        sum += s1.len() + s2.len() + s3.len() + s4.len() + s5.len() + s6.len() + s7.len() + label.fwd1(i).len() + s8.len()
    }
    assert sum == 125000 * 112
    if before > 0 {
        let delta = resident_kb() - before
        assert delta <= 256
    }
}

test "adversarial re-review #1-#4: e1-e14 lexical scoping across if/match/catch/opt/tkinds/velem/type_tag" {
    g_borrowed_heap = str.repeat("abcdefgh", 8)
    let rodata_item = "static_rodata_item_payload_0123456789abcdef0123456789abcdef"
    let rodata_opt = "static_rodata_opt_payload_0123456789abcdef0123456789abcdef"

    for _ in 0..32 {
        // e1: `if` then-block and else-block `let`
        assert e1_rodata(true, rodata_item) == rodata_item.len()
        assert e1_rodata(false, "static") == 6
        assert e1_bor(true, expected_64()) == 64
        assert e1_bor(false, "static") == 6
        assert e1_else_rodata(false, rodata_item) == rodata_item.len()
        assert e1_else_rodata(true, "static") == 6

        // e2: `if opt is Option.Some(h)`
        assert e2_rodata(Option.Some(StaticBorrowedItem { tag: 1 }), rodata_item) == rodata_item.len()
        assert e2_rodata(Option.None, "static") == 6
        assert e2_bor(Option.Some(BorrowedItem { tag: 1 }), expected_64()) == 64
        assert e2_bor(Option.None, "static") == 6

        // e3: `match` guard `if opt is Option.Some(h)`
        assert e3_rodata(true, Option.Some(StaticBorrowedItem { tag: 1 }), rodata_item) == rodata_item.len()
        assert e3_rodata(false, Option.Some(StaticBorrowedItem { tag: 1 }), "static") == 6
        assert e3_bor(true, Option.Some(BorrowedItem { tag: 1 }), expected_64()) == 64

        // e4: inner block `let opt = Box*.Val(...)` consumed only in `if opt is Box*.Val(v)`
        assert e4_rodata(rodata_item) == rodata_item.len()
        assert e4_bor(expected_64()) == 64
        assert e4_opt_rodata(rodata_opt) == rodata_opt.len()
        assert e4_opt_bor(expected_64()) == 64

        // e5: inner block `let opt = Box*.Val(...)` consumed only in `match` guard
        assert e5_rodata(rodata_item) == rodata_item.len()
        assert e5_bor(expected_64()) == 64

        // e6: `catch h => { h.render_val(0) }` with owned `str` try-branch
        assert e6_rodata(true, rodata_item) == rodata_item.len()
        assert e6_rodata(false, "100000") == 6
        assert e6_bor(true, expected_64()) == 64
        assert e6_bor(false, "100000") == 6

        // e7: `let opt = { let h = ...; h.opt_val(0) }`
        assert e7_rodata(rodata_opt) == rodata_opt.len()
        assert e7_bor(expected_64()) == 64
        e7_discard_rodata()
        e7_discard_bor()

        // e8: `let opt = if opt_item is Option.Some(h) { h.opt_val(0) } else { Option[str].None }`
        assert e8_rodata(Option.Some(StaticBorrowedItem { tag: 1 }), rodata_opt) == rodata_opt.len()
        assert e8_bor(Option.Some(BorrowedItem { tag: 1 }), expected_64()) == 64
        e8_discard_rodata(Option.Some(StaticBorrowedItem { tag: 1 }))
        e8_discard_bor(Option.Some(BorrowedItem { tag: 1 }))

        // e10: tuple inference with shadowing in `match`
        assert e10_tkinds_match_rodata(Option.Some(StaticBorrowedItem { tag: 1 }), rodata_item) == rodata_item.len()
        assert e10_tkinds_match_bor(Option.Some(BorrowedItem { tag: 1 }), expected_64()) == 64
        assert e10_tkinds_match_guard_rodata(true, Option.Some(StaticBorrowedItem { tag: 1 }), rodata_item) == rodata_item.len()

        // e11: tuple inference with shadowing in `if is`
        assert e11_tkinds_if_is_rodata(Option.Some(StaticBorrowedItem { tag: 1 }), rodata_item) == rodata_item.len()
        assert e11_tkinds_if_is_bor(Option.Some(BorrowedItem { tag: 1 }), expected_64()) == 64

        // e12: Vec element inference with shadowing in `if is` and `match` guard
        assert e12_velem_if_is_rodata(Option.Some(StaticBorrowedItem { tag: 1 }), rodata_item) == rodata_item.len()
        assert e12_velem_if_is_bor(Option.Some(BorrowedItem { tag: 1 }), expected_64()) == 64
        assert e12_velem_match_guard_rodata(true, Option.Some(StaticBorrowedItem { tag: 1 }), rodata_item) == rodata_item.len()

        // e13: `Option.Some(if ...)` payload
        assert e13_opt_payload_let_rodata(true, rodata_item) == rodata_item.len()
        assert e13_opt_payload_let_bor(true, expected_64()) == 64
        assert e13_opt_payload_if_is_rodata(Option.Some(StaticBorrowedItem { tag: 1 }), rodata_item) == rodata_item.len()
        e13_opt_payload_discard_rodata(true, Option.Some(StaticBorrowedItem { tag: 1 }))

        // e14: type tag inference with shadowing in `if is` and OR-pattern
        assert e14_type_tag_if_is_rodata(Option.Some(StaticBorrowedItem { tag: 1 }), rodata_item) == rodata_item.len()
        assert e14_type_tag_if_is_bor(Option.Some(BorrowedItem { tag: 1 }), expected_64()) == 64
        assert e14_or_pat_match_rodata(BoxStat.Alt(StaticBorrowedItem { tag: 1 }), rodata_item) == rodata_item.len()
    }
    churn()
    assert str.eq(g_borrowed_heap, expected_64())
}

test "adversarial re-review #5: match/if borrowing outer owned tmp has no UAF and bounded RSS over 100k iters" {
    // Heap-churn UAF check: `tmp` is not referenced again after `let s = match/if ...`, only `s` is read after `churn()`.
    for k in [0, 1] {
        let tmp = str.repeat("abcdefgh", 8)
        let s = match k {
            0 => tmp
            _ => "static"
        }
        churn()
        if k == 0 {
            assert str.eq(s, expected_64())
        } else {
            assert str.eq(s, "static")
        }
    }
    for flag in [true, false] {
        let tmp = str.repeat("abcdefgh", 8)
        let s = if flag {
            tmp
        } else {
            "static"
        }
        churn()
        if flag {
            assert str.eq(s, expected_64())
        } else {
            assert str.eq(s, "static")
        }
    }
    // Block arm returning outer `tmp` must not steal `tmp`'s drop slot either.
    for _ in 0..32 {
        let tmp = str.repeat("abcdefgh", 8)
        let s = match 0 {
            0 => {
                let _ = 1
                tmp
            }
            _ => "static"
        }
        churn()
        assert str.eq(s, expected_64())
    }

    // 100k-iteration RSS leak check (portable guard: `resident_kb()` returns 0 on non-Linux).
    var sum: i64 = 0
    var before: i64 = 0
    for i in 0..105000 {
        if i == 5000 {
            before = resident_kb()
        }
        let tmp = str.repeat("abcdefgh", 8)
        let s = match 0 {
            0 => tmp
            _ => "static"
        }
        let tmp2 = str.repeat("abcdefgh", 8)
        let s2 = if true {
            tmp2
        } else {
            "static"
        }
        let tmp3 = str.repeat("abcdefgh", 8)
        let s3 = match 0 {
            0 => {
                let _ = i
                tmp3
            }
            _ => "static"
        }
        sum += s.len() + s2.len() + s3.len()
    }
    assert sum == 105000 * 192
    if before > 0 {
        let delta = resident_kb() - before
        assert delta <= 256
    }
}

test "final critical #1: ml_share_text covers BOP_COALESCE, match-ident, try, and with without leaking non-aliasing match" {
    g_borrowed_heap = str.repeat("abcdefgh", 8)

    for _ in 0..16 {
        let r1 = f1_coalesce_rhs_let()
        churn()
        assert str.eq(r1.val, expected_64())

        let r2 = f1_coalesce_rhs_direct()
        churn()
        assert str.eq(r2, expected_64())

        let r3 = f1_coalesce_lhs_let()
        churn()
        assert str.eq(r3.val, expected_64())

        let r4 = f1_coalesce_lhs_direct()
        churn()
        assert str.eq(r4, expected_64())

        let r5 = f1_coalesce_fail_let()
        churn()
        assert str.eq(r5.val, expected_64())

        let r6 = f1_coalesce_fail_direct()
        churn()
        assert str.eq(r6, expected_64())

        let r7 = f1_coalesce_opt_bor_let(false)
        churn()
        assert str.eq(r7.val, expected_64())

        let r8 = f1_coalesce_opt_bor_direct(false)
        churn()
        assert str.eq(r8, expected_64())

        let r8b = f1_coalesce_opt_bor_let(true)
        churn()
        assert str.eq(r8b.val, expected_64())

        let r9 = f1_match_coalesce()
        churn()
        assert str.eq(r9.val, expected_64())

        let r10 = f1_if_coalesce(true)
        churn()
        assert str.eq(r10.val, expected_64())
        assert str.eq(f1_if_coalesce(false).val, "static")

        let r11 = f1_match_ident_let()
        churn()
        assert str.eq(r11.val, expected_64())

        let r12 = f1_match_ident_direct()
        churn()
        assert str.eq(r12, expected_64())

        let r13 = f1_match_ident_id()
        churn()
        assert str.eq(r13, expected_64())

        let b14 = f1_match_ident_box()
        churn()
        assert str.eq(b14.val, expected_64())

        let r15 = f1_try_wrap() catch _e => {
            StrBox { val: "" }
        }
        churn()
        assert str.eq(r15.val, expected_64())

        let r16 = f1_with_wrap()
        churn()
        assert str.eq(r16.val, expected_64())

        assert str.eq(f1_non_aliasing_match().val, "2")
        assert str.eq(f1_non_aliasing_match_var().val, "2")
    }
    churn()
    assert str.eq(g_borrowed_heap, expected_64())

    // Non-aliasing `match tmp { "a" => "1", _ => "2" }` must still free `tmp` (bounded RSS).
    var sum: i64 = 0
    var before: i64 = 0
    for i in 0..105000 {
        if i == 5000 {
            before = resident_kb()
        }
        sum += f1_non_aliasing_match().val.len() + f1_non_aliasing_match_var().val.len()
    }
    assert sum == 105000 * 2
    if before > 0 {
        let delta = resident_kb() - before
        assert delta <= 256
    }
}

test "final critical #2: escaping take tmp: str uses separate oslot across match, if, catch, coalesce, and StrBox" {
    for _ in 0..16 {
        let r1 = f2_take_match(str.repeat("abcdefgh", 8), 0)
        churn()
        assert str.eq(r1, expected_64())
        assert str.eq(f2_take_match(str.repeat("abcdefgh", 8), 1), "static")

        let r2 = f2_take_if(str.repeat("abcdefgh", 8), true)
        churn()
        assert str.eq(r2, expected_64())
        assert str.eq(f2_take_if(str.repeat("abcdefgh", 8), false), "static")

        let r3 = f2_take_catch(str.repeat("abcdefgh", 8), true)
        churn()
        assert str.eq(r3, expected_64())
        assert str.eq(f2_take_catch(str.repeat("abcdefgh", 8), false), "ok")

        let b1 = f2_take_box_match(str.repeat("abcdefgh", 8), 0)
        churn()
        assert str.eq(b1.val, expected_64())

        let b2 = f2_take_box_if(str.repeat("abcdefgh", 8), true)
        churn()
        assert str.eq(b2.val, expected_64())

        let b3 = f2_take_box_catch(str.repeat("abcdefgh", 8), true)
        churn()
        assert str.eq(b3.val, expected_64())

        let b4 = f2_take_box_coalesce(str.repeat("abcdefgh", 8))
        churn()
        assert str.eq(b4.val, expected_64())

        let r4 = f2_take_direct_id(str.repeat("abcdefgh", 8))
        churn()
        assert str.eq(r4, expected_64())

        let b6 = f2_take_match_ident(str.repeat("abcdefgh", 8))
        churn()
        assert str.eq(b6.val, expected_64())

        // Also test passing a local owned string into `take tmp: str`
        let loc = str.repeat("abcdefgh", 8)
        let r6 = f2_take_match(loc, 0)
        churn()
        assert str.eq(r6, expected_64())

        assert f2_take_no_escape(str.repeat("abcdefgh", 8)) == 64
    }

    // Non-escaping `take tmp: str` stays zero-overhead and frees its argument (bounded RSS).
    var sum: i64 = 0
    var before: i64 = 0
    for i in 0..105000 {
        if i == 5000 {
            before = resident_kb()
        }
        sum += f2_take_no_escape(str.repeat("abcdefgh", 8))
    }
    assert sum == 105000 * 64
    if before > 0 {
        let delta = resident_kb() - before
        assert delta <= 256
    }
}

test "final critical #3: guarded MF_OWNED_STR_MTH prevents freeing catch e.to_str()/e.finish() borrowed and rodata strings" {
    g_borrowed_heap = str.repeat("abcdefgh", 8)
    let ro_to_str = "static_rodata_err_to_str_0123456789abcdef0123456789abcdef"
    let ro_finish = "static_rodata_err_finish_0123456789abcdef0123456789abcdef"

    for _ in 0..32 {
        assert f3_catch_bor_to_str(true, expected_64()) == 64
        assert f3_catch_bor_to_str(false, "100000") == 6
        assert f3_catch_bor_finish(true, expected_64()) == 64
        assert f3_catch_bor_finish(false, "100000") == 6

        assert f3_catch_static_to_str(true, ro_to_str) == ro_to_str.len()
        assert f3_catch_static_to_str(false, "100000") == 6
        assert f3_catch_static_finish(true, ro_finish) == ro_finish.len()
        assert f3_catch_static_finish(false, "100000") == 6

        assert f3_opt_catch_bor_to_str(true, expected_64()) == 64
        assert f3_opt_catch_bor_to_str(false, "100000") == 6
        f3_opt_catch_bor_discard(true)
        assert f3_opt_catch_static_to_str(true, ro_to_str) == ro_to_str.len()
        assert f3_opt_catch_static_to_str(false, "100000") == 6
        f3_opt_catch_static_discard(true)

        assert f3_nested_catch_bor_to_str(true, expected_64()) == 64
        assert f3_nested_catch_bor_to_str(false, "100000") == 6
        assert f3_nested_catch_static_to_str(true, ro_to_str) == ro_to_str.len()
        assert f3_nested_catch_static_to_str(false, "100000") == 6
        assert f3_nested_catch_bor_finish(true, expected_64()) == 64
        assert f3_nested_catch_bor_finish(false, "100000") == 6
    }
    churn()
    assert str.eq(g_borrowed_heap, expected_64())
}
