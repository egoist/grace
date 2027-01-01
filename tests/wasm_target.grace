// Compiled with `--target wasm32` by tests/wasm_target_tests.grace, which calls
// the exports from Node (tests/wasm_target.js) and from std.wasm_sandbox.
use std.str
use std.collections.{HashMap}

static mut g_drops: i64 = 0

struct Res { id: i64 }
impl Res { pub fn __drop(mut self) { g_drops += 1 } }

struct P { x: i64, y: f64 }
enum Shape { Circle(f64), Rect(i64, i64), Named(str), Empty }

const TAB: [i64; 4] = [3, 5, 7, 11]
const RAW: Bytes = b"a\x00b\xff"

pub fn sum_vec(n: i64) -> i64 {
    var v = Vec[i64].new()
    for i in 0..n { v.push(i) }
    var s = 0
    for x in v { s += x }
    s
}
pub fn floats(n: i64) -> f64 {
    var v = Vec[f64].new()
    for i in 0..n { v.push(i as f64 * 0.5) }
    var s = 0.0
    for x in v { s += x }
    s
}
pub fn structs(n: i64) -> f64 {
    var v = Vec[P].new()
    for i in 0..n { v.push(P { x: i, y: 0.25 }) }
    var s = 0.0
    for p in v { s += p.x as f64 + p.y }
    s
}
pub fn bytes(n: i64) -> i64 {
    var v = Vec[u8].new()
    for i in 0..n { v.push((i & 255) as u8) }
    var s = 0
    for x in v { s += x as i64 }
    s
}
pub fn nested(n: i64) -> i64 {
    var v = Vec[Vec[i64]].new()
    for i in 0..n { var r = Vec[i64].new(); for j in 0..i { r.push(j) }; v.push(take r) }
    var s = 0
    for r in v { s += r.len() }
    s
}
pub fn text(n: i64) -> i64 {
    var s = "x"
    for i in 0..n { s = s + str.from_i64(i) + "," }
    str.len(s.replace(",", "--"))
}
fn area(s: Shape) -> f64 {
    match s {
        .Circle(r) => r * r * 3.0,
        .Rect(a, b) => (a * b) as f64,
        .Named(n) => str.len(n) as f64,
        .Empty => 0.0,
    }
}
pub fn enums() -> f64 {
    area(.Circle(2.0)) + area(.Rect(3, 4)) + area(.Named("hello" + "!")) + area(.Empty)
}
fn apply(f: fn(i64) -> i64, x: i64) -> i64 { f(x) }
pub fn closures(k: i64) -> i64 {
    let add = |x: i64| -> i64 { x + k }
    apply(add, 10) + apply(|x: i64| -> i64 { x * k }, 5)
}
pub fn drops(n: i64) -> i64 {
    g_drops = 0
    {
        var v = Vec[Res].new()
        for i in 0..n { v.push(Res { id: i }) }
        let one = Res { id: -1 }
    }
    g_drops
}
pub fn consts(i: i64) -> i64 { TAB[i] * 1000 + RAW[3] + RAW.len() }
pub fn map(n: i64) -> i64 {
    var m = HashMap.new()
    for i in 0..n { m.insert(i, i * i) }
    m.get_or(n - 1, -1)
}
pub fn churn(n: i64, size: i64) -> i64 {
    var t = 0
    for i in 0..n { var b = Bytes.zeroed(size); b[size - 1] = 7; t += b[size - 1] }
    t
}
pub fn greet(name: str) -> str { "hello " + name }
pub fn half(x: f64) -> f64 { x / 2.0 }
pub fn half32(x: f32) -> f32 { x / 2.0 }
pub fn flag(x: i64) -> bool { x > 3 }
pub fn nothing(x: i64) { g_drops = x }
pub fn oob(i: i64) -> i64 { var v = Vec[i64].new(); v.push(1); v[i] }
pub fn div(a: i64, b: i64) -> i64 { a / b }
pub fn check(a: i64) -> i64 { assert a > 0, "must be positive"; a }
@export
fn hidden_name(a: i64) -> i64 { a + 1 }
fn private_fn(a: i64) -> i64 { a + 2 }
pub fn tail(n: i64) -> i64 { if n == 0 { return 1 }; become tail(n - 1) }
pub fn same[T](take x: T) -> T { x }
pub fn generic(n: i64) -> i64 { same(n) + str.len(same("abc")) }

fn str_bool_static(n: i64) -> (str, bool) {
    if n > 0 { ("ready", true) } else { ("idle", false) }
}
fn str_bool_owned(n: i64) -> (str, bool) {
    ("item-" + str.from_i64(n), n % 2 == 0)
}
fn str_bool_branch(n: i64) -> (str, bool) {
    if n == 0 { ("static", true) } else { ("dyn-" + str.from_i64(n), false) }
}
pub fn tuple_str_bool(n: i64) -> i64 {
    let (id1, needs1) = str_bool_static(n)
    let (id2, needs2) = str_bool_owned(n)
    let (id3, needs3) = str_bool_branch(n)
    var acc = str.len(id1) * 100 + str.len(id2) * 10 + str.len(id3)
    if needs1 && id1 == "ready" { acc += 1000 }
    if !needs1 && id1 == "idle" { acc += 2000 }
    if needs2 && str.starts_with(id2, "item-") { acc += 10000 }
    if !needs2 && id2 == "item-" + str.from_i64(n) { acc += 20000 }
    if needs3 && id3 == "static" { acc += 100000 }
    if !needs3 && str.starts_with(id3, "dyn-") { acc += 200000 }
    acc
}
pub fn tuple_bind(x: i64) -> i64 {
    let (a, b) = (1, 2)
    let t = (1, 2)
    let (c, d) = t
    let (e, f) = (x + a, x * b)
    let t2 = (e + c, f + d)
    let (g, h) = t2
    a * 10000 + b * 1000 + c * 100 + g * 10 + h
}
pub fn tuple_var_mut(x: i64) -> i64 {
    var (a, b) = (x, x + 1)
    a += 10
    b = b * 2
    var (s, flag) = str_bool_owned(x)
    s = s + "!"
    flag = !flag
    var acc = a * 100 + b * 10 + str.len(s)
    if flag { acc += 10000 }
    acc
}
pub fn tuple_nested_wild(x: i64) -> i64 {
    g_drops = 0
    let (a, (b, c)) = (x, (x + 1, x + 2))
    let ((p, _), (label, ok)) = ((a * 2, b * 3), ("nest-" + str.from_i64(c), c % 2 == 0))
    var keep: i64 = 0
    {
        let (kept, _) = (x + 5, Res { id: x })
        let (_, kept_str) = (Res { id: x + 1 }, "drop-" + str.from_i64(x))
        keep = kept + str.len(kept_str)
    }
    var acc = p * 100 + b * 10 + str.len(label) + keep + g_drops * 1000
    if ok { acc += 10000 }
    acc
}
fn make_mixed_tuple(n: i64) -> (f64, f32, bool, str, P, Vec[i64]) {
    var v = Vec[i64].new()
    for i in 0..n { v.push(i + 1) }
    let d: f64 = n as f64 + 0.5
    let f: f32 = (n as f32) * 0.5 + 0.25
    (d, f, n % 2 == 0, "mix-" + str.from_i64(n), P { x: n * 2, y: 0.75 }, v)
}
pub fn tuple_mixed(n: i64) -> f64 {
    let (d, f, ok, label, pt, nums) = make_mixed_tuple(n)
    var sum: i64 = 0
    for x in nums { sum += x }
    var total = d + f as f64 + pt.x as f64 + pt.y + str.len(label) as f64 + sum as f64
    if ok { total += 10.0 }
    total
}
pub fn tuple_match_repro(n: i64) -> i64 {
    let a = match str_bool_static(n) {
        (id, needs) => if needs { str.len(id) + 10 } else { str.len(id) },
    }
    let b = match str_bool_owned(n) {
        (id, needs) => if needs { str.len(id) + 100 } else { str.len(id) },
    }
    let c = match str_bool_branch(n) {
        (id, needs) => if needs { str.len(id) + 20 } else { str.len(id) },
    }
    a * 100000 + b * 100 + c
}
pub fn tuple_match_patterns(x: i64, y: i64) -> i64 {
    let p = match (x, y) {
        (0, 0) => 1,
        (0, b) => 10 + b,
        (a, 0) => 20 + a,
        (a, b) if a == b => 100 + a,
        (a, b) if a > b => 200 + a - b,
        (_, b) => 300 + b,
    }
    let q = match str_bool_static(x) {
        ("ready", true) => 1000,
        ("idle", false) => 2000,
        (_, _) => 9000,
    }
    p + q
}
pub fn tuple_for(n: i64) -> i64 {
    var pairs = Vec[(i64, i64)].new()
    var labeled = Vec[(str, i64)].new()
    var nested = Vec[((i64, bool), str)].new()
    for i in 0..n {
        pairs.push((i, i * 2 + 1))
        labeled.push(("k" + str.from_i64(i), i + 10))
        nested.push(((i + 1, i % 2 == 0), "v" + str.from_i64(i)))
    }
    var total: i64 = 0
    for (a, b) in pairs { total += a * 10 + b }
    for (k, _) in pairs { total += k }
    for (s, v) in labeled { total += str.len(s) + v }
    for ((idx, even), txt) in nested {
        if even { total += idx * 100 + str.len(txt) } else { total += idx }
    }
    total
}

enum UnitInner { A, B }
enum UnitOuter { X(UnitInner), None }
enum InnerCmd { A, B(i64), Label(str) }
enum OuterCmd { X(InnerCmd), None }

fn unit_id(cmd: UnitInner) -> i64 {
    match cmd {
        .A => 10,
        .B => 20,
    }
}
pub fn enum_unit_payload_match(tag: i64) -> i64 {
    let o = if tag == 1 {
        UnitOuter.X(UnitInner.A)
    } else if tag == 2 {
        UnitOuter.X(UnitInner.B)
    } else {
        UnitOuter.None
    }
    match o {
        .X(cmd) => { return unit_id(cmd) },
        .None => {},
    }
    -1
}
fn id_of(cmd: InnerCmd) -> i64 {
    match cmd {
        .A => 11,
        .B(v) => 20 + v,
        .Label(s) => 100 + str.len(s),
    }
}
fn make_outer(tag: i64) -> OuterCmd {
    if tag == 0 {
        OuterCmd.None
    } else if tag == 1 {
        OuterCmd.X(InnerCmd.A)
    } else if tag == 2 {
        OuterCmd.X(InnerCmd.B(7))
    } else if tag == 3 {
        OuterCmd.X(InnerCmd.B(3))
    } else {
        OuterCmd.X(InnerCmd.Label("cmd-" + str.from_i64(tag)))
    }
}
pub fn enum_nested_match(tag: i64) -> i64 {
    let o = make_outer(tag)
    match o {
        .X(cmd) => { return id_of(cmd) },
        .None => {},
    }
    -1
}
pub fn enum_deep_match(tag: i64) -> i64 {
    let o = make_outer(tag)
    match o {
        .X(.A) => 1,
        .X(.B(v)) if v > 5 => 10 + v,
        .X(.B(v)) => 20 + v,
        .X(.Label(s)) => 30 + str.len(s),
        .X(_) => -2,
        .None => 0,
    }
}
pub fn enum_in_tuple_match(tag: i64, flag: bool) -> i64 {
    let pair = (make_outer(tag), flag)
    match pair {
        (.X(.A), true) => 1111,
        (.X(cmd), true) => 1000 + id_of(cmd),
        (.X(cmd), false) => id_of(cmd),
        (.None, true) => 4000,
        (.None, false) => 5000,
    }
}
