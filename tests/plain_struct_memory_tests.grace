// Structs and tuples without anything to drop have no owner. What a function returns is still freed when only its
// caller has it, and stays where somebody keeps it.

use std.fs
use std.str

struct P { a: i64, b: i64 }
copy struct C { a: i64, b: i64 }
struct Holder { c: C, n: i64 }

static mut g_c: C = 0

@noinline fn mk(i: i64) -> P { P { a: i, b: i + 1 } }
@noinline fn two(i: i64) -> (i64, i64) { (i, i + 1) }
@noinline fn text(i: i64) -> (str, i64) { ("abc", i) }
@noinline fn either(i: i64) -> P {
    if i % 2 == 0 { return mk(i) }
    match i % 3 { 0 => P { a: i, b: 2 }, _ => { let z = i; P { a: z, b: z } } }
}
@noinline fn read(p: P) -> i64 { p.a + p.b }
@noinline fn read2(p: (i64, i64)) -> i64 { p.0 + p.1 }
@noinline fn mc() -> C { C { a: 5, b: 6 } }
@noinline fn keep(p: C) { g_c = p }
@noinline fn wrap(p: C) -> Holder { Holder { c: p, n: 1 } }
@noinline fn wrapped() -> Holder { wrap(mc()) }
@noinline fn kept() { keep(mc()) }
@noinline fn other(i: i64) -> i64 { let z = C { a: i, b: i }; z.a + z.b }

impl P {
    @noinline fn step(self) -> P { P { a: self.a + 1, b: self.b } }
    @noinline fn sum(self) -> i64 { self.a + self.b }
}

fn resident_kb() -> i64 with fs.Read {
    let status = fs.read_text("/proc/self/status")
    let at = str.find(status, "VmRSS:")
    if at < 0 { return 0 }
    str.parse_i64_or(str.trim(str.slice(status, at + 6, str.find_from(status, " kB", at))), 0)
}

test "what functions return does not pile up" {
    var s: i64 = 0
    var p = mk(0)
    var v: Vec[P] = [mk(1)]
    var base: i64 = 0
    for i in 0..220000 {
        if i == 20000 { base = resident_kb() }
        let q = mk(i)
        let t = two(i)
        let (a, b) = text(i)
        s += q.b + mk(i).a + t.1 + two(i).0 + a.len() + b
        s += read(mk(i)) + read(q) + read(P { a: i, b: 1 }) + read2((i, 1)) + mk(i).sum() + either(i).a
        p = p.step()
        v[0] = mk(i)
        v.push(mk(i))
        if v.len() > 9 { v.clear(); v.push(mk(2)) }
        two(i)
    }
    assert p.a == 220000 && s > 0
    assert(resident_kb() - base < 6000)
}

test "what somebody keeps stays" {
    var last = mk(0)
    var rows: Vec[Vec[P]] = []
    var pairs: Vec[(i64, i64)] = []
    var fns: Vec[fn() -> i64] = []
    for i in 0..100 {
        let p = mk(i)
        if i == 7 { last = p }
        rows.push([p, mk(5)])
        pairs.push(two(i))
        fns.push(|| p.b)
    }
    assert last.b == 8 && rows[9][0].b == 10 && rows[9][1].b == 6 && pairs[9].1 == 10 && fns[9]() == 10
    var p = mk(1)
    let q = p
    p = mk(2)
    assert q.b == 2 && p.b == 3
    kept()
    let w = wrapped()
    assert other(7) == 14
    assert g_c.a == 5 && w.c.a == 5
}
