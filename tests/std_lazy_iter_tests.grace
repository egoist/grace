// Tests for zero-allocation lazy Iter[T] / FilterIter[T] / MappedIter[T, U].

use std.iter.{iter, filter_lazy, map_lazy, filter_map_lazy}

fn dbl(x: i64) -> i64 { x * 2 }
fn is_even(x: i64) -> bool { (x & 1) == 0 }
fn add(a: i64, b: i64) -> i64 { a + b }

fn make_input() -> Vec[i64] {
    var xs = Vec[i64].with_capacity(4)
    xs.push(1)
    xs.push(2)
    xs.push(3)
    xs.push(4)
    xs
}

test "std.iter.iter is a lazy zero-copy cursor" {
    let xs = make_input()
    var it = iter[i64](xs)
    assert it.has_next()
    assert it.pos() == 0
    assert it.len() == 4
    var sum = 0
    while it.has_next() {
        let v = it.next()
        sum += v
    }
    assert sum == 10
    assert !it.has_next()
    // Source vector is untouched.
    assert xs.len() == 4 && xs[0] == 1 && xs[3] == 4
}

test "std.iter.iter.filter and filter_lazy skip without allocating" {
    let xs = make_input()
    var f = iter[i64](xs).filter(is_even)
    var sum = 0
    while f.has_next() {
        sum += f.next()
    }
    assert sum == 6

    var f2 = filter_lazy[i64](xs, is_even)
    assert f2.has_next()
    assert f2.next() == 2
    assert f2.next() == 4
    assert !f2.has_next()

    let f3 = filter_lazy[i64](xs, is_even)
    assert f3.fold(0, add) == 6
}

test "std.iter.map_lazy maps on demand, supports fold and explicit collect" {
    let xs = make_input()
    let m1 = map_lazy[i64, i64](xs, dbl)
    assert m1.fold(0, add) == 20

    var m2 = map_lazy[i64, i64](xs, dbl)
    var seen = 0
    while m2.has_next() {
        let v = m2.next()
        assert v == 2 || v == 4 || v == 6 || v == 8
        seen += 1
    }
    assert seen == 4

    let m3 = map_lazy[i64, i64](xs, dbl)
    let collected = m3.collect()
    assert collected.len() == 4
    assert collected[0] == 2 && collected[3] == 8
    // fold/collect are read-only traversals: the cursor is not consumed.
    assert m3.fold(0, add) == 20
}

test "std.iter chains filter().map() lazily without allocating" {
    let xs = make_input()
    let chained = iter[i64](xs).filter(is_even).map(dbl)
    assert chained.fold(0, add) == 12
    let collected = chained.collect()
    assert collected.len() == 2
    assert collected[0] == 4 && collected[1] == 8

    var cur = chained
    let first = cur.next()
    assert first == 4
    assert cur.fold(0, add) == 8

    let direct = filter_map_lazy[i64, i64](xs, is_even, dbl)
    assert direct.fold(0, add) == 12
    let direct_collected = direct.collect()
    assert direct_collected.len() == 2
    assert direct_collected[0] == 4 && direct_collected[1] == 8
}
