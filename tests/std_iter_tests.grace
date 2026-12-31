// Tests for std.iter higher-order Vec[T] combinators.

use std.iter.{map, filter, fold, for_each, any, all, count, sum_i64, clone_vec}
use std.str

fn dbl(x: i64) -> i64 { x * 2 }
fn is_even(x: i64) -> bool { (x & 1) == 0 }
fn is_positive(x: i64) -> bool { x > 0 }
fn add(a: i64, b: i64) -> i64 { a + b }
fn half(x: f64) -> f64 { x / 2.0 }
fn is_ge_one(x: f64) -> bool { x >= 1.0 }
fn add_f64(a: f64, b: f64) -> f64 { a + b }

static mut g_for_each_sum: i64 = 0

fn accumulate(x: i64) {
    g_for_each_sum += x
}

test "std.iter map, filter and fold on Vec[i64]" {
    var xs = Vec[i64].with_capacity(4)
    xs.push(1)
    xs.push(2)
    xs.push(3)
    xs.push(4)

    let doubled = map[i64, i64](xs, dbl)
    assert doubled.len() == 4
    assert doubled[0] == 2 && doubled[3] == 8
    assert sum_i64(doubled) == 20

    let evens = filter[i64](doubled, is_even)
    assert evens.len() == 4
    assert fold[i64, i64](evens, 0, add) == 20
    assert fold[i64, i64](xs, 0, add) == 10

    // Source remains intact: combinators borrow with `ref Vec[T]`.
    assert xs.len() == 4 && xs[0] == 1 && xs[3] == 4
    let copied = clone_vec[i64](xs)
    assert copied.len() == xs.len() && copied[2] == xs[2]
}

test "std.iter predicates and short-circuiting" {
    var xs = Vec[i64].new()
    assert any[i64](xs, is_positive) == false
    assert all[i64](xs, is_positive) == true
    assert count[i64](xs, is_even) == 0
    assert sum_i64(xs) == 0

    xs.push(2)
    xs.push(3)
    xs.push(4)
    assert any[i64](xs, is_even) == true
    assert all[i64](xs, is_positive) == true
    assert all[i64](xs, is_even) == false
    assert count[i64](xs, is_even) == 2
    assert count[i64](xs, is_positive) == 3
}

test "std.iter composes generic map, filter and fold over Vec[f64]" {
    var xs = Vec[f64].new()
    xs.push(2.0)
    xs.push(4.0)
    xs.push(6.0)
    let halved = map[f64, f64](xs, half)
    assert halved[0] == 1.0 && halved[2] == 3.0
    let kept = filter[f64](halved, is_ge_one)
    assert count[f64](kept, is_ge_one) == 3
    assert fold[f64, f64](kept, 0.0, add_f64) == 6.0
    assert xs[0] == 2.0
}

test "std.iter for_each visits every element" {
    var xs = Vec[i64].new()
    xs.push(7)
    xs.push(8)
    xs.push(9)
    g_for_each_sum = 0
    for_each[i64](xs, accumulate)
    assert g_for_each_sum == 24
}
