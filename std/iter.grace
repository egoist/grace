//! Higher-order combinators for `Vec[T]` (`std.iter`).
//!
//! Every combinator borrows its source with `ref Vec[T]`: the input is never
//! moved or silently cloned, and only `map` / `filter` / `clone_vec` allocate a
//! new result vector explicitly. Generic functions are monomorphized by the
//! compiler and inline to ordinary indexed loops in MIR.

/// Returns a new vector containing `f(x)` for each element of `v`.
pub fn map[T, U](v: ref Vec[T], f: fn(T) -> U) -> Vec[U] {
    var out = Vec[U].with_capacity(v.len())
    var i = 0
    while i < v.len() {
        out.push(f(v[i]))
        i += 1
    }
    out
}

/// Returns a new vector containing only elements of `v` satisfying `pred`.
pub fn filter[T](v: ref Vec[T], pred: fn(T) -> bool) -> Vec[T] {
    var out = Vec[T].with_capacity(v.len())
    var i = 0
    while i < v.len() {
        let item = v[i]
        if pred(item) { out.push(item) }
        i += 1
    }
    out
}

/// Folds `v` left-to-right, starting from `init` and applying `f(acc, item)`.
pub fn fold[T, U](v: ref Vec[T], init: U, f: fn(U, T) -> U) -> U {
    var acc = init
    var i = 0
    while i < v.len() {
        acc = f(acc, v[i])
        i += 1
    }
    acc
}

/// Invokes `f` for each element of `v` in order.
pub fn for_each[T](v: ref Vec[T], f: fn(T)) {
    var i = 0
    while i < v.len() {
        f(v[i])
        i += 1
    }
}

/// Returns `true` if any element of `v` satisfies `pred` (short-circuiting).
pub fn any[T](v: ref Vec[T], pred: fn(T) -> bool) -> bool {
    var i = 0
    while i < v.len() {
        if pred(v[i]) { return true }
        i += 1
    }
    false
}

/// Returns `true` if every element of `v` satisfies `pred` (short-circuiting).
pub fn all[T](v: ref Vec[T], pred: fn(T) -> bool) -> bool {
    var i = 0
    while i < v.len() {
        if !pred(v[i]) { return false }
        i += 1
    }
    true
}

/// Counts the elements of `v` satisfying `pred`.
pub fn count[T](v: ref Vec[T], pred: fn(T) -> bool) -> i64 {
    var n = 0
    var i = 0
    while i < v.len() {
        if pred(v[i]) { n += 1 }
        i += 1
    }
    n
}

/// Returns the sum of an `i64` vector, or `0` when empty.
pub fn sum_i64(v: ref Vec[i64]) -> i64 {
    var s = 0
    var i = 0
    while i < v.len() {
        s += v[i]
        i += 1
    }
    s
}

/// Explicitly copies `v` into a new owned vector (never implicit).
pub fn clone_vec[T](v: ref Vec[T]) -> Vec[T] {
    var out = Vec[T].with_capacity(v.len())
    var i = 0
    while i < v.len() {
        out.push(v[i])
        i += 1
    }
    out
}

// ===========================================================================
// Lazy, zero-allocation cursor pipelines
// ===========================================================================

/// Zero-copy lazy cursor over `Vec[T]`, borrowing the source with `of(v)`.
pub struct Iter[T] {
    data: ref Vec[T],
    pos: i64
}

/// Returns a lazy cursor over `v`; no allocation and no element copy.
pub fn iter[T](v: ref Vec[T]) -> Iter[T] of(v) {
    Iter[T] { data: v, pos: 0 }
}

impl[T] Iter[T] {
    /// Returns `true` if at least one element remains.
    pub fn has_next(self) -> bool { self.pos < self.data.len() }
    /// Current zero-based cursor position.
    pub fn pos(self) -> i64 { self.pos }
    /// Length of the borrowed source vector.
    pub fn len(self) -> i64 { self.data.len() }
    /// Returns a borrowed reference to the next element and advances by one.
    pub fn next(mut self) -> ref T of(self) {
        let i = self.pos
        self.pos += 1
        self.data[i]
    }
    /// Lazily filters remaining elements (no allocation).
    pub fn filter(self, pred: fn(T) -> bool) -> FilterIter[T] of(self) {
        FilterIter[T] { data: self.data, pos: self.pos, pred: pred }
    }
    /// Folds remaining elements without allocating.
    pub fn fold[U](self, init: U, f: fn(U, T) -> U) -> U {
        var acc = init
        var i = self.pos
        while i < self.data.len() {
            acc = f(acc, self.data[i])
            i += 1
        }
        acc
    }
    /// Explicitly materializes remaining elements into a new owned vector.
    pub fn collect(self) -> Vec[T] {
        var out = Vec[T].with_capacity(self.data.len() - self.pos)
        var i = self.pos
        while i < self.data.len() {
            out.push(self.data[i])
            i += 1
        }
        out
    }
}

/// Lazy cursor that skips elements failing `pred`.
pub struct FilterIter[T] {
    data: ref Vec[T],
    pos: i64,
    pred: fn(T) -> bool
}

/// Returns a lazy filtered cursor over `v`; no allocation.
pub fn filter_lazy[T](v: ref Vec[T], pred: fn(T) -> bool) -> FilterIter[T] of(v) {
    FilterIter[T] { data: v, pos: 0, pred: pred }
}

impl[T] FilterIter[T] {
    /// Lazily maps remaining filtered elements (no allocation).
    pub fn map[U](self, f: fn(T) -> U) -> FilteredMappedIter[T, U] of(self) {
        FilteredMappedIter[T, U] { data: self.data, pos: self.pos, pred: self.pred, f: f }
    }
    /// Returns `true` if a matching element remains (no allocation).
    pub fn has_next(self) -> bool {
        let p = self.pred
        var i = self.pos
        while i < self.data.len() {
            if p(self.data[i]) { return true }
            i += 1
        }
        false
    }
    /// Returns the next matching element; call `has_next()` first.
    pub fn next(mut self) -> ref T of(self) {
        let p = self.pred
        while self.pos < self.data.len() {
            let idx = self.pos
            self.pos += 1
            if p(self.data[idx]) { return self.data[idx] }
        }
        self.data[0]
    }
    /// Folds remaining matching elements without allocating.
    pub fn fold[U](self, init: U, f: fn(U, T) -> U) -> U {
        let p = self.pred
        var acc = init
        var i = self.pos
        while i < self.data.len() {
            if p(self.data[i]) { acc = f(acc, self.data[i]) }
            i += 1
        }
        acc
    }
    /// Explicitly materializes remaining matching elements.
    pub fn collect(self) -> Vec[T] {
        let p = self.pred
        var out = Vec[T].with_capacity(self.data.len() - self.pos)
        var i = self.pos
        while i < self.data.len() {
            if p(self.data[i]) { out.push(self.data[i]) }
            i += 1
        }
        out
    }
}

/// Lazy cursor that applies `f` on demand (no allocation).
pub struct MappedIter[T, U] {
    data: ref Vec[T],
    pos: i64,
    f: fn(T) -> U
}

/// Returns a lazy mapped cursor over `v`; no allocation.
pub fn map_lazy[T, U](v: ref Vec[T], f: fn(T) -> U) -> MappedIter[T, U] of(v) {
    MappedIter[T, U] { data: v, pos: 0, f: f }
}

impl[T, U] MappedIter[T, U] {
    /// Returns `true` if an element remains.
    pub fn has_next(self) -> bool { self.pos < self.data.len() }
    /// Returns the next mapped element; call `has_next()` first.
    pub fn next(mut self) -> U {
        let fn_map = self.f
        let idx = self.pos
        self.pos += 1
        fn_map(self.data[idx])
    }
    /// Folds remaining mapped elements without allocating.
    pub fn fold[V](self, init: V, g: fn(V, U) -> V) -> V {
        let fn_map = self.f
        var acc = init
        var i = self.pos
        while i < self.data.len() {
            acc = g(acc, fn_map(self.data[i]))
            i += 1
        }
        acc
    }
    /// Explicitly materializes remaining mapped elements.
    pub fn collect(self) -> Vec[U] {
        let fn_map = self.f
        var out = Vec[U].with_capacity(self.data.len() - self.pos)
        var i = self.pos
        while i < self.data.len() {
            out.push(fn_map(self.data[i]))
            i += 1
        }
        out
    }
}

/// Lazy cursor that filters then maps elements on demand (no allocation).
pub struct FilteredMappedIter[T, U] {
    data: ref Vec[T],
    pos: i64,
    pred: fn(T) -> bool,
    f: fn(T) -> U
}

/// Returns a lazy filter-then-map cursor over `v`; no allocation.
pub fn filter_map_lazy[T, U](v: ref Vec[T], pred: fn(T) -> bool, f: fn(T) -> U) -> FilteredMappedIter[T, U] of(v) {
    FilteredMappedIter[T, U] { data: v, pos: 0, pred: pred, f: f }
}

impl[T, U] FilteredMappedIter[T, U] {
    /// Returns `true` if a matching element remains.
    pub fn has_next(self) -> bool {
        let p = self.pred
        var i = self.pos
        while i < self.data.len() {
            if p(self.data[i]) { return true }
            i += 1
        }
        false
    }
    /// Returns the next mapped element; call `has_next()` first.
    pub fn next(mut self) -> U {
        let p = self.pred
        let fn_map = self.f
        while self.pos < self.data.len() {
            let idx = self.pos
            self.pos += 1
            if p(self.data[idx]) { return fn_map(self.data[idx]) }
        }
        fn_map(self.data[0])
    }
    /// Folds remaining mapped elements without allocating.
    pub fn fold[V](self, init: V, g: fn(V, U) -> V) -> V {
        let p = self.pred
        let fn_map = self.f
        var acc = init
        var i = self.pos
        while i < self.data.len() {
            if p(self.data[i]) { acc = g(acc, fn_map(self.data[i])) }
            i += 1
        }
        acc
    }
    /// Explicitly materializes remaining mapped elements.
    pub fn collect(self) -> Vec[U] {
        let p = self.pred
        let fn_map = self.f
        var out = Vec[U].with_capacity(self.data.len() - self.pos)
        var i = self.pos
        while i < self.data.len() {
            if p(self.data[i]) { out.push(fn_map(self.data[i])) }
            i += 1
        }
        out
    }
}
