//! Grace High-Performance Zero-RC Collections (`std.collections`).
//!
//! All collections are uniquely owned with deterministic RAII scope-exit drops
//! and zero hidden reference counting or implicit clones:
//! - `HashMap`     : 16-way SSE2 SwissTable open-addressing map (`i64 -> i64`, WyHash)
//! - `SecureMap`   : 16-way SSE2 SwissTable with keyed SipHash-1-3 (DoS-resistant)
//! - `HashSet`     : 16-way SSE2 SwissTable set (`i64`)
//! - `StrMap`      : String-keyed 16-way SSE2 SwissTable (`str -> i64`)
//! - `Dict`        : String-to-string 16-way SSE2 SwissTable (`str -> str`)
//! - `Deque`       : Power-of-2 ring buffer (`push/pop` both ends in O(1))
//! - `BinaryHeap`  : Cache-friendly 4-ary max-heap (`push`, `pop`, `peek`)
//! - `Map[K, V]`   : Generic open-addressed hash map with 1-byte tag control array & full RAII `__drop`
//! - `Set[T]`      : Generic open-addressed hash set with 1-byte tag control array & full RAII `__drop`

use __mem
use std.prelude.{Option}

/// 16-way SSE2 SwissTable open-addressing map from `i64` to `i64` using WyHash (RAII-freed).
pub struct HashMap

impl HashMap {
    /// Creates an empty `HashMap`.
    pub fn new() -> HashMap
    /// Creates an empty `HashMap` pre-sized for `cap` entries.
    pub fn with_capacity(cap: i64) -> HashMap
    /// Inserts or overwrites `key -> val`.
    pub fn insert(mut self, key: i64, val: i64)
    /// Returns the value for `key`, or `default_val` if absent.
    pub fn get_or(self, key: i64, default_val: i64) -> i64
    /// Returns `true` if `key` is present.
    pub fn contains(self, key: i64) -> bool
    /// Removes `key`; returns `true` if it was present.
    pub fn remove(mut self, key: i64) -> bool
    /// Returns the number of entries in the map.
    pub fn len(self) -> i64
    /// Returns `true` if the map has zero entries.
    pub fn is_empty(self) -> bool
    /// Removes all entries while retaining allocated capacity.
    pub fn clear(mut self)
    /// Returns the sum of all stored values.
    pub fn sum_values(self) -> i64
    /// Returns an independent copy.
    pub fn clone(self) -> HashMap
}

/// DoS-resistant 16-way SSE2 SwissTable map (`i64 -> i64`) using keyed SipHash-1-3 (RAII-freed).
pub struct SecureMap

impl SecureMap {
    /// Creates an empty `SecureMap` with a fresh random SipHash key.
    pub fn new() -> SecureMap
    /// Creates an empty `SecureMap` pre-sized for `cap` entries.
    pub fn with_capacity(cap: i64) -> SecureMap
    /// Inserts or overwrites `key -> val`.
    pub fn insert(mut self, key: i64, val: i64)
    /// Returns the value for `key`, or `default_val` if absent.
    pub fn get_or(self, key: i64, default_val: i64) -> i64
    /// Returns `true` if `key` is present.
    pub fn contains(self, key: i64) -> bool
    /// Removes `key`; returns `true` if it was present.
    pub fn remove(mut self, key: i64) -> bool
    /// Returns the number of entries in the map.
    pub fn len(self) -> i64
    /// Returns `true` if the map has zero entries.
    pub fn is_empty(self) -> bool
    /// Removes all entries while retaining allocated capacity.
    pub fn clear(mut self)
    /// Returns the sum of all stored values.
    pub fn sum_values(self) -> i64
    /// Returns an independent copy.
    pub fn clone(self) -> SecureMap
}

/// 16-way SSE2 SwissTable set of `i64` keys (RAII-freed).
pub struct HashSet

impl HashSet {
    /// Creates an empty `HashSet`.
    pub fn new() -> HashSet
    /// Creates an empty `HashSet` pre-sized for `cap` elements.
    pub fn with_capacity(cap: i64) -> HashSet
    /// Inserts `key`; returns `true` if `key` was newly added.
    pub fn insert(mut self, key: i64) -> bool
    /// Returns `true` if `key` is in the set.
    pub fn contains(self, key: i64) -> bool
    /// Removes `key`; returns `true` if it was present.
    pub fn remove(mut self, key: i64) -> bool
    /// Returns the number of elements in the set.
    pub fn len(self) -> i64
    /// Removes all elements while retaining allocated capacity.
    pub fn clear(mut self)
    /// Returns an independent copy.
    pub fn clone(self) -> HashSet
}

/// String-keyed 16-way SSE2 SwissTable map (`str -> i64`, RAII-freed).
pub struct StrMap

impl StrMap {
    /// Creates an empty `StrMap`.
    pub fn new() -> StrMap
    /// Creates an empty `StrMap` pre-sized for `cap` entries.
    pub fn with_capacity(cap: i64) -> StrMap
    /// Inserts or overwrites `key -> val`.
    pub fn insert(mut self, key: str, val: i64)
    /// Returns the value for `key`, or `default_val` if absent.
    pub fn get_or(self, key: str, default_val: i64) -> i64
    /// Returns `true` if `key` is present.
    pub fn contains(self, key: str) -> bool
    /// Removes `key`; returns `true` if it was present.
    pub fn remove(mut self, key: str) -> bool
    /// Returns the number of entries in the map.
    pub fn len(self) -> i64
    /// Removes all entries while retaining allocated capacity.
    pub fn clear(mut self)
    /// Returns an independent copy.
    pub fn clone(self) -> StrMap
}

/// String-to-string 16-way SSE2 SwissTable dictionary (`str -> str`, RAII-freed).
pub struct Dict

impl Dict {
    /// Creates an empty `Dict`.
    pub fn new() -> Dict
    /// Creates an empty `Dict` pre-sized for `cap` entries.
    pub fn with_capacity(cap: i64) -> Dict
    /// Inserts or overwrites `key -> val`.
    pub fn set(mut self, key: str, val: str)
    /// Returns the value for `key`, or `""` if absent.
    pub fn get(self, key: str) -> str
    /// Returns the value for `key`, or `default_val` if absent.
    pub fn get_or(self, key: str, default_val: str) -> str
    /// Returns `true` if `key` is present.
    pub fn contains(self, key: str) -> bool
    /// Removes `key`; returns `true` if it was present.
    pub fn remove(mut self, key: str) -> bool
    /// Returns the number of entries in the dictionary.
    pub fn len(self) -> i64
    /// Returns `true` if the dictionary has zero entries.
    pub fn is_empty(self) -> bool
    /// Returns all keys currently in the dictionary as a `StrVec`.
    pub fn keys(self) -> StrVec
    /// Removes all entries while retaining allocated capacity.
    pub fn clear(mut self)
    /// Returns an independent copy.
    pub fn clone(self) -> Dict
}

/// Power-of-2 ring-buffer double-ended queue of `i64` values with O(1) push/pop at both ends (RAII-freed).
pub struct Deque

impl Deque {
    /// Creates an empty `Deque`.
    pub fn new() -> Deque
    /// Creates an empty `Deque` pre-allocated for `cap` elements.
    pub fn with_capacity(cap: i64) -> Deque
    /// Appends `val` to the back of the deque.
    pub fn push_back(mut self, val: i64)
    /// Prepends `val` to the front of the deque.
    pub fn push_front(mut self, val: i64)
    /// Removes and returns the back element.
    pub fn pop_back(mut self) -> i64
    /// Removes and returns the front element.
    pub fn pop_front(mut self) -> i64
    /// Returns the front element without removing it.
    pub fn peek_front(self) -> i64
    /// Returns the back element without removing it.
    pub fn peek_back(self) -> i64
    /// Returns the number of elements in the deque.
    pub fn len(self) -> i64
    /// Removes all elements while retaining allocated capacity.
    pub fn clear(mut self)
    /// Returns an independent copy.
    pub fn clone(self) -> Deque
}

/// Cache-friendly 4-ary max-heap priority queue of `i64` values (RAII-freed).
pub struct BinaryHeap

impl BinaryHeap {
    /// Creates an empty `BinaryHeap`.
    pub fn new() -> BinaryHeap
    /// Creates an empty `BinaryHeap` pre-allocated for `cap` elements.
    pub fn with_capacity(cap: i64) -> BinaryHeap
    /// Pushes `val` onto the heap.
    pub fn push(mut self, val: i64)
    /// Removes and returns the maximum element.
    pub fn pop(mut self) -> i64
    /// Returns the maximum element without removing it.
    pub fn peek(self) -> i64
    /// Returns the number of elements in the heap.
    pub fn len(self) -> i64
    /// Removes all elements while retaining allocated capacity.
    pub fn clear(mut self)
    /// Returns an independent copy.
    pub fn clone(self) -> BinaryHeap
}

/// Sums all `i64` elements in `v` (DBM proves loop bounds for AVX2 vectorization).
pub fn sum_i64(v: Vec[i64]) -> i64 {
    var acc: i64 = 0
    for i in 0..v.len() {
        acc += v[i]
    }
    acc
}

/// Returns the minimum value in non-empty `v`, or `default_val` if empty.
pub fn min_i64(v: Vec[i64], default_val: i64) -> i64 {
    let n = v.len()
    if n == 0 {
        return default_val
    }
    var m = v[0]
    for i in 1..n {
        if v[i] < m {
            m = v[i]
        }
    }
    m
}

/// Returns the maximum value in non-empty `v`, or `default_val` if empty.
pub fn max_i64(v: Vec[i64], default_val: i64) -> i64 {
    let n = v.len()
    if n == 0 {
        return default_val
    }
    var m = v[0]
    for i in 1..n {
        if v[i] > m {
            m = v[i]
        }
    }
    m
}

/// Reverses `v` in place in O(n) time and O(1) memory.
pub fn reverse(mut v: Vec[i64]) {
    let n = v.len()
    if n <= 1 {
        return
    }
    var lo: i64 = 0
    var hi: i64 = n - 1
    while lo < hi {
        let tmp = v[lo]
        v[lo] = v[hi]
        v[hi] = tmp
        lo += 1
        hi -= 1
    }
}

struct __MapKeySlot[K] {
    key: K,
}

struct __MapValSlot[V] {
    val: V,
}

/// Generic open-addressed hash map `Map[K, V]` with 1-byte hash-tag filtering and
/// deterministic RAII cleanup (`__drop`).
///
/// Works with scalar keys (`i64`, `u64`, `i32`, `bool`), `str` keys (heap-duplicated
/// on insert and freed on remove/`__drop`), and user structs implementing `hash_u64(self) -> u64`
/// and `eq(self, other: Self) -> bool`.
pub struct Map[K, V] {
    ctrl: Bytes,
    keys_buf: Vec[i64],
    vals_buf: Vec[i64],
    cap: i64,
    count: i64,
    used: i64,
}

impl[K, V] Map[K, V] {
    /// Creates an empty `Map[K, V]`.
    pub fn new() -> Map[K, V] {
        Map[K, V].with_capacity(8)
    }

    /// Creates an empty `Map[K, V]` pre-sized for at least `min_cap` entries.
    pub fn with_capacity(min_cap: i64) -> Map[K, V] {
        var cap: i64 = 8
        let want = if min_cap > 0 { (min_cap * 4) / 3 + 1 } else { 8 }
        while cap < want { cap = cap * 2 }
        Map {
            ctrl: Bytes.zeroed(cap),
            keys_buf: Vec[i64].zeroed(cap),
            vals_buf: Vec[i64].zeroed(cap),
            cap: cap,
            count: 0,
            used: 0,
        }
    }

    /// Returns the number of live entries in the map.
    pub fn len(self) -> i64 {
        self.count
    }

    /// Returns `true` if the map has zero entries.
    pub fn is_empty(self) -> bool {
        self.count == 0
    }

    fn find_slot(self, key: K, hash: i64) -> i64 {
        if self.cap <= 0 || self.count == 0 { return -1 }
        let mask = self.cap - 1
        let tag = 128 | ((hash >> 57) & 127)
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        var idx = hash & mask
        var probes: i64 = 0
        while probes < self.cap {
            let c = __mem.load_u8(cp, idx)
            if c == 0 { return -1 }
            if c == tag {
                let ks = (kp + idx * 8) as __MapKeySlot[K]
                if __mem.eq_val(ks.key, key) { return idx }
            }
            idx = (idx + 1) & mask
            probes += 1
        }
        -1
    }

    fn grow(mut self, new_cap: i64) {
        let old_cap = self.cap
        let old_ctrl = self.ctrl
        let old_keys = self.keys_buf
        let old_vals = self.vals_buf
        let old_cp = __mem.load_i64(__mem.ptr_of(old_ctrl), 0)
        let old_kp = __mem.load_i64(__mem.ptr_of(old_keys), 0)
        let old_vp = __mem.load_i64(__mem.ptr_of(old_vals), 0)

        let nctrl = Bytes.zeroed(new_cap)
        let nkeys = Vec[i64].zeroed(new_cap)
        let nvals = Vec[i64].zeroed(new_cap)
        let ncp = __mem.load_i64(__mem.ptr_of(nctrl), 0)
        let nkp = __mem.load_i64(__mem.ptr_of(nkeys), 0)
        let nvp = __mem.load_i64(__mem.ptr_of(nvals), 0)
        let mask = new_cap - 1

        var i: i64 = 0
        while i < old_cap {
            let c = __mem.load_u8(old_cp, i)
            if c >= 128 {
                let oks = (old_kp + i * 8) as __MapKeySlot[K]
                let h = __mem.hash_val(oks.key)
                let tag = 128 | ((h >> 57) & 127)
                var idx = h & mask
                while __mem.load_u8(ncp, idx) != 0 {
                    idx = (idx + 1) & mask
                }
                __mem.store_u8(ncp, idx, tag)
                __mem.store_i64(nkp, idx * 8, __mem.load_i64(old_kp, i * 8))
                __mem.store_i64(nvp, idx * 8, __mem.load_i64(old_vp, i * 8))
            }
            i += 1
        }
        self.ctrl = take nctrl
        self.keys_buf = take nkeys
        self.vals_buf = take nvals
        self.cap = new_cap
        self.used = self.count
        __mem.drop_val(old_ctrl)
        __mem.drop_val(old_keys)
        __mem.drop_val(old_vals)
    }

    /// Inserts or overwrites `key -> val`.
    pub fn insert(mut self, key: K, take val: V) {
        if self.used * 4 >= self.cap * 3 {
            let next_cap = if self.count * 2 >= self.cap { self.cap * 2 } else { self.cap }
            self.grow(next_cap)
        }
        let hash = __mem.hash_val(key)
        let tag = 128 | ((hash >> 57) & 127)
        let mask = self.cap - 1
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)

        var idx = hash & mask
        var first_tomb: i64 = -1
        var probes: i64 = 0
        while probes < self.cap {
            let c = __mem.load_u8(cp, idx)
            if c == 0 {
                let dst = if first_tomb >= 0 { first_tomb } else { idx }
                if first_tomb < 0 { self.used += 1 }
                __mem.store_u8(cp, dst, tag)
                var dks = (kp + dst * 8) as __MapKeySlot[K]
                var dvs = (vp + dst * 8) as __MapValSlot[V]
                dks.key = __mem.dup_if_str(key)
                dvs.val = __mem.dup_if_str(take val)
                self.count += 1
                return
            }
            if c == 1 {
                if first_tomb < 0 { first_tomb = idx }
            } else if c == tag {
                let ks = (kp + idx * 8) as __MapKeySlot[K]
                if __mem.eq_val(ks.key, key) {
                    var vs = (vp + idx * 8) as __MapValSlot[V]
                    __mem.drop_val_owned(vs.val)
                    vs.val = __mem.dup_if_str(take val)
                    return
                }
            }
            idx = (idx + 1) & mask
            probes += 1
        }
    }

    /// Returns `true` if `key` is present in the map.
    pub fn contains(self, key: K) -> bool {
        self.find_slot(key, __mem.hash_val(key)) >= 0
    }

    /// Returns `Option.Some(val)` for `key`, or `Option.None` if absent.
    /// Duplicates owned `str` values automatically. Values that own memory (`Vec`, structs with
    /// `__drop`) cannot be copied out (`error[cannot_move_borrowed]`): use `with_get`,
    /// `with_get_mut`, or `remove`.
    pub fn get(self, key: K) -> Option[V] {
        let idx = self.find_slot(key, __mem.hash_val(key))
        if idx < 0 { return Option[V].None }
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        let vs = (vp + idx * 8) as __MapValSlot[V]
        Option[V].Some(__mem.dup_if_str(vs.val))
    }

    /// Returns the stored value for `key`, or `default_val` if absent. Like `get`, not for values
    /// that own memory.
    pub fn get_or(self, key: K, take default_val: V) -> V {
        let idx = self.find_slot(key, __mem.hash_val(key))
        if idx < 0 { return default_val }
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        let vs = (vp + idx * 8) as __MapValSlot[V]
        __mem.dup_if_str(vs.val)
    }

    /// Borrows the value for `key` (read-only) and returns `Option.Some(f(val))`,
    /// or `Option.None` if absent. Safe for droppable values (`Vec`, `Counter`, etc.).
    pub fn with_get[R](self, key: K, f: fn(V) -> R) -> Option[R] {
        let idx = self.find_slot(key, __mem.hash_val(key))
        if idx < 0 { return Option[R].None }
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        let vs = (vp + idx * 8) as __MapValSlot[V]
        Option[R].Some(f(vs.val))
    }

    /// Borrows the value for `key` mutably and runs `f(mut val)`. Returns `true` if found.
    pub fn with_get_mut(mut self, key: K, f: fn(mut V)) -> bool {
        let idx = self.find_slot(key, __mem.hash_val(key))
        if idx < 0 { return false }
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        var vs = (vp + idx * 8) as __MapValSlot[V]
        f(mut vs.val)
        vs.val = __mem.own_if_str(vs.val)
        true
    }

    /// Removes `key` and returns its owned value as `Option[V]` (or `Option.None`).
    pub fn remove(mut self, key: K) -> Option[V] {
        let idx = self.find_slot(key, __mem.hash_val(key))
        if idx < 0 { return Option[V].None }
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        let ks = (kp + idx * 8) as __MapKeySlot[K]
        let vs = (vp + idx * 8) as __MapValSlot[V]
        let out = take vs.val
        __mem.drop_if_str(ks.key)
        __mem.store_i64(kp, idx * 8, 0)
        __mem.store_i64(vp, idx * 8, 0)
        __mem.store_u8(cp, idx, 1)
        self.count -= 1
        Option[V].Some(out)
    }

    /// Invokes `f(key, val)` for every live entry in the map.
    pub fn for_each(self, f: fn(K, V)) {
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        var i: i64 = 0
        while i < self.cap {
            if __mem.load_u8(cp, i) >= 128 {
                let ks = (kp + i * 8) as __MapKeySlot[K]
                let vs = (vp + i * 8) as __MapValSlot[V]
                f(ks.key, vs.val)
            }
            i += 1
        }
    }

    /// Folds all live `(key, val)` entries into an accumulator starting from `init`.
    pub fn fold[A](self, take init: A, f: fn(A, K, V) -> A) -> A {
        var acc = take init
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        var i: i64 = 0
        while i < self.cap {
            if __mem.load_u8(cp, i) >= 128 {
                let ks = (kp + i * 8) as __MapKeySlot[K]
                let vs = (vp + i * 8) as __MapValSlot[V]
                acc = f(take acc, ks.key, vs.val)
            }
            i += 1
        }
        acc
    }

    /// Returns an independent copy. `str` keys and values get their own text, and values that own memory are
    /// copied with their own `clone`.
    pub fn clone(self) -> Map[K, V] {
        let out = Map[K, V] {
            ctrl: self.ctrl.clone(),
            keys_buf: Vec[i64].zeroed(self.cap),
            vals_buf: Vec[i64].zeroed(self.cap),
            cap: self.cap,
            count: self.count,
            used: self.used,
        }
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        let nkp = __mem.load_i64(__mem.ptr_of(out.keys_buf), 0)
        let nvp = __mem.load_i64(__mem.ptr_of(out.vals_buf), 0)
        var i: i64 = 0
        while i < self.cap {
            if __mem.load_u8(cp, i) >= 128 {
                let ks = (kp + i * 8) as __MapKeySlot[K]
                let vs = (vp + i * 8) as __MapValSlot[V]
                var nks = (nkp + i * 8) as __MapKeySlot[K]
                var nvs = (nvp + i * 8) as __MapValSlot[V]
                nks.key = __mem.dup_if_str(ks.key)
                nvs.val = vs.val.clone()
            }
            i += 1
        }
        out
    }

    /// Drops and removes all entries while keeping allocated table capacity.
    pub fn clear(mut self) {
        if self.count == 0 && self.used == 0 { return }
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        var i: i64 = 0
        while i < self.cap {
            if __mem.load_u8(cp, i) >= 128 {
                let ks = (kp + i * 8) as __MapKeySlot[K]
                let vs = (vp + i * 8) as __MapValSlot[V]
                __mem.drop_if_str(ks.key)
                __mem.drop_val_owned(vs.val)
                __mem.store_i64(kp, i * 8, 0)
                __mem.store_i64(vp, i * 8, 0)
            }
            __mem.store_u8(cp, i, 0)
            i += 1
        }
        self.count = 0
        self.used = 0
    }

    /// Automatically drops all remaining keys, values, and backing buffers on scope exit.
    pub fn __drop(mut self) {
        if self.cap > 0 {
            self.clear()
            __mem.drop_val(self.ctrl)
            __mem.drop_val(self.keys_buf)
            __mem.drop_val(self.vals_buf)
            self.cap = 0
        }
    }
}

/// Generic open-addressed hash set `Set[T]` with 1-byte hash-tag filtering and RAII `__drop`.
pub struct Set[T] {
    ctrl: Bytes,
    keys_buf: Vec[i64],
    cap: i64,
    count: i64,
    used: i64,
}

impl[T] Set[T] {
    /// Creates an empty `Set[T]`.
    pub fn new() -> Set[T] {
        Set[T].with_capacity(8)
    }

    /// Creates an empty `Set[T]` pre-sized for at least `min_cap` elements.
    pub fn with_capacity(min_cap: i64) -> Set[T] {
        var cap: i64 = 8
        let want = if min_cap > 0 { (min_cap * 4) / 3 + 1 } else { 8 }
        while cap < want { cap = cap * 2 }
        Set {
            ctrl: Bytes.zeroed(cap),
            keys_buf: Vec[i64].zeroed(cap),
            cap: cap,
            count: 0,
            used: 0,
        }
    }

    /// Returns the number of elements in the set.
    pub fn len(self) -> i64 {
        self.count
    }

    /// Returns `true` if the set has zero elements.
    pub fn is_empty(self) -> bool {
        self.count == 0
    }

    fn find_slot(self, elem: T, hash: i64) -> i64 {
        if self.cap <= 0 || self.count == 0 { return -1 }
        let mask = self.cap - 1
        let tag = 128 | ((hash >> 57) & 127)
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        var idx = hash & mask
        var probes: i64 = 0
        while probes < self.cap {
            let c = __mem.load_u8(cp, idx)
            if c == 0 { return -1 }
            if c == tag {
                let ks = (kp + idx * 8) as __MapKeySlot[T]
                if __mem.eq_val(ks.key, elem) { return idx }
            }
            idx = (idx + 1) & mask
            probes += 1
        }
        -1
    }

    fn grow(mut self, new_cap: i64) {
        let old_cap = self.cap
        let old_ctrl = self.ctrl
        let old_keys = self.keys_buf
        let old_cp = __mem.load_i64(__mem.ptr_of(old_ctrl), 0)
        let old_kp = __mem.load_i64(__mem.ptr_of(old_keys), 0)

        let nctrl = Bytes.zeroed(new_cap)
        let nkeys = Vec[i64].zeroed(new_cap)
        let ncp = __mem.load_i64(__mem.ptr_of(nctrl), 0)
        let nkp = __mem.load_i64(__mem.ptr_of(nkeys), 0)
        let mask = new_cap - 1

        var i: i64 = 0
        while i < old_cap {
            let c = __mem.load_u8(old_cp, i)
            if c >= 128 {
                let oks = (old_kp + i * 8) as __MapKeySlot[T]
                let h = __mem.hash_val(oks.key)
                let tag = 128 | ((h >> 57) & 127)
                var idx = h & mask
                while __mem.load_u8(ncp, idx) != 0 {
                    idx = (idx + 1) & mask
                }
                __mem.store_u8(ncp, idx, tag)
                __mem.store_i64(nkp, idx * 8, __mem.load_i64(old_kp, i * 8))
            }
            i += 1
        }
        self.ctrl = take nctrl
        self.keys_buf = take nkeys
        self.cap = new_cap
        self.used = self.count
        __mem.drop_val(old_ctrl)
        __mem.drop_val(old_keys)
    }

    /// Inserts `elem`. Returns `true` if newly inserted, `false` if already present.
    pub fn insert(mut self, elem: T) -> bool {
        if self.used * 4 >= self.cap * 3 {
            let next_cap = if self.count * 2 >= self.cap { self.cap * 2 } else { self.cap }
            self.grow(next_cap)
        }
        let hash = __mem.hash_val(elem)
        let tag = 128 | ((hash >> 57) & 127)
        let mask = self.cap - 1
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)

        var idx = hash & mask
        var first_tomb: i64 = -1
        var probes: i64 = 0
        while probes < self.cap {
            let c = __mem.load_u8(cp, idx)
            if c == 0 {
                let dst = if first_tomb >= 0 { first_tomb } else { idx }
                if first_tomb < 0 { self.used += 1 }
                __mem.store_u8(cp, dst, tag)
                var dks = (kp + dst * 8) as __MapKeySlot[T]
                dks.key = __mem.dup_if_str(elem)
                self.count += 1
                return true
            }
            if c == 1 {
                if first_tomb < 0 { first_tomb = idx }
            } else if c == tag {
                let ks = (kp + idx * 8) as __MapKeySlot[T]
                if __mem.eq_val(ks.key, elem) { return false }
            }
            idx = (idx + 1) & mask
            probes += 1
        }
        false
    }

    /// Returns `true` if `elem` is in the set.
    pub fn contains(self, elem: T) -> bool {
        self.find_slot(elem, __mem.hash_val(elem)) >= 0
    }

    /// Removes `elem`; returns `true` if it was present.
    pub fn remove(mut self, elem: T) -> bool {
        let idx = self.find_slot(elem, __mem.hash_val(elem))
        if idx < 0 { return false }
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        let ks = (kp + idx * 8) as __MapKeySlot[T]
        __mem.drop_if_str(ks.key)
        __mem.store_i64(kp, idx * 8, 0)
        __mem.store_u8(cp, idx, 1)
        self.count -= 1
        true
    }

    /// Invokes `f(elem)` for every live element in the set.
    pub fn for_each(self, f: fn(T)) {
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        var i: i64 = 0
        while i < self.cap {
            if __mem.load_u8(cp, i) >= 128 {
                let ks = (kp + i * 8) as __MapKeySlot[T]
                f(ks.key)
            }
            i += 1
        }
    }

    /// Folds all live elements into an accumulator starting from `init`.
    pub fn fold[A](self, take init: A, f: fn(A, T) -> A) -> A {
        var acc = take init
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        var i: i64 = 0
        while i < self.cap {
            if __mem.load_u8(cp, i) >= 128 {
                let ks = (kp + i * 8) as __MapKeySlot[T]
                acc = f(take acc, ks.key)
            }
            i += 1
        }
        acc
    }

    /// Returns an independent copy. `str` elements get their own text.
    pub fn clone(self) -> Set[T] {
        let out = Set[T] {
            ctrl: self.ctrl.clone(),
            keys_buf: Vec[i64].zeroed(self.cap),
            cap: self.cap,
            count: self.count,
            used: self.used,
        }
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        let nkp = __mem.load_i64(__mem.ptr_of(out.keys_buf), 0)
        var i: i64 = 0
        while i < self.cap {
            if __mem.load_u8(cp, i) >= 128 {
                let ks = (kp + i * 8) as __MapKeySlot[T]
                var nks = (nkp + i * 8) as __MapKeySlot[T]
                nks.key = __mem.dup_if_str(ks.key)
            }
            i += 1
        }
        out
    }

    /// Drops and removes all elements while keeping allocated capacity.
    pub fn clear(mut self) {
        if self.count == 0 && self.used == 0 { return }
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        var i: i64 = 0
        while i < self.cap {
            if __mem.load_u8(cp, i) >= 128 {
                let ks = (kp + i * 8) as __MapKeySlot[T]
                __mem.drop_if_str(ks.key)
                __mem.store_i64(kp, i * 8, 0)
            }
            __mem.store_u8(cp, i, 0)
            i += 1
        }
        self.count = 0
        self.used = 0
    }

    /// Automatically drops all remaining elements and backing buffers on scope exit.
    pub fn __drop(mut self) {
        if self.cap > 0 {
            self.clear()
            __mem.drop_val(self.ctrl)
            __mem.drop_val(self.keys_buf)
            self.cap = 0
        }
    }
}

/// Generic insertion-order-preserving hash map `IndexMap[K, V]` with O(1) lookup,
/// O(1) index access (`key_at` / `val_at`), deterministic iteration order, and RAII `__drop`.
pub struct IndexMap[K, V] {
    ctrl: Bytes,
    slots: Vec[i64],     // hash table slot -> entry index (0..count-1)
    keys_buf: Vec[i64],  // dense insertion-ordered keys
    vals_buf: Vec[i64],  // dense insertion-ordered values
    cap: i64,
    count: i64,
    used: i64,
}

impl[K, V] IndexMap[K, V] {
    /// Creates an empty `IndexMap[K, V]`.
    pub fn new() -> IndexMap[K, V] {
        IndexMap[K, V].with_capacity(8)
    }

    /// Creates an empty `IndexMap[K, V]` pre-sized for `min_cap` entries.
    pub fn with_capacity(min_cap: i64) -> IndexMap[K, V] {
        var cap: i64 = 8
        let want = if min_cap > 0 { (min_cap * 4) / 3 + 1 } else { 8 }
        while cap < want { cap = cap * 2 }
        IndexMap {
            ctrl: Bytes.zeroed(cap),
            slots: Vec[i64].zeroed(cap),
            keys_buf: Vec[i64].with_capacity(if min_cap > 8 { min_cap } else { 8 }),
            vals_buf: Vec[i64].with_capacity(if min_cap > 8 { min_cap } else { 8 }),
            cap: cap,
            count: 0,
            used: 0,
        }
    }

    pub fn len(self) -> i64 { self.count }
    pub fn is_empty(self) -> bool { self.count == 0 }

    fn find_table_slot(self, key: K, hash: i64) -> i64 {
        if self.cap <= 0 || self.count == 0 { return -1 }
        let mask = self.cap - 1
        let tag = 128 | ((hash >> 57) & 127)
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        let sp = __mem.load_i64(__mem.ptr_of(self.slots), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        var idx = hash & mask
        var probes: i64 = 0
        while probes < self.cap {
            let c = __mem.load_u8(cp, idx)
            if c == 0 { return -1 }
            if c == tag {
                let ei = __mem.load_i64(sp, idx * 8)
                let ks = (kp + ei * 8) as __MapKeySlot[K]
                if __mem.eq_val(ks.key, key) { return idx }
            }
            idx = (idx + 1) & mask
            probes += 1
        }
        -1
    }

    fn rebuild_table(mut self, new_cap: i64) {
        let old_ctrl = self.ctrl
        let old_slots = self.slots
        let nctrl = Bytes.zeroed(new_cap)
        let nslots = Vec[i64].zeroed(new_cap)
        let ncp = __mem.load_i64(__mem.ptr_of(nctrl), 0)
        let nsp = __mem.load_i64(__mem.ptr_of(nslots), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        let mask = new_cap - 1
        var ei: i64 = 0
        while ei < self.count {
            let ks = (kp + ei * 8) as __MapKeySlot[K]
            let h = __mem.hash_val(ks.key)
            let tag = 128 | ((h >> 57) & 127)
            var idx = h & mask
            while __mem.load_u8(ncp, idx) != 0 {
                idx = (idx + 1) & mask
            }
            __mem.store_u8(ncp, idx, tag)
            __mem.store_i64(nsp, idx * 8, ei)
            ei += 1
        }
        self.ctrl = take nctrl
        self.slots = take nslots
        self.cap = new_cap
        self.used = self.count
        __mem.drop_val(old_ctrl)
        __mem.drop_val(old_slots)
    }

    /// Inserts or updates `key -> val`, preserving insertion order of existing keys.
    pub fn insert(mut self, key: K, take val: V) {
        if self.used * 4 >= self.cap * 3 {
            let next_cap = if self.count * 2 >= self.cap { self.cap * 2 } else { self.cap }
            self.rebuild_table(next_cap)
        }
        let hash = __mem.hash_val(key)
        let tag = 128 | ((hash >> 57) & 127)
        let mask = self.cap - 1
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        let sp = __mem.load_i64(__mem.ptr_of(self.slots), 0)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)

        var idx = hash & mask
        var first_tomb: i64 = -1
        var probes: i64 = 0
        while probes < self.cap {
            let c = __mem.load_u8(cp, idx)
            if c == 0 {
                let dst = if first_tomb >= 0 { first_tomb } else { idx }
                if first_tomb < 0 { self.used += 1 }
                let ei = self.count
                self.keys_buf.push(0)
                self.vals_buf.push(0)
                let kp2 = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
                let vp2 = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
                var dks = (kp2 + ei * 8) as __MapKeySlot[K]
                var dvs = (vp2 + ei * 8) as __MapValSlot[V]
                dks.key = __mem.dup_if_str(key)
                dvs.val = __mem.dup_if_str(take val)
                __mem.store_u8(cp, dst, tag)
                __mem.store_i64(sp, dst * 8, ei)
                self.count += 1
                return
            }
            if c == 1 {
                if first_tomb < 0 { first_tomb = idx }
            } else if c == tag {
                let ei = __mem.load_i64(sp, idx * 8)
                let ks = (kp + ei * 8) as __MapKeySlot[K]
                if __mem.eq_val(ks.key, key) {
                    var vs = (vp + ei * 8) as __MapValSlot[V]
                    __mem.drop_val_owned(vs.val)
                    vs.val = __mem.dup_if_str(take val)
                    return
                }
            }
            idx = (idx + 1) & mask
            probes += 1
        }
    }

    /// Returns `true` if `key` is present.
    pub fn contains(self, key: K) -> bool {
        self.find_table_slot(key, __mem.hash_val(key)) >= 0
    }

    /// Returns the 0-based insertion index of `key`, or `-1` if absent.
    pub fn get_index(self, key: K) -> i64 {
        let slot = self.find_table_slot(key, __mem.hash_val(key))
        if slot < 0 { return -1 }
        let sp = __mem.load_i64(__mem.ptr_of(self.slots), 0)
        __mem.load_i64(sp, slot * 8)
    }

    /// Returns `Option.Some(val)` if present, else `Option.None`. Values that own memory (`Vec`,
    /// structs with `__drop`) cannot be copied out (`error[cannot_move_borrowed]`): use `with_get`,
    /// `with_get_mut`, or `remove`.
    pub fn get(self, key: K) -> Option[V] {
        let ei = self.get_index(key)
        if ei < 0 { return Option[V].None }
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        let vs = (vp + ei * 8) as __MapValSlot[V]
        Option[V].Some(__mem.dup_if_str(vs.val))
    }

    /// Borrows the value for `key` (read-only) and returns `Option.Some(f(val))`,
    /// or `Option.None` if absent.
    pub fn with_get[R](self, key: K, f: fn(V) -> R) -> Option[R] {
        let ei = self.get_index(key)
        if ei < 0 { return Option[R].None }
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        let vs = (vp + ei * 8) as __MapValSlot[V]
        Option[R].Some(f(vs.val))
    }

    /// Borrows the value for `key` mutably and runs `f(mut val)`. Returns `true` if found.
    pub fn with_get_mut(mut self, key: K, f: fn(mut V)) -> bool {
        let ei = self.get_index(key)
        if ei < 0 { return false }
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        var vs = (vp + ei * 8) as __MapValSlot[V]
        f(mut vs.val)
        vs.val = __mem.own_if_str(vs.val)
        true
    }

    /// Returns the key at insertion index `idx`. For keys that own memory, use `for_each`.
    pub fn key_at(self, idx: i64) -> K {
        assert idx >= 0 && idx < self.count, "IndexMap.key_at index out of bounds"
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        let ks = (kp + idx * 8) as __MapKeySlot[K]
        ks.key
    }

    /// Returns the value at insertion index `idx`. For values that own memory, use `for_each`.
    pub fn val_at(self, idx: i64) -> V {
        assert idx >= 0 && idx < self.count, "IndexMap.val_at index out of bounds"
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        let vs = (vp + idx * 8) as __MapValSlot[V]
        __mem.dup_if_str(vs.val)
    }

    /// Removes `key` while preserving the relative order of all remaining entries.
    pub fn shift_remove(mut self, key: K) -> Option[V] {
        let slot = self.find_table_slot(key, __mem.hash_val(key))
        if slot < 0 { return Option[V].None }
        let sp = __mem.load_i64(__mem.ptr_of(self.slots), 0)
        let ei = __mem.load_i64(sp, slot * 8)
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        let ks = (kp + ei * 8) as __MapKeySlot[K]
        let vs = (vp + ei * 8) as __MapValSlot[V]
        let out_val = take vs.val
        __mem.drop_if_str(ks.key)
        var j = ei
        while j + 1 < self.count {
            __mem.store_i64(kp, j * 8, __mem.load_i64(kp, (j + 1) * 8))
            __mem.store_i64(vp, j * 8, __mem.load_i64(vp, (j + 1) * 8))
            j += 1
        }
        let _ = self.keys_buf.pop()
        let _ = self.vals_buf.pop()
        self.count -= 1
        self.rebuild_table(self.cap)
        Option[V].Some(out_val)
    }

    /// Alias for `shift_remove(key)` (preserves insertion order).
    pub fn remove(mut self, key: K) -> Option[V] {
        self.shift_remove(key)
    }

    /// Invokes `f(key, val)` in deterministic insertion order.
    pub fn for_each(self, f: fn(K, V)) {
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        var i: i64 = 0
        while i < self.count {
            let ks = (kp + i * 8) as __MapKeySlot[K]
            let vs = (vp + i * 8) as __MapValSlot[V]
            f(ks.key, vs.val)
            i += 1
        }
    }

    /// Folds entries in deterministic insertion order.
    pub fn fold[A](self, take init: A, f: fn(A, K, V) -> A) -> A {
        var acc = take init
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        var i: i64 = 0
        while i < self.count {
            let ks = (kp + i * 8) as __MapKeySlot[K]
            let vs = (vp + i * 8) as __MapValSlot[V]
            acc = f(take acc, ks.key, vs.val)
            i += 1
        }
        acc
    }

    /// Returns an independent copy with the entries in the same order. `str` keys and values get their own text,
    /// and values that own memory are copied with their own `clone`.
    pub fn clone(self) -> IndexMap[K, V] {
        let out = IndexMap[K, V] {
            ctrl: self.ctrl.clone(),
            slots: self.slots.clone(),
            keys_buf: Vec[i64].zeroed(self.count),
            vals_buf: Vec[i64].zeroed(self.count),
            cap: self.cap,
            count: self.count,
            used: self.used,
        }
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        let nkp = __mem.load_i64(__mem.ptr_of(out.keys_buf), 0)
        let nvp = __mem.load_i64(__mem.ptr_of(out.vals_buf), 0)
        var i: i64 = 0
        while i < self.count {
            let ks = (kp + i * 8) as __MapKeySlot[K]
            let vs = (vp + i * 8) as __MapValSlot[V]
            var nks = (nkp + i * 8) as __MapKeySlot[K]
            var nvs = (nvp + i * 8) as __MapValSlot[V]
            nks.key = __mem.dup_if_str(ks.key)
            nvs.val = vs.val.clone()
            i += 1
        }
        out
    }

    /// Drops all entries while keeping table capacity.
    pub fn clear(mut self) {
        if self.count == 0 && self.used == 0 { return }
        let kp = __mem.load_i64(__mem.ptr_of(self.keys_buf), 0)
        let vp = __mem.load_i64(__mem.ptr_of(self.vals_buf), 0)
        var i: i64 = 0
        while i < self.count {
            let ks = (kp + i * 8) as __MapKeySlot[K]
            let vs = (vp + i * 8) as __MapValSlot[V]
            __mem.drop_if_str(ks.key)
            __mem.drop_val_owned(vs.val)
            i += 1
        }
        self.keys_buf.clear()
        self.vals_buf.clear()
        let cp = __mem.load_i64(__mem.ptr_of(self.ctrl), 0)
        __mem.memset(cp, 0, self.cap)
        self.count = 0
        self.used = 0
    }

    pub fn __drop(mut self) {
        if self.cap > 0 {
            self.clear()
            __mem.drop_val(self.ctrl)
            __mem.drop_val(self.slots)
            __mem.drop_val(self.keys_buf)
            __mem.drop_val(self.vals_buf)
            self.cap = 0
        }
    }
}

/// Generic insertion-order-preserving hash set `IndexSet[T]`.
pub struct IndexSet[T] {
    inner: IndexMap[T, i64],
}

impl[T] IndexSet[T] {
    pub fn new() -> IndexSet[T] {
        IndexSet { inner: IndexMap[T, i64].new() }
    }

    pub fn with_capacity(min_cap: i64) -> IndexSet[T] {
        IndexSet { inner: IndexMap[T, i64].with_capacity(min_cap) }
    }

    pub fn len(self) -> i64 { self.inner.len() }
    pub fn is_empty(self) -> bool { self.inner.is_empty() }

    pub fn insert(mut self, elem: T) -> bool {
        if self.inner.contains(elem) { return false }
        self.inner.insert(elem, 1)
        true
    }

    pub fn contains(self, elem: T) -> bool { self.inner.contains(elem) }
    pub fn get_index(self, elem: T) -> i64 { self.inner.get_index(elem) }
    pub fn at(self, idx: i64) -> T { self.inner.key_at(idx) }

    pub fn remove(mut self, elem: T) -> bool {
        self.inner.shift_remove(elem).is_some()
    }

    pub fn for_each(self, f: fn(T)) {
        var i: i64 = 0
        let n = self.inner.len()
        while i < n {
            f(self.inner.key_at(i))
            i += 1
        }
    }

    pub fn clear(mut self) { self.inner.clear() }
    /// Returns an independent copy with the elements in the same order.
    pub fn clone(self) -> IndexSet[T] { IndexSet { inner: self.inner.clone() } }
}
