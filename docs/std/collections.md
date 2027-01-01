# `std.collections`

```grace
use std.collections
```

Grace High-Performance Zero-RC Collections (`std.collections`).

All collections are uniquely owned with deterministic RAII scope-exit drops
and zero hidden reference counting or implicit clones:
- `HashMap`     : 16-way SSE2 SwissTable open-addressing map (`i64 -> i64`, WyHash)
- `SecureMap`   : 16-way SSE2 SwissTable with keyed SipHash-1-3 (DoS-resistant)
- `HashSet`     : 16-way SSE2 SwissTable set (`i64`)
- `StrMap`      : String-keyed 16-way SSE2 SwissTable (`str -> i64`)
- `Dict`        : String-to-string 16-way SSE2 SwissTable (`str -> str`)
- `Deque`       : Power-of-2 ring buffer (`push/pop` both ends in O(1))
- `BinaryHeap`  : Cache-friendly 4-ary max-heap (`push`, `pop`, `peek`)
- `Map[K, V]`   : Generic open-addressed hash map with 1-byte tag control array & full RAII `__drop`
- `Set[T]`      : Generic open-addressed hash set with 1-byte tag control array & full RAII `__drop`

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/collections.grace)

## Types & Structs

### `HashMap` · [L19](https://github.com/egoist/grace/blob/master/std/collections.grace#L19)

```grace
pub struct HashMap
```

16-way SSE2 SwissTable open-addressing map from `i64` to `i64` using WyHash (RAII-freed).

### `SecureMap` · [L47](https://github.com/egoist/grace/blob/master/std/collections.grace#L47)

```grace
pub struct SecureMap
```

DoS-resistant 16-way SSE2 SwissTable map (`i64 -> i64`) using keyed SipHash-1-3 (RAII-freed).

### `HashSet` · [L75](https://github.com/egoist/grace/blob/master/std/collections.grace#L75)

```grace
pub struct HashSet
```

16-way SSE2 SwissTable set of `i64` keys (RAII-freed).

### `StrMap` · [L97](https://github.com/egoist/grace/blob/master/std/collections.grace#L97)

```grace
pub struct StrMap
```

String-keyed 16-way SSE2 SwissTable map (`str -> i64`, RAII-freed).

### `Dict` · [L121](https://github.com/egoist/grace/blob/master/std/collections.grace#L121)

```grace
pub struct Dict
```

String-to-string 16-way SSE2 SwissTable dictionary (`str -> str`, RAII-freed).

### `Deque` · [L151](https://github.com/egoist/grace/blob/master/std/collections.grace#L151)

```grace
pub struct Deque
```

Power-of-2 ring-buffer double-ended queue of `i64` values with O(1) push/pop at both ends (RAII-freed).

### `BinaryHeap` · [L179](https://github.com/egoist/grace/blob/master/std/collections.grace#L179)

```grace
pub struct BinaryHeap
```

Cache-friendly 4-ary max-heap priority queue of `i64` values (RAII-freed).

### `Map` · [L270](https://github.com/egoist/grace/blob/master/std/collections.grace#L270)

```grace
pub struct Map[K, V] {
    ctrl: Bytes,
    keys_buf: Vec[i64],
    vals_buf: Vec[i64],
    cap: i64,
    count: i64,
    used: i64,
}
```

Generic open-addressed hash map `Map[K, V]` with 1-byte hash-tag filtering and
deterministic RAII cleanup (`__drop`).

Works with scalar keys (`i64`, `u64`, `i32`, `bool`), `str` keys (heap-duplicated
on insert and freed on remove/`__drop`), and user structs implementing `hash_u64(self) -> u64`
and `eq(self, other: Self) -> bool`.

### `Set` · [L587](https://github.com/egoist/grace/blob/master/std/collections.grace#L587)

```grace
pub struct Set[T] {
    ctrl: Bytes,
    keys_buf: Vec[i64],
    cap: i64,
    count: i64,
    used: i64,
}
```

Generic open-addressed hash set `Set[T]` with 1-byte hash-tag filtering and RAII `__drop`.

### `IndexMap` · [L826](https://github.com/egoist/grace/blob/master/std/collections.grace#L826)

```grace
pub struct IndexMap[K, V] {
    ctrl: Bytes,
    slots: Vec[i64],     // hash table slot -> entry index (0..count-1)
    keys_buf: Vec[i64],  // dense insertion-ordered keys
    vals_buf: Vec[i64],  // dense insertion-ordered values
    cap: i64,
    count: i64,
    used: i64,
}
```

Generic insertion-order-preserving hash map `IndexMap[K, V]` with O(1) lookup,
O(1) index access (`key_at` / `val_at`), deterministic iteration order, and RAII `__drop`.

### `IndexSet` · [L1149](https://github.com/egoist/grace/blob/master/std/collections.grace#L1149)

```grace
pub struct IndexSet[T] {
    inner: IndexMap[T, i64],
}
```

Generic insertion-order-preserving hash set `IndexSet[T]`.

## Functions

### `sum_i64` · [L201](https://github.com/egoist/grace/blob/master/std/collections.grace#L201)

```grace
pub fn sum_i64(v: Vec[i64]) -> i64
```

Sums all `i64` elements in `v` (DBM proves loop bounds for AVX2 vectorization).

### `min_i64` · [L210](https://github.com/egoist/grace/blob/master/std/collections.grace#L210)

```grace
pub fn min_i64(v: Vec[i64], default_val: i64) -> i64
```

Returns the minimum value in non-empty `v`, or `default_val` if empty.

### `max_i64` · [L225](https://github.com/egoist/grace/blob/master/std/collections.grace#L225)

```grace
pub fn max_i64(v: Vec[i64], default_val: i64) -> i64
```

Returns the maximum value in non-empty `v`, or `default_val` if empty.

### `reverse` · [L240](https://github.com/egoist/grace/blob/master/std/collections.grace#L240)

```grace
pub fn reverse(mut v: Vec[i64])
```

Reverses `v` in place in O(n) time and O(1) memory.

## Methods

### `HashMap.new` · [L23](https://github.com/egoist/grace/blob/master/std/collections.grace#L23)

```grace
pub fn new() -> HashMap
```

Creates an empty `HashMap`.

### `HashMap.with_capacity` · [L25](https://github.com/egoist/grace/blob/master/std/collections.grace#L25)

```grace
pub fn with_capacity(cap: i64) -> HashMap
```

Creates an empty `HashMap` pre-sized for `cap` entries.

### `HashMap.insert` · [L27](https://github.com/egoist/grace/blob/master/std/collections.grace#L27)

```grace
pub fn insert(mut self, key: i64, val: i64)
```

Inserts or overwrites `key -> val`.

### `HashMap.get_or` · [L29](https://github.com/egoist/grace/blob/master/std/collections.grace#L29)

```grace
pub fn get_or(self, key: i64, default_val: i64) -> i64
```

Returns the value for `key`, or `default_val` if absent.

### `HashMap.contains` · [L31](https://github.com/egoist/grace/blob/master/std/collections.grace#L31)

```grace
pub fn contains(self, key: i64) -> bool
```

Returns `true` if `key` is present.

### `HashMap.remove` · [L33](https://github.com/egoist/grace/blob/master/std/collections.grace#L33)

```grace
pub fn remove(mut self, key: i64) -> bool
```

Removes `key`; returns `true` if it was present.

### `HashMap.len` · [L35](https://github.com/egoist/grace/blob/master/std/collections.grace#L35)

```grace
pub fn len(self) -> i64
```

Returns the number of entries in the map.

### `HashMap.is_empty` · [L37](https://github.com/egoist/grace/blob/master/std/collections.grace#L37)

```grace
pub fn is_empty(self) -> bool
```

Returns `true` if the map has zero entries.

### `HashMap.clear` · [L39](https://github.com/egoist/grace/blob/master/std/collections.grace#L39)

```grace
pub fn clear(mut self)
```

Removes all entries while retaining allocated capacity.

### `HashMap.sum_values` · [L41](https://github.com/egoist/grace/blob/master/std/collections.grace#L41)

```grace
pub fn sum_values(self) -> i64
```

Returns the sum of all stored values.

### `HashMap.clone` · [L43](https://github.com/egoist/grace/blob/master/std/collections.grace#L43)

```grace
pub fn clone(self) -> HashMap
```

Returns an independent copy.

### `SecureMap.new` · [L51](https://github.com/egoist/grace/blob/master/std/collections.grace#L51)

```grace
pub fn new() -> SecureMap
```

Creates an empty `SecureMap` with a fresh random SipHash key.

### `SecureMap.with_capacity` · [L53](https://github.com/egoist/grace/blob/master/std/collections.grace#L53)

```grace
pub fn with_capacity(cap: i64) -> SecureMap
```

Creates an empty `SecureMap` pre-sized for `cap` entries.

### `SecureMap.insert` · [L55](https://github.com/egoist/grace/blob/master/std/collections.grace#L55)

```grace
pub fn insert(mut self, key: i64, val: i64)
```

Inserts or overwrites `key -> val`.

### `SecureMap.get_or` · [L57](https://github.com/egoist/grace/blob/master/std/collections.grace#L57)

```grace
pub fn get_or(self, key: i64, default_val: i64) -> i64
```

Returns the value for `key`, or `default_val` if absent.

### `SecureMap.contains` · [L59](https://github.com/egoist/grace/blob/master/std/collections.grace#L59)

```grace
pub fn contains(self, key: i64) -> bool
```

Returns `true` if `key` is present.

### `SecureMap.remove` · [L61](https://github.com/egoist/grace/blob/master/std/collections.grace#L61)

```grace
pub fn remove(mut self, key: i64) -> bool
```

Removes `key`; returns `true` if it was present.

### `SecureMap.len` · [L63](https://github.com/egoist/grace/blob/master/std/collections.grace#L63)

```grace
pub fn len(self) -> i64
```

Returns the number of entries in the map.

### `SecureMap.is_empty` · [L65](https://github.com/egoist/grace/blob/master/std/collections.grace#L65)

```grace
pub fn is_empty(self) -> bool
```

Returns `true` if the map has zero entries.

### `SecureMap.clear` · [L67](https://github.com/egoist/grace/blob/master/std/collections.grace#L67)

```grace
pub fn clear(mut self)
```

Removes all entries while retaining allocated capacity.

### `SecureMap.sum_values` · [L69](https://github.com/egoist/grace/blob/master/std/collections.grace#L69)

```grace
pub fn sum_values(self) -> i64
```

Returns the sum of all stored values.

### `SecureMap.clone` · [L71](https://github.com/egoist/grace/blob/master/std/collections.grace#L71)

```grace
pub fn clone(self) -> SecureMap
```

Returns an independent copy.

### `HashSet.new` · [L79](https://github.com/egoist/grace/blob/master/std/collections.grace#L79)

```grace
pub fn new() -> HashSet
```

Creates an empty `HashSet`.

### `HashSet.with_capacity` · [L81](https://github.com/egoist/grace/blob/master/std/collections.grace#L81)

```grace
pub fn with_capacity(cap: i64) -> HashSet
```

Creates an empty `HashSet` pre-sized for `cap` elements.

### `HashSet.insert` · [L83](https://github.com/egoist/grace/blob/master/std/collections.grace#L83)

```grace
pub fn insert(mut self, key: i64) -> bool
```

Inserts `key`; returns `true` if `key` was newly added.

### `HashSet.contains` · [L85](https://github.com/egoist/grace/blob/master/std/collections.grace#L85)

```grace
pub fn contains(self, key: i64) -> bool
```

Returns `true` if `key` is in the set.

### `HashSet.remove` · [L87](https://github.com/egoist/grace/blob/master/std/collections.grace#L87)

```grace
pub fn remove(mut self, key: i64) -> bool
```

Removes `key`; returns `true` if it was present.

### `HashSet.len` · [L89](https://github.com/egoist/grace/blob/master/std/collections.grace#L89)

```grace
pub fn len(self) -> i64
```

Returns the number of elements in the set.

### `HashSet.clear` · [L91](https://github.com/egoist/grace/blob/master/std/collections.grace#L91)

```grace
pub fn clear(mut self)
```

Removes all elements while retaining allocated capacity.

### `HashSet.clone` · [L93](https://github.com/egoist/grace/blob/master/std/collections.grace#L93)

```grace
pub fn clone(self) -> HashSet
```

Returns an independent copy.

### `StrMap.new` · [L101](https://github.com/egoist/grace/blob/master/std/collections.grace#L101)

```grace
pub fn new() -> StrMap
```

Creates an empty `StrMap`.

### `StrMap.with_capacity` · [L103](https://github.com/egoist/grace/blob/master/std/collections.grace#L103)

```grace
pub fn with_capacity(cap: i64) -> StrMap
```

Creates an empty `StrMap` pre-sized for `cap` entries.

### `StrMap.insert` · [L105](https://github.com/egoist/grace/blob/master/std/collections.grace#L105)

```grace
pub fn insert(mut self, key: str, val: i64)
```

Inserts or overwrites `key -> val`.

### `StrMap.get_or` · [L107](https://github.com/egoist/grace/blob/master/std/collections.grace#L107)

```grace
pub fn get_or(self, key: str, default_val: i64) -> i64
```

Returns the value for `key`, or `default_val` if absent.

### `StrMap.contains` · [L109](https://github.com/egoist/grace/blob/master/std/collections.grace#L109)

```grace
pub fn contains(self, key: str) -> bool
```

Returns `true` if `key` is present.

### `StrMap.remove` · [L111](https://github.com/egoist/grace/blob/master/std/collections.grace#L111)

```grace
pub fn remove(mut self, key: str) -> bool
```

Removes `key`; returns `true` if it was present.

### `StrMap.len` · [L113](https://github.com/egoist/grace/blob/master/std/collections.grace#L113)

```grace
pub fn len(self) -> i64
```

Returns the number of entries in the map.

### `StrMap.clear` · [L115](https://github.com/egoist/grace/blob/master/std/collections.grace#L115)

```grace
pub fn clear(mut self)
```

Removes all entries while retaining allocated capacity.

### `StrMap.clone` · [L117](https://github.com/egoist/grace/blob/master/std/collections.grace#L117)

```grace
pub fn clone(self) -> StrMap
```

Returns an independent copy.

### `Dict.new` · [L125](https://github.com/egoist/grace/blob/master/std/collections.grace#L125)

```grace
pub fn new() -> Dict
```

Creates an empty `Dict`.

### `Dict.with_capacity` · [L127](https://github.com/egoist/grace/blob/master/std/collections.grace#L127)

```grace
pub fn with_capacity(cap: i64) -> Dict
```

Creates an empty `Dict` pre-sized for `cap` entries.

### `Dict.set` · [L129](https://github.com/egoist/grace/blob/master/std/collections.grace#L129)

```grace
pub fn set(mut self, key: str, val: str)
```

Inserts or overwrites `key -> val`.

### `Dict.get` · [L131](https://github.com/egoist/grace/blob/master/std/collections.grace#L131)

```grace
pub fn get(self, key: str) -> str
```

Returns the value for `key`, or `""` if absent.

### `Dict.get_or` · [L133](https://github.com/egoist/grace/blob/master/std/collections.grace#L133)

```grace
pub fn get_or(self, key: str, default_val: str) -> str
```

Returns the value for `key`, or `default_val` if absent.

### `Dict.contains` · [L135](https://github.com/egoist/grace/blob/master/std/collections.grace#L135)

```grace
pub fn contains(self, key: str) -> bool
```

Returns `true` if `key` is present.

### `Dict.remove` · [L137](https://github.com/egoist/grace/blob/master/std/collections.grace#L137)

```grace
pub fn remove(mut self, key: str) -> bool
```

Removes `key`; returns `true` if it was present.

### `Dict.len` · [L139](https://github.com/egoist/grace/blob/master/std/collections.grace#L139)

```grace
pub fn len(self) -> i64
```

Returns the number of entries in the dictionary.

### `Dict.is_empty` · [L141](https://github.com/egoist/grace/blob/master/std/collections.grace#L141)

```grace
pub fn is_empty(self) -> bool
```

Returns `true` if the dictionary has zero entries.

### `Dict.keys` · [L143](https://github.com/egoist/grace/blob/master/std/collections.grace#L143)

```grace
pub fn keys(self) -> StrVec
```

Returns all keys currently in the dictionary as a `StrVec`.

### `Dict.clear` · [L145](https://github.com/egoist/grace/blob/master/std/collections.grace#L145)

```grace
pub fn clear(mut self)
```

Removes all entries while retaining allocated capacity.

### `Dict.clone` · [L147](https://github.com/egoist/grace/blob/master/std/collections.grace#L147)

```grace
pub fn clone(self) -> Dict
```

Returns an independent copy.

### `Deque.new` · [L155](https://github.com/egoist/grace/blob/master/std/collections.grace#L155)

```grace
pub fn new() -> Deque
```

Creates an empty `Deque`.

### `Deque.with_capacity` · [L157](https://github.com/egoist/grace/blob/master/std/collections.grace#L157)

```grace
pub fn with_capacity(cap: i64) -> Deque
```

Creates an empty `Deque` pre-allocated for `cap` elements.

### `Deque.push_back` · [L159](https://github.com/egoist/grace/blob/master/std/collections.grace#L159)

```grace
pub fn push_back(mut self, val: i64)
```

Appends `val` to the back of the deque.

### `Deque.push_front` · [L161](https://github.com/egoist/grace/blob/master/std/collections.grace#L161)

```grace
pub fn push_front(mut self, val: i64)
```

Prepends `val` to the front of the deque.

### `Deque.pop_back` · [L163](https://github.com/egoist/grace/blob/master/std/collections.grace#L163)

```grace
pub fn pop_back(mut self) -> i64
```

Removes and returns the back element.

### `Deque.pop_front` · [L165](https://github.com/egoist/grace/blob/master/std/collections.grace#L165)

```grace
pub fn pop_front(mut self) -> i64
```

Removes and returns the front element.

### `Deque.peek_front` · [L167](https://github.com/egoist/grace/blob/master/std/collections.grace#L167)

```grace
pub fn peek_front(self) -> i64
```

Returns the front element without removing it.

### `Deque.peek_back` · [L169](https://github.com/egoist/grace/blob/master/std/collections.grace#L169)

```grace
pub fn peek_back(self) -> i64
```

Returns the back element without removing it.

### `Deque.len` · [L171](https://github.com/egoist/grace/blob/master/std/collections.grace#L171)

```grace
pub fn len(self) -> i64
```

Returns the number of elements in the deque.

### `Deque.clear` · [L173](https://github.com/egoist/grace/blob/master/std/collections.grace#L173)

```grace
pub fn clear(mut self)
```

Removes all elements while retaining allocated capacity.

### `Deque.clone` · [L175](https://github.com/egoist/grace/blob/master/std/collections.grace#L175)

```grace
pub fn clone(self) -> Deque
```

Returns an independent copy.

### `BinaryHeap.new` · [L183](https://github.com/egoist/grace/blob/master/std/collections.grace#L183)

```grace
pub fn new() -> BinaryHeap
```

Creates an empty `BinaryHeap`.

### `BinaryHeap.with_capacity` · [L185](https://github.com/egoist/grace/blob/master/std/collections.grace#L185)

```grace
pub fn with_capacity(cap: i64) -> BinaryHeap
```

Creates an empty `BinaryHeap` pre-allocated for `cap` elements.

### `BinaryHeap.push` · [L187](https://github.com/egoist/grace/blob/master/std/collections.grace#L187)

```grace
pub fn push(mut self, val: i64)
```

Pushes `val` onto the heap.

### `BinaryHeap.pop` · [L189](https://github.com/egoist/grace/blob/master/std/collections.grace#L189)

```grace
pub fn pop(mut self) -> i64
```

Removes and returns the maximum element.

### `BinaryHeap.peek` · [L191](https://github.com/egoist/grace/blob/master/std/collections.grace#L191)

```grace
pub fn peek(self) -> i64
```

Returns the maximum element without removing it.

### `BinaryHeap.len` · [L193](https://github.com/egoist/grace/blob/master/std/collections.grace#L193)

```grace
pub fn len(self) -> i64
```

Returns the number of elements in the heap.

### `BinaryHeap.clear` · [L195](https://github.com/egoist/grace/blob/master/std/collections.grace#L195)

```grace
pub fn clear(mut self)
```

Removes all elements while retaining allocated capacity.

### `BinaryHeap.clone` · [L197](https://github.com/egoist/grace/blob/master/std/collections.grace#L197)

```grace
pub fn clone(self) -> BinaryHeap
```

Returns an independent copy.

### `Map.new` · [L281](https://github.com/egoist/grace/blob/master/std/collections.grace#L281)

```grace
pub fn new() -> Map[K, V]
```

Creates an empty `Map[K, V]`.

### `Map.with_capacity` · [L286](https://github.com/egoist/grace/blob/master/std/collections.grace#L286)

```grace
pub fn with_capacity(min_cap: i64) -> Map[K, V]
```

Creates an empty `Map[K, V]` pre-sized for at least `min_cap` entries.

### `Map.len` · [L301](https://github.com/egoist/grace/blob/master/std/collections.grace#L301)

```grace
pub fn len(self) -> i64
```

Returns the number of live entries in the map.

### `Map.is_empty` · [L306](https://github.com/egoist/grace/blob/master/std/collections.grace#L306)

```grace
pub fn is_empty(self) -> bool
```

Returns `true` if the map has zero entries.

### `Map.insert` · [L376](https://github.com/egoist/grace/blob/master/std/collections.grace#L376)

```grace
pub fn insert(mut self, key: K, take val: V)
```

Inserts or overwrites `key -> val`.

### `Map.contains` · [L421](https://github.com/egoist/grace/blob/master/std/collections.grace#L421)

```grace
pub fn contains(self, key: K) -> bool
```

Returns `true` if `key` is present in the map.

### `Map.get` · [L429](https://github.com/egoist/grace/blob/master/std/collections.grace#L429)

```grace
pub fn get(self, key: K) -> Option[V]
```

Returns `Option.Some(val)` for `key`, or `Option.None` if absent.
Duplicates owned `str` values automatically. Values that own memory (`Vec`, structs with
`__drop`) cannot be copied out (`error[cannot_move_borrowed]`): use `with_get`,
`with_get_mut`, or `remove`.

### `Map.get_or` · [L439](https://github.com/egoist/grace/blob/master/std/collections.grace#L439)

```grace
pub fn get_or(self, key: K, take default_val: V) -> V
```

Returns the stored value for `key`, or `default_val` if absent. Like `get`, not for values
that own memory.

### `Map.with_get` · [L449](https://github.com/egoist/grace/blob/master/std/collections.grace#L449)

```grace
pub fn with_get[R](self, key: K, f: fn(V) -> R) -> Option[R]
```

Borrows the value for `key` (read-only) and returns `Option.Some(f(val))`,
or `Option.None` if absent. Safe for droppable values (`Vec`, `Counter`, etc.).

### `Map.with_get_mut` · [L458](https://github.com/egoist/grace/blob/master/std/collections.grace#L458)

```grace
pub fn with_get_mut(mut self, key: K, f: fn(mut V)) -> bool
```

Borrows the value for `key` mutably and runs `f(mut val)`. Returns `true` if found.

### `Map.remove` · [L469](https://github.com/egoist/grace/blob/master/std/collections.grace#L469)

```grace
pub fn remove(mut self, key: K) -> Option[V]
```

Removes `key` and returns its owned value as `Option[V]` (or `Option.None`).

### `Map.for_each` · [L487](https://github.com/egoist/grace/blob/master/std/collections.grace#L487)

```grace
pub fn for_each(self, f: fn(K, V))
```

Invokes `f(key, val)` for every live entry in the map.

### `Map.fold` · [L503](https://github.com/egoist/grace/blob/master/std/collections.grace#L503)

```grace
pub fn fold[A](self, take init: A, f: fn(A, K, V) -> A) -> A
```

Folds all live `(key, val)` entries into an accumulator starting from `init`.

### `Map.clone` · [L522](https://github.com/egoist/grace/blob/master/std/collections.grace#L522)

```grace
pub fn clone(self) -> Map[K, V]
```

Returns an independent copy. `str` keys and values get their own text, and values that own memory are
copied with their own `clone`.

### `Map.clear` · [L552](https://github.com/egoist/grace/blob/master/std/collections.grace#L552)

```grace
pub fn clear(mut self)
```

Drops and removes all entries while keeping allocated table capacity.

### `Set.new` · [L597](https://github.com/egoist/grace/blob/master/std/collections.grace#L597)

```grace
pub fn new() -> Set[T]
```

Creates an empty `Set[T]`.

### `Set.with_capacity` · [L602](https://github.com/egoist/grace/blob/master/std/collections.grace#L602)

```grace
pub fn with_capacity(min_cap: i64) -> Set[T]
```

Creates an empty `Set[T]` pre-sized for at least `min_cap` elements.

### `Set.len` · [L616](https://github.com/egoist/grace/blob/master/std/collections.grace#L616)

```grace
pub fn len(self) -> i64
```

Returns the number of elements in the set.

### `Set.is_empty` · [L621](https://github.com/egoist/grace/blob/master/std/collections.grace#L621)

```grace
pub fn is_empty(self) -> bool
```

Returns `true` if the set has zero elements.

### `Set.insert` · [L684](https://github.com/egoist/grace/blob/master/std/collections.grace#L684)

```grace
pub fn insert(mut self, elem: T) -> bool
```

Inserts `elem`. Returns `true` if newly inserted, `false` if already present.

### `Set.contains` · [L722](https://github.com/egoist/grace/blob/master/std/collections.grace#L722)

```grace
pub fn contains(self, elem: T) -> bool
```

Returns `true` if `elem` is in the set.

### `Set.remove` · [L727](https://github.com/egoist/grace/blob/master/std/collections.grace#L727)

```grace
pub fn remove(mut self, elem: T) -> bool
```

Removes `elem`; returns `true` if it was present.

### `Set.for_each` · [L741](https://github.com/egoist/grace/blob/master/std/collections.grace#L741)

```grace
pub fn for_each(self, f: fn(T))
```

Invokes `f(elem)` for every live element in the set.

### `Set.fold` · [L755](https://github.com/egoist/grace/blob/master/std/collections.grace#L755)

```grace
pub fn fold[A](self, take init: A, f: fn(A, T) -> A) -> A
```

Folds all live elements into an accumulator starting from `init`.

### `Set.clone` · [L771](https://github.com/egoist/grace/blob/master/std/collections.grace#L771)

```grace
pub fn clone(self) -> Set[T]
```

Returns an independent copy. `str` elements get their own text.

### `Set.clear` · [L795](https://github.com/egoist/grace/blob/master/std/collections.grace#L795)

```grace
pub fn clear(mut self)
```

Drops and removes all elements while keeping allocated capacity.

### `IndexMap.new` · [L838](https://github.com/egoist/grace/blob/master/std/collections.grace#L838)

```grace
pub fn new() -> IndexMap[K, V]
```

Creates an empty `IndexMap[K, V]`.

### `IndexMap.with_capacity` · [L843](https://github.com/egoist/grace/blob/master/std/collections.grace#L843)

```grace
pub fn with_capacity(min_cap: i64) -> IndexMap[K, V]
```

Creates an empty `IndexMap[K, V]` pre-sized for `min_cap` entries.

### `IndexMap.len` · [L858](https://github.com/egoist/grace/blob/master/std/collections.grace#L858)

```grace
pub fn len(self) -> i64
```

### `IndexMap.is_empty` · [L859](https://github.com/egoist/grace/blob/master/std/collections.grace#L859)

```grace
pub fn is_empty(self) -> bool
```

### `IndexMap.insert` · [L915](https://github.com/egoist/grace/blob/master/std/collections.grace#L915)

```grace
pub fn insert(mut self, key: K, take val: V)
```

Inserts or updates `key -> val`, preserving insertion order of existing keys.

### `IndexMap.contains` · [L968](https://github.com/egoist/grace/blob/master/std/collections.grace#L968)

```grace
pub fn contains(self, key: K) -> bool
```

Returns `true` if `key` is present.

### `IndexMap.get_index` · [L973](https://github.com/egoist/grace/blob/master/std/collections.grace#L973)

```grace
pub fn get_index(self, key: K) -> i64
```

Returns the 0-based insertion index of `key`, or `-1` if absent.

### `IndexMap.get` · [L983](https://github.com/egoist/grace/blob/master/std/collections.grace#L983)

```grace
pub fn get(self, key: K) -> Option[V]
```

Returns `Option.Some(val)` if present, else `Option.None`. Values that own memory (`Vec`,
structs with `__drop`) cannot be copied out (`error[cannot_move_borrowed]`): use `with_get`,
`with_get_mut`, or `remove`.

### `IndexMap.with_get` · [L993](https://github.com/egoist/grace/blob/master/std/collections.grace#L993)

```grace
pub fn with_get[R](self, key: K, f: fn(V) -> R) -> Option[R]
```

Borrows the value for `key` (read-only) and returns `Option.Some(f(val))`,
or `Option.None` if absent.

### `IndexMap.with_get_mut` · [L1002](https://github.com/egoist/grace/blob/master/std/collections.grace#L1002)

```grace
pub fn with_get_mut(mut self, key: K, f: fn(mut V)) -> bool
```

Borrows the value for `key` mutably and runs `f(mut val)`. Returns `true` if found.

### `IndexMap.key_at` · [L1013](https://github.com/egoist/grace/blob/master/std/collections.grace#L1013)

```grace
pub fn key_at(self, idx: i64) -> K
```

Returns the key at insertion index `idx`. For keys that own memory, use `for_each`.

### `IndexMap.val_at` · [L1021](https://github.com/egoist/grace/blob/master/std/collections.grace#L1021)

```grace
pub fn val_at(self, idx: i64) -> V
```

Returns the value at insertion index `idx`. For values that own memory, use `for_each`.

### `IndexMap.shift_remove` · [L1029](https://github.com/egoist/grace/blob/master/std/collections.grace#L1029)

```grace
pub fn shift_remove(mut self, key: K) -> Option[V]
```

Removes `key` while preserving the relative order of all remaining entries.

### `IndexMap.remove` · [L1054](https://github.com/egoist/grace/blob/master/std/collections.grace#L1054)

```grace
pub fn remove(mut self, key: K) -> Option[V]
```

Alias for `shift_remove(key)` (preserves insertion order).

### `IndexMap.for_each` · [L1059](https://github.com/egoist/grace/blob/master/std/collections.grace#L1059)

```grace
pub fn for_each(self, f: fn(K, V))
```

Invokes `f(key, val)` in deterministic insertion order.

### `IndexMap.fold` · [L1072](https://github.com/egoist/grace/blob/master/std/collections.grace#L1072)

```grace
pub fn fold[A](self, take init: A, f: fn(A, K, V) -> A) -> A
```

Folds entries in deterministic insertion order.

### `IndexMap.clone` · [L1088](https://github.com/egoist/grace/blob/master/std/collections.grace#L1088)

```grace
pub fn clone(self) -> IndexMap[K, V]
```

Returns an independent copy with the entries in the same order. `str` keys and values get their own text,
and values that own memory are copied with their own `clone`.

### `IndexMap.clear` · [L1116](https://github.com/egoist/grace/blob/master/std/collections.grace#L1116)

```grace
pub fn clear(mut self)
```

Drops all entries while keeping table capacity.

### `IndexSet.new` · [L1154](https://github.com/egoist/grace/blob/master/std/collections.grace#L1154)

```grace
pub fn new() -> IndexSet[T]
```

### `IndexSet.with_capacity` · [L1158](https://github.com/egoist/grace/blob/master/std/collections.grace#L1158)

```grace
pub fn with_capacity(min_cap: i64) -> IndexSet[T]
```

### `IndexSet.len` · [L1162](https://github.com/egoist/grace/blob/master/std/collections.grace#L1162)

```grace
pub fn len(self) -> i64
```

### `IndexSet.is_empty` · [L1163](https://github.com/egoist/grace/blob/master/std/collections.grace#L1163)

```grace
pub fn is_empty(self) -> bool
```

### `IndexSet.insert` · [L1165](https://github.com/egoist/grace/blob/master/std/collections.grace#L1165)

```grace
pub fn insert(mut self, elem: T) -> bool
```

### `IndexSet.contains` · [L1171](https://github.com/egoist/grace/blob/master/std/collections.grace#L1171)

```grace
pub fn contains(self, elem: T) -> bool
```

### `IndexSet.get_index` · [L1172](https://github.com/egoist/grace/blob/master/std/collections.grace#L1172)

```grace
pub fn get_index(self, elem: T) -> i64
```

### `IndexSet.at` · [L1173](https://github.com/egoist/grace/blob/master/std/collections.grace#L1173)

```grace
pub fn at(self, idx: i64) -> T
```

### `IndexSet.remove` · [L1175](https://github.com/egoist/grace/blob/master/std/collections.grace#L1175)

```grace
pub fn remove(mut self, elem: T) -> bool
```

### `IndexSet.for_each` · [L1179](https://github.com/egoist/grace/blob/master/std/collections.grace#L1179)

```grace
pub fn for_each(self, f: fn(T))
```

### `IndexSet.clear` · [L1188](https://github.com/egoist/grace/blob/master/std/collections.grace#L1188)

```grace
pub fn clear(mut self)
```

### `IndexSet.clone` · [L1190](https://github.com/egoist/grace/blob/master/std/collections.grace#L1190)

```grace
pub fn clone(self) -> IndexSet[T]
```

Returns an independent copy with the elements in the same order.

