# `std.json`

```grace
use std.json
```

Grace High-Performance Flat-Tape JSON Parser & Serializer (`std.json`).

Parses RFC 8259 JSON into a single contiguous flat tape (zero per-node `malloc`),
using SWAR 8-byte whitespace skipping and direct slice references.
`JsonDoc` and `JsonBuilder` are RAII-freed automatically at scope exit.

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/json.grace)

## Types & Structs

### `JsonDoc` · [L10](https://github.com/egoist/grace/blob/master/std/json.grace#L10)

```grace
pub struct JsonDoc
```

Parsed flat-tape RFC 8259 JSON document (RAII-freed at scope exit).

### `JsonBuilder` · [L101](https://github.com/egoist/grace/blob/master/std/json.grace#L101)

```grace
pub struct JsonBuilder
```

Streaming RFC 8259 JSON serializer with automatic string escaping (RAII-freed at scope exit).

JSON text must be UTF-8, so keys and string values that are not valid UTF-8 are written with
U+FFFD in place of each invalid byte. `kv_raw` and `push_raw` write their input unchecked.

## Functions

### `validate` · [L147](https://github.com/egoist/grace/blob/master/std/json.grace#L147)

```grace
pub fn validate(s: str) -> bool
```

Validates strict RFC 8259 JSON syntax, including that `s` is UTF-8, without allocating a DOM.

### `parse` · [L152](https://github.com/egoist/grace/blob/master/std/json.grace#L152)

```grace
pub fn parse(s: str) -> JsonDoc
```

Parses `s` into a flat-tape `JsonDoc` handle (RAII-freed on scope exit).

### `minify` · [L157](https://github.com/egoist/grace/blob/master/std/json.grace#L157)

```grace
pub fn minify(s: str) -> str
```

Minifies valid JSON `s` by stripping insignificant whitespace.

### `stringify_i64_vec` · [L162](https://github.com/egoist/grace/blob/master/std/json.grace#L162)

```grace
pub fn stringify_i64_vec(v: Vec[i64]) -> str
```

Serializes a `Vec[i64]` directly into compact JSON `[a,b,c]`.

### `builder` · [L167](https://github.com/egoist/grace/blob/master/std/json.grace#L167)

```grace
pub fn builder() -> JsonBuilder
```

Creates a new RFC 8259 streaming `JsonBuilder` (RAII-freed on scope exit).

### `write_f64` · [L225](https://github.com/egoist/grace/blob/master/std/json.grace#L225)

```grace
pub fn write_f64(mut sb: StringBuilder, value: f64)
```

Append a JSON number that round-trips to the same binary64 value.
JSON has no NaN or infinity, so encode these as null.

## Methods

### `JsonDoc.parse` · [L14](https://github.com/egoist/grace/blob/master/std/json.grace#L14)

```grace
pub fn parse(s: str) -> JsonDoc
```

Parses JSON string `s` into a flat-tape `JsonDoc`. Text that is not UTF-8 is invalid.

### `JsonDoc.is_valid` · [L16](https://github.com/egoist/grace/blob/master/std/json.grace#L16)

```grace
pub fn is_valid(self) -> bool
```

Returns `true` if `s` parsed as valid RFC 8259 JSON.

### `JsonDoc.root_kind` · [L18](https://github.com/egoist/grace/blob/master/std/json.grace#L18)

```grace
pub fn root_kind(self) -> i64
```

Returns root JSON value kind tag.

### `JsonDoc.len` · [L20](https://github.com/egoist/grace/blob/master/std/json.grace#L20)

```grace
pub fn len(self) -> i64
```

Returns number of top-level elements (object keys or array items).

### `JsonDoc.count_nodes` · [L22](https://github.com/egoist/grace/blob/master/std/json.grace#L22)

```grace
pub fn count_nodes(self) -> i64
```

Returns total number of parsed tape nodes.

### `JsonDoc.get_i64` · [L24](https://github.com/egoist/grace/blob/master/std/json.grace#L24)

```grace
pub fn get_i64(self, key: str) -> i64
```

Returns integer value for top-level object key `key` (or `0`).

### `JsonDoc.get_f64` · [L26](https://github.com/egoist/grace/blob/master/std/json.grace#L26)

```grace
pub fn get_f64(self, key: str) -> f64
```

Returns floating-point value for top-level object key `key` (or `0.0`).

### `JsonDoc.get_bool` · [L28](https://github.com/egoist/grace/blob/master/std/json.grace#L28)

```grace
pub fn get_bool(self, key: str) -> bool
```

Returns boolean value for top-level object key `key`.

### `JsonDoc.get_str` · [L30](https://github.com/egoist/grace/blob/master/std/json.grace#L30)

```grace
pub fn get_str(self, key: str) -> str
```

Returns unescaped string value for top-level object key `key` (or `""`).

### `JsonDoc.has_key` · [L32](https://github.com/egoist/grace/blob/master/std/json.grace#L32)

```grace
pub fn has_key(self, key: str) -> bool
```

Returns `true` if top-level object contains `key`.

### `JsonDoc.get_path` · [L34](https://github.com/egoist/grace/blob/master/std/json.grace#L34)

```grace
pub fn get_path(self, path: str) -> str
```

Resolves dot/index path (e.g. `"user.tags.0"`) as a string, or `""`.

### `JsonDoc.get_path_i64` · [L36](https://github.com/egoist/grace/blob/master/std/json.grace#L36)

```grace
pub fn get_path_i64(self, path: str) -> i64
```

Resolves dot/index path as an `i64`, or `0`.

### `JsonDoc.at_i64` · [L38](https://github.com/egoist/grace/blob/master/std/json.grace#L38)

```grace
pub fn at_i64(self, idx: i64) -> i64
```

Returns integer element at index `idx` of a root JSON array.

### `JsonDoc.at_f64` · [L40](https://github.com/egoist/grace/blob/master/std/json.grace#L40)

```grace
pub fn at_f64(self, idx: i64) -> f64
```

Returns floating-point element at index `idx` of a root JSON array.

### `JsonDoc.at_bool` · [L42](https://github.com/egoist/grace/blob/master/std/json.grace#L42)

```grace
pub fn at_bool(self, idx: i64) -> bool
```

Returns boolean element at index `idx` of a root JSON array.

### `JsonDoc.at_str` · [L44](https://github.com/egoist/grace/blob/master/std/json.grace#L44)

```grace
pub fn at_str(self, idx: i64) -> str
```

Returns string element at index `idx` of a root JSON array.

### `JsonDoc.node_kind` · [L46](https://github.com/egoist/grace/blob/master/std/json.grace#L46)

```grace
pub fn node_kind(self, idx: i64) -> i64
```

Returns JSON kind tag at tape node index `idx` (`0=null..6=object`, or `-1`).

### `JsonDoc.node_len` · [L48](https://github.com/egoist/grace/blob/master/std/json.grace#L48)

```grace
pub fn node_len(self, idx: i64) -> i64
```

Returns child count of the array or object at tape node index `idx` (or `0`).

### `JsonDoc.node_end` · [L50](https://github.com/egoist/grace/blob/master/std/json.grace#L50)

```grace
pub fn node_end(self, idx: i64) -> i64
```

Returns exclusive end tape index of the container at `idx` (or `idx + 1` for scalars).

### `JsonDoc.node_next` · [L52](https://github.com/egoist/grace/blob/master/std/json.grace#L52)

```grace
pub fn node_next(self, idx: i64) -> i64
```

Returns next sibling tape index after node `idx` in O(1).

### `JsonDoc.node_i64` · [L54](https://github.com/egoist/grace/blob/master/std/json.grace#L54)

```grace
pub fn node_i64(self, idx: i64) -> i64
```

Returns integer value at tape node index `idx` (or `0`).

### `JsonDoc.node_f64` · [L56](https://github.com/egoist/grace/blob/master/std/json.grace#L56)

```grace
pub fn node_f64(self, idx: i64) -> f64
```

Returns floating-point value at tape node index `idx` (or `0.0`).

### `JsonDoc.node_bool` · [L58](https://github.com/egoist/grace/blob/master/std/json.grace#L58)

```grace
pub fn node_bool(self, idx: i64) -> bool
```

Returns boolean value at tape node index `idx`.

### `JsonDoc.node_str` · [L60](https://github.com/egoist/grace/blob/master/std/json.grace#L60)

```grace
pub fn node_str(self, idx: i64) -> str
```

Returns unescaped string value at tape node index `idx` (or `""`).

### `JsonDoc.node_str_len` · [L62](https://github.com/egoist/grace/blob/master/std/json.grace#L62)

```grace
pub fn node_str_len(self, idx: i64) -> i64
```

Returns UTF-8 byte length of the JSON string at tape node index `idx` without allocating.

### `JsonDoc.obj_find` · [L64](https://github.com/egoist/grace/blob/master/std/json.grace#L64)

```grace
pub fn obj_find(self, obj_idx: i64, key: str) -> i64
```

Finds value tape index for `key` inside object at `obj_idx` (or `-1`).

### `JsonDoc.obj_get_i64` · [L66](https://github.com/egoist/grace/blob/master/std/json.grace#L66)

```grace
pub fn obj_get_i64(self, obj_idx: i64, key: str) -> i64
```

Returns integer value for `key` inside object at `obj_idx` (or `0`).

### `JsonDoc.obj_get_f64` · [L68](https://github.com/egoist/grace/blob/master/std/json.grace#L68)

```grace
pub fn obj_get_f64(self, obj_idx: i64, key: str) -> f64
```

Returns floating-point value for `key` inside object at `obj_idx` (or `0.0`).

### `JsonDoc.obj_get_bool` · [L70](https://github.com/egoist/grace/blob/master/std/json.grace#L70)

```grace
pub fn obj_get_bool(self, obj_idx: i64, key: str) -> bool
```

Returns boolean value for `key` inside object at `obj_idx`.

### `JsonDoc.obj_get_str` · [L72](https://github.com/egoist/grace/blob/master/std/json.grace#L72)

```grace
pub fn obj_get_str(self, obj_idx: i64, key: str) -> str
```

Returns unescaped string value for `key` inside object at `obj_idx` (or `""`).

### `JsonDoc.error_msg` · [L74](https://github.com/egoist/grace/blob/master/std/json.grace#L74)

```grace
pub fn error_msg(self) -> str
```

Returns a human-readable syntax error message, or `""` if valid.

### `JsonDoc.error_offset` · [L76](https://github.com/egoist/grace/blob/master/std/json.grace#L76)

```grace
pub fn error_offset(self) -> i64
```

Returns the 0-based byte offset where parsing failed, or `-1` if valid.

### `JsonDoc.keys` · [L78](https://github.com/egoist/grace/blob/master/std/json.grace#L78)

```grace
pub fn keys(self) -> StrVec
```

Returns all top-level object keys in document order (or empty `StrVec`).

### `JsonDoc.has_path` · [L80](https://github.com/egoist/grace/blob/master/std/json.grace#L80)

```grace
pub fn has_path(self, path: str) -> bool
```

Returns `true` if dot/index path (e.g. `"users.0.name"`) exists.

### `JsonDoc.get_path_f64` · [L82](https://github.com/egoist/grace/blob/master/std/json.grace#L82)

```grace
pub fn get_path_f64(self, path: str) -> f64
```

Resolves dot/index path as an `f64`, or `0.0`.

### `JsonDoc.get_path_bool` · [L84](https://github.com/egoist/grace/blob/master/std/json.grace#L84)

```grace
pub fn get_path_bool(self, path: str) -> bool
```

Resolves dot/index path as a `bool`.

### `JsonDoc.path_len` · [L86](https://github.com/egoist/grace/blob/master/std/json.grace#L86)

```grace
pub fn path_len(self, path: str) -> i64
```

Returns number of children of the object or array at `path` (or `0`).

### `JsonDoc.path_kind` · [L88](https://github.com/egoist/grace/blob/master/std/json.grace#L88)

```grace
pub fn path_kind(self, path: str) -> i64
```

Returns JSON kind tag at `path` (`0=null..6=object`, or `-1` if missing).

### `JsonDoc.path_keys` · [L90](https://github.com/egoist/grace/blob/master/std/json.grace#L90)

```grace
pub fn path_keys(self, path: str) -> StrVec
```

Returns all object keys at `path` in document order (or root keys if `path == ""`).

### `JsonDoc.to_json` · [L92](https://github.com/egoist/grace/blob/master/std/json.grace#L92)

```grace
pub fn to_json(self) -> str
```

Serializes this parsed document back into compact RFC 8259 JSON.

### `JsonDoc.to_pretty` · [L94](https://github.com/egoist/grace/blob/master/std/json.grace#L94)

```grace
pub fn to_pretty(self, indent: i64) -> str
```

Serializes this parsed document into pretty-printed RFC 8259 JSON with `indent` spaces per level.

### `JsonBuilder.new` · [L105](https://github.com/egoist/grace/blob/master/std/json.grace#L105)

```grace
pub fn new() -> JsonBuilder
```

Creates a new empty `JsonBuilder`.

### `JsonBuilder.with_capacity` · [L107](https://github.com/egoist/grace/blob/master/std/json.grace#L107)

```grace
pub fn with_capacity(cap: i64) -> JsonBuilder
```

Creates a `JsonBuilder` pre-allocated with `cap` bytes.

### `JsonBuilder.begin_obj` · [L109](https://github.com/egoist/grace/blob/master/std/json.grace#L109)

```grace
pub fn begin_obj(mut self)
```

Opens a JSON object `{`.

### `JsonBuilder.end_obj` · [L111](https://github.com/egoist/grace/blob/master/std/json.grace#L111)

```grace
pub fn end_obj(mut self)
```

Closes the current JSON object `}`.

### `JsonBuilder.begin_arr` · [L113](https://github.com/egoist/grace/blob/master/std/json.grace#L113)

```grace
pub fn begin_arr(mut self)
```

Opens a JSON array `[`.

### `JsonBuilder.end_arr` · [L115](https://github.com/egoist/grace/blob/master/std/json.grace#L115)

```grace
pub fn end_arr(mut self)
```

Closes the current JSON array `]`.

### `JsonBuilder.key` · [L117](https://github.com/egoist/grace/blob/master/std/json.grace#L117)

```grace
pub fn key(mut self, k: str)
```

Writes an object key `"k":` before a nested value (`begin_obj` / `begin_arr`).

### `JsonBuilder.kv_str` · [L119](https://github.com/egoist/grace/blob/master/std/json.grace#L119)

```grace
pub fn kv_str(mut self, k: str, v: str)
```

Writes `"k":"v"` (escaping `v` per RFC 8259).

### `JsonBuilder.kv_i64` · [L121](https://github.com/egoist/grace/blob/master/std/json.grace#L121)

```grace
pub fn kv_i64(mut self, k: str, v: i64)
```

Writes `"k":v` for integer `v`.

### `JsonBuilder.kv_f64` · [L123](https://github.com/egoist/grace/blob/master/std/json.grace#L123)

```grace
pub fn kv_f64(mut self, k: str, v: f64)
```

Writes `"k":v` for floating-point `v`.

### `JsonBuilder.kv_bool` · [L125](https://github.com/egoist/grace/blob/master/std/json.grace#L125)

```grace
pub fn kv_bool(mut self, k: str, v: bool)
```

Writes `"k":true|false`.

### `JsonBuilder.kv_null` · [L127](https://github.com/egoist/grace/blob/master/std/json.grace#L127)

```grace
pub fn kv_null(mut self, k: str)
```

Writes `"k":null`.

### `JsonBuilder.kv_raw` · [L129](https://github.com/egoist/grace/blob/master/std/json.grace#L129)

```grace
pub fn kv_raw(mut self, k: str, raw_json: str)
```

Writes `"k":<raw_json>` verbatim without escaping.

### `JsonBuilder.push_str` · [L131](https://github.com/egoist/grace/blob/master/std/json.grace#L131)

```grace
pub fn push_str(mut self, v: str)
```

Appends an escaped string value to the current JSON array.

### `JsonBuilder.push_i64` · [L133](https://github.com/egoist/grace/blob/master/std/json.grace#L133)

```grace
pub fn push_i64(mut self, v: i64)
```

Appends an integer value to the current JSON array.

### `JsonBuilder.push_f64` · [L135](https://github.com/egoist/grace/blob/master/std/json.grace#L135)

```grace
pub fn push_f64(mut self, v: f64)
```

Appends a floating-point value to the current JSON array.

### `JsonBuilder.push_bool` · [L137](https://github.com/egoist/grace/blob/master/std/json.grace#L137)

```grace
pub fn push_bool(mut self, v: bool)
```

Appends a boolean value to the current JSON array.

### `JsonBuilder.push_null` · [L139](https://github.com/egoist/grace/blob/master/std/json.grace#L139)

```grace
pub fn push_null(mut self)
```

Appends `null` to the current JSON array.

### `JsonBuilder.push_raw` · [L141](https://github.com/egoist/grace/blob/master/std/json.grace#L141)

```grace
pub fn push_raw(mut self, raw_json: str)
```

Appends `<raw_json>` verbatim to the current JSON array.

### `JsonBuilder.finish` · [L143](https://github.com/egoist/grace/blob/master/std/json.grace#L143)

```grace
pub fn finish(self) -> str
```

Returns the serialized JSON string.

