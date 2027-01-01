//! Grace High-Performance Flat-Tape JSON Parser & Serializer (`std.json`).
//!
//! Parses RFC 8259 JSON into a single contiguous flat tape (zero per-node `malloc`),
//! using SWAR 8-byte whitespace skipping and direct slice references.
//! `JsonDoc` and `JsonBuilder` are RAII-freed automatically at scope exit.

use std.math

/// Parsed flat-tape RFC 8259 JSON document (RAII-freed at scope exit).
pub struct JsonDoc

impl JsonDoc {
    /// Parses JSON string `s` into a flat-tape `JsonDoc`. Text that is not UTF-8 is invalid.
    pub fn parse(s: str) -> JsonDoc
    /// Returns `true` if `s` parsed as valid RFC 8259 JSON.
    pub fn is_valid(self) -> bool
    /// Returns root JSON value kind tag.
    pub fn root_kind(self) -> i64
    /// Returns number of top-level elements (object keys or array items).
    pub fn len(self) -> i64
    /// Returns total number of parsed tape nodes.
    pub fn count_nodes(self) -> i64
    /// Returns integer value for top-level object key `key` (or `0`).
    pub fn get_i64(self, key: str) -> i64
    /// Returns floating-point value for top-level object key `key` (or `0.0`).
    pub fn get_f64(self, key: str) -> f64
    /// Returns boolean value for top-level object key `key`.
    pub fn get_bool(self, key: str) -> bool
    /// Returns unescaped string value for top-level object key `key` (or `""`).
    pub fn get_str(self, key: str) -> str
    /// Returns `true` if top-level object contains `key`.
    pub fn has_key(self, key: str) -> bool
    /// Resolves dot/index path (e.g. `"user.tags.0"`) as a string, or `""`.
    pub fn get_path(self, path: str) -> str
    /// Resolves dot/index path as an `i64`, or `0`.
    pub fn get_path_i64(self, path: str) -> i64
    /// Returns integer element at index `idx` of a root JSON array.
    pub fn at_i64(self, idx: i64) -> i64
    /// Returns floating-point element at index `idx` of a root JSON array.
    pub fn at_f64(self, idx: i64) -> f64
    /// Returns boolean element at index `idx` of a root JSON array.
    pub fn at_bool(self, idx: i64) -> bool
    /// Returns string element at index `idx` of a root JSON array.
    pub fn at_str(self, idx: i64) -> str
    /// Returns JSON kind tag at tape node index `idx` (`0=null..6=object`, or `-1`).
    pub fn node_kind(self, idx: i64) -> i64
    /// Returns child count of the array or object at tape node index `idx` (or `0`).
    pub fn node_len(self, idx: i64) -> i64
    /// Returns exclusive end tape index of the container at `idx` (or `idx + 1` for scalars).
    pub fn node_end(self, idx: i64) -> i64
    /// Returns next sibling tape index after node `idx` in O(1).
    pub fn node_next(self, idx: i64) -> i64
    /// Returns integer value at tape node index `idx` (or `0`).
    pub fn node_i64(self, idx: i64) -> i64
    /// Returns floating-point value at tape node index `idx` (or `0.0`).
    pub fn node_f64(self, idx: i64) -> f64
    /// Returns boolean value at tape node index `idx`.
    pub fn node_bool(self, idx: i64) -> bool
    /// Returns unescaped string value at tape node index `idx` (or `""`).
    pub fn node_str(self, idx: i64) -> str
    /// Returns UTF-8 byte length of the JSON string at tape node index `idx` without allocating.
    pub fn node_str_len(self, idx: i64) -> i64
    /// Finds value tape index for `key` inside object at `obj_idx` (or `-1`).
    pub fn obj_find(self, obj_idx: i64, key: str) -> i64
    /// Returns integer value for `key` inside object at `obj_idx` (or `0`).
    pub fn obj_get_i64(self, obj_idx: i64, key: str) -> i64
    /// Returns floating-point value for `key` inside object at `obj_idx` (or `0.0`).
    pub fn obj_get_f64(self, obj_idx: i64, key: str) -> f64
    /// Returns boolean value for `key` inside object at `obj_idx`.
    pub fn obj_get_bool(self, obj_idx: i64, key: str) -> bool
    /// Returns unescaped string value for `key` inside object at `obj_idx` (or `""`).
    pub fn obj_get_str(self, obj_idx: i64, key: str) -> str
    /// Returns a human-readable syntax error message, or `""` if valid.
    pub fn error_msg(self) -> str
    /// Returns the 0-based byte offset where parsing failed, or `-1` if valid.
    pub fn error_offset(self) -> i64
    /// Returns all top-level object keys in document order (or empty `StrVec`).
    pub fn keys(self) -> StrVec
    /// Returns `true` if dot/index path (e.g. `"users.0.name"`) exists.
    pub fn has_path(self, path: str) -> bool
    /// Resolves dot/index path as an `f64`, or `0.0`.
    pub fn get_path_f64(self, path: str) -> f64
    /// Resolves dot/index path as a `bool`.
    pub fn get_path_bool(self, path: str) -> bool
    /// Returns number of children of the object or array at `path` (or `0`).
    pub fn path_len(self, path: str) -> i64
    /// Returns JSON kind tag at `path` (`0=null..6=object`, or `-1` if missing).
    pub fn path_kind(self, path: str) -> i64
    /// Returns all object keys at `path` in document order (or root keys if `path == ""`).
    pub fn path_keys(self, path: str) -> StrVec
    /// Serializes this parsed document back into compact RFC 8259 JSON.
    pub fn to_json(self) -> str
    /// Serializes this parsed document into pretty-printed RFC 8259 JSON with `indent` spaces per level.
    pub fn to_pretty(self, indent: i64) -> str
}

/// Streaming RFC 8259 JSON serializer with automatic string escaping (RAII-freed at scope exit).
///
/// JSON text must be UTF-8, so keys and string values that are not valid UTF-8 are written with
/// U+FFFD in place of each invalid byte. `kv_raw` and `push_raw` write their input unchecked.
pub struct JsonBuilder

impl JsonBuilder {
    /// Creates a new empty `JsonBuilder`.
    pub fn new() -> JsonBuilder
    /// Creates a `JsonBuilder` pre-allocated with `cap` bytes.
    pub fn with_capacity(cap: i64) -> JsonBuilder
    /// Opens a JSON object `{`.
    pub fn begin_obj(mut self)
    /// Closes the current JSON object `}`.
    pub fn end_obj(mut self)
    /// Opens a JSON array `[`.
    pub fn begin_arr(mut self)
    /// Closes the current JSON array `]`.
    pub fn end_arr(mut self)
    /// Writes an object key `"k":` before a nested value (`begin_obj` / `begin_arr`).
    pub fn key(mut self, k: str)
    /// Writes `"k":"v"` (escaping `v` per RFC 8259).
    pub fn kv_str(mut self, k: str, v: str)
    /// Writes `"k":v` for integer `v`.
    pub fn kv_i64(mut self, k: str, v: i64)
    /// Writes `"k":v` for floating-point `v`.
    pub fn kv_f64(mut self, k: str, v: f64)
    /// Writes `"k":true|false`.
    pub fn kv_bool(mut self, k: str, v: bool)
    /// Writes `"k":null`.
    pub fn kv_null(mut self, k: str)
    /// Writes `"k":<raw_json>` verbatim without escaping.
    pub fn kv_raw(mut self, k: str, raw_json: str)
    /// Appends an escaped string value to the current JSON array.
    pub fn push_str(mut self, v: str)
    /// Appends an integer value to the current JSON array.
    pub fn push_i64(mut self, v: i64)
    /// Appends a floating-point value to the current JSON array.
    pub fn push_f64(mut self, v: f64)
    /// Appends a boolean value to the current JSON array.
    pub fn push_bool(mut self, v: bool)
    /// Appends `null` to the current JSON array.
    pub fn push_null(mut self)
    /// Appends `<raw_json>` verbatim to the current JSON array.
    pub fn push_raw(mut self, raw_json: str)
    /// Returns the serialized JSON string.
    pub fn finish(self) -> str
}

/// Validates strict RFC 8259 JSON syntax, including that `s` is UTF-8, without allocating a DOM.
pub fn validate(s: str) -> bool {
    __rt.json_validate(s)
}

/// Parses `s` into a flat-tape `JsonDoc` handle (RAII-freed on scope exit).
pub fn parse(s: str) -> JsonDoc {
    __rt.json_parse(s)
}

/// Minifies valid JSON `s` by stripping insignificant whitespace.
pub fn minify(s: str) -> str {
    __rt.json_minify(s)
}

/// Serializes a `Vec[i64]` directly into compact JSON `[a,b,c]`.
pub fn stringify_i64_vec(v: Vec[i64]) -> str {
    __rt.json_stringify_i64_vec(v)
}

/// Creates a new RFC 8259 streaming `JsonBuilder` (RAII-freed on scope exit).
pub fn builder() -> JsonBuilder {
    JsonBuilder.new()
}

// Outside the range of the single-word digit loop below, expand m * 2^-shift
// in base 10^9. For negative binary exponents use 2^-k = 5^k * 10^-k.
// Rounding the resulting integer to 17 significant digits suffices for binary64.
fn json_push_extreme_real(mut sb: StringBuilder, m: i64, shift: i64) {
    let base: i64 = 1000000000
    var words = Vec.with_capacity(88)
    words.push(m % base)
    if m >= base { words.push(m / base) }
    var left = math.abs(shift)
    while left > 0 {
        let count = math.min(left, if shift > 0 { 12 } else { 29 })
        let factor = if shift > 0 { math.pow(5, count) } else { 1 << count }
        var carry: i64 = 0
        var i: i64 = 0
        while i < words.len() {
            let v = words[i] * factor + carry
            words[i] = v % base
            carry = v / base
            i += 1
        }
        if carry > 0 { words.push(carry) }
        left -= count
    }
    var exponent = if shift > 0 { 0 - shift } else { 0 }
    var digits = words.pop()
    while words.len() > 0 && digits < 1000000000 {
        digits = digits * base + words.pop()
    }
    exponent += words.len() * 9
    if digits >= 100000000000000000 {
        digits = (digits + 5) / 10
        exponent += 1
    } else if words.len() > 0 {
        // The top two words contain 10..17 digits. Fill the rest from the third.
        let tail = words.pop()
        var divisor = base
        while digits < 10000000000000000 {
            digits *= 10
            divisor /= 10
            exponent -= 1
        }
        digits += (tail + divisor / 2) / divisor
    }
    while digits % 10 == 0 { digits /= 10; exponent += 1 }
    sb.push_i64(digits)
    if exponent != 0 {
        sb.push_byte(101) // e
        sb.push_i64(exponent)
    }
}

/// Append a JSON number that round-trips to the same binary64 value.
/// JSON has no NaN or infinity, so encode these as null.
@hot
pub fn write_f64(mut sb: StringBuilder, value: f64) {
    let raw = math.f64_to_bits(value)
    let exp = (raw >> 52) & 2047
    if exp == 2047 { sb.push_str("null"); return }
    if raw < 0 { sb.push_byte(45) }
    let frac = raw & 0x000fffffffffffff
    if exp == 0 && frac == 0 { sb.push_byte(48); return }
    let m = if exp == 0 { frac } else { frac | 0x0010000000000000 }
    let shift = 1075 - math.max(exp, 1)
    // Up to 59 bits, ten times the remainder and the largest decimal
    // scale needed (10^18) both fit in a signed 64-bit word.
    if shift < 0 || shift > 59 {
        json_push_extreme_real(mut sb, m, shift)
        return
    }
    sb.push_i64(m >> shift)
    let denom = 1 << shift
    var rem = m & (denom - 1)
    if rem == 0 { return }

    // Long division by a power of two. Stop as soon as rounding down or up
    // is inside half an ulp. Exact midpoints belong to even significands.
    // Below a power of two the gap to the preceding float is half as wide.
    var digits: i64 = 0
    var scale: i64 = 1
    while true {
        rem *= 10
        scale *= 10
        digits = digits * 10 + (rem >> shift)
        rem = rem & (denom - 1)
        let bound = scale - (m & 1)
        let down = rem * (if frac == 0 { 4 } else { 2 }) <= bound
        let up = (denom - rem) * 2 <= bound
        if down || up {
            if up && (!down || rem * 2 > denom || (rem * 2 == denom && (digits & 1) != 0)) { digits += 1 }
            break
        }
    }
    sb.push_byte(46)
    while scale > 10 && digits < scale / 10 { sb.push_byte(48); scale /= 10 }
    sb.push_i64(digits)
}
