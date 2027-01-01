//! Grace 100% Pure-Grace High-Performance Flat-Tape JSON Parser & Serializer (`std.json_pure`).
//!
//! Zero C JSON runtime (`__rt.json_*` / `__rt.jb_*`) — 100% pure Grace:
//! - Owns its input bytes (`Bytes.from_str(s)`) — eliminates non-owning slice lifetime hazards
//! - Compact 8-byte flat-tape RFC 8259 parser (`Vec[i64]`, zero per-node `malloc`)
//! - Portable 256-bit `u8x32` hardware SIMD string scanning (AVX2 / NEON)
//! - Full RFC 8259 compliance: `\uXXXX` + UTF-16 surrogate pairs (`\uD800..\uDFFF` -> UTF-8),
//!   full signed 64-bit integers (`INT64_MIN..INT64_MAX`), exact IEEE-754 `f64`, strict
//!   rejection of trailing commas, leading zeros, unescaped control chars, trailing garbage,
//!   and max nesting depth (512)
//! - Lazy open-addressed hash table for large objects (> 16 keys) giving O(1) lookup with
//!   zero overhead on small objects
//! - Streaming `PureJsonBuilder` with chunked SIMD escaping and `pretty(indent)` formatting
//! - Text that is not UTF-8 is rejected when parsed, and written with U+FFFD for each bad byte
//! - `PureJsonDoc` and `PureJsonBuilder` are RAII-freed automatically at scope exit
//!
//! NOTE (staging names): `PureJsonDoc` and `PureJsonBuilder` avoid colliding with the active
//! compiler's legacy `LK_JSON` / `LK_JSON_BUILDER` hooks while staged in `std/json_pure.grace`.
//! On cutover to `std/json.grace`, rename `PureJsonDoc` -> `JsonDoc` and `PureJsonBuilder` -> `JsonBuilder`.

use std.str
use std.json
use std.rt_json_write.{json_push_escaped, json_utf8_lossy}
use std.rt_str.{rt_utf8_prefix_n}
use std.bits
use std.math
use std.hint
use std.simd.{u8x16, u8x32}
use std.rt_common.{rt_memcmp}

// ---------------------------------------------------------------------------
// 8-Byte Flat-Tape Tag & Packing Constants
// ---------------------------------------------------------------------------
// Public kind values: 0=null, 1=bool, 2=int, 3=float, 4=str, 5=array, 6=object
// Internal extended tags: 8=int64 overflow in `nums`, 9=unescaped str in `slab`

const T_NULL: i64     = 0
const T_BOOL: i64     = 1
const T_INT: i64      = 2
const T_FLOAT: i64    = 3
const T_STR: i64      = 4
const T_ARRAY: i64    = 5
const T_OBJECT: i64   = 6
const T_INT_BIG: i64  = 8
const T_STR_SLAB: i64 = 9

const MASK28: i64      = 0x0FFFFFFF
const MASK29: i64      = 0x1FFFFFFF
const MASK30: i64      = 0x3FFFFFFF
const MASK32: i64      = 0xFFFFFFFF
const MASK60: i64      = 0x0FFFFFFFFFFFFFFF
const INDEXED_BIT: i64 = 0x0800000000000000 // bit 59 on T_OBJECT header

const INLINE_INT_MIN: i64 = -576460752303423488 // -2^59
const INLINE_INT_MAX: i64 = 576460752303423487  //  2^59 - 1
const MAX_NESTING_DEPTH: i64 = 512
const OBJ_INDEX_THRESHOLD: i64 = 16

// Parse error codes (zero heap allocation on error)
const ERR_OK: i64                = 0
const ERR_EMPTY: i64             = 1
const ERR_TRAILING_GARBAGE: i64  = 2
const ERR_UNEXPECTED_TOKEN: i64  = 3
const ERR_UNTERMINATED_STR: i64  = 4
const ERR_UNESCAPED_CTRL: i64    = 5
const ERR_INVALID_ESCAPE: i64    = 6
const ERR_INVALID_UNICODE: i64   = 7
const ERR_INVALID_SURROGATE: i64 = 8
const ERR_LEADING_ZERO: i64      = 9
const ERR_INVALID_NUMBER: i64    = 10
const ERR_EXPECTED_KEY: i64      = 11
const ERR_EXPECTED_COLON: i64    = 12
const ERR_TRAILING_COMMA: i64    = 13
const ERR_EXPECTED_COMMA_OR_END: i64 = 14
const ERR_MAX_DEPTH: i64         = 15
const ERR_INVALID_LITERAL: i64   = 16
const ERR_UNCLOSED_CONTAINER: i64 = 17
const ERR_INVALID_UTF8: i64      = 18

// ---------------------------------------------------------------------------
// Inline Tape Word Bit-Packing Helpers
// ---------------------------------------------------------------------------

@inline
fn jt_tag(w: i64) -> i64 {
    bits.lshr(w, 60)
}

@inline
fn jt_pub_kind(tag: i64) -> i64 {
    if tag == T_INT_BIG { return 2 }
    if tag == T_STR_SLAB { return 4 }
    tag
}

@inline
fn jt_pack_str(tag: i64, off: i64, slen: i64) -> i64 {
    (tag << 60) | ((off & MASK32) << 28) | (slen & MASK28)
}

@inline
fn jt_str_off(w: i64) -> i64 {
    bits.lshr(w, 28) & MASK32
}

@inline
fn jt_str_len(w: i64) -> i64 {
    w & MASK28
}

@inline
fn jt_pack_cont(tag: i64, cnt: i64, next_idx: i64) -> i64 {
    (tag << 60) | ((cnt & MASK29) << 30) | (next_idx & MASK30)
}

@inline
fn jt_cont_len(w: i64) -> i64 {
    bits.lshr(w, 30) & MASK29
}

@inline
fn jt_cont_next(w: i64) -> i64 {
    w & MASK30
}

@inline
fn jt_pack_int(v: i64) -> i64 {
    (T_INT << 60) | (v & MASK60)
}

@inline
fn jt_int_inline(w: i64) -> i64 {
    (w << 4) >> 4
}

@inline
fn jt_pack_payload(tag: i64, payload: i64) -> i64 {
    (tag << 60) | (payload & MASK60)
}

@inline
fn jt_payload(w: i64) -> i64 {
    w & MASK60
}

@inline
fn jt_next_of(tape: Vec, idx: i64) -> i64 {
    let w = tape[idx]
    let tag = jt_tag(w)
    if tag == T_ARRAY || tag == T_OBJECT {
        return jt_cont_next(w)
    }
    idx + 1
}

@inline
fn is_json_ws(b: i64) -> bool {
    b == 32 || b == 9 || b == 10 || b == 13
}

@inline
fn hex_nibble(b: i64) -> i64 {
    if b >= 48 && b <= 57 { return b - 48 }
    if b >= 97 && b <= 102 { return b - 87 }
    if b >= 65 && b <= 70 { return b - 55 }
    -1
}

@inline
fn hex_digit_lower(v: i64) -> i64 {
    if v < 10 { return 48 + v }
    87 + v
}

// ---------------------------------------------------------------------------
// SIMD Scanners & Fast IEEE-754 Float Parser
// ---------------------------------------------------------------------------

@hot
@inline
fn skip_ws_bytes(buf: Bytes, start: i64, end: i64) -> i64 {
    hint.assume(start >= 0)
    var p = start
    while p < end {
        let b = buf[p]
        if b == 32 || b == 9 || b == 10 || b == 13 {
            p += 1
        } else {
            break
        }
    }
    p
}

@hot
@inline
fn scan_str_bytes(buf: Bytes, start: i64, end: i64) -> i64 {
    hint.assume(start >= 0)
    let v_q = u8x32.splat(34)
    let v_bs = u8x32.splat(92)
    let v_c = u8x32.splat(32)
    var p = start
    while p + 32 <= end {
        let ch = u8x32.load(buf, p)
        let hit = ch.eq(v_q) | ch.eq(v_bs) | ch.lt(v_c)
        if hit.any() { return p + hit.first_set() }
        p += 32
    }
    while p < end {
        let b = buf[p]
        if b == 34 || b == 92 || b < 32 { return p }
        p += 1
    }
    end
}

@hot
@inline
fn scan_str_raw(s: str, start: i64, end: i64) -> i64 {
    hint.assume(start >= 0)
    let v_q = u8x32.splat(34)
    let v_bs = u8x32.splat(92)
    let v_c = u8x32.splat(32)
    var p = start
    while p + 32 <= end {
        let ch = u8x32.load_str(s, p)
        let hit = ch.eq(v_q) | ch.eq(v_bs) | ch.lt(v_c)
        if hit.any() { return p + hit.first_set() }
        p += 32
    }
    while p < end {
        let b = s[p]
        if b == 34 || b == 92 || b < 32 { return p }
        p += 1
    }
    end
}

fn pow10_exact(e: i64) -> f64 {
    if e == 0 { return 1.0 }
    if e == 1 { return 10.0 }
    if e == 2 { return 100.0 }
    if e == 3 { return 1000.0 }
    if e == 4 { return 10000.0 }
    if e == 5 { return 100000.0 }
    if e == 6 { return 1000000.0 }
    if e == 7 { return 10000000.0 }
    if e == 8 { return 100000000.0 }
    if e == 9 { return 1000000000.0 }
    if e == 10 { return 10000000000.0 }
    if e == 11 { return 100000000000.0 }
    if e == 12 { return 1000000000000.0 }
    if e == 13 { return 10000000000000.0 }
    if e == 14 { return 100000000000000.0 }
    if e == 15 { return 1000000000000000.0 }
    if e == 16 { return 10000000000000000.0 }
    if e == 17 { return 100000000000000000.0 }
    if e == 18 { return 1000000000000000000.0 }
    if e == 19 { return 10000000000000000000.0 }
    if e == 20 { return 100000000000000000000.0 }
    if e == 21 { return 1000000000000000000000.0 }
    10000000000000000000000.0
}

fn parse_f64_bytes(buf: Bytes, start: i64, nlen: i64) -> i64 {
    // Clinger's exact IEEE-754 fast path: mantissa <= 2^53 - 1 and |exp| <= 22
    var i: i64 = 0
    var neg = false
    if buf[start] == 45 { neg = true; i = 1 }
    var mant: i64 = 0
    var frac_digits: i64 = 0
    var exact_ok = true
    while i < nlen {
        let c = buf[start + i]
        if c >= 48 && c <= 57 {
            let d = c - 48
            if exact_ok && mant <= 900719925474099 {
                let nm = mant * 10 + d
                if nm <= 9007199254740991 { mant = nm } else { exact_ok = false }
            } else {
                exact_ok = false
            }
            i += 1
        } else {
            break
        }
    }
    if i < nlen && buf[start + i] == 46 {
        i += 1
        while i < nlen {
            let c = buf[start + i]
            if c >= 48 && c <= 57 {
                let d = c - 48
                if exact_ok && mant <= 900719925474099 {
                    let nm = mant * 10 + d
                    if nm <= 9007199254740991 {
                        mant = nm
                        frac_digits += 1
                    } else {
                        exact_ok = false
                    }
                } else {
                    exact_ok = false
                }
                i += 1
            } else {
                break
            }
        }
    }
    var exp_val: i64 = 0
    if i < nlen && (buf[start + i] == 101 || buf[start + i] == 69) {
        i += 1
        var eneg = false
        if i < nlen && (buf[start + i] == 45 || buf[start + i] == 43) {
            eneg = (buf[start + i] == 45)
            i += 1
        }
        while i < nlen {
            let c = buf[start + i]
            if c >= 48 && c <= 57 {
                if exp_val < 10000 { exp_val = exp_val * 10 + (c - 48) }
                i += 1
            } else {
                break
            }
        }
        if eneg { exp_val = 0 - exp_val }
    }
    let total_exp = exp_val - frac_digits
    if hint.likely(exact_ok && total_exp >= -22 && total_exp <= 22) {
        var d: f64 = mant as f64
        if total_exp > 0 { d = d * pow10_exact(total_exp) }
        else if total_exp < 0 { d = d / pow10_exact(0 - total_exp) }
        if neg { d = 0.0 - d }
        return math.f64_to_bits(d)
    }
    str.parse_f64_bits(buf.slice_str(start, nlen))
}

// ---------------------------------------------------------------------------
// UTF-8 Encoding & String Escaping Helpers
// ---------------------------------------------------------------------------

@inline
fn push_utf8_cp(mut out: Bytes, cp: i64) {
    if cp < 0x80 {
        out.push(cp)
    } else if cp < 0x800 {
        out.push(0xC0 | bits.lshr(cp, 6))
        out.push(0x80 | (cp & 0x3F))
    } else if cp < 0x10000 {
        out.push(0xE0 | bits.lshr(cp, 12))
        out.push(0x80 | (bits.lshr(cp, 6) & 0x3F))
        out.push(0x80 | (cp & 0x3F))
    } else {
        out.push(0xF0 | bits.lshr(cp, 18))
        out.push(0x80 | (bits.lshr(cp, 12) & 0x3F))
        out.push(0x80 | (bits.lshr(cp, 6) & 0x3F))
        out.push(0x80 | (cp & 0x3F))
    }
}

fn sb_push_escaped_str(mut sb: StringBuilder, s: str) {
    let slen = str.len(s)
    if hint.unlikely(slen > 0 && rt_utf8_prefix_n(__mem.ptr_of(s), slen) != slen) {
        let clean = json_utf8_lossy(__mem.ptr_of(s), slen)
        json_push_escaped(mut sb, clean, 0, clean.len())
        return
    }
    sb.push_byte(34)
    var pos: i64 = 0
    while pos < slen {
        let hit = scan_str_raw(s, pos, slen)
        if hit > pos {
            sb.push_slice(s, pos, hit)
        }
        if hit >= slen { break }
        let c = s[hit]
        if c == 34 { sb.push_str("\\\"") }
        else if c == 92 { sb.push_str("\\\\") }
        else if c == 8 { sb.push_str("\\b") }
        else if c == 12 { sb.push_str("\\f") }
        else if c == 10 { sb.push_str("\\n") }
        else if c == 13 { sb.push_str("\\r") }
        else if c == 9 { sb.push_str("\\t") }
        else {
            sb.push_str("\\u00")
            sb.push_byte(hex_digit_lower(bits.lshr(c, 4) & 15))
            sb.push_byte(hex_digit_lower(c & 15))
        }
        pos = hit + 1
    }
    sb.push_byte(34)
}

fn sb_push_indent(mut sb: StringBuilder, count: i64) {
    var i: i64 = 0
    while i + 8 <= count {
        sb.push_str("        ")
        i += 8
    }
    while i < count {
        sb.push_byte(32)
        i += 1
    }
}

// ---------------------------------------------------------------------------
// Key Hashing & Equality Helpers for Lazy Large-Object Index
// ---------------------------------------------------------------------------

@inline
fn hash_bytes_slice(obj_idx: i64, buf: Bytes, off: i64, slen: i64) -> i64 {
    var h = bits.mul_wrap(obj_idx ^ 0x9E3779B97F4A7C15, 0xBF58476D1CE4E5B9) ^ slen
    var i: i64 = 0
    while i < slen {
        h = bits.mul_wrap(h ^ buf[off + i], 0x100000001B3)
        i += 1
    }
    h = h ^ bits.lshr(h, 30)
    h = bits.mul_wrap(h, 0xBF58476D1CE4E5B9)
    h ^ bits.lshr(h, 27)
}

@inline
fn hash_str_slice(obj_idx: i64, s: str, off: i64, slen: i64) -> i64 {
    var h = bits.mul_wrap(obj_idx ^ 0x9E3779B97F4A7C15, 0xBF58476D1CE4E5B9) ^ slen
    var i: i64 = 0
    while i < slen {
        h = bits.mul_wrap(h ^ s[off + i], 0x100000001B3)
        i += 1
    }
    h = h ^ bits.lshr(h, 30)
    h = bits.mul_wrap(h, 0xBF58476D1CE4E5B9)
    h ^ bits.lshr(h, 27)
}

@inline
fn bytes_slice_eq_str_seg(buf: Bytes, off: i64, slen: i64, s: str, soff: i64, qlen: i64) -> bool {
    if slen != qlen { return false }
    if soff == 0 && qlen == str.len(s) {
        return buf.slice_eq_str(off, slen, s)
    }
    var i: i64 = 0
    while i < slen {
        if buf[off + i] != s[soff + i] { return false }
        i += 1
    }
    true
}

// ---------------------------------------------------------------------------
// Public `PureJsonDoc` Struct & Implementation
// ---------------------------------------------------------------------------

/// Parsed 8-byte flat-tape RFC 8259 JSON document (RAII-freed at scope exit).
pub struct PureJsonDoc {
    src: Bytes,
    tape: Vec,
    slab: Bytes,
    nums: Vec,
    ht: Vec,
    valid: i64,
    err_code: i64,
    err_off: i64,
    root_kind_v: i64,
    root_len_v: i64,
    node_count_v: i64,
}

@inline
fn jerr(err_buf: i64, code: i64, off: i64) -> i64 {
    __mem.store_i64(err_buf, 0, code)
    __mem.store_i64(err_buf, 8, off)
    -1
}

// Internal string parser: `start` points at opening `"`
// Returns byte position immediately after closing `"`, or `-1` on error (setting err_buf).
fn parse_string_node(doc: PureJsonDoc, start: i64, end: i64, err_buf: i64) -> i64 {
    let src = doc.src
    if start >= end || src[start] != 34 {
        return jerr(err_buf, ERR_EXPECTED_KEY, start)
    }
    let content_start = start + 1
    var p = scan_str_bytes(src, content_start, end)
    if p >= end {
        return jerr(err_buf, ERR_UNTERMINATED_STR, start)
    }
    let c0 = src[p]
    // Zero-copy fast path: no backslash escapes!
    if hint.likely(c0 == 34) {
        let slen = p - content_start
        var tape = doc.tape
        tape.push(jt_pack_str(T_STR, content_start, slen))
        return p + 1
    }
    if c0 < 32 {
        return jerr(err_buf, ERR_UNESCAPED_CTRL, p)
    }

    // Escaped string slow path: decode once into `doc.slab`
    var slab = doc.slab
    let slab_start = slab.len()
    var seg_start = content_start
    while true {
        if p >= end {
            return jerr(err_buf, ERR_UNTERMINATED_STR, start)
        }
        let c = src[p]
        if c == 34 {
            if p > seg_start {
                slab.push_bytes_slice(src, seg_start, p - seg_start)
            }
            let slab_len = slab.len() - slab_start
            var tape = doc.tape
            tape.push(jt_pack_str(T_STR_SLAB, slab_start, slab_len))
            return p + 1
        }
        if c < 32 {
            return jerr(err_buf, ERR_UNESCAPED_CTRL, p)
        }
        // Must be backslash `\` (92)
        if p > seg_start {
            slab.push_bytes_slice(src, seg_start, p - seg_start)
        }
        p += 1
        if p >= end {
            return jerr(err_buf, ERR_UNTERMINATED_STR, p)
        }
        let esc = src[p]
        p += 1
        if esc == 34 { slab.push(34) }
        else if esc == 92 { slab.push(92) }
        else if esc == 47 { slab.push(47) }
        else if esc == 98 { slab.push(8) }
        else if esc == 102 { slab.push(12) }
        else if esc == 110 { slab.push(10) }
        else if esc == 114 { slab.push(13) }
        else if esc == 116 { slab.push(9) }
        else if esc == 117 {
            if p + 4 > end {
                return jerr(err_buf, ERR_INVALID_UNICODE, p - 2)
            }
            let h0 = hex_nibble(src[p])
            let h1 = hex_nibble(src[p + 1])
            let h2 = hex_nibble(src[p + 2])
            let h3 = hex_nibble(src[p + 3])
            if h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0 {
                return jerr(err_buf, ERR_INVALID_UNICODE, p - 2)
            }
            let cp = (h0 << 12) | (h1 << 8) | (h2 << 4) | h3
            p += 4
            if cp >= 0xD800 && cp <= 0xDBFF {
                // High surrogate MUST be followed by \uDC00..\uDFFF
                if p + 6 > end || src[p] != 92 || src[p + 1] != 117 {
                    return jerr(err_buf, ERR_INVALID_SURROGATE, p - 6)
                }
                let l0 = hex_nibble(src[p + 2])
                let l1 = hex_nibble(src[p + 3])
                let l2 = hex_nibble(src[p + 4])
                let l3 = hex_nibble(src[p + 5])
                if l0 < 0 || l1 < 0 || l2 < 0 || l3 < 0 {
                    return jerr(err_buf, ERR_INVALID_UNICODE, p)
                }
                let lo = (l0 << 12) | (l1 << 8) | (l2 << 4) | l3
                if lo < 0xDC00 || lo > 0xDFFF {
                    return jerr(err_buf, ERR_INVALID_SURROGATE, p)
                }
                p += 6
                let full_cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
                push_utf8_cp(mut slab, full_cp)
            } else if cp >= 0xDC00 && cp <= 0xDFFF {
                return jerr(err_buf, ERR_INVALID_SURROGATE, p - 6)
            } else {
                push_utf8_cp(mut slab, cp)
            }
        } else {
            return jerr(err_buf, ERR_INVALID_ESCAPE, p - 2)
        }
        seg_start = p
        p = scan_str_bytes(src, p, end)
    }
    -1
}

// Internal number parser: strict RFC 8259 §6
fn parse_number_node(doc: PureJsonDoc, start: i64, end: i64, err_buf: i64) -> i64 {
    let src = doc.src
    var p = start
    var neg = false
    if p < end && src[p] == 45 {
        neg = true
        p += 1
    }
    if p >= end {
        return jerr(err_buf, ERR_INVALID_NUMBER, start)
    }

    var uv: i64 = 0
    var overflow = false
    var is_i64_min = false
    let c0 = src[p]
    if c0 == 48 {
        p += 1
        if p < end {
            let nx = src[p]
            if nx >= 48 && nx <= 57 {
                return jerr(err_buf, ERR_LEADING_ZERO, start)
            }
        }
    } else if c0 >= 49 && c0 <= 57 {
        uv = c0 - 48
        p += 1
        while p < end {
            let b = src[p]
            if b < 48 || b > 57 { break }
            let d = b - 48
            if !overflow {
                if is_i64_min {
                    overflow = true
                    is_i64_min = false
                } else if uv < 922337203685477580 {
                    uv = uv * 10 + d
                } else if uv == 922337203685477580 {
                    if d <= 7 {
                        uv = uv * 10 + d
                    } else if neg && d == 8 {
                        is_i64_min = true
                    } else {
                        overflow = true
                    }
                } else {
                    overflow = true
                }
            }
            p += 1
        }
    } else {
        return jerr(err_buf, ERR_INVALID_NUMBER, p)
    }

    var is_float = false
    if p < end && src[p] == 46 {
        is_float = true
        p += 1
        if p >= end || src[p] < 48 || src[p] > 57 {
            return jerr(err_buf, ERR_INVALID_NUMBER, p)
        }
        p += 1
        while p < end && src[p] >= 48 && src[p] <= 57 {
            p += 1
        }
    }
    if p < end && (src[p] == 101 || src[p] == 69) {
        is_float = true
        p += 1
        if p < end && (src[p] == 43 || src[p] == 45) {
            p += 1
        }
        if p >= end || src[p] < 48 || src[p] > 57 {
            return jerr(err_buf, ERR_INVALID_NUMBER, p)
        }
        p += 1
        while p < end && src[p] >= 48 && src[p] <= 57 {
            p += 1
        }
    }

    var tape = doc.tape
    if is_float || overflow {
        let nlen = p - start
        let fbits = parse_f64_bytes(src, start, nlen)
        var nums = doc.nums
        let nidx = nums.len()
        nums.push(fbits)
        nums.push(((start & MASK32) << 28) | (nlen & MASK28))
        tape.push(jt_pack_payload(T_FLOAT, nidx))
    } else if is_i64_min {
        var nums = doc.nums
        let nidx = nums.len()
        nums.push(-9223372036854775807 - 1)
        tape.push(jt_pack_payload(T_INT_BIG, nidx))
    } else {
        let ival = if neg { 0 - uv } else { uv }
        if ival >= INLINE_INT_MIN && ival <= INLINE_INT_MAX {
            tape.push(jt_pack_int(ival))
        } else {
            var nums = doc.nums
            let nidx = nums.len()
            nums.push(ival)
            tape.push(jt_pack_payload(T_INT_BIG, nidx))
        }
    }
    p
}

// ---------------------------------------------------------------------------
// Lazy Open-Addressed Hash Index for Large Objects (> 16 keys)
// ---------------------------------------------------------------------------

fn ht_key_hash(doc: PureJsonDoc, obj_idx: i64, key_idx: i64) -> i64 {
    let kw = doc.tape[key_idx]
    let tag = jt_tag(kw)
    let off = jt_str_off(kw)
    let slen = jt_str_len(kw)
    if tag == T_STR {
        return hash_bytes_slice(obj_idx, doc.src, off, slen)
    }
    hash_bytes_slice(obj_idx, doc.slab, off, slen)
}

fn ht_key_eq_key(doc: PureJsonDoc, k1: i64, k2: i64) -> bool {
    let w1 = doc.tape[k1]
    let w2 = doc.tape[k2]
    let l1 = jt_str_len(w1)
    let l2 = jt_str_len(w2)
    if l1 != l2 { return false }
    let b1 = if jt_tag(w1) == T_STR { doc.src } else { doc.slab }
    let b2 = if jt_tag(w2) == T_STR { doc.src } else { doc.slab }
    b1.slice_eq(jt_str_off(w1), l1, b2, jt_str_off(w2))
}

fn ht_key_eq_seg(doc: PureJsonDoc, key_idx: i64, s: str, soff: i64, qlen: i64) -> bool {
    let kw = doc.tape[key_idx]
    let slen = jt_str_len(kw)
    if slen != qlen { return false }
    let off = jt_str_off(kw)
    if jt_tag(kw) == T_STR {
        return bytes_slice_eq_str_seg(doc.src, off, slen, s, soff, qlen)
    }
    bytes_slice_eq_str_seg(doc.slab, off, slen, s, soff, qlen)
}

@cold
fn ht_grow(doc: PureJsonDoc, min_cap: i64) {
    var ht = doc.ht
    let olen = ht.len()
    var ocap: i64 = 0
    var used: i64 = 0
    if olen > 1 {
        ocap = olen - 1
        used = ht[ocap]
    }
    var ncap: i64 = 64
    if ocap > 0 { ncap = ocap * 2 }
    while ncap < min_cap { ncap = ncap * 2 }
    let nmask = ncap - 1

    if ocap == 0 {
        var i: i64 = 0
        while i <= ncap { ht.push(0); i += 1 }
        return
    }

    var old_copy = Vec.with_capacity(used)
    var i: i64 = 0
    while i < ocap {
        let ent = ht[i]
        if ent != 0 { old_copy.push(ent) }
        i += 1
    }
    ht.clear()
    i = 0
    while i <= ncap { ht.push(0); i += 1 }

    let nent = old_copy.len()
    i = 0
    while i < nent {
        let ent = old_copy[i]
        let obj_idx = bits.lshr(ent, 32)
        let key_idx = ent & MASK32
        let h = ht_key_hash(doc, obj_idx, key_idx)
        var pos = h & nmask
        while ht[pos] != 0 { pos = (pos + 1) & nmask }
        ht[pos] = ent
        i += 1
    }
    ht[ncap] = used
}

fn ht_index_object(doc: PureJsonDoc, obj_idx: i64) {
    var tape = doc.tape
    let ow = tape[obj_idx]
    if (ow & INDEXED_BIT) != 0 { return }
    tape[obj_idx] = ow | INDEXED_BIT

    let cnt = jt_cont_len(ow)
    var ht = doc.ht
    var cap: i64 = if ht.len() > 1 { ht.len() - 1 } else { 0 }
    var used: i64 = if ht.len() > 1 { ht[cap] } else { 0 }
    if (used + cnt + 1) * 4 >= cap * 3 {
        ht_grow(doc, (used + cnt) * 2 + 64)
        cap = ht.len() - 1
        used = ht[cap]
    }
    let mask = cap - 1
    let end = jt_cont_next(ow)
    var i = obj_idx + 1
    while i < end {
        let key_idx = i
        let val_idx = i + 1
        let h = ht_key_hash(doc, obj_idx, key_idx)
        var pos = h & mask
        var exists = false
        while ht[pos] != 0 {
            let ent = ht[pos]
            if bits.lshr(ent, 32) == obj_idx && ht_key_eq_key(doc, ent & MASK32, key_idx) {
                exists = true
                break
            }
            pos = (pos + 1) & mask
        }
        if !exists {
            ht[pos] = (obj_idx << 32) | key_idx
            used += 1
        }
        i = jt_next_of(tape, val_idx)
    }
    ht[cap] = used
}

fn obj_find_val_seg(doc: PureJsonDoc, obj_idx: i64, s: str, soff: i64, qlen: i64) -> i64 {
    let tape = doc.tape
    let ow = tape[obj_idx]
    if jt_tag(ow) != T_OBJECT { return -1 }
    let cnt = jt_cont_len(ow)
    if cnt == 0 { return -1 }

    if cnt > OBJ_INDEX_THRESHOLD {
        if (ow & INDEXED_BIT) == 0 {
            ht_index_object(doc, obj_idx)
        }
        let ht = doc.ht
        let cap = ht.len() - 1
        let mask = cap - 1
        let h = hash_str_slice(obj_idx, s, soff, qlen)
        var pos = h & mask
        while ht[pos] != 0 {
            let ent = ht[pos]
            if bits.lshr(ent, 32) == obj_idx {
                let kidx = ent & MASK32
                if ht_key_eq_seg(doc, kidx, s, soff, qlen) {
                    return kidx + 1
                }
            }
            pos = (pos + 1) & mask
        }
        return -1
    }

    // Small object fast linear scan (zero hash-table overhead)
    let end = jt_cont_next(ow)
    var i = obj_idx + 1
    while i < end {
        let val_idx = i + 1
        if ht_key_eq_seg(doc, i, s, soff, qlen) {
            return val_idx
        }
        i = jt_next_of(tape, val_idx)
    }
    -1
}

fn arr_find_elem(tape: Vec, arr_idx: i64, target: i64) -> i64 {
    if target < 0 { return -1 }
    let aw = tape[arr_idx]
    if jt_tag(aw) != T_ARRAY { return -1 }
    if target >= jt_cont_len(aw) { return -1 }
    let end = jt_cont_next(aw)
    var i = arr_idx + 1
    var cur: i64 = 0
    while i < end {
        if cur == target { return i }
        i = jt_next_of(tape, i)
        cur += 1
    }
    -1
}

fn resolve_path_idx(doc: PureJsonDoc, path: str) -> i64 {
    if doc.valid == 0 { return -1 }
    ensure_tape(doc)
    if doc.tape.len() == 0 { return -1 }
    let plen = str.len(path)
    if plen == 0 { return -1 }
    var cur: i64 = 0
    var pos: i64 = 0
    while pos <= plen {
        var dot = pos
        while dot < plen && path[dot] != 46 { dot += 1 }
        let slen = dot - pos
        let tag = jt_tag(doc.tape[cur])
        if tag == T_OBJECT {
            let nxt = obj_find_val_seg(doc, cur, path, pos, slen)
            if nxt < 0 { return -1 }
            cur = nxt
        } else if tag == T_ARRAY {
            if slen <= 0 { return -1 }
            var target: i64 = 0
            var k: i64 = 0
            while k < slen {
                let c = path[pos + k]
                if c < 48 || c > 57 { return -1 }
                target = target * 10 + (c - 48)
                k += 1
            }
            let nxt = arr_find_elem(doc.tape, cur, target)
            if nxt < 0 { return -1 }
            cur = nxt
        } else {
            return -1
        }
        if dot >= plen { break }
        pos = dot + 1
    }
    cur
}

// ---------------------------------------------------------------------------
// Node Value Extraction & Serialization Helpers
// ---------------------------------------------------------------------------

fn node_str_val(doc: PureJsonDoc, idx: i64) -> str {
    let w = doc.tape[idx]
    let tag = jt_tag(w)
    if tag == T_STR {
        return doc.src.slice_str(jt_str_off(w), jt_str_len(w))
    }
    if tag == T_STR_SLAB {
        return doc.slab.slice_str(jt_str_off(w), jt_str_len(w))
    }
    str.slice("", 0, 0)
}

fn node_i64_val(doc: PureJsonDoc, idx: i64) -> i64 {
    if idx < 0 { return 0 }
    let w = doc.tape[idx]
    let tag = jt_tag(w)
    if tag == T_INT { return jt_int_inline(w) }
    if tag == T_INT_BIG { return doc.nums[jt_payload(w)] }
    if tag == T_BOOL { return w & 1 }
    0
}

fn node_f64_val(doc: PureJsonDoc, idx: i64) -> f64 {
    if idx < 0 { return 0.0 }
    let w = doc.tape[idx]
    let tag = jt_tag(w)
    if tag == T_FLOAT { return math.f64_from_bits(doc.nums[jt_payload(w)]) }
    if tag == T_INT { return jt_int_inline(w) as f64 }
    if tag == T_INT_BIG { return doc.nums[jt_payload(w)] as f64 }
    0.0
}

fn node_bool_val(doc: PureJsonDoc, idx: i64) -> bool {
    if idx < 0 { return false }
    let w = doc.tape[idx]
    jt_tag(w) == T_BOOL && (w & 1) != 0
}

fn node_path_str(doc: PureJsonDoc, idx: i64) -> str {
    if idx < 0 { return str.slice("", 0, 0) }
    let w = doc.tape[idx]
    let tag = jt_tag(w)
    if tag == T_STR { return doc.src.slice_str(jt_str_off(w), jt_str_len(w)) }
    if tag == T_STR_SLAB { return doc.slab.slice_str(jt_str_off(w), jt_str_len(w)) }
    if tag == T_INT { return str.from_i64(jt_int_inline(w)) }
    if tag == T_INT_BIG { return str.from_i64(doc.nums[jt_payload(w)]) }
    if tag == T_FLOAT {
        let nidx = jt_payload(w)
        let meta = doc.nums[nidx + 1]
        return doc.src.slice_str(bits.lshr(meta, 28) & MASK32, meta & MASK28)
    }
    if tag == T_BOOL {
        if (w & 1) != 0 { return str.slice("true", 0, 4) }
        return str.slice("false", 0, 5)
    }
    if tag == T_NULL { return str.slice("null", 0, 4) }
    str.slice("", 0, 0)
}

fn collect_obj_keys(doc: PureJsonDoc, obj_idx: i64) -> StrVec {
    var out = StrVec.new()
    if obj_idx < 0 || doc.valid == 0 { return out }
    ensure_tape(doc)
    if doc.tape.len() == 0 { return out }
    let tape = doc.tape
    let ow = tape[obj_idx]
    if jt_tag(ow) != T_OBJECT { return out }
    let end = jt_cont_next(ow)
    var i = obj_idx + 1
    while i < end {
        out.push(node_str_val(doc, i))
        i = jt_next_of(tape, i + 1)
    }
    out
}

fn serialize_node_scalar(doc: PureJsonDoc, idx: i64, mut sb: StringBuilder) {
    let w = doc.tape[idx]
    let tag = jt_tag(w)
    if tag == T_NULL {
        sb.push_str("null")
    } else if tag == T_BOOL {
        if (w & 1) != 0 { sb.push_str("true") } else { sb.push_str("false") }
    } else if tag == T_INT {
        sb.push_i64(jt_int_inline(w))
    } else if tag == T_INT_BIG {
        sb.push_i64(doc.nums[jt_payload(w)])
    } else if tag == T_FLOAT {
        let nidx = jt_payload(w)
        let meta = doc.nums[nidx + 1]
        sb.push_bytes_slice(doc.src, bits.lshr(meta, 28) & MASK32, meta & MASK28)
    } else if tag == T_STR {
        // Raw src slice had zero escapes, so wrap in quotes and bulk copy!
        sb.push_byte(34)
        sb.push_bytes_slice(doc.src, jt_str_off(w), jt_str_len(w))
        sb.push_byte(34)
    } else if tag == T_STR_SLAB {
        json_push_escaped(mut sb, doc.slab, jt_str_off(w), jt_str_len(w))
    }
}

// Iterative tape serializer supporting both compact (indent == 0) and pretty (indent > 0).
fn serialize_tape(doc: PureJsonDoc, indent: i64) -> str {
    if doc.valid == 0 { return str.slice("", 0, 0) }
    ensure_tape(doc)
    if doc.tape.len() == 0 { return str.slice("", 0, 0) }
    let pretty = indent > 0
    let tape = doc.tape
    var sb = StringBuilder.with_capacity(doc.src.len() + 32)

    // Stack frame: 3 parallel Vecs (pos, end, kind: 0=arr, 1=obj)
    var st_pos = Vec.with_capacity(32)
    var st_end = Vec.with_capacity(32)
    var st_obj = Vec.with_capacity(32)
    var st_first = Vec.with_capacity(32)

    // Emit root value or push root container
    var cur: i64 = 0
    while true {
        let w = tape[cur]
        let tag = jt_tag(w)
        if tag == T_OBJECT {
            let cnt = jt_cont_len(w)
            if cnt == 0 {
                sb.push_str("{}")
            } else {
                sb.push_byte(123)
                st_pos.push(cur + 1)
                st_end.push(jt_cont_next(w))
                st_obj.push(1)
                st_first.push(1)
            }
        } else if tag == T_ARRAY {
            let cnt = jt_cont_len(w)
            if cnt == 0 {
                sb.push_str("[]")
            } else {
                sb.push_byte(91)
                st_pos.push(cur + 1)
                st_end.push(jt_cont_next(w))
                st_obj.push(0)
                st_first.push(1)
            }
        } else {
            serialize_node_scalar(doc, cur, mut sb)
        }

        // Advance enclosing containers
        var advanced = false
        while st_pos.len() > 0 {
            let top = st_pos.len() - 1
            let p = st_pos[top]
            let e = st_end[top]
            let is_o = st_obj[top]
            if p >= e {
                let _ = st_pos.pop()
                let _ = st_end.pop()
                let _ = st_obj.pop()
                let _ = st_first.pop()
                if pretty {
                    sb.push_byte(10)
                    sb_push_indent(mut sb, st_pos.len() * indent)
                }
                if is_o != 0 { sb.push_byte(125) } else { sb.push_byte(93) }
                continue
            }
            if st_first[top] == 0 {
                sb.push_byte(44)
            } else {
                st_first[top] = 0
            }
            if pretty {
                sb.push_byte(10)
                sb_push_indent(mut sb, st_pos.len() * indent)
            }
            if is_o != 0 {
                // Emit key, then colon, then prepare value at p + 1
                serialize_node_scalar(doc, p, mut sb)
                if pretty { sb.push_str(": ") } else { sb.push_byte(58) }
                let val_idx = p + 1
                st_pos[top] = jt_next_of(tape, val_idx)
                cur = val_idx
            } else {
                st_pos[top] = jt_next_of(tape, p)
                cur = p
            }
            advanced = true
            break
        }
        if !advanced { break }
    }
    sb.finish()
}

@cold
fn ensure_tape_room(mut tape: Vec, tape_hdr: i64, cur_len: i64) {
    __mem.store_i64(tape_hdr, 8, cur_len)
    let cap = __mem.load_i64(tape_hdr, 16)
    let need = cur_len + 8
    var ncap = if cap < 64 { 64 } else { cap * 2 }
    while ncap < need { ncap = ncap * 2 }
    tape.reserve(ncap - cur_len)
}

// Container stack frame word layout:
//   bits 60..63: exact final tape tag (`T_OBJECT = 6` or `T_ARRAY = 5`; always != 0 when open!)
//                bit 61 (`(frame >> 61) & 1 != 0`) distinguishes object (6=0110) vs array (5=0101)
//   bits 30..58: element / key-value pair count (incremented by `1 << 30`)
//   bits  0..29: container header tape index `id`
// Closing a container packs the final tape word in 2 ops: `(frame & -1073741824) | next_idx`!
const FRAME_ARR_HDR: i64 = 0x5000000000000000       // T_ARRAY << 60
const FRAME_OBJ_HDR: i64 = 0x6000000000000000       // T_OBJECT << 60
const FRAME_CNT_MASK: i64 = -1073741824             // 0xFFFFFFFFC0000000 (imm32: clears bits 0..29)
const WS_BITMASK: i64    = 0x100002600              // bits 9 (\t), 10 (\n), 13 (\r), 32 (' ')

// Zero-call, zero-spill NUL-sentinel fast-path leaf parser.
// Preconditions:
//   - `src_ptr` is NUL-terminated at `src_ptr[slen] == 0` (`end_m16 = src_ptr + slen - 16`)
//   - `stk_base[0] == 0` (bottom sentinel so `top_frame == 0` iff `sp == 0`)
//   - `state_ptr` layout (40B): [0]=p, [8]=tlen, [16]=sp, [24]=stk_base, [32]=stk_lim
// Structured so peak linear-scan live GPRs stays <= 13 everywhere (zero hot-loop spills!):
//   - Cold paths `return` directly instead of merging via `break` PHIs at function end
//   - `tp += 8` happens ONCE after value dispatch (eliminating 8 overlapping `tp` intervals)
//   - `{}` / `[]` / whitespace / escapes / floats / negative / long strings hand off to `parse_doc_body`
@hot
fn parse_fast_leaf(src_ptr: i64, end_m16: i64, tptr: i64, tlim: i64, state_ptr: i64) -> i64 {
    let v_q = u8x16.splat(34)
    let v_bs = u8x16.splat(92)
    let v_31 = u8x16.splat(31)

    var cur = src_ptr + __mem.load_i64(state_ptr, 0)
    var tp = tptr + (__mem.load_i64(state_ptr, 8) << 3)
    var stk = __mem.load_i64(state_ptr, 24) + (__mem.load_i64(state_ptr, 16) << 3)
    var top_frame = __mem.load_i64(stk)

    while true {
        if tp >= tlim {
            __mem.store_i64(stk, top_frame)
            __mem.store_i64(state_ptr, 0, cur - src_ptr)
            __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
            __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
            return 1
        }
        let c = __mem.load_u8(cur)
        if c == 34 {
            let cstart = cur + 1
            if cstart > end_m16 {
                __mem.store_i64(stk, top_frame)
                __mem.store_i64(state_ptr, 0, cur - src_ptr)
                __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
                __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
                return 2
            }
            let ch0 = __mem.load_u8x16(cstart, 0)
            let bm0 = (ch0.eq(v_q) | ch0.eq(v_bs) | ch0.le(v_31)).bitmask()
            if bm0 == 0 {
                __mem.store_i64(stk, top_frame)
                __mem.store_i64(state_ptr, 0, cur - src_ptr)
                __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
                __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
                return 2
            }
            let slen = __cpu.ctz(bm0)
            let q = cstart + slen
            if __mem.load_u8(q) != 34 {
                __mem.store_i64(stk, top_frame)
                __mem.store_i64(state_ptr, 0, cur - src_ptr)
                __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
                __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
                return 2
            }
            __mem.store_i64(tp, (T_STR << 60) | ((cstart - src_ptr) << 28) | slen)
            cur = q + 1
        } else {
            if c == 123 {
                if stk >= __mem.load_i64(state_ptr, 32) {
                    __mem.store_i64(stk, top_frame)
                    __mem.store_i64(state_ptr, 0, cur - src_ptr)
                    __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
                    __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
                    return 0 - ERR_MAX_DEPTH
                }
                if __mem.load_u8(cur + 1) == 34 {
                    let kstart = cur + 2
                    if kstart <= end_m16 {
                        let ch0 = __mem.load_u8x16(kstart, 0)
                        let bm0 = (ch0.eq(v_q) | ch0.eq(v_bs) | ch0.le(v_31)).bitmask()
                        if bm0 != 0 {
                            let klen = __cpu.ctz(bm0)
                            let q = kstart + klen
                            if __mem.load_u8(q) == 34 {
                                let id = (tp - tptr) >> 3
                                __mem.store_i64(tp, 0)
                                __mem.store_i64(tp, 8, (T_STR << 60) | ((kstart - src_ptr) << 28) | klen)
                                __mem.store_i64(stk, top_frame)
                                stk += 8
                                top_frame = FRAME_OBJ_HDR | id
                                tp += 16
                                cur = q + 1
                                if __mem.load_u8(cur) == 58 {
                                    cur += 1
                                    continue
                                }
                                __mem.store_i64(stk, top_frame)
                                __mem.store_i64(state_ptr, 0, cur - src_ptr)
                                __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
                                __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
                                return 8
                            }
                        }
                    }
                }
                __mem.store_i64(stk, top_frame)
                __mem.store_i64(state_ptr, 0, cur - src_ptr)
                __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
                __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
                return 6
            }
            if c == 91 {
                if stk >= __mem.load_i64(state_ptr, 32) {
                    __mem.store_i64(stk, top_frame)
                    __mem.store_i64(state_ptr, 0, cur - src_ptr)
                    __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
                    __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
                    return 0 - ERR_MAX_DEPTH
                }
                let fc = __mem.load_u8(cur + 1)
                if fc <= 32 || fc == 93 {
                    __mem.store_i64(stk, top_frame)
                    __mem.store_i64(state_ptr, 0, cur - src_ptr)
                    __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
                    __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
                    return 7
                }
                let id = (tp - tptr) >> 3
                __mem.store_i64(tp, 0)
                tp += 8
                __mem.store_i64(stk, top_frame)
                stk += 8
                top_frame = FRAME_ARR_HDR | id
                cur += 1
                continue
            }
            if c >= 97 {
                if c == 116 {
                    if !(cur <= end_m16 && __mem.load_u32(cur) == 0x65757274) &&
                        !(__mem.load_u8(cur + 1) == 114 && __mem.load_u8(cur + 2) == 117 && __mem.load_u8(cur + 3) == 101)
                    {
                        __mem.store_i64(stk, top_frame)
                        __mem.store_i64(state_ptr, 0, cur - src_ptr)
                        __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
                        __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
                        return 0 - ERR_INVALID_LITERAL
                    }
                    __mem.store_i64(tp, (T_BOOL << 60) | 1)
                    cur += 4
                } else if c == 102 {
                    if !(cur <= end_m16 && __mem.load_u32(cur + 1) == 0x65736c61) &&
                        !(__mem.load_u8(cur + 1) == 97 && __mem.load_u8(cur + 2) == 108 && __mem.load_u8(cur + 3) == 115 && __mem.load_u8(cur + 4) == 101)
                    {
                        __mem.store_i64(stk, top_frame)
                        __mem.store_i64(state_ptr, 0, cur - src_ptr)
                        __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
                        __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
                        return 0 - ERR_INVALID_LITERAL
                    }
                    __mem.store_i64(tp, T_BOOL << 60)
                    cur += 5
                } else if c == 110 {
                    if !(cur <= end_m16 && __mem.load_u32(cur) == 0x6c6c756e) &&
                        !(__mem.load_u8(cur + 1) == 117 && __mem.load_u8(cur + 2) == 108 && __mem.load_u8(cur + 3) == 108)
                    {
                        __mem.store_i64(stk, top_frame)
                        __mem.store_i64(state_ptr, 0, cur - src_ptr)
                        __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
                        __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
                        return 0 - ERR_INVALID_LITERAL
                    }
                    __mem.store_i64(tp, T_NULL << 60)
                    cur += 4
                } else {
                    __mem.store_i64(stk, top_frame)
                    __mem.store_i64(state_ptr, 0, cur - src_ptr)
                    __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
                    __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
                    return 0 - ERR_UNEXPECTED_TOKEN
                }
            } else {
                if ((c - 49) & 255) > 8 {
                    if c == 32 || c == 10 || c == 13 || c == 9 {
                        cur += 1
                        continue
                    }
                    __mem.store_i64(stk, top_frame)
                    __mem.store_i64(state_ptr, 0, cur - src_ptr)
                    __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
                    __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
                    if c == 48 || c == 45 { return 4 }
                    return 0 - ERR_UNEXPECTED_TOKEN
                }
                // `c` is completely dead after `uv = c - 48`!
                var uv = c - 48
                var q = cur + 1
                while uv < 1000000000 {
                    let d = (__mem.load_u8(q) - 48) & 255
                    if d > 9 { break }
                    uv = uv * 10 + d
                    q += 1
                }
                let nx = __mem.load_u8(q)
                if nx != 44 {
                    if nx != 125 && nx != 93 {
                        __mem.store_i64(stk, top_frame)
                        __mem.store_i64(state_ptr, 0, cur - src_ptr)
                        __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
                        __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
                        return 4
                    }
                }
                __mem.store_i64(tp, (T_INT << 60) | uv)
                cur = q
            }
        }
        tp += 8

        // Value completed!
        if top_frame == 0 {
            __mem.store_i64(stk, top_frame)
            __mem.store_i64(state_ptr, 0, cur - src_ptr)
            __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
            __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
            return 0
        }

        // 80% fast path: immediate ',' sibling separator right after value!
        var sep = __mem.load_u8(cur)
        if sep == 44 {
            if ((top_frame >> 61) & 1) != 0 {
                if __mem.load_u8(cur + 1) == 34 {
                    let kstart = cur + 2
                    if kstart <= end_m16 {
                        let ch0 = __mem.load_u8x16(kstart, 0)
                        let bm0 = (ch0.eq(v_q) | ch0.eq(v_bs) | ch0.le(v_31)).bitmask()
                        if bm0 != 0 {
                            let klen = __cpu.ctz(bm0)
                            let q = kstart + klen
                            if __mem.load_u8(q) == 34 {
                                top_frame += 1073741824 // cnt += 1
                                __mem.store_i64(tp, (T_STR << 60) | ((kstart - src_ptr) << 28) | klen)
                                tp += 8
                                cur = q + 1
                                if __mem.load_u8(cur) == 58 {
                                    cur += 1
                                    continue
                                }
                                __mem.store_i64(stk, top_frame)
                                __mem.store_i64(state_ptr, 0, cur - src_ptr)
                                __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
                                __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
                                return 8
                            }
                        }
                    }
                }
                top_frame += 1073741824
                cur += 1
                __mem.store_i64(stk, top_frame)
                __mem.store_i64(state_ptr, 0, cur - src_ptr)
                __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
                __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
                return 9
            }
            top_frame += 1073741824 // cnt += 1
            cur += 1
            let ac = __mem.load_u8(cur)
            if ac > 32 && ac != 93 { continue }
            __mem.store_i64(stk, top_frame)
            __mem.store_i64(state_ptr, 0, cur - src_ptr)
            __mem.store_i64(state_ptr, 8, (tp - tptr) >> 3)
            __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
            return 9
        }

        // Container close path (up to 2 inline closes, e.g. `["a","b"]},`; deeper hands off to rc=5)
        let next_idx = (tp - tptr) >> 3
        let want1 = if ((top_frame >> 61) & 1) != 0 { 125 } else { 93 }
        if sep != want1 {
            __mem.store_i64(stk, top_frame)
            __mem.store_i64(state_ptr, 0, cur - src_ptr)
            __mem.store_i64(state_ptr, 8, next_idx)
            __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
            if sep <= 32 { return 5 }
            return 0 - ERR_EXPECTED_COMMA_OR_END
        }
        top_frame += 1073741824
        __mem.store_i64(tptr + ((top_frame & MASK30) << 3), (top_frame & FRAME_CNT_MASK) | next_idx)
        stk -= 8
        top_frame = __mem.load_i64(stk)
        cur += 1
        if top_frame == 0 {
            __mem.store_i64(stk, 0)
            __mem.store_i64(state_ptr, 0, cur - src_ptr)
            __mem.store_i64(state_ptr, 8, next_idx)
            __mem.store_i64(state_ptr, 16, 0)
            return 0
        }
        sep = __mem.load_u8(cur)
        if sep == 44 {
            top_frame += 1073741824
            cur += 1
            if ((top_frame >> 61) & 1) == 0 {
                let ac = __mem.load_u8(cur)
                if ac > 32 && ac != 93 { continue }
            }
            __mem.store_i64(stk, top_frame)
            __mem.store_i64(state_ptr, 0, cur - src_ptr)
            __mem.store_i64(state_ptr, 8, next_idx)
            __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
            return 9
        }
        let want2 = if ((top_frame >> 61) & 1) != 0 { 125 } else { 93 }
        if sep != want2 {
            __mem.store_i64(stk, top_frame)
            __mem.store_i64(state_ptr, 0, cur - src_ptr)
            __mem.store_i64(state_ptr, 8, next_idx)
            __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
            if sep <= 32 { return 5 }
            return 0 - ERR_EXPECTED_COMMA_OR_END
        }
        top_frame += 1073741824
        __mem.store_i64(tptr + ((top_frame & MASK30) << 3), (top_frame & FRAME_CNT_MASK) | next_idx)
        stk -= 8
        top_frame = __mem.load_i64(stk)
        cur += 1
        if top_frame == 0 {
            __mem.store_i64(stk, 0)
            __mem.store_i64(state_ptr, 0, cur - src_ptr)
            __mem.store_i64(state_ptr, 8, next_idx)
            __mem.store_i64(state_ptr, 16, 0)
            return 0
        }
        sep = __mem.load_u8(cur)
        if sep == 44 {
            top_frame += 1073741824
            cur += 1
            if ((top_frame >> 61) & 1) == 0 {
                let ac = __mem.load_u8(cur)
                if ac > 32 && ac != 93 { continue }
            }
            __mem.store_i64(stk, top_frame)
            __mem.store_i64(state_ptr, 0, cur - src_ptr)
            __mem.store_i64(state_ptr, 8, next_idx)
            __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
            return 9
        }
        __mem.store_i64(stk, top_frame)
        __mem.store_i64(state_ptr, 0, cur - src_ptr)
        __mem.store_i64(state_ptr, 8, next_idx)
        __mem.store_i64(state_ptr, 16, (stk - __mem.load_i64(state_ptr, 24)) >> 3)
        return 5
    }
    0
}

// Cold-path container unwind after `parse_string_node` or `parse_number_node`.
// Updates state_ptr [0]=p, [8]=tlen, [16]=sp. Returns 0=root done, 1=ready for next value, <0=error (doc.err_* set).
fn unwind_after_cold(
    doc: PureJsonDoc, src_ptr: i64, end: i64,
    tape_hdr: i64, stk_ptr: i64, state_ptr: i64,
    p0: i64, sp0: i64, err_buf: i64,
) -> i64 {
    var p = p0
    var sp = sp0
    while sp > 0 {
        let faddr = stk_ptr + (sp << 3)
        let frame = __mem.load_i64(faddr) + 1073741824
        __mem.store_i64(faddr, frame)
        while p < end {
            let b = __mem.load_u8(src_ptr + p)
            if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { p += 1 } else { break }
        }
        if p >= end {
            return jerr(err_buf, ERR_UNCLOSED_CONTAINER, p)
        }
        let sep = __mem.load_u8(src_ptr + p)
        if sep == 44 {
            p += 1
            while p < end {
                let b = __mem.load_u8(src_ptr + p)
                if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { p += 1 } else { break }
            }
            if ((frame >> 61) & 1) != 0 {
                if p >= end || __mem.load_u8(src_ptr + p) == 125 {
                    return jerr(err_buf, ERR_TRAILING_COMMA, p)
                }
                let np = parse_string_node(doc, p, end, err_buf)
                if np < 0 { return -1 }
                p = np
                while p < end {
                    let b = __mem.load_u8(src_ptr + p)
                    if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { p += 1 } else { break }
                }
                if p >= end || __mem.load_u8(src_ptr + p) != 58 {
                    return jerr(err_buf, ERR_EXPECTED_COLON, p)
                }
                p += 1
                while p < end {
                    let b = __mem.load_u8(src_ptr + p)
                    if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { p += 1 } else { break }
                }
            } else {
                if p >= end || __mem.load_u8(src_ptr + p) == 93 {
                    return jerr(err_buf, ERR_TRAILING_COMMA, p)
                }
            }
            __mem.store_i64(state_ptr, 0, p)
            __mem.store_i64(state_ptr, 8, __mem.load_i64(tape_hdr, 8))
            __mem.store_i64(state_ptr, 16, sp)
            return 1
        }
        let tptr = __mem.load_i64(tape_hdr, 0)
        let tlen = __mem.load_i64(tape_hdr, 8)
        let is_obj = ((frame >> 61) & 1) != 0
        if is_obj && sep == 125 {
            __mem.store_i64(tptr + ((frame & MASK30) << 3), (frame & FRAME_CNT_MASK) | (tlen & MASK30))
            sp -= 1
            p += 1
            continue
        }
        if !is_obj && sep == 93 {
            __mem.store_i64(tptr + ((frame & MASK30) << 3), (frame & FRAME_CNT_MASK) | (tlen & MASK30))
            sp -= 1
            p += 1
            continue
        }
        return jerr(err_buf, ERR_EXPECTED_COMMA_OR_END, p)
    }
    __mem.store_i64(state_ptr, 0, p)
    __mem.store_i64(state_ptr, 8, __mem.load_i64(tape_hdr, 8))
    __mem.store_i64(state_ptr, 16, 0)
    0
}

// Core parser shared by `PureJsonDoc.parse`, `__parse_owned`, and lazy `ensure_tape`.
// Returns 1 on success, 0 on syntax error (with err_buf[0]=err_code, err_buf[8]=err_off).
@hot
fn parse_doc_body(doc: PureJsonDoc, src_ptr: i64, slen: i64, err_buf: i64) -> i64 {
    let end = slen
    let end_m16 = src_ptr + end - 16

    let tape_hdr = __mem.ptr_of(doc.tape)
    var tptr = __mem.load_i64(tape_hdr, 0)
    var tlen: i64 = 0
    var tcap = __mem.load_i64(tape_hdr, 16)
    var tape = doc.tape

    // Fixed 513-entry stack (sentinel [0]=0 + 512 frames = 4104B) + 48B state handoff buffer
    var stk_buf = Bytes.with_capacity(4224)
    let stk_ptr = __mem.load_i64(__mem.ptr_of(stk_buf), 0)
    __mem.store_i64(stk_ptr, 0, 0)
    let state_ptr = stk_ptr + 4128
    var sp: i64 = 0

    var p: i64 = 0
    while p < end {
        let b = __mem.load_u8(src_ptr + p)
        if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { p += 1 } else { break }
    }
    if p >= end {
        let _ = jerr(err_buf, ERR_EMPTY, p)
        return 0
    }

    __mem.store_i64(state_ptr, 0, p)
    __mem.store_i64(state_ptr, 8, 0)
    __mem.store_i64(state_ptr, 16, 0)
    __mem.store_i64(state_ptr, 24, stk_ptr)
    __mem.store_i64(state_ptr, 32, stk_ptr + (MAX_NESTING_DEPTH << 3))
    __mem.store_i64(state_ptr, 40, 0)

    while true {
        let tlim = tptr + ((tcap - 4) << 3)
        let rc = parse_fast_leaf(src_ptr, end_m16, tptr, tlim, state_ptr)
        p = __mem.load_i64(state_ptr, 0)
        tlen = __mem.load_i64(state_ptr, 8)
        sp = __mem.load_i64(state_ptr, 16)
        if rc == 0 {
            break
        } else if rc == 1 {
            ensure_tape_room(mut tape, tape_hdr, tlen)
            tptr = __mem.load_i64(tape_hdr, 0)
            tcap = __mem.load_i64(tape_hdr, 16)
        } else if rc == 2 || rc == 4 {
            __mem.store_i64(tape_hdr, 8, tlen)
            let np = if rc == 2 { parse_string_node(doc, p, end, err_buf) } else { parse_number_node(doc, p, end, err_buf) }
            if np < 0 { return 0 }
            let urc = unwind_after_cold(doc, src_ptr, end, tape_hdr, stk_ptr, state_ptr, np, sp, err_buf)
            if urc < 0 { return 0 }
            tptr = __mem.load_i64(tape_hdr, 0)
            tlen = __mem.load_i64(tape_hdr, 8)
            tcap = __mem.load_i64(tape_hdr, 16)
            p = __mem.load_i64(state_ptr, 0)
            sp = __mem.load_i64(state_ptr, 16)
            if urc == 0 { break }
            if tlen + 4 >= tcap {
                ensure_tape_room(mut tape, tape_hdr, tlen)
                tptr = __mem.load_i64(tape_hdr, 0)
                tcap = __mem.load_i64(tape_hdr, 16)
            }
        } else if rc == 3 || rc == 8 {
            __mem.store_i64(tape_hdr, 8, tlen)
            var kp = p
            if rc == 3 {
                kp = parse_string_node(doc, p, end, err_buf)
                if kp < 0 { return 0 }
            }
            tptr = __mem.load_i64(tape_hdr, 0)
            tlen = __mem.load_i64(tape_hdr, 8)
            tcap = __mem.load_i64(tape_hdr, 16)
            while kp < end {
                let b = __mem.load_u8(src_ptr + kp)
                if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { kp += 1 } else { break }
            }
            if kp >= end || __mem.load_u8(src_ptr + kp) != 58 {
                let _ = jerr(err_buf, ERR_EXPECTED_COLON, kp)
                return 0
            }
            kp += 1
            while kp < end {
                let b = __mem.load_u8(src_ptr + kp)
                if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { kp += 1 } else { break }
            }
            if tlen + 4 >= tcap {
                ensure_tape_room(mut tape, tape_hdr, tlen)
                tptr = __mem.load_i64(tape_hdr, 0)
                tcap = __mem.load_i64(tape_hdr, 16)
            }
            __mem.store_i64(state_ptr, 0, kp)
            __mem.store_i64(state_ptr, 8, tlen)
            __mem.store_i64(state_ptr, 16, sp)
        } else if rc == 5 {
            __mem.store_i64(tape_hdr, 8, tlen)
            let urc = unwind_after_cold(doc, src_ptr, end, tape_hdr, stk_ptr, state_ptr, p, sp, err_buf)
            if urc < 0 { return 0 }
            tptr = __mem.load_i64(tape_hdr, 0)
            tlen = __mem.load_i64(tape_hdr, 8)
            tcap = __mem.load_i64(tape_hdr, 16)
            p = __mem.load_i64(state_ptr, 0)
            sp = __mem.load_i64(state_ptr, 16)
            if urc == 0 { break }
            if tlen + 4 >= tcap {
                ensure_tape_room(mut tape, tape_hdr, tlen)
                tptr = __mem.load_i64(tape_hdr, 0)
                tcap = __mem.load_i64(tape_hdr, 16)
            }
        } else if rc == 6 || rc == 7 {
            if sp >= MAX_NESTING_DEPTH {
                let _ = jerr(err_buf, ERR_MAX_DEPTH, p)
                return 0
            }
            __mem.store_i64(tape_hdr, 8, tlen)
            let id = tlen
            __mem.store_i64(tptr + (id << 3), 0)
            tlen += 1
            __mem.store_i64(tape_hdr, 8, tlen)
            var kp = p + 1
            while kp < end {
                let b = __mem.load_u8(src_ptr + kp)
                if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { kp += 1 } else { break }
            }
            if kp >= end {
                let _ = jerr(err_buf, ERR_UNCLOSED_CONTAINER, kp)
                return 0
            }
            let fc = __mem.load_u8(src_ptr + kp)
            if rc == 6 {
                if fc == 125 {
                    __mem.store_i64(tptr + (id << 3), (T_OBJECT << 60) | (tlen & MASK30))
                    let urc = unwind_after_cold(doc, src_ptr, end, tape_hdr, stk_ptr, state_ptr, kp + 1, sp, err_buf)
                    if urc < 0 { return 0 }
                    tptr = __mem.load_i64(tape_hdr, 0)
                    tlen = __mem.load_i64(tape_hdr, 8)
                    tcap = __mem.load_i64(tape_hdr, 16)
                    p = __mem.load_i64(state_ptr, 0)
                    sp = __mem.load_i64(state_ptr, 16)
                    if urc == 0 { break }
                } else {
                    sp += 1
                    __mem.store_i64(stk_ptr + (sp << 3), FRAME_OBJ_HDR | id)
                    let np = parse_string_node(doc, kp, end, err_buf)
                    if np < 0 { return 0 }
                    kp = np
                    while kp < end {
                        let b = __mem.load_u8(src_ptr + kp)
                        if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { kp += 1 } else { break }
                    }
                    if kp >= end || __mem.load_u8(src_ptr + kp) != 58 {
                        let _ = jerr(err_buf, ERR_EXPECTED_COLON, kp)
                        return 0
                    }
                    kp += 1
                    while kp < end {
                        let b = __mem.load_u8(src_ptr + kp)
                        if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { kp += 1 } else { break }
                    }
                    tptr = __mem.load_i64(tape_hdr, 0)
                    tlen = __mem.load_i64(tape_hdr, 8)
                    tcap = __mem.load_i64(tape_hdr, 16)
                    __mem.store_i64(state_ptr, 0, kp)
                    __mem.store_i64(state_ptr, 8, tlen)
                    __mem.store_i64(state_ptr, 16, sp)
                }
            } else {
                if fc == 93 {
                    __mem.store_i64(tptr + (id << 3), (T_ARRAY << 60) | (tlen & MASK30))
                    let urc = unwind_after_cold(doc, src_ptr, end, tape_hdr, stk_ptr, state_ptr, kp + 1, sp, err_buf)
                    if urc < 0 { return 0 }
                    tptr = __mem.load_i64(tape_hdr, 0)
                    tlen = __mem.load_i64(tape_hdr, 8)
                    tcap = __mem.load_i64(tape_hdr, 16)
                    p = __mem.load_i64(state_ptr, 0)
                    sp = __mem.load_i64(state_ptr, 16)
                    if urc == 0 { break }
                } else {
                    sp += 1
                    __mem.store_i64(stk_ptr + (sp << 3), FRAME_ARR_HDR | id)
                    __mem.store_i64(state_ptr, 0, kp)
                    __mem.store_i64(state_ptr, 8, tlen)
                    __mem.store_i64(state_ptr, 16, sp)
                }
            }
            if tlen + 4 >= tcap {
                ensure_tape_room(mut tape, tape_hdr, tlen)
                tptr = __mem.load_i64(tape_hdr, 0)
                tcap = __mem.load_i64(tape_hdr, 16)
            }
        } else if rc == 9 {
            __mem.store_i64(tape_hdr, 8, tlen)
            var kp = p
            while kp < end {
                let b = __mem.load_u8(src_ptr + kp)
                if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { kp += 1 } else { break }
            }
            let frame = __mem.load_i64(stk_ptr + (sp << 3))
            if ((frame >> 61) & 1) != 0 {
                if kp >= end || __mem.load_u8(src_ptr + kp) == 125 {
                    let _ = jerr(err_buf, ERR_TRAILING_COMMA, kp)
                    return 0
                }
                let np = parse_string_node(doc, kp, end, err_buf)
                if np < 0 { return 0 }
                kp = np
                while kp < end {
                    let b = __mem.load_u8(src_ptr + kp)
                    if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { kp += 1 } else { break }
                }
                if kp >= end || __mem.load_u8(src_ptr + kp) != 58 {
                    let _ = jerr(err_buf, ERR_EXPECTED_COLON, kp)
                    return 0
                }
                kp += 1
                while kp < end {
                    let b = __mem.load_u8(src_ptr + kp)
                    if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { kp += 1 } else { break }
                }
            } else {
                if kp >= end || __mem.load_u8(src_ptr + kp) == 93 {
                    let _ = jerr(err_buf, ERR_TRAILING_COMMA, kp)
                    return 0
                }
            }
            tptr = __mem.load_i64(tape_hdr, 0)
            tlen = __mem.load_i64(tape_hdr, 8)
            tcap = __mem.load_i64(tape_hdr, 16)
            if tlen + 4 >= tcap {
                ensure_tape_room(mut tape, tape_hdr, tlen)
                tptr = __mem.load_i64(tape_hdr, 0)
                tcap = __mem.load_i64(tape_hdr, 16)
            }
            __mem.store_i64(state_ptr, 0, kp)
            __mem.store_i64(state_ptr, 8, tlen)
            __mem.store_i64(state_ptr, 16, sp)
        } else {
            __mem.store_i64(tape_hdr, 8, tlen)
            let _ = jerr(err_buf, 0 - rc, p)
            return 0
        }
    }

    __mem.store_i64(tape_hdr, 8, tlen)
    while p < end {
        let b = __mem.load_u8(src_ptr + p)
        if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { p += 1 } else { break }
    }
    if p != end {
        let _ = jerr(err_buf, ERR_TRAILING_GARBAGE, p)
        return 0
    }
    1
}

// ---------------------------------------------------------------------------
// Zero-Allocation Strict RFC 8259 On-Demand / Lazy-Tape Validating Scanner
// ---------------------------------------------------------------------------
// Used automatically for documents >= 64 KiB: strictly validates every byte
// per RFC 8259 (strings, escapes, UTF-16 surrogates, numbers, nesting <= 512,
// trailing commas/garbage) without allocating an eager tape/nums/slab (~2.5x
// lower RSS and ~2-3x faster). Deep queries lazily call `ensure_tape`.

const LAZY_JSON_THRESHOLD: i64 = 65536

@cold
fn validate_str_slow(src_ptr: i64, start_p: i64, end_ptr: i64, err_buf: i64) -> i64 {
    if start_p >= end_ptr || __mem.load_u8(start_p) != 34 {
        return jerr(err_buf, ERR_EXPECTED_KEY, start_p - src_ptr)
    }
    let v_q = u8x16.splat(34)
    let v_bs = u8x16.splat(92)
    let v_31 = u8x16.splat(31)
    let end_m16 = end_ptr - 16
    var p = start_p + 1
    while true {
        while p <= end_m16 {
            let ch = __mem.load_u8x16(p, 0)
            let bm = (ch.eq(v_q) | ch.eq(v_bs) | ch.le(v_31)).bitmask()
            if bm != 0 {
                p += __cpu.ctz(bm)
                break
            }
            p += 16
        }
        if p >= end_ptr {
            return jerr(err_buf, ERR_UNTERMINATED_STR, start_p - src_ptr)
        }
        let c = __mem.load_u8(p)
        if c == 34 { return p + 1 }
        if c < 32 { return jerr(err_buf, ERR_UNESCAPED_CTRL, p - src_ptr) }
        if c != 92 {
            p += 1
            continue
        }
        p += 1
        if p >= end_ptr { return jerr(err_buf, ERR_UNTERMINATED_STR, p - src_ptr) }
        let esc = __mem.load_u8(p)
        p += 1
        if esc == 34 || esc == 92 || esc == 47 || esc == 98 ||
           esc == 102 || esc == 110 || esc == 114 || esc == 116
        {
            continue
        }
        if esc == 117 {
            if p + 4 > end_ptr { return jerr(err_buf, ERR_INVALID_UNICODE, (p - 2) - src_ptr) }
            let h0 = hex_nibble(__mem.load_u8(p))
            let h1 = hex_nibble(__mem.load_u8(p + 1))
            let h2 = hex_nibble(__mem.load_u8(p + 2))
            let h3 = hex_nibble(__mem.load_u8(p + 3))
            if h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0 {
                return jerr(err_buf, ERR_INVALID_UNICODE, (p - 2) - src_ptr)
            }
            let cp = (h0 << 12) | (h1 << 8) | (h2 << 4) | h3
            p += 4
            if cp >= 0xD800 && cp <= 0xDBFF {
                if p + 6 > end_ptr || __mem.load_u8(p) != 92 || __mem.load_u8(p + 1) != 117 {
                    return jerr(err_buf, ERR_INVALID_SURROGATE, (p - 6) - src_ptr)
                }
                let l0 = hex_nibble(__mem.load_u8(p + 2))
                let l1 = hex_nibble(__mem.load_u8(p + 3))
                let l2 = hex_nibble(__mem.load_u8(p + 4))
                let l3 = hex_nibble(__mem.load_u8(p + 5))
                if l0 < 0 || l1 < 0 || l2 < 0 || l3 < 0 {
                    return jerr(err_buf, ERR_INVALID_UNICODE, p - src_ptr)
                }
                let lo = (l0 << 12) | (l1 << 8) | (l2 << 4) | l3
                if lo < 0xDC00 || lo > 0xDFFF {
                    return jerr(err_buf, ERR_INVALID_SURROGATE, p - src_ptr)
                }
                p += 6
            } else if cp >= 0xDC00 && cp <= 0xDFFF {
                return jerr(err_buf, ERR_INVALID_SURROGATE, (p - 6) - src_ptr)
            }
            continue
        }
        return jerr(err_buf, ERR_INVALID_ESCAPE, (p - 2) - src_ptr)
    }
    -1
}

// Zero-call, zero-spill 6-GPR RFC 8259 validating leaf scanner.
// Preconditions:
//   - `src_ptr` is NUL-terminated at `src_ptr[slen] == 0` (`end_m16 = src_ptr + slen - 16`)
//   - `stk_base[0] == 2` (bottom sentinel so `cur_kind == 2` iff stack is empty)
//   - `state_ptr` (48B): [0]=cur_off, [8]=sp, [16]=root_len, [24]=stk_base, [32]=stk_lim, [40]=err_off
// Returns:
//   0  = root value completed cleanly
//   1  = cold string value at cur_off (long >=16B, escape, or near EOF)
//   2  = cold object key at cur_off (long >=16B, escape, whitespace, or near EOF; expects ':' next)
//   3  = cold value start / whitespace / empty container at cur_off
//   4  = cold post-value separator / whitespace at cur_off
//  <0  = -ERR_* syntax error (err_off stored in state_ptr[40])
@hot
fn validate_fast_leaf(src_ptr: i64, end_m16: i64, stk_root1: i64, state_ptr: i64) -> i64 {
    let v_q = u8x16.splat(34)
    let v_bs = u8x16.splat(92)
    let v_31 = u8x16.splat(31)

    var cur = src_ptr + __mem.load_i64(state_ptr, 0)
    var stk = (stk_root1 - 1) + __mem.load_i64(state_ptr, 8)
    var cur_kind = __mem.load_u8(stk)
    var root_len = __mem.load_i64(state_ptr, 16)

    while true {
        let c = __mem.load_u8(cur)
        if c == 34 {
            let cstart = cur + 1
            if cstart > end_m16 {
                __mem.store_i64(state_ptr, 0, cur - src_ptr)
                __mem.store_i64(state_ptr, 8, stk - (stk_root1 - 1))
                __mem.store_i64(state_ptr, 16, root_len)
                return 1
            }
            let ch0 = __mem.load_u8x16(cstart, 0)
            let bm0 = (ch0.eq(v_q) | ch0.eq(v_bs) | ch0.le(v_31)).bitmask()
            if bm0 == 0 {
                __mem.store_i64(state_ptr, 0, cur - src_ptr)
                __mem.store_i64(state_ptr, 8, stk - (stk_root1 - 1))
                __mem.store_i64(state_ptr, 16, root_len)
                return 1
            }
            let q = cstart + __cpu.ctz(bm0)
            if __mem.load_u8(q) != 34 {
                __mem.store_i64(state_ptr, 0, cur - src_ptr)
                __mem.store_i64(state_ptr, 8, stk - (stk_root1 - 1))
                __mem.store_i64(state_ptr, 16, root_len)
                return 1
            }
            cur = q + 1
        } else if c == 123 {
            if stk >= __mem.load_i64(state_ptr, 32) {
                __mem.store_i64(state_ptr, 40, cur - src_ptr)
                return 0 - ERR_MAX_DEPTH
            }
            if __mem.load_u8(cur + 1) == 34 {
                let kstart = cur + 2
                if kstart <= end_m16 {
                    let ch0 = __mem.load_u8x16(kstart, 0)
                    let bm0 = (ch0.eq(v_q) | ch0.eq(v_bs) | ch0.le(v_31)).bitmask()
                    if bm0 != 0 {
                        let q = kstart + __cpu.ctz(bm0)
                        if __mem.load_u8(q) == 34 {
                            stk += 1
                            __mem.store_u8(stk, 0, 1)
                            cur_kind = 1
                            cur = q + 1
                            if __mem.load_u8(cur) == 58 {
                                cur += 1
                                continue
                            }
                            __mem.store_i64(state_ptr, 0, cur - src_ptr)
                            __mem.store_i64(state_ptr, 8, stk - (stk_root1 - 1))
                            __mem.store_i64(state_ptr, 16, root_len)
                            return 5
                        }
                    }
                }
            }
            __mem.store_i64(state_ptr, 0, cur - src_ptr)
            __mem.store_i64(state_ptr, 8, stk - (stk_root1 - 1))
            __mem.store_i64(state_ptr, 16, root_len)
            return 3
        } else if c == 91 {
            if stk >= __mem.load_i64(state_ptr, 32) {
                __mem.store_i64(state_ptr, 40, cur - src_ptr)
                return 0 - ERR_MAX_DEPTH
            }
            let fc = __mem.load_u8(cur + 1)
            if fc > 32 && fc != 93 {
                stk += 1
                __mem.store_u8(stk, 0, 0)
                cur_kind = 0
                cur += 1
                continue
            }
            __mem.store_i64(state_ptr, 0, cur - src_ptr)
            __mem.store_i64(state_ptr, 8, stk - (stk_root1 - 1))
            __mem.store_i64(state_ptr, 16, root_len)
            return 3
        } else if c >= 97 {
            if c == 116 {
                if cur <= end_m16 && __mem.load_u32(cur) == 0x65757274 {
                    cur += 4
                } else {
                    __mem.store_i64(state_ptr, 0, cur - src_ptr)
                    __mem.store_i64(state_ptr, 8, stk - (stk_root1 - 1))
                    __mem.store_i64(state_ptr, 16, root_len)
                    return 3
                }
            } else if c == 102 {
                if cur <= end_m16 && __mem.load_u32(cur + 1) == 0x65736c61 {
                    cur += 5
                } else {
                    __mem.store_i64(state_ptr, 0, cur - src_ptr)
                    __mem.store_i64(state_ptr, 8, stk - (stk_root1 - 1))
                    __mem.store_i64(state_ptr, 16, root_len)
                    return 3
                }
            } else if c == 110 {
                if cur <= end_m16 && __mem.load_u32(cur) == 0x6c6c756e {
                    cur += 4
                } else {
                    __mem.store_i64(state_ptr, 0, cur - src_ptr)
                    __mem.store_i64(state_ptr, 8, stk - (stk_root1 - 1))
                    __mem.store_i64(state_ptr, 16, root_len)
                    return 3
                }
            } else {
                __mem.store_i64(state_ptr, 40, cur - src_ptr)
                return 0 - ERR_UNEXPECTED_TOKEN
            }
        } else {
            // Fast inline RFC 8259 §6 number validation (handles 0, negatives, ints, decimals, exponents!)
            var q = cur
            var nc = c
            if nc == 45 {
                q += 1
                nc = __mem.load_u8(q)
            }
            if nc == 48 {
                q += 1
                if ((__mem.load_u8(q) - 48) & 255) <= 9 {
                    __mem.store_i64(state_ptr, 40, cur - src_ptr)
                    return 0 - ERR_LEADING_ZERO
                }
            } else if ((nc - 49) & 255) <= 8 {
                q += 1
                while ((__mem.load_u8(q) - 48) & 255) <= 9 { q += 1 }
            } else {
                if cur == q && (c == 32 || c == 10 || c == 13 || c == 9) {
                    cur += 1
                    continue
                }
                __mem.store_i64(state_ptr, 40, q - src_ptr)
                return 0 - (if cur == q { ERR_UNEXPECTED_TOKEN } else { ERR_INVALID_NUMBER })
            }
            var tc = __mem.load_u8(q)
            if tc == 46 {
                q += 1
                if ((__mem.load_u8(q) - 48) & 255) > 9 {
                    __mem.store_i64(state_ptr, 40, q - src_ptr)
                    return 0 - ERR_INVALID_NUMBER
                }
                q += 1
                while ((__mem.load_u8(q) - 48) & 255) <= 9 { q += 1 }
                tc = __mem.load_u8(q)
            }
            if tc == 101 || tc == 69 {
                q += 1
                let sc = __mem.load_u8(q)
                if sc == 43 || sc == 45 { q += 1 }
                if ((__mem.load_u8(q) - 48) & 255) > 9 {
                    __mem.store_i64(state_ptr, 40, q - src_ptr)
                    return 0 - ERR_INVALID_NUMBER
                }
                q += 1
                while ((__mem.load_u8(q) - 48) & 255) <= 9 { q += 1 }
            }
            cur = q
        }

        // Value completed!
        while true {
            if cur_kind == 2 {
                __mem.store_i64(state_ptr, 0, cur - src_ptr)
                __mem.store_i64(state_ptr, 8, 0)
                __mem.store_i64(state_ptr, 16, root_len)
                return 0
            }
            if stk == stk_root1 { root_len += 1 }
            let sep = __mem.load_u8(cur)
            if sep == 44 {
                if cur_kind != 0 {
                    if __mem.load_u8(cur + 1) == 34 {
                        let kstart = cur + 2
                        if kstart <= end_m16 {
                            let ch0 = __mem.load_u8x16(kstart, 0)
                            let bm0 = (ch0.eq(v_q) | ch0.eq(v_bs) | ch0.le(v_31)).bitmask()
                            if bm0 != 0 {
                                let q = kstart + __cpu.ctz(bm0)
                                if __mem.load_u8(q) == 34 {
                                    cur = q + 1
                                    if __mem.load_u8(cur) == 58 {
                                        cur += 1
                                        break
                                    }
                                    __mem.store_i64(state_ptr, 0, cur - src_ptr)
                                    __mem.store_i64(state_ptr, 8, stk - (stk_root1 - 1))
                                    __mem.store_i64(state_ptr, 16, root_len)
                                    return 5
                                }
                            }
                        }
                    }
                    __mem.store_i64(state_ptr, 0, cur + 1 - src_ptr)
                    __mem.store_i64(state_ptr, 8, stk - (stk_root1 - 1))
                    __mem.store_i64(state_ptr, 16, root_len)
                    return 2
                }
                cur += 1
                let ac = __mem.load_u8(cur)
                if ac > 32 && ac != 93 { break }
                __mem.store_i64(state_ptr, 0, cur - src_ptr)
                __mem.store_i64(state_ptr, 8, stk - (stk_root1 - 1))
                __mem.store_i64(state_ptr, 16, root_len)
                return 6
            }
            let want = if cur_kind != 0 { 125 } else { 93 }
            if sep == want {
                cur += 1
                stk -= 1
                cur_kind = __mem.load_u8(stk)
                continue
            }
            if sep <= 32 {
                __mem.store_i64(state_ptr, 0, cur - src_ptr)
                __mem.store_i64(state_ptr, 8, stk - (stk_root1 - 1))
                __mem.store_i64(state_ptr, 16, root_len)
                return 4
            }
            __mem.store_i64(state_ptr, 40, cur - src_ptr)
            return 0 - ERR_EXPECTED_COMMA_OR_END
        }
    }
    0
}

@cold
fn validate_unwind_cold(src_ptr: i64, end_ptr: i64, stk: i64, state_ptr: i64, out_buf: i64, p0: i64, sp0: i64, root_len0: i64) -> i64 {
    var p = p0
    var sp = sp0
    var root_len = root_len0
    while sp > 0 {
        if sp == 1 { root_len += 1 }
        while p < end_ptr {
            let b = __mem.load_u8(p)
            if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { p += 1 } else { break }
        }
        if p >= end_ptr { return jerr(out_buf, ERR_UNCLOSED_CONTAINER, p - src_ptr) }
        let sep = __mem.load_u8(p)
        let is_obj = __mem.load_u8(stk + sp)
        if sep == 44 {
            p += 1
            while p < end_ptr {
                let b = __mem.load_u8(p)
                if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { p += 1 } else { break }
            }
            if is_obj != 0 {
                if p >= end_ptr || __mem.load_u8(p) == 125 {
                    return jerr(out_buf, ERR_TRAILING_COMMA, p - src_ptr)
                }
                let knp = validate_str_slow(src_ptr, p, end_ptr, out_buf)
                if knp < 0 { return -1 }
                p = knp
                while p < end_ptr {
                    let b = __mem.load_u8(p)
                    if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { p += 1 } else { break }
                }
                if p >= end_ptr || __mem.load_u8(p) != 58 {
                    return jerr(out_buf, ERR_EXPECTED_COLON, p - src_ptr)
                }
                p += 1
            } else {
                if p >= end_ptr || __mem.load_u8(p) == 93 {
                    return jerr(out_buf, ERR_TRAILING_COMMA, p - src_ptr)
                }
            }
            __mem.store_i64(state_ptr, 0, p - src_ptr)
            __mem.store_i64(state_ptr, 8, sp)
            __mem.store_i64(state_ptr, 16, root_len)
            return 1
        }
        let want = if is_obj != 0 { 125 } else { 93 }
        if sep != want { return jerr(out_buf, ERR_EXPECTED_COMMA_OR_END, p - src_ptr) }
        p += 1
        sp -= 1
    }
    __mem.store_i64(state_ptr, 0, p - src_ptr)
    __mem.store_i64(state_ptr, 8, 0)
    __mem.store_i64(state_ptr, 16, root_len)
    0
}

// out_buf (40B): [0]=err_code, [8]=err_off, [16]=root_kind, [24]=root_len, [32]=node_count
@hot
fn validate_doc_body(src_ptr: i64, slen: i64, out_buf: i64) -> i64 {
    let end_ptr = src_ptr + slen
    let end_m16 = end_ptr - 16
    let stk = __mem.stack_alloc(520)
    let state_ptr = __mem.stack_alloc(48)
    __mem.store_u8(stk, 0, 2) // bottom sentinel

    var cur = src_ptr
    while cur < end_ptr {
        let b = __mem.load_u8(cur)
        if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { cur += 1 } else { break }
    }
    if cur >= end_ptr {
        let _ = jerr(out_buf, ERR_EMPTY, cur - src_ptr)
        return 0
    }
    let fc0 = __mem.load_u8(cur)
    let root_kind =
        if fc0 == 123 { T_OBJECT }
        else if fc0 == 91 { T_ARRAY }
        else if fc0 == 34 { T_STR }
        else if fc0 == 116 || fc0 == 102 { T_BOOL }
        else if fc0 == 110 { T_NULL }
        else { -2 }

    __mem.store_i64(state_ptr, 0, cur - src_ptr)
    __mem.store_i64(state_ptr, 8, 0)
    __mem.store_i64(state_ptr, 16, 0)
    __mem.store_i64(state_ptr, 24, stk)
    __mem.store_i64(state_ptr, 32, stk + MAX_NESTING_DEPTH)
    __mem.store_i64(state_ptr, 40, 0)

    while true {
        let rc = validate_fast_leaf(src_ptr, end_m16, stk + 1, state_ptr)
        if rc == 0 { break }
        if rc < 0 {
            let _ = jerr(out_buf, 0 - rc, __mem.load_i64(state_ptr, 40))
            return 0
        }
        var p = src_ptr + __mem.load_i64(state_ptr, 0)
        var sp = __mem.load_i64(state_ptr, 8)
        var root_len = __mem.load_i64(state_ptr, 16)
        if rc == 1 {
            let np = validate_str_slow(src_ptr, p, end_ptr, out_buf)
            if np < 0 { return 0 }
            let urc = validate_unwind_cold(src_ptr, end_ptr, stk, state_ptr, out_buf, np, sp, root_len)
            if urc < 0 { return 0 }
            if urc == 0 { break }
        } else if rc == 2 {
            while p < end_ptr {
                let b = __mem.load_u8(p)
                if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { p += 1 } else { break }
            }
            if p >= end_ptr || __mem.load_u8(p) == 125 {
                let _ = jerr(out_buf, ERR_TRAILING_COMMA, p - src_ptr)
                return 0
            }
            let np = validate_str_slow(src_ptr, p, end_ptr, out_buf)
            if np < 0 { return 0 }
            p = np
            while p < end_ptr {
                let b = __mem.load_u8(p)
                if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { p += 1 } else { break }
            }
            if p >= end_ptr || __mem.load_u8(p) != 58 {
                let _ = jerr(out_buf, ERR_EXPECTED_COLON, p - src_ptr)
                return 0
            }
            __mem.store_i64(state_ptr, 0, p + 1 - src_ptr)
        } else if rc == 5 {
            while p < end_ptr {
                let b = __mem.load_u8(p)
                if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { p += 1 } else { break }
            }
            if p >= end_ptr || __mem.load_u8(p) != 58 {
                let _ = jerr(out_buf, ERR_EXPECTED_COLON, p - src_ptr)
                return 0
            }
            __mem.store_i64(state_ptr, 0, p + 1 - src_ptr)
        } else if rc == 6 {
            while p < end_ptr {
                let b = __mem.load_u8(p)
                if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { p += 1 } else { break }
            }
            if p >= end_ptr || __mem.load_u8(p) == 93 {
                let _ = jerr(out_buf, ERR_TRAILING_COMMA, p - src_ptr)
                return 0
            }
            __mem.store_i64(state_ptr, 0, p - src_ptr)
        } else if rc == 4 {
            let urc = validate_unwind_cold(src_ptr, end_ptr, stk, state_ptr, out_buf, p, sp, root_len)
            if urc < 0 { return 0 }
            if urc == 0 { break }
        } else {
            // rc == 3: `{`, `[`, or near-EOF literal
            let c = __mem.load_u8(p)
            if c == 123 {
                p += 1
                while p < end_ptr {
                    let b = __mem.load_u8(p)
                    if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { p += 1 } else { break }
                }
                if p >= end_ptr { let _ = jerr(out_buf, ERR_UNCLOSED_CONTAINER, p - src_ptr); return 0 }
                if __mem.load_u8(p) == 125 {
                    let urc = validate_unwind_cold(src_ptr, end_ptr, stk, state_ptr, out_buf, p + 1, sp, root_len)
                    if urc < 0 { return 0 }
                    if urc == 0 { break }
                } else {
                    sp += 1
                    __mem.store_u8(stk + sp, 0, 1)
                    let np = validate_str_slow(src_ptr, p, end_ptr, out_buf)
                    if np < 0 { return 0 }
                    p = np
                    while p < end_ptr {
                        let b = __mem.load_u8(p)
                        if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { p += 1 } else { break }
                    }
                    if p >= end_ptr || __mem.load_u8(p) != 58 {
                        let _ = jerr(out_buf, ERR_EXPECTED_COLON, p - src_ptr)
                        return 0
                    }
                    __mem.store_i64(state_ptr, 0, p + 1 - src_ptr)
                    __mem.store_i64(state_ptr, 8, sp)
                }
            } else if c == 91 {
                p += 1
                while p < end_ptr {
                    let b = __mem.load_u8(p)
                    if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { p += 1 } else { break }
                }
                if p >= end_ptr { let _ = jerr(out_buf, ERR_UNCLOSED_CONTAINER, p - src_ptr); return 0 }
                if __mem.load_u8(p) == 93 {
                    let urc = validate_unwind_cold(src_ptr, end_ptr, stk, state_ptr, out_buf, p + 1, sp, root_len)
                    if urc < 0 { return 0 }
                    if urc == 0 { break }
                } else {
                    sp += 1
                    __mem.store_u8(stk + sp, 0, 0)
                    __mem.store_i64(state_ptr, 0, p - src_ptr)
                    __mem.store_i64(state_ptr, 8, sp)
                }
            } else if c == 116 {
                if p + 4 > end_ptr || __mem.load_u8(p + 1) != 114 || __mem.load_u8(p + 2) != 117 || __mem.load_u8(p + 3) != 101 {
                    let _ = jerr(out_buf, ERR_INVALID_LITERAL, p - src_ptr); return 0
                }
                let urc = validate_unwind_cold(src_ptr, end_ptr, stk, state_ptr, out_buf, p + 4, sp, root_len)
                if urc < 0 { return 0 }
                if urc == 0 { break }
            } else if c == 102 {
                if p + 5 > end_ptr || __mem.load_u8(p + 1) != 97 || __mem.load_u8(p + 2) != 108 || __mem.load_u8(p + 3) != 115 || __mem.load_u8(p + 4) != 101 {
                    let _ = jerr(out_buf, ERR_INVALID_LITERAL, p - src_ptr); return 0
                }
                let urc = validate_unwind_cold(src_ptr, end_ptr, stk, state_ptr, out_buf, p + 5, sp, root_len)
                if urc < 0 { return 0 }
                if urc == 0 { break }
            } else if c == 110 {
                if p + 4 > end_ptr || __mem.load_u8(p + 1) != 117 || __mem.load_u8(p + 2) != 108 || __mem.load_u8(p + 3) != 108 {
                    let _ = jerr(out_buf, ERR_INVALID_LITERAL, p - src_ptr); return 0
                }
                let urc = validate_unwind_cold(src_ptr, end_ptr, stk, state_ptr, out_buf, p + 4, sp, root_len)
                if urc < 0 { return 0 }
                if urc == 0 { break }
            } else {
                let _ = jerr(out_buf, ERR_UNEXPECTED_TOKEN, p - src_ptr)
                return 0
            }
        }
    }

    cur = src_ptr + __mem.load_i64(state_ptr, 0)
    while cur < end_ptr {
        let b = __mem.load_u8(cur)
        if b <= 32 && ((WS_BITMASK >> b) & 1) != 0 { cur += 1 } else { break }
    }
    if cur != end_ptr {
        let _ = jerr(out_buf, ERR_TRAILING_GARBAGE, cur - src_ptr)
        return 0
    }
    __mem.store_i64(out_buf, 16, root_kind)
    __mem.store_i64(out_buf, 24, __mem.load_i64(state_ptr, 16))
    __mem.store_i64(out_buf, 32, 0)
    1
}

/// Second half of validity: `ok` from the structural scan, and the source is UTF-8.
/// Outside strings a high-bit byte is already an unexpected token.
fn check_utf8(ok: i64, src_ptr: i64, slen: i64, err_buf: i64) -> i64 {
    if ok == 0 { return 0 }
    let good = rt_utf8_prefix_n(src_ptr, slen)
    if good == slen { return 1 }
    let _ = jerr(err_buf, ERR_INVALID_UTF8, good)
    0
}

@cold
fn materialize_tape(doc: PureJsonDoc) {
    let src_hdr = __mem.ptr_of(doc.src)
    let src_ptr = __mem.load_i64(src_hdr, 0)
    let slen = __mem.load_i64(src_hdr, 8)
    var tape = doc.tape
    tape.reserve((slen / 6) + 32)
    let err_buf = __mem.stack_alloc(16)
    let _ = parse_doc_body(doc, src_ptr, slen, err_buf)
}

@inline
fn ensure_tape(doc: PureJsonDoc) {
    if doc.valid != 0 && doc.tape.len() == 0 {
        materialize_tape(doc)
    }
}

impl PureJsonDoc {
    /// Parses RFC 8259 JSON string `s` into an owning 8-byte flat-tape `PureJsonDoc`.
    @hot
    pub fn parse(s: str) -> PureJsonDoc {
        let slen = str.len(s)
        var src_bytes = Bytes.with_capacity(slen + 1)
        let src_hdr = __mem.ptr_of(src_bytes)
        let src_ptr = __mem.load_i64(src_hdr, 0)
        if slen > 0 {
            __mem.memcpy(src_ptr, __mem.ptr_of(s), slen)
        }
        __mem.store_u8(src_ptr, slen, 0)
        __mem.store_i64(src_hdr, 8, slen)
        if slen >= LAZY_JSON_THRESHOLD {
            let out_buf = __mem.stack_alloc(40)
            let ok = check_utf8(validate_doc_body(src_ptr, slen, out_buf), src_ptr, slen, out_buf)
            return PureJsonDoc {
                src: src_bytes,
                tape: Vec.new(),
                slab: Bytes.new(),
                nums: Vec.new(),
                ht: Vec.new(),
                valid: ok,
                err_code: if ok != 0 { ERR_OK } else { __mem.load_i64(out_buf, 0) },
                err_off: if ok != 0 { -1 } else { __mem.load_i64(out_buf, 8) },
                root_kind_v: if ok != 0 { __mem.load_i64(out_buf, 16) } else { -1 },
                root_len_v: if ok != 0 { __mem.load_i64(out_buf, 24) } else { 0 },
                node_count_v: if ok != 0 { __mem.load_i64(out_buf, 32) } else { 0 },
            }
        }
        var doc = PureJsonDoc {
            src: src_bytes,
            tape: Vec.with_capacity((slen / 6) + 32),
            slab: Bytes.new(),
            nums: Vec.new(),
            ht: Vec.new(),
            valid: 0,
            err_code: ERR_OK,
            err_off: -1,
            root_kind_v: -1,
            root_len_v: 0,
            node_count_v: 0,
        }
        let err_buf = __mem.stack_alloc(16)
        let ok = check_utf8(parse_doc_body(doc, src_ptr, slen, err_buf), src_ptr, slen, err_buf)
        if ok != 0 {
            doc.valid = 1
        } else {
            doc.err_code = __mem.load_i64(err_buf, 0)
            doc.err_off = __mem.load_i64(err_buf, 8)
        }
        doc
    }

    /// Compiler-only zero-copy entry point: adopts a heap-allocated `LK_OWNED_STR`
    /// transferred from a last-use caller binding (freed by `PureJsonDoc.__drop`).
    @hot
    pub fn __parse_owned(s: str) -> PureJsonDoc {
        let raw_ptr = __mem.ptr_of(s)
        if raw_ptr == 0 {
            return PureJsonDoc.parse("")
        }
        let slen = str.len(s)
        var src_bytes = Bytes.new()
        let src_hdr = __mem.ptr_of(src_bytes)
        __mem.store_i64(src_hdr, 0, raw_ptr)
        __mem.store_i64(src_hdr, 8, slen)
        __mem.store_i64(src_hdr, 16, slen + 1)
        if slen >= LAZY_JSON_THRESHOLD {
            let out_buf = __mem.stack_alloc(40)
            let ok = check_utf8(validate_doc_body(raw_ptr, slen, out_buf), raw_ptr, slen, out_buf)
            return PureJsonDoc {
                src: src_bytes,
                tape: Vec.new(),
                slab: Bytes.new(),
                nums: Vec.new(),
                ht: Vec.new(),
                valid: ok,
                err_code: if ok != 0 { ERR_OK } else { __mem.load_i64(out_buf, 0) },
                err_off: if ok != 0 { -1 } else { __mem.load_i64(out_buf, 8) },
                root_kind_v: if ok != 0 { __mem.load_i64(out_buf, 16) } else { -1 },
                root_len_v: if ok != 0 { __mem.load_i64(out_buf, 24) } else { 0 },
                node_count_v: if ok != 0 { __mem.load_i64(out_buf, 32) } else { 0 },
            }
        }
        var doc = PureJsonDoc {
            src: src_bytes,
            tape: Vec.with_capacity((slen / 6) + 32),
            slab: Bytes.new(),
            nums: Vec.new(),
            ht: Vec.new(),
            valid: 0,
            err_code: ERR_OK,
            err_off: -1,
            root_kind_v: -1,
            root_len_v: 0,
            node_count_v: 0,
        }
        let err_buf = __mem.stack_alloc(16)
        let ok = check_utf8(parse_doc_body(doc, raw_ptr, slen, err_buf), raw_ptr, slen, err_buf)
        if ok != 0 {
            doc.valid = 1
        } else {
            doc.err_code = __mem.load_i64(err_buf, 0)
            doc.err_off = __mem.load_i64(err_buf, 8)
        }
        doc
    }

    pub fn __drop(mut self) {
        __rt.bytes_free(self.src)
        __rt.vec_free(self.tape)
        __rt.bytes_free(self.slab)
        __rt.vec_free(self.nums)
        __rt.vec_free(self.ht)
    }

    /// Returns `true` if the document parsed as valid RFC 8259 JSON.
    pub fn is_valid(self) -> bool { self.valid != 0 }

    /// Returns a human-readable syntax error message, or `""` if valid.
    pub fn error_msg(self) -> str {
        let c = self.err_code
        if c == ERR_OK { return "" }
        if c == ERR_EMPTY { return "empty JSON input" }
        if c == ERR_TRAILING_GARBAGE { return "unexpected trailing characters after JSON value" }
        if c == ERR_UNEXPECTED_TOKEN { return "unexpected token while parsing JSON value" }
        if c == ERR_UNTERMINATED_STR { return "unterminated JSON string literal" }
        if c == ERR_UNESCAPED_CTRL { return "unescaped control character (< 0x20) in string" }
        if c == ERR_INVALID_ESCAPE { return "invalid escape sequence in string" }
        if c == ERR_INVALID_UNICODE { return "invalid \\uXXXX unicode escape in string" }
        if c == ERR_INVALID_SURROGATE { return "invalid UTF-16 surrogate pair in string" }
        if c == ERR_LEADING_ZERO { return "leading zeros are not allowed in JSON numbers" }
        if c == ERR_INVALID_NUMBER { return "malformed JSON number" }
        if c == ERR_EXPECTED_KEY { return "expected quoted string key in object" }
        if c == ERR_EXPECTED_COLON { return "expected ':' after object key" }
        if c == ERR_TRAILING_COMMA { return "trailing comma is not allowed in JSON" }
        if c == ERR_EXPECTED_COMMA_OR_END { return "expected ',' or closing delimiter" }
        if c == ERR_MAX_DEPTH { return "maximum JSON nesting depth (512) exceeded" }
        if c == ERR_INVALID_LITERAL { return "invalid JSON literal (expected true, false, or null)" }
        if c == ERR_UNCLOSED_CONTAINER { return "unclosed JSON object or array" }
        if c == ERR_INVALID_UTF8 { return "JSON text is not valid UTF-8" }
        "JSON parse error"
    }

    /// Returns the 0-based byte offset where parsing failed, or `-1` if valid.
    pub fn error_offset(self) -> i64 {
        if self.valid != 0 { return -1 }
        self.err_off
    }

    /// Returns root JSON value kind (`0=null, 1=bool, 2=int, 3=float, 4=str, 5=array, 6=object`, or `-1`).
    pub fn root_kind(self) -> i64 {
        if self.valid == 0 { return -1 }
        if self.tape.len() == 0 {
            if self.root_kind_v >= 0 { return self.root_kind_v }
            ensure_tape(self)
        }
        if self.tape.len() == 0 { return -1 }
        jt_pub_kind(jt_tag(self.tape[0]))
    }

    /// Returns number of top-level elements (object keys or array items), or `0`.
    pub fn len(self) -> i64 {
        if self.valid == 0 { return 0 }
        if self.tape.len() == 0 { return self.root_len_v }
        let w = self.tape[0]
        let tag = jt_tag(w)
        if tag == T_ARRAY || tag == T_OBJECT { return jt_cont_len(w) }
        0
    }

    /// Returns total number of parsed tape nodes.
    pub fn count_nodes(self) -> i64 {
        if self.valid == 0 { return 0 }
        ensure_tape(self)
        self.tape.len()
    }

    /// Returns `true` if top-level object contains `key`.
    pub fn has_key(self, key: str) -> bool {
        if self.valid == 0 { return false }
        ensure_tape(self)
        if self.tape.len() == 0 { return false }
        obj_find_val_seg(self, 0, key, 0, str.len(key)) >= 0
    }

    /// Returns integer value for top-level object key `key` (or `0`).
    pub fn get_i64(self, key: str) -> i64 {
        if self.valid == 0 { return 0 }
        ensure_tape(self)
        if self.tape.len() == 0 { return 0 }
        let idx = obj_find_val_seg(self, 0, key, 0, str.len(key))
        node_i64_val(self, idx)
    }

    /// Returns floating-point value for top-level object key `key` (or `0.0`).
    pub fn get_f64(self, key: str) -> f64 {
        if self.valid == 0 { return 0.0 }
        ensure_tape(self)
        if self.tape.len() == 0 { return 0.0 }
        let idx = obj_find_val_seg(self, 0, key, 0, str.len(key))
        node_f64_val(self, idx)
    }

    /// Returns boolean value for top-level object key `key`.
    pub fn get_bool(self, key: str) -> bool {
        if self.valid == 0 { return false }
        ensure_tape(self)
        if self.tape.len() == 0 { return false }
        let idx = obj_find_val_seg(self, 0, key, 0, str.len(key))
        node_bool_val(self, idx)
    }

    /// Returns unescaped string value for top-level object key `key` (or `""`).
    pub fn get_str(self, key: str) -> str {
        if self.valid == 0 { return str.slice("", 0, 0) }
        ensure_tape(self)
        if self.tape.len() == 0 { return str.slice("", 0, 0) }
        let idx = obj_find_val_seg(self, 0, key, 0, str.len(key))
        if idx < 0 { return str.slice("", 0, 0) }
        node_str_val(self, idx)
    }

    /// Returns all top-level object keys in document order (or empty `StrVec`).
    pub fn keys(self) -> StrVec {
        collect_obj_keys(self, 0)
    }

    /// Returns `true` if dot/index path (e.g. `"users.0.name"`) exists.
    pub fn has_path(self, path: str) -> bool {
        resolve_path_idx(self, path) >= 0
    }

    /// Resolves dot/index path (e.g. `"user.tags.0"`) as a string, or `""`.
    pub fn get_path(self, path: str) -> str {
        let idx = resolve_path_idx(self, path)
        node_path_str(self, idx)
    }

    /// Resolves dot/index path as an `i64`, or `0`.
    pub fn get_path_i64(self, path: str) -> i64 {
        let idx = resolve_path_idx(self, path)
        node_i64_val(self, idx)
    }

    /// Resolves dot/index path as an `f64`, or `0.0`.
    pub fn get_path_f64(self, path: str) -> f64 {
        let idx = resolve_path_idx(self, path)
        node_f64_val(self, idx)
    }

    /// Resolves dot/index path as a `bool`.
    pub fn get_path_bool(self, path: str) -> bool {
        let idx = resolve_path_idx(self, path)
        node_bool_val(self, idx)
    }

    /// Returns number of children of the object or array at `path` (or `0`).
    pub fn path_len(self, path: str) -> i64 {
        let idx = resolve_path_idx(self, path)
        if idx < 0 { return 0 }
        let w = self.tape[idx]
        let tag = jt_tag(w)
        if tag == T_ARRAY || tag == T_OBJECT { return jt_cont_len(w) }
        0
    }

    /// Returns JSON kind tag at `path` (`0=null..6=object`, or `-1` if missing).
    pub fn path_kind(self, path: str) -> i64 {
        let idx = resolve_path_idx(self, path)
        if idx < 0 { return -1 }
        jt_pub_kind(jt_tag(self.tape[idx]))
    }

    /// Returns all object keys at `path` in document order (or root keys if `path == ""`).
    pub fn path_keys(self, path: str) -> StrVec {
        if str.len(path) == 0 { return collect_obj_keys(self, 0) }
        let idx = resolve_path_idx(self, path)
        collect_obj_keys(self, idx)
    }

    /// Returns integer element at index `idx` of a root JSON array.
    pub fn at_i64(self, idx: i64) -> i64 {
        if self.valid == 0 { return 0 }
        ensure_tape(self)
        if self.tape.len() == 0 { return 0 }
        let n = arr_find_elem(self.tape, 0, idx)
        node_i64_val(self, n)
    }

    /// Returns floating-point element at index `idx` of a root JSON array.
    pub fn at_f64(self, idx: i64) -> f64 {
        if self.valid == 0 { return 0.0 }
        ensure_tape(self)
        if self.tape.len() == 0 { return 0.0 }
        let n = arr_find_elem(self.tape, 0, idx)
        node_f64_val(self, n)
    }

    /// Returns boolean element at index `idx` of a root JSON array.
    pub fn at_bool(self, idx: i64) -> bool {
        if self.valid == 0 { return false }
        ensure_tape(self)
        if self.tape.len() == 0 { return false }
        let n = arr_find_elem(self.tape, 0, idx)
        node_bool_val(self, n)
    }

    /// Returns unescaped string element at index `idx` of a root JSON array.
    pub fn at_str(self, idx: i64) -> str {
        if self.valid == 0 { return str.slice("", 0, 0) }
        ensure_tape(self)
        if self.tape.len() == 0 { return str.slice("", 0, 0) }
        let n = arr_find_elem(self.tape, 0, idx)
        if n < 0 { return str.slice("", 0, 0) }
        node_str_val(self, n)
    }

    /// Returns JSON kind tag at tape node index `idx` (`0=null..6=object`, or `-1`).
    pub fn node_kind(self, idx: i64) -> i64 {
        if self.valid == 0 || idx < 0 { return -1 }
        ensure_tape(self)
        if idx >= self.tape.len() { return -1 }
        jt_pub_kind(jt_tag(self.tape[idx]))
    }

    /// Returns child count of the array or object at tape node index `idx` (or `0`).
    pub fn node_len(self, idx: i64) -> i64 {
        if self.valid == 0 || idx < 0 { return 0 }
        ensure_tape(self)
        if idx >= self.tape.len() { return 0 }
        let w = self.tape[idx]
        let tag = jt_tag(w)
        if tag == T_ARRAY || tag == T_OBJECT { return jt_cont_len(w) }
        0
    }

    /// Returns exclusive end tape index of the container at `idx` (or `idx + 1` for scalars).
    pub fn node_end(self, idx: i64) -> i64 {
        if self.valid == 0 || idx < 0 { return 0 }
        ensure_tape(self)
        if idx >= self.tape.len() { return 0 }
        jt_next_of(self.tape, idx)
    }

    /// Returns next sibling tape index after node `idx` in O(1).
    pub fn node_next(self, idx: i64) -> i64 {
        self.node_end(idx)
    }

    /// Returns integer value at tape node index `idx` (or `0`).
    pub fn node_i64(self, idx: i64) -> i64 {
        if self.valid == 0 || idx < 0 { return 0 }
        ensure_tape(self)
        if idx >= self.tape.len() { return 0 }
        node_i64_val(self, idx)
    }

    /// Returns floating-point value at tape node index `idx` (or `0.0`).
    pub fn node_f64(self, idx: i64) -> f64 {
        if self.valid == 0 || idx < 0 { return 0.0 }
        ensure_tape(self)
        if idx >= self.tape.len() { return 0.0 }
        node_f64_val(self, idx)
    }

    /// Returns boolean value at tape node index `idx`.
    pub fn node_bool(self, idx: i64) -> bool {
        if self.valid == 0 || idx < 0 { return false }
        ensure_tape(self)
        if idx >= self.tape.len() { return false }
        node_bool_val(self, idx)
    }

    /// Returns unescaped string value at tape node index `idx` (or `""`).
    pub fn node_str(self, idx: i64) -> str {
        if self.valid == 0 || idx < 0 { return str.slice("", 0, 0) }
        ensure_tape(self)
        if idx >= self.tape.len() { return str.slice("", 0, 0) }
        node_str_val(self, idx)
    }

    /// Returns UTF-8 byte length of the JSON string at tape node index `idx` without allocating (or `0`).
    pub fn node_str_len(self, idx: i64) -> i64 {
        if self.valid == 0 || idx < 0 { return 0 }
        ensure_tape(self)
        if idx >= self.tape.len() { return 0 }
        let w = self.tape[idx]
        let tag = jt_tag(w)
        if tag == T_STR || tag == T_STR_SLAB { return jt_str_len(w) }
        0
    }

    /// Finds value tape index for `key` inside object at `obj_idx` (or `-1`).
    pub fn obj_find(self, obj_idx: i64, key: str) -> i64 {
        if self.valid == 0 || obj_idx < 0 { return -1 }
        ensure_tape(self)
        if obj_idx >= self.tape.len() { return -1 }
        obj_find_val_seg(self, obj_idx, key, 0, str.len(key))
    }

    /// Returns integer value for `key` inside object at `obj_idx` (or `0`).
    pub fn obj_get_i64(self, obj_idx: i64, key: str) -> i64 {
        let idx = self.obj_find(obj_idx, key)
        if idx < 0 { return 0 }
        node_i64_val(self, idx)
    }

    /// Returns floating-point value for `key` inside object at `obj_idx` (or `0.0`).
    pub fn obj_get_f64(self, obj_idx: i64, key: str) -> f64 {
        let idx = self.obj_find(obj_idx, key)
        if idx < 0 { return 0.0 }
        node_f64_val(self, idx)
    }

    /// Returns boolean value for `key` inside object at `obj_idx`.
    pub fn obj_get_bool(self, obj_idx: i64, key: str) -> bool {
        let idx = self.obj_find(obj_idx, key)
        if idx < 0 { return false }
        node_bool_val(self, idx)
    }

    /// Returns unescaped string value for `key` inside object at `obj_idx` (or `""`).
    pub fn obj_get_str(self, obj_idx: i64, key: str) -> str {
        let idx = self.obj_find(obj_idx, key)
        if idx < 0 { return str.slice("", 0, 0) }
        node_str_val(self, idx)
    }

    /// Serializes this parsed document back into compact RFC 8259 JSON.
    pub fn to_json(self) -> str {
        serialize_tape(self, 0)
    }

    /// Serializes this parsed document into pretty-printed RFC 8259 JSON with `indent` spaces per level.
    pub fn to_pretty(self, indent: i64) -> str {
        let ind = if indent < 0 { 0 } else { indent }
        serialize_tape(self, ind)
    }
}

// ---------------------------------------------------------------------------
// Public `PureJsonBuilder` Struct & Implementation (Zero `__rt.jb_*`)
// ---------------------------------------------------------------------------

/// Streaming RFC 8259 JSON serializer with SIMD chunked escaping (RAII-freed at scope exit).
pub struct PureJsonBuilder {
    sb: StringBuilder,
    stack: Bytes,
    expect_val: i64,
}

fn jb_before_val(mut jb: PureJsonBuilder) {
    if jb.expect_val != 0 {
        jb.expect_val = 0
        return
    }
    var stk = jb.stack
    let d = stk.len()
    if d > 0 {
        if stk[d - 1] != 0 {
            var sb = jb.sb
            sb.push_byte(44)
        }
        stk[d - 1] = 1
    }
}

impl PureJsonBuilder {
    /// Creates a new empty `PureJsonBuilder`.
    pub fn new() -> PureJsonBuilder {
        PureJsonBuilder.with_capacity(128)
    }

    /// Creates a `PureJsonBuilder` pre-allocated with `cap` bytes.
    pub fn with_capacity(cap: i64) -> PureJsonBuilder {
        let c = if cap > 16 { cap } else { 64 }
        PureJsonBuilder {
            sb: StringBuilder.with_capacity(c),
            stack: Bytes.with_capacity(16),
            expect_val: 0,
        }
    }

    pub fn __drop(mut self) {
        __rt.sb_free(self.sb)
        __rt.bytes_free(self.stack)
    }

    /// Opens a JSON object `{`.
    pub fn begin_obj(mut self) {
        jb_before_val(mut self)
        var sb = self.sb
        sb.push_byte(123)
        var stk = self.stack
        stk.push(0)
    }

    /// Closes the current JSON object `}`.
    pub fn end_obj(mut self) {
        var sb = self.sb
        sb.push_byte(125)
        var stk = self.stack
        if stk.len() > 0 { stk.truncate(stk.len() - 1) }
        self.expect_val = 0
    }

    /// Opens a JSON array `[`.
    pub fn begin_arr(mut self) {
        jb_before_val(mut self)
        var sb = self.sb
        sb.push_byte(91)
        var stk = self.stack
        stk.push(0)
    }

    /// Closes the current JSON array `]`.
    pub fn end_arr(mut self) {
        var sb = self.sb
        sb.push_byte(93)
        var stk = self.stack
        if stk.len() > 0 { stk.truncate(stk.len() - 1) }
        self.expect_val = 0
    }

    /// Writes an object key `"k":` before a nested value (`begin_obj` / `begin_arr`).
    pub fn key(mut self, k: str) {
        var stk = self.stack
        let d = stk.len()
        var sb = self.sb
        if d > 0 {
            if stk[d - 1] != 0 { sb.push_byte(44) }
            stk[d - 1] = 1
        }
        sb_push_escaped_str(mut sb, k)
        sb.push_byte(58)
        self.expect_val = 1
    }

    /// Writes `"k":"v"` (escaping `k` and `v` per RFC 8259).
    pub fn kv_str(mut self, k: str, v: str) {
        self.key(k)
        self.expect_val = 0
        var sb = self.sb
        sb_push_escaped_str(mut sb, v)
    }

    /// Writes `"k":v` for integer `v`.
    pub fn kv_i64(mut self, k: str, v: i64) {
        self.key(k)
        self.expect_val = 0
        var sb = self.sb
        sb.push_i64(v)
    }

    /// Writes `"k":v` for floating-point `v` (emits `null` for NaN/Infinity).
    pub fn kv_f64(mut self, k: str, v: f64) {
        self.key(k)
        self.expect_val = 0
        var sb = self.sb
        json.write_f64(mut sb, v)
    }

    /// Writes `"k":true|false`.
    pub fn kv_bool(mut self, k: str, v: bool) {
        self.key(k)
        self.expect_val = 0
        var sb = self.sb
        if v { sb.push_str("true") } else { sb.push_str("false") }
    }

    /// Writes `"k":null`.
    pub fn kv_null(mut self, k: str) {
        self.key(k)
        self.expect_val = 0
        var sb = self.sb
        sb.push_str("null")
    }

    /// Writes `"k":<raw_json>` verbatim without escaping (`null` if empty).
    pub fn kv_raw(mut self, k: str, raw_json: str) {
        self.key(k)
        self.expect_val = 0
        var sb = self.sb
        if str.len(raw_json) > 0 { sb.push_str(raw_json) } else { sb.push_str("null") }
    }

    /// Appends an escaped string value to the current JSON array.
    pub fn push_str(mut self, v: str) {
        jb_before_val(mut self)
        var sb = self.sb
        sb_push_escaped_str(mut sb, v)
    }

    /// Appends an integer value to the current JSON array.
    pub fn push_i64(mut self, v: i64) {
        jb_before_val(mut self)
        var sb = self.sb
        sb.push_i64(v)
    }

    /// Appends a floating-point value to the current JSON array (emits `null` for NaN/Infinity).
    pub fn push_f64(mut self, v: f64) {
        jb_before_val(mut self)
        var sb = self.sb
        json.write_f64(mut sb, v)
    }

    /// Appends a boolean value to the current JSON array.
    pub fn push_bool(mut self, v: bool) {
        jb_before_val(mut self)
        var sb = self.sb
        if v { sb.push_str("true") } else { sb.push_str("false") }
    }

    /// Appends `null` to the current JSON array.
    pub fn push_null(mut self) {
        jb_before_val(mut self)
        var sb = self.sb
        sb.push_str("null")
    }

    /// Appends `<raw_json>` verbatim to the current JSON array (`null` if empty).
    pub fn push_raw(mut self, raw_json: str) {
        jb_before_val(mut self)
        var sb = self.sb
        if str.len(raw_json) > 0 { sb.push_str(raw_json) } else { sb.push_str("null") }
    }

    /// Returns the compact serialized JSON string.
    pub fn finish(self) -> str {
        self.sb.finish()
    }

    /// Returns the serialized JSON formatted with `indent` spaces per nesting level.
    pub fn pretty(self, indent: i64) -> str {
        let raw = self.sb.finish()
        let doc = PureJsonDoc.parse(raw)
        if !doc.is_valid() { return raw }
        doc.to_pretty(indent)
    }
}

// ---------------------------------------------------------------------------
// Top-Level Convenience Functions
// ---------------------------------------------------------------------------

/// Parses `s` into a flat-tape `PureJsonDoc` (RAII-freed on scope exit).
pub fn parse(s: str) -> PureJsonDoc {
    PureJsonDoc.parse(s)
}

/// Validates strict RFC 8259 JSON syntax.
pub fn validate(s: str) -> bool {
    let doc = PureJsonDoc.parse(s)
    doc.is_valid()
}

/// Minifies JSON `s` by stripping insignificant whitespace outside strings.
pub fn minify(s: str) -> str {
    let slen = str.len(s)
    if slen == 0 { return str.slice("", 0, 0) }
    var sb = StringBuilder.with_capacity(slen)
    var i: i64 = 0
    var in_str = false
    var esc = false
    var run_start: i64 = 0
    while i < slen {
        let c = s[i]
        if in_str {
            if esc {
                esc = false
            } else if c == 92 {
                esc = true
            } else if c == 34 {
                in_str = false
            }
            i += 1
        } else if c == 32 || c == 9 || c == 10 || c == 13 {
            if i > run_start {
                sb.push_slice(s, run_start, i)
            }
            i += 1
            while i < slen && (s[i] == 32 || s[i] == 9 || s[i] == 10 || s[i] == 13) {
                i += 1
            }
            run_start = i
        } else {
            if c == 34 { in_str = true }
            i += 1
        }
    }
    if slen > run_start {
        sb.push_slice(s, run_start, slen)
    }
    sb.finish()
}

/// Parses JSON `s` and returns pretty-printed RFC 8259 JSON with `indent` spaces per level (or `""` if invalid).
pub fn pretty(s: str, indent: i64) -> str {
    let doc = PureJsonDoc.parse(s)
    doc.to_pretty(indent)
}

/// Serializes a `Vec[i64]` directly into compact JSON `[a,b,c]`.
pub fn stringify_i64_vec(v: Vec[i64]) -> str {
    let n = v.len()
    var sb = StringBuilder.with_capacity(n * 8 + 4)
    sb.push_byte(91)
    var i: i64 = 0
    while i < n {
        if i > 0 { sb.push_byte(44) }
        sb.push_i64(v[i])
        i += 1
    }
    sb.push_byte(93)
    sb.finish()
}

/// Creates a new RFC 8259 streaming `PureJsonBuilder` (RAII-freed on scope exit).
pub fn builder() -> PureJsonBuilder {
    PureJsonBuilder.new()
}
