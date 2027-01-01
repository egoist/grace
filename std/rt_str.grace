//! Native strings, number formatting, parsing, StringBuilder and StrVec.
//! Strings are NUL-terminated UTF-8. Buffer, builder and vector headers
//! each hold three 64-bit words for the data pointer, length and capacity.

use std.rt_alloc.*
use std.rt_common.*

// ===========================================================================
// 1. Constants & Low-Level Bit/Memory Helpers
// ===========================================================================

const RT_SIGN_BIT: i64        = 0x8000000000000000
const RT_ABS_F64_MASK: i64    = 0x7FFFFFFFFFFFFFFF
const RT_F64_POS_INF: i64     = 0x7FF0000000000000
const RT_F64_NEG_INF: i64     = 0xFFF0000000000000
const RT_F64_POS_NAN: i64     = 0x7FF8000000000000

@inline
fn rt_is_ascii_ws(c: i64) -> bool {
    c == 32 || c == 9 || c == 10 || c == 13
}

@inline
fn rt_is_ascii_space_ext(c: i64) -> bool {
    c == 32 || (c >= 9 && c <= 13)
}

@inline
fn rt_ascii_lower_byte(c: i64) -> i64 {
    if c >= 65 && c <= 90 { c + 32 } else { c }
}

@inline
fn rt_str_dup_empty() -> i64 {
    let out = grace_alloc(1)
    __mem.store_u8(out, 0)
    out
}

fn rt_str_dup_n(src: i64, n: i64) -> i64 {
    if n <= 0 || src == 0 { return rt_str_dup_empty() }
    let out = grace_alloc(n + 1)
    __mem.memcpy(out, src, n)
    __mem.store_u8(out + n, 0)
    if n > 32 { rt_str_cache_put_checked(out, n) }
    out
}

fn rt_str_dup_n_clean(src: i64, n: i64) -> i64 {
    if n <= 0 || src == 0 { return rt_str_dup_empty() }
    let out = grace_alloc(n + 1)
    __mem.memcpy(out, src, n)
    __mem.store_u8(out + n, 0)
    if n > 32 { rt_str_cache_put(out, n) }
    out
}

/// Fast lexicographical unsigned byte comparison of two NUL-terminated C strings.
/// Returns `-1`, `0`, or `1`.
fn rt_cstr_cmp(a0: i64, b0: i64) -> i64 {
    if a0 == b0 { return 0 }
    if a0 == 0 {
        return if __mem.load_u8(b0) == 0 { 0 } else { -1 }
    }
    if b0 == 0 {
        return if __mem.load_u8(a0) == 0 { 0 } else { 1 }
    }
    var i: i64 = 0
    while i < 16 {
        let ca = __mem.load_u8(a0 + i)
        let cb = __mem.load_u8(b0 + i)
        if ca != cb {
            return if ca < cb { -1 } else { 1 }
        }
        if ca == 0 { return 0 }
        i += 1
    }
    let la = rt_cstr_len(a0 + 16)
    let lb = rt_cstr_len(b0 + 16)
    let minl = if la < lb { la } else { lb }
    if minl > 0 {
        let c = rt_memcmp(a0 + 16, b0 + 16, minl)
        if c != 0 {
            return if c < 0 { -1 } else { 1 }
        }
    }
    if la < lb { return -1 }
    if la > lb { return 1 }
    0
}

/// Fast substring search in byte slice `hay[0..hlen)` for `needle[0..nlen)`.
/// Uses `rt_memchr` + first/last byte prefilter + `rt_memcmp`.
fn rt_memmem(hay: i64, hlen: i64, needle: i64, nlen: i64) -> i64 {
    if nlen <= 0 { return 0 }
    if nlen > hlen { return -1 }
    let first = __mem.load_u8(needle)
    if nlen == 1 {
        let p = rt_memchr(hay, first, hlen)
        if p == 0 { return -1 }
        return p - hay
    }
    let last = __mem.load_u8(needle + nlen - 1)
    let limit = hlen - nlen + 1
    var pos: i64 = 0
    while pos < limit {
        let p = rt_memchr(hay + pos, first, limit - pos)
        if p == 0 { return -1 }
        let idx = p - hay
        if __mem.load_u8(hay + idx + nlen - 1) == last {
            if nlen == 2 || rt_memcmp(hay + idx + 1, needle + 1, nlen - 2) == 0 {
                return idx
            }
        }
        pos = idx + 1
    }
    -1
}

// ===========================================================================
// 2. Fast Pure-Grace Integer & IEEE-754 Float Formatting (Zero `snprintf`)
// ===========================================================================

fn rt_pow10_i64(k: i64) -> i64 {
    if k <= 0 { return 1 }
    if k == 1 { return 10 }
    if k == 2 { return 100 }
    if k == 3 { return 1000 }
    if k == 4 { return 10000 }
    if k == 5 { return 100000 }
    if k == 6 { return 1000000 }
    if k == 7 { return 10000000 }
    if k == 8 { return 100000000 }
    if k == 9 { return 1000000000 }
    if k == 10 { return 10000000000 }
    if k == 11 { return 100000000000 }
    if k == 12 { return 1000000000000 }
    if k == 13 { return 10000000000000 }
    if k == 14 { return 100000000000000 }
    if k == 15 { return 1000000000000000 }
    if k == 16 { return 10000000000000000 }
    if k == 17 { return 100000000000000000 }
    1000000000000000000
}

@inline
fn rt_digits2_u16(r: i64) -> i64 {
    // Exact 2-digit ASCII pair packed as little-endian u16 (`d10` at +0, `d1` at +1).
    // Uses exact multiply-shift division by 10 valid for all 0 <= r <= 99.
    let d10 = (r * 205) >> 11
    let d1 = r - d10 * 10
    (48 + d10) | ((48 + d1) << 8)
}

/// Fast 2-digit-pair integer formatter writing directly into `dst_ptr` (caller
/// must provide at least 24 bytes). Returns exact number of bytes written (no NUL).
pub fn rt_fmt_i64_buf(v: i64, dst_ptr: i64) -> i64 {
    if v == 0 {
        __mem.store_u8(dst_ptr, 48)
        return 1
    }
    // Special-case INT64_MIN (-9223372036854775808) so `u = -v` never overflows signed i64.
    if v == RT_SIGN_BIT {
        __mem.store_u16(dst_ptr + 0, 45 | (57 << 8))   // "-9"
        __mem.store_u16(dst_ptr + 2, 50 | (50 << 8))   // "22"
        __mem.store_u16(dst_ptr + 4, 51 | (51 << 8))   // "33"
        __mem.store_u16(dst_ptr + 6, 55 | (50 << 8))   // "72"
        __mem.store_u16(dst_ptr + 8, 48 | (51 << 8))   // "03"
        __mem.store_u16(dst_ptr + 10, 54 | (56 << 8))  // "68"
        __mem.store_u16(dst_ptr + 12, 53 | (52 << 8))  // "54"
        __mem.store_u16(dst_ptr + 14, 55 | (55 << 8))  // "77"
        __mem.store_u16(dst_ptr + 16, 53 | (56 << 8))  // "58"
        __mem.store_u16(dst_ptr + 18, 48 | (56 << 8))  // "08"
        return 20
    }
    var pos: i64 = 0
    var u: i64 = v
    if u < 0 {
        __mem.store_u8(dst_ptr, 45)
        pos = 1
        u = 0 - u
    }
    // Exact base-10 digit count via hardware `clz` + 1 power-of-10 comparison.
    let bits = 64 - __cpu.clz(u)
    let t = (bits * 1233) >> 12
    var nd: i64 = t
    if t < 19 && u >= rt_pow10_i64(t) {
        nd = t + 1
    }
    let total = pos + nd
    var cur = total
    while u >= 100 {
        let q = u / 100
        let r = u - q * 100
        cur -= 2
        __mem.store_u16(dst_ptr + cur, rt_digits2_u16(r))
        u = q
    }
    if u >= 10 {
        cur -= 2
        __mem.store_u16(dst_ptr + cur, rt_digits2_u16(u))
    } else {
        cur -= 1
        __mem.store_u8(dst_ptr + cur, 48 + u)
    }
    total
}

/// Fast unsigned 64-bit integer formatter writing directly into `dst_ptr`
/// (caller must provide at least 24 bytes). Returns exact byte count (no NUL).
pub fn rt_fmt_u64_buf(v: i64, dst_ptr: i64) -> i64 {
    if v >= 0 { return rt_fmt_i64_buf(v, dst_ptr) }
    // v has bit 63 set (9223372036854775808 ..= 18446744073709551615).
    // q = v /u 100 fits strictly positive in signed i64 (92233720368547758..184467440737095516).
    let q = __rt.bits_udiv(v, 100)
    let r = __rt.bits_sub_wrap(v, __rt.bits_mul_wrap(q, 100))
    let n_hi = rt_fmt_i64_buf(q, dst_ptr)
    __mem.store_u16(dst_ptr + n_hi, rt_digits2_u16(r))
    n_hi + 2
}

fn rt_pow10_f64_exact(k: i64) -> f64 {
    // All powers 10^0 .. 10^22 are exact in IEEE-754 f64 (5^22 < 2^53).
    if k <= 0 { return 1.0 }
    if k == 1 { return 10.0 }
    if k == 2 { return 100.0 }
    if k == 3 { return 1000.0 }
    if k == 4 { return 10000.0 }
    if k == 5 { return 100000.0 }
    if k == 6 { return 1000000.0 }
    if k == 7 { return 10000000.0 }
    if k == 8 { return 100000000.0 }
    if k == 9 { return 1000000000.0 }
    if k == 10 { return 10000000000.0 }
    if k == 11 { return 100000000000.0 }
    if k == 12 { return 1000000000000.0 }
    if k == 13 { return 10000000000000.0 }
    if k == 14 { return 100000000000000.0 }
    if k == 15 { return 1000000000000000.0 }
    if k == 16 { return 10000000000000000.0 }
    if k == 17 { return 100000000000000000.0 }
    if k == 18 { return 1000000000000000000.0 }
    if k == 19 { return 1.0e19 }
    if k == 20 { return 1.0e20 }
    if k == 21 { return 1.0e21 }
    1.0e22
}

fn rt_write_zero_padded_digits(val0: i64, width: i64, dst_ptr: i64) {
    var val: i64 = val0
    var cur = width
    while cur >= 2 {
        let q = val / 100
        let r = val - q * 100
        cur -= 2
        __mem.store_u16(dst_ptr + cur, rt_digits2_u16(r))
        val = q
    }
    if cur == 1 {
        __mem.store_u8(dst_ptr, 48 + (val % 10))
    }
}

// Decimal limbs for large fixed-point integers and exact midpoint tests.
// For negative scale, return digits of mant * 5^(-scale), with the implied
// decimal point scale places from the end. Each multiplier is < 10^9 so
// its final carry always fits a single base-10^9 limb.
fn rt_binary_digits(mant: i64, scale: i64, dst: i64) -> i64 {
    // At most 309 digits for DBL_MAX and 768 for a subnormal midpoint.
    let limbs = grace_alloc(if scale < 0 { 86 * 4 } else { 35 * 4 })
    __mem.store_u32(limbs, mant % 1000000000)
    var count = 1
    if mant >= 1000000000 {
        __mem.store_u32(limbs + 4, mant / 1000000000)
        count = 2
    }
    let limit = if scale < 0 { 12 } else { 29 }
    var left = if scale < 0 { 0 - scale } else { scale }
    while left > 0 {
        let step = if left > limit { limit } else { left }
        let factor = if scale < 0 { rt_pow10_i64(step) >> step } else { 1 << step }
        var carry = 0
        var i = 0
        while i < count {
            let value = __mem.load_u32(limbs, i * 4) * factor + carry
            carry = value / 1000000000
            __mem.store_u32(limbs, i * 4, value - carry * 1000000000)
            i += 1
        }
        if carry != 0 {
            __mem.store_u32(limbs, count * 4, carry)
            count += 1
        }
        left -= step
    }
    count -= 1
    var n = rt_fmt_i64_buf(__mem.load_u32(limbs, count * 4), dst)
    while count > 0 {
        count -= 1
        rt_write_zero_padded_digits(__mem.load_u32(limbs, count * 4), 9, dst + n)
        n += 9
    }
    grace_free(limbs)
    n
}

// Round the exact fractional part (rem / 2^shift) to p decimal places.
// rem * 5^p is at most 88 bits. The binary shift and discarded low bits
// distinguish exact ties from numbers just above and below the midpoint.
fn rt_fmt_fraction(rem: i64, shift: i64, p: i64, ip: i64) -> i64 {
    let drop = shift - p
    if rem == 0 || drop > 88 { return 0 }
    let factor = rt_pow10_i64(p) >> p
    let lo = rem * factor
    if drop <= 0 { return lo << (0 - drop) }
    let hi = __cpu.mul_u128_hi(rem, factor)
    var frac = 0
    var half = 0
    var rest = 0
    if drop < 64 {
        frac = rt_u64_shr(lo, drop) | (hi << (64 - drop))
        half = (lo >> (drop - 1)) & 1
        rest = lo & ((1 << (drop - 1)) - 1)
    } else if drop == 64 {
        frac = hi
        half = (lo >> 63) & 1
        rest = lo & 0x7FFFFFFFFFFFFFFF
    } else {
        let q = drop - 64
        frac = hi >> q
        half = (hi >> (q - 1)) & 1
        rest = lo | (hi & ((1 << (q - 1)) - 1))
    }
    let odd = if p == 0 { ip & 1 } else { frac & 1 }
    if half != 0 && (rest != 0 || odd != 0) { frac += 1 }
    frac
}

fn rt_fmt_fixed(mant: i64, exp_bits: i64, p: i64, dst: i64) -> i64 {
    let m = if exp_bits == 0 { mant } else { mant | (1 << 52) }
    let e = if exp_bits == 0 { -1074 } else { exp_bits - 1075 }
    var n = 0
    var frac = 0
    if e >= 10 {
        n = rt_binary_digits(m, e, dst)
    } else {
        var ip = 0
        if e >= 0 {
            ip = m << e
        } else {
            let k = 0 - e
            var rem = m
            if k < 53 {
                ip = m >> k
                rem = m & ((1 << k) - 1)
            }
            frac = rt_fmt_fraction(rem, k, p, ip)
            if frac == rt_pow10_i64(p) {
                ip += 1
                frac = 0
            }
        }
        n = rt_fmt_i64_buf(ip, dst)
    }
    if p > 0 {
        __mem.store_u8(dst + n, 46)
        rt_write_zero_padded_digits(frac, p, dst + n + 1)
        n += 1 + p
    }
    n
}

/// Formats IEEE-754 f64 bits. Compact mode requires a 64-byte buffer and
/// fixed mode requires 327 bytes for a sign, 309 digits, decimal point,
/// 15 fractional digits and a caller-supplied NUL terminator.
/// - `prec < 0`: compact `%.15g` format (exact 0..6 decimal fast path + full-range
///   15-significant-digit scientific/fixed formatting).
/// - `prec >= 0`: fixed-point `%.*f` with `prec` (clamped 0..15) fractional digits.
/// Handles `nan`, `inf`, `-inf`, `0`, `-0`, subnormals, and extreme exponents.
/// Returns number of bytes written (no NUL).
pub fn rt_fmt_f64_buf(f64_bits: i64, prec: i64, dst_ptr: i64) -> i64 {
    let sign = rt_u64_shr(f64_bits, 63) & 1
    let exp_bits = rt_u64_shr(f64_bits, 52) & 0x7FF
    let mant = f64_bits & 0x000FFFFFFFFFFFFF

    // NaN / Inf
    if exp_bits == 0x7FF {
        if mant != 0 {
            __mem.store_u8(dst_ptr + 0, 110) // 'n'
            __mem.store_u8(dst_ptr + 1, 97)  // 'a'
            __mem.store_u8(dst_ptr + 2, 110) // 'n'
            return 3
        }
        var p: i64 = 0
        if sign != 0 {
            __mem.store_u8(dst_ptr, 45) // '-'
            p = 1
        }
        __mem.store_u8(dst_ptr + p + 0, 105) // 'i'
        __mem.store_u8(dst_ptr + p + 1, 110) // 'n'
        __mem.store_u8(dst_ptr + p + 2, 102) // 'f'
        return p + 3
    }

    var pos: i64 = 0
    if sign != 0 {
        __mem.store_u8(dst_ptr, 45) // '-'
        pos = 1
    }

    // Zero (+0.0 / -0.0)
    if exp_bits == 0 && mant == 0 {
        __mem.store_u8(dst_ptr + pos, 48)
        pos += 1
        if prec > 0 {
            var p = if prec > 15 { 15 } else { prec }
            __mem.store_u8(dst_ptr + pos, 46)
            pos += 1
            __mem.memset(dst_ptr + pos, 48, p)
            pos += p
        }
        return pos
    }

    if prec >= 0 {
        let p = if prec > 15 { 15 } else { prec }
        return pos + rt_fmt_fixed(mant, exp_bits, p, dst_ptr + pos)
    }

    let ad = __cpu.bits_to_f64(f64_bits & RT_ABS_F64_MASK)
    // Compact `%.15g` fast path: exact integer or 1..6 decimal places in [1e-4, 1e9)
    if ad >= 1.0e-4 && ad < 1.0e9 {
        let scaled = (ad * 1000000.0 + 0.5) as i64
        let back = (scaled as f64) / 1000000.0
        if ad == back {
            let ip = scaled / 1000000
            let fp = scaled - ip * 1000000
            pos += rt_fmt_i64_buf(ip, dst_ptr + pos)
            if fp != 0 {
                __mem.store_u8(dst_ptr + pos, 46)
                pos += 1
                rt_write_zero_padded_digits(fp, 6, dst_ptr + pos)
                var flen: i64 = 6
                while flen > 1 && __mem.load_u8(dst_ptr + pos + flen - 1) == 48 {
                    flen -= 1
                }
                pos += flen
            }
            return pos
        }
    }

    // floor(log10(2^e)) for every binary64 exponent. Retain one extra
    // decimal digit and the binary remainder to round exactly once.
    let m = if exp_bits == 0 { mant } else { mant | (1 << 52) }
    let shift = __cpu.clz(m)
    let bin_exp = if exp_bits == 0 { -1022 - (shift - 11) } else { exp_bits - 1023 }
    var dec_exp = (bin_exp * 78913) >> 18
    let power = 15 - dec_exp
    var mhi = m << shift
    var mlo = 0
    var me = bin_exp - 127
    rt_fp128_scale(mut mhi, mut mlo, mut me, power)
    let drop = -64 - me
    var digits = rt_u64_shr(mhi, drop)

    // A negative decimal power can be represented only approximately by
    // the table. Test whether the original value scales to an integer by
    // cancelling the denominator's factors of 2 and 5.
    var exact = bin_exp - (63 - shift) + power + __cpu.ctz(m) >= 0
    if exact && power < 0 {
        if power < -22 {
            exact = false
        } else {
            var five = 1
            var i = power
            while i < 0 { five *= 5; i += 1 }
            exact = (m % five) == 0
        }
    }
    if exact && ((mhi >> (drop - 1)) & 1) != 0 { digits += 1 }
    var divisor = 10
    if digits >= 10000000000000000 {
        divisor = 100
        dec_exp += 1
    }
    var sig = digits / divisor
    let twice = (digits - sig * divisor) * 2
    if twice > divisor || (twice == divisor && (!exact || (sig & 1) != 0)) {
        sig += 1
    }
    if sig >= 1000000000000000 {
        sig = 100000000000000
        dec_exp += 1
    }
    var ndig: i64 = 15
    while ndig > 1 && (sig % 10) == 0 {
        sig = sig / 10
        ndig -= 1
    }

    // Format 1..15 significant digits in fixed or scientific notation (`%.15g`)
    if dec_exp >= -4 && dec_exp < 15 {
        if dec_exp < 0 {
            __mem.store_u8(dst_ptr + pos, 48)
            __mem.store_u8(dst_ptr + pos + 1, 46)
            pos += 2
            let zeros = (0 - dec_exp) - 1
            if zeros > 0 {
                __mem.memset(dst_ptr + pos, 48, zeros)
                pos += zeros
            }
            pos += rt_fmt_i64_buf(sig, dst_ptr + pos)
            return pos
        }
        if dec_exp >= ndig - 1 {
            pos += rt_fmt_i64_buf(sig, dst_ptr + pos)
            let zeros = dec_exp - ndig + 1
            if zeros > 0 {
                __mem.memset(dst_ptr + pos, 48, zeros)
                pos += zeros
            }
            return pos
        }
        // Decimal point falls strictly inside the `ndig` digits:
        // write all digits starting at `dst_ptr + pos`, then shift fractional part right by 1.
        let int_digs = dec_exp + 1
        let frac_digs = ndig - int_digs
        let wrote = rt_fmt_i64_buf(sig, dst_ptr + pos)
        __mem.memmove(dst_ptr + pos + int_digs + 1, dst_ptr + pos + int_digs, frac_digs)
        __mem.store_u8(dst_ptr + pos + int_digs, 46)
        return pos + wrote + 1
    }

    // Scientific notation: `d[.ddd]e[+-]dd[d]`
    let wrote = rt_fmt_i64_buf(sig, dst_ptr + pos)
    if wrote > 1 {
        __mem.memmove(dst_ptr + pos + 2, dst_ptr + pos + 1, wrote - 1)
        __mem.store_u8(dst_ptr + pos + 1, 46)
        pos += wrote + 1
    } else {
        pos += wrote
    }
    __mem.store_u8(dst_ptr + pos, 101) // 'e'
    pos += 1
    var ae: i64 = dec_exp
    if dec_exp < 0 {
        __mem.store_u8(dst_ptr + pos, 45) // '-'
        ae = 0 - dec_exp
    } else {
        __mem.store_u8(dst_ptr + pos, 43) // '+'
    }
    pos += 1
    if ae < 10 {
        __mem.store_u8(dst_ptr + pos, 48)
        __mem.store_u8(dst_ptr + pos + 1, 48 + ae)
        pos += 2
    } else {
        pos += rt_fmt_i64_buf(ae, dst_ptr + pos)
    }
    pos
}

// ===========================================================================
// 3. Exact 128-Bit Integer Power-of-10 IEEE-754 Float Parser (Zero `strtod`)
// ===========================================================================

fn rt_p10_pos_s_hi(e: i64) -> i64 {
    if e == 1 { return 0xa000000000000000 }
    if e == 2 { return 0xc800000000000000 }
    if e == 3 { return 0xfa00000000000000 }
    if e == 4 { return 0x9c40000000000000 }
    if e == 5 { return 0xc350000000000000 }
    if e == 6 { return 0xf424000000000000 }
    if e == 7 { return 0x9896800000000000 }
    if e == 8 { return 0xbebc200000000000 }
    if e == 9 { return 0xee6b280000000000 }
    if e == 10 { return 0x9502f90000000000 }
    if e == 11 { return 0xba43b74000000000 }
    if e == 12 { return 0xe8d4a51000000000 }
    if e == 13 { return 0x9184e72a00000000 }
    if e == 14 { return 0xb5e620f480000000 }
    0xe35fa931a0000000
}

fn rt_p10_pos_s_be(e: i64) -> i64 {
    if e == 1 { return -124 }
    if e == 2 { return -121 }
    if e == 3 { return -118 }
    if e == 4 { return -114 }
    if e == 5 { return -111 }
    if e == 6 { return -108 }
    if e == 7 { return -104 }
    if e == 8 { return -101 }
    if e == 9 { return -98 }
    if e == 10 { return -94 }
    if e == 11 { return -91 }
    if e == 12 { return -88 }
    if e == 13 { return -84 }
    if e == 14 { return -81 }
    -78
}

fn rt_p10_neg_s_hi(e: i64) -> i64 {
    if e == 1 { return 0xcccccccccccccccc }
    if e == 2 { return 0xa3d70a3d70a3d70a }
    if e == 3 { return 0x83126e978d4fdf3b }
    if e == 4 { return 0xd1b71758e219652b }
    if e == 5 { return 0xa7c5ac471b478423 }
    if e == 6 { return 0x8637bd05af6c69b5 }
    if e == 7 { return 0xd6bf94d5e57a42bc }
    if e == 8 { return 0xabcc77118461cefc }
    if e == 9 { return 0x89705f4136b4a597 }
    if e == 10 { return 0xdbe6fecebdedd5be }
    if e == 11 { return 0xafebff0bcb24aafe }
    if e == 12 { return 0x8cbccc096f5088cb }
    if e == 13 { return 0xe12e13424bb40e13 }
    if e == 14 { return 0xb424dc35095cd80f }
    0x901d7cf73ab0acd9
}

fn rt_p10_neg_s_lo(e: i64) -> i64 {
    if e == 1 { return 0xcccccccccccccccd }
    if e == 2 { return 0x3d70a3d70a3d70a4 }
    if e == 3 { return 0x645a1cac083126e9 }
    if e == 4 { return 0xd3c36113404ea4a9 }
    if e == 5 { return 0x0fcf80dc33721d54 }
    if e == 6 { return 0xa63f9a49c2c1b110 }
    if e == 7 { return 0x3d32907604691b4d }
    if e == 8 { return 0xfdc20d2b36ba7c3d }
    if e == 9 { return 0x31680a88f8953031 }
    if e == 10 { return 0xb573440e5a884d1b }
    if e == 11 { return 0xf78f69a51539d749 }
    if e == 12 { return 0xf93f87b7442e45d4 }
    if e == 13 { return 0x2865a5f206b06fba }
    if e == 14 { return 0x538484c19ef38c94 }
    0x0f9d37014bf60a10
}

fn rt_p10_neg_s_be(e: i64) -> i64 {
    if e == 1 { return -131 }
    if e == 2 { return -134 }
    if e == 3 { return -137 }
    if e == 4 { return -141 }
    if e == 5 { return -144 }
    if e == 6 { return -147 }
    if e == 7 { return -151 }
    if e == 8 { return -154 }
    if e == 9 { return -157 }
    if e == 10 { return -161 }
    if e == 11 { return -164 }
    if e == 12 { return -167 }
    if e == 13 { return -171 }
    if e == 14 { return -174 }
    -177
}

fn rt_p10_pos_b_hi(idx: i64) -> i64 {
    if idx == 0 { return 0x8e1bc9bf04000000 }
    if idx == 1 { return 0x9dc5ada82b70b59d }
    if idx == 2 { return 0xc2781f49ffcfa6d5 }
    if idx == 3 { return 0x93ba47c980e98cdf }
    0xaa7eebfb9df9de8d
}

fn rt_p10_pos_b_lo(idx: i64) -> i64 {
    if idx == 0 { return 0x0000000000000000 }
    if idx == 1 { return 0xf020000000000000 }
    if idx == 2 { return 0x3cbf6b71c76b25fb }
    if idx == 3 { return 0xc66f336c36b10137 }
    0xddbb901b98feeab8
}

fn rt_p10_pos_b_be(idx: i64) -> i64 {
    if idx == 0 { return -74 }
    if idx == 1 { return -21 }
    if idx == 2 { return 85 }
    if idx == 3 { return 298 }
    723
}

fn rt_p10_neg_b_hi(idx: i64) -> i64 {
    if idx == 0 { return 0xe69594bec44de15b }
    if idx == 1 { return 0xcfb11ead453994ba }
    if idx == 2 { return 0xa87fea27a539e9a5 }
    if idx == 3 { return 0xddd0467c64bce4a0 }
    0xc0314325637a1939
}

fn rt_p10_neg_b_lo(idx: i64) -> i64 {
    if idx == 0 { return 0x4c2ebe687989a9b4 }
    if idx == 1 { return 0x67de18eda5814af2 }
    if idx == 2 { return 0x3f2398d747b36224 }
    if idx == 3 { return 0xac7cb3f6d05ddbdf }
    0xfa911155fefb5309
}

fn rt_p10_neg_b_be(idx: i64) -> i64 {
    if idx == 0 { return -181 }
    if idx == 1 { return -234 }
    if idx == 2 { return -340 }
    if idx == 3 { return -553 }
    -978
}

/// Multiplies normalized 128-bit unsigned fixed-point `(mhi, mlo, me)` by `(bhi, blo, be)`
/// using hardware `__cpu.mul_u128_hi` and re-normalizes bit 63 of `mhi`.
fn rt_fp128_mul(mut mhi: i64, mut mlo: i64, mut me: i64, bhi: i64, blo: i64, be: i64) {
    let ahi = mhi
    let alo = mlo
    let p_hh_hi = __cpu.mul_u128_hi(ahi, bhi)
    let p_hh_lo = ahi * bhi
    let p_hl_hi = __cpu.mul_u128_hi(ahi, blo)
    let p_hl_lo = ahi * blo
    let p_lh_hi = __cpu.mul_u128_hi(alo, bhi)
    let p_lh_lo = alo * bhi

    let mid_lo = p_hl_lo + p_lh_lo
    let c0: i64 = if rt_u64_lt(mid_lo, p_hl_lo) { 1 } else { 0 }
    let mid = mid_lo + __cpu.mul_u128_hi(alo, blo)
    let c_mid: i64 = if rt_u64_lt(mid, mid_lo) { 1 } else { 0 }

    let s1 = p_hh_lo + p_hl_hi
    let c1: i64 = if rt_u64_lt(s1, p_hh_lo) { 1 } else { 0 }

    let s2 = s1 + p_lh_hi
    let c2: i64 = if rt_u64_lt(s2, s1) { 1 } else { 0 }

    let s3 = s2 + c0 + c_mid
    let c3: i64 = if rt_u64_lt(s3, s2) { 1 } else { 0 }

    var rhi = p_hh_hi + c1 + c2 + c3
    var rlo = s3
    var re = me + be + 128
    if (rhi & RT_SIGN_BIT) == 0 {
        rhi = (rhi << 1) | rt_u64_shr(rlo, 63)
        rlo = (rlo << 1) | rt_u64_shr(mid, 63)
        re -= 1
    }
    mhi = rhi
    mlo = rlo
    me = re
}

// Shared normalized integer power-of-ten scaling for parsing and printing.
fn rt_fp128_scale(mut mhi: i64, mut mlo: i64, mut me: i64, te: i64) {
    if te > 0 {
        let rem = te & 15
        if rem > 0 {
            rt_fp128_mul(mut mhi, mut mlo, mut me, rt_p10_pos_s_hi(rem), 0, rt_p10_pos_s_be(rem))
        }
        var q = te >> 4
        var idx: i64 = 0
        while q > 0 {
            if (q & 1) != 0 {
                rt_fp128_mul(mut mhi, mut mlo, mut me, rt_p10_pos_b_hi(idx), rt_p10_pos_b_lo(idx), rt_p10_pos_b_be(idx))
            }
            q = q >> 1
            idx += 1
        }
    } else if te < 0 {
        let ae = 0 - te
        let rem = ae & 15
        if rem > 0 {
            rt_fp128_mul(mut mhi, mut mlo, mut me, rt_p10_neg_s_hi(rem), rt_p10_neg_s_lo(rem), rt_p10_neg_s_be(rem))
        }
        var q = ae >> 4
        var idx: i64 = 0
        while q > 0 {
            if (q & 1) != 0 {
                rt_fp128_mul(mut mhi, mut mlo, mut me, rt_p10_neg_b_hi(idx), rt_p10_neg_b_lo(idx), rt_p10_neg_b_be(idx))
            }
            q = q >> 1
            idx += 1
        }
    }
}

/// Converts decimal `(mant * 10^te)` with sign `neg` to exact IEEE-754 f64 bits.
fn rt_mant_pow10_to_f64_bits(mant: i64, te: i64, neg: i64) -> i64 {
    let sbit: i64 = if neg != 0 { RT_SIGN_BIT } else { 0 }
    if mant == 0 { return sbit }
    if te > 310 { return RT_F64_POS_INF | sbit }
    if te < -350 { return sbit }

    // Clinger's 0.5-ULP exact fast path when both mantissa and 10^|te| are exact in f64.
    if mant <= 9007199254740991 && te >= -22 && te <= 22 {
        var d: f64 = mant as f64
        if te > 0 {
            d = d * rt_pow10_f64_exact(te)
        } else if te < 0 {
            d = d / rt_pow10_f64_exact(0 - te)
        }
        return __cpu.f64_to_bits(d) | sbit
    }

    // Preserve exact halfway cases when the denominator's factor of 5
    // cancels. Converting the remaining integer rounds once, and the
    // following binary scale does not introduce another rounding.
    if te < 0 && te >= -25 && mant % 5 == 0 {
        var q = mant
        var e = te
        while e < 0 && q % 5 == 0 { q = q / 5; e += 1 }
        if e == 0 {
            let scaled = (q as f64) / ((1 << (0 - te)) as f64)
            return __cpu.f64_to_bits(scaled) | sbit
        }
    }

    // Normalized 128-bit integer power-of-ten scaling.
    let lz = __cpu.clz(mant)
    var mhi: i64 = mant << lz
    var mlo: i64 = 0
    var me: i64 = (0 - lz) - 64

    rt_fp128_scale(mut mhi, mut mlo, mut me, te)

    var bexp: i64 = me + 1150
    if bexp >= 2047 {
        return RT_F64_POS_INF | sbit
    }
    if bexp > 0 {
        var sig = rt_u64_shr(mhi, 11)
        let half = rt_u64_shr(mhi, 10) & 1
        let sticky: i64 = if (mhi & 0x3FF) != 0 || mlo != 0 { 1 } else { 0 }
        if half != 0 && (sticky != 0 || (sig & 1) != 0) {
            sig += 1
            if sig >= (1 << 53) {
                sig = sig >> 1
                bexp += 1
                if bexp >= 2047 {
                    return RT_F64_POS_INF | sbit
                }
            }
        }
        return sbit | (bexp << 52) | (sig & 0x000FFFFFFFFFFFFF)
    }

    // Subnormal IEEE-754 rounding
    let sh = 12 - bexp
    if sh > 64 { return sbit }
    var sig: i64 = 0
    var half: i64 = 0
    var sticky: i64 = 0
    if sh == 64 {
        sig = 0
        half = rt_u64_shr(mhi, 63) & 1
        sticky = if (mhi & 0x7FFFFFFFFFFFFFFF) != 0 || mlo != 0 { 1 } else { 0 }
    } else {
        sig = rt_u64_shr(mhi, sh)
        half = rt_u64_shr(mhi, sh - 1) & 1
        let low_mask = (1 << (sh - 1)) - 1
        sticky = if (mhi & low_mask) != 0 || mlo != 0 { 1 } else { 0 }
    }
    if half != 0 && (sticky != 0 || (sig & 1) != 0) {
        sig += 1
    }
    if sig >= (1 << 52) {
        return sbit | (1 << 52)
    }
    sbit | sig
}

// Only needed when the first 18 significant digits and their successor
// round to different binary64 numbers. Compare the full input against the
// exact decimal midpoint without allocating proportional to input length.
fn rt_resolve_midpoint(ptr: i64, end: i64, power: i64, lower: i64) -> i64 {
    let exp = lower >> 52
    let mant = lower & 0x000FFFFFFFFFFFFF
    let odd = if exp == 0 { mant * 2 + 1 } else { (mant | (1 << 52)) * 2 + 1 }
    let scale = if exp == 0 { -1075 } else { exp - 1076 }
    let digits = grace_alloc(768)
    let size = rt_binary_digits(odd, scale, digits)
    let magnitude = if scale < 0 { size + scale } else { size }
    var cmp = (18 + power) - magnitude
    if cmp == 0 {
        var i = ptr
        var j = 0
        while i < end {
            let c = __mem.load_u8(i)
            i += 1
            if c == 46 || (j == 0 && c == 48) { continue }
            let d = if j < size { __mem.load_u8(digits + j) } else { 48 }
            cmp = c - d
            if cmp != 0 { break }
            j += 1
        }
        while cmp == 0 && j < size {
            cmp = 48 - __mem.load_u8(digits + j)
            j += 1
        }
    }
    grace_free(digits)
    if cmp > 0 || (cmp == 0 && (lower & 1) != 0) { return lower + 1 }
    lower
}

/// Pure-Grace IEEE-754 float parser (zero `strtod`).
/// Parses decimal float from `ptr[0..len)`, supporting leading whitespace, sign,
/// integer & fractional digits, `e`/`E` scientific exponents, `inf`/`infinity`, and `nan`.
/// Sets `ok_ptr = 1` on success (`0` on failure) and returns IEEE-754 `f64` bit pattern.
pub fn rt_parse_f64(ptr: i64, len: i64, mut ok_ptr: i64) -> i64 {
    ok_ptr = 0
    if ptr == 0 || len <= 0 { return 0 }
    var i: i64 = 0
    while i < len && rt_is_ascii_space_ext(__mem.load_u8(ptr + i)) {
        i += 1
    }
    if i >= len { return 0 }

    var neg: i64 = 0
    let c0 = __mem.load_u8(ptr + i)
    if c0 == 45 {
        neg = 1
        i += 1
    } else if c0 == 43 {
        i += 1
    }
    if i >= len { return 0 }

    // Check case-insensitive `inf` / `infinity` / `nan`
    let f0 = rt_ascii_lower_byte(__mem.load_u8(ptr + i))
    if f0 == 105 && i + 2 < len {
        let f1 = rt_ascii_lower_byte(__mem.load_u8(ptr + i + 1))
        let f2 = rt_ascii_lower_byte(__mem.load_u8(ptr + i + 2))
        if f1 == 110 && f2 == 102 {
            var j = i + 3
            if j + 5 <= len &&
                rt_ascii_lower_byte(__mem.load_u8(ptr + j)) == 105 &&
                rt_ascii_lower_byte(__mem.load_u8(ptr + j + 1)) == 110 &&
                rt_ascii_lower_byte(__mem.load_u8(ptr + j + 2)) == 105 &&
                rt_ascii_lower_byte(__mem.load_u8(ptr + j + 3)) == 116 &&
                rt_ascii_lower_byte(__mem.load_u8(ptr + j + 4)) == 121
            {
                j += 5
            }
            while j < len && rt_is_ascii_space_ext(__mem.load_u8(ptr + j)) { j += 1 }
            if j == len {
                ok_ptr = 1
                return if neg != 0 { RT_F64_NEG_INF } else { RT_F64_POS_INF }
            }
            return 0
        }
    }
    if f0 == 110 && i + 2 < len {
        let f1 = rt_ascii_lower_byte(__mem.load_u8(ptr + i + 1))
        let f2 = rt_ascii_lower_byte(__mem.load_u8(ptr + i + 2))
        if f1 == 97 && f2 == 110 {
            var j = i + 3
            while j < len && rt_is_ascii_space_ext(__mem.load_u8(ptr + j)) { j += 1 }
            if j == len {
                ok_ptr = 1
                return if neg != 0 { RT_F64_POS_NAN | RT_SIGN_BIT } else { RT_F64_POS_NAN }
            }
            return 0
        }
    }

    var mant: i64 = 0
    var sig_digits: i64 = 0
    var extra_int_exp: i64 = 0
    var frac_exp: i64 = 0
    var has_digit: i64 = 0
    let digits_start = ptr + i
    var extra_nonzero = false

    // Integer digits
    while i < len {
        let c = __mem.load_u8(ptr + i)
        if c < 48 || c > 57 { break }
        has_digit = 1
        let d = c - 48
        if sig_digits == 0 && d == 0 {
            // Ignore leading zeros
        } else if sig_digits < 18 {
            mant = mant * 10 + d
            sig_digits += 1
        } else {
            if d != 0 { extra_nonzero = true }
            extra_int_exp += 1
        }
        i += 1
    }

    // Fractional digits
    if i < len && __mem.load_u8(ptr + i) == 46 {
        i += 1
        while i < len {
            let c = __mem.load_u8(ptr + i)
            if c < 48 || c > 57 { break }
            has_digit = 1
            let d = c - 48
            if sig_digits == 0 && d == 0 {
                frac_exp -= 1
            } else if sig_digits < 18 {
                mant = mant * 10 + d
                sig_digits += 1
                frac_exp -= 1
            } else if d != 0 {
                extra_nonzero = true
            }
            i += 1
        }
    }

    if has_digit == 0 { return 0 }

    let digits_end = ptr + i

    // Optional scientific exponent `e[+-]ddd` / `E[+-]ddd`
    var exp_val: i64 = 0
    if i < len {
        let ec = __mem.load_u8(ptr + i)
        if ec == 101 || ec == 69 {
            var j = i + 1
            var eneg: i64 = 0
            if j < len {
                let sc = __mem.load_u8(ptr + j)
                if sc == 45 {
                    eneg = 1
                    j += 1
                } else if sc == 43 {
                    j += 1
                }
            }
            var edig: i64 = 0
            while j < len {
                let c = __mem.load_u8(ptr + j)
                if c < 48 || c > 57 { break }
                if exp_val < 10000 {
                    exp_val = exp_val * 10 + (c - 48)
                }
                edig += 1
                j += 1
            }
            if edig > 0 {
                if eneg != 0 { exp_val = 0 - exp_val }
                i = j
            } else {
                return 0
            }
        }
    }

    while i < len && rt_is_ascii_space_ext(__mem.load_u8(ptr + i)) { i += 1 }
    if i < len { return 0 }

    ok_ptr = 1
    let total_exp = exp_val + extra_int_exp + frac_exp
    let bits = rt_mant_pow10_to_f64_bits(mant, total_exp, neg)
    if !extra_nonzero { return bits }
    let lower = bits & RT_ABS_F64_MASK
    let upper = rt_mant_pow10_to_f64_bits(mant + 1, total_exp, 0)
    if lower == upper { return bits }
    rt_resolve_midpoint(digits_start, digits_end, total_exp, lower) | (bits & RT_SIGN_BIT)
}

// ===========================================================================
// 4. StringBuilder (`GraceStrBuilder`, 12 functions)
// ===========================================================================

pub fn grace_sb_with_capacity(cap: i64) -> i64 {
    let sb = grace_calloc(1, 24)
    if cap > 0 {
        let data = grace_alloc(rt_size_add(cap, 1))
        __mem.store_i64(sb + 0, data)
        __mem.store_i64(sb + 16, cap)
    }
    sb
}

pub fn grace_sb_new() -> i64 {
    grace_sb_with_capacity(32)
}

// Internal bulk writes to the StringBuilder data, length, capacity header.
// Borrow only the unused tail and commit it before calling any operation
// that could grow the builder. A zero pointer means use the growing API.
@inline
pub fn rt_sb_tail(mut sb: StringBuilder, need: i64) -> i64 {
    let header = __mem.ptr_of(sb)
    let len = __mem.load_i64(header, 8)
    if need > __mem.load_i64(header, 16) - len { return 0 }
    __mem.load_i64(header) + len
}

@inline
pub fn rt_sb_advance(mut sb: StringBuilder, n: i64) {
    let header = __mem.ptr_of(sb)
    __mem.store_i64(header, 8, __mem.load_i64(header, 8) + n)
}

pub fn grace_sb_capacity(sb: i64) -> i64 {
    if sb == 0 { return 0 }
    __mem.load_i64(sb, 16)
}

pub fn grace_sb_reserve(sb: i64, extra: i64) {
    if sb != 0 && extra > 0 { rt_sb_reserve(sb, extra) }
}

fn rt_sb_reserve(sb: i64, extra: i64) {
    let len = __mem.load_i64(sb + 8)
    let cap = __mem.load_i64(sb + 16)
    let need = rt_size_add(len, extra)
    if need <= cap { return }
    let ncap = rt_grow_capacity(cap, need, 64)
    let old_data = __mem.load_i64(sb + 0)
    let nd = grace_realloc(old_data, rt_size_add(ncap, 1))
    __mem.store_i64(sb + 0, nd)
    __mem.store_i64(sb + 16, ncap)
}

pub fn rt_sb_push_mem(sb: i64, p: i64, n: i64) {
    if sb == 0 || p == 0 || n <= 0 { return }
    rt_sb_reserve(sb, n)
    let data = __mem.load_i64(sb + 0)
    let len = __mem.load_i64(sb + 8)
    __mem.memcpy(data + len, p, n)
    __mem.store_i64(sb + 8, len + n)
}

pub fn grace_sb_push_str(sb: i64, s: i64) {
    if sb == 0 || s == 0 { return }
    let n = rt_str_len(s)
    if n <= 0 { return }
    rt_sb_push_mem(sb, s, n)
}

pub fn grace_sb_push_slice(sb: i64, s: i64, start0: i64, end0: i64) {
    if sb == 0 || s == 0 || end0 <= start0 { return }
    let start = if start0 < 0 { 0 } else { start0 }
    let n = rt_str_len(s)
    let end = if end0 > n { n } else { end0 }
    if end <= start { return }
    rt_sb_push_mem(sb, s + start, end - start)
}

pub fn grace_sb_push_bytes_slice(sb: i64, b: i64, off0: i64, len0: i64) {
    if sb == 0 || b == 0 || len0 <= 0 { return }
    let bdata = __mem.load_i64(b + 0)
    let blen = __mem.load_i64(b + 8)
    if bdata == 0 { return }
    let off = if off0 < 0 { 0 } else { off0 }
    if off >= blen { return }
    let n = if len0 > blen - off { blen - off } else { len0 }
    if n <= 0 { return }
    rt_sb_push_mem(sb, bdata + off, n)
}

pub fn grace_sb_push_byte(sb: i64, ch: i64) {
    if sb == 0 { return }
    rt_sb_reserve(sb, 1)
    let data = __mem.load_i64(sb + 0)
    let len = __mem.load_i64(sb + 8)
    __mem.store_u8(data + len, ch & 255)
    __mem.store_i64(sb + 8, len + 1)
}

@inline
pub fn grace_sb_push_i64(sb: i64, v: i64) {
    if sb == 0 { return }
    let len = __mem.load_i64(sb + 8)
    if __mem.load_i64(sb + 16) - len < 24 { rt_sb_reserve(sb, 24) }
    let dst = __mem.load_i64(sb) + len
    if v >= 0 && v < 10 {
        __mem.store_u8(dst, 48 + v)
        __mem.store_i64(sb + 8, len + 1)
    } else {
        __mem.store_i64(sb + 8, len + rt_fmt_i64_buf(v, dst))
    }
}

@inline
pub fn grace_sb_push_u64(sb: i64, v: i64) {
    if sb == 0 { return }
    let len = __mem.load_i64(sb + 8)
    if __mem.load_i64(sb + 16) - len < 24 { rt_sb_reserve(sb, 24) }
    let dst = __mem.load_i64(sb) + len
    if v >= 0 && v < 10 {
        __mem.store_u8(dst, 48 + v)
        __mem.store_i64(sb + 8, len + 1)
    } else {
        __mem.store_i64(sb + 8, len + rt_fmt_u64_buf(v, dst))
    }
}

pub fn grace_sb_push_f64(sb: i64, f64_bits: i64) {
    if sb == 0 { return }
    if (f64_bits & RT_ABS_F64_MASK) == 0 {
        grace_sb_push_byte(sb, 48)
        return
    }
    rt_sb_reserve(sb, 64)
    let data = __mem.load_i64(sb + 0)
    let len = __mem.load_i64(sb + 8)
    let n = rt_fmt_f64_buf(f64_bits, -1, data + len)
    __mem.store_i64(sb + 8, len + n)
}

pub fn grace_sb_len(sb: i64) -> i64 {
    if sb == 0 { return 0 }
    __mem.load_i64(sb + 8)
}

pub fn grace_sb_clear(sb: i64) {
    if sb == 0 { return }
    __mem.store_i64(sb + 8, 0)
}

pub fn grace_sb_finish(sb: i64) -> i64 {
    if sb == 0 { return rt_str_dup_empty() }
    let data = __mem.load_i64(sb + 0)
    let len = __mem.load_i64(sb + 8)
    if data == 0 || len <= 0 { return rt_str_dup_empty() }
    rt_str_dup_n(data, len)
}

pub fn grace_sb_clone(sb: i64) -> i64 {
    let len = grace_sb_len(sb)
    let out = grace_sb_with_capacity(if len > 32 { len } else { 32 })
    if len > 0 {
        __mem.memcpy(__mem.load_i64(out), __mem.load_i64(sb), len)
        __mem.store_i64(out + 8, len)
    }
    out
}

pub fn grace_sb_free(sb: i64) {
    if sb == 0 { return }
    let data = __mem.load_i64(sb + 0)
    if data != 0 { grace_free(data) }
    grace_free(sb)
}

/// Transfers ownership of `sb`'s internal buffer into a NUL-terminated string and frees `sb`.
fn rt_sb_into_str(sb: i64) -> i64 {
    if sb == 0 { return rt_str_dup_empty() }
    let data = __mem.load_i64(sb + 0)
    let len = __mem.load_i64(sb + 8)
    if data == 0 {
        grace_free(sb)
        return rt_str_dup_empty()
    }
    __mem.store_u8(data + len, 0)
    grace_free(sb)
    if len > 32 { rt_str_cache_put_checked(data, len) }
    data
}

// ===========================================================================
// 5. Owned String Vector (`GraceStrVec`, 11 functions + Pure-Grace Introsort)
// ===========================================================================

pub fn grace_strvec_with_capacity(cap0: i64) -> i64 {
    let cap = if cap0 < 4 { 4 } else { cap0 }
    let v = grace_alloc(24)
    let data = grace_alloc(rt_size_mul(cap, 8))
    __mem.store_i64(v + 0, data)
    __mem.store_i64(v + 8, 0)
    __mem.store_i64(v + 16, cap)
    v
}

pub fn grace_strvec_new() -> i64 {
    grace_strvec_with_capacity(8)
}

fn rt_strvec_push_owned(v: i64, owned_s: i64) {
    if v == 0 {
        if owned_s != 0 { grace_free(owned_s) }
        return
    }
    var data = __mem.load_i64(v + 0)
    let len = __mem.load_i64(v + 8)
    let cap = __mem.load_i64(v + 16)
    if len >= cap {
        let nc = if cap > 0 { cap * 2 } else { 8 }
        data = grace_realloc(data, rt_size_mul(nc, 8))
        __mem.store_i64(v + 0, data)
        __mem.store_i64(v + 16, nc)
    }
    __mem.store_i64(data + (len << 3), owned_s)
    __mem.store_i64(v + 8, len + 1)
}

pub fn grace_strvec_push(v: i64, s: i64) {
    if v == 0 { return }
    rt_strvec_push_owned(v, grace_str_dup(s))
}

pub fn grace_strvec_get(v: i64, idx: i64) -> i64 {
    if v == 0 || idx < 0 { return rt_str_dup_empty() }
    let len = __mem.load_i64(v + 8)
    if idx >= len { return rt_str_dup_empty() }
    let data = __mem.load_i64(v + 0)
    grace_str_dup(__mem.load_i64(data + (idx << 3)))
}

/// Append UTF-8 strings with a big-endian u32 byte length before each one.
/// On invalid UTF-8 or a byte budget overrun, leave the original bytes intact.
/// This reads each slot in place without allocating a temporary owned string.
@hot
pub fn rt_strvec_append_u32_be(mut dst: Bytes, src: StrVec, max_bytes: i64) -> bool {
    let start = dst.len()
    let count = src.len()
    let available = if max_bytes > RT_I64_MAX - start { RT_I64_MAX - start } else { max_bytes }
    if available < 0 || count > available / 4 { return false }
    if count == 0 { return true }
    let slots = __mem.load_i64(__mem.ptr_of(src), 0)
    let buf = __mem.ptr_of(dst)
    var data = __mem.load_i64(buf, 0)
    var cap = __mem.load_i64(buf, 16)
    var pos = start
    for i in 0..count {
        let s = __mem.load_i64(slots, i * 8)
        let n = if s == 0 { 0 } else { rt_cstr_len(s) }
        if n > 0xFFFFFFFF || n > available - (pos - start) - 4 || rt_valid_utf8_n(s, n) == 0 {
            dst.set_len(start)
            return false
        }
        if cap - pos < n + 4 {
            dst.set_len(pos)
            dst.reserve(n + 4)
            data = __mem.load_i64(buf, 0)
            cap = __mem.load_i64(buf, 16)
        }
        __mem.store_u32(data, pos, __cpu.bswap32(n))
        if n > 0 { __mem.memcpy(data + pos + 4, s, n) }
        pos += n + 4
    }
    dst.set_len(pos)
    true
}

pub fn grace_strvec_set(v: i64, idx: i64, s: i64) {
    if v == 0 || idx < 0 { return }
    let len = __mem.load_i64(v + 8)
    if idx >= len { return }
    let data = __mem.load_i64(v + 0)
    let slot = data + (idx << 3)
    let old = __mem.load_i64(slot)
    if old != 0 { grace_free(old) }
    __mem.store_i64(slot, grace_str_dup(s))
}

pub fn grace_strvec_len(v: i64) -> i64 {
    if v == 0 { return 0 }
    __mem.load_i64(v + 8)
}

pub fn grace_strvec_pop(v: i64) -> i64 {
    if v == 0 { return rt_str_dup_empty() }
    let len = __mem.load_i64(v + 8)
    if len <= 0 { return rt_str_dup_empty() }
    let nlen = len - 1
    __mem.store_i64(v + 8, nlen)
    let data = __mem.load_i64(v + 0)
    let s = __mem.load_i64(data + (nlen << 3))
    if s == 0 { return rt_str_dup_empty() }
    s
}

pub fn grace_strvec_clear(v: i64) {
    if v == 0 { return }
    let data = __mem.load_i64(v + 0)
    let len = __mem.load_i64(v + 8)
    var i: i64 = 0
    while i < len {
        let s = __mem.load_i64(data + (i << 3))
        if s != 0 { grace_free(s) }
        i += 1
    }
    __mem.store_i64(v + 8, 0)
}

@inline
fn rt_strvec_swap(data: i64, i: i64, j: i64) {
    let pi = data + (i << 3)
    let pj = data + (j << 3)
    let tmp = __mem.load_i64(pi)
    __mem.store_i64(pi, __mem.load_i64(pj))
    __mem.store_i64(pj, tmp)
}

fn rt_strvec_insertion_sort(data: i64, lo: i64, hi: i64) {
    var i = lo + 1
    while i < hi {
        let key = __mem.load_i64(data + (i << 3))
        var j = i
        while j > lo {
            let prev = __mem.load_i64(data + ((j - 1) << 3))
            if rt_cstr_cmp(prev, key) <= 0 { break }
            __mem.store_i64(data + (j << 3), prev)
            j -= 1
        }
        __mem.store_i64(data + (j << 3), key)
        i += 1
    }
}

fn rt_strvec_sift_down(data: i64, base: i64, start: i64, count: i64) {
    var root = start
    while true {
        let child = root * 2 + 1
        if child >= count { break }
        var best = child
        let rchild = child + 1
        if rchild < count {
            let sl = __mem.load_i64(data + ((base + child) << 3))
            let sr = __mem.load_i64(data + ((base + rchild) << 3))
            if rt_cstr_cmp(sl, sr) < 0 {
                best = rchild
            }
        }
        let sroot = __mem.load_i64(data + ((base + root) << 3))
        let sbest = __mem.load_i64(data + ((base + best) << 3))
        if rt_cstr_cmp(sroot, sbest) >= 0 { break }
        __mem.store_i64(data + ((base + root) << 3), sbest)
        __mem.store_i64(data + ((base + best) << 3), sroot)
        root = best
    }
}

fn rt_strvec_heapsort(data: i64, lo: i64, hi: i64) {
    let count = hi - lo
    if count <= 1 { return }
    var start = (count - 2) >> 1
    while start >= 0 {
        rt_strvec_sift_down(data, lo, start, count)
        start -= 1
    }
    var end = count - 1
    while end > 0 {
        rt_strvec_swap(data, lo, lo + end)
        rt_strvec_sift_down(data, lo, 0, end)
        end -= 1
    }
}

/// Pure-Grace 3-way Dutch-National-Flag Introsort with tail-loop recursion bound
/// (strictly <= log2(n) stack frames), median-of-3 pivot, insertion sort cutoff,
/// and O(N log N) heapsort fallback. Zero C `qsort`, zero heap allocation.
fn rt_strvec_introsort(data: i64, lo0: i64, hi0: i64, depth0: i64) {
    var lo = lo0
    var hi = hi0
    var depth = depth0
    while hi - lo > 16 {
        if depth <= 0 {
            rt_strvec_heapsort(data, lo, hi)
            return
        }
        depth -= 1

        // Median-of-3 pivot selection placed at `lo`
        let mid = lo + ((hi - lo) >> 1)
        let last = hi - 1
        if rt_cstr_cmp(__mem.load_i64(data + (mid << 3)), __mem.load_i64(data + (lo << 3))) < 0 {
            rt_strvec_swap(data, lo, mid)
        }
        if rt_cstr_cmp(__mem.load_i64(data + (last << 3)), __mem.load_i64(data + (lo << 3))) < 0 {
            rt_strvec_swap(data, lo, last)
        }
        if rt_cstr_cmp(__mem.load_i64(data + (mid << 3)), __mem.load_i64(data + (last << 3))) < 0 {
            rt_strvec_swap(data, lo, mid)
        } else {
            rt_strvec_swap(data, lo, last)
        }
        let pivot = __mem.load_i64(data + (lo << 3))

        // 3-way partition: [lo..lt) < pivot, [lt..gt] == pivot, (gt..hi) > pivot
        var lt = lo
        var i = lo + 1
        var gt = hi - 1
        while i <= gt {
            let cur = __mem.load_i64(data + (i << 3))
            let c = rt_cstr_cmp(cur, pivot)
            if c < 0 {
                rt_strvec_swap(data, lt, i)
                lt += 1
                i += 1
            } else if c > 0 {
                rt_strvec_swap(data, i, gt)
                gt -= 1
            } else {
                i += 1
            }
        }

        // Recurse on smaller partition, tail-loop on larger partition
        let left_len = lt - lo
        let right_len = hi - (gt + 1)
        if left_len < right_len {
            if left_len > 1 {
                rt_strvec_introsort(data, lo, lt, depth)
            }
            lo = gt + 1
        } else {
            if right_len > 1 {
                rt_strvec_introsort(data, gt + 1, hi, depth)
            }
            hi = lt
        }
    }
    if hi - lo > 1 {
        rt_strvec_insertion_sort(data, lo, hi)
    }
}

pub fn grace_strvec_sort(v: i64) {
    if v == 0 { return }
    let len = __mem.load_i64(v + 8)
    if len <= 1 { return }
    let data = __mem.load_i64(v + 0)
    let depth_limit = 2 * (63 - __cpu.clz(len))
    rt_strvec_introsort(data, 0, len, depth_limit)
}

pub fn grace_strvec_join(v: i64, sep: i64) -> i64 {
    if v == 0 { return rt_str_dup_empty() }
    let len = __mem.load_i64(v + 8)
    if len <= 0 { return rt_str_dup_empty() }
    let data = __mem.load_i64(v + 0)
    let slen = if sep != 0 { rt_cstr_len(sep) } else { 0 }

    var total: i64 = rt_size_mul(len - 1, slen)
    var i: i64 = 0
    while i < len {
        let s = __mem.load_i64(data + (i << 3))
        if s != 0 { total = rt_size_add(total, rt_cstr_len(s)) }
        i += 1
    }
    let out = grace_alloc(rt_size_add(total, 1))
    var pos: i64 = 0
    i = 0
    while i < len {
        if i > 0 && slen > 0 {
            __mem.memcpy(out + pos, sep, slen)
            pos += slen
        }
        let s = __mem.load_i64(data + (i << 3))
        if s != 0 {
            let n = rt_cstr_len(s)
            if n > 0 {
                __mem.memcpy(out + pos, s, n)
                pos += n
            }
        }
        i += 1
    }
    __mem.store_u8(out + pos, 0)
    out
}

pub fn grace_strvec_clone(v: i64) -> i64 {
    let len = grace_strvec_len(v)
    let out = grace_strvec_with_capacity(len)
    let src = if len > 0 { __mem.load_i64(v) } else { 0 }
    let dst = __mem.load_i64(out)
    var i: i64 = 0
    while i < len {
        __mem.store_i64(dst + (i << 3), grace_str_dup(__mem.load_i64(src + (i << 3))))
        i += 1
    }
    __mem.store_i64(out + 8, len)
    out
}

pub fn grace_strvec_free(v: i64) {
    if v == 0 { return }
    grace_strvec_clear(v)
    let data = __mem.load_i64(v + 0)
    if data != 0 { grace_free(data) }
    grace_free(v)
}

// ===========================================================================
// 6. UTF-8 String Operations (All 33 `grace_str_*` Functions)
// ===========================================================================

pub fn grace_str_free(s: i64) {
    if s != 0 { grace_free(s) }
}

pub fn grace_str_dup(s: i64) -> i64 {
    if s == 0 { return rt_str_dup_empty() }
    rt_str_dup_n_clean(s, rt_str_len(s))
}

/// `s` itself when it was allocated, else a copy.
pub fn grace_str_own(s: i64) -> i64 {
    if rt_is_alloc(s) { s } else { grace_str_dup(s) }
}

pub fn grace_str_len(s: i64) -> i64 {
    rt_str_len(s)
}

pub fn grace_str_eq(a: i64, b: i64) -> i64 {
    if a == b { return 1 }
    if a == 0 {
        return if __mem.load_u8(b) == 0 { 1 } else { 0 }
    }
    if b == 0 {
        return if __mem.load_u8(a) == 0 { 1 } else { 0 }
    }
    if __mem.load_u8(a) != __mem.load_u8(b) { return 0 }
    let la = rt_str_len(a)
    let lb = rt_str_len(b)
    if la != lb { return 0 }
    if la == 0 { return 1 }
    if rt_memcmp(a, b, la) == 0 { 1 } else { 0 }
}

pub fn grace_str_cmp(a: i64, b: i64) -> i64 {
    rt_cstr_cmp(a, b)
}

pub fn grace_str_find(hay: i64, needle: i64) -> i64 {
    if hay == 0 || needle == 0 { return -1 }
    if __mem.load_u8(needle) == 0 { return 0 }
    let hlen = rt_str_len(hay)
    let nlen = rt_str_len(needle)
    rt_memmem(hay, hlen, needle, nlen)
}

pub fn grace_str_find_from(hay: i64, needle: i64, from0: i64) -> i64 {
    if hay == 0 || needle == 0 { return -1 }
    let hlen = rt_str_len(hay)
    let from = if from0 < 0 { 0 } else { from0 }
    if from > hlen { return -1 }
    if __mem.load_u8(needle) == 0 { return from }
    let nlen = rt_str_len(needle)
    let hit = rt_memmem(hay + from, hlen - from, needle, nlen)
    if hit < 0 { -1 } else { from + hit }
}

pub fn grace_str_rfind(hay: i64, needle: i64) -> i64 {
    if hay == 0 || needle == 0 { return -1 }
    let hlen = rt_str_len(hay)
    let nlen = rt_str_len(needle)
    if nlen == 0 { return hlen }
    if nlen > hlen { return -1 }
    let first = __mem.load_u8(needle)
    let last = __mem.load_u8(needle + nlen - 1)
    var i = hlen - nlen
    while i >= 0 {
        if __mem.load_u8(hay + i) == first && __mem.load_u8(hay + i + nlen - 1) == last {
            if nlen <= 2 || rt_memcmp(hay + i + 1, needle + 1, nlen - 2) == 0 {
                return i
            }
        }
        i -= 1
    }
    -1
}

pub fn grace_str_starts_with(s: i64, pref: i64) -> i64 {
    if s == 0 || pref == 0 { return 0 }
    let pl = rt_str_len(pref)
    if pl == 0 { return 1 }
    let sl = rt_str_len(s)
    if pl > sl { return 0 }
    if rt_memcmp(s, pref, pl) == 0 { 1 } else { 0 }
}

pub fn grace_str_ends_with(s: i64, suf: i64) -> i64 {
    if s == 0 || suf == 0 { return 0 }
    let sl = rt_str_len(s)
    let fl = rt_str_len(suf)
    if fl > sl { return 0 }
    if fl == 0 { return 1 }
    if rt_memcmp(s + sl - fl, suf, fl) == 0 { 1 } else { 0 }
}

pub fn grace_str_count_byte(s: i64, ch: i64) -> i64 {
    rt_count_byte(s, rt_cstr_len(s), ch)
}

/// Strict RFC 3629 UTF-8 validator with a 32-byte SIMD ASCII fast path.
/// Rejects overlong encodings, UTF-16 surrogates (U+D800..U+DFFF),
/// truncated sequences, stray continuation bytes, and codepoints > U+10FFFF.
pub fn grace_str_is_valid_utf8(s: i64) -> i64 {
    if s == 0 { return 1 }
    rt_valid_utf8_n(s, rt_cstr_len(s))
}

/// Length of the longest well-formed UTF-8 prefix of `s[0..len)` (`len` if all of it is).
pub fn rt_utf8_prefix_n(s: i64, len: i64) -> i64 {
    var i: i64 = 0
    while i < len {
        let c = __mem.load_u8(s + i)
        if c < 0x80 {
            // Skip the rest of an ASCII run 32 bytes, then 8 bytes, at a time. Runs of
            // multi-byte characters never get here, so they pay for no failed probes.
            i += 1
            var high: i64 = 0
            while i + 32 <= len {
                high = __mem.load_u8x32(s + i, 0).bitmask()
                if high != 0 { i += __cpu.ctz(high); break }
                i += 32
            }
            if high != 0 { continue }
            while i + 8 <= len {
                if (__mem.load_i64(s + i) & RT_SWAR_HI1) != 0 { break }
                i += 8
            }
        } else if (c & 0xE0) == 0xC0 {
            if i + 1 >= len || c < 0xC2 { return i }
            let b1 = __mem.load_u8(s + i + 1)
            if (b1 & 0xC0) != 0x80 { return i }
            i += 2
        } else if (c & 0xF0) == 0xE0 {
            if i + 2 >= len { return i }
            let b1 = __mem.load_u8(s + i + 1)
            let b2 = __mem.load_u8(s + i + 2)
            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 { return i }
            if c == 0xE0 && b1 < 0xA0 { return i }
            if c == 0xED && b1 >= 0xA0 { return i }
            i += 3
        } else if (c & 0xF8) == 0xF0 {
            if i + 3 >= len { return i }
            let b1 = __mem.load_u8(s + i + 1)
            let b2 = __mem.load_u8(s + i + 2)
            let b3 = __mem.load_u8(s + i + 3)
            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80 { return i }
            if c == 0xF0 && b1 < 0x90 { return i }
            if c > 0xF4 || (c == 0xF4 && b1 > 0x8F) { return i }
            i += 4
        } else {
            return i
        }
    }
    len
}

fn rt_valid_utf8_n(s: i64, len: i64) -> i64 {
    if rt_utf8_prefix_n(s, len) == len { 1 } else { 0 }
}

/// Copies `src[0..len)` to `dst`, writing U+FFFD for each byte that is not part of a
/// well-formed sequence, and for each NUL unless `keep_nul`. Returns the output length.
/// With `dst == 0` nothing is written, so a first call can size the buffer.
pub fn rt_utf8_lossy_n(src: i64, len: i64, dst: i64, keep_nul: bool) -> i64 {
    var i: i64 = 0
    var out: i64 = 0
    var good: i64 = 0 // everything before this is well-formed, so a NUL needs no rescan
    while i < len {
        if i >= good { good = i + rt_utf8_prefix_n(src + i, len - i) }
        var run = good - i
        if !keep_nul && run > 0 {
            let nul = rt_memchr(src + i, 0, run)
            if nul != 0 { run = nul - (src + i) }
        }
        if run > 0 {
            if dst != 0 { __mem.memcpy(dst + out, src + i, run) }
            out += run
            i += run
        }
        if i < len {
            if dst != 0 {
                __mem.store_u8(dst + out, 0xEF)
                __mem.store_u8(dst + out + 1, 0xBF)
                __mem.store_u8(dst + out + 2, 0xBD)
            }
            out += 3
            i += 1
        }
    }
    out
}

pub fn grace_str_parse_i64_or(s: i64, def: i64) -> i64 {
    if s == 0 { return def }
    var p = s
    while rt_is_ascii_ws(__mem.load_u8(p)) { p += 1 }
    var neg: i64 = 0
    let c0 = __mem.load_u8(p)
    if c0 == 45 {
        neg = 1
        p += 1
    } else if c0 == 43 {
        p += 1
    }
    let first = __mem.load_u8(p)
    if first < 48 || first > 57 { return def }
    var v: i64 = 0
    let limit_rem: i64 = if neg != 0 { 8 } else { 7 }
    while true {
        let c = __mem.load_u8(p)
        if c < 48 || c > 57 { break }
        let d = c - 48
        if v < -922337203685477580 || (v == -922337203685477580 && d > limit_rem) {
            return def
        }
        v = v * 10 - d
        p += 1
    }
    while rt_is_ascii_ws(__mem.load_u8(p)) { p += 1 }
    if __mem.load_u8(p) != 0 { return def }
    if neg != 0 { v } else { 0 - v }
}

pub fn grace_str_parse_u64_or(s: i64, def: i64) -> i64 {
    if s == 0 { return def }
    var p = s
    while rt_is_ascii_ws(__mem.load_u8(p)) { p += 1 }
    let c0 = __mem.load_u8(p)
    if c0 == 43 { p += 1 }
    let first = __mem.load_u8(p)
    if first < 48 || first > 57 { return def }
    var v: i64 = 0
    while true {
        let c = __mem.load_u8(p)
        if c < 48 || c > 57 { break }
        let d = c - 48
        if rt_u64_gt(v, 1844674407370955161) || (v == 1844674407370955161 && d > 5) {
            return def
        }
        v = __rt.bits_add_wrap(__rt.bits_mul_wrap(v, 10), d)
        p += 1
    }
    while rt_is_ascii_ws(__mem.load_u8(p)) { p += 1 }
    if __mem.load_u8(p) != 0 { return def }
    v
}

pub fn grace_str_parse_u64(s: i64) -> i64 {
    grace_str_parse_u64_or(s, 0)
}

pub fn grace_str_parse_f64_bits(s: i64) -> i64 {
    if s == 0 { return 0 }
    let len = rt_cstr_len(s)
    if len <= 0 { return 0 }
    var ok: i64 = 0
    let bits = rt_parse_f64(s, len, mut ok)
    if ok != 0 { bits } else { 0 }
}

pub fn grace_str_parse_f64_or(s: i64, def_bits: i64) -> i64 {
    if s == 0 { return def_bits }
    let len = rt_cstr_len(s)
    if len <= 0 { return def_bits }
    var ok: i64 = 0
    let bits = rt_parse_f64(s, len, mut ok)
    if ok != 0 { bits } else { def_bits }
}

pub fn grace_str_trim(s: i64) -> i64 {
    if s == 0 { return rt_str_dup_empty() }
    var p = s
    while rt_is_ascii_ws(__mem.load_u8(p)) { p += 1 }
    var len = rt_cstr_len(p)
    while len > 0 && rt_is_ascii_ws(__mem.load_u8(p + len - 1)) {
        len -= 1
    }
    rt_str_dup_n(p, len)
}

pub fn grace_str_to_ascii_lower(s: i64) -> i64 {
    if s == 0 { return rt_str_dup_empty() }
    let len = rt_cstr_len(s)
    let out = grace_alloc(len + 1)
    var i: i64 = 0
    while i < len {
        let c = __mem.load_u8(s + i)
        let lc = if c >= 65 && c <= 90 { c + 32 } else { c }
        __mem.store_u8(out + i, lc)
        i += 1
    }
    __mem.store_u8(out + len, 0)
    out
}

pub fn grace_str_to_ascii_upper(s: i64) -> i64 {
    if s == 0 { return rt_str_dup_empty() }
    let len = rt_cstr_len(s)
    let out = grace_alloc(len + 1)
    var i: i64 = 0
    while i < len {
        let c = __mem.load_u8(s + i)
        let uc = if c >= 97 && c <= 122 { c - 32 } else { c }
        __mem.store_u8(out + i, uc)
        i += 1
    }
    __mem.store_u8(out + len, 0)
    out
}

pub fn grace_str_from_i64(v: i64) -> i64 {
    let out = grace_alloc(24)
    let n = rt_fmt_i64_buf(v, out)
    __mem.store_u8(out + n, 0)
    out
}

pub fn grace_str_from_u64(v: i64) -> i64 {
    let out = grace_alloc(24)
    let n = rt_fmt_u64_buf(v, out)
    __mem.store_u8(out + n, 0)
    out
}

pub fn grace_str_from_f64(bits: i64, prec: i64) -> i64 {
    let exp = (bits >> 52) & 0x7FF
    let size = if prec >= 0 && exp >= 1085 { 327 } else { 64 }
    let out = grace_alloc(size)
    let n = rt_fmt_f64_buf(bits, prec, out)
    __mem.store_u8(out + n, 0)
    out
}

@inline
pub fn grace_str_byte_at(s: i64, idx: i64) -> i64 {
    if s == 0 || idx < 0 || idx >= rt_str_len(s) { return -1 }
    __mem.load_u8(s + idx)
}

pub fn grace_str_slice(s: i64, start0: i64, end0: i64) -> i64 {
    if s == 0 { return rt_str_dup_empty() }
    let n = rt_str_len(s)
    let start = if start0 < 0 { 0 } else { start0 }
    let end = if end0 > n { n } else { end0 }
    if end <= start { return rt_str_dup_empty() }
    rt_str_dup_n_clean(s + start, end - start)
}

pub fn grace_str_concat(a: i64, b: i64) -> i64 {
    let la = if a != 0 { rt_str_len(a) } else { 0 }
    let lb = if b != 0 { rt_str_len(b) } else { 0 }
    let total = la + lb
    let out = grace_alloc(total + 1)
    if la > 0 { __mem.memcpy(out, a, la) }
    if lb > 0 { __mem.memcpy(out + la, b, lb) }
    __mem.store_u8(out + total, 0)
    if total > 32 { rt_str_cache_put(out, total) }
    out
}

pub fn grace_str_concat3(a: i64, b: i64, c: i64) -> i64 {
    let la = if a != 0 { rt_str_len(a) } else { 0 }
    let lb = if b != 0 { rt_str_len(b) } else { 0 }
    let lc = if c != 0 { rt_str_len(c) } else { 0 }
    let total = la + lb + lc
    let out = grace_alloc(total + 1)
    if la > 0 { __mem.memcpy(out, a, la) }
    if lb > 0 { __mem.memcpy(out + la, b, lb) }
    if lc > 0 { __mem.memcpy(out + la + lb, c, lc) }
    __mem.store_u8(out + total, 0)
    if total > 32 { rt_str_cache_put(out, total) }
    out
}

pub fn grace_str_from_byte(b: i64) -> i64 {
    let out = grace_alloc(2)
    __mem.store_u8(out, b & 255)
    __mem.store_u8(out + 1, 0)
    out
}

pub fn grace_str_replace_all(s: i64, from: i64, to: i64) -> i64 {
    if s == 0 { return rt_str_dup_empty() }
    if from == 0 || __mem.load_u8(from) == 0 { return grace_str_dup(s) }
    let slen = rt_str_len(s)
    let flen = rt_str_len(from)
    let tlen = if to != 0 { rt_str_len(to) } else { 0 }
    let sb = grace_sb_with_capacity(slen + 32)
    var cur: i64 = 0
    while true {
        let hit = rt_memmem(s + cur, slen - cur, from, flen)
        if hit < 0 {
            if slen > cur {
                rt_sb_push_mem(sb, s + cur, slen - cur)
            }
            break
        }
        if hit > 0 {
            rt_sb_push_mem(sb, s + cur, hit)
        }
        if tlen > 0 {
            rt_sb_push_mem(sb, to, tlen)
        }
        cur += hit + flen
    }
    rt_sb_into_str(sb)
}

pub fn grace_str_split(s: i64, delim: i64) -> i64 {
    if s == 0 { return grace_strvec_new() }
    let slen = rt_str_len(s)
    if delim == 0 || __mem.load_u8(delim) == 0 {
        let v = grace_strvec_with_capacity(if slen > 4 { slen } else { 4 })
        var i: i64 = 0
        while i < slen {
            rt_strvec_push_owned(v, grace_str_from_byte(__mem.load_u8(s + i)))
            i += 1
        }
        return v
    }
    let dlen = rt_str_len(delim)
    if dlen == 1 {
        let d0 = __mem.load_u8(delim)
        let v = grace_strvec_with_capacity(8)
        var cur: i64 = 0
        while true {
            let hit_p = rt_memchr(s + cur, d0, slen - cur)
            if hit_p == 0 {
                rt_strvec_push_owned(v, rt_str_dup_n_clean(s + cur, slen - cur))
                break
            }
            let seg = hit_p - (s + cur)
            rt_strvec_push_owned(v, rt_str_dup_n_clean(s + cur, seg))
            cur += seg + 1
        }
        return v
    }
    let v = grace_strvec_new()
    var cur: i64 = 0
    while true {
        let hit = rt_memmem(s + cur, slen - cur, delim, dlen)
        if hit < 0 {
            rt_strvec_push_owned(v, rt_str_dup_n_clean(s + cur, slen - cur))
            break
        }
        rt_strvec_push_owned(v, rt_str_dup_n_clean(s + cur, hit))
        cur += hit + dlen
    }
    v
}

pub fn grace_str_lines(s: i64) -> i64 {
    if s == 0 || __mem.load_u8(s) == 0 { return grace_strvec_new() }
    let total = rt_str_len(s)
    let est = if total > 256 { rt_count_byte(s, total, 10) + 1 } else { 8 }
    let v = grace_strvec_with_capacity(est)
    var cur: i64 = 0
    while cur < total {
        let rem = total - cur
        let nl = rt_memchr(s + cur, 10, rem)
        var line_len: i64 = if nl != 0 { nl - (s + cur) } else { rem }
        let next_cur: i64 = if nl != 0 { cur + line_len + 1 } else { total }
        if line_len > 0 && __mem.load_u8(s + cur + line_len - 1) == 13 {
            line_len -= 1
        }
        rt_strvec_push_owned(v, rt_str_dup_n_clean(s + cur, line_len))
        cur = next_cur
    }
    v
}

pub fn grace_str_repeat(s: i64, count: i64) -> i64 {
    if s == 0 || count <= 0 { return rt_str_dup_empty() }
    let slen = rt_cstr_len(s)
    if slen <= 0 { return rt_str_dup_empty() }
    let total = rt_size_mul(slen, count)
    let out = grace_alloc(rt_size_add(total, 1))
    __mem.memcpy(out, s, slen)
    // Doubling memcpy: copies 1, 2, 4, 8, ... repetitions in O(log count) calls
    var filled = slen
    while filled < total {
        let remain = total - filled
        let chunk = if filled < remain { filled } else { remain }
        __mem.memcpy(out + filled, out, chunk)
        filled += chunk
    }
    __mem.store_u8(out + total, 0)
    out
}

pub fn grace_str_pad_left(s: i64, width: i64, pad: i64) -> i64 {
    let slen = if s != 0 { rt_cstr_len(s) } else { 0 }
    if width <= slen { return grace_str_dup(s) }
    let pc = if pad != 0 && __mem.load_u8(pad) != 0 { __mem.load_u8(pad) } else { 32 }
    let add = width - slen
    let out = grace_alloc(rt_size_add(width, 1))
    __mem.memset(out, pc, add)
    if slen > 0 { __mem.memcpy(out + add, s, slen) }
    __mem.store_u8(out + width, 0)
    out
}

pub fn grace_str_pad_right(s: i64, width: i64, pad: i64) -> i64 {
    let slen = if s != 0 { rt_cstr_len(s) } else { 0 }
    if width <= slen { return grace_str_dup(s) }
    let pc = if pad != 0 && __mem.load_u8(pad) != 0 { __mem.load_u8(pad) } else { 32 }
    let add = width - slen
    let out = grace_alloc(rt_size_add(width, 1))
    if slen > 0 { __mem.memcpy(out, s, slen) }
    __mem.memset(out + slen, pc, add)
    __mem.store_u8(out + width, 0)
    out
}

pub fn grace_str_strip_prefix(s: i64, prefix: i64) -> i64 {
    if s == 0 { return rt_str_dup_empty() }
    if prefix == 0 || __mem.load_u8(prefix) == 0 { return grace_str_dup(s) }
    let slen = rt_cstr_len(s)
    let plen = rt_cstr_len(prefix)
    if slen >= plen && rt_memcmp(s, prefix, plen) == 0 {
        return rt_str_dup_n(s + plen, slen - plen)
    }
    rt_str_dup_n(s, slen)
}

pub fn grace_str_strip_suffix(s: i64, suffix: i64) -> i64 {
    if s == 0 { return rt_str_dup_empty() }
    if suffix == 0 || __mem.load_u8(suffix) == 0 { return grace_str_dup(s) }
    let slen = rt_cstr_len(s)
    let xlen = rt_cstr_len(suffix)
    if slen >= xlen && rt_memcmp(s + slen - xlen, suffix, xlen) == 0 {
        return rt_str_dup_n(s, slen - xlen)
    }
    rt_str_dup_n(s, slen)
}

/// Allocates a NUL-terminated `str` copy of `len` raw bytes from `ptr` (safe for `StrSlice` / `Str`).
pub fn grace_str_copy_n(ptr: i64, len: i64) -> i64 {
    rt_str_dup_n(ptr, len)
}

/// Compares `len` raw bytes at `a` and `b` (`< 0`, `0`, or `> 0`), NUL-safe.
pub fn grace_str_memcmp_n(a: i64, b: i64, len: i64) -> i64 {
    if len <= 0 || a == b { return 0 }
    rt_memcmp(a, b, len)
}

/// Searches `hay[0..hlen)` for `needle[0..nlen)`, returning byte offset or `-1` (NUL-safe).
pub fn grace_str_memmem_n(hay: i64, hlen: i64, needle: i64, nlen: i64) -> i64 {
    rt_memmem(hay, hlen, needle, nlen)
}

/// Validates RFC 3629 UTF-8 over `len` raw bytes at `ptr` (NUL-safe).
pub fn grace_str_valid_utf8_n(ptr: i64, len: i64) -> i64 {
    if ptr == 0 || len <= 0 { return 1 }
    rt_valid_utf8_n(ptr, len)
}

/// Counts occurrences of byte `ch` in `ptr[0..len)` (AVX2-accelerated, NUL-safe).
pub fn grace_str_count_byte_n(ptr: i64, len: i64, ch: i64) -> i64 {
    if ptr == 0 || len <= 0 { return 0 }
    rt_count_byte(ptr, len, ch)
}
