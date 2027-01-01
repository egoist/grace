//! Grace Pure-Grace Zero-Copy SIMD TOML v1.0.0 Parser & Serializer (`std.toml`).
//!
//! 100% pure Grace — zero C TOML runtime, zero per-node `malloc`, zero input copying:
//! - Compact 16-byte flat-node arena (`CfgNode`, 4 nodes per 64-byte cache line)
//! - Portable 256-bit `u8x32` hardware SIMD lexing (AVX2 on x86-64, NEON on ARM64)
//! - Lazy doc-wide open-addressed hash table (0 B overhead for tables <= 16 keys;
//!   O(1) insert/lookup for large tables up to millions of keys)
//! - Fast zero-locale IEEE-754 decimal float parser & compact RFC 8259 JSON transcoder
//! - Streaming `TomlBuilder` with automatic key quoting and string escaping
//! - `TomlDoc` and `TomlBuilder` are RAII-freed automatically at scope exit.

use std.str
use std.bits
use std.math
use std.hint
use std.simd.{u8x32}
use std.rt_str.{rt_utf8_prefix_n}
use std.rt_json_write.{json_utf8_lossy}

// ---------------------------------------------------------------------------
// 16-Byte Flat DOM Node Layout (4 nodes per 64-byte CPU cache line)
// ---------------------------------------------------------------------------
struct CfgNode {
    meta: u64,
    val: u64,
}

const CFG_NULL: i64     = 0
const CFG_BOOL: i64     = 1
const CFG_INT: i64      = 2
const CFG_FLOAT: i64    = 3
const CFG_STR: i64      = 4
const CFG_STR_ESC: i64  = 5
const CFG_DATETIME: i64 = 6
const CFG_ARRAY: i64    = 7
const CFG_TABLE: i64    = 8

const CFG_FLAG_EXPLICIT: i64 = 1
const CFG_FLAG_INLINE: i64   = 2
const CFG_FLAG_AOT: i64      = 4
const CFG_FLAG_INDEXED: i64  = 8

const CFG_KEY_LONG: i64     = 255
const CFG_KEY_IN_ARENA: i64 = 254

const CFG_STYLE_PLAIN: i64   = 0
const CFG_STYLE_DQ: i64      = 1
const CFG_STYLE_ML_TOML: i64 = 3

const MASK28: i64           = 0x0FFFFFFF
const META_KEEP_KEY: i64    = 0x0000000FFFFFFFFF
const META_KEEP_NXT: i64    = -68719476736          // 0xFFFFFFF000000000
const VAL_KEEP_TOP: i64     = -72057594037927936    // 0xFF00000000000000
const VAL_KEEP_TOP_F: i64   = -72057593769492481    // 0xFF0000000FFFFFFF
const MASK59: i64           = 0x07FFFFFFFFFFFFFF
const F64_POS_INF: i64      = 0x7FF0000000000000
const F64_NEG_INF: i64      = -4503599627370496     // 0xFFF0000000000000
const F64_QNAN: i64         = 0x7FF8000000000000
const INDEXED_BIT: i64      = 0x0800000000000000    // CFG_FLAG_INDEXED << 56

// ASCII bitmasks (0..63 and 64..127) for zero-memory-load character tests
const BARE_LO: i64  = 0x03FF200000000000 // '-', '0'..'9'
const BARE_HI: i64  = 0x07FFFFFE87FFFFFE // 'A'..'Z', '_', 'a'..'z'
const DELIM_LO: i64 = 0x0000100900002600 // '\t', '\n', '\r', ' ', '#', ','
const DELIM_HI: i64 = 0x2000000020000000 // ']', '}'

// ---------------------------------------------------------------------------
// Inline Bit-Packing & Character Classification Helpers
// ---------------------------------------------------------------------------
@inline
fn cfg_key_off(meta: i64) -> i64 { meta & MASK28 }

@inline
fn cfg_key_len_raw(meta: i64) -> i64 { bits.lshr(meta, 28) & 0xFF }

@inline
fn cfg_next(meta: i64) -> i64 { bits.lshr(meta, 36) }

@inline
fn cfg_kind(val: i64) -> i64 { bits.lshr(val, 60) }

@inline
fn cfg_first(val: i64) -> i64 { val & MASK28 }

@inline
fn cfg_last(val: i64) -> i64 { bits.lshr(val, 28) & MASK28 }

@inline
fn cfg_flags(val: i64) -> i64 { bits.lshr(val, 56) & 0xF }

@inline
fn cfg_str_off(val: i64) -> i64 { val & MASK28 }

@inline
fn cfg_str_len(val: i64) -> i64 { bits.lshr(val, 28) & MASK28 }

@inline
fn cfg_str_in_arena(val: i64) -> i64 { bits.lshr(val, 56) & 1 }

@inline
fn cfg_str_style(val: i64) -> i64 { bits.lshr(val, 57) & 7 }

@inline
fn cfg_pack_cont(kind: i64, first: i64, last: i64, flags: i64) -> i64 {
    (kind << 60) | ((flags & 0xF) << 56) | ((last & MASK28) << 28) | (first & MASK28)
}

@inline
fn cfg_pack_str(kind: i64, off: i64, len: i64, in_arena: i64, style: i64) -> i64 {
    (kind << 60) | ((style & 7) << 57) | ((in_arena & 1) << 56) | ((len & MASK28) << 28) | (off & MASK28)
}

@inline
fn cfg_pack_seg(off: i64, len: i64, in_arena: i64) -> i64 {
    ((in_arena & 1) << 56) | ((len & MASK28) << 28) | (off & MASK28)
}

@inline
fn cfg_seg_off(seg: i64) -> i64 { seg & MASK28 }

@inline
fn cfg_seg_len(seg: i64) -> i64 { bits.lshr(seg, 28) & MASK28 }

@inline
fn cfg_seg_arena(seg: i64) -> i64 { bits.lshr(seg, 56) & 1 }

@inline
fn cfg_pack_int(mut nums: Vec, v: i64) -> i64 {
    let top = v >> 58
    if hint.likely(top == 0 || top == -1) {
        return (CFG_INT << 60) | (v & MASK59)
    }
    let idx = nums.len()
    nums.push(v)
    (CFG_INT << 60) | (1 << 59) | (idx & MASK28)
}

@inline
fn cfg_pack_float_bits(mut nums: Vec, fbits: i64) -> i64 {
    let idx = nums.len()
    nums.push(fbits)
    (CFG_FLOAT << 60) | (idx & MASK28)
}

@inline
fn cfg_int_val(val: i64, nums: Vec) -> i64 {
    if hint.likely((val & (1 << 59)) == 0) {
        return (val << 5) >> 5
    }
    nums[val & MASK28]
}

@inline
fn is_bare(b: i64) -> bool {
    if hint.unlikely(b >= 128) { return false }
    let m = if b < 64 { BARE_LO } else { BARE_HI }
    (bits.lshr(m, b & 63) & 1) != 0
}

@inline
fn is_delim(b: i64) -> bool {
    if hint.unlikely(b >= 128) { return false }
    let m = if b < 64 { DELIM_LO } else { DELIM_HI }
    (bits.lshr(m, b & 63) & 1) != 0
}

@inline
fn hex_nibble(b: i64) -> i64 {
    if b >= 48 && b <= 57 { return b - 48 }
    let lo = b | 32
    if lo >= 97 && lo <= 102 { return lo - 87 }
    -1
}

// ---------------------------------------------------------------------------
// Portable 256-bit Hardware SIMD Scanners (zero-copy directly on raw `sp`)
// ---------------------------------------------------------------------------
@hot
@inline
fn scan_eol(sp: i64, start: i64, end: i64) -> i64 {
    let v_lf = u8x32.splat(10)
    let v_cr = u8x32.splat(13)
    var p = start
    while p + 32 <= end {
        let ch = __mem.load_u8x32(sp, p)
        let hit = ch.eq(v_lf) | ch.eq(v_cr)
        if hit.any() { return p + hit.first_set() }
        p += 32
    }
    while p < end {
        let b = __mem.load_u8(sp, p)
        if b == 10 || b == 13 { return p }
        p += 1
    }
    end
}

@hot
@inline
fn scan_dq(sp: i64, start: i64, end: i64) -> i64 {
    let v_q = u8x32.splat(34)
    let v_bs = u8x32.splat(92)
    let v_c = u8x32.splat(32)
    var p = start
    while p + 32 <= end {
        let ch = __mem.load_u8x32(sp, p)
        let hit = ch.eq(v_q) | ch.eq(v_bs) | ch.lt(v_c)
        if hit.any() { return p + hit.first_set() }
        p += 32
    }
    while p < end {
        let b = __mem.load_u8(sp, p)
        if b == 34 || b == 92 || b < 32 { return p }
        p += 1
    }
    end
}

@hot
@inline
fn scan_sq(sp: i64, start: i64, end: i64) -> i64 {
    let v_q = u8x32.splat(39)
    let v_c = u8x32.splat(32)
    var p = start
    while p + 32 <= end {
        let ch = __mem.load_u8x32(sp, p)
        let hit = ch.eq(v_q) | ch.lt(v_c)
        if hit.any() { return p + hit.first_set() }
        p += 32
    }
    while p < end {
        let b = __mem.load_u8(sp, p)
        if b == 39 || b < 32 { return p }
        p += 1
    }
    end
}

@inline
fn skip_ws(sp: i64, start: i64, end: i64) -> i64 {
    var p = start
    while p < end {
        let b = __mem.load_u8(sp, p)
        if b == 32 || b == 9 { p += 1 } else { break }
    }
    p
}

@inline
fn skip_ws_nl_comments(sp: i64, start: i64, end: i64) -> i64 {
    var p = start
    while p < end {
        let b = __mem.load_u8(sp, p)
        if b == 32 || b == 9 || b == 10 || b == 13 {
            p += 1
        } else if b == 35 {
            p = scan_eol(sp, p + 1, end)
        } else {
            break
        }
    }
    p
}

@inline
fn skip_line_end(sp: i64, start: i64, end: i64, mut ok: bool) -> i64 {
    var p = skip_ws(sp, start, end)
    if p < end && __mem.load_u8(sp, p) == 35 { p = scan_eol(sp, p + 1, end) }
    if p >= end { ok = true; return p }
    let b = __mem.load_u8(sp, p)
    if b == 10 { ok = true; return p + 1 }
    if b == 13 {
        p += 1
        if p < end && __mem.load_u8(sp, p) == 10 { p += 1 }
        ok = true
        return p
    }
    ok = false
    p
}

// ---------------------------------------------------------------------------
// Inline Slice Equality, 8-Byte-Packed SplitMix Hash & Lazy Hash Index
// ---------------------------------------------------------------------------
@inline
fn eq_ptr_ptr(ap: i64, a: i64, bp: i64, b: i64, len: i64) -> bool {
    if len == 0 { return true }
    var i: i64 = 0
    while i + 8 <= len {
        if __mem.load_i64(ap, a + i) != __mem.load_i64(bp, b + i) { return false }
        i += 8
    }
    if i + 4 <= len {
        if __mem.load_u32(ap, a + i) != __mem.load_u32(bp, b + i) { return false }
        i += 4
    }
    while i < len {
        if __mem.load_u8(ap, a + i) != __mem.load_u8(bp, b + i) { return false }
        i += 1
    }
    true
}

@inline
fn eq_src_src(sp: i64, a: i64, b: i64, len: i64) -> bool {
    eq_ptr_ptr(sp, a, sp, b, len)
}

@inline
fn eq_src_str(sp: i64, off: i64, k: str, len: i64) -> bool {
    eq_ptr_ptr(sp, off, __mem.ptr_of(k), 0, len)
}

@inline
fn hash_bytes_ptr(parent: i64, sp: i64, off: i64, len: i64) -> i64 {
    var h = bits.mul_wrap(parent, -7046029254386353131) ^ (len << 56)
    var i: i64 = 0
    while i + 8 <= len {
        h = bits.mul_wrap(h ^ __mem.load_i64(sp, off + i), -7046029254386353131)
        i += 8
    }
    if i + 4 <= len {
        h = bits.mul_wrap(h ^ __mem.load_u32(sp, off + i), -7046029254386353131)
        i += 4
    }
    if i < len {
        let p = off + i
        var tail: i64 = __mem.load_u8(sp, p)
        if i + 1 < len { tail = tail | (__mem.load_u8(sp, p + 1) << 8) }
        if i + 2 < len { tail = tail | (__mem.load_u8(sp, p + 2) << 16) }
        h = bits.mul_wrap(h ^ tail, -7046029254386353131)
    }
    h = bits.mul_wrap(h ^ bits.lshr(h, 30), -4658895280553007687)
    h ^ bits.lshr(h, 27)
}

// ---------------------------------------------------------------------------
// Flat Arena Node Helpers (compact, zero-bounds-check raw-pointer hot ops)
// ---------------------------------------------------------------------------
@inline
fn alloc_node(mut nodes: Vec[CfgNode], val: i64) -> i64 {
    let hdr = __mem.ptr_of(nodes)
    let id = __mem.load_i64(hdr, 8)
    let cap = __mem.load_i64(hdr, 16)
    if hint.likely(id < cap) {
        let data = __mem.load_i64(hdr, 0)
        let off = id << 4
        __mem.store_i64(data, off, 0)
        __mem.store_i64(data, off + 8, val)
        __mem.store_i64(hdr, 8, id + 1)
        return id
    }
    nodes.push(CfgNode { meta: 0, val: val })
    id
}

@inline
fn alloc_node_kv(mut nodes: Vec[CfgNode], meta: i64, val: i64) -> i64 {
    let hdr = __mem.ptr_of(nodes)
    let id = __mem.load_i64(hdr, 8)
    let cap = __mem.load_i64(hdr, 16)
    if hint.likely(id < cap) {
        let data = __mem.load_i64(hdr, 0)
        let off = id << 4
        __mem.store_i64(data, off, meta)
        __mem.store_i64(data, off + 8, val)
        __mem.store_i64(hdr, 8, id + 1)
        return id
    }
    nodes.push(CfgNode { meta: meta, val: val })
    id
}

@cold
fn node_set_key_long(doc: TomlDoc, nid: i64, off: i64, len: i64, in_arena: i64) {
    var nums = doc.nums
    let idx = nums.len()
    nums.push(cfg_pack_seg(off, len, in_arena))
    let ndata = __mem.load_i64(__mem.ptr_of(doc.nodes), 0)
    let noff = nid << 4
    let m = __mem.load_i64(ndata, noff)
    __mem.store_i64(ndata, noff, (m & META_KEEP_NXT) | (CFG_KEY_LONG << 28) | (idx & MASK28))
}

@inline
fn node_set_key(doc: TomlDoc, nid: i64, off: i64, len: i64, in_arena: i64) {
    if hint.likely(in_arena == 0 && len < CFG_KEY_IN_ARENA && off <= MASK28) {
        let ndata = __mem.load_i64(__mem.ptr_of(doc.nodes), 0)
        let noff = nid << 4
        let m = __mem.load_i64(ndata, noff)
        __mem.store_i64(ndata, noff, (m & META_KEEP_NXT) | ((len & 0xFF) << 28) | (off & MASK28))
    } else {
        node_set_key_long(doc, nid, off, len, in_arena)
    }
}

@inline
fn container_append(mut nodes: Vec[CfgNode], parent: i64, child: i64) {
    let ndata = __mem.load_i64(__mem.ptr_of(nodes), 0)
    let poff = (parent << 4) + 8
    let pv = __mem.load_i64(ndata, poff)
    let last = cfg_last(pv)
    let c28 = child & MASK28
    if last == 0 {
        __mem.store_i64(ndata, poff, (pv & VAL_KEEP_TOP) | (c28 << 28) | c28)
    } else {
        let loff = last << 4
        let lm = __mem.load_i64(ndata, loff)
        __mem.store_i64(ndata, loff, (lm & META_KEEP_KEY) | (c28 << 36))
        __mem.store_i64(ndata, poff, (pv & VAL_KEEP_TOP_F) | (c28 << 28))
    }
}

// ---------------------------------------------------------------------------
// Out-of-Line Hash Index & General Table Lookup (keeps TomlDoc.parse tiny!)
// ---------------------------------------------------------------------------
fn node_key_eq_seg(doc: TomlDoc, meta: i64, koff: i64, klen: i64, k_arena: i64) -> bool {
    let sp = __mem.ptr_of(doc.src)
    let raw_kl = cfg_key_len_raw(meta)
    if hint.likely(raw_kl < CFG_KEY_IN_ARENA) {
        if raw_kl != klen { return false }
        if hint.likely(k_arena == 0) {
            return eq_ptr_ptr(sp, cfg_key_off(meta), sp, koff, klen)
        }
        let ap = __mem.load_i64(__mem.ptr_of(doc.arena), 0)
        return eq_ptr_ptr(ap, koff, sp, cfg_key_off(meta), klen)
    }
    let e = doc.nums[cfg_key_off(meta)]
    let elen = cfg_seg_len(e)
    if elen != klen { return false }
    let eoff = cfg_seg_off(e)
    let e_ar = cfg_seg_arena(e)
    let ap = __mem.load_i64(__mem.ptr_of(doc.arena), 0)
    let p0 = if e_ar == 0 { sp } else { ap }
    let p1 = if k_arena == 0 { sp } else { ap }
    eq_ptr_ptr(p0, eoff, p1, koff, klen)
}

fn hash_node_key(doc: TomlDoc, parent: i64, meta: i64) -> i64 {
    let sp = __mem.ptr_of(doc.src)
    let raw_kl = cfg_key_len_raw(meta)
    if hint.likely(raw_kl < CFG_KEY_IN_ARENA) {
        return hash_bytes_ptr(parent, sp, cfg_key_off(meta), raw_kl)
    }
    let e = doc.nums[cfg_key_off(meta)]
    let eoff = cfg_seg_off(e)
    let elen = cfg_seg_len(e)
    if cfg_seg_arena(e) == 0 { return hash_bytes_ptr(parent, sp, eoff, elen) }
    hash_bytes_ptr(parent, __mem.load_i64(__mem.ptr_of(doc.arena), 0), eoff, elen)
}

@cold
fn ht_grow(doc: TomlDoc, min_cap: i64) {
    let sp = __mem.ptr_of(doc.src)
    var ht = doc.ht
    let ht_hdr = __mem.ptr_of(ht)
    let olen = __mem.load_i64(ht_hdr, 8)
    var ocap: i64 = 0
    var used: i64 = 0
    if olen > 1 {
        ocap = olen - 1
        used = __mem.load_i64(__mem.load_i64(ht_hdr, 0), ocap << 3)
    }
    var ncap: i64 = 64
    if ocap > 0 { ncap = ocap * 2 }
    while ncap < min_cap { ncap = ncap * 2 }
    let nmask = ncap - 1

    if ocap == 0 {
        ht.reserve(ncap + 1)
        let hdata = __mem.load_i64(ht_hdr, 0)
        __mem.memset(hdata, 0, (ncap + 1) << 3)
        __mem.store_i64(ht_hdr, 8, ncap + 1)
        return
    }

    var old_copy = Vec.with_capacity(used)
    let odata = __mem.load_i64(ht_hdr, 0)
    var i: i64 = 0
    while i < ocap {
        let ent = __mem.load_i64(odata, i << 3)
        if ent != 0 { old_copy.push(ent) }
        i += 1
    }
    ht.clear()
    ht.reserve(ncap + 1)
    let hdata = __mem.load_i64(ht_hdr, 0)
    __mem.memset(hdata, 0, (ncap + 1) << 3)
    __mem.store_i64(ht_hdr, 8, ncap + 1)

    let ndata = __mem.load_i64(__mem.ptr_of(doc.nodes), 0)
    let oc_data = __mem.load_i64(__mem.ptr_of(old_copy), 0)
    let nent = old_copy.len()
    i = 0
    while i < nent {
        let ent = __mem.load_i64(oc_data, i << 3)
        let pid = bits.lshr(ent, 32)
        let nid = ent & 0xFFFFFFFF
        let m = __mem.load_i64(ndata, nid << 4)
        let rkl = cfg_key_len_raw(m)
        let h = if hint.likely(rkl < CFG_KEY_IN_ARENA) {
            hash_bytes_ptr(pid, sp, cfg_key_off(m), rkl)
        } else {
            hash_node_key(doc, pid, m)
        }
        var pos = h & nmask
        while __mem.load_i64(hdata, pos << 3) != 0 { pos = (pos + 1) & nmask }
        __mem.store_i64(hdata, pos << 3, ent)
        i += 1
    }
    __mem.store_i64(hdata, ncap << 3, used)
}

fn ht_put_seg(doc: TomlDoc, parent: i64, nid: i64, koff: i64, klen: i64, k_arena: i64) {
    let sp = __mem.ptr_of(doc.src)
    let ht_hdr = __mem.ptr_of(doc.ht)
    let hlen = __mem.load_i64(ht_hdr, 8)
    var cap: i64 = 0
    var used: i64 = 0
    if hlen > 1 {
        cap = hlen - 1
        used = __mem.load_i64(__mem.load_i64(ht_hdr, 0), cap << 3)
    }
    if hint.unlikely((used + 1) * 4 >= cap * 3) {
        ht_grow(doc, used * 2 + 64)
        cap = __mem.load_i64(ht_hdr, 8) - 1
        used = __mem.load_i64(__mem.load_i64(ht_hdr, 0), cap << 3)
    }
    let hdata = __mem.load_i64(ht_hdr, 0)
    let ndata = __mem.load_i64(__mem.ptr_of(doc.nodes), 0)
    let mask = cap - 1
    let kp = if hint.likely(k_arena == 0) { sp } else { __mem.load_i64(__mem.ptr_of(doc.arena), 0) }
    var pos = hash_bytes_ptr(parent, kp, koff, klen) & mask
    let p_hi = parent << 32
    while true {
        let ent = __mem.load_i64(hdata, pos << 3)
        if ent == 0 {
            __mem.store_i64(hdata, pos << 3, p_hi | nid)
            __mem.store_i64(hdata, cap << 3, used + 1)
            return
        }
        if bits.lshr(ent, 32) == parent {
            let enid = ent & 0xFFFFFFFF
            let em = __mem.load_i64(ndata, enid << 4)
            if node_key_eq_seg(doc, em, koff, klen, k_arena) {
                __mem.store_i64(hdata, pos << 3, p_hi | nid)
                return
            }
        }
        pos = (pos + 1) & mask
    }
}

@cold
fn table_promote_ht(doc: TomlDoc, parent: i64) {
    let ndata = __mem.load_i64(__mem.ptr_of(doc.nodes), 0)
    let poff = (parent << 4) + 8
    let pv = __mem.load_i64(ndata, poff)
    if (pv & INDEXED_BIT) != 0 { return }
    __mem.store_i64(ndata, poff, pv | INDEXED_BIT)
    let nums = doc.nums
    var cur = cfg_first(pv)
    while cur != 0 {
        let m = __mem.load_i64(ndata, cur << 4)
        let raw_kl = cfg_key_len_raw(m)
        if hint.likely(raw_kl < CFG_KEY_IN_ARENA) {
            ht_put_seg(doc, parent, cur, cfg_key_off(m), raw_kl, 0)
        } else {
            let e = nums[cfg_key_off(m)]
            ht_put_seg(doc, parent, cur, cfg_seg_off(e), cfg_seg_len(e), cfg_seg_arena(e))
        }
        cur = cfg_next(m)
    }
}

fn table_find_ht(doc: TomlDoc, parent: i64, koff: i64, klen: i64, k_arena: i64) -> i64 {
    let sp = __mem.ptr_of(doc.src)
    let ht_hdr = __mem.ptr_of(doc.ht)
    let hdata = __mem.load_i64(ht_hdr, 0)
    let mask = __mem.load_i64(ht_hdr, 8) - 2
    let ndata = __mem.load_i64(__mem.ptr_of(doc.nodes), 0)
    let kp = if hint.likely(k_arena == 0) { sp } else { __mem.load_i64(__mem.ptr_of(doc.arena), 0) }
    var pos = hash_bytes_ptr(parent, kp, koff, klen) & mask
    loop {
        let ent = __mem.load_i64(hdata, pos << 3)
        if ent == 0 { return 0 }
        if bits.lshr(ent, 32) == parent {
            let nid = ent & 0xFFFFFFFF
            let m = __mem.load_i64(ndata, nid << 4)
            let raw_kl = cfg_key_len_raw(m)
            if hint.likely(k_arena == 0 && raw_kl < CFG_KEY_IN_ARENA) {
                if raw_kl == klen && eq_ptr_ptr(sp, cfg_key_off(m), sp, koff, klen) { return nid }
            } else if node_key_eq_seg(doc, m, koff, klen, k_arena) {
                return nid
            }
        }
        pos = (pos + 1) & mask
    }
}

// Single-probe lookup for indexed tables during parse: returns found nid (>0) or -(empty_slot + 1) (<0)
@inline
fn table_find_ht_slot(doc: TomlDoc, parent: i64, koff: i64, klen: i64) -> i64 {
    let sp = __mem.ptr_of(doc.src)
    let ht_hdr = __mem.ptr_of(doc.ht)
    let hdata = __mem.load_i64(ht_hdr, 0)
    let mask = __mem.load_i64(ht_hdr, 8) - 2
    let ndata = __mem.load_i64(__mem.ptr_of(doc.nodes), 0)
    var pos = hash_bytes_ptr(parent, sp, koff, klen) & mask
    loop {
        let ent = __mem.load_i64(hdata, pos << 3)
        if ent == 0 { return 0 - pos - 1 }
        if bits.lshr(ent, 32) == parent {
            let nid = ent & 0xFFFFFFFF
            let m = __mem.load_i64(ndata, nid << 4)
            let raw_kl = cfg_key_len_raw(m)
            if hint.likely(raw_kl < CFG_KEY_IN_ARENA) {
                if raw_kl == klen && eq_ptr_ptr(sp, cfg_key_off(m), sp, koff, klen) { return nid }
            } else if node_key_eq_seg(doc, m, koff, klen, 0) {
                return nid
            }
        }
        pos = (pos + 1) & mask
    }
}

fn table_find_seg(doc: TomlDoc, parent: i64, koff: i64, klen: i64, k_arena: i64, mut out_steps: i64) -> i64 {
    let ndata = __mem.load_i64(__mem.ptr_of(doc.nodes), 0)
    let pv = __mem.load_i64(ndata, (parent << 4) + 8)
    if hint.unlikely((pv & INDEXED_BIT) != 0) {
        out_steps = 0
        return table_find_ht(doc, parent, koff, klen, k_arena)
    }
    let sp = __mem.ptr_of(doc.src)
    var cur = cfg_first(pv)
    var steps: i64 = 0
    if hint.likely(k_arena == 0 && klen < CFG_KEY_IN_ARENA) {
        let k0 = if klen > 0 { __mem.load_u8(sp, koff) } else { 0 }
        while cur != 0 {
            steps += 1
            let m = __mem.load_i64(ndata, cur << 4)
            let raw_kl = cfg_key_len_raw(m)
            if hint.likely(raw_kl < CFG_KEY_IN_ARENA) {
                if raw_kl == klen {
                    let eo = cfg_key_off(m)
                    if klen == 0 || (__mem.load_u8(sp, eo) == k0 && eq_ptr_ptr(sp, eo, sp, koff, klen)) {
                        out_steps = steps
                        return cur
                    }
                }
            } else if node_key_eq_seg(doc, m, koff, klen, 0) {
                out_steps = steps
                return cur
            }
            cur = cfg_next(m)
        }
        out_steps = steps
        return 0
    }
    while cur != 0 {
        steps += 1
        let m = __mem.load_i64(ndata, cur << 4)
        if node_key_eq_seg(doc, m, koff, klen, k_arena) {
            out_steps = steps
            return cur
        }
        cur = cfg_next(m)
    }
    out_steps = steps
    0
}

fn table_append_indexed(doc: TomlDoc, parent: i64, child: i64, koff: i64, klen: i64, k_arena: i64, prev_steps: i64) {
    var nodes = doc.nodes
    container_append(mut nodes, parent, child)
    let ndata = __mem.load_i64(__mem.ptr_of(nodes), 0)
    if hint.unlikely((__mem.load_i64(ndata, (parent << 4) + 8) & INDEXED_BIT) != 0) {
        ht_put_seg(doc, parent, child, koff, klen, k_arena)
    } else if hint.unlikely(prev_steps >= 16) {
        table_promote_ht(doc, parent)
    }
}

fn table_find_str_slice(doc: TomlDoc, parent: i64, kp: i64, k_off: i64, klen: i64) -> i64 {
    let ndata = __mem.load_i64(__mem.ptr_of(doc.nodes), 0)
    let sp = __mem.ptr_of(doc.src)
    let pv = __mem.load_i64(ndata, (parent << 4) + 8)
    if hint.unlikely((pv & INDEXED_BIT) != 0) {
        let ht_hdr = __mem.ptr_of(doc.ht)
        let hdata = __mem.load_i64(ht_hdr, 0)
        let mask = __mem.load_i64(ht_hdr, 8) - 2
        var pos = hash_bytes_ptr(parent, kp, k_off, klen) & mask
        while true {
            let ent = __mem.load_i64(hdata, pos << 3)
            if ent == 0 { return 0 }
            if bits.lshr(ent, 32) == parent {
                let nid = ent & 0xFFFFFFFF
                let m = __mem.load_i64(ndata, nid << 4)
                let raw_kl = cfg_key_len_raw(m)
                if hint.likely(raw_kl < CFG_KEY_IN_ARENA) {
                    if raw_kl == klen {
                        let eo = cfg_key_off(m)
                        if klen == 0 || eq_ptr_ptr(sp, eo, kp, k_off, klen) { return nid }
                    }
                } else {
                    let e = doc.nums[cfg_key_off(m)]
                    if cfg_seg_len(e) == klen {
                        let eoff = cfg_seg_off(e)
                        let ep = if cfg_seg_arena(e) == 0 { sp } else { __mem.load_i64(__mem.ptr_of(doc.arena), 0) }
                        if eq_ptr_ptr(ep, eoff, kp, k_off, klen) { return nid }
                    }
                }
            }
            pos = (pos + 1) & mask
        }
    }
    var cur = cfg_first(pv)
    let k0 = if klen > 0 { __mem.load_u8(kp, k_off) } else { 0 }
    while cur != 0 {
        let m = __mem.load_i64(ndata, cur << 4)
        let raw_kl = cfg_key_len_raw(m)
        if hint.likely(raw_kl < CFG_KEY_IN_ARENA) {
            if raw_kl == klen {
                let eo = cfg_key_off(m)
                if klen == 0 || (__mem.load_u8(sp, eo) == k0 && eq_ptr_ptr(sp, eo, kp, k_off, klen)) { return cur }
            }
        } else {
            let e = doc.nums[cfg_key_off(m)]
            if cfg_seg_len(e) == klen {
                let eoff = cfg_seg_off(e)
                let ep = if cfg_seg_arena(e) == 0 { sp } else { __mem.load_i64(__mem.ptr_of(doc.arena), 0) }
                if eq_ptr_ptr(ep, eoff, kp, k_off, klen) { return cur }
            }
        }
        cur = cfg_next(m)
    }
    0
}

// ---------------------------------------------------------------------------
// UTF-8 Emitter, String Unescaper & Fast IEEE-754 Decimal Float Parser
// ---------------------------------------------------------------------------
@inline
fn push_utf8(mut out: Bytes, cp: i64) {
    if cp < 0x80 {
        out.push(cp)
    } else if cp < 0x800 {
        out.push(0xC0 | (cp >> 6))
        out.push(0x80 | (cp & 0x3F))
    } else if cp < 0x10000 {
        out.push(0xE0 | (cp >> 12))
        out.push(0x80 | ((cp >> 6) & 0x3F))
        out.push(0x80 | (cp & 0x3F))
    } else if cp <= 0x10FFFF {
        out.push(0xF0 | (cp >> 18))
        out.push(0x80 | ((cp >> 12) & 0x3F))
        out.push(0x80 | ((cp >> 6) & 0x3F))
        out.push(0x80 | (cp & 0x3F))
    }
}

fn unescape_into_bytes(sp: i64, off: i64, len: i64, style: i64, mut out: Bytes) {
    out.reserve(len)
    var i: i64 = 0
    while i < len {
        let ch = __mem.load_u8(sp, off + i)
        if ch == 92 && i + 1 < len {
            i += 1
            let e = __mem.load_u8(sp, off + i)
            if style == CFG_STYLE_ML_TOML && (e == 32 || e == 9 || e == 13 || e == 10) {
                while i < len {
                    let w = __mem.load_u8(sp, off + i)
                    if w == 32 || w == 9 || w == 13 || w == 10 { i += 1 } else { break }
                }
                continue
            }
            if e == 98 { out.push(8) }
            else if e == 116 { out.push(9) }
            else if e == 110 { out.push(10) }
            else if e == 102 { out.push(12) }
            else if e == 114 { out.push(13) }
            else if e == 34 { out.push(34) }
            else if e == 92 { out.push(92) }
            else if e == 117 && i + 4 < len {
                let h0 = hex_nibble(__mem.load_u8(sp, off + i + 1))
                let h1 = hex_nibble(__mem.load_u8(sp, off + i + 2))
                let h2 = hex_nibble(__mem.load_u8(sp, off + i + 3))
                let h3 = hex_nibble(__mem.load_u8(sp, off + i + 4))
                if h0 >= 0 && h1 >= 0 && h2 >= 0 && h3 >= 0 {
                    push_utf8(mut out, (h0 << 12) | (h1 << 8) | (h2 << 4) | h3)
                    i += 4
                } else {
                    out.push(117)
                }
            } else if e == 85 && i + 8 < len {
                var cp: i64 = 0
                var ok = true
                var k: i64 = 1
                while k <= 8 {
                    let h = hex_nibble(__mem.load_u8(sp, off + i + k))
                    if h < 0 { ok = false; break }
                    cp = (cp << 4) | h
                    k += 1
                }
                if ok && cp <= 0x10FFFF {
                    push_utf8(mut out, cp)
                    i += 8
                } else {
                    out.push(85)
                }
            } else {
                out.push(e)
            }
            i += 1
        } else {
            out.push(ch)
            i += 1
        }
    }
}

@inline
fn pow10_exact(e: i64) -> f64 {
    var r: f64 = 1.0
    if (e & 1) != 0 { r = r * 10.0 }
    if (e & 2) != 0 { r = r * 100.0 }
    if (e & 4) != 0 { r = r * 10000.0 }
    if (e & 8) != 0 { r = r * 100000000.0 }
    if (e & 16) != 0 { r = r * 10000000000000000.0 }
    r
}

fn parse_f64_slice(sp: i64, start: i64, len: i64, mut out_bits: i64) -> bool {
    if len <= 0 { return false }
    var i: i64 = 0
    var neg = false
    let c0 = __mem.load_u8(sp, start)
    if c0 == 45 { neg = true; i = 1 }
    else if c0 == 43 { i = 1 }
    if i >= len { return false }

    var mant: i64 = 0
    var digits: i64 = 0
    var frac_digits: i64 = 0
    var has_dot = false
    var has_exp = false
    var overflow_mant = false
    var prev_us = false

    while i < len {
        let c = __mem.load_u8(sp, start + i)
        if c >= 48 && c <= 57 {
            prev_us = false
            if digits < 18 { mant = mant * 10 + (c - 48) }
            else { overflow_mant = true }
            digits += 1
            i += 1
        } else if c == 95 {
            if digits == 0 || prev_us { return false }
            prev_us = true
            i += 1
        } else {
            break
        }
    }
    if prev_us || digits == 0 { return false }

    if i < len && __mem.load_u8(sp, start + i) == 46 {
        has_dot = true
        i += 1
        var fstart: i64 = 0
        while i < len {
            let c = __mem.load_u8(sp, start + i)
            if c >= 48 && c <= 57 {
                prev_us = false
                if digits < 18 {
                    mant = mant * 10 + (c - 48)
                    frac_digits += 1
                } else {
                    overflow_mant = true
                }
                digits += 1
                fstart += 1
                i += 1
            } else if c == 95 {
                if fstart == 0 || prev_us { return false }
                prev_us = true
                i += 1
            } else {
                break
            }
        }
        if prev_us || fstart == 0 { return false }
    }

    var exp_val: i64 = 0
    if i < len {
        let ec = __mem.load_u8(sp, start + i)
        if ec == 101 || ec == 69 {
            has_exp = true
            i += 1
            var eneg = false
            if i < len {
                let sc = __mem.load_u8(sp, start + i)
                if sc == 45 || sc == 43 {
                    eneg = (sc == 45)
                    i += 1
                }
            }
            var edig: i64 = 0
            prev_us = false
            while i < len {
                let c = __mem.load_u8(sp, start + i)
                if c >= 48 && c <= 57 {
                    prev_us = false
                    if exp_val < 10000 { exp_val = exp_val * 10 + (c - 48) }
                    edig += 1
                    i += 1
                } else if c == 95 {
                    if edig == 0 || prev_us { return false }
                    prev_us = true
                    i += 1
                } else {
                    break
                }
            }
            if edig == 0 || prev_us { return false }
            if eneg { exp_val = 0 - exp_val }
        }
    }
    if i != len { return false }
    if !has_dot && !has_exp { return false }

    let total_exp = exp_val - frac_digits
    if hint.likely(!overflow_mant && total_exp >= -22 && total_exp <= 22) {
        var d: f64 = mant as f64
        if total_exp > 0 { d = d * pow10_exact(total_exp) }
        else if total_exp < 0 { d = d / pow10_exact(0 - total_exp) }
        if neg { d = 0.0 - d }
        out_bits = math.f64_to_bits(d)
        return true
    }

    var tmp = Bytes.with_capacity(len)
    var k: i64 = 0
    while k < len {
        let ch = __mem.load_u8(sp, start + k)
        if ch != 95 { tmp.push(ch) }
        k += 1
    }
    out_bits = str.parse_f64_bits(tmp.to_str())
    true
}

// ---------------------------------------------------------------------------
// Strict TOML v1.0.0 Parser (all helpers take compact `doc: TomlDoc` -> 1 reg!)
// ---------------------------------------------------------------------------
fn parse_key_seg(doc: TomlDoc, start: i64, mut out_seg: i64) -> i64 {
    let sp = __mem.ptr_of(doc.src)
    let end = doc.src_len
    if start >= end { return -1 }
    var p = start
    let c = __mem.load_u8(sp, p)
    if hint.likely(is_bare(c)) {
        let st = p
        p += 1
        while p < end && is_bare(__mem.load_u8(sp, p)) { p += 1 }
        out_seg = cfg_pack_seg(st, p - st, 0)
        return p
    }
    if c == 34 {
        p += 1
        let st = p
        var has_esc = false
        while true {
            p = scan_dq(sp, p, end)
            if p >= end { return -1 }
            let ch = __mem.load_u8(sp, p)
            if ch == 34 {
                let rlen = p - st
                p += 1
                if !has_esc {
                    out_seg = cfg_pack_seg(st, rlen, 0)
                } else {
                    var arena = doc.arena
                    let aoff = arena.len()
                    unescape_into_bytes(sp, st, rlen, CFG_STYLE_DQ, mut arena)
                    out_seg = cfg_pack_seg(aoff, arena.len() - aoff, 1)
                }
                return p
            }
            if ch == 92 {
                has_esc = true
                p += 1
                if p >= end { return -1 }
                let e = __mem.load_u8(sp, p)
                p += 1
                if e == 98 || e == 116 || e == 110 || e == 102 || e == 114 || e == 34 || e == 92 { continue }
                if e == 117 {
                    if p + 4 > end { return -1 }
                    var k: i64 = 0
                    while k < 4 { if hex_nibble(__mem.load_u8(sp, p + k)) < 0 { return -1 }; k += 1 }
                    p += 4
                    continue
                }
                if e == 85 {
                    if p + 8 > end { return -1 }
                    var k: i64 = 0
                    while k < 8 { if hex_nibble(__mem.load_u8(sp, p + k)) < 0 { return -1 }; k += 1 }
                    p += 8
                    continue
                }
                return -1
            }
            if ch == 9 { p += 1; continue }
            return -1
        }
    }
    if c == 39 {
        p += 1
        let st = p
        while true {
            p = scan_sq(sp, p, end)
            if p >= end { return -1 }
            let ch = __mem.load_u8(sp, p)
            if ch == 39 {
                out_seg = cfg_pack_seg(st, p - st, 0)
                return p + 1
            }
            if ch == 9 { p += 1; continue }
            return -1
        }
    }
    -1
}

fn parse_key_path(doc: TomlDoc, start: i64, mut seg_buf: Vec) -> i64 {
    let sp = __mem.ptr_of(doc.src)
    let end = doc.src_len
    let base = seg_buf.len()
    var p = start
    while seg_buf.len() - base < 64 {
        p = skip_ws(sp, p, end)
        var seg: i64 = 0
        p = parse_key_seg(doc, p, mut seg)
        if p < 0 { return -1 }
        seg_buf.push(seg)
        p = skip_ws(sp, p, end)
        if p < end && __mem.load_u8(sp, p) == 46 {
            p += 1
            continue
        }
        break
    }
    if seg_buf.len() == base || (p < end && __mem.load_u8(sp, p) == 46) { return -1 }
    p
}

fn resolve_parent(doc: TomlDoc, start: i64, seg_buf: Vec, seg_base: i64, count: i64, via_header: bool) -> i64 {
    var nodes = doc.nodes
    var cur = start
    var i: i64 = 0
    while i < count {
        let seg = seg_buf[seg_base + i]
        let koff = cfg_seg_off(seg)
        let klen = cfg_seg_len(seg)
        let k_ar = cfg_seg_arena(seg)
        var steps: i64 = 0
        let hit = table_find_seg(doc, cur, koff, klen, k_ar, mut steps)
        if hit != 0 {
            let ndata = __mem.load_i64(__mem.ptr_of(nodes), 0)
            let hv = __mem.load_i64(ndata, (hit << 4) + 8)
            let hk = cfg_kind(hv)
            if hk == CFG_TABLE {
                if (cfg_flags(hv) & CFG_FLAG_INLINE) != 0 { return 0 }
                cur = hit
            } else if hk == CFG_ARRAY && (cfg_flags(hv) & CFG_FLAG_AOT) != 0 {
                if !via_header { return 0 }
                cur = cfg_last(hv)
                if cur == 0 { return 0 }
            } else {
                return 0
            }
        } else {
            let nt = alloc_node(mut nodes, cfg_pack_cont(CFG_TABLE, 0, 0, 0))
            node_set_key(doc, nt, koff, klen, k_ar)
            table_append_indexed(doc, cur, nt, koff, klen, k_ar, steps)
            cur = nt
        }
        i += 1
    }
    cur
}

@hot
fn parse_string(sp: i64, start: i64, end: i64, mut out_val: i64) -> i64 {
    var p = start
    if __mem.load_u8(sp, p) == 34 {
        if hint.unlikely(p + 2 < end && __mem.load_u8(sp, p + 1) == 34 && __mem.load_u8(sp, p + 2) == 34) {
            p += 3
            if p < end && __mem.load_u8(sp, p) == 13 && p + 1 < end && __mem.load_u8(sp, p + 1) == 10 { p += 2 }
            else if p < end && __mem.load_u8(sp, p) == 10 { p += 1 }
            let st = p
            var has_esc = false
            while p < end {
                p = scan_dq(sp, p, end)
                if p >= end { return -1 }
                let ch = __mem.load_u8(sp, p)
                if ch == 34 {
                    if p + 2 < end && __mem.load_u8(sp, p + 1) == 34 && __mem.load_u8(sp, p + 2) == 34 {
                        var qend = p + 3
                        while qend < end && __mem.load_u8(sp, qend) == 34 && (qend - (p + 3)) < 2 { qend += 1 }
                        let cend = qend - 3
                        let kind = if has_esc { CFG_STR_ESC } else { CFG_STR }
                        out_val = cfg_pack_str(kind, st, cend - st, 0, CFG_STYLE_ML_TOML)
                        return qend
                    }
                    p += 1
                    continue
                }
                if ch == 92 {
                    has_esc = true
                    p += 1
                    if p >= end { return -1 }
                    let e = __mem.load_u8(sp, p)
                    p += 1
                    if e == 32 || e == 9 || e == 13 || e == 10 {
                        var saw_nl = (e == 10 || e == 13)
                        while p < end {
                            let w = __mem.load_u8(sp, p)
                            if w == 32 || w == 9 || w == 13 || w == 10 {
                                if w == 10 || w == 13 { saw_nl = true }
                                p += 1
                            } else {
                                break
                            }
                        }
                        if !saw_nl { return -1 }
                        continue
                    }
                    if e == 98 || e == 116 || e == 110 || e == 102 || e == 114 || e == 34 || e == 92 { continue }
                    if e == 117 {
                        if p + 4 > end { return -1 }
                        var k: i64 = 0
                        while k < 4 { if hex_nibble(__mem.load_u8(sp, p + k)) < 0 { return -1 }; k += 1 }
                        p += 4
                        continue
                    }
                    if e == 85 {
                        if p + 8 > end { return -1 }
                        var k: i64 = 0
                        while k < 8 { if hex_nibble(__mem.load_u8(sp, p + k)) < 0 { return -1 }; k += 1 }
                        p += 8
                        continue
                    }
                    return -1
                }
                if ch == 9 || ch == 10 || ch == 13 { p += 1; continue }
                return -1
            }
            return -1
        }
        p += 1
        let st = p
        var has_esc = false
        while true {
            p = scan_dq(sp, p, end)
            if p >= end { return -1 }
            let ch = __mem.load_u8(sp, p)
            if hint.likely(ch == 34) {
                let kind = if has_esc { CFG_STR_ESC } else { CFG_STR }
                out_val = cfg_pack_str(kind, st, p - st, 0, CFG_STYLE_DQ)
                return p + 1
            }
            if ch == 92 {
                has_esc = true
                p += 1
                if p >= end { return -1 }
                let e = __mem.load_u8(sp, p)
                p += 1
                if e == 98 || e == 116 || e == 110 || e == 102 || e == 114 || e == 34 || e == 92 { continue }
                if e == 117 {
                    if p + 4 > end { return -1 }
                    var k: i64 = 0
                    while k < 4 { if hex_nibble(__mem.load_u8(sp, p + k)) < 0 { return -1 }; k += 1 }
                    p += 4
                    continue
                }
                if e == 85 {
                    if p + 8 > end { return -1 }
                    var k: i64 = 0
                    while k < 8 { if hex_nibble(__mem.load_u8(sp, p + k)) < 0 { return -1 }; k += 1 }
                    p += 8
                    continue
                }
                return -1
            }
            if ch == 9 { p += 1; continue }
            return -1
        }
    }
    // Literal string '...' or '''...'''
    if hint.unlikely(p + 2 < end && __mem.load_u8(sp, p + 1) == 39 && __mem.load_u8(sp, p + 2) == 39) {
        p += 3
        if p < end && __mem.load_u8(sp, p) == 13 && p + 1 < end && __mem.load_u8(sp, p + 1) == 10 { p += 2 }
        else if p < end && __mem.load_u8(sp, p) == 10 { p += 1 }
        let st = p
        while p < end {
            p = scan_sq(sp, p, end)
            if p >= end { return -1 }
            let ch = __mem.load_u8(sp, p)
            if ch == 39 {
                if p + 2 < end && __mem.load_u8(sp, p + 1) == 39 && __mem.load_u8(sp, p + 2) == 39 {
                    var qend = p + 3
                    while qend < end && __mem.load_u8(sp, qend) == 39 && (qend - (p + 3)) < 2 { qend += 1 }
                    let cend = qend - 3
                    out_val = cfg_pack_str(CFG_STR, st, cend - st, 0, CFG_STYLE_PLAIN)
                    return qend
                }
                p += 1
                continue
            }
            if ch == 9 || ch == 10 || ch == 13 { p += 1; continue }
            return -1
        }
        return -1
    }
    p += 1
    let st = p
    loop {
        p = scan_sq(sp, p, end)
        if p >= end { return -1 }
        let ch = __mem.load_u8(sp, p)
        if hint.likely(ch == 39) {
            out_val = cfg_pack_str(CFG_STR, st, p - st, 0, CFG_STYLE_PLAIN)
            return p + 1
        }
        if ch == 9 { p += 1; continue }
        return -1
    }
}

@hot
fn parse_scalar(sp: i64, start: i64, end: i64, mut nums: Vec, mut out_val: i64) -> i64 {
    if start >= end { return -1 }
    var p = start
    let c0 = __mem.load_u8(sp, p)
    if c0 >= 49 && c0 <= 57 {
        var uv: i64 = c0 - 48
        var q = p + 1
        var digits: i64 = 1
        while q < end && digits < 18 {
            let d = __mem.load_u8(sp, q) - 48
            if d >= 0 && d <= 9 {
                uv = uv * 10 + d
                q += 1
                digits += 1
            } else {
                break
            }
        }
        if hint.likely(q >= end || is_delim(__mem.load_u8(sp, q))) {
            out_val = (CFG_INT << 60) | (uv & MASK59)
            return q
        }
    } else if c0 == 48 && (p + 1 >= end || is_delim(__mem.load_u8(sp, p + 1))) {
        out_val = CFG_INT << 60
        return p + 1
    } else if c0 == 116 && p + 4 <= end && __mem.load_u32(sp, p) == 0x65757274 && (p + 4 >= end || is_delim(__mem.load_u8(sp, p + 4))) {
        out_val = (CFG_BOOL << 60) | 1
        return p + 4
    } else if c0 == 102 && p + 5 <= end && __mem.load_u32(sp, p) == 0x736C6166 && __mem.load_u8(sp, p + 4) == 101 && (p + 5 >= end || is_delim(__mem.load_u8(sp, p + 5))) {
        out_val = CFG_BOOL << 60
        return p + 5
    }

    let st = p
    while p < end && !is_delim(__mem.load_u8(sp, p)) { p += 1 }
    var len = p - st
    if len == 0 { return -1 }

    if len == 4 && eq_src_str(sp, st, "true", 4) { out_val = (CFG_BOOL << 60) | 1; return p }
    if len == 5 && eq_src_str(sp, st, "false", 5) { out_val = CFG_BOOL << 60; return p }

    if (len == 3 && eq_src_str(sp, st, "inf", 3)) || (len == 4 && eq_src_str(sp, st, "+inf", 4)) {
        out_val = cfg_pack_float_bits(mut nums, F64_POS_INF)
        return p
    }
    if len == 4 && eq_src_str(sp, st, "-inf", 4) {
        out_val = cfg_pack_float_bits(mut nums, F64_NEG_INF)
        return p
    }
    if (len == 3 && eq_src_str(sp, st, "nan", 3)) || (len == 4 && (eq_src_str(sp, st, "+nan", 4) || eq_src_str(sp, st, "-nan", 4))) {
        out_val = cfg_pack_float_bits(mut nums, F64_QNAN)
        return p
    }

    if (len >= 10 && __mem.load_u8(sp, st + 4) == 45 && __mem.load_u8(sp, st + 7) == 45 && c0 >= 48 && c0 <= 57) ||
       (len >= 8 && __mem.load_u8(sp, st + 2) == 58 && __mem.load_u8(sp, st + 5) == 58 && c0 >= 48 && c0 <= 57)
    {
        if len == 10 && p + 6 <= end && __mem.load_u8(sp, p) == 32 && __mem.load_u8(sp, p + 1) >= 48 && __mem.load_u8(sp, p + 1) <= 57 && __mem.load_u8(sp, p + 3) == 58 {
            p += 1
            while p < end && !is_delim(__mem.load_u8(sp, p)) { p += 1 }
            len = p - st
        }
        out_val = cfg_pack_str(CFG_DATETIME, st, len, 0, CFG_STYLE_PLAIN)
        return p
    }

    if len >= 3 && c0 == 48 {
        let c1 = __mem.load_u8(sp, st + 1)
        if c1 == 120 || c1 == 111 || c1 == 98 {
            let base = if c1 == 120 { 16 } else if c1 == 111 { 8 } else { 2 }
            var uv: i64 = 0
            var digs: i64 = 0
            var prev_us = false
            var i: i64 = 2
            while i < len {
                let c = __mem.load_u8(sp, st + i)
                if c == 95 {
                    if digs == 0 || prev_us { return -1 }
                    prev_us = true
                    i += 1
                    continue
                }
                prev_us = false
                let d = hex_nibble(c)
                if d < 0 || d >= base { return -1 }
                uv = bits.add_wrap(bits.mul_wrap(uv, base), d)
                digs += 1
                i += 1
            }
            if digs == 0 || prev_us { return -1 }
            out_val = cfg_pack_int(mut nums, uv)
            return p
        }
    }

    var i: i64 = 0
    var neg = false
    if c0 == 45 { neg = true; i = 1 }
    else if c0 == 43 { i = 1 }
    if i < len {
        let ci = __mem.load_u8(sp, st + i)
        if ci >= 48 && ci <= 57 {
            var is_flt = false
            var k = i
            while k < len {
                let ck = __mem.load_u8(sp, st + k)
                if ck == 46 || ck == 101 || ck == 69 { is_flt = true; break }
                k += 1
            }
            if !is_flt {
                if ci == 48 && i + 1 < len { return -1 }
                var uv: i64 = 0
                var digs: i64 = 0
                var prev_us = false
                while i < len {
                    let c = __mem.load_u8(sp, st + i)
                    if c >= 48 && c <= 57 {
                        prev_us = false
                        uv = bits.add_wrap(bits.mul_wrap(uv, 10), c - 48)
                        digs += 1
                    } else if c == 95 {
                        if digs == 0 || prev_us { return -1 }
                        prev_us = true
                    } else {
                        return -1
                    }
                    i += 1
                }
                if digs == 0 || prev_us { return -1 }
                let iv = if neg { bits.sub_wrap(0, uv) } else { uv }
                out_val = cfg_pack_int(mut nums, iv)
                return p
            }
            if ci == 48 && i + 1 < len {
                let c_next = __mem.load_u8(sp, st + i + 1)
                if c_next >= 48 && c_next <= 57 { return -1 }
            }
            var fbits: i64 = 0
            if !parse_f64_slice(sp, st, len, mut fbits) { return -1 }
            out_val = cfg_pack_float_bits(mut nums, fbits)
            return p
        }
    }
    -1
}

// 5 arguments -> 100% in CPU registers, zero stack pushes!
@hot
fn parse_value(doc: TomlDoc, start: i64, mut seg_buf: Vec, mut out_val: i64, depth: i64) -> i64 {
    let sp = __mem.ptr_of(doc.src)
    let end = doc.src_len
    if depth > 128 || start >= end { return -1 }
    var p = start
    let c = __mem.load_u8(sp, p)
    if c == 34 || c == 39 {
        return parse_string(sp, p, end, mut out_val)
    }
    if c == 91 {
        var nodes = doc.nodes
        p += 1
        let arr = alloc_node(mut nodes, cfg_pack_cont(CFG_ARRAY, 0, 0, 0))
        while true {
            while p < end && __mem.load_u8(sp, p) == 32 { p += 1 }
            if p >= end { return -1 }
            var ec = __mem.load_u8(sp, p)
            if hint.unlikely(ec == 9 || ec == 10 || ec == 13 || ec == 35) {
                p = skip_ws_nl_comments(sp, p, end)
                if p >= end { return -1 }
                ec = __mem.load_u8(sp, p)
            }
            if ec == 93 { p += 1; break }
            // Fast inline elements inside `[...]` (basic string / positive int -> zero recursion!)
            var elem: i64 = 0
            if ec == 34 && !(p + 2 < end && __mem.load_u8(sp, p + 1) == 34 && __mem.load_u8(sp, p + 2) == 34) {
                let st = p + 1
                let q = scan_dq(sp, st, end)
                if hint.likely(q < end && __mem.load_u8(sp, q) == 34) {
                    elem = alloc_node(mut nodes, cfg_pack_str(CFG_STR, st, q - st, 0, CFG_STYLE_DQ))
                    p = q + 1
                } else {
                    var ev: i64 = 0
                    p = parse_string(sp, p, end, mut ev)
                    if p < 0 { return -1 }
                    elem = alloc_node(mut nodes, ev)
                }
            } else if ec >= 49 && ec <= 57 {
                var uv: i64 = ec - 48
                var q = p + 1
                var digs: i64 = 1
                while q < end && digs < 18 {
                    let d = __mem.load_u8(sp, q) - 48
                    if d >= 0 && d <= 9 { uv = uv * 10 + d; q += 1; digs += 1 } else { break }
                }
                if hint.likely(q < end) {
                    let qc = __mem.load_u8(sp, q)
                    if hint.likely(qc == 44 || qc == 93 || qc == 32 || qc == 9 || qc == 10 || qc == 13) {
                        elem = alloc_node(mut nodes, (CFG_INT << 60) | (uv & MASK59))
                        p = q
                    } else {
                        var ev: i64 = 0
                        var nums = doc.nums
                        p = parse_scalar(sp, p, end, mut nums, mut ev)
                        if p < 0 { return -1 }
                        elem = alloc_node(mut nodes, ev)
                    }
                } else {
                    var ev: i64 = 0
                    var nums = doc.nums
                    p = parse_scalar(sp, p, end, mut nums, mut ev)
                    if p < 0 { return -1 }
                    elem = alloc_node(mut nodes, ev)
                }
            } else {
                var ev: i64 = 0
                p = parse_value(doc, p, mut seg_buf, mut ev, depth + 1)
                if p < 0 { return -1 }
                let ek = cfg_kind(ev)
                elem = if ek == CFG_ARRAY || ek == CFG_TABLE { ev & MASK28 } else { alloc_node(mut nodes, ev) }
            }
            container_append(mut nodes, arr, elem)
            if p < end {
                let nc0 = __mem.load_u8(sp, p)
                if hint.likely(nc0 == 44) { p += 1; continue }
                if hint.likely(nc0 == 93) { p += 1; break }
            }
            p = skip_ws_nl_comments(sp, p, end)
            if p >= end { return -1 }
            let nc = __mem.load_u8(sp, p)
            if nc == 44 { p += 1; continue }
            if nc == 93 { p += 1; break }
            return -1
        }
        out_val = (CFG_ARRAY << 60) | arr
        return p
    }
    if c == 123 {
        var nodes = doc.nodes
        p += 1
        let tbl = alloc_node(mut nodes, cfg_pack_cont(CFG_TABLE, 0, 0, CFG_FLAG_INLINE))
        p = skip_ws(sp, p, end)
        if p < end && __mem.load_u8(sp, p) == 125 {
            out_val = (CFG_TABLE << 60) | tbl
            return p + 1
        }
        while true {
            // Fast path for single bare key inside `{ k = v, ... }` (99% of inline tables!)
            if p < end && hint.likely(is_bare(__mem.load_u8(sp, p))) {
                let kst = p
                p += 1
                while p < end && is_bare(__mem.load_u8(sp, p)) { p += 1 }
                let klen = p - kst
                let after_k = skip_ws(sp, p, end)
                if hint.likely(after_k < end && __mem.load_u8(sp, after_k) == 61) {
                    p = skip_ws(sp, after_k + 1, end)
                    // Fast inline dup check on small inline table
                    let ndata = __mem.load_i64(__mem.ptr_of(nodes), 0)
                    let pv = __mem.load_i64(ndata, (tbl << 4) + 8)
                    var steps: i64 = 0
                    if hint.unlikely((pv & INDEXED_BIT) != 0) {
                        if table_find_ht(doc, tbl, kst, klen, 0) != 0 { return -1 }
                    } else if hint.likely(klen < CFG_KEY_IN_ARENA) {
                        let k0 = __mem.load_u8(sp, kst)
                        var cur = cfg_first(pv)
                        while cur != 0 {
                            steps += 1
                            let m = __mem.load_i64(ndata, cur << 4)
                            let rkl = cfg_key_len_raw(m)
                            if hint.likely(rkl < CFG_KEY_IN_ARENA) {
                                if rkl == klen && __mem.load_u8(sp, cfg_key_off(m)) == k0 && eq_src_src(sp, cfg_key_off(m), kst, klen) { return -1 }
                            } else if node_key_eq_seg(doc, m, kst, klen, 0) {
                                return -1
                            }
                            cur = cfg_next(m)
                        }
                    } else {
                        if table_find_seg(doc, tbl, kst, klen, 0, mut steps) != 0 { return -1 }
                    }
                    // Inline common values inside `{ ... }`: `"..."`, int, true/false
                    if p >= end { return -1 }
                    let vc = __mem.load_u8(sp, p)
                    var child: i64 = 0
                    let direct_meta = if hint.likely(klen < CFG_KEY_IN_ARENA && kst <= MASK28) { ((klen & 0xFF) << 28) | (kst & MASK28) } else { -1 }
                    if vc == 34 && !(p + 2 < end && __mem.load_u8(sp, p + 1) == 34 && __mem.load_u8(sp, p + 2) == 34) {
                        let st = p + 1
                        let q = scan_dq(sp, st, end)
                        if hint.likely(q < end && __mem.load_u8(sp, q) == 34) {
                            let vv = cfg_pack_str(CFG_STR, st, q - st, 0, CFG_STYLE_DQ)
                            if direct_meta >= 0 { child = alloc_node_kv(mut nodes, direct_meta, vv) }
                            else { child = alloc_node(mut nodes, vv); node_set_key_long(doc, child, kst, klen, 0) }
                            p = q + 1
                        } else {
                            var vv: i64 = 0
                            p = parse_string(sp, p, end, mut vv)
                            if p < 0 { return -1 }
                            if direct_meta >= 0 { child = alloc_node_kv(mut nodes, direct_meta, vv) }
                            else { child = alloc_node(mut nodes, vv); node_set_key_long(doc, child, kst, klen, 0) }
                        }
                    } else if vc >= 49 && vc <= 57 {
                        var uv: i64 = vc - 48
                        var q = p + 1
                        var digs: i64 = 1
                        while q < end && digs < 18 {
                            let d = __mem.load_u8(sp, q) - 48
                            if d >= 0 && d <= 9 { uv = uv * 10 + d; q += 1; digs += 1 } else { break }
                        }
                        if hint.likely(q < end && is_delim(__mem.load_u8(sp, q))) {
                            let vv = (CFG_INT << 60) | (uv & MASK59)
                            if direct_meta >= 0 { child = alloc_node_kv(mut nodes, direct_meta, vv) }
                            else { child = alloc_node(mut nodes, vv); node_set_key_long(doc, child, kst, klen, 0) }
                            p = q
                        } else {
                            var vv: i64 = 0
                            var nums = doc.nums
                            p = parse_scalar(sp, p, end, mut nums, mut vv)
                            if p < 0 { return -1 }
                            if direct_meta >= 0 { child = alloc_node_kv(mut nodes, direct_meta, vv) }
                            else { child = alloc_node(mut nodes, vv); node_set_key_long(doc, child, kst, klen, 0) }
                        }
                    } else if vc == 116 && p + 4 <= end && __mem.load_u32(sp, p) == 0x65757274 && (p + 4 >= end || is_delim(__mem.load_u8(sp, p + 4))) {
                        let vv = (CFG_BOOL << 60) | 1
                        if direct_meta >= 0 { child = alloc_node_kv(mut nodes, direct_meta, vv) }
                        else { child = alloc_node(mut nodes, vv); node_set_key_long(doc, child, kst, klen, 0) }
                        p += 4
                    } else if vc == 102 && p + 5 <= end && __mem.load_u32(sp, p) == 0x736C6166 && __mem.load_u8(sp, p + 4) == 101 && (p + 5 >= end || is_delim(__mem.load_u8(sp, p + 5))) {
                        let vv = CFG_BOOL << 60
                        if direct_meta >= 0 { child = alloc_node_kv(mut nodes, direct_meta, vv) }
                        else { child = alloc_node(mut nodes, vv); node_set_key_long(doc, child, kst, klen, 0) }
                        p += 5
                    } else {
                        var vv: i64 = 0
                        p = parse_value(doc, p, mut seg_buf, mut vv, depth + 1)
                        if p < 0 { return -1 }
                        let vk = cfg_kind(vv)
                        if vk == CFG_ARRAY || vk == CFG_TABLE {
                            child = vv & MASK28
                            node_set_key(doc, child, kst, klen, 0)
                        } else if direct_meta >= 0 {
                            child = alloc_node_kv(mut nodes, direct_meta, vv)
                        } else {
                            child = alloc_node(mut nodes, vv)
                            node_set_key_long(doc, child, kst, klen, 0)
                        }
                    }
                    container_append(mut nodes, tbl, child)
                    let nd2 = __mem.load_i64(__mem.ptr_of(nodes), 0)
                    if hint.unlikely((__mem.load_i64(nd2, (tbl << 4) + 8) & INDEXED_BIT) != 0) {
                        ht_put_seg(doc, tbl, child, kst, klen, 0)
                    } else if hint.unlikely(steps >= 16) {
                        table_promote_ht(doc, tbl)
                    }
                    p = skip_ws(sp, p, end)
                    if p >= end { return -1 }
                    let nc = __mem.load_u8(sp, p)
                    if nc == 44 { p = skip_ws(sp, p + 1, end); continue }
                    if nc == 125 { p += 1; break }
                    return -1
                }
                p = kst
            }

            let seg_base = seg_buf.len()
            p = parse_key_path(doc, p, mut seg_buf)
            if p < 0 { return -1 }
            let nseg = seg_buf.len() - seg_base
            p = skip_ws(sp, p, end)
            if p >= end || __mem.load_u8(sp, p) != 61 { return -1 }
            p = skip_ws(sp, p + 1, end)
            let parent = resolve_parent(doc, tbl, seg_buf, seg_base, nseg - 1, false)
            if parent == 0 { return -1 }
            let last_seg = seg_buf[seg_base + nseg - 1]
            while seg_buf.len() > seg_base { let _ = seg_buf.pop() }
            let koff = cfg_seg_off(last_seg)
            let klen = cfg_seg_len(last_seg)
            let k_ar = cfg_seg_arena(last_seg)
            var steps: i64 = 0
            if table_find_seg(doc, parent, koff, klen, k_ar, mut steps) != 0 { return -1 }
            var vv: i64 = 0
            p = parse_value(doc, p, mut seg_buf, mut vv, depth + 1)
            if p < 0 { return -1 }
            let vk = cfg_kind(vv)
            let child = if vk == CFG_ARRAY || vk == CFG_TABLE { vv & MASK28 } else { alloc_node(mut nodes, vv) }
            node_set_key(doc, child, koff, klen, k_ar)
            table_append_indexed(doc, parent, child, koff, klen, k_ar, steps)
            p = skip_ws(sp, p, end)
            if p >= end { return -1 }
            let nc = __mem.load_u8(sp, p)
            if nc == 44 { p = skip_ws(sp, p + 1, end); continue }
            if nc == 125 { p += 1; break }
            return -1
        }
        out_val = (CFG_TABLE << 60) | tbl
        return p
    }
    var nums = doc.nums
    parse_scalar(sp, p, end, mut nums, mut out_val)
}

// ---------------------------------------------------------------------------
// Document Query, Path Resolution, String Formatting & JSON Transcoder
// ---------------------------------------------------------------------------
fn container_len(nodes: Vec[CfgNode], nid: i64) -> i64 {
    if nid <= 0 || nid >= nodes.len() { return 0 }
    let ndata = __mem.load_i64(__mem.ptr_of(nodes), 0)
    let v = __mem.load_i64(ndata, (nid << 4) + 8)
    let k = cfg_kind(v)
    if k != CFG_TABLE && k != CFG_ARRAY { return 0 }
    var cnt: i64 = 0
    var cur = cfg_first(v)
    while cur != 0 {
        cnt += 1
        cur = cfg_next(__mem.load_i64(ndata, cur << 4))
    }
    cnt
}

fn array_at(nodes: Vec[CfgNode], arr_id: i64, idx: i64) -> i64 {
    if idx < 0 || arr_id <= 0 || arr_id >= nodes.len() { return 0 }
    let ndata = __mem.load_i64(__mem.ptr_of(nodes), 0)
    let v = __mem.load_i64(ndata, (arr_id << 4) + 8)
    if cfg_kind(v) != CFG_ARRAY { return 0 }
    var cur = cfg_first(v)
    var i: i64 = 0
    while cur != 0 {
        if i == idx { return cur }
        cur = cfg_next(__mem.load_i64(ndata, cur << 4))
        i += 1
    }
    0
}

fn resolve_path(doc: TomlDoc, path: str) -> i64 {
    let plen = str.len(path)
    if doc.valid == 0 || doc.nodes.len() <= 1 || plen == 0 { return 0 }
    let pp = __mem.ptr_of(path)
    var cur: i64 = 1
    var pos: i64 = 0
    let nodes = doc.nodes
    let ndata = __mem.load_i64(__mem.ptr_of(nodes), 0)
    while pos < plen {
        var dot = pos
        while dot < plen && __mem.load_u8(pp, dot) != 46 { dot += 1 }
        let slen = dot - pos
        let k = cfg_kind(__mem.load_i64(ndata, (cur << 4) + 8))
        if k == CFG_TABLE {
            cur = table_find_str_slice(doc, cur, pp, pos, slen)
            if cur == 0 { return 0 }
        } else if k == CFG_ARRAY {
            if slen == 0 { return 0 }
            var idx: i64 = 0
            var i: i64 = 0
            while i < slen {
                let c = __mem.load_u8(pp, pos + i)
                if c < 48 || c > 57 { return 0 }
                idx = idx * 10 + (c - 48)
                i += 1
            }
            cur = array_at(nodes, cur, idx)
            if cur == 0 { return 0 }
        } else {
            return 0
        }
        if dot >= plen { break }
        pos = dot + 1
    }
    cur
}

fn node_to_str(doc: TomlDoc, nid: i64) -> str {
    let v = doc.nodes[nid].val
    let k = cfg_kind(v)
    if k == CFG_STR || k == CFG_DATETIME {
        let off = cfg_str_off(v)
        let len = cfg_str_len(v)
        if cfg_str_in_arena(v) != 0 {
            return doc.arena.slice_str(off, len)
        }
        return str.slice(doc.src, off, off + len)
    }
    if k == CFG_STR_ESC {
        let off = cfg_str_off(v)
        let len = cfg_str_len(v)
        var out = Bytes.with_capacity(len)
        unescape_into_bytes(__mem.ptr_of(doc.src), off, len, cfg_str_style(v), mut out)
        return out.to_str()
    }
    if k == CFG_INT { return str.from_i64(cfg_int_val(v, doc.nums)) }
    if k == CFG_FLOAT { return str.from_f64(math.f64_from_bits(doc.nums[v & MASK28]), -1) }
    if k == CFG_BOOL {
        if (v & 1) != 0 { return str.slice("true", 0, 4) }
        return str.slice("false", 0, 5)
    }
    str.slice("", 0, 0)
}

@inline
fn bytes_push_i64(mut out: Bytes, v0: i64) {
    if v0 == 0 { out.push(48); return }
    var v = v0
    if v < 0 {
        out.push(45)
        if v == -9223372036854775807 - 1 {
            out.push_str("9223372036854775808")
            return
        }
        v = 0 - v
    }
    let start = out.len()
    while v > 0 {
        let q = v / 10
        out.push(48 + (v - q * 10))
        v = q
    }
    var lo = start
    var hi = out.len() - 1
    while lo < hi {
        let t = out[lo]
        out[lo] = out[hi]
        out[hi] = t
        lo += 1
        hi -= 1
    }
}

@inline
fn bytes_push_ptr_slice(mut out: Bytes, sp: i64, off: i64, len: i64) {
    if len <= 0 { return }
    out.reserve(len)
    let hdr = __mem.ptr_of(out)
    let base = __mem.load_i64(hdr, 8)
    let dst = __mem.load_i64(hdr, 0)
    __mem.memcpy(dst + base, sp + off, len)
    __mem.store_i64(hdr, 8, base + len)
}

@inline
fn bytes_push_f64(mut out: Bytes, d: f64) {
    let r = math.f64_to_bits(d)
    if (r & 0x7FFFFFFFFFFFFFFF) == 0 {
        if r < 0 { out.push(45) }
        out.push(48)
        return
    }
    let neg = r < 0
    let ad = if neg { 0.0 - d } else { d }
    if hint.likely(ad >= 0.0001 && ad < 1000000000.0) {
        let si = (ad * 1000000.0 + 0.5) as i64
        if hint.likely(((si as f64) / 1000000.0) == ad) {
            if neg { out.push(45) }
            let whole = si / 1000000
            var frac = si - whole * 1000000
            bytes_push_i64(mut out, whole)
            if frac > 0 {
                out.push(46)
                var div: i64 = 100000
                while frac > 0 && div > 0 {
                    let dig = frac / div
                    out.push(48 + dig)
                    frac -= dig * div
                    div = div / 10
                }
            }
            return
        }
    }
    let fs = str.from_f64(d, -1)
    let flen = str.len(fs)
    if flen > 0 { bytes_push_ptr_slice(mut out, __mem.ptr_of(fs), 0, flen) }
}

// JSON must be UTF-8 even when the source text is not.
@cold
fn emit_json_str_lossy(mut out: Bytes, src: i64, len: i64) {
    let clean = json_utf8_lossy(src, len)
    emit_json_str_src(mut out, __mem.load_i64(__mem.ptr_of(clean), 0), 0, clean.len())
}

@inline
fn emit_json_str_src(mut out: Bytes, sp: i64, off: i64, len: i64) {
    if hint.unlikely(len > 0 && rt_utf8_prefix_n(sp + off, len) != len) {
        emit_json_str_lossy(mut out, sp + off, len)
        return
    }
    out.push(34)
    let end = off + len
    var p = off
    while p < end {
        let hit = scan_dq(sp, p, end)
        if hit > p { bytes_push_ptr_slice(mut out, sp, p, hit - p) }
        if hit >= end { break }
        let c = __mem.load_u8(sp, hit)
        if c == 34 { out.push(92); out.push(34) }
        else if c == 92 { out.push(92); out.push(92) }
        else if c == 8 { out.push(92); out.push(98) }
        else if c == 12 { out.push(92); out.push(102) }
        else if c == 10 { out.push(92); out.push(110) }
        else if c == 13 { out.push(92); out.push(114) }
        else if c == 9 { out.push(92); out.push(116) }
        else {
            out.push_str("\\u00")
            let hi = (c >> 4) & 0xF
            let lo = c & 0xF
            out.push(if hi < 10 { 48 + hi } else { 87 + hi })
            out.push(if lo < 10 { 48 + lo } else { 87 + lo })
        }
        p = hit + 1
    }
    out.push(34)
}

fn emit_json_str_bytes(mut out: Bytes, b: Bytes, off: i64, len: i64) {
    if len <= 0 { out.push(34); out.push(34); return }
    emit_json_str_src(mut out, __mem.load_i64(__mem.ptr_of(b), 0), off, len)
}

fn node_to_json_rec(doc: TomlDoc, nid: i64, mut out: Bytes, depth: i64) {
    let nodes = doc.nodes
    if nid <= 0 || nid >= nodes.len() || depth > 128 {
        out.push_str("null")
        return
    }
    let sp = __mem.ptr_of(doc.src)
    let ndata = __mem.load_i64(__mem.ptr_of(nodes), 0)
    let v = __mem.load_i64(ndata, (nid << 4) + 8)
    let k = cfg_kind(v)
    if k == CFG_NULL {
        out.push_str("null")
    } else if k == CFG_BOOL {
        if (v & 1) != 0 {
            out.push(116); out.push(114); out.push(117); out.push(101)
        } else {
            out.push(102); out.push(97); out.push(108); out.push(115); out.push(101)
        }
    } else if k == CFG_INT {
        bytes_push_i64(mut out, cfg_int_val(v, doc.nums))
    } else if k == CFG_FLOAT {
        let fb = doc.nums[v & MASK28]
        if (fb & F64_POS_INF) == F64_POS_INF {
            out.push_str("null")
        } else {
            bytes_push_f64(mut out, math.f64_from_bits(fb))
        }
    } else if k == CFG_STR || k == CFG_DATETIME {
        if cfg_str_in_arena(v) != 0 {
            emit_json_str_bytes(mut out, doc.arena, cfg_str_off(v), cfg_str_len(v))
        } else {
            emit_json_str_src(mut out, sp, cfg_str_off(v), cfg_str_len(v))
        }
    } else if k == CFG_STR_ESC {
        var u = Bytes.with_capacity(cfg_str_len(v))
        unescape_into_bytes(sp, cfg_str_off(v), cfg_str_len(v), cfg_str_style(v), mut u)
        emit_json_str_bytes(mut out, u, 0, u.len())
    } else if k == CFG_ARRAY {
        out.push(91)
        var cur = cfg_first(v)
        var first = true
        while cur != 0 {
            if !first { out.push(44) }
            first = false
            node_to_json_rec(doc, cur, mut out, depth + 1)
            cur = cfg_next(__mem.load_i64(ndata, cur << 4))
        }
        out.push(93)
    } else if k == CFG_TABLE {
        out.push(123)
        var cur = cfg_first(v)
        var first = true
        while cur != 0 {
            if !first { out.push(44) }
            first = false
            let m = __mem.load_i64(ndata, cur << 4)
            let raw_kl = cfg_key_len_raw(m)
            if hint.likely(raw_kl < CFG_KEY_IN_ARENA) {
                emit_json_str_src(mut out, sp, cfg_key_off(m), raw_kl)
            } else {
                let e = doc.nums[cfg_key_off(m)]
                if cfg_seg_arena(e) != 0 {
                    emit_json_str_bytes(mut out, doc.arena, cfg_seg_off(e), cfg_seg_len(e))
                } else {
                    emit_json_str_src(mut out, sp, cfg_seg_off(e), cfg_seg_len(e))
                }
            }
            out.push(58)
            node_to_json_rec(doc, cur, mut out, depth + 1)
            cur = cfg_next(m)
        }
        out.push(125)
    }
}

// ---------------------------------------------------------------------------
// Public `TomlDoc` Struct & Methods (RAII-freed automatically at scope exit)
// ---------------------------------------------------------------------------

/// Parsed zero-copy 16-byte flat-node TOML v1.0.0 document (RAII-freed at scope exit).
pub struct TomlDoc {
    src: str,
    src_len: i64,
    nodes: Vec[CfgNode],
    nums: Vec,
    arena: Bytes,
    ht: Vec,
    valid: i64,
}

impl TomlDoc {
    /// Parses TOML string `s` into a zero-copy flat-node `TomlDoc`.
    @hot
    pub fn parse(s: str) -> TomlDoc {
        let end = str.len(s)
        var p: i64 = 0
        let cap = (end / 12) + 64
        var doc = TomlDoc {
            src: str.concat(s, ""),
            src_len: end,
            nodes: Vec[CfgNode].with_capacity(cap),
            nums: Vec.new(),
            arena: Bytes.new(),
            ht: Vec.new(),
            valid: 0,
        }
        var nodes = doc.nodes
        // Node 0 = null sentinel; Node 1 = root table
        let _ = alloc_node(mut nodes, 0)
        let root = alloc_node(mut nodes, cfg_pack_cont(CFG_TABLE, 0, 0, 0))
        if end == 0 {
            doc.valid = 1
            return doc
        }
        let sp = __mem.ptr_of(s)
        // Strip UTF-8 BOM if present
        if end >= 3 && __mem.load_u8(sp, 0) == 0xEF && __mem.load_u8(sp, 1) == 0xBB && __mem.load_u8(sp, 2) == 0xBF { p = 3 }

        var seg_buf = Vec.new()
        var cur_tbl = root
        var last_aot_off: i64 = -1
        var last_aot_len: i64 = 0
        var last_aot_arr: i64 = 0
        let nodes_hdr = __mem.ptr_of(nodes)
        let ht_hdr = __mem.ptr_of(doc.ht)

        while true {
            if p >= end { doc.valid = 1; break }
            var b = __mem.load_u8(sp, p)
            if b == 10 {
                p += 1
                if p >= end { doc.valid = 1; break }
                b = __mem.load_u8(sp, p)
            }
            if hint.unlikely(b == 32 || b == 9 || b == 10 || b == 13 || b == 35) {
                p = skip_ws_nl_comments(sp, p, end)
                if p >= end { doc.valid = 1; break }
                b = __mem.load_u8(sp, p)
            }

            // Fast path for simple bare key `key = value\n` (95%+ of TOML lines!)
            if hint.likely(is_bare(b)) {
                let kst = p
                p += 1
                while p < end && is_bare(__mem.load_u8(sp, p)) { p += 1 }
                let klen = p - kst
                var after_k = p
                if hint.likely(after_k < end && __mem.load_u8(sp, after_k) == 32) { after_k += 1 }
                if hint.unlikely(after_k < end) {
                    let ac = __mem.load_u8(sp, after_k)
                    if hint.unlikely(ac == 32 || ac == 9) {
                        after_k = skip_ws(sp, after_k, end)
                    }
                }
                if hint.likely(after_k < end && __mem.load_u8(sp, after_k) == 61) {
                    p = after_k + 1
                    if hint.likely(p < end && __mem.load_u8(sp, p) == 32) { p += 1 }
                    if hint.unlikely(p < end) {
                        let pc = __mem.load_u8(sp, p)
                        if hint.unlikely(pc == 32 || pc == 9) {
                            p = skip_ws(sp, p, end)
                        }
                    }
                    // Fast inline duplicate check on current table (with single-probe slot reuse when indexed!)
                    let ndata = __mem.load_i64(nodes_hdr, 0)
                    let pv = __mem.load_i64(ndata, (cur_tbl << 4) + 8)
                    var steps: i64 = 0
                    var saved_slot: i64 = -1
                    var saved_hlen: i64 = 0
                    if hint.unlikely((pv & INDEXED_BIT) != 0) {
                        let hlen = __mem.load_i64(ht_hdr, 8)
                        let cap_h = hlen - 1
                        let used_h = __mem.load_i64(__mem.load_i64(ht_hdr, 0), cap_h << 3)
                        if hint.unlikely((used_h + 1) * 4 >= cap_h * 3) {
                            ht_grow(doc, used_h * 2 + 64)
                        }
                        saved_hlen = __mem.load_i64(ht_hdr, 8)
                        let res = table_find_ht_slot(doc, cur_tbl, kst, klen)
                        if hint.unlikely(res >= 0) { break }
                        saved_slot = 0 - res - 1
                    } else if hint.likely(klen < CFG_KEY_IN_ARENA) {
                        let k0 = __mem.load_u8(sp, kst)
                        var cur = cfg_first(pv)
                        var dup = false
                        while cur != 0 {
                            steps += 1
                            let m = __mem.load_i64(ndata, cur << 4)
                            let rkl = cfg_key_len_raw(m)
                            if hint.likely(rkl < CFG_KEY_IN_ARENA) {
                                if rkl == klen && __mem.load_u8(sp, cfg_key_off(m)) == k0 && eq_src_src(sp, cfg_key_off(m), kst, klen) {
                                    dup = true
                                    break
                                }
                            } else if node_key_eq_seg(doc, m, kst, klen, 0) {
                                dup = true
                                break
                            }
                            cur = cfg_next(m)
                        }
                        if hint.unlikely(dup) { break }
                    } else {
                        if table_find_seg(doc, cur_tbl, kst, klen, 0, mut steps) != 0 { break }
                    }

                    if p >= end { break }
                    let vc = __mem.load_u8(sp, p)
                    let direct_meta = if hint.likely(klen < CFG_KEY_IN_ARENA && kst <= MASK28) { ((klen & 0xFF) << 28) | (kst & MASK28) } else { -1 }
                    var child: i64 = 0

                    // Inline fast values: `"..."`, positive int/simple decimal float, true, false (zero call to parse_value!)
                    if vc == 34 && !(p + 2 < end && __mem.load_u8(sp, p + 1) == 34 && __mem.load_u8(sp, p + 2) == 34) {
                        let st = p + 1
                        let q = scan_dq(sp, st, end)
                        if hint.likely(q < end && __mem.load_u8(sp, q) == 34) {
                            let vv = cfg_pack_str(CFG_STR, st, q - st, 0, CFG_STYLE_DQ)
                            if direct_meta >= 0 { child = alloc_node_kv(mut nodes, direct_meta, vv) }
                            else { child = alloc_node(mut nodes, vv); node_set_key_long(doc, child, kst, klen, 0) }
                            p = q + 1
                        } else {
                            var vv: i64 = 0
                            p = parse_string(sp, p, end, mut vv)
                            if hint.unlikely(p < 0) { break }
                            if direct_meta >= 0 { child = alloc_node_kv(mut nodes, direct_meta, vv) }
                            else { child = alloc_node(mut nodes, vv); node_set_key_long(doc, child, kst, klen, 0) }
                        }
                    } else if vc >= 49 && vc <= 57 {
                        var uv: i64 = vc - 48
                        var q = p + 1
                        var digs: i64 = 1
                        while q < end && digs < 18 {
                            let d = __mem.load_u8(sp, q) - 48
                            if d >= 0 && d <= 9 { uv = uv * 10 + d; q += 1; digs += 1 } else { break }
                        }
                        if hint.likely(q >= end || is_delim(__mem.load_u8(sp, q))) {
                            let vv = (CFG_INT << 60) | (uv & MASK59)
                            if direct_meta >= 0 { child = alloc_node_kv(mut nodes, direct_meta, vv) }
                            else { child = alloc_node(mut nodes, vv); node_set_key_long(doc, child, kst, klen, 0) }
                            p = q
                        } else if __mem.load_u8(sp, q) == 46 && q + 1 < end && __mem.load_u8(sp, q + 1) >= 48 && __mem.load_u8(sp, q + 1) <= 57 {
                            // Inline fast simple decimal float (`3.75\n`)!
                            var fdigs: i64 = 0
                            var mant = uv
                            var fq = q + 1
                            while fq < end && digs + fdigs < 18 {
                                let d = __mem.load_u8(sp, fq) - 48
                                if d >= 0 && d <= 9 { mant = mant * 10 + d; fq += 1; fdigs += 1 } else { break }
                            }
                            if hint.likely(fdigs > 0 && fdigs <= 18 && (fq >= end || is_delim(__mem.load_u8(sp, fq)))) {
                                var nums = doc.nums
                                let fv = (mant as f64) / pow10_exact(fdigs)
                                let vv = cfg_pack_float_bits(mut nums, math.f64_to_bits(fv))
                                if direct_meta >= 0 { child = alloc_node_kv(mut nodes, direct_meta, vv) }
                                else { child = alloc_node(mut nodes, vv); node_set_key_long(doc, child, kst, klen, 0) }
                                p = fq
                            } else {
                                var vv: i64 = 0
                                var nums = doc.nums
                                p = parse_scalar(sp, p, end, mut nums, mut vv)
                                if hint.unlikely(p < 0) { break }
                                if direct_meta >= 0 { child = alloc_node_kv(mut nodes, direct_meta, vv) }
                                else { child = alloc_node(mut nodes, vv); node_set_key_long(doc, child, kst, klen, 0) }
                            }
                        } else {
                            var vv: i64 = 0
                            var nums = doc.nums
                            p = parse_scalar(sp, p, end, mut nums, mut vv)
                            if hint.unlikely(p < 0) { break }
                            if direct_meta >= 0 { child = alloc_node_kv(mut nodes, direct_meta, vv) }
                            else { child = alloc_node(mut nodes, vv); node_set_key_long(doc, child, kst, klen, 0) }
                        }
                    } else if vc == 48 && (p + 1 >= end || is_delim(__mem.load_u8(sp, p + 1))) {
                        let vv = CFG_INT << 60
                        if direct_meta >= 0 { child = alloc_node_kv(mut nodes, direct_meta, vv) }
                        else { child = alloc_node(mut nodes, vv); node_set_key_long(doc, child, kst, klen, 0) }
                        p += 1
                    } else if vc == 116 && p + 4 <= end && __mem.load_u32(sp, p) == 0x65757274 && (p + 4 >= end || is_delim(__mem.load_u8(sp, p + 4))) {
                        let vv = (CFG_BOOL << 60) | 1
                        if direct_meta >= 0 { child = alloc_node_kv(mut nodes, direct_meta, vv) }
                        else { child = alloc_node(mut nodes, vv); node_set_key_long(doc, child, kst, klen, 0) }
                        p += 4
                    } else if vc == 102 && p + 5 <= end && __mem.load_u32(sp, p) == 0x736C6166 && __mem.load_u8(sp, p + 4) == 101 && (p + 5 >= end || is_delim(__mem.load_u8(sp, p + 5))) {
                        let vv = CFG_BOOL << 60
                        if direct_meta >= 0 { child = alloc_node_kv(mut nodes, direct_meta, vv) }
                        else { child = alloc_node(mut nodes, vv); node_set_key_long(doc, child, kst, klen, 0) }
                        p += 5
                    } else {
                        var vv: i64 = 0
                        p = parse_value(doc, p, mut seg_buf, mut vv, 0)
                        if hint.unlikely(p < 0) { break }
                        let vk = cfg_kind(vv)
                        if vk == CFG_ARRAY || vk == CFG_TABLE {
                            child = vv & MASK28
                            node_set_key(doc, child, kst, klen, 0)
                        } else if direct_meta >= 0 {
                            child = alloc_node_kv(mut nodes, direct_meta, vv)
                        } else {
                            child = alloc_node(mut nodes, vv)
                            node_set_key_long(doc, child, kst, klen, 0)
                        }
                    }

                    container_append(mut nodes, cur_tbl, child)
                    if hint.unlikely(saved_slot >= 0) {
                        if hint.likely(__mem.load_i64(ht_hdr, 8) == saved_hlen) {
                            let hdata = __mem.load_i64(ht_hdr, 0)
                            if hint.likely(__mem.load_i64(hdata, saved_slot << 3) == 0) {
                                __mem.store_i64(hdata, saved_slot << 3, (cur_tbl << 32) | child)
                                let uoff = (saved_hlen - 1) << 3
                                __mem.store_i64(hdata, uoff, __mem.load_i64(hdata, uoff) + 1)
                            } else {
                                ht_put_seg(doc, cur_tbl, child, kst, klen, 0)
                            }
                        } else {
                            ht_put_seg(doc, cur_tbl, child, kst, klen, 0)
                        }
                    } else if hint.unlikely(steps >= 16) {
                        table_promote_ht(doc, cur_tbl)
                    }

                    if hint.likely(p < end && __mem.load_u8(sp, p) == 10) { p += 1; continue }
                    var ok = false
                    p = skip_line_end(sp, p, end, mut ok)
                    if !ok { break }
                    continue
                }
                p = kst
            }

            if b == 91 {
                var is_aot = false
                p += 1
                if p < end && __mem.load_u8(sp, p) == 91 { is_aot = true; p += 1 }

                // Fast path: single-segment bare `[[name]]` or `[name]` header!
                let sp0 = skip_ws(sp, p, end)
                if sp0 < end && is_bare(__mem.load_u8(sp, sp0)) {
                    var sp1 = sp0 + 1
                    while sp1 < end && is_bare(__mem.load_u8(sp, sp1)) { sp1 += 1 }
                    let sp2 = skip_ws(sp, sp1, end)
                    if is_aot {
                        if hint.likely(sp2 + 1 < end && __mem.load_u8(sp, sp2) == 93 && __mem.load_u8(sp, sp2 + 1) == 93) {
                            let slen = sp1 - sp0
                            var next_p = sp2 + 2
                            if hint.likely(next_p < end && __mem.load_u8(sp, next_p) == 10) {
                                next_p += 1
                            } else {
                                var ok = false
                                next_p = skip_line_end(sp, next_p, end, mut ok)
                                if !ok { break }
                            }
                            var arr: i64 = 0
                            if hint.likely(last_aot_arr != 0 && last_aot_len == slen && eq_src_src(sp, last_aot_off, sp0, slen)) {
                                arr = last_aot_arr
                            } else {
                                var steps: i64 = 0
                                arr = table_find_seg(doc, root, sp0, slen, 0, mut steps)
                                if arr == 0 {
                                    arr = alloc_node(mut nodes, cfg_pack_cont(CFG_ARRAY, 0, 0, CFG_FLAG_AOT))
                                    node_set_key(doc, arr, sp0, slen, 0)
                                    table_append_indexed(doc, root, arr, sp0, slen, 0, steps)
                                } else {
                                    let av = __mem.load_i64(__mem.load_i64(nodes_hdr, 0), (arr << 4) + 8)
                                    if cfg_kind(av) != CFG_ARRAY || (cfg_flags(av) & CFG_FLAG_AOT) == 0 { break }
                                }
                                last_aot_off = sp0
                                last_aot_len = slen
                                last_aot_arr = arr
                            }
                            let elem_tbl = alloc_node(mut nodes, cfg_pack_cont(CFG_TABLE, 0, 0, CFG_FLAG_EXPLICIT))
                            container_append(mut nodes, arr, elem_tbl)
                            cur_tbl = elem_tbl
                            p = next_p
                            continue
                        }
                    } else if hint.likely(sp2 < end && __mem.load_u8(sp, sp2) == 93) {
                        let slen = sp1 - sp0
                        var next_p = sp2 + 1
                        if hint.likely(next_p < end && __mem.load_u8(sp, next_p) == 10) {
                            next_p += 1
                        } else {
                            var ok = false
                            next_p = skip_line_end(sp, next_p, end, mut ok)
                            if !ok { break }
                        }
                        // Single-probe fast path when root table is hash-indexed!
                        let ndata = __mem.load_i64(nodes_hdr, 0)
                        let rv = __mem.load_i64(ndata, (root << 4) + 8)
                        if hint.likely((rv & INDEXED_BIT) != 0) {
                            let hlen = __mem.load_i64(ht_hdr, 8)
                            let cap_h = hlen - 1
                            let used_h = __mem.load_i64(__mem.load_i64(ht_hdr, 0), cap_h << 3)
                            if hint.unlikely((used_h + 1) * 4 >= cap_h * 3) {
                                ht_grow(doc, used_h * 2 + 64)
                            }
                            let res = table_find_ht_slot(doc, root, sp0, slen)
                            if hint.unlikely(res >= 0) {
                                let nd2 = __mem.load_i64(nodes_hdr, 0)
                                let hv = __mem.load_i64(nd2, (res << 4) + 8)
                                if cfg_kind(hv) != CFG_TABLE { break }
                                if (cfg_flags(hv) & (CFG_FLAG_EXPLICIT | CFG_FLAG_INLINE)) != 0 { break }
                                __mem.store_i64(nd2, (res << 4) + 8, hv | (CFG_FLAG_EXPLICIT << 56))
                                cur_tbl = res
                            } else {
                                let slot = 0 - res - 1
                                let direct_meta = if hint.likely(slen < CFG_KEY_IN_ARENA && sp0 <= MASK28) { ((slen & 0xFF) << 28) | (sp0 & MASK28) } else { -1 }
                                let tv = cfg_pack_cont(CFG_TABLE, 0, 0, CFG_FLAG_EXPLICIT)
                                var nt: i64 = 0
                                if direct_meta >= 0 { nt = alloc_node_kv(mut nodes, direct_meta, tv) }
                                else { nt = alloc_node(mut nodes, tv); node_set_key_long(doc, nt, sp0, slen, 0) }
                                container_append(mut nodes, root, nt)
                                let hdata = __mem.load_i64(ht_hdr, 0)
                                let uoff = (__mem.load_i64(ht_hdr, 8) - 1) << 3
                                __mem.store_i64(hdata, slot << 3, (root << 32) | nt)
                                __mem.store_i64(hdata, uoff, __mem.load_i64(hdata, uoff) + 1)
                                cur_tbl = nt
                            }
                        } else {
                            var steps: i64 = 0
                            let hit = table_find_seg(doc, root, sp0, slen, 0, mut steps)
                            if hit != 0 {
                                let nd2 = __mem.load_i64(nodes_hdr, 0)
                                let hv = __mem.load_i64(nd2, (hit << 4) + 8)
                                if cfg_kind(hv) != CFG_TABLE { break }
                                if (cfg_flags(hv) & (CFG_FLAG_EXPLICIT | CFG_FLAG_INLINE)) != 0 { break }
                                __mem.store_i64(nd2, (hit << 4) + 8, hv | (CFG_FLAG_EXPLICIT << 56))
                                cur_tbl = hit
                            } else {
                                let nt = alloc_node(mut nodes, cfg_pack_cont(CFG_TABLE, 0, 0, CFG_FLAG_EXPLICIT))
                                node_set_key(doc, nt, sp0, slen, 0)
                                table_append_indexed(doc, root, nt, sp0, slen, 0, steps)
                                cur_tbl = nt
                            }
                        }
                        p = next_p
                        continue
                    }
                }

                seg_buf.clear()
                p = parse_key_path(doc, p, mut seg_buf)
                if p < 0 { break }
                let nseg = seg_buf.len()
                p = skip_ws(sp, p, end)
                if p >= end || __mem.load_u8(sp, p) != 93 { break }
                p += 1
                if is_aot {
                    if p >= end || __mem.load_u8(sp, p) != 93 { break }
                    p += 1
                }
                var ok = false
                p = skip_line_end(sp, p, end, mut ok)
                if !ok { break }

                let parent = resolve_parent(doc, root, seg_buf, 0, nseg - 1, true)
                if parent == 0 { break }
                let last = seg_buf[nseg - 1]
                let koff = cfg_seg_off(last)
                let klen = cfg_seg_len(last)
                let k_ar = cfg_seg_arena(last)
                var steps: i64 = 0
                let hit = table_find_seg(doc, parent, koff, klen, k_ar, mut steps)
                if is_aot {
                    var arr = hit
                    if arr == 0 {
                        arr = alloc_node(mut nodes, cfg_pack_cont(CFG_ARRAY, 0, 0, CFG_FLAG_AOT))
                        node_set_key(doc, arr, koff, klen, k_ar)
                        table_append_indexed(doc, parent, arr, koff, klen, k_ar, steps)
                    } else {
                        let av = __mem.load_i64(__mem.load_i64(nodes_hdr, 0), (arr << 4) + 8)
                        if cfg_kind(av) != CFG_ARRAY || (cfg_flags(av) & CFG_FLAG_AOT) == 0 { break }
                    }
                    let elem_tbl = alloc_node(mut nodes, cfg_pack_cont(CFG_TABLE, 0, 0, CFG_FLAG_EXPLICIT))
                    container_append(mut nodes, arr, elem_tbl)
                    cur_tbl = elem_tbl
                } else {
                    if hit != 0 {
                        let nd2 = __mem.load_i64(nodes_hdr, 0)
                        let hv = __mem.load_i64(nd2, (hit << 4) + 8)
                        if cfg_kind(hv) != CFG_TABLE { break }
                        let fl = cfg_flags(hv)
                        if (fl & (CFG_FLAG_EXPLICIT | CFG_FLAG_INLINE)) != 0 { break }
                        __mem.store_i64(nd2, (hit << 4) + 8, hv | (CFG_FLAG_EXPLICIT << 56))
                        cur_tbl = hit
                    } else {
                        let nt = alloc_node(mut nodes, cfg_pack_cont(CFG_TABLE, 0, 0, CFG_FLAG_EXPLICIT))
                        node_set_key(doc, nt, koff, klen, k_ar)
                        table_append_indexed(doc, parent, nt, koff, klen, k_ar, steps)
                        cur_tbl = nt
                    }
                }
                continue
            }

            // General dotted / quoted Key = Value assignment
            seg_buf.clear()
            p = parse_key_path(doc, p, mut seg_buf)
            if p < 0 { break }
            let nseg = seg_buf.len()
            p = skip_ws(sp, p, end)
            if p >= end || __mem.load_u8(sp, p) != 61 { break }
            p = skip_ws(sp, p + 1, end)

            let parent = resolve_parent(doc, cur_tbl, seg_buf, 0, nseg - 1, false)
            if parent == 0 { break }
            let last = seg_buf[nseg - 1]
            let koff = cfg_seg_off(last)
            let klen = cfg_seg_len(last)
            let k_ar = cfg_seg_arena(last)
            var steps: i64 = 0
            if table_find_seg(doc, parent, koff, klen, k_ar, mut steps) != 0 { break }

            var vv: i64 = 0
            p = parse_value(doc, p, mut seg_buf, mut vv, 0)
            if p < 0 { break }
            let vk = cfg_kind(vv)
            let child = if vk == CFG_ARRAY || vk == CFG_TABLE { vv & MASK28 } else { alloc_node(mut nodes, vv) }
            node_set_key(doc, child, koff, klen, k_ar)
            table_append_indexed(doc, parent, child, koff, klen, k_ar, steps)

            var ok = false
            p = skip_line_end(sp, p, end, mut ok)
            if !ok { break }
        }

        doc
    }

    pub fn __drop(mut self) {
        __rt.bytes_free(self.nodes)
        __rt.vec_free(self.nums)
        __rt.bytes_free(self.arena)
        __rt.vec_free(self.ht)
    }

    /// Returns `true` if `s` parsed as valid TOML v1.0.0.
    pub fn is_valid(self) -> bool { self.valid != 0 }

    /// Returns the number of top-level keys/tables in the document.
    pub fn len(self) -> i64 {
        if self.valid == 0 || self.nodes.len() <= 1 { return 0 }
        container_len(self.nodes, 1)
    }

    /// Returns total number of parsed nodes in the document arena.
    pub fn count_nodes(self) -> i64 {
        if self.valid == 0 || self.nodes.len() <= 1 { return 0 }
        self.nodes.len() - 1
    }

    /// Returns `true` if the root table contains `key`.
    pub fn has_key(self, key: str) -> bool {
        if self.valid == 0 || self.nodes.len() <= 1 || cfg_kind(self.nodes[1].val) != CFG_TABLE { return false }
        table_find_str_slice(self, 1, __mem.ptr_of(key), 0, str.len(key)) != 0
    }

    /// Returns unescaped string (or formatted scalar/datetime) for top-level `key`, or `""`.
    pub fn get_str(self, key: str) -> str {
        if self.valid == 0 || self.nodes.len() <= 1 || cfg_kind(self.nodes[1].val) != CFG_TABLE {
            return str.slice("", 0, 0)
        }
        let nid = table_find_str_slice(self, 1, __mem.ptr_of(key), 0, str.len(key))
        if nid == 0 { return str.slice("", 0, 0) }
        node_to_str(self, nid)
    }

    /// Returns integer value for top-level `key` (or `0`).
    pub fn get_i64(self, key: str) -> i64 {
        if self.valid == 0 || self.nodes.len() <= 1 || cfg_kind(self.nodes[1].val) != CFG_TABLE { return 0 }
        let nid = table_find_str_slice(self, 1, __mem.ptr_of(key), 0, str.len(key))
        if nid == 0 { return 0 }
        let v = self.nodes[nid].val
        let k = cfg_kind(v)
        if k == CFG_INT { return cfg_int_val(v, self.nums) }
        if k == CFG_BOOL { return v & 1 }
        if k == CFG_FLOAT { return math.f64_from_bits(self.nums[v & MASK28]) as i64 }
        0
    }

    /// Returns floating-point value for top-level `key` (or `0.0`).
    pub fn get_f64(self, key: str) -> f64 {
        if self.valid == 0 || self.nodes.len() <= 1 || cfg_kind(self.nodes[1].val) != CFG_TABLE { return 0.0 }
        let nid = table_find_str_slice(self, 1, __mem.ptr_of(key), 0, str.len(key))
        if nid == 0 { return 0.0 }
        let v = self.nodes[nid].val
        let k = cfg_kind(v)
        if k == CFG_FLOAT { return math.f64_from_bits(self.nums[v & MASK28]) }
        if k == CFG_INT { return cfg_int_val(v, self.nums) as f64 }
        0.0
    }

    /// Returns boolean value for top-level `key`.
    pub fn get_bool(self, key: str) -> bool {
        if self.valid == 0 || self.nodes.len() <= 1 || cfg_kind(self.nodes[1].val) != CFG_TABLE { return false }
        let nid = table_find_str_slice(self, 1, __mem.ptr_of(key), 0, str.len(key))
        if nid == 0 { return false }
        let v = self.nodes[nid].val
        cfg_kind(v) == CFG_BOOL && (v & 1) != 0
    }

    /// Returns `true` if dotted/indexed path (e.g. `"database.ports.0"`) exists.
    pub fn has_path(self, path: str) -> bool {
        resolve_path(self, path) != 0
    }

    /// Resolves dotted/indexed path (e.g. `"products.1.name"`) as a string, or `""`.
    pub fn get_path(self, path: str) -> str {
        let nid = resolve_path(self, path)
        if nid == 0 { return str.slice("", 0, 0) }
        node_to_str(self, nid)
    }

    /// Resolves dotted/indexed path as an `i64`, or `0`.
    pub fn get_path_i64(self, path: str) -> i64 {
        let nid = resolve_path(self, path)
        if nid == 0 { return 0 }
        let v = self.nodes[nid].val
        let k = cfg_kind(v)
        if k == CFG_INT { return cfg_int_val(v, self.nums) }
        if k == CFG_BOOL { return v & 1 }
        if k == CFG_FLOAT { return math.f64_from_bits(self.nums[v & MASK28]) as i64 }
        0
    }

    /// Resolves dotted/indexed path as an `f64`, or `0.0`.
    pub fn get_path_f64(self, path: str) -> f64 {
        let nid = resolve_path(self, path)
        if nid == 0 { return 0.0 }
        let v = self.nodes[nid].val
        let k = cfg_kind(v)
        if k == CFG_FLOAT { return math.f64_from_bits(self.nums[v & MASK28]) }
        if k == CFG_INT { return cfg_int_val(v, self.nums) as f64 }
        0.0
    }

    /// Resolves dotted/indexed path as a `bool`.
    pub fn get_path_bool(self, path: str) -> bool {
        let nid = resolve_path(self, path)
        if nid == 0 { return false }
        let v = self.nodes[nid].val
        cfg_kind(v) == CFG_BOOL && (v & 1) != 0
    }

    /// Returns number of children of the table or array at `path` (or `0`).
    pub fn path_len(self, path: str) -> i64 {
        let nid = resolve_path(self, path)
        if nid == 0 { return 0 }
        container_len(self.nodes, nid)
    }

    /// Returns value kind tag at `path` (`0=null, 1=bool, 2=int, 3=float, 4/5=str, 6=datetime, 7=array, 8=table`, or `-1`).
    pub fn path_kind(self, path: str) -> i64 {
        let nid = resolve_path(self, path)
        if nid == 0 { return -1 }
        cfg_kind(self.nodes[nid].val)
    }

    /// Returns top-level keys of the root table as a `StrVec`.
    pub fn keys(self) -> StrVec {
        var out = StrVec.new()
        if self.valid == 0 || self.nodes.len() <= 1 || cfg_kind(self.nodes[1].val) != CFG_TABLE { return out }
        var cur = cfg_first(self.nodes[1].val)
        while cur != 0 {
            let m = self.nodes[cur].meta
            let raw_kl = cfg_key_len_raw(m)
            if hint.likely(raw_kl < CFG_KEY_IN_ARENA) {
                let off = cfg_key_off(m)
                out.push(str.slice(self.src, off, off + raw_kl))
            } else {
                let e = self.nums[cfg_key_off(m)]
                let off = cfg_seg_off(e)
                let len = cfg_seg_len(e)
                if cfg_seg_arena(e) != 0 {
                    out.push(self.arena.slice_str(off, len))
                } else {
                    out.push(str.slice(self.src, off, off + len))
                }
            }
            cur = cfg_next(m)
        }
        out
    }

    /// Transcodes the parsed TOML document into compact RFC 8259 JSON.
    pub fn to_json(self) -> str {
        if self.valid == 0 || self.nodes.len() <= 1 { return str.slice("null", 0, 4) }
        var out = Bytes.with_capacity(self.src_len + 64)
        node_to_json_rec(self, 1, mut out, 0)
        out.to_str()
    }
}

// ---------------------------------------------------------------------------
// Streaming `TomlBuilder` (RAII-freed automatically at scope exit)
// ---------------------------------------------------------------------------
@inline
fn tb_write_key(mut out: Bytes, k: str) {
    let klen = str.len(k)
    if klen == 0 { out.push(34); out.push(34); return }
    let kp = __mem.ptr_of(k)
    var bare = true
    var i: i64 = 0
    while i < klen {
        if !is_bare(__mem.load_u8(kp, i)) { bare = false; break }
        i += 1
    }
    if hint.likely(bare) {
        bytes_push_ptr_slice(mut out, kp, 0, klen)
    } else {
        emit_json_str_src(mut out, kp, 0, klen)
    }
}

/// Streaming TOML v1.0.0 serializer with automatic key quoting and string escaping (RAII-freed at scope exit).
pub struct TomlBuilder {
    buf: Bytes,
}

impl TomlBuilder {
    /// Creates a new empty `TomlBuilder`.
    pub fn new() -> TomlBuilder {
        TomlBuilder.with_capacity(128)
    }

    /// Creates a `TomlBuilder` pre-allocated with `cap` bytes.
    pub fn with_capacity(cap: i64) -> TomlBuilder {
        let c = if cap > 16 { cap } else { 128 }
        TomlBuilder { buf: Bytes.with_capacity(c) }
    }

    pub fn __drop(mut self) {
        __rt.bytes_free(self.buf)
    }

    /// Emits a `[name]` table header.
    pub fn table(mut self, name: str) {
        var b = self.buf
        if b.len() > 0 { b.push(10) }
        b.push(91)
        let nlen = str.len(name)
        if nlen > 0 { bytes_push_ptr_slice(mut b, __mem.ptr_of(name), 0, nlen) }
        b.push(93)
        b.push(10)
    }

    /// Emits a `[[name]]` array-of-tables header.
    pub fn array_table(mut self, name: str) {
        var b = self.buf
        if b.len() > 0 { b.push(10) }
        b.push(91); b.push(91)
        let nlen = str.len(name)
        if nlen > 0 { bytes_push_ptr_slice(mut b, __mem.ptr_of(name), 0, nlen) }
        b.push(93); b.push(93); b.push(10)
    }

    /// Emits `k = "v"` with TOML escaping.
    pub fn kv_str(mut self, k: str, v: str) {
        var b = self.buf
        tb_write_key(mut b, k)
        b.push(32); b.push(61); b.push(32)
        emit_json_str_src(mut b, __mem.ptr_of(v), 0, str.len(v))
        b.push(10)
    }

    /// Emits `k = v` for integer `v`.
    pub fn kv_i64(mut self, k: str, v: i64) {
        var b = self.buf
        tb_write_key(mut b, k)
        b.push(32); b.push(61); b.push(32)
        bytes_push_i64(mut b, v)
        b.push(10)
    }

    /// Emits `k = v` for floating-point `v`.
    pub fn kv_f64(mut self, k: str, v: f64) {
        var b = self.buf
        tb_write_key(mut b, k)
        b.push(32); b.push(61); b.push(32)
        bytes_push_f64(mut b, v)
        b.push(10)
    }

    /// Emits `k = true|false`.
    pub fn kv_bool(mut self, k: str, v: bool) {
        var b = self.buf
        tb_write_key(mut b, k)
        b.push(32); b.push(61); b.push(32)
        if v {
            b.push(116); b.push(114); b.push(117); b.push(101); b.push(10)
        } else {
            b.push(102); b.push(97); b.push(108); b.push(115); b.push(101); b.push(10)
        }
    }

    /// Emits `k = [a, b, c]` from a `Vec[i64]`.
    pub fn kv_i64_array(mut self, k: str, v: Vec[i64]) {
        var b = self.buf
        tb_write_key(mut b, k)
        b.push(32); b.push(61); b.push(32); b.push(91)
        var i: i64 = 0
        let n = v.len()
        while i < n {
            if i > 0 { b.push(44); b.push(32) }
            bytes_push_i64(mut b, v[i])
            i += 1
        }
        b.push(93); b.push(10)
    }

    /// Emits `k = ["a", "b"]` from a `StrVec`.
    pub fn kv_str_array(mut self, k: str, v: StrVec) {
        var b = self.buf
        tb_write_key(mut b, k)
        b.push(32); b.push(61); b.push(32); b.push(91)
        var i: i64 = 0
        let n = v.len()
        while i < n {
            if i > 0 { b.push(44); b.push(32) }
            let elem = v.get(i)
            emit_json_str_src(mut b, __mem.ptr_of(elem), 0, str.len(elem))
            i += 1
        }
        b.push(93); b.push(10)
    }

    /// Emits a `# text` comment line.
    pub fn comment(mut self, text: str) {
        var b = self.buf
        b.push(35); b.push(32)
        let tlen = str.len(text)
        if tlen > 0 { bytes_push_ptr_slice(mut b, __mem.ptr_of(text), 0, tlen) }
        b.push(10)
    }

    /// Emits a blank separator line.
    pub fn blank(mut self) {
        var b = self.buf
        b.push(10)
    }

    /// Returns the serialized TOML string.
    pub fn finish(self) -> str {
        self.buf.to_str()
    }
}

/// Parses TOML string `s` into a zero-copy `TomlDoc` (RAII-freed on scope exit).
pub fn parse(s: str) -> TomlDoc {
    TomlDoc.parse(s)
}

/// Validates strict TOML v1.0.0 syntax.
pub fn validate(s: str) -> bool {
    let doc = TomlDoc.parse(s)
    doc.is_valid()
}

/// Parses TOML `s` and converts it directly into compact RFC 8259 JSON.
pub fn to_json(s: str) -> str {
    let doc = TomlDoc.parse(s)
    doc.to_json()
}

/// Creates a new streaming `TomlBuilder` (RAII-freed on scope exit).
pub fn builder() -> TomlBuilder {
    TomlBuilder.new()
}
