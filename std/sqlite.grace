//! In-memory relational engine with SQLite SQL and binary file I/O.
//!
//! Supports UTF-8 and UTF-16 databases, page sizes from 512 to 65,536 bytes,
//! auto-vacuum (NONE, FULL, INCREMENTAL), VACUUM / VACUUM INTO, rowid and
//! WITHOUT ROWID tables, STRICT tables, generated columns (VIRTUAL and STORED),
//! explicit collations (BINARY, NOCASE, RTRIM), partial and expression indexes,
//! composite constraints, triggers, views, window functions, CTEs, JSON1 and
//! SQLite date/time functions.
//! File transactions use SQLite byte-range locks and synced rollback journals or WAL.
//! The empty 12-byte page trailers used by Apple's SQLite are preserved.
//! Other reserved layouts are read-only and snapshots retain the original bytes.
//! Writers serialize at publication. Deferred transactions reject stale snapshots.
//! Explicit transactions and savepoints use an in-memory undo log.

use std.str
use std.rt_sqlite_pager.{pager_path, pager_exists, pager_backup, pager_read_cached, pager_reserve, pager_release, pager_transact, pager_transact_ex, pager_transact_inplace, pager_wal_status, pager_open_pages, PageMap, pages_new, pages_end, pages_whole, pages_resize, pages_drop, pages_stored, page_need, pages_all, pages_dirty, pages_find, pages_hold, pager_log_empty, pager_clock, pager_retry, pager_journal_mode_byte}
use std.math
use std.time
use std.crypto
use std.bits
use std.hint
use std.rt_json_write.{json_push_escaped, json_keys, json_push_key}
use std.enc
use std.hash
use std.json
use std.json.{JsonDoc}
use std.collections.{HashMap, HashSet, StrMap, Dict}

// ===========================================================================
// 1. Public Constants & Value / Error Codes
// ===========================================================================

/// SQLite storage class: NULL.
pub const SQLITE_NULL: i64 = 0
/// SQLite storage class: 64-bit signed integer.
pub const SQLITE_INT: i64  = 1
/// SQLite storage class: IEEE-754 64-bit floating point.
pub const SQLITE_REAL: i64 = 2
/// SQLite storage class: UTF-8 text.
pub const SQLITE_TEXT: i64 = 3
/// SQLite storage class: raw binary BLOB.
pub const SQLITE_BLOB: i64 = 4

/// SQLite result status codes.
pub const SQLITE_OK: i64         = 0
pub const SQLITE_ERROR: i64      = 1
pub const SQLITE_IOERR: i64 = 10
pub const SQLITE_CORRUPT: i64 = 11
pub const SQLITE_FULL: i64 = 13
pub const SQLITE_CANTOPEN: i64 = 14
pub const SQLITE_BUSY: i64       = 5
pub const SQLITE_READONLY: i64   = 8
pub const SQLITE_TOOBIG: i64     = 18
pub const SQLITE_CONSTRAINT: i64 = 19
pub const SQLITE_MISUSE: i64     = 21
pub const SQLITE_RANGE: i64      = 25
pub const SQLITE_MAX_VARIABLE_NUMBER: i64 = 32766
pub const SQLITE_ROW: i64        = 100
pub const SQLITE_DONE: i64       = 101

// PAX block constants (512 rows per columnar block: even a small table has one)
const BLK_SHIFT: i64 = 9
const BLK_SIZE: i64  = 512
const BLK_MASK: i64  = 511

// Compact references use 30 length bits and 32 offset bits. Bit 62 marks
// indirection: a database cell indexes the large-object vectors, whereas
// a transient slab beyond 4 GiB stores the length before the payload.
pub const SQLITE_MAX_LENGTH: i64 = 1_000_000_000
const SLAB_LEN_BITS: i64 = 30
const SLAB_LEN_MASK: i64 = 0x3FFFFFFF
const SLAB_MAX_OFF: i64  = 0xFFFFFFFF
const SLAB_BIG_BIT: i64  = 0x4000000000000000
const SLAB_BIG_MASK: i64 = 0x3FFFFFFFFFFFFFFF
const DB_LARGE_VALUE: i64 = 16_777_216
// Values from this size on have storage of their own in a database file, so that
// they can stay on disk. Loaded ones are dropped once they exceed DB_COLD_KEEP.
const DB_COLD_VALUE: i64  = 1024
const DB_COLD_KEEP: i64   = 262144
const DB_COLD_LIMIT: i64  = 4194304 // during a statement

// Column affinity constants
const AFF_NONE: i64 = 0
const AFF_INT: i64  = 1
const AFF_REAL: i64 = 2
const AFF_TEXT: i64 = 3
const AFF_BLOB: i64 = 4

// Column constraint flags
const CF_PK: i64          = 1
const CF_ROWID: i64       = 2
const CF_NOT_NULL: i64    = 4
const CF_UNIQUE: i64      = 8
const CF_HAS_DEFAULT: i64 = 16
const CF_AUTO: i64        = 32
const CF_STRICT: i64      = 64
const CF_CHECK: i64       = 128
const CF_REFERENCE: i64   = 256
const CF_VIRTUAL: i64     = 512
const CF_STORED: i64      = 1024
const CF_GENERATED: i64   = 1536
const CF_COLL_SHIFT: i64  = 12
const CF_COLL_MASK: i64   = 12288 // (3 << 12): 0/1=BINARY, 2=NOCASE, 3=RTRIM
const CF_DYN_DEFAULT: i64 = 16384

// Built-in collation IDs
const COLL_NONE: i64   = 0
const COLL_BINARY: i64 = 1
const COLL_NOCASE: i64 = 2
const COLL_RTRIM: i64  = 3
const COLL_EXPLICIT: i64 = 4
const SEQUENCE_SQL: str = "CREATE TABLE sqlite_sequence(name,seq)"

// Undo log operation tags
const UNDO_INSERT: i64      = 1
const UNDO_DELETE: i64      = 2
const UNDO_UPDATE_CELL: i64 = 3
const UNDO_UPDATE_RID: i64  = 4
const UNDO_NEXT_ROWID: i64  = 5
const UNDO_PRAGMA: i64      = 6
const UNDO_SCHEMA_COOKIE: i64 = 20
const UNDO_VIEW: i64 = 21
const UNDO_TRIGGER: i64 = 22
const UNDO_RENAME_TABLE: i64 = 23
const UNDO_RENAME_INDEX: i64 = 24
const UNDO_RENAME_VIEW: i64 = 25
const UNDO_RENAME_TRIGGER: i64 = 26
const UNDO_TABLE: i64       = 7
const UNDO_INDEX: i64       = 8
const UNDO_ADD_COLUMN: i64  = 9
const UNDO_BLOCK_BASE: i64  = 10
const UNDO_CHECKS: i64      = 11
const UNDO_FK_SCHEMA: i64   = 12
const UNDO_FK_PENDING: i64  = 13
const UNDO_SHIFT_COL: i64   = 27

// SQL token kinds
const ST_EOF: i64    = 0
const ST_INVALID: i64 = -1
const ST_IDENT: i64  = 1
const ST_INT: i64    = 2
const ST_REAL: i64   = 3
const ST_STR: i64    = 4
const ST_BLOB: i64   = 5
const ST_PARAM: i64  = 6
const ST_LPAREN: i64 = 10
const ST_RPAREN: i64 = 11
const ST_COMMA: i64  = 12
const ST_SEMI: i64   = 13
const ST_DOT: i64    = 14
const ST_STAR: i64   = 15
const ST_PLUS: i64   = 16
const ST_MINUS: i64  = 17
const ST_SLASH: i64  = 18
const ST_PCT: i64    = 19
const ST_EQ: i64     = 20
const ST_NE: i64     = 21
const ST_LT: i64     = 22
const ST_LE: i64     = 23
const ST_GT: i64     = 24
const ST_GE: i64     = 25
const ST_CONCAT: i64 = 26 // ||
const ST_AMP: i64    = 27 // &
const ST_PIPE: i64   = 28 // |
const ST_TILDE: i64  = 29 // ~
const ST_SHL: i64    = 30 // <<
const ST_SHR: i64    = 31 // >>
const ST_ARROW: i64  = 32 // ->
const ST_ARROW2: i64 = 33 // ->>

// Expression AST node kinds
const EX_NULL: i64    = 0
const EX_INT: i64     = 1
const EX_REAL: i64    = 2
const EX_STR: i64     = 3
const EX_BLOB: i64    = 4
const EX_PARAM: i64   = 5 // a = 1-based param idx
const EX_COL: i64     = 6 // s = col name (lower), s2 = table alias (lower or ""), a = resolved col idx, b = resolved tbl idx
const EX_STAR: i64    = 7 // s = table alias or ""
const EX_UNARY: i64   = 8 // a = op (1=NEG, 2=NOT, 3=BITNOT, 4=POS), b = child
const EX_BIN: i64     = 9 // a = op, b = lhs, c = rhs
const EX_ISNULL: i64  = 10 // a = negated (0/1), b = child
const EX_BETWEEN: i64 = 11 // a = negated (0/1), b = expr, c = lo, d = hi
const EX_IN: i64      = 12 // a = negated (0/1), b = expr, c = list_start, d = list_len (or subq_idx if < 0)
const EX_LIKE: i64    = 13 // a = negated (0/1), b = lhs, c = rhs, d = 0 LIKE, 1 GLOB or 2 + ESCAPE expression
const EX_CALL: i64    = 14 // a,b = argument span, c = flags (1=DISTINCT, 2=STAR), d = resolved function
const EX_CASE: i64    = 15 // a = base_expr (-1 if searched), b = when_start, c = when_count (pairs in list), d = else_expr (-1)
const EX_CAST: i64    = 16 // a = child, b = target_aff
const EX_SUBQ: i64    = 17 // a = index in ExprPool.queries
const EX_CHECK_COL: i64 = 18 // a = resolved candidate column, b = its affinity
const EX_TRIGGER_COL: i64 = 19 // a = 0 OLD / 1 NEW, s = column name
const EX_RAISE: i64 = 20
const EX_COLLATE: i64 = 22 // a = child, b = coll_id (1..3)

// Binary ops
const BOP_ADD: i64    = 1
const BOP_SUB: i64    = 2
const BOP_MUL: i64    = 3
const BOP_DIV: i64    = 4
const BOP_MOD: i64    = 5
const BOP_CONCAT: i64 = 6
const BOP_BITAND: i64 = 7
const BOP_BITOR: i64  = 8
const BOP_SHL: i64    = 9
const BOP_SHR: i64    = 10
const BOP_EQ: i64     = 11
const BOP_NE: i64     = 12
const BOP_LT: i64     = 13
const BOP_LE: i64     = 14
const BOP_GT: i64     = 15
const BOP_GE: i64     = 16
const BOP_IS: i64     = 17
const BOP_ISNOT: i64  = 18
const BOP_AND: i64    = 19
const BOP_OR: i64     = 20
const BOP_ARROW: i64  = 21
const BOP_ARROW2: i64 = 22

// Statement kinds
const SK_EMPTY: i64        = 0
const SK_SELECT: i64       = 1
const SK_INSERT: i64       = 2
const SK_UPDATE: i64       = 3
const SK_DELETE: i64       = 4
const SK_CREATE_TABLE: i64 = 5
const SK_DROP_TABLE: i64   = 6
const SK_CREATE_INDEX: i64 = 7
const SK_DROP_INDEX: i64   = 8
const SK_ALTER_TABLE: i64  = 9
const SK_BEGIN: i64        = 10
const SK_COMMIT: i64       = 11
const SK_ROLLBACK: i64     = 12
const SK_SAVEPOINT: i64    = 13
const SK_RELEASE: i64      = 14
const SK_PRAGMA: i64       = 15
const SK_CREATE_VIEW: i64  = 16
const SK_DROP_VIEW: i64    = 17
const SK_CREATE_TRIGGER: i64 = 18
const SK_DROP_TRIGGER: i64 = 19
const SK_VACUUM: i64 = 20
const SK_REINDEX: i64 = 21
const SK_ANALYZE: i64 = 22
const STAT1_SQL: str = "CREATE TABLE sqlite_stat1(tbl,idx,stat)"
const TR_BEFORE: i64 = 1
const TR_AFTER: i64 = 2
const TR_INSTEAD: i64 = 3
const TR_IGNORE: i64 = 1
const TR_ABORT: i64 = 2
const TR_ROLLBACK: i64 = 3
const TR_FAIL: i64 = 4

// Compiled fast-path plan tags
const FP_NONE: i64         = 0
const FP_INSERT_FAST: i64  = 1
const FP_PK_SELECT: i64    = 2
const FP_IDX_SELECT: i64   = 3
const FP_COL_AGG: i64      = 4
const FP_SIMPLE_SCAN: i64  = 5
const FP_PK_UPDATE: i64       = 6
const FP_PK_DELETE: i64       = 7
const FP_IDX_ORDER_LIMIT: i64 = 8
const FP_COMPOSITE: i64 = 9

// Conflict modes
const CONF_ABORT: i64   = 0
const CONF_IGNORE: i64  = 1
const CONF_REPLACE: i64 = 2

// Aggregate function codes
const AGG_NONE: i64         = 0
const AGG_COUNT_STAR: i64   = 1
const AGG_COUNT: i64        = 2
const AGG_SUM: i64          = 3
const AGG_AVG: i64          = 4
const AGG_MIN: i64          = 5
const AGG_MAX: i64          = 6
const AGG_TOTAL: i64        = 7
const AGG_GROUP_CONCAT: i64 = 8

// ===========================================================================
// 2. Low-Level Utilities: Slab Packing, Varints, Fast Comparison & Escaping
// ===========================================================================

@inline
fn pack_slab_ref(off: i64, len: i64) -> i64 {
    (off << SLAB_LEN_BITS) | len
}

@inline
fn slab_ref_is_big(v: i64) -> bool {
    (v & SLAB_BIG_BIT) != 0
}

@inline
fn slab_ref_off(v: i64) -> i64 {
    if hint.unlikely(slab_ref_is_big(v)) { return v & SLAB_BIG_MASK }
    bits.lshr(v, SLAB_LEN_BITS)
}

@inline
fn slab_ref_len(v: i64) -> i64 {
    v & SLAB_LEN_MASK
}

// Transient references never index the database's large-object storage.
// Keep metadata in the same owned byte buffer even when a result spans
// more bytes than the compact offset can address.
@inline
fn value_len(slab: Bytes, v: i64) -> i64 {
    if hint.unlikely(slab_ref_is_big(v)) { return slab.read_u64_le((v & SLAB_BIG_MASK) - 8) }
    slab_ref_len(v)
}

@inline
fn slab_start(mut slab: Bytes, n: i64) -> i64 {
    let off = slab.len()
    if hint.likely(off <= SLAB_MAX_OFF && n <= SLAB_LEN_MASK) { return pack_slab_ref(off, n) }
    slab.push_u64_le(n)
    SLAB_BIG_BIT | slab.len()
}

@inline
fn slab_append(mut slab: Bytes, src: Bytes, start: i64, n: i64) -> i64 {
    let v = slab_start(mut slab, n)
    if n > 0 { slab.push_bytes_slice(src, start, n) }
    v
}

@inline
fn slab_append_str(mut slab: Bytes, s: str) -> i64 {
    let v = slab_start(mut slab, str.len(s))
    slab.push_str(s)
    v
}

@inline
fn ascii_lower_byte(c: i64) -> i64 {
    if c >= 65 && c <= 90 { return c + 32 }
    c
}

@inline
fn is_ws(c: i64) -> bool {
    c == 32 || c == 9 || c == 10 || c == 13 || c == 12
}

@inline
fn is_alpha(c: i64) -> bool {
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 95
}

@inline
fn is_digit(c: i64) -> bool {
    c >= 48 && c <= 57
}

@inline
fn is_alnum(c: i64) -> bool {
    is_alpha(c) || is_digit(c)
}

@inline
fn is_hex(c: i64) -> bool {
    (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)
}

@inline
fn hex_val(c: i64) -> i64 {
    if c >= 48 && c <= 57 { return c - 48 }
    if c >= 65 && c <= 70 { return c - 55 }
    if c >= 97 && c <= 102 { return c - 87 }
    0
}

fn str_eq_ci(a: str, b: str) -> bool {
    let n = str.len(a)
    if n != str.len(b) { return false }
    var i: i64 = 0
    while i < n {
        if ascii_lower_byte(str.byte_at(a, i)) != ascii_lower_byte(str.byte_at(b, i)) {
            return false
        }
        i += 1
    }
    true
}

fn infer_affinity(type_name: str) -> i64 {
    let u = str.to_upper(type_name)
    if str.len(u) == 0 { return AFF_BLOB }
    if str.contains(u, "INT") { return AFF_INT }
    if str.contains(u, "CHAR") || str.contains(u, "CLOB") || str.contains(u, "TEXT") { return AFF_TEXT }
    if str.contains(u, "BLOB") { return AFF_BLOB }
    if str.contains(u, "REAL") || str.contains(u, "FLOA") || str.contains(u, "DOUB") { return AFF_REAL }
    // NUMERIC uses integer storage when the conversion is exact.
    AFF_INT
}

// Decode a SQLite varint without crossing the usable page or record header.
@inline
fn sqlite_read_varint(buf: Bytes, pos: i64, n: i64, mut out_len: Vec) -> i64 {
    if pos >= n { out_len[0] = 0; return 0 }
    let b0 = buf[pos]
    if b0 < 128 {
        out_len[0] = 1
        return b0
    }
    var v: i64 = b0 & 0x7F
    var i: i64 = 1
    while i < 8 && pos + i < n {
        let b = buf[pos + i]
        v = (v << 7) | (b & 0x7F)
        if b < 128 {
            out_len[0] = i + 1
            return v
        }
        i += 1
    }
    if pos + 8 < n {
        v = (v << 8) | buf[pos + 8]
        out_len[0] = 9
        return v
    }
    out_len[0] = 0 // unterminated varint
    0
}

// SQLite 3 big-endian 1..9 byte varint encoder (zero heap allocation!).
@inline
fn sqlite_write_varint(mut buf: Bytes, v0: i64) {
    // Negative 64-bit values have high bit set -> always 9-byte encoding
    if v0 < 0 || bits.uge(v0, 0x0100000000000000) {
        buf.push(0x80 | (bits.lshr(v0, 57) & 0x7F))
        buf.push(0x80 | (bits.lshr(v0, 50) & 0x7F))
        buf.push(0x80 | (bits.lshr(v0, 43) & 0x7F))
        buf.push(0x80 | (bits.lshr(v0, 36) & 0x7F))
        buf.push(0x80 | (bits.lshr(v0, 29) & 0x7F))
        buf.push(0x80 | (bits.lshr(v0, 22) & 0x7F))
        buf.push(0x80 | (bits.lshr(v0, 15) & 0x7F))
        buf.push(0x80 | (bits.lshr(v0, 8) & 0x7F))
        buf.push(v0 & 0xFF)
        return
    }
    if v0 < 0x80 {
        buf.push(v0)
        return
    }
    if v0 < 0x4000 {
        buf.push(0x80 | (v0 >> 7))
        buf.push(v0 & 0x7F)
        return
    }
    let tmp = __mem.stack_alloc(9)
    var k: i64 = 0
    var v = v0
    while v > 0 {
        __mem.store_u8(tmp, k, v & 0x7F)
        v = v >> 7
        k += 1
    }
    var i = k - 1
    while i > 0 {
        buf.push(__mem.load_u8(tmp, i) | 0x80)
        i -= 1
    }
    buf.push(__mem.load_u8(tmp, 0))
}

@inline
fn sqlite_varint_size(v0: i64) -> i64 {
    if v0 < 0 || bits.uge(v0, 0x0100000000000000) { return 9 }
    if v0 < 0x80 { return 1 }
    if v0 < 0x4000 { return 2 }
    if v0 < 0x200000 { return 3 }
    if v0 < 0x10000000 { return 4 }
    if v0 < 0x0800000000 { return 5 }
    if v0 < 0x040000000000 { return 6 }
    if v0 < 0x02000000000000 { return 7 }
    8
}

// SQLite TEXT positions count Unicode code points. A BLOB always uses
// byte offsets. Work with bounded byte spans to preserve embedded zeroes.
@inline
fn sql_next(data: Bytes, i: i64, end: i64) -> i64 {
    var next = i + 1
    if data[i] >= 192 {
        while next < end && (data[next] & 192) == 128 { next += 1 }
    }
    next
}

@inline
fn sql_advance(data: Bytes, start: i64, end: i64, count: i64) -> i64 {
    var i = start
    var left = count
    while left > 0 && i < end && data[i] != 0 {
        i = sql_next(data, i, end)
        left -= 1
    }
    i
}

fn sql_char_count(data: Bytes, start: i64, end: i64) -> i64 {
    var i = start
    var n = 0
    while i < end {
        // Eight ASCII bytes with no NUL can be counted in one step.
        if i + 8 <= end {
            let word = data.read_u64_le(i)
            let high = 0x8080808080808080
            if ((word | bits.sub_wrap(word, 0x0101010101010101)) & high) == 0 {
                n += 8
                i += 8
                continue
            }
        }
        if data[i] == 0 { break }
        i = sql_next(data, i, end)
        n += 1
    }
    n
}

fn sql_codepoint(data: Bytes, i: i64, end: i64) -> i64 {
    let first = data[i]
    if first < 192 { return first }
    var cp = if first < 224 { first & 31 } else if first < 240 { first & 15 } else { first & 7 }
    var pos = i + 1
    while pos < end && (data[pos] & 192) == 128 {
        if cp > 0x10ffff { return 0xfffd }
        cp = (cp << 6) | (data[pos] & 63)
        pos += 1
    }
    if cp < 128 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff) || cp == 0xfffe || cp == 0xffff {
        return 0xfffd
    }
    cp
}

fn sql_push_cp(mut out: Bytes, value: i64) {
    let cp = if value < 0 || value > 0x10ffff { 0xfffd } else { value }
    if cp < 128 { out.push(cp); return }
    if cp < 2048 { out.push(192 | (cp >> 6)) }
    else {
        if cp < 65536 { out.push(224 | (cp >> 12)) }
        else {
            out.push(240 | (cp >> 18))
            out.push(128 | ((cp >> 12) & 63))
        }
        out.push(128 | ((cp >> 6) & 63))
    }
    out.push(128 | (cp & 63))
}

// Match one GLOB character class. A leading ] is literal. A leading ^
// inverts the class. Return the next pattern position or -1 on mismatch.
fn sql_glob_class(pat: Bytes, start: i64, cp: i64) -> i64 {
    var p = start
    let end = pat.len()
    let negated = p < end && pat[p] == 94
    if negated { p += 1 }
    var matched = false
    var prev = -1
    if p < end && pat[p] == 93 {
        matched = cp == 93
        prev = 93
        p += 1
    }
    while p < end {
        let c = sql_codepoint(pat, p, end)
        p = sql_next(pat, p, end)
        if c == 93 { return if matched != negated { p } else { -1 } }
        if c == 45 && prev >= 0 && p < end && pat[p] != 93 {
            let last = sql_codepoint(pat, p, end)
            if cp >= prev && cp <= last { matched = true }
            p = sql_next(pat, p, end)
            prev = -1
        } else {
            if c == cp { matched = true }
            prev = c
        }
    }
    -1
}

// Iterative wildcard matching. Only the latest star needs a retry point.
fn sql_pattern(text: str, pattern: str, glob: bool, escape: i64) -> bool {
    let data = Bytes.from_str(text)
    let pat = Bytes.from_str(pattern)
    let star = if glob { 42 } else { 37 }
    let any = if glob { 63 } else { 95 }
    let tn = data.len()
    let pn = pat.len()
    var t = 0
    var p = 0
    var retry_p = -1
    var retry_t = 0
    while t < tn {
        let c = sql_codepoint(data, t, tn)
        var ok = false
        if p < pn {
            let token = sql_codepoint(pat, p, pn)
            p = sql_next(pat, p, pn)
            if token == escape {
                if p == pn { return false }
                ok = ascii_lower_byte(sql_codepoint(pat, p, pn)) == ascii_lower_byte(c)
                p = sql_next(pat, p, pn)
            } else if token == star {
                retry_p = p
                retry_t = t
                if p == pn { return true }
                continue
            } else if token == any { ok = true }
            else if glob && token == 91 {
                p = sql_glob_class(pat, p, c)
                ok = p >= 0
            } else if glob { ok = token == c }
            else { ok = ascii_lower_byte(token) == ascii_lower_byte(c) }
        }
        if ok { t = sql_next(data, t, tn) }
        else if retry_p >= 0 {
            retry_t = sql_next(data, retry_t, tn)
            t = retry_t
            p = retry_p
        } else { return false }
    }
    while p < pn && pat[p] == star && escape != star { p += 1 }
    p == pn
}

// ===========================================================================
// 3. Flat-Arena Result Set (`SqliteRows`) — Zero Per-Row / Per-Cell Malloc
// ===========================================================================

// A nested SELECT retains declared affinities independently of the values
// it produced. For example an empty integer column is still numeric.
struct SqlProjectionTypes {
    affinity: Bytes,
    collation: Bytes,
}

/// Materialized flat-arena query result set (3 contiguous buffers for all rows & cells).
// Rows inside the engine, which several parts may refer to at once
struct SqlRows {
    projection: SqlProjectionTypes,
    pub nrows: i64,
    pub ncols: i64,
    pub col_names: StrVec,
    pub col_name_map: StrMap,
    pub vals: Vec[i64],
    pub tags: Bytes,
    pub slab: Bytes,
}

fn sqlite_rows_empty() -> SqlRows {
    SqlRows {
        projection: 0 as SqlProjectionTypes,
        nrows: 0,
        ncols: 0,
        col_names: StrVec.new(),
        col_name_map: StrMap.new(),
        vals: Vec.new(),
        tags: Bytes.new(),
        slab: Bytes.new(),
    }
}

fn sqlite_rows_with_cols(names: StrVec, cap_rows: i64) -> SqlRows {
    let nc = names.len()
    var own_names = StrVec.with_capacity(nc)
    var cmap = StrMap.with_capacity(if nc < 8 { 8 } else { nc * 2 })
    var i: i64 = 0
    while i < nc {
        let nm = names.get(i)
        own_names.push(nm)
        let low = str.to_lower(nm)
        if !cmap.contains(low) { cmap.insert(low, i) }
        i += 1
    }
    var cr = cap_rows
    if cr < 4 { cr = 4 }
    SqlRows {
        projection: 0 as SqlProjectionTypes,
        nrows: 0,
        ncols: nc,
        col_names: own_names,
        col_name_map: cmap,
        vals: Vec.with_capacity(cr * (if nc > 0 { nc } else { 1 })),
        tags: Bytes.with_capacity(cr * (if nc > 0 { nc } else { 1 })),
        slab: Bytes.with_capacity(cr * 16),
    }
}

// The rows of a statement. They belong to whoever has them, and are freed with them.
pub struct SqliteRows {
    projection: SqlProjectionTypes,
    pub nrows: i64,
    pub ncols: i64,
    pub col_names: StrVec,
    pub col_name_map: StrMap,
    pub vals: Vec[i64],
    pub tags: Bytes,
    pub slab: Bytes,
}

// The same rows for reading. `SqlRows` has the same fields.
@inline
fn sql_inner(rows: SqliteRows) -> SqlRows of(rows) { __mem.ptr_of(rows) as SqlRows }

fn sql_no_rows() -> SqliteRows {
    SqliteRows {
        projection: 0 as SqlProjectionTypes, nrows: 0, ncols: 0, col_names: StrVec.new(), col_name_map: StrMap.new(),
        vals: Vec.new(), tags: Bytes.new(), slab: Bytes.new(),
    }
}

// Reading, for the engine as well as for `SqliteRows`
impl SqlRows {
    fn col_index(self, name: str) -> i64 {
        self.col_name_map.get_or(str.to_lower(name), -1)
    }

    @inline
    fn col_type(self, row: i64, col: i64) -> i64 {
        if hint.unlikely(row < 0 || row >= self.nrows || col < 0 || col >= self.ncols) { return SQLITE_NULL }
        self.tags[row * self.ncols + col]
    }

    @inline
    fn i64(self, row: i64, col: i64) -> i64 {
        if hint.unlikely(row < 0 || row >= self.nrows || col < 0 || col >= self.ncols) { return 0 }
        let idx = row * self.ncols + col
        let t = self.tags[idx]
        if hint.likely(t == SQLITE_INT) { return self.vals[idx] }
        if t == SQLITE_REAL { return math.f64_from_bits(self.vals[idx]) as i64 }
        if t == SQLITE_TEXT {
            let v = self.vals[idx]
            return self.slab.slice_parse_i64(slab_ref_off(v), value_len(self.slab, v))
        }
        0
    }

    @inline
    fn f64(self, row: i64, col: i64) -> f64 {
        if hint.unlikely(row < 0 || row >= self.nrows || col < 0 || col >= self.ncols) { return 0.0 }
        let idx = row * self.ncols + col
        let t = self.tags[idx]
        if hint.likely(t == SQLITE_REAL) { return math.f64_from_bits(self.vals[idx]) }
        if t == SQLITE_INT { return self.vals[idx] as f64 }
        if t == SQLITE_TEXT {
            let v = self.vals[idx]
            return str.parse_f64_or(self.slab.slice_str(slab_ref_off(v), value_len(self.slab, v)), 0.0)
        }
        0.0
    }

    @inline
    fn bool(self, row: i64, col: i64) -> bool {
        if hint.unlikely(row < 0 || row >= self.nrows || col < 0 || col >= self.ncols) { return false }
        let idx = row * self.ncols + col
        let t = self.tags[idx]
        if t == SQLITE_INT { return self.vals[idx] != 0 }
        if t == SQLITE_REAL { return math.f64_from_bits(self.vals[idx]) != 0.0 }
        if t == SQLITE_TEXT {
            let v = self.vals[idx]
            let off = slab_ref_off(v)
            let ln = value_len(self.slab, v)
            if ln == 0 { return false }
            if self.slab.slice_eq_str(off, ln, "0") || self.slab.slice_eq_str(off, ln, "false") { return false }
            return true
        }
        false
    }

    fn str(self, row: i64, col: i64) -> str {
        if hint.unlikely(row < 0 || row >= self.nrows || col < 0 || col >= self.ncols) { return "" }
        let idx = row * self.ncols + col
        let t = self.tags[idx]
        if t == SQLITE_TEXT || t == SQLITE_BLOB {
            let v = self.vals[idx]
            return self.slab.slice_str(slab_ref_off(v), value_len(self.slab, v))
        }
        if t == SQLITE_INT { return str.from_i64(self.vals[idx]) }
        if t == SQLITE_REAL { return str.from_f64(math.f64_from_bits(self.vals[idx]), -1) }
        ""
    }

    @inline
    fn str_eq(self, row: i64, col: i64, expected: str) -> bool {
        if hint.unlikely(row < 0 || row >= self.nrows || col < 0 || col >= self.ncols) { return false }
        let idx = row * self.ncols + col
        let t = self.tags[idx]
        if t != SQLITE_TEXT && t != SQLITE_BLOB { return false }
        let v = self.vals[idx]
        self.slab.slice_eq_str(slab_ref_off(v), value_len(self.slab, v), expected)
    }

    fn bytes(self, row: i64, col: i64) -> Bytes {
        if hint.unlikely(row < 0 || row >= self.nrows || col < 0 || col >= self.ncols) { return Bytes.new() }
        let idx = row * self.ncols + col
        let t = self.tags[idx]
        if t == SQLITE_BLOB || t == SQLITE_TEXT {
            let v = self.vals[idx]
            return self.slab.slice_copy(slab_ref_off(v), value_len(self.slab, v))
        }
        Bytes.new()
    }
}

impl SqliteRows {
    /// Releases the memory of a result that is no longer needed. Text and blobs read from it
    /// before are copies and stay valid. The result is empty afterwards.
    pub fn free(mut self) {
        // Assigning frees the old values
        self.col_names = StrVec.new()
        self.col_name_map = StrMap.new()
        self.vals = Vec.new()
        self.tags = Bytes.new()
        self.slab = Bytes.new()
        self.nrows = 0
        self.ncols = 0
    }

    /// Returns the number of rows in the result set.
    @inline
    pub fn len(self) -> i64 { self.nrows }

    /// Returns `true` if there are zero rows.
    @inline
    pub fn is_empty(self) -> bool { self.nrows == 0 }

    /// Returns the number of columns per row.
    @inline
    pub fn col_count(self) -> i64 { self.ncols }

    /// Returns the column name at 0-based index `col`.
    pub fn col_name(self, col: i64) -> str {
        if col < 0 || col >= self.ncols { return "" }
        self.col_names.get(col)
    }

    /// Resolves a column name (case-insensitive) to its 0-based index, or `-1`.
    pub fn col_index(self, name: str) -> i64 { sql_inner(self).col_index(name) }

    /// Returns SQLite storage class (`SQLITE_NULL..SQLITE_BLOB`) at `(row, col)`.
    @inline
    pub fn col_type(self, row: i64, col: i64) -> i64 { sql_inner(self).col_type(row, col) }

    /// Returns `true` if cell `(row, col)` is `NULL`.
    @inline
    pub fn is_null(self, row: i64, col: i64) -> bool {
        self.col_type(row, col) == SQLITE_NULL
    }

    /// Reads cell `(row, col)` as `i64` (coercing REAL/TEXT if needed, or `0` for NULL).
    @inline
    pub fn i64(self, row: i64, col: i64) -> i64 { sql_inner(self).i64(row, col) }

    /// Alias for `rows.i64(row, col)`.
    @inline
    pub fn at_i64(self, row: i64, col: i64) -> i64 { self.i64(row, col) }

    /// Reads cell `(row, col)` as `f64` (coercing INT/TEXT if needed, or `0.0` for NULL).
    @inline
    pub fn f64(self, row: i64, col: i64) -> f64 { sql_inner(self).f64(row, col) }

    /// Alias for `rows.f64(row, col)`.
    @inline
    pub fn at_f64(self, row: i64, col: i64) -> f64 { self.f64(row, col) }

    /// Reads cell `(row, col)` as `bool` (non-zero INT/REAL or non-empty non-"0"/"false" TEXT).
    @inline
    pub fn bool(self, row: i64, col: i64) -> bool { sql_inner(self).bool(row, col) }

    /// Alias for `rows.bool(row, col)`.
    @inline
    pub fn at_bool(self, row: i64, col: i64) -> bool { self.bool(row, col) }

    /// Reads cell `(row, col)` as UTF-8 `str` (formatting INT/REAL, `""` for NULL).
    pub fn str(self, row: i64, col: i64) -> str { sql_inner(self).str(row, col) }

    /// Alias for `rows.str(row, col)`.
    pub fn at_str(self, row: i64, col: i64) -> str { self.str(row, col) }

    /// Zero-allocation string equality check against cell `(row, col)`.
    @inline
    pub fn str_eq(self, row: i64, col: i64, expected: str) -> bool { sql_inner(self).str_eq(row, col, expected) }

    /// Reads cell `(row, col)` as owned `Bytes` (BLOB or UTF-8 bytes of TEXT).
    pub fn bytes(self, row: i64, col: i64) -> Bytes { sql_inner(self).bytes(row, col) }

    /// Reads `i64` by column name (case-insensitive).
    pub fn get_i64(self, row: i64, name: str) -> i64 {
        let c = self.col_name_map.get_or(str.to_lower(name), -1)
        if c < 0 { return 0 }
        self.i64(row, c)
    }

    /// Reads `f64` by column name (case-insensitive).
    pub fn get_f64(self, row: i64, name: str) -> f64 {
        let c = self.col_name_map.get_or(str.to_lower(name), -1)
        if c < 0 { return 0.0 }
        self.f64(row, c)
    }

    /// Reads `bool` by column name (case-insensitive).
    pub fn get_bool(self, row: i64, name: str) -> bool {
        let c = self.col_name_map.get_or(str.to_lower(name), -1)
        if c < 0 { return false }
        self.bool(row, c)
    }

    /// Reads `str` by column name (case-insensitive).
    pub fn get_str(self, row: i64, name: str) -> str {
        let c = self.col_name_map.get_or(str.to_lower(name), -1)
        if c < 0 { return "" }
        self.str(row, c)
    }

    /// Reads `Bytes` by column name (case-insensitive).
    pub fn get_bytes(self, row: i64, name: str) -> Bytes {
        let c = self.col_name_map.get_or(str.to_lower(name), -1)
        if c < 0 { return Bytes.new() }
        self.bytes(row, c)
    }

    /// Returns `true` if named column in `row` is `NULL`.
    pub fn get_is_null(self, row: i64, name: str) -> bool {
        let c = self.col_name_map.get_or(str.to_lower(name), -1)
        if c < 0 { return true }
        self.is_null(row, c)
    }

    /// Extracts an entire `i64` column into a contiguous `Vec[i64]`.
    pub fn col_i64_vec(self, col: i64) -> Vec[i64] {
        var out = Vec.with_capacity(self.nrows)
        if col < 0 || col >= self.ncols { return out }
        let nc = self.ncols
        var r: i64 = 0
        while r < self.nrows {
            let idx = r * nc + col
            let t = self.tags[idx]
            if hint.likely(t == SQLITE_INT) { out.push(self.vals[idx]) }
            else { out.push(self.i64(r, col)) }
            r += 1
        }
        out
    }

    /// Extracts an entire string column into a `StrVec`.
    pub fn col_str_vec(self, col: i64) -> StrVec {
        var out = StrVec.with_capacity(self.nrows)
        if col < 0 || col >= self.ncols { return out }
        var r: i64 = 0
        while r < self.nrows {
            out.push(self.str(r, col))
            r += 1
        }
        out
    }

    /// Directly streams all rows into a compact RFC 8259 JSON array of objects (`[{...},...]`)
    /// with pre-formatted key prefixes and word-at-a-time string escaping.
    @hot
    pub fn to_json(self) -> str {
        let nr = self.nrows
        let nc = self.ncols
        var koff = Vec.with_capacity(nc + 1)
        let kbuf = json_keys(self.col_names, 0, nc, mut koff)
        var sb = StringBuilder.with_capacity(nr * nc * 18 + 32)
        sb.push_byte(91) // [
        var r: i64 = 0
        while r < nr {
            if r > 0 { sb.push_byte(44) }
            let base = r * nc
            var c: i64 = 0
            while c < nc {
                json_push_key(mut sb, kbuf, koff[c], koff[c + 1])
                let idx = base + c
                let t = self.tags[idx]
                if t == SQLITE_INT {
                    sb.push_i64(self.vals[idx])
                } else if t == SQLITE_REAL {
                    json.write_f64(mut sb, math.f64_from_bits(self.vals[idx]))
                } else if t == SQLITE_TEXT {
                    let v = self.vals[idx]
                    json_push_escaped(mut sb, self.slab, slab_ref_off(v), value_len(self.slab, v))
                } else if t == SQLITE_BLOB {
                    let v = self.vals[idx]
                    let b = self.slab.slice_copy(slab_ref_off(v), value_len(self.slab, v))
                    sb.push_byte(34)
                    sb.push_str(enc.base64_encode_bytes(b))
                    sb.push_byte(34)
                } else {
                    sb.push_str("null")
                }
                c += 1
            }
            if nc == 0 { sb.push_byte(123) }
            sb.push_byte(125) // }
            r += 1
        }
        sb.push_byte(93) // ]
        sb.finish()
    }
}

// ===========================================================================
// 4. SQL Lexer & Flat-SoA Expression / Statement AST
// ===========================================================================

struct SqlTokens {
    pub kinds: Vec[i64],
    pub starts: Vec[i64],
    pub lens: Vec[i64],
    pub ints: Vec[i64],
    pub strs: StrVec,
    pub src: str,
}

fn sql_lex(src: str) -> SqlTokens {
    let n = str.len(src)
    var kinds = Vec.with_capacity(32)
    var starts = Vec.with_capacity(32)
    var lens = Vec.with_capacity(32)
    var ints = Vec.with_capacity(32)
    var strs = StrVec.with_capacity(32)
    var p: i64 = 0
    while p < n {
        let c = str.byte_at(src, p)
        if is_ws(c) { p += 1; continue }
        // Line comment -- ...
        if c == 45 && p + 1 < n && str.byte_at(src, p + 1) == 45 {
            p += 2
            while p < n && str.byte_at(src, p) != 10 { p += 1 }
            continue
        }
        // Block comment /* ... */
        if c == 47 && p + 1 < n && str.byte_at(src, p + 1) == 42 {
            p += 2
            while p + 1 < n && !(str.byte_at(src, p) == 42 && str.byte_at(src, p + 1) == 47) { p += 1 }
            if p + 1 < n { p += 2 } else { p = n }
            continue
        }
        // Blob literal X'...' or x'...'
        if (c == 88 || c == 120) && p + 1 < n && str.byte_at(src, p + 1) == 39 {
            let st = p
            p += 2
            var sb = StringBuilder.with_capacity(32)
            while p < n && str.byte_at(src, p) != 39 {
                sb.push_byte(str.byte_at(src, p))
                p += 1
            }
            if p < n { p += 1 }
            kinds.push(ST_BLOB); starts.push(st); lens.push(p - st); ints.push(0); strs.push(sb.finish())
            continue
        }
        // Single-quoted string literal '...' (with '' escaping)
        if c == 39 {
            let st = p
            p += 1
            var sb = StringBuilder.with_capacity(32)
            while p < n {
                let ch = str.byte_at(src, p)
                if ch == 39 {
                    if p + 1 < n && str.byte_at(src, p + 1) == 39 {
                        sb.push_byte(39)
                        p += 2
                        continue
                    }
                    p += 1
                    break
                }
                sb.push_byte(ch)
                p += 1
            }
            kinds.push(ST_STR); starts.push(st); lens.push(p - st); ints.push(0); strs.push(sb.finish())
            continue
        }
        // Quoted identifier "...", `...`, [...]
        if c == 34 || c == 96 || c == 91 {
            let st = p
            let close_c = if c == 91 { 93 } else { c }
            p += 1
            var sb = StringBuilder.with_capacity(24)
            while p < n {
                let ch = str.byte_at(src, p)
                if ch == close_c {
                    if close_c != 93 && p + 1 < n && str.byte_at(src, p + 1) == close_c {
                        sb.push_byte(close_c)
                        p += 2
                        continue
                    }
                    p += 1
                    break
                }
                sb.push_byte(ch)
                p += 1
            }
            kinds.push(ST_IDENT); starts.push(st); lens.push(p - st); ints.push(1); strs.push(sb.finish())
            continue
        }
        // Numbered placeholders are bounded before arithmetic or allocation.
        if c == 63 || (c == 36 && p + 1 < n && is_digit(src[p + 1])) {
            let st = p
            p += 1
            var num = 0
            while p < n && is_digit(src[p]) {
                if num <= SQLITE_MAX_VARIABLE_NUMBER { num = num * 10 + (src[p] - 48) }
                p += 1
            }
            if p > st + 1 && num == 0 { num = SQLITE_MAX_VARIABLE_NUMBER + 1 }
            kinds.push(ST_PARAM); starts.push(st); lens.push(p - st); ints.push(num); strs.push("")
            continue
        }
        if c == 58 || c == 64 || c == 36 {
            let st = p
            p += 1
            while p < n && is_alnum(src[p]) { p += 1 }
            kinds.push(ST_PARAM); starts.push(st); lens.push(p - st); ints.push(-1); strs.push(str.slice(src, st, p))
            continue
        }
        // Number: int, hex 0x..., or real
        if is_digit(c) || (c == 46 && p + 1 < n && is_digit(str.byte_at(src, p + 1))) {
            let st = p
            if c == 48 && p + 1 < n && (str.byte_at(src, p + 1) == 120 || str.byte_at(src, p + 1) == 88) {
                p += 2
                var hv: i64 = 0
                while p < n && is_hex(str.byte_at(src, p)) {
                    hv = (hv << 4) | hex_val(str.byte_at(src, p))
                    p += 1
                }
                kinds.push(ST_INT); starts.push(st); lens.push(p - st); ints.push(hv); strs.push("")
                continue
            }
            var is_real = false
            var iv: i64 = 0
            while p < n && is_digit(str.byte_at(src, p)) {
                // Decimal literals outside signed int64 use SQLite's REAL
                // storage class. Never wrap them into a different rowid.
                let digit = str.byte_at(src, p) - 48
                if iv > 922337203685477580 || (iv == 922337203685477580 && digit > 7) {
                    is_real = true
                } else { iv = iv * 10 + digit }
                p += 1
            }
            if p < n && str.byte_at(src, p) == 46 {
                is_real = true
                p += 1
                while p < n && is_digit(str.byte_at(src, p)) { p += 1 }
            }
            if p < n && (str.byte_at(src, p) == 101 || str.byte_at(src, p) == 69) {
                is_real = true
                p += 1
                if p < n && (str.byte_at(src, p) == 43 || str.byte_at(src, p) == 45) { p += 1 }
                while p < n && is_digit(str.byte_at(src, p)) { p += 1 }
            }
            if is_real {
                let raw = str.slice(src, st, p)
                let fb = str.parse_f64_bits(raw)
                kinds.push(ST_REAL); starts.push(st); lens.push(p - st); ints.push(fb); strs.push(raw)
            } else {
                kinds.push(ST_INT); starts.push(st); lens.push(p - st); ints.push(iv); strs.push("")
            }
            continue
        }
        // Identifier or keyword
        if is_alpha(c) {
            let st = p
            p += 1
            while p < n && is_alnum(str.byte_at(src, p)) { p += 1 }
            let word = str.slice(src, st, p)
            kinds.push(ST_IDENT); starts.push(st); lens.push(p - st); ints.push(0); strs.push(word)
            continue
        }
        // Operators & punctuation
        let st = p
        let c1 = if p + 1 < n { str.byte_at(src, p + 1) } else { 0 }
        if c == 40 { kinds.push(ST_LPAREN); p += 1 }
        else if c == 41 { kinds.push(ST_RPAREN); p += 1 }
        else if c == 44 { kinds.push(ST_COMMA); p += 1 }
        else if c == 59 { kinds.push(ST_SEMI); p += 1 }
        else if c == 46 { kinds.push(ST_DOT); p += 1 }
        else if c == 42 { kinds.push(ST_STAR); p += 1 }
        else if c == 43 { kinds.push(ST_PLUS); p += 1 }
        else if c == 45 && c1 == 62 {
            if p + 2 < n && str.byte_at(src, p + 2) == 62 { kinds.push(ST_ARROW2); p += 3 }
            else { kinds.push(ST_ARROW); p += 2 }
        }
        else if c == 45 { kinds.push(ST_MINUS); p += 1 }
        else if c == 47 { kinds.push(ST_SLASH); p += 1 }
        else if c == 37 { kinds.push(ST_PCT); p += 1 }
        else if c == 38 { kinds.push(ST_AMP); p += 1 }
        else if c == 126 { kinds.push(ST_TILDE); p += 1 }
        else if c == 124 && c1 == 124 { kinds.push(ST_CONCAT); p += 2 }
        else if c == 124 { kinds.push(ST_PIPE); p += 1 }
        else if c == 61 && c1 == 61 { kinds.push(ST_EQ); p += 2 }
        else if c == 61 { kinds.push(ST_EQ); p += 1 }
        else if c == 33 && c1 == 61 { kinds.push(ST_NE); p += 2 }
        else if c == 60 && c1 == 62 { kinds.push(ST_NE); p += 2 }
        else if c == 60 && c1 == 61 { kinds.push(ST_LE); p += 2 }
        else if c == 60 && c1 == 60 { kinds.push(ST_SHL); p += 2 }
        else if c == 60 { kinds.push(ST_LT); p += 1 }
        else if c == 62 && c1 == 61 { kinds.push(ST_GE); p += 2 }
        else if c == 62 && c1 == 62 { kinds.push(ST_SHR); p += 2 }
        else if c == 62 { kinds.push(ST_GT); p += 1 }
        else { kinds.push(ST_INVALID); p += 1 }
        starts.push(st); lens.push(p - st); ints.push(0); strs.push("")
    }
    kinds.push(ST_EOF); starts.push(n); lens.push(0); ints.push(0); strs.push("")
    SqlTokens { kinds: kinds, starts: starts, lens: lens, ints: ints, strs: strs, src: sql_sdup(src) }
}

fn sql_sdup(s: str) -> str {
    if str.len(s) == 0 { return "" }
    str.concat(s, "")
}

fn sql_ints_clone(v: Vec[i64]) -> Vec[i64] {
    var out = Vec[i64].with_capacity(v.len())
    for x in v { out.push(x) }
    out
}

fn sql_strvec_clone(v: StrVec) -> StrVec {
    var out = StrVec.with_capacity(v.len())
    var i: i64 = 0
    while i < v.len() { out.push(v.get(i)); i += 1 }
    out
}

// Optional parser metadata used only when rebinding stored SQL for ALTER.
// Replacement positions are offsets in the original SQL, including the
// enclosing trigger when parsing a nested statement.
struct SqlRename {
    tid: i64,
    new_lower: str,
    err: str,
    table: str,
    column: str,
    trigger_owner: str,
    marks: Bytes,
    changed: bool,
}

struct SqlNameRefs {
    edit: SqlRename,
    output_alias: Vec[i64],
    exposes_column: bool,
    source_offsets: Vec[i64],
    explicit_alias: Vec[i64],
}

// Flat SoA Expression Arena inside each compiled statement plan
struct ExprPool {
    refs: SqlNameRefs,
    windows: SqlWindows,
    window_allowed: bool,
    queries: Vec[SqlPlanSlot],
    pub kind: Vec[i64],
    pub a: Vec[i64],
    pub b: Vec[i64],
    pub c: Vec[i64],
    pub d: Vec[i64],
    pub s: StrVec,
    pub s2: StrVec,
    pub list: Vec[i64],
}

fn expr_pool_new() -> ExprPool {
    ExprPool {
        refs: 0 as SqlNameRefs,
        windows: 0 as SqlWindows, window_allowed: false, queries: Vec[SqlPlanSlot].new(),
        kind: Vec.with_capacity(16),
        a: Vec.with_capacity(16),
        b: Vec.with_capacity(16),
        c: Vec.with_capacity(16),
        d: Vec.with_capacity(16),
        s: StrVec.with_capacity(16),
        s2: StrVec.with_capacity(16),
        list: Vec.with_capacity(16),
    }
}

fn ep_add(mut ep: ExprPool, k: i64, a: i64, b: i64, c: i64, d: i64, s: str, s2: str) -> i64 {
    let id = ep.kind.len()
    ep.kind.push(k); ep.a.push(a); ep.b.push(b); ep.c.push(c); ep.d.push(d)
    ep.s.push(s); ep.s2.push(s2)
    id
}

// Compiled SQL statement plan (parsed once, reused across millions of executions!)
struct SqlCte {
    recursive_start: i64,
    name: str,
    columns: StrVec,
    query: SqlPlan,
}

struct SqlCommon {
    entries: Vec[SqlCte],
    names: StrMap,
}

const FK_NO_ACTION: i64 = 0
const FK_RESTRICT: i64 = 1
const FK_CASCADE: i64 = 2
const FK_SET_NULL: i64 = 3
const FK_SET_DEFAULT: i64 = 4

struct SqlForeignKey {
    child_cols: Vec[i64],
    keys: StrVec,
    child_col: i64,
    parent: str,
    parent_lower: str,
    keys_lower: StrVec, // Empty for references to the parent primary key.
    on_delete: i64,
    on_update: i64,
    deferred: bool,
}

fn sql_fk_clone(src: SqlForeignKey) -> SqlForeignKey {
    SqlForeignKey {
        child_cols: sql_ints_clone(src.child_cols), keys: sql_strvec_clone(src.keys), child_col: src.child_col,
        parent: sql_sdup(src.parent), parent_lower: sql_sdup(src.parent_lower), keys_lower: sql_strvec_clone(src.keys_lower),
        on_delete: src.on_delete, on_update: src.on_update, deferred: src.deferred,
    }
}

// A reverse link from the parent key to one referencing column. Rebuilt
// lazily after schema changes, so unrelated writes do not scan the catalog.
struct SqlFkAction {
    child: i64,
    child_index: i64,
    fk: SqlForeignKey,
    target: i64,
    next: i64,
}

fn sql_fk_action_copy(a: SqlFkAction) -> SqlFkAction {
    SqlFkAction { child: a.child, child_index: a.child_index, fk: (__mem.ptr_of(a.fk) as SqlForeignKey), target: a.target, next: a.next }
}

struct SqlIndexKey {
    cols: Vec[i64],
    desc: Vec[i64],
    coll: Vec[i64],
    exprs: Vec[i64],      // -1 for plain column, else expr node in `ep`
    where_expr: i64,      // -1 for full index, else partial predicate in `ep`
    ep: ExprPool,         // non-zero only for partial or expression indexes
    has_expr: bool,
    primary: bool,
}

// The expression pool is shared
fn sql_index_key_clone(src: SqlIndexKey) -> SqlIndexKey {
    SqlIndexKey {
        cols: sql_ints_clone(src.cols), desc: sql_ints_clone(src.desc), coll: sql_ints_clone(src.coll),
        exprs: sql_ints_clone(src.exprs), where_expr: src.where_expr, ep: (__mem.ptr_of(src.ep) as ExprPool),
        has_expr: src.has_expr, primary: src.primary,
    }
}

fn sql_index_key(primary: bool) -> SqlIndexKey {
    SqlIndexKey {
        cols: Vec.new(), desc: Vec.new(), coll: Vec.new(),
        exprs: Vec.new(), where_expr: -1, ep: 0 as ExprPool, has_expr: false, primary: primary,
    }
}

@inline
fn sql_idx_is_special(key: SqlIndexKey) -> bool {
    key.where_expr >= 0 || key.has_expr
}

fn sql_coll_from_name(name: str) -> i64 {
    if str_eq_ci(name, "BINARY") { return COLL_BINARY }
    if str_eq_ci(name, "NOCASE") { return COLL_NOCASE }
    if str_eq_ci(name, "RTRIM") { return COLL_RTRIM }
    0
}

fn sql_coll_name(coll: i64) -> str {
    if coll == COLL_NOCASE { return "NOCASE" }
    if coll == COLL_RTRIM { return "RTRIM" }
    "BINARY"
}

struct SqlUpsert {
    target: StrVec,
    target_exprs: Vec[i64],
    target_coll: Vec[i64],
    target_where: i64,
    start: i64,
    count: i64,
    predicate: i64,
}

struct SqlTrigger {
    name: str,
    name_lower: str,
    table: str,
    table_lower: str,
    sql: str,
    timing: i64,
    event: i64,
    update_of: StrVec,
    when_expr: i64,
    ep: ExprPool,
    query_count: i64,
    steps: Vec[SqlPlanSlot],
}

// Row images own their value descriptors; strings and blobs still point
// into the database slab. A nested trigger cannot change its caller's NEW.
struct SqlTriggerRow {
    event: i64,
    owner: i64, // Table id, or -1 minus the view id.
    width: i64,
    names: StrVec,
    old_tags: Vec[i64],
    old_vals: Vec[i64],
    new_tags: Vec[i64],
    new_vals: Vec[i64],
    changed: Vec[i64],
}

struct SqlPlan {
    trigger: SqlTrigger,
    query_count: i64,
    query_id: i64,
    common: SqlCommon,
    derived: Vec[SqlPlanSlot],
    insert_query: SqlPlan,
    view_query: SqlPlan,
    pub valid: bool,
    pub err: str,
    pub sql: str,
    pub kind: i64,
    pub ep: ExprPool,
    pub param_count: i64,
    pub param_names: StrMap, // exact names and unambiguous aliases -> 1-based idx

    // Target table / index / DDL info
    pub table_name: str,
    pub table_alias: str,
    pub index_name: str,
    pub ddl_name: str,
    rename_column: str, // Empty for a table rename.
    rename_to: str,
    pub aux_name: str,
    pub if_not_exists: bool,
    pub if_exists: bool,
    pub is_unique: bool,
    pub conflict_mode: i64,

    // CREATE TABLE columns
    pub ddl_col_names: StrVec,
    pub ddl_col_types: StrVec,
    pub ddl_col_defaults: StrVec,
    pub ddl_col_affs: Vec[i64],
    pub ddl_col_flags: Vec[i64],
    pub ddl_col_def_exprs: Vec[i64],
    pub ddl_col_starts: Vec[i64],
    pub ddl_col_ends: Vec[i64],
    pub ddl_gen_exprs: Vec[i64],
    pub ddl_gen_starts: Vec[i64],
    pub ddl_gen_ends: Vec[i64],
    pub ddl_gen_order: Vec[i64],
    pub ddl_desc: Vec[i64],
    pub ddl_coll: Vec[i64],
    pub ddl_idx_exprs: Vec[i64],
    pub ddl_index_cols: Vec[SqlIndexKey], // Implicit indexes in constraint declaration order.
    pub ddl_insert_at: i64, // Offset before table constraints or the closing parenthesis.
    pub ddl_checks: Vec[i64],
    pub ddl_check_names: StrVec,
    ddl_fks: Vec[SqlForeignKey],
    pub ddl_without_rowid: bool,
    pub ddl_temp: bool,

    // SELECT clauses
    pub distinct: bool,
    pub proj_exprs: Vec[i64],
    pub proj_aliases: StrVec,
    pub join_tables: StrVec,
    pub join_aliases: StrVec,
    join_clauses: Vec[SqlJoinClause],
    pub join_types: Vec[i64], // JOIN_INNER, JOIN_LEFT, JOIN_CROSS, JOIN_RIGHT, JOIN_FULL
    pub join_ons: Vec[i64],
    pub where_expr: i64,
    pub group_exprs: Vec[i64],
    pub having_expr: i64,
    pub order_exprs: Vec[i64],
    pub order_desc: Vec[i64],
    pub limit_expr: i64,
    pub offset_expr: i64,

    // INSERT / UPDATE / UPSERT / RETURNING
    pub target_cols: StrVec,
    pub val_row_starts: Vec[i64],
    pub val_row_lens: Vec[i64],
    pub val_exprs: Vec[i64],
    pub set_cols: StrVec,
    pub set_exprs: Vec[i64],
    upsert_queries_start: i64,
    upsert_queries_end: i64,
    upserts: Vec[SqlUpsert],
    pub upsert_set_cols: StrVec,
    pub upsert_set_exprs: Vec[i64],
    pub ret_exprs: Vec[i64],
    pub ret_aliases: StrVec,

    // PRAGMA & Compound / Explain / INSERT-SELECT
    pub pragma_name: str,
    pub pragma_arg_expr: i64,
    pub terms: Vec[SqlPlanSlot],
    pub set_ops: Vec[i64],
    pub select_src_sql: str,
    pub is_explain: bool,

    // Compiled Fast-Path Metadata (resolved against DB schema version)
    pub schema_gen: i64,
    pub fast_path: i64,
    pub fp_tid: i64,
    pub fp_idx_id: i64,
    fp_multi: Vec[i64],
    pub fp_key_col: i64,
    pub fp_key_op: i64,
    pub fp_key_expr: i64,
    pub fp_agg_kind: i64,
    pub fp_agg_col: i64,
    pub fp_col_map: Vec[i64],      // output/insert col -> table col idx
    pub fp_src_kind: Vec[i64],     // for fast insert: 0=default/null, 1=param(a=1-based), 2=int, 3=real, 4=str
    pub fp_src_val: Vec[i64],
    pub fp_src_str: StrVec,
    pub fp_out_names: StrVec,
    pub fp_out_name_map: StrMap,
    pub fp_has_agg: bool,
    pub fp_upd_col: i64,
    pub fp_upd_expr: i64,
    pub fp_ord_col: i64,
    pub fp_ord_desc: bool,
}

fn sql_plan_empty(sql: str) -> SqlPlan {
    SqlPlan {
        trigger: 0 as SqlTrigger,
        query_count: 0, query_id: -1, common: 0 as SqlCommon, derived: Vec[SqlPlanSlot].new(), insert_query: 0 as SqlPlan, view_query: 0 as SqlPlan,
        valid: false, err: "", sql: sql_sdup(sql), kind: SK_EMPTY, ep: expr_pool_new(),
        param_count: 0, param_names: StrMap.new(),
        table_name: "", table_alias: "", index_name: "", ddl_name: "", rename_column: "", rename_to: "", aux_name: "",
        if_not_exists: false, if_exists: false, is_unique: false, conflict_mode: CONF_ABORT,
        ddl_col_names: StrVec.new(), ddl_col_types: StrVec.new(), ddl_col_defaults: StrVec.new(),
        ddl_col_affs: Vec.new(), ddl_col_flags: Vec.new(), ddl_col_def_exprs: Vec.new(),
        ddl_col_starts: Vec.new(), ddl_col_ends: Vec.new(),
        ddl_gen_exprs: Vec.new(), ddl_gen_starts: Vec.new(), ddl_gen_ends: Vec.new(), ddl_gen_order: Vec.new(),
        ddl_desc: Vec.new(), ddl_coll: Vec.new(), ddl_idx_exprs: Vec.new(), ddl_index_cols: Vec[SqlIndexKey].new(), ddl_insert_at: -1, ddl_checks: Vec.new(), ddl_check_names: StrVec.new(),
        ddl_fks: Vec[SqlForeignKey].new(), ddl_without_rowid: false, ddl_temp: false,
        distinct: false, proj_exprs: Vec.new(), proj_aliases: StrVec.new(),
        join_clauses: Vec[SqlJoinClause].new(),
        join_tables: StrVec.new(), join_aliases: StrVec.new(), join_types: Vec.new(), join_ons: Vec.new(),
        where_expr: -1, group_exprs: Vec.new(), having_expr: -1,
        order_exprs: Vec.new(), order_desc: Vec.new(), limit_expr: -1, offset_expr: -1,
        target_cols: StrVec.new(), val_row_starts: Vec.new(), val_row_lens: Vec.new(), val_exprs: Vec.new(),
        set_cols: StrVec.new(), set_exprs: Vec.new(),
        upsert_queries_start: 0, upsert_queries_end: 0,
        upserts: Vec[SqlUpsert].new(), upsert_set_cols: StrVec.new(), upsert_set_exprs: Vec.new(),
        ret_exprs: Vec.new(), ret_aliases: StrVec.new(),
        pragma_name: "", pragma_arg_expr: -1,
        terms: Vec[SqlPlanSlot].new(), set_ops: Vec.new(), select_src_sql: "", is_explain: false,
        schema_gen: -1, fast_path: FP_NONE, fp_tid: -1, fp_idx_id: -1, fp_multi: Vec.new(),
        fp_key_col: -1, fp_key_op: 0, fp_key_expr: -1, fp_agg_kind: AGG_NONE, fp_agg_col: -1,
        fp_col_map: Vec.new(), fp_src_kind: Vec.new(), fp_src_val: Vec.new(), fp_src_str: StrVec.new(),
        fp_out_names: StrVec.new(), fp_out_name_map: StrMap.new(), fp_has_agg: false,
        fp_upd_col: -1, fp_upd_expr: -1, fp_ord_col: -1, fp_ord_desc: false,
    }
}

struct SqlParser {
    edit: SqlRename,
    edit_offset: i64,
    trigger_scope: bool,
    query_count: i64,
    query_depth: i64,
    pub toks: SqlTokens,
    pub pos: i64,
    pub err: str,
    pub next_param: i64,
    pub param_count: i64,
    pub param_names: StrMap,
}

fn sp_k(p: SqlParser) -> i64 { p.toks.kinds[p.pos] }
fn sp_s(p: SqlParser) -> str { p.toks.strs.get(p.pos) }
fn sp_i(p: SqlParser) -> i64 { p.toks.ints[p.pos] }

fn sp_at_kw(p: SqlParser, kw: str) -> bool {
    sp_k(p) == ST_IDENT && sp_i(p) == 0 && str_eq_ci(sp_s(p), kw)
}

fn sp_eat_kw(mut p: SqlParser, kw: str) -> bool {
    if sp_at_kw(p, kw) { p.pos += 1; return true }
    false
}

fn sp_eat(mut p: SqlParser, k: i64) -> bool {
    if sp_k(p) == k { p.pos += 1; return true }
    false
}

fn sp_err(mut p: SqlParser, msg: str) {
    if str.len(p.err) == 0 { p.err = msg }
}

fn sql_mark_name(mut edit: SqlRename, offset: i64) {
    if offset < 0 || offset >= edit.marks.len() { return }
    edit.marks[offset] = 1
    edit.changed = true
}

fn sp_schema_table(mut p: SqlParser) -> str {
    let pos = p.pos
    let name = sp_expect_ident(mut p)
    if p.edit != 0 && p.edit.column == "" && str_eq_ci(name, p.edit.table) {
        sql_mark_name(mut p.edit, p.edit_offset + p.toks.starts[pos])
    }
    name
}

fn sp_schema_column(mut p: SqlParser, owner: str) -> str {
    let pos = p.pos
    let name = sp_expect_ident(mut p)
    if p.edit != 0 && p.edit.column != "" && str_eq_ci(owner, p.edit.table) && str_eq_ci(name, p.edit.column) {
        sql_mark_name(mut p.edit, p.edit_offset + p.toks.starts[pos])
    }
    name
}

fn sp_expect_ident(mut p: SqlParser) -> str {
    if sp_k(p) == ST_IDENT || sp_k(p) == ST_STR {
        let s = sp_s(p)
        p.pos += 1
        return s
    }
    sp_err(mut p, str.concat("expected identifier, got `", str.concat(sp_s(p), "`")))
    ""
}

fn sp_register_param(mut p: SqlParser, num: i64, name: str) -> i64 {
    if num < 0 {
        if str.len(name) < 2 { sp_err(mut p, "empty parameter name"); return 0 }
        let existing = p.param_names.get_or(name, 0)
        if existing > 0 { return existing }
    }
    let idx = if num > 0 { num } else { p.next_param }
    if idx > SQLITE_MAX_VARIABLE_NUMBER {
        sp_err(mut p, "SQLite parameter number must be between 1 and 32766")
        return 0
    }
    if idx > p.param_count { p.param_count = idx }
    p.next_param = p.param_count + 1
    if num < 0 {
        p.param_names.insert(name, idx)
        let bare = str.slice(name, 1, str.len(name))
        // Bare names are convenient only when exactly one prefix matches.
        if p.param_names.contains(bare) { p.param_names.insert(bare, 0) }
        else { p.param_names.insert(bare, idx) }
    }
    idx
}

// Parse SQL expression with standard precedence
fn sp_parse_expr(mut p: SqlParser, mut ep: ExprPool) -> i64 { sp_parse_or(mut p, mut ep) }

fn sp_parse_or(mut p: SqlParser, mut ep: ExprPool) -> i64 {
    var lhs = sp_parse_and(mut p, mut ep)
    while sp_eat_kw(mut p, "OR") {
        let rhs = sp_parse_and(mut p, mut ep)
        lhs = ep_add(mut ep, EX_BIN, BOP_OR, lhs, rhs, 0, "", "")
    }
    lhs
}

fn sp_parse_and(mut p: SqlParser, mut ep: ExprPool) -> i64 {
    var lhs = sp_parse_not(mut p, mut ep)
    while sp_eat_kw(mut p, "AND") {
        let rhs = sp_parse_not(mut p, mut ep)
        lhs = ep_add(mut ep, EX_BIN, BOP_AND, lhs, rhs, 0, "", "")
    }
    lhs
}

fn sp_parse_not(mut p: SqlParser, mut ep: ExprPool) -> i64 {
    if sp_eat_kw(mut p, "NOT") {
        let c = sp_parse_not(mut p, mut ep)
        return ep_add(mut ep, EX_UNARY, 2, c, 0, 0, "", "")
    }
    sp_parse_cmp(mut p, mut ep)
}

fn sp_parse_cmp(mut p: SqlParser, mut ep: ExprPool) -> i64 {
    var lhs = sp_parse_bit(mut p, mut ep)
    while true {
        let k = sp_k(p)
        if k == ST_EQ { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_EQ, lhs, sp_parse_bit(mut p, mut ep), 0, "", ""); continue }
        if k == ST_NE { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_NE, lhs, sp_parse_bit(mut p, mut ep), 0, "", ""); continue }
        if k == ST_LT { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_LT, lhs, sp_parse_bit(mut p, mut ep), 0, "", ""); continue }
        if k == ST_LE { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_LE, lhs, sp_parse_bit(mut p, mut ep), 0, "", ""); continue }
        if k == ST_GT { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_GT, lhs, sp_parse_bit(mut p, mut ep), 0, "", ""); continue }
        if k == ST_GE { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_GE, lhs, sp_parse_bit(mut p, mut ep), 0, "", ""); continue }
        if sp_eat_kw(mut p, "IS") {
            let neg = if sp_eat_kw(mut p, "NOT") { 1 } else { 0 }
            if sp_eat_kw(mut p, "NULL") {
                lhs = ep_add(mut ep, EX_ISNULL, neg, lhs, 0, 0, "", "")
            } else {
                let rhs = sp_parse_bit(mut p, mut ep)
                lhs = ep_add(mut ep, EX_BIN, if neg != 0 { BOP_ISNOT } else { BOP_IS }, lhs, rhs, 0, "", "")
            }
            continue
        }
        if sp_at_kw(p, "ISNULL") { p.pos += 1; lhs = ep_add(mut ep, EX_ISNULL, 0, lhs, 0, 0, "", ""); continue }
        if sp_at_kw(p, "NOTNULL") { p.pos += 1; lhs = ep_add(mut ep, EX_ISNULL, 1, lhs, 0, 0, "", ""); continue }
        var neg: i64 = 0
        let saved_pos = p.pos
        if sp_eat_kw(mut p, "NOT") { neg = 1 }
        if sp_eat_kw(mut p, "IN") {
            if !sp_eat(mut p, ST_LPAREN) { sp_err(mut p, "expected `(` after IN"); return lhs }
            if sp_starts_query(p) {
                let sq_node = sp_expr_query(mut p, mut ep)
                lhs = ep_add(mut ep, EX_IN, neg, lhs, sq_node, -1, "", "")
            } else {
                var items = Vec.with_capacity(8)
                if sp_k(p) != ST_RPAREN {
                    items.push(sp_parse_expr(mut p, mut ep))
                    while sp_eat(mut p, ST_COMMA) {
                        items.push(sp_parse_expr(mut p, mut ep))
                    }
                }
                let _ = sp_eat(mut p, ST_RPAREN)
                let lstart = ep.list.len()
                var ii: i64 = 0
                while ii < items.len() { ep.list.push(items[ii]); ii += 1 }
                lhs = ep_add(mut ep, EX_IN, neg, lhs, lstart, items.len(), "", "")
            }
            continue
        }
        if sp_eat_kw(mut p, "BETWEEN") {
            let lo = sp_parse_bit(mut p, mut ep)
            let _ = sp_eat_kw(mut p, "AND")
            let hi = sp_parse_bit(mut p, mut ep)
            lhs = ep_add(mut ep, EX_BETWEEN, neg, lhs, lo, hi, "", "")
            continue
        }
        if sp_eat_kw(mut p, "LIKE") {
            let rhs = sp_parse_bit(mut p, mut ep)
            let escape = if sp_eat_kw(mut p, "ESCAPE") { sp_parse_bit(mut p, mut ep) + 2 } else { 0 }
            lhs = ep_add(mut ep, EX_LIKE, neg, lhs, rhs, escape, "", "")
            continue
        }
        if sp_eat_kw(mut p, "GLOB") {
            let rhs = sp_parse_bit(mut p, mut ep)
            lhs = ep_add(mut ep, EX_LIKE, neg, lhs, rhs, 1, "", "")
            continue
        }
        if neg != 0 { p.pos = saved_pos }
        break
    }
    lhs
}

fn sp_parse_bit(mut p: SqlParser, mut ep: ExprPool) -> i64 {
    var lhs = sp_parse_add(mut p, mut ep)
    while true {
        let k = sp_k(p)
        if k == ST_AMP { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_BITAND, lhs, sp_parse_add(mut p, mut ep), 0, "", ""); continue }
        if k == ST_PIPE { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_BITOR, lhs, sp_parse_add(mut p, mut ep), 0, "", ""); continue }
        if k == ST_SHL { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_SHL, lhs, sp_parse_add(mut p, mut ep), 0, "", ""); continue }
        if k == ST_SHR { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_SHR, lhs, sp_parse_add(mut p, mut ep), 0, "", ""); continue }
        if k == ST_CONCAT { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_CONCAT, lhs, sp_parse_add(mut p, mut ep), 0, "", ""); continue }
        break
    }
    lhs
}

fn sp_parse_add(mut p: SqlParser, mut ep: ExprPool) -> i64 {
    var lhs = sp_parse_mul(mut p, mut ep)
    while true {
        let k = sp_k(p)
        if k == ST_PLUS { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_ADD, lhs, sp_parse_mul(mut p, mut ep), 0, "", ""); continue }
        if k == ST_MINUS { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_SUB, lhs, sp_parse_mul(mut p, mut ep), 0, "", ""); continue }
        break
    }
    lhs
}

fn sp_parse_mul(mut p: SqlParser, mut ep: ExprPool) -> i64 {
    var lhs = sp_parse_arrow(mut p, mut ep)
    while true {
        let k = sp_k(p)
        if k == ST_STAR { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_MUL, lhs, sp_parse_arrow(mut p, mut ep), 0, "", ""); continue }
        if k == ST_SLASH { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_DIV, lhs, sp_parse_arrow(mut p, mut ep), 0, "", ""); continue }
        if k == ST_PCT { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_MOD, lhs, sp_parse_arrow(mut p, mut ep), 0, "", ""); continue }
        break
    }
    lhs
}

fn sp_parse_arrow(mut p: SqlParser, mut ep: ExprPool) -> i64 {
    var lhs = sp_parse_unary(mut p, mut ep)
    while true {
        let k = sp_k(p)
        if k == ST_ARROW { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_ARROW, lhs, sp_parse_unary(mut p, mut ep), 0, "", ""); continue }
        if k == ST_ARROW2 { p.pos += 1; lhs = ep_add(mut ep, EX_BIN, BOP_ARROW2, lhs, sp_parse_unary(mut p, mut ep), 0, "", ""); continue }
        break
    }
    lhs
}

fn sp_parse_collation(mut p: SqlParser) -> i64 {
    let name = sp_expect_ident(mut p)
    let c = sql_coll_from_name(name)
    if c == 0 {
        sp_err(mut p, "no such collation sequence: " + name)
        return COLL_BINARY
    }
    c
}

fn sp_parse_postfix(mut p: SqlParser, mut ep: ExprPool) -> i64 {
    var lhs = sp_parse_primary(mut p, mut ep)
    while sp_eat_kw(mut p, "COLLATE") {
        let cid = sp_parse_collation(mut p)
        lhs = ep_add(mut ep, EX_COLLATE, lhs, cid, 0, 0, "", "")
    }
    lhs
}

fn sp_parse_unary(mut p: SqlParser, mut ep: ExprPool) -> i64 {
    let k = sp_k(p)
    if k == ST_MINUS {
        p.pos += 1
        // Fold negative numeric literal directly!
        if sp_k(p) == ST_INT {
            let v = 0 - sp_i(p)
            p.pos += 1
            var node = ep_add(mut ep, EX_INT, v, 0, 0, 0, "", "")
            while sp_eat_kw(mut p, "COLLATE") {
                let cid = sp_parse_collation(mut p)
                node = ep_add(mut ep, EX_COLLATE, node, cid, 0, 0, "", "")
            }
            return node
        }
        if sp_k(p) == ST_REAL {
            // The positive magnitude of INT64_MIN is the one integer
            // overflow that an immediately preceding unary minus restores.
            let raw = sp_s(p)
            if str.len(raw) >= 19 {
                var start: i64 = 0
                while start < str.len(raw) - 19 && str.byte_at(raw, start) == 48 { start += 1 }
                if str.slice(raw, start, str.len(raw)) == "9223372036854775808" {
                    p.pos += 1
                    return ep_add(mut ep, EX_INT, -9223372036854775807 - 1, 0, 0, 0, "", "")
                }
            }
            let f = 0.0 - math.f64_from_bits(sp_i(p))
            p.pos += 1
            return ep_add(mut ep, EX_REAL, math.f64_to_bits(f), 0, 0, 0, "", "")
        }
        let c = sp_parse_unary(mut p, mut ep)
        return ep_add(mut ep, EX_UNARY, 1, c, 0, 0, "", "")
    }
    if k == ST_PLUS {
        p.pos += 1
        return sp_parse_unary(mut p, mut ep)
    }
    if k == ST_TILDE {
        p.pos += 1
        let c = sp_parse_unary(mut p, mut ep)
        return ep_add(mut ep, EX_UNARY, 3, c, 0, 0, "", "")
    }
    sp_parse_postfix(mut p, mut ep)
}

fn sp_parse_primary(mut p: SqlParser, mut ep: ExprPool) -> i64 {
    let k = sp_k(p)
    if k == ST_INT {
        let v = sp_i(p)
        p.pos += 1
        return ep_add(mut ep, EX_INT, v, 0, 0, 0, "", "")
    }
    if k == ST_REAL {
        let fb = sp_i(p)
        p.pos += 1
        return ep_add(mut ep, EX_REAL, fb, 0, 0, 0, "", "")
    }
    if k == ST_STR {
        let s = sp_s(p)
        p.pos += 1
        return ep_add(mut ep, EX_STR, 0, 0, 0, 0, s, "")
    }
    if k == ST_BLOB {
        let hex_s = sp_s(p)
        p.pos += 1
        return ep_add(mut ep, EX_BLOB, 0, 0, 0, 0, hex_s, "")
    }
    if k == ST_PARAM {
        let idx = sp_register_param(mut p, sp_i(p), sp_s(p))
        p.pos += 1
        return ep_add(mut ep, EX_PARAM, idx, 0, 0, 0, "", "")
    }
    if k == ST_STAR {
        p.pos += 1
        return ep_add(mut ep, EX_STAR, 0, 0, 0, 0, "", "")
    }
    if k == ST_LPAREN {
        p.pos += 1
        if sp_starts_query(p) { return sp_expr_query(mut p, mut ep) }
        let inner = sp_parse_expr(mut p, mut ep)
        let _ = sp_eat(mut p, ST_RPAREN)
        return inner
    }
    if sp_eat_kw(mut p, "NULL") {
        return ep_add(mut ep, EX_NULL, 0, 0, 0, 0, "", "")
    }
    if sp_eat_kw(mut p, "TRUE") {
        return ep_add(mut ep, EX_INT, 1, 0, 0, 0, "", "")
    }
    if sp_eat_kw(mut p, "FALSE") {
        return ep_add(mut ep, EX_INT, 0, 0, 0, 0, "", "")
    }
    if sp_eat_kw(mut p, "CASE") {
        var base_e: i64 = -1
        if !sp_at_kw(p, "WHEN") { base_e = sp_parse_expr(mut p, mut ep) }
        var pairs = Vec.with_capacity(8)
        while sp_eat_kw(mut p, "WHEN") {
            let w = sp_parse_expr(mut p, mut ep)
            let _ = sp_eat_kw(mut p, "THEN")
            let t = sp_parse_expr(mut p, mut ep)
            pairs.push(w); pairs.push(t)
        }
        var else_e: i64 = -1
        if sp_eat_kw(mut p, "ELSE") { else_e = sp_parse_expr(mut p, mut ep) }
        let _ = sp_eat_kw(mut p, "END")
        let lstart = ep.list.len()
        var pi: i64 = 0
        while pi < pairs.len() { ep.list.push(pairs[pi]); pi += 1 }
        return ep_add(mut ep, EX_CASE, base_e, lstart, pairs.len() / 2, else_e, "", "")
    }
    if sp_eat_kw(mut p, "CAST") {
        let _ = sp_eat(mut p, ST_LPAREN)
        let child = sp_parse_expr(mut p, mut ep)
        let _ = sp_eat_kw(mut p, "AS")
        var tsb = StringBuilder.with_capacity(16)
        while sp_k(p) == ST_IDENT {
            tsb.push_str(sp_s(p)); p.pos += 1
        }
        if sp_eat(mut p, ST_LPAREN) {
            while sp_k(p) != ST_EOF && sp_k(p) != ST_RPAREN { p.pos += 1 }
            let _ = sp_eat(mut p, ST_RPAREN)
        }
        let _ = sp_eat(mut p, ST_RPAREN)
        let typ = tsb.finish()
        let aff = infer_affinity(typ)
        let numeric = aff == AFF_INT && !str.contains(str.to_upper(typ), "INT")
        return ep_add(mut ep, EX_CAST, child, aff, if numeric { 1 } else { 0 }, 0, "", "")
    }
    if sp_eat_kw(mut p, "EXISTS") {
        if !sp_eat(mut p, ST_LPAREN) { sp_err(mut p, "expected '(' after EXISTS") }
        let sq = sp_expr_query(mut p, mut ep)
        let lstart = ep.list.len()
        ep.list.push(sq)
        return ep_add(mut ep, EX_CALL, lstart, 1, 0, SF_EXISTS, "__exists", "")
    }
    if k == ST_IDENT {
        let name = sp_s(p)
        let quoted_name = sp_i(p) != 0
        let low = str.to_lower(name)
        p.pos += 1
        if p.trigger_scope && low == "raise" && sp_eat(mut p, ST_LPAREN) {
            var action: i64 = 0
            if sp_eat_kw(mut p, "IGNORE") { action = TR_IGNORE }
            else if sp_eat_kw(mut p, "ABORT") { action = TR_ABORT }
            else if sp_eat_kw(mut p, "ROLLBACK") { action = TR_ROLLBACK }
            else if sp_eat_kw(mut p, "FAIL") { action = TR_FAIL }
            else { sp_err(mut p, "invalid RAISE action") }
            var message: i64 = -1
            if action != TR_IGNORE {
                if !sp_eat(mut p, ST_COMMA) { sp_err(mut p, "RAISE needs an error message") }
                message = sp_parse_expr(mut p, mut ep)
            }
            if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected ')' after RAISE") }
            return ep_add(mut ep, EX_RAISE, action, message, 0, 0, "", "")
        }
        // Function call: name(...)
        if sp_eat(mut p, ST_LPAREN) {
            let old_windows = sp_window_count(ep)
            var flags: i64 = 0
            var args = Vec.with_capacity(4)
            if sp_k(p) != ST_RPAREN {
                if sp_eat(mut p, ST_STAR) {
                    flags = flags | 2
                } else {
                    if sp_eat_kw(mut p, "DISTINCT") { flags = flags | 1 }
                    args.push(sp_parse_expr(mut p, mut ep))
                    while sp_eat(mut p, ST_COMMA) {
                        args.push(sp_parse_expr(mut p, mut ep))
                    }
                }
            }
            if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected ')' after " + name) }
            let code = sp_resolve_function(mut p, low, args.len())
            if (flags & 1) != 0 && code == AGG_GROUP_CONCAT && args.len() != 1 {
                sp_err(mut p, "DISTINCT aggregates must have exactly one argument")
            }
            if code == SF_LIKELIHOOD && args.len() == 2 {
                let x = args[1]
                let f = if ep.kind[x] == EX_REAL { math.f64_from_bits(ep.a[x]) } else { -1.0 }
                if f < 0.0 || f > 1.0 { sp_err(mut p, "likelihood() probability must be a constant between 0.0 and 1.0") }
            }
            let lstart = ep.list.len()
            var ai: i64 = 0
            while ai < args.len() { ep.list.push(args[ai]); ai += 1 }
            let window = code >= WIN_ROW_NUMBER || sp_at_kw(p, "OVER") || sp_at_kw(p, "FILTER")
            if (window || code <= AGG_GROUP_CONCAT) && old_windows != sp_window_count(ep) {
                sp_err(mut p, "misuse of nested window function")
            }
            if window { return sp_window_call(mut p, mut ep, low, code, flags, lstart, args.len()) }
            return ep_add(mut ep, EX_CALL, lstart, args.len(), flags, code, low, "")
        }
        // Qualified column or table.*
        if sp_eat(mut p, ST_DOT) {
            if sp_eat(mut p, ST_STAR) {
                let offset = if p.edit != 0 { p.edit_offset + p.toks.starts[p.pos - 3] + 1 } else { 0 }
                return ep_add(mut ep, EX_STAR, 0, 0, 0, offset, low, "")
            }
            let col = str.to_lower(sp_expect_ident(mut p))
            if p.trigger_scope && (low == "old" || low == "new") {
                if p.edit != 0 && p.edit.trigger_owner == p.edit.table && p.edit.column == col {
                    sql_mark_name(mut p.edit, p.edit_offset + p.toks.starts[p.pos - 1])
                }
                return ep_add(mut ep, EX_TRIGGER_COL, if low == "new" { 1 } else { 0 }, 0, 0, 0, col, low)
            }
            if p.edit != 0 && p.err == "" {
                return ep_add(mut ep, EX_COL, -1, -1, p.edit_offset + p.toks.starts[p.pos - 1] + 1,
                    p.edit_offset + p.toks.starts[p.pos - 3] + 1, col, low)
            }
            return ep_add(mut ep, EX_COL, -1, -1, 0, 0, col, low)
        }
        // SQLite built-in CURRENT_TIMESTAMP / CURRENT_DATE / CURRENT_TIME
        if !quoted_name && (low == "current_timestamp" || low == "current_date" || low == "current_time") {
            return ep_add(mut ep, EX_CALL, 0, 0, 0, SF_CURRENT, low, "")
        }
        let offset = if p.edit != 0 { p.edit_offset + p.toks.starts[p.pos - 1] + 1 } else { 0 }
        return ep_add(mut ep, EX_COL, -1, -1, offset, 0, low, "")
    }
    sp_err(mut p, str.concat("unexpected token in expression: `", str.concat(sp_s(p), "`")))
    ep_add(mut ep, EX_NULL, 0, 0, 0, 0, "", "")
}

// Resolve names and argument counts at prepare time. This catches missing
// functions even on empty tables and avoids name comparisons for every row.
// Aggregate codes occupy 1..AGG_GROUP_CONCAT, scalar codes start above them.
const SF_EXISTS: i64 = 9
const SF_CURRENT: i64 = 10
const SF_ABS: i64 = 11
const SF_CHANGES: i64 = 12
const SF_CHAR: i64 = 13
const SF_COALESCE: i64 = 14
const SF_CONCAT: i64 = 15
const SF_CONCAT_WS: i64 = 16
const SF_FORMAT: i64 = 17
const SF_GLOB: i64 = 18
const SF_HEX: i64 = 19
const SF_IIF: i64 = 20
const SF_IFNULL: i64 = 21
const SF_INSTR: i64 = 22
const SF_LAST_INSERT_ROWID: i64 = 23
const SF_LENGTH: i64 = 24
const SF_LIKE: i64 = 25
const SF_LIKELIHOOD: i64 = 26
const SF_LIKELY: i64 = 27
const SF_LOWER: i64 = 28
const SF_LTRIM: i64 = 29
const SF_MAX: i64 = 30
const SF_MIN: i64 = 31
const SF_NULLIF: i64 = 32
const SF_OCTET_LENGTH: i64 = 33
const SF_QUOTE: i64 = 34
const SF_RANDOM: i64 = 35
const SF_RANDOMBLOB: i64 = 36
const SF_REPLACE: i64 = 37
const SF_ROUND: i64 = 38
const SF_RTRIM: i64 = 39
const SF_SIGN: i64 = 40
const SF_SOUNDEX: i64 = 41
const SF_SUBSTR: i64 = 42
const SF_TOTAL_CHANGES: i64 = 43
const SF_TRIM: i64 = 44
const SF_TYPEOF: i64 = 45
const SF_UNHEX: i64 = 46
const SF_UNICODE: i64 = 47
const SF_UNISTR: i64 = 48
const SF_UNISTR_QUOTE: i64 = 49
const SF_UPPER: i64 = 50
const SF_ZEROBLOB: i64 = 51
const SF_JSON_EXTRACT: i64 = 52
const SF_JSON: i64 = 53
const SF_JSON_VALID: i64 = 54
const SF_JSON_TYPE: i64 = 55
const SF_JSON_QUOTE: i64 = 56
const SF_JSON_ARRAY: i64 = 57
const SF_JSON_OBJECT: i64 = 58
const SF_JSON_ARRAY_LEN: i64 = 59
const SF_DATE: i64 = 60
const SF_TIME: i64 = 61
const SF_DATETIME: i64 = 62
const SF_JULIANDAY: i64 = 63
const SF_UNIXEPOCH: i64 = 64
const SF_STRFTIME: i64 = 65

fn sp_function_arity(mut p: SqlParser, name: str, n: i64, lo: i64, hi: i64, code: i64) -> i64 {
    if n < lo || (hi >= 0 && n > hi) { sp_err(mut p, "wrong number of arguments to function " + name + "()") }
    code
}

fn sp_resolve_function(mut p: SqlParser, name: str, n: i64) -> i64 {
    if name == "count" && n == 0 { return AGG_COUNT_STAR }
    if name == "min" && n == 1 { return AGG_MIN }
    if name == "max" && n == 1 { return AGG_MAX }
    if name == "count" { return sp_function_arity(mut p, name, n, 1, 1, AGG_COUNT) }
    if name == "sum" { return sp_function_arity(mut p, name, n, 1, 1, AGG_SUM) }
    if name == "avg" { return sp_function_arity(mut p, name, n, 1, 1, AGG_AVG) }
    if name == "total" { return sp_function_arity(mut p, name, n, 1, 1, AGG_TOTAL) }
    if name == "group_concat" { return sp_function_arity(mut p, name, n, 1, 2, AGG_GROUP_CONCAT) }
    if name == "string_agg" { return sp_function_arity(mut p, name, n, 2, 2, AGG_GROUP_CONCAT) }
    if name == "abs" { return sp_function_arity(mut p, name, n, 1, 1, SF_ABS) }
    if name == "changes" { return sp_function_arity(mut p, name, n, 0, 0, SF_CHANGES) }
    if name == "char" { return sp_function_arity(mut p, name, n, 0, -1, SF_CHAR) }
    if name == "coalesce" { return sp_function_arity(mut p, name, n, 2, -1, SF_COALESCE) }
    if name == "concat" { return sp_function_arity(mut p, name, n, 1, -1, SF_CONCAT) }
    if name == "concat_ws" { return sp_function_arity(mut p, name, n, 2, -1, SF_CONCAT_WS) }
    if name == "format" || name == "printf" { return sp_function_arity(mut p, name, n, 0, -1, SF_FORMAT) }
    if name == "glob" { return sp_function_arity(mut p, name, n, 2, 2, SF_GLOB) }
    if name == "hex" { return sp_function_arity(mut p, name, n, 1, 1, SF_HEX) }
    if name == "iif" || name == "if" { return sp_function_arity(mut p, name, n, 2, -1, SF_IIF) }
    if name == "ifnull" { return sp_function_arity(mut p, name, n, 2, 2, SF_IFNULL) }
    if name == "instr" { return sp_function_arity(mut p, name, n, 2, 2, SF_INSTR) }
    if name == "last_insert_rowid" { return sp_function_arity(mut p, name, n, 0, 0, SF_LAST_INSERT_ROWID) }
    if name == "length" { return sp_function_arity(mut p, name, n, 1, 1, SF_LENGTH) }
    if name == "like" { return sp_function_arity(mut p, name, n, 2, 3, SF_LIKE) }
    if name == "likelihood" { return sp_function_arity(mut p, name, n, 2, 2, SF_LIKELIHOOD) }
    if name == "likely" || name == "unlikely" { return sp_function_arity(mut p, name, n, 1, 1, SF_LIKELY) }
    if name == "lower" { return sp_function_arity(mut p, name, n, 1, 1, SF_LOWER) }
    if name == "ltrim" { return sp_function_arity(mut p, name, n, 1, 2, SF_LTRIM) }
    if name == "max" { return sp_function_arity(mut p, name, n, 2, -1, SF_MAX) }
    if name == "min" { return sp_function_arity(mut p, name, n, 2, -1, SF_MIN) }
    if name == "nullif" { return sp_function_arity(mut p, name, n, 2, 2, SF_NULLIF) }
    if name == "octet_length" { return sp_function_arity(mut p, name, n, 1, 1, SF_OCTET_LENGTH) }
    if name == "quote" { return sp_function_arity(mut p, name, n, 1, 1, SF_QUOTE) }
    if name == "random" { return sp_function_arity(mut p, name, n, 0, 0, SF_RANDOM) }
    if name == "randomblob" { return sp_function_arity(mut p, name, n, 1, 1, SF_RANDOMBLOB) }
    if name == "replace" { return sp_function_arity(mut p, name, n, 3, 3, SF_REPLACE) }
    if name == "round" { return sp_function_arity(mut p, name, n, 1, 2, SF_ROUND) }
    if name == "rtrim" { return sp_function_arity(mut p, name, n, 1, 2, SF_RTRIM) }
    if name == "sign" { return sp_function_arity(mut p, name, n, 1, 1, SF_SIGN) }
    if name == "soundex" { return sp_function_arity(mut p, name, n, 1, 1, SF_SOUNDEX) }
    if name == "substr" || name == "substring" { return sp_function_arity(mut p, name, n, 2, 3, SF_SUBSTR) }
    if name == "total_changes" { return sp_function_arity(mut p, name, n, 0, 0, SF_TOTAL_CHANGES) }
    if name == "trim" { return sp_function_arity(mut p, name, n, 1, 2, SF_TRIM) }
    if name == "typeof" { return sp_function_arity(mut p, name, n, 1, 1, SF_TYPEOF) }
    if name == "unhex" { return sp_function_arity(mut p, name, n, 1, 2, SF_UNHEX) }
    if name == "unicode" { return sp_function_arity(mut p, name, n, 1, 1, SF_UNICODE) }
    if name == "unistr" { return sp_function_arity(mut p, name, n, 1, 1, SF_UNISTR) }
    if name == "unistr_quote" { return sp_function_arity(mut p, name, n, 1, 1, SF_UNISTR_QUOTE) }
    if name == "upper" { return sp_function_arity(mut p, name, n, 1, 1, SF_UPPER) }
    if name == "zeroblob" { return sp_function_arity(mut p, name, n, 1, 1, SF_ZEROBLOB) }
    if name == "json_extract" { return sp_function_arity(mut p, name, n, 2, -1, SF_JSON_EXTRACT) }
    if name == "json" { return sp_function_arity(mut p, name, n, 1, 1, SF_JSON) }
    if name == "json_valid" { return sp_function_arity(mut p, name, n, 1, 2, SF_JSON_VALID) }
    if name == "json_type" { return sp_function_arity(mut p, name, n, 1, 2, SF_JSON_TYPE) }
    if name == "json_quote" { return sp_function_arity(mut p, name, n, 1, 1, SF_JSON_QUOTE) }
    if name == "json_array" { return sp_function_arity(mut p, name, n, 0, -1, SF_JSON_ARRAY) }
    if name == "json_object" { return sp_function_arity(mut p, name, n, 0, -1, SF_JSON_OBJECT) }
    if name == "json_array_length" { return sp_function_arity(mut p, name, n, 1, 2, SF_JSON_ARRAY_LEN) }
    if name == "date" { return sp_function_arity(mut p, name, n, 0, -1, SF_DATE) }
    if name == "time" { return sp_function_arity(mut p, name, n, 0, -1, SF_TIME) }
    if name == "datetime" { return sp_function_arity(mut p, name, n, 0, -1, SF_DATETIME) }
    if name == "julianday" { return sp_function_arity(mut p, name, n, 0, -1, SF_JULIANDAY) }
    if name == "unixepoch" { return sp_function_arity(mut p, name, n, 0, -1, SF_UNIXEPOCH) }
    if name == "strftime" { return sp_function_arity(mut p, name, n, 1, -1, SF_STRFTIME) }
    if name == "row_number" { return sp_function_arity(mut p, name, n, 0, 0, WIN_ROW_NUMBER) }
    if name == "rank" { return sp_function_arity(mut p, name, n, 0, 0, WIN_RANK) }
    if name == "dense_rank" { return sp_function_arity(mut p, name, n, 0, 0, WIN_DENSE_RANK) }
    if name == "percent_rank" { return sp_function_arity(mut p, name, n, 0, 0, WIN_PERCENT_RANK) }
    if name == "cume_dist" { return sp_function_arity(mut p, name, n, 0, 0, WIN_CUME_DIST) }
    if name == "ntile" { return sp_function_arity(mut p, name, n, 1, 1, WIN_NTILE) }
    if name == "lag" { return sp_function_arity(mut p, name, n, 1, 3, WIN_LAG) }
    if name == "lead" { return sp_function_arity(mut p, name, n, 1, 3, WIN_LEAD) }
    if name == "first_value" { return sp_function_arity(mut p, name, n, 1, 1, WIN_FIRST) }
    if name == "last_value" { return sp_function_arity(mut p, name, n, 1, 1, WIN_LAST) }
    if name == "nth_value" { return sp_function_arity(mut p, name, n, 2, 2, WIN_NTH) }
    sp_err(mut p, "no such function: " + name)
    AGG_NONE
}

fn expr_contains_agg(ep: ExprPool, e: i64) -> bool {
    if e < 0 { return false }
    let k = ep.kind[e]
    if k == EX_CALL {
        if ep.d[e] > AGG_NONE && ep.d[e] <= AGG_GROUP_CONCAT { return true }
        var i: i64 = 0
        while i < ep.b[e] {
            if expr_contains_agg(ep, ep.list[ep.a[e] + i]) { return true }
            i += 1
        }
        return false
    }
    if k == EX_UNARY || k == EX_ISNULL { return expr_contains_agg(ep, ep.b[e]) }
    if k == EX_CAST || k == EX_COLLATE { return expr_contains_agg(ep, ep.a[e]) }
    if k == EX_BIN || k == EX_LIKE { return expr_contains_agg(ep, ep.b[e]) || expr_contains_agg(ep, ep.c[e]) }
    if k == EX_BETWEEN { return expr_contains_agg(ep, ep.b[e]) || expr_contains_agg(ep, ep.c[e]) || expr_contains_agg(ep, ep.d[e]) }
    if k == EX_CASE {
        if expr_contains_agg(ep, ep.a[e]) || expr_contains_agg(ep, ep.d[e]) { return true }
        var i: i64 = 0
        while i < ep.c[e] * 2 {
            if expr_contains_agg(ep, ep.list[ep.b[e] + i]) { return true }
            i += 1
        }
    }
    false
}

fn sp_parse_alias_opt(mut p: SqlParser, default_name: str) -> str {
    if sp_eat_kw(mut p, "AS") { return sp_expect_ident(mut p) }
    if sp_k(p) == ST_IDENT {
        let w = sp_s(p)
        if !str_eq_ci(w, "FROM") && !str_eq_ci(w, "WHERE") && !str_eq_ci(w, "GROUP") &&
           !str_eq_ci(w, "HAVING") && !str_eq_ci(w, "ORDER") && !str_eq_ci(w, "LIMIT") &&
           !str_eq_ci(w, "OFFSET") && !str_eq_ci(w, "JOIN") && !str_eq_ci(w, "INNER") &&
           !str_eq_ci(w, "LEFT") && !str_eq_ci(w, "RIGHT") && !str_eq_ci(w, "CROSS") &&
           !str_eq_ci(w, "FULL") && !str_eq_ci(w, "OUTER") && !str_eq_ci(w, "USING") && !str_eq_ci(w, "NATURAL") &&
           !str_eq_ci(w, "ON") && !str_eq_ci(w, "SET") && !str_eq_ci(w, "VALUES") &&
           !str_eq_ci(w, "UNION") && !str_eq_ci(w, "INTERSECT") && !str_eq_ci(w, "EXCEPT") && !str_eq_ci(w, "RETURNING") && !str_eq_ci(w, "INTO") &&
           !str_eq_ci(w, "ASC") && !str_eq_ci(w, "DESC") && !str_eq_ci(w, "WINDOW")
        {
            p.pos += 1
            return w
        }
    }
    sql_sdup(default_name)
}

fn sp_validate_schema_expr(mut p: SqlParser, ep: ExprPool, first: i64, label: str) {
    var e = first
    while e < ep.kind.len() {
        let kind = ep.kind[e]
        if kind == EX_PARAM || kind == EX_SUBQ || kind == EX_STAR {
            sp_err(mut p, label + " cannot contain parameters, subqueries or wildcards")
            return
        }
        if kind == EX_CALL {
            let f = ep.d[e]
            if f <= AGG_GROUP_CONCAT || f == SF_EXISTS || f == SF_CURRENT || f == SF_CHANGES ||
               f == SF_TOTAL_CHANGES || f == SF_LAST_INSERT_ROWID || f == SF_RANDOM || f == SF_RANDOMBLOB ||
               ep.c[e] != 0 {
                sp_err(mut p, label + " requires a deterministic scalar function: " + ep.s.get(e))
                return
            }
        }
        e += 1
    }
}

// Schema expressions share the SQL parser. Keep the original spelling for
// unnamed constraint errors and validate every node, including dead branches.
fn sp_parse_check(mut p: SqlParser, mut plan: SqlPlan, name: str) {
    if !sp_eat(mut p, ST_LPAREN) { sp_err(mut p, "expected '(' after CHECK"); return }
    let start = p.toks.starts[p.pos]
    let first = plan.ep.kind.len()
    let root = sp_parse_expr(mut p, mut plan.ep)
    if str.len(p.err) > 0 { return }
    let end = p.toks.starts[p.pos]
    if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected ')' after CHECK expression"); return }
    sp_validate_schema_expr(mut p, plan.ep, first, "CHECK")
    if str.len(p.err) > 0 { return }
    plan.ddl_checks.push(root)
    plan.ddl_check_names.push(if str.len(name) > 0 { name } else { str.trim(str.slice(p.toks.src, start, end)) })
}

// Resolve forward references for both generated columns and CHECK constraints
// after all columns have been declared. A real column named rowid, _rowid_ or
// oid shadows the corresponding alias; generated columns cannot use the implicit alias.
fn sp_bind_checks(mut p: SqlParser, mut plan: SqlPlan) {
    let n = plan.ddl_col_names.len()
    var pk = n
    var has_gen = false
    var i: i64 = 0
    while i < n {
        if (plan.ddl_col_flags[i] & CF_ROWID) != 0 { pk = i }
        if (plan.ddl_col_flags[i] & CF_GENERATED) != 0 { has_gen = true }
        if plan.ddl_checks.len() > 0 { plan.ddl_col_flags[i] = plan.ddl_col_flags[i] | CF_CHECK }
        i += 1
    }

    // 1. Bind generated column expressions and compute topological evaluation order.
    if has_gen {
        var dep_head = Vec.with_capacity(n)
        var dep_to = Vec.new()
        var dep_next = Vec.new()
        for c in 0..n { dep_head.push(-1) }
        for c in 0..n {
            if (plan.ddl_col_flags[c] & CF_GENERATED) == 0 { continue }
            var e = plan.ddl_gen_starts[c]
            let end = plan.ddl_gen_ends[c]
            while e < end {
                if plan.ep.kind[e] == EX_COL {
                    let name = plan.ep.s.get(e)
                    let owner = plan.ep.s2.get(e)
                    if str.len(owner) > 0 && owner != plan.table_name {
                        sp_err(mut p, "unknown table in generated column: " + owner)
                        return
                    }
                    i = 0
                    while i < n && !str_eq_ci(plan.ddl_col_names.get(i), name) { i += 1 }
                    if i == n {
                        sp_err(mut p, "no such column: " + name)
                        return
                    }
                    if i == c {
                        sp_err(mut p, "generated column loop on " + plan.ddl_col_names.get(c))
                        return
                    }
                    if p.edit != 0 && plan.table_name == p.edit.table {
                        if p.edit.column != "" && name == p.edit.column { sql_mark_name(mut p.edit, plan.ep.c[e] - 1) }
                        else if p.edit.column == "" && owner != "" { sql_mark_name(mut p.edit, plan.ep.d[e] - 1) }
                    }
                    plan.ep.kind[e] = EX_CHECK_COL
                    plan.ep.a[e] = i
                    plan.ep.b[e] = plan.ddl_col_affs[i]
                    plan.ep.c[e] = (plan.ddl_col_flags[i] >> CF_COLL_SHIFT) & 3
                    if (plan.ddl_col_flags[i] & CF_GENERATED) != 0 {
                        let edge = dep_to.len()
                        dep_to.push(i)
                        dep_next.push(dep_head[c])
                        dep_head[c] = edge
                    }
                }
                e += 1
            }
        }
        // Iterative DFS topological sort over generated columns (0=unvisited, 1=visiting, 2=done).
        var state = Bytes.zeroed(n)
        var stk_col = Vec.new()
        var stk_edge = Vec.new()
        for c in 0..n {
            if (plan.ddl_col_flags[c] & CF_GENERATED) == 0 || state[c] != 0 { continue }
            state[c] = 1
            stk_col.push(c)
            stk_edge.push(dep_head[c])
            while stk_col.len() > 0 {
                let top = stk_col.len() - 1
                let cur = stk_col[top]
                let edge = stk_edge[top]
                if edge < 0 {
                    state[cur] = 2
                    plan.ddl_gen_order.push(cur)
                    let _ = stk_col.pop()
                    let _ = stk_edge.pop()
                } else {
                    stk_edge[top] = dep_next[edge]
                    let target = dep_to[edge]
                    if state[target] == 1 {
                        sp_err(mut p, "generated column loop on " + plan.ddl_col_names.get(target))
                        return
                    }
                    if state[target] == 0 {
                        state[target] = 1
                        stk_col.push(target)
                        stk_edge.push(dep_head[target])
                    }
                }
            }
        }
    }

    // 2. Bind remaining EX_COL nodes (belonging to CHECK constraints).
    var e: i64 = 0
    while e < plan.ep.kind.len() {
        if plan.ep.kind[e] == EX_COL {
            let name = plan.ep.s.get(e)
            let owner = plan.ep.s2.get(e)
            if str.len(owner) > 0 && owner != plan.table_name { sp_err(mut p, "unknown table in CHECK: " + owner); return }
            i = 0
            while i < n && !str_eq_ci(plan.ddl_col_names.get(i), name) { i += 1 }
            if i == n {
                if plan.ddl_without_rowid || (name != "rowid" && name != "_rowid_" && name != "oid") { sp_err(mut p, "unknown column in CHECK: " + name); return }
                i = pk
            }
            if p.edit != 0 && plan.table_name == p.edit.table {
                if p.edit.column != "" && name == p.edit.column { sql_mark_name(mut p.edit, plan.ep.c[e] - 1) }
                else if p.edit.column == "" && owner != "" { sql_mark_name(mut p.edit, plan.ep.d[e] - 1) }
            }
            plan.ep.kind[e] = EX_CHECK_COL
            plan.ep.a[e] = i
            plan.ep.b[e] = if i < n { plan.ddl_col_affs[i] } else { AFF_INT }
            plan.ep.c[e] = if i < n { (plan.ddl_col_flags[i] >> CF_COLL_SHIFT) & 3 } else { 0 }
        }
        e += 1
    }
}

fn sp_fk_action(mut p: SqlParser) -> i64 {
    if sp_eat_kw(mut p, "CASCADE") { return FK_CASCADE }
    if sp_eat_kw(mut p, "RESTRICT") { return FK_RESTRICT }
    if sp_eat_kw(mut p, "NO") && sp_eat_kw(mut p, "ACTION") { return FK_NO_ACTION }
    if sp_eat_kw(mut p, "SET") {
        if sp_eat_kw(mut p, "NULL") { return FK_SET_NULL }
        if sp_eat_kw(mut p, "DEFAULT") { return FK_SET_DEFAULT }
    }
    sp_err(mut p, "invalid foreign key action")
    FK_NO_ACTION
}

fn fk_action_name(action: i64) -> str {
    if action == FK_CASCADE { return "CASCADE" }
    if action == FK_RESTRICT { return "RESTRICT" }
    if action == FK_SET_NULL { return "SET NULL" }
    if action == FK_SET_DEFAULT { return "SET DEFAULT" }
    "NO ACTION"
}

// A parent may be declared later (or supplied by a separate CREATE UNIQUE
// INDEX). Resolve the target against the live schema when enforcing the key.
fn sp_references(mut p: SqlParser, mut plan: SqlPlan, take columns: Vec[i64]) {
    let parent = sp_schema_table(mut p)
    if str.len(parent) == 0 { sp_err(mut p, "expected foreign key parent table"); return }
    var keys = StrVec.new()
    if sp_eat(mut p, ST_LPAREN) {
        while p.err == "" {
            let name = sp_schema_column(mut p, parent)
            if name == "" { sp_err(mut p, "expected foreign key parent column"); return }
            keys.push(name)
            if !sp_eat(mut p, ST_COMMA) { break }
        }
        if !sp_eat(mut p, ST_RPAREN) || keys.len() != columns.len() {
            sp_err(mut p, "foreign key column counts must match")
            return
        }
    }
    var lower = StrVec.with_capacity(keys.len())
    for i in 0..keys.len() { lower.push(str.to_lower(keys.get(i))) }
    var on_delete = FK_NO_ACTION
    var on_update = FK_NO_ACTION
    while p.err == "" {
        // SQLite accepts MATCH names but applies MATCH SIMPLE to all keys.
        if sp_eat_kw(mut p, "MATCH") { let _ = sp_expect_ident(mut p); continue }
        if !sp_eat_kw(mut p, "ON") { break }
        if sp_eat_kw(mut p, "DELETE") { on_delete = sp_fk_action(mut p) }
        else if sp_eat_kw(mut p, "UPDATE") { on_update = sp_fk_action(mut p) }
        else { sp_err(mut p, "expected ON DELETE or ON UPDATE"); return }
        if p.err != "" { return }
    }
    let nondef = sp_at_kw(p, "NOT") && str_eq_ci(p.toks.strs.get(p.pos + 1), "DEFERRABLE")
    if nondef { p.pos += 1 }
    var deferred = false
    if sp_eat_kw(mut p, "DEFERRABLE") && sp_eat_kw(mut p, "INITIALLY") {
        if sp_eat_kw(mut p, "DEFERRED") { deferred = !nondef }
        else if !sp_eat_kw(mut p, "IMMEDIATE") { sp_err(mut p, "expected INITIALLY IMMEDIATE or DEFERRED"); return }
    }
    let first = columns[0]
    plan.ddl_fks.push(SqlForeignKey {
        child_cols: columns, keys: keys, child_col: first, parent: parent, parent_lower: str.to_lower(parent),
        keys_lower: lower, on_delete: on_delete, on_update: on_update, deferred: deferred,
    })
}

// Persist only column definitions the engine can interpret on every reload.
// In particular, never skip a constraint or evaluate arbitrary schema expressions.
fn sp_parse_column(mut p: SqlParser, mut plan: SqlPlan) {
    if sp_at_kw(p, "PRIMARY") || sp_at_kw(p, "UNIQUE") || sp_at_kw(p, "CHECK") ||
       sp_at_kw(p, "FOREIGN") || sp_at_kw(p, "CONSTRAINT") {
        sp_err(mut p, "unsupported table constraint")
        return
    }
    let name = sp_schema_column(mut p, plan.table_name)
    if str.len(name) == 0 || plan.ddl_col_names.len() >= 2000 { sp_err(mut p, "invalid column definition"); return }
    var i: i64 = 0
    while i < plan.ddl_col_names.len() {
        if str_eq_ci(plan.ddl_col_names.get(i), name) { sp_err(mut p, "duplicate column name"); return }
        i += 1
    }
    var typ = ""
    if sp_k(p) == ST_IDENT && !sp_at_kw(p, "PRIMARY") && !sp_at_kw(p, "NOT") &&
       !sp_at_kw(p, "NULL") && !sp_at_kw(p, "UNIQUE") && !sp_at_kw(p, "DEFAULT") &&
       !sp_at_kw(p, "CHECK") && !sp_at_kw(p, "CONSTRAINT") && !sp_at_kw(p, "REFERENCES") &&
       !sp_at_kw(p, "AS") && !sp_at_kw(p, "GENERATED") && !sp_at_kw(p, "COLLATE") {
        if sp_at_kw(p, "AUTOINCREMENT") {
            sp_err(mut p, "unsupported column constraint")
            return
        }
        let type_start = p.toks.starts[p.pos]
        typ = sp_expect_ident(mut p)
        if sp_eat(mut p, ST_LPAREN) {
            if !sp_eat(mut p, ST_INT) || !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "unsupported column type"); return }
            typ = str.slice(p.toks.src, type_start, p.toks.starts[p.pos - 1] + 1)
        }
    }
    var flags: i64 = 0
    var def: i64 = -1
    var def_sql = ""
    var gen_expr: i64 = -1
    var gen_start: i64 = 0
    var gen_end: i64 = 0
    var descending = false
    while true {
        let named = sp_eat_kw(mut p, "CONSTRAINT")
        let label = if named { sp_expect_ident(mut p) } else { "" }
        if sp_eat_kw(mut p, "REFERENCES") {
            var columns = Vec.new()
            columns.push(plan.ddl_col_names.len())
            sp_references(mut p, mut plan, take columns)
            if str.len(p.err) > 0 { return }
        } else if sp_eat_kw(mut p, "COLLATE") {
            let cid = sp_parse_collation(mut p)
            if str.len(p.err) > 0 { return }
            flags = (flags & (~CF_COLL_MASK)) | (cid << CF_COLL_SHIFT)
        } else if sp_eat_kw(mut p, "CHECK") {
            sp_parse_check(mut p, mut plan, label)
            if str.len(p.err) != 0 { return }
        } else if sp_at_kw(p, "GENERATED") || sp_at_kw(p, "AS") {
            if sp_eat_kw(mut p, "GENERATED") {
                if !sp_eat_kw(mut p, "ALWAYS") { sp_err(mut p, "expected ALWAYS after GENERATED"); return }
            }
            if !sp_eat_kw(mut p, "AS") || !sp_eat(mut p, ST_LPAREN) {
                sp_err(mut p, "expected AS (expr) in generated column")
                return
            }
            if gen_expr >= 0 { sp_err(mut p, "duplicate GENERATED AS clause"); return }
            gen_start = plan.ep.kind.len()
            gen_expr = sp_parse_expr(mut p, mut plan.ep)
            if str.len(p.err) > 0 { return }
            gen_end = plan.ep.kind.len()
            if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected ')' after generated expression"); return }
            sp_validate_schema_expr(mut p, plan.ep, gen_start, "generated column")
            if str.len(p.err) > 0 { return }
            if sp_eat_kw(mut p, "STORED") {
                flags = flags | CF_STORED
            } else {
                let _ = sp_eat_kw(mut p, "VIRTUAL")
                flags = flags | CF_VIRTUAL
            }
        } else if sp_eat_kw(mut p, "PRIMARY") {
            if !sp_eat_kw(mut p, "KEY") || (flags & CF_PK) != 0 { sp_err(mut p, "invalid PRIMARY KEY"); return }
            descending = sp_eat_kw(mut p, "DESC")
            if !descending { let _ = sp_eat_kw(mut p, "ASC") }
            flags = flags | CF_PK
            if !descending && str_eq_ci(typ, "INTEGER") { flags = flags | CF_ROWID }
            if sp_eat_kw(mut p, "AUTOINCREMENT") {
                if (flags & CF_ROWID) == 0 { sp_err(mut p, "AUTOINCREMENT requires INTEGER PRIMARY KEY"); return }
                flags = flags | CF_AUTO
            }
        } else if sp_eat_kw(mut p, "NOT") {
            if !sp_eat_kw(mut p, "NULL") { sp_err(mut p, "expected NOT NULL"); return }
            flags = flags | CF_NOT_NULL
        } else if sp_eat_kw(mut p, "UNIQUE") {
            flags = flags | CF_UNIQUE
        } else if sp_eat_kw(mut p, "DEFAULT") {
            if def >= 0 { sp_err(mut p, "duplicate column default"); return }
            flags = flags | CF_HAS_DEFAULT
            let start = p.toks.starts[p.pos]
            let signed_number = (sp_k(p) == ST_MINUS || sp_k(p) == ST_PLUS) &&
                (p.toks.kinds[p.pos + 1] == ST_INT || p.toks.kinds[p.pos + 1] == ST_REAL)
            if sp_eat(mut p, ST_LPAREN) {
                let first = plan.ep.kind.len()
                def = sp_parse_expr(mut p, mut plan.ep)
                if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected ')' after DEFAULT expression"); return }
                for ei in first..plan.ep.kind.len() {
                    let ek = plan.ep.kind[ei]
                    if ek == EX_COL || ek == EX_STAR || ek == EX_SUBQ || ek == EX_PARAM || ek == EX_WINDOW ||
                       (ek == EX_CALL && plan.ep.d[ei] <= AGG_GROUP_CONCAT) {
                        sp_err(mut p, "default value of column is not constant")
                        return
                    }
                }
                let dk = plan.ep.kind[def]
                if dk != EX_INT && dk != EX_REAL && dk != EX_STR && dk != EX_NULL { flags = flags | CF_DYN_DEFAULT }
            } else if sp_at_kw(p, "CURRENT_TIMESTAMP") || sp_at_kw(p, "CURRENT_DATE") || sp_at_kw(p, "CURRENT_TIME") {
                let cname = str.to_lower(sp_s(p))
                p.pos += 1
                def = ep_add(mut plan.ep, EX_CALL, 0, 0, 0, SF_CURRENT, cname, "")
                flags = flags | CF_DYN_DEFAULT
            } else if signed_number || sp_k(p) == ST_INT || sp_k(p) == ST_REAL || sp_k(p) == ST_STR || sp_k(p) == ST_BLOB || sp_at_kw(p, "NULL") {
                def = sp_parse_unary(mut p, mut plan.ep)
                if plan.ep.kind[def] == EX_BLOB { flags = flags | CF_DYN_DEFAULT }
            } else {
                sp_err(mut p, "unsupported column default")
                return
            }
            def_sql = str.slice(p.toks.src, start, p.toks.starts[p.pos - 1] + p.toks.lens[p.pos - 1])
        } else if !sp_eat_kw(mut p, "NULL") {
            if named { sp_err(mut p, "unsupported or missing column constraint") }
            break
        }
    }
    if (flags & CF_GENERATED) != 0 && (flags & CF_PK) != 0 { sp_err(mut p, "generated columns cannot be part of the PRIMARY KEY"); return }
    if (flags & CF_GENERATED) != 0 && (flags & CF_HAS_DEFAULT) != 0 { sp_err(mut p, "generated columns cannot have a DEFAULT clause"); return }
    if (flags & CF_PK) != 0 && (flags & CF_UNIQUE) != 0 { sp_err(mut p, "redundant key constraint"); return }
    plan.ddl_desc.push(if descending { 1 } else { 0 })
    plan.ddl_col_names.push(name)
    plan.ddl_col_types.push(typ)
    plan.ddl_col_defaults.push(def_sql)
    plan.ddl_col_affs.push(infer_affinity(typ))
    plan.ddl_col_flags.push(flags)
    plan.ddl_col_def_exprs.push(def)
    plan.ddl_gen_exprs.push(gen_expr)
    plan.ddl_gen_starts.push(gen_start)
    plan.ddl_gen_ends.push(gen_end)
}

fn sql_strict_type(typ: str) -> bool {
    let u = str.to_upper(typ)
    u == "INT" || u == "INTEGER" || u == "REAL" || u == "TEXT" || u == "BLOB" || u == "ANY"
}

// SQLite numbers implicit indexes in declaration order, which can differ
// from column order. Retain that order for loading and writing the B-trees.
fn sp_parse_table(mut p: SqlParser, mut plan: SqlPlan) {
    var has_pk = false
    var constraints = false
    while str.len(p.err) == 0 {
        var col = plan.ddl_col_names.len()
        if sp_at_kw(p, "FOREIGN") || sp_at_kw(p, "PRIMARY") || sp_at_kw(p, "UNIQUE") ||
           sp_at_kw(p, "CHECK") || sp_at_kw(p, "CONSTRAINT") {
            if col == 0 { sp_err(mut p, "table constraints must follow columns"); return }
            if !constraints { plan.ddl_insert_at = p.toks.starts[p.pos - 1] }
            constraints = true
            let label = if sp_eat_kw(mut p, "CONSTRAINT") { sp_expect_ident(mut p) } else { "" }
            if sp_eat_kw(mut p, "FOREIGN") {
                if !sp_eat_kw(mut p, "KEY") || !sp_eat(mut p, ST_LPAREN) { sp_err(mut p, "expected FOREIGN KEY(column)"); return }
                var columns = Vec.new()
                while p.err == "" {
                    let name = sp_schema_column(mut p, plan.table_name)
                    col = 0
                    while col < plan.ddl_col_names.len() && !str_eq_ci(plan.ddl_col_names.get(col), name) { col += 1 }
                    if col >= plan.ddl_col_names.len() { sp_err(mut p, "unknown foreign key column: " + name); return }
                    columns.push(col)
                    if !sp_eat(mut p, ST_COMMA) { break }
                }
                if columns.len() == 0 || !sp_eat(mut p, ST_RPAREN) || !sp_eat_kw(mut p, "REFERENCES") {
                    sp_err(mut p, "expected FOREIGN KEY columns followed by REFERENCES")
                    return
                }
                sp_references(mut p, mut plan, take columns)
                if str.len(p.err) > 0 { return }
                if !sp_eat(mut p, ST_COMMA) { break }
                continue
            }
            if sp_eat_kw(mut p, "CHECK") {
                sp_parse_check(mut p, mut plan, label)
                if str.len(p.err) > 0 { return }
                if !sp_eat(mut p, ST_COMMA) { break }
                continue
            }
            let pk = sp_eat_kw(mut p, "PRIMARY")
            if (pk && !sp_eat_kw(mut p, "KEY")) || (!pk && !sp_eat_kw(mut p, "UNIQUE")) || !sp_eat(mut p, ST_LPAREN) {
                sp_err(mut p, "expected PRIMARY KEY or UNIQUE constraint")
                return
            }
            if pk && has_pk { sp_err(mut p, "multiple primary keys"); return }
            if pk { has_pk = true }
            var key = sql_index_key(pk)
            while p.err == "" {
                let name = sp_schema_column(mut p, plan.table_name)
                col = 0
                while col < plan.ddl_col_names.len() && !str_eq_ci(plan.ddl_col_names.get(col), name) { col += 1 }
                if col >= plan.ddl_col_names.len() { sp_err(mut p, "unknown key column: " + name); return }
                key.cols.push(col)
                var kcoll = (plan.ddl_col_flags[col] >> CF_COLL_SHIFT) & 3
                if kcoll == 0 { kcoll = COLL_BINARY }
                if sp_eat_kw(mut p, "COLLATE") { kcoll = sp_parse_collation(mut p) }
                key.coll.push(kcoll)
                let descending = sp_eat_kw(mut p, "DESC")
                if !descending { let _ = sp_eat_kw(mut p, "ASC") }
                key.desc.push(if descending { 1 } else { 0 })
                if !sp_eat(mut p, ST_COMMA) { break }
            }
            if p.err != "" { return }
            let alias = pk && key.cols.len() == 1 && str_eq_ci(plan.ddl_col_types.get(col), "INTEGER")
            if pk && sp_eat_kw(mut p, "AUTOINCREMENT") {
                if !alias { sp_err(mut p, "AUTOINCREMENT requires INTEGER PRIMARY KEY"); return }
                plan.ddl_col_flags[col] = plan.ddl_col_flags[col] | CF_AUTO
            }
            if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected closing parenthesis after key columns"); return }
            if pk {
                for c in key.cols {
                    if (plan.ddl_col_flags[c] & CF_GENERATED) != 0 {
                        sp_err(mut p, "generated columns cannot be part of the PRIMARY KEY")
                        return
                    }
                    plan.ddl_col_flags[c] = plan.ddl_col_flags[c] | CF_PK
                }
                if alias { plan.ddl_col_flags[col] = plan.ddl_col_flags[col] | CF_ROWID }
            } else if key.cols.len() == 1 { plan.ddl_col_flags[col] = plan.ddl_col_flags[col] | CF_UNIQUE }
            if !alias {
                // SQLite coalesces redundant UNIQUE/PRIMARY KEY definitions.
                var duplicate = false
                for j in 0..plan.ddl_index_cols.len() {
                    let old = plan.ddl_index_cols[j]
                    if old.cols.len() != key.cols.len() { continue }
                    var equal = true
                    for k in 0..key.cols.len() {
                        if old.cols[k] != key.cols[k] || old.coll[k] != key.coll[k] { equal = false; break }
                    }
                    if equal {
                        duplicate = true
                        if pk {
                            plan.ddl_index_cols[j].primary = true
                        }
                        break
                    }
                }
                if !duplicate { plan.ddl_index_cols.push(key) }
            }
            if !sp_eat(mut p, ST_COMMA) { break }
            continue
        } else {
            if constraints { sp_err(mut p, "expected table constraint"); return }
            let col_start = p.toks.starts[p.pos]
            sp_parse_column(mut p, mut plan)
            if str.len(p.err) > 0 { return }
            let col_end = p.toks.starts[p.pos - 1] + p.toks.lens[p.pos - 1]
            plan.ddl_col_starts.push(col_start)
            plan.ddl_col_ends.push(col_end)
        }
        let fl = plan.ddl_col_flags[col]
        if (fl & CF_PK) != 0 {
            if has_pk { sp_err(mut p, "multiple primary keys"); return }
            has_pk = true
        }
        if (fl & (CF_PK | CF_UNIQUE)) != 0 && (fl & CF_ROWID) == 0 {
            var key = sql_index_key((fl & CF_PK) != 0)
            key.cols.push(col)
            key.desc.push(plan.ddl_desc[col])
            let cc = (fl >> CF_COLL_SHIFT) & 3
            key.coll.push(if cc == 0 { COLL_BINARY } else { cc })
            plan.ddl_index_cols.push(key)
        }
        if !sp_eat(mut p, ST_COMMA) { break }
    }
    if !constraints { plan.ddl_insert_at = p.toks.starts[p.pos] }
    if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "unsupported or incomplete CREATE TABLE"); return }
    var is_strict = false
    var is_wr = false
    while true {
        if sp_eat_kw(mut p, "STRICT") {
            if is_strict { sp_err(mut p, "duplicate STRICT table option"); return }
            is_strict = true
        } else if sp_eat_kw(mut p, "WITHOUT") {
            if !sp_eat_kw(mut p, "ROWID") { sp_err(mut p, "expected ROWID after WITHOUT"); return }
            if is_wr { sp_err(mut p, "duplicate WITHOUT ROWID table option"); return }
            is_wr = true
        } else { break }
        if !sp_eat(mut p, ST_COMMA) { break }
    }
    if is_strict {
        var i: i64 = 0
        while i < plan.ddl_col_names.len() {
            if !sql_strict_type(plan.ddl_col_types.get(i)) { sp_err(mut p, "invalid or missing STRICT column type"); return }
            if str_eq_ci(plan.ddl_col_types.get(i), "ANY") { plan.ddl_col_affs[i] = AFF_NONE }
            var fl = plan.ddl_col_flags[i] | CF_STRICT
            if (fl & (CF_PK | CF_ROWID)) == CF_PK { fl = fl | CF_NOT_NULL }
            plan.ddl_col_flags[i] = fl
            i += 1
        }
    }
    if is_wr {
        if !has_pk { sp_err(mut p, "PRIMARY KEY missing on table " + plan.table_name); return }
        plan.ddl_without_rowid = true
        var rowid_pk_col: i64 = -1
        for ci in 0..plan.ddl_col_names.len() {
            var fl = plan.ddl_col_flags[ci]
            if (fl & CF_AUTO) != 0 { sp_err(mut p, "AUTOINCREMENT not allowed on WITHOUT ROWID tables"); return }
            if (fl & CF_PK) != 0 {
                if (fl & CF_ROWID) != 0 {
                    rowid_pk_col = ci
                    fl = fl & ~CF_ROWID
                }
                fl = fl | CF_NOT_NULL
                plan.ddl_col_flags[ci] = fl
            }
        }
        if rowid_pk_col >= 0 {
            var pk_key = sql_index_key(true)
            pk_key.cols.push(rowid_pk_col)
            pk_key.desc.push(plan.ddl_desc[rowid_pk_col])
            let cc = (plan.ddl_col_flags[rowid_pk_col] >> CF_COLL_SHIFT) & 3
            pk_key.coll.push(if cc == 0 { COLL_BINARY } else { cc })
            var reordered = Vec[SqlIndexKey].with_capacity(plan.ddl_index_cols.len() + 1)
            reordered.push(pk_key)
            for take key in plan.ddl_index_cols { reordered.push(key) }
            plan.ddl_index_cols = take reordered
        }
    }
    var non_gen = 0
    var has_gen = false
    for ci in 0..plan.ddl_col_names.len() {
        if (plan.ddl_col_flags[ci] & CF_GENERATED) != 0 { has_gen = true } else { non_gen += 1 }
    }
    if non_gen == 0 { sp_err(mut p, "must have at least one non-generated column"); return }
    if plan.ddl_checks.len() > 0 || has_gen { sp_bind_checks(mut p, mut plan) }
    var fi: i64 = 0
    while fi < plan.ddl_fks.len() {
        for col in plan.ddl_fks[fi].child_cols {
            plan.ddl_col_flags[col] = plan.ddl_col_flags[col] | CF_REFERENCE
        }
        fi += 1
    }
}

fn sp_parse_stmt(sql: str) -> SqlPlan {
    sp_parse_stmt_internal(sql, false)
}

const SET_ALL: i64 = 1
const SET_UNION: i64 = 2
const SET_INTERSECT: i64 = 3
const SET_EXCEPT: i64 = 4
const SET_DISTINCT: i64 = 5

// Window expressions keep their argument span in the expression pool. Each
// call points at a specification, which may be shared by a named WINDOW.
const EX_WINDOW: i64 = 21
const WIN_ROW_NUMBER: i64 = 101
const WIN_RANK: i64 = 102
const WIN_DENSE_RANK: i64 = 103
const WIN_PERCENT_RANK: i64 = 104
const WIN_CUME_DIST: i64 = 105
const WIN_NTILE: i64 = 106
const WIN_LAG: i64 = 107
const WIN_LEAD: i64 = 108
const WIN_FIRST: i64 = 109
const WIN_LAST: i64 = 110
const WIN_NTH: i64 = 111
const WIN_ROWS: i64 = 1
const WIN_RANGE: i64 = 2
const WIN_GROUPS: i64 = 3

struct SqlWindowBound {
    // -2 and 2 are unbounded. -1 and 1 are offsets. 0 is CURRENT ROW.
    direction: i64,
    expr: i64,
}

struct SqlWindowSpec {
    base: str,
    direct: bool,
    partition: Vec[i64],
    order: Vec[i64],
    desc: Vec[i64],
    unit: i64,
    first: SqlWindowBound,
    last: SqlWindowBound,
    exclude: i64, // 0 none, 1 current, 2 group, 3 ties
}

struct SqlWindowSlot {
    spec: SqlWindowSpec,
    expr: i64,
    filter: i64,
}

struct SqlWindows {
    calls: Vec[SqlWindowSlot],
    definitions: Vec[SqlWindowSlot],
    names: StrMap,
}

fn sp_windows(mut ep: ExprPool) -> SqlWindows of(ep) {
    if ep.windows == 0 {
        ep.windows = SqlWindows {
            calls: Vec[SqlWindowSlot].new(), definitions: Vec[SqlWindowSlot].new(), names: StrMap.new(),
        }
    }
    ep.windows
}

fn sp_window_count(ep: ExprPool) -> i64 {
    if ep.windows == 0 { 0 } else { ep.windows.calls.len() }
}

fn sp_order_direction(mut p: SqlParser) -> i64 {
    var desc: i64 = 0
    if sp_eat_kw(mut p, "DESC") { desc = 1 }
    else { let _ = sp_eat_kw(mut p, "ASC") }
    if sp_eat_kw(mut p, "NULLS") {
        if sp_eat_kw(mut p, "FIRST") { if desc == 1 { desc = 3 } }
        else if sp_eat_kw(mut p, "LAST") { if desc == 0 { desc = 2 } }
        else { sp_err(mut p, "expected FIRST or LAST after NULLS") }
    }
    desc
}

fn sp_window_bound(mut p: SqlParser, mut ep: ExprPool) -> SqlWindowBound {
    if sp_eat_kw(mut p, "CURRENT") {
        if !sp_eat_kw(mut p, "ROW") { sp_err(mut p, "expected CURRENT ROW") }
        return SqlWindowBound { direction: 0, expr: -1 }
    }
    var e: i64 = -1
    if !sp_eat_kw(mut p, "UNBOUNDED") {
        let first = ep.kind.len()
        e = sp_parse_bit(mut p, mut ep)
        for i in first..ep.kind.len() {
            if ep.kind[i] == EX_COL || ep.kind[i] == EX_SUBQ || ep.kind[i] == EX_STAR ||
               (ep.kind[i] == EX_CALL && ep.d[i] <= AGG_GROUP_CONCAT) {
                sp_err(mut p, "frame offset must be constant")
                break
            }
        }
    }
    var direction = if e < 0 { 2 } else { 1 }
    if sp_eat_kw(mut p, "PRECEDING") { direction = -direction }
    else if !sp_eat_kw(mut p, "FOLLOWING") { sp_err(mut p, "expected PRECEDING or FOLLOWING") }
    SqlWindowBound { direction: direction, expr: e }
}

fn sp_window_spec(mut p: SqlParser, mut ep: ExprPool, definition: bool) -> SqlWindowSpec {
    var spec = SqlWindowSpec {
        base: "", direct: false, partition: Vec.new(), order: Vec.new(), desc: Vec.new(), unit: 0,
        first: SqlWindowBound { direction: -2, expr: -1 },
        last: SqlWindowBound { direction: 0, expr: -1 }, exclude: 0,
    }
    if !sp_eat(mut p, ST_LPAREN) {
        if definition { sp_err(mut p, "expected '(' in WINDOW definition"); return spec }
        spec.base = str.to_lower(sp_expect_ident(mut p))
        spec.direct = true
        return spec
    }
    if sp_k(p) == ST_IDENT && !sp_at_kw(p, "PARTITION") && !sp_at_kw(p, "ORDER") &&
        !sp_at_kw(p, "ROWS") && !sp_at_kw(p, "RANGE") && !sp_at_kw(p, "GROUPS") {
        spec.base = str.to_lower(sp_expect_ident(mut p))
    }
    if sp_eat_kw(mut p, "PARTITION") {
        if !sp_eat_kw(mut p, "BY") { sp_err(mut p, "expected PARTITION BY") }
        while p.err == "" {
            spec.partition.push(sp_parse_expr(mut p, mut ep))
            if !sp_eat(mut p, ST_COMMA) { break }
        }
    }
    if sp_eat_kw(mut p, "ORDER") {
        if !sp_eat_kw(mut p, "BY") { sp_err(mut p, "expected ORDER BY") }
        while p.err == "" {
            spec.order.push(sp_parse_expr(mut p, mut ep))
            spec.desc.push(sp_order_direction(mut p))
            if !sp_eat(mut p, ST_COMMA) { break }
        }
    }
    if sp_eat_kw(mut p, "ROWS") { spec.unit = WIN_ROWS }
    else if sp_eat_kw(mut p, "RANGE") { spec.unit = WIN_RANGE }
    else if sp_eat_kw(mut p, "GROUPS") { spec.unit = WIN_GROUPS }
    if spec.unit != 0 {
        let between = sp_eat_kw(mut p, "BETWEEN")
        spec.first = sp_window_bound(mut p, mut ep)
        if between {
            if !sp_eat_kw(mut p, "AND") { sp_err(mut p, "expected AND in frame") }
            spec.last = sp_window_bound(mut p, mut ep)
        }
        if spec.first.direction == 2 || spec.last.direction == -2 || spec.first.direction > spec.last.direction {
            sp_err(mut p, "unsupported frame specification")
        }
        if sp_eat_kw(mut p, "EXCLUDE") {
            if sp_eat_kw(mut p, "CURRENT") && sp_eat_kw(mut p, "ROW") { spec.exclude = 1 }
            else if sp_eat_kw(mut p, "GROUP") { spec.exclude = 2 }
            else if sp_eat_kw(mut p, "TIES") { spec.exclude = 3 }
            else if !sp_eat_kw(mut p, "NO") || !sp_eat_kw(mut p, "OTHERS") { sp_err(mut p, "invalid frame exclusion") }
        }
    }
    if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected ')' after window specification") }
    spec
}

fn sp_window_call(mut p: SqlParser, mut ep: ExprPool, name: str, code: i64, flags: i64, start: i64, count: i64) -> i64 {
    if code > AGG_GROUP_CONCAT && code < WIN_ROW_NUMBER { sp_err(mut p, name + " may not be used as a window function") }
    let allowed = ep.window_allowed
    ep.window_allowed = false
    var filter: i64 = -1
    if sp_eat_kw(mut p, "FILTER") {
        if code >= WIN_ROW_NUMBER { sp_err(mut p, "FILTER requires an aggregate window function") }
        if !sp_eat(mut p, ST_LPAREN) || !sp_eat_kw(mut p, "WHERE") { sp_err(mut p, "expected FILTER (WHERE ...)") }
        filter = sp_parse_expr(mut p, mut ep)
        if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected ')' after FILTER") }
    }
    if !sp_eat_kw(mut p, "OVER") {
        ep.window_allowed = allowed
        if filter >= 0 && code <= AGG_GROUP_CONCAT {
            if expr_contains_agg(ep, filter) { sp_err(mut p, "misuse of aggregate in FILTER") }
            return ep_add(mut ep, EX_CALL, start, count, flags | ((filter + 1) << 2), code, name, "")
        }
        sp_err(mut p, "window function requires OVER")
        return ep_add(mut ep, EX_NULL, 0, 0, 0, 0, "", "")
    }
    if !allowed { sp_err(mut p, "misuse of window function " + name) }
    if (flags & 1) != 0 { sp_err(mut p, "DISTINCT is not supported in window functions") }
    let spec = sp_window_spec(mut p, mut ep, false)
    ep.window_allowed = allowed
    var windows = sp_windows(mut ep)
    let e = ep_add(mut ep, EX_WINDOW, start, count, windows.calls.len(), code, name, "")
    windows.calls.push(SqlWindowSlot { spec: spec, expr: e, filter: filter })
    e
}

fn sp_named_windows(mut p: SqlParser, mut ep: ExprPool) {
    while p.err == "" {
        let name = str.to_lower(sp_expect_ident(mut p))
        if !sp_eat_kw(mut p, "AS") { sp_err(mut p, "expected AS in WINDOW clause"); break }
        let spec = sp_window_spec(mut p, mut ep, true)
        var windows = sp_windows(mut ep)
        windows.names.insert(name, windows.definitions.len())
        windows.definitions.push(SqlWindowSlot { spec: spec, expr: -1, filter: -1 })
        if !sp_eat(mut p, ST_COMMA) { break }
    }
}

fn sp_resolve_window(mut p: SqlParser, windows: SqlWindows, mut spec: SqlWindowSpec, depth: i64) {
    if spec.base != "" {
        let i = windows.names.get_or(spec.base, -1)
        if i < 0 { sp_err(mut p, "no such window: " + spec.base); return }
        if depth > windows.definitions.len() || depth >= 64 { sp_err(mut p, "circular window definition"); return }
        var base = windows.definitions[i].spec
        sp_resolve_window(mut p, windows, mut base, depth + 1)
        if p.err != "" { return }
        if !spec.direct && (spec.partition.len() != 0 || (spec.order.len() != 0 && base.order.len() != 0) || base.unit != 0) {
            sp_err(mut p, "cannot override inherited window specification")
            return
        }
        spec.partition = sql_ints_clone(base.partition)
        if spec.order.len() == 0 { spec.order = sql_ints_clone(base.order); spec.desc = sql_ints_clone(base.desc) }
        if spec.direct {
            spec.unit = base.unit
            spec.first = SqlWindowBound { direction: base.first.direction, expr: base.first.expr }
            spec.last = SqlWindowBound { direction: base.last.direction, expr: base.last.expr }
            spec.exclude = base.exclude
        }
        spec.base = ""
    }
    if spec.unit == WIN_RANGE && (spec.first.expr >= 0 || spec.last.expr >= 0) && spec.order.len() != 1 {
        sp_err(mut p, "RANGE with offset requires one ORDER BY expression")
    }
}

fn sp_finish_windows(mut p: SqlParser, mut plan: SqlPlan) {
    let windows = plan.ep.windows
    if windows == 0 || p.err != "" { return }
    for i in 0..windows.calls.len() {
        let call = windows.calls[i]
        var spec = call.spec
        sp_resolve_window(mut p, windows, mut spec, 0)
        if p.err != "" { return }
        let e = call.expr
        for j in 0..plan.ep.b[e] {
            if expr_contains_agg(plan.ep, plan.ep.list[plan.ep.a[e] + j]) { plan.fp_has_agg = true }
        }
        for j in 0..spec.partition.len() {
            if expr_contains_agg(plan.ep, spec.partition[j]) { plan.fp_has_agg = true }
        }
        for j in 0..spec.order.len() {
            if expr_contains_agg(plan.ep, spec.order[j]) { plan.fp_has_agg = true }
        }
    }
}

const JOIN_INNER: i64 = 0
const JOIN_LEFT: i64 = 1
const JOIN_CROSS: i64 = 2
const JOIN_RIGHT: i64 = 3
const JOIN_FULL: i64 = 4

struct SqlJoinClause {
    natural: bool,
    names: StrVec,
    on_begin: i64,
    on_end: i64,
}

fn sp_join_clause(mut p: SqlParser, mut plan: SqlPlan) -> bool {
    var kind = JOIN_INNER
    var natural = false
    if sp_eat(mut p, ST_COMMA) { kind = JOIN_CROSS }
    else {
        natural = sp_eat_kw(mut p, "NATURAL")
        var qualified = true
        if sp_eat_kw(mut p, "CROSS") { kind = JOIN_CROSS }
        else if sp_eat_kw(mut p, "LEFT") { kind = JOIN_LEFT }
        else if sp_eat_kw(mut p, "RIGHT") { kind = JOIN_RIGHT }
        else if sp_eat_kw(mut p, "FULL") { kind = JOIN_FULL }
        else if !sp_eat_kw(mut p, "INNER") { qualified = false }
        if kind == JOIN_LEFT || kind == JOIN_RIGHT || kind == JOIN_FULL {
            let _ = sp_eat_kw(mut p, "OUTER")
        }
        if !sp_eat_kw(mut p, "JOIN") {
            if natural || qualified || sp_at_kw(p, "OUTER") { sp_err(mut p, "expected JOIN") }
            return false
        }
    }
    if plan.join_tables.len() >= 63 { sp_err(mut p, "at most 64 tables in a join"); return false }
    let table = sp_select_source(mut p, mut plan, plan.join_tables.len() + 1)
    let alias_pos = p.pos
    let alias = str.to_lower(sp_parse_alias_opt(mut p, table))
    if p.edit != 0 { plan.ep.refs.explicit_alias.push(if p.pos != alias_pos { 1 } else { 0 }) }
    var on: i64 = -1
    var names = StrVec.new()
    let start = plan.ep.kind.len()
    if natural && (sp_at_kw(p, "ON") || sp_at_kw(p, "USING")) {
        sp_err(mut p, "a NATURAL join may not have an ON or USING clause")
        return false
    }
    if sp_eat_kw(mut p, "ON") { on = sp_parse_expr(mut p, mut plan.ep) }
    else if sp_eat_kw(mut p, "USING") {
        if !sp_eat(mut p, ST_LPAREN) { sp_err(mut p, "expected '(' after USING"); return false }
        while p.err == "" {
            let name = str.to_lower(sp_expect_ident(mut p))
            if name == "" { sp_err(mut p, "expected USING column"); return false }
            names.push(name)
            if !sp_eat(mut p, ST_COMMA) { break }
        }
        if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected ')' after USING columns"); return false }
    }
    if p.err != "" { return false }
    plan.join_tables.push(table)
    plan.join_aliases.push(alias)
    plan.join_types.push(kind)
    plan.join_ons.push(on)
    plan.join_clauses.push(SqlJoinClause { natural: natural, names: names, on_begin: start, on_end: plan.ep.kind.len() })
    true
}

fn sp_select_core(mut p: SqlParser, mut plan: SqlPlan, sql: str) {
    plan.kind = SK_SELECT
    if sp_eat_kw(mut p, "DISTINCT") { plan.distinct = true }
    else { let _ = sp_eat_kw(mut p, "ALL") }
    plan.ep.window_allowed = true
    while true {
        let est = p.toks.starts[p.pos]
        let e = sp_parse_expr(mut p, mut plan.ep)
        let een = p.toks.starts[p.pos]
        var def_name = str.trim(str.slice(sql, est, een))
        if plan.ep.kind[e] == EX_COL { def_name = plan.ep.s.get(e) }
        let output_pos = p.pos
        let alias = sp_parse_alias_opt(mut p, def_name)
        if p.edit != 0 { plan.ep.refs.output_alias.push(if output_pos == p.pos { 0 } else { 1 }) }
        plan.proj_exprs.push(e)
        plan.proj_aliases.push(alias)
        if expr_contains_agg(plan.ep, e) { plan.fp_has_agg = true }
        if !sp_eat(mut p, ST_COMMA) { break }
    }
    plan.ep.window_allowed = false
    if sp_eat_kw(mut p, "FROM") {
        plan.table_name = sp_select_source(mut p, mut plan, 0)
        let alias_pos = p.pos
        plan.table_alias = str.to_lower(sp_parse_alias_opt(mut p, plan.table_name))
        if p.edit != 0 { plan.ep.refs.explicit_alias.push(if p.pos != alias_pos { 1 } else { 0 }) }
        while p.err == "" && sp_join_clause(mut p, mut plan) {}
    }
    if sp_eat_kw(mut p, "WHERE") {
        plan.where_expr = sp_parse_expr(mut p, mut plan.ep)
    }
    if sp_eat_kw(mut p, "GROUP") {
        let _ = sp_eat_kw(mut p, "BY")
        while true {
            plan.group_exprs.push(sp_parse_expr(mut p, mut plan.ep))
            if !sp_eat(mut p, ST_COMMA) { break }
        }
    }
    if sp_eat_kw(mut p, "HAVING") {
        plan.having_expr = sp_parse_expr(mut p, mut plan.ep)
    }
    if sp_eat_kw(mut p, "WINDOW") { sp_named_windows(mut p, mut plan.ep) }
}

// Every nested query uses the same tokenizer and parameter allocator as
// the enclosing statement. Only the top-level plan owns the binding map.
fn sp_starts_query(p: SqlParser) -> bool {
    sp_at_kw(p, "SELECT") || sp_at_kw(p, "WITH") || sp_at_kw(p, "VALUES")
}

fn sp_nested_query(mut p: SqlParser) -> SqlPlan {
    if p.query_depth >= 64 {
        sp_err(mut p, "too many nested SELECT statements")
        return sql_plan_empty("")
    }
    p.query_depth += 1
    let prefix = sp_with(mut p)
    var child = sp_select_query(mut p, sql_plan_empty(p.toks.src))
    child.common = prefix
    child.query_id = p.query_count
    p.query_count += 1
    p.query_depth -= 1
    child
}

fn sp_expr_query(mut p: SqlParser, mut ep: ExprPool) -> i64 {
    let child = sp_nested_query(mut p)
    if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected ')' after subquery") }
    let index = ep.queries.len()
    ep.queries.push(SqlPlanSlot { plan: child })
    ep_add(mut ep, EX_SUBQ, index, 0, 0, 0, "", "")
}

fn sql_source_count(plan: SqlPlan, name: str) -> i64 {
    var n = if plan.table_name == name { 1 } else { 0 }
    for i in 0..plan.join_tables.len() { if plan.join_tables.get(i) == name { n += 1 } }
    n
}

fn sql_nested_reference(plan: SqlPlan, name: str) -> bool {
    if plan.common != 0 {
        if plan.common.names.contains(name) { return false }
        for i in 0..plan.common.entries.len() {
            if sql_references(plan.common.entries[i].query, name) { return true }
        }
    }
    for i in 0..plan.terms.len() {
        if sql_references(plan.terms[i].plan, name) { return true }
    }
    for i in 0..plan.ep.queries.len() {
        if sql_references(plan.ep.queries[i].plan, name) { return true }
    }
    for i in 0..plan.derived.len() {
        let sub = plan.derived[i].plan
        if sub != 0 && sql_references(sub, name) { return true }
    }
    false
}

fn sql_references(plan: SqlPlan, name: str) -> bool {
    if plan.common != 0 && plan.common.names.contains(name) { return false }
    sql_source_count(plan, name) > 0 || sql_nested_reference(plan, name)
}

fn sp_with(mut p: SqlParser) -> SqlCommon {
    if !sp_eat_kw(mut p, "WITH") { return 0 as SqlCommon }
    // SQLite also recognizes recursive compound queries without the keyword.
    let _ = sp_eat_kw(mut p, "RECURSIVE")
    var common = SqlCommon { entries: Vec[SqlCte].new(), names: StrMap.new() }
    while p.err == "" {
        let name = str.to_lower(sp_expect_ident(mut p))
        if name == "" || common.names.contains(name) {
            sp_err(mut p, "invalid or duplicate WITH table name: " + name)
            break
        }
        var cols = StrVec.new()
        if sp_eat(mut p, ST_LPAREN) {
            while true {
                cols.push(sp_expect_ident(mut p))
                if !sp_eat(mut p, ST_COMMA) { break }
            }
            if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected ')' after CTE columns"); break }
        }
        if !sp_eat_kw(mut p, "AS") { sp_err(mut p, "expected AS in WITH clause"); break }
        // SQLite treats NOT MATERIALIZED as a planner hint. The evaluator
        // uses the same statement-local snapshot for either spelling.
        if sp_eat_kw(mut p, "NOT") {
            if !sp_eat_kw(mut p, "MATERIALIZED") { sp_err(mut p, "expected MATERIALIZED"); break }
        } else { let _ = sp_eat_kw(mut p, "MATERIALIZED") }
        if !sp_eat(mut p, ST_LPAREN) { sp_err(mut p, "expected '(' before CTE query"); break }
        let child = sp_nested_query(mut p)
        if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected ')' after CTE query"); break }
        common.names.insert(name, common.entries.len())
        var start: i64 = -1
        if child.common == 0 || !child.common.names.contains(name) {
            for i in 0..child.terms.len() {
                if sql_source_count(child.terms[i].plan, name) > 0 { start = i; break }
            }
        }
        common.entries.push(SqlCte { name: name, columns: cols, query: child, recursive_start: start })
        if !sp_eat(mut p, ST_COMMA) { break }
    }
    common
}

// Derived tables are addressed by FROM position, never by an invented
// database name. The first source has position 0 and joins follow in order.
fn sp_select_source(mut p: SqlParser, mut plan: SqlPlan, slot: i64) -> str {
    if p.edit != 0 { plan.ep.refs.source_offsets.push(p.edit_offset + p.toks.starts[p.pos]) }
    if !sp_eat(mut p, ST_LPAREN) { return str.to_lower(sp_expect_ident(mut p)) }
    let query = sp_nested_query(mut p)
    if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected ')' after FROM query") }
    while plan.derived.len() < slot { plan.derived.push(SqlPlanSlot { plan: 0 as SqlPlan }) }
    plan.derived.push(SqlPlanSlot { plan: query })
    ""
}

fn sp_select_term(mut p: SqlParser, mut plan: SqlPlan) {
    if p.edit != 0 { plan.ep.refs = SqlNameRefs { edit: (__mem.ptr_of(p.edit) as SqlRename), output_alias: Vec.new(), exposes_column: false, source_offsets: Vec.new(), explicit_alias: Vec.new() } }
    if sp_eat_kw(mut p, "SELECT") {
        sp_select_core(mut p, mut plan, p.toks.src)
        return
    }
    if !sp_eat_kw(mut p, "VALUES") { sp_err(mut p, "expected SELECT or VALUES"); return }
    plan.kind = SK_SELECT
    while p.err == "" {
        if !sp_eat(mut p, ST_LPAREN) { sp_err(mut p, "expected '(' after VALUES"); break }
        let off = plan.val_exprs.len()
        while true {
            let expr = sp_parse_expr(mut p, mut plan.ep)
            plan.val_exprs.push(expr)
            if !sp_eat(mut p, ST_COMMA) { break }
        }
        if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected ')' after VALUES row"); break }
        let width = plan.val_exprs.len() - off
        if off == 0 {
            for i in 0..width { plan.proj_aliases.push("column" + str.from_i64(i + 1)) }
        } else if width != plan.proj_aliases.len() {
            sp_err(mut p, "all VALUES must have the same number of terms")
            break
        }
        plan.val_row_starts.push(off)
        plan.val_row_lens.push(width)
        if !sp_eat(mut p, ST_COMMA) { break }
    }
}

fn sp_select_query(mut p: SqlParser, take first: SqlPlan) -> SqlPlan {
    let sql = p.toks.src
    var plan = take first
    sp_select_term(mut p, mut plan)
    var ends_in_values = plan.val_row_starts.len() != 0
    if sp_at_kw(p, "UNION") || sp_at_kw(p, "INTERSECT") || sp_at_kw(p, "EXCEPT") {
        sp_finish_windows(mut p, mut plan)
        var compound = sql_plan_empty(sql)
        compound.kind = SK_SELECT
        compound.is_explain = plan.is_explain
        compound.terms.push(SqlPlanSlot { plan: plan })
        while sp_at_kw(p, "UNION") || sp_at_kw(p, "INTERSECT") || sp_at_kw(p, "EXCEPT") {
            if sp_eat_kw(mut p, "UNION") {
                compound.set_ops.push(if sp_eat_kw(mut p, "ALL") { SET_ALL } else { SET_UNION })
            } else if sp_eat_kw(mut p, "INTERSECT") { compound.set_ops.push(SET_INTERSECT) }
            else { p.pos += 1; compound.set_ops.push(SET_EXCEPT) }
            var term = sql_plan_empty(sql)
            sp_select_term(mut p, mut term)
            sp_finish_windows(mut p, mut term)
            if p.err != "" { break }
            ends_in_values = term.val_row_starts.len() != 0
            compound.terms.push(SqlPlanSlot { plan: term })
        }
        plan = compound
    }
    if ends_in_values && (sp_at_kw(p, "ORDER") || sp_at_kw(p, "LIMIT")) {
        sp_err(mut p, "ORDER BY or LIMIT cannot follow VALUES directly")
    }
    if sp_eat_kw(mut p, "ORDER") {
        if !sp_eat_kw(mut p, "BY") { sp_err(mut p, "expected ORDER BY") }
        plan.ep.window_allowed = plan.terms.len() == 0
        while p.err == "" {
            plan.order_exprs.push(sp_parse_expr(mut p, mut plan.ep))
            plan.order_desc.push(sp_order_direction(mut p))
            if !sp_eat(mut p, ST_COMMA) { break }
        }
        plan.ep.window_allowed = false
    }
    sp_finish_windows(mut p, mut plan)
    if sp_eat_kw(mut p, "LIMIT") {
        let start = plan.ep.kind.len()
        plan.limit_expr = sp_parse_expr(mut p, mut plan.ep)
        if sp_eat_kw(mut p, "OFFSET") {
            plan.offset_expr = sp_parse_expr(mut p, mut plan.ep)
        } else if sp_eat(mut p, ST_COMMA) {
            // SQLite `LIMIT offset, count` syntax
            plan.offset_expr = plan.limit_expr
            plan.limit_expr = sp_parse_expr(mut p, mut plan.ep)
        }
        // Neither clause has a current input row. Nested SELECTs have
        // separate expression pools and may reference their own sources.
        for e in start..plan.ep.kind.len() {
            if plan.ep.kind[e] == EX_COL || plan.ep.kind[e] == EX_STAR {
                sp_err(mut p, "column reference in LIMIT or OFFSET")
                break
            }
        }
    }
    plan.valid = p.err == ""
    plan.err = sql_sdup(p.err)
    plan
}

// A trigger body is a list of complete SQL statements. Compile it once,
// keeping independent binding scopes for WHEN and each nested statement.
fn sp_parse_trigger(mut p: SqlParser, mut plan: SqlPlan) {
    let name_start = p.toks.starts[p.pos]
    let name = sp_expect_ident(mut p)
    if name == "" || str.starts_with(str.to_lower(name), "sqlite_") {
        sp_err(mut p, "invalid or reserved trigger name")
        return
    }
    var timing = TR_BEFORE
    if sp_eat_kw(mut p, "AFTER") { timing = TR_AFTER }
    else if sp_eat_kw(mut p, "INSTEAD") {
        if !sp_eat_kw(mut p, "OF") { sp_err(mut p, "expected INSTEAD OF"); return }
        timing = TR_INSTEAD
    } else { let _ = sp_eat_kw(mut p, "BEFORE") }
    var event: i64 = 0
    var columns = StrVec.new()
    if sp_eat_kw(mut p, "INSERT") { event = SK_INSERT }
    else if sp_eat_kw(mut p, "DELETE") { event = SK_DELETE }
    else if sp_eat_kw(mut p, "UPDATE") {
        event = SK_UPDATE
        if sp_eat_kw(mut p, "OF") {
            while p.err == "" {
                columns.push(str.to_lower(sp_expect_ident(mut p)))
                if !sp_eat(mut p, ST_COMMA) { break }
            }
        }
    } else { sp_err(mut p, "expected INSERT, UPDATE or DELETE trigger event"); return }
    if !sp_eat_kw(mut p, "ON") { sp_err(mut p, "expected trigger target after ON"); return }
    let table = sp_schema_table(mut p)
    plan.table_name = str.to_lower(table)
    if p.edit != 0 {
        p.edit.trigger_owner = plan.table_name
        if p.edit.column != "" && p.edit.table == plan.table_name {
            // UPDATE OF names and commas immediately precede ON table.
            for i in 0..columns.len() {
                if columns.get(i) == p.edit.column { sql_mark_name(mut p.edit, p.toks.starts[p.pos - 1 - (columns.len() - i) * 2]) }
            }
        }
    }
    if sp_eat_kw(mut p, "FOR") {
        if !sp_eat_kw(mut p, "EACH") || !sp_eat_kw(mut p, "ROW") { sp_err(mut p, "expected FOR EACH ROW"); return }
    }
    p.trigger_scope = true
    var predicate: i64 = -1
    if sp_eat_kw(mut p, "WHEN") {
        predicate = sp_parse_expr(mut p, mut plan.ep)
        if p.param_count > 0 || expr_contains_agg(plan.ep, predicate) {
            sp_err(mut p, "unsupported trigger WHEN expression")
            return
        }
    }
    if !sp_eat_kw(mut p, "BEGIN") { sp_err(mut p, "expected BEGIN for trigger body"); return }
    var steps = Vec[SqlPlanSlot].new()
    while p.err == "" && !sp_at_kw(p, "END") {
        if !sp_at_kw(p, "SELECT") && !sp_at_kw(p, "INSERT") && !sp_at_kw(p, "UPDATE") &&
           !sp_at_kw(p, "DELETE") && !sp_at_kw(p, "REPLACE") {
            sp_err(mut p, "unsupported trigger statement")
            return
        }
        let start = p.toks.starts[p.pos]
        while sp_k(p) != ST_SEMI && sp_k(p) != ST_EOF { p.pos += 1 }
        if sp_k(p) != ST_SEMI { sp_err(mut p, "expected ';' after trigger statement"); return }
        let sql = str.slice(p.toks.src, start, p.toks.starts[p.pos])
        let step = sp_parse_scoped(sql, false, true, p.edit, start)
        if !step.valid { sp_err(mut p, "invalid trigger statement: " + step.err); return }
        if step.param_count > 0 || step.ret_exprs.len() != 0 ||
           (step.kind == SK_INSERT && step.val_row_lens.len() == 1 && step.val_row_lens[0] == 0) {
            sp_err(mut p, "trigger statements cannot use parameters, RETURNING or DEFAULT VALUES")
            return
        }
        steps.push(SqlPlanSlot { plan: step })
        p.pos += 1
    }
    if steps.len() == 0 || !sp_eat_kw(mut p, "END") { sp_err(mut p, "expected a nonempty trigger body ending in END"); return }
    let end = p.toks.starts[p.pos - 1] + p.toks.lens[p.pos - 1]
    plan.sql = "CREATE TRIGGER " + str.slice(p.toks.src, name_start, end)
    plan.trigger = SqlTrigger {
        name: name, name_lower: str.to_lower(name), table: table, table_lower: plan.table_name,
        sql: plan.sql, timing: timing, event: event, update_of: columns,
        when_expr: predicate, ep: (__mem.ptr_of(plan.ep) as ExprPool), query_count: p.query_count, steps: steps,
    }
}

fn sp_parse_stmt_internal(sql: str, internal: bool) -> SqlPlan {
    sp_parse_scoped(sql, internal, false, 0 as SqlRename, 0)
}

fn sp_parse_scoped(sql: str, internal: bool, trigger_scope: bool, edit: SqlRename, edit_offset: i64) -> SqlPlan {
    var plan = sql_plan_empty(sql)
    if edit != 0 {
        plan.ep.refs = SqlNameRefs { edit: (__mem.ptr_of(edit) as SqlRename), output_alias: Vec.new(), exposes_column: false, source_offsets: Vec.new(), explicit_alias: Vec.zeroed(1) }
    }
    let toks = sql_lex(sql)
    var p = SqlParser {
        trigger_scope: trigger_scope, edit: (__mem.ptr_of(edit) as SqlRename), edit_offset: edit_offset,
        query_count: 0, query_depth: 0, toks: toks, pos: 0, err: "", next_param: 1, param_count: 0, param_names: StrMap.new(),
    }
    while sp_eat(mut p, ST_SEMI) {}
    if sp_k(p) == ST_EOF {
        plan.valid = true
        plan.kind = SK_EMPTY
        return plan
    }
    if sp_eat_kw(mut p, "EXPLAIN") {
        let _ = sp_eat_kw(mut p, "QUERY")
        let _ = sp_eat_kw(mut p, "PLAN")
        plan.is_explain = true
    }

    let common = sp_with(mut p)
    if sp_at_kw(p, "SELECT") || sp_at_kw(p, "VALUES") {
        plan = sp_select_query(mut p, take plan)
    } else if sp_eat_kw(mut p, "INSERT") || sp_eat_kw(mut p, "REPLACE") {
        if str_eq_ci(p.toks.strs.get(p.pos - 1), "REPLACE") { plan.conflict_mode = CONF_REPLACE }
        plan.kind = SK_INSERT
        if sp_eat_kw(mut p, "OR") {
            if sp_eat_kw(mut p, "REPLACE") { plan.conflict_mode = CONF_REPLACE }
            else if sp_eat_kw(mut p, "IGNORE") { plan.conflict_mode = CONF_IGNORE }
            else if !sp_eat_kw(mut p, "ABORT") { sp_err(mut p, "unsupported INSERT conflict policy") }
        }
        if !sp_eat_kw(mut p, "INTO") { sp_err(mut p, "expected INTO") }
        plan.table_name = str.to_lower(sp_schema_table(mut p))
        if sp_eat(mut p, ST_LPAREN) {
            while true {
                plan.target_cols.push(str.to_lower(sp_schema_column(mut p, plan.table_name)))
                if !sp_eat(mut p, ST_COMMA) { break }
            }
            if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected closing parenthesis in column list") }
        }
        if sp_eat_kw(mut p, "VALUES") {
            while true {
                if !sp_eat(mut p, ST_LPAREN) { sp_err(mut p, "expected `(` in VALUES"); break }
                let rstart = plan.val_exprs.len()
                var rlen: i64 = 0
                if sp_k(p) != ST_RPAREN {
                    while true {
                        plan.val_exprs.push(sp_parse_expr(mut p, mut plan.ep))
                        rlen += 1
                        if !sp_eat(mut p, ST_COMMA) { break }
                    }
                }
                if rlen == 0 || !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected a complete VALUES row"); break }
                plan.val_row_starts.push(rstart)
                plan.val_row_lens.push(rlen)
                if !sp_eat(mut p, ST_COMMA) { break }
            }
        } else if sp_eat_kw(mut p, "DEFAULT") {
            if !sp_eat_kw(mut p, "VALUES") { sp_err(mut p, "expected DEFAULT VALUES") }
            plan.val_row_starts.push(0)
            plan.val_row_lens.push(0)
        } else if sp_starts_query(p) {
            plan.insert_query = sp_nested_query(mut p)
        } else { sp_err(mut p, "expected VALUES or SELECT") }
        plan.upsert_queries_start = plan.ep.queries.len()
        // Preserve the independent INSERT OR policy for unmatched conflicts.
        while sp_eat_kw(mut p, "ON") {
            if !sp_eat_kw(mut p, "CONFLICT") { sp_err(mut p, "expected CONFLICT"); break }
            var target = StrVec.new()
            var target_exprs = Vec.new()
            var target_coll = Vec.new()
            var target_where: i64 = -1
            if sp_eat(mut p, ST_LPAREN) {
                while p.err == "" {
                    let raw_e = sp_parse_expr(mut p, mut plan.ep)
                    var inner = raw_e
                    var tc = 0
                    while inner >= 0 && plan.ep.kind[inner] == EX_COLLATE {
                        if tc == 0 { tc = plan.ep.b[inner] }
                        inner = plan.ep.a[inner]
                    }
                    if inner >= 0 && plan.ep.kind[inner] == EX_COL && plan.ep.s2.get(inner) == "" {
                        let cname = plan.ep.s.get(inner)
                        if p.edit != 0 && plan.table_name == p.edit.table && p.edit.column != "" && cname == p.edit.column {
                            sql_mark_name(mut p.edit, plan.ep.c[inner] - 1)
                        }
                        target.push(cname)
                        target_exprs.push(-1)
                    } else {
                        target.push("")
                        target_exprs.push(inner)
                    }
                    target_coll.push(tc)
                    let _ = sp_eat_kw(mut p, "ASC") || sp_eat_kw(mut p, "DESC")
                    if !sp_eat(mut p, ST_COMMA) { break }
                }
                if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected conflict key columns"); break }
                if sp_eat_kw(mut p, "WHERE") {
                    target_where = sp_parse_expr(mut p, mut plan.ep)
                }
            }
            if !sp_eat_kw(mut p, "DO") { sp_err(mut p, "expected DO"); break }
            let start = plan.upsert_set_cols.len()
            var predicate = -1
            if !sp_eat_kw(mut p, "NOTHING") {
                if !sp_eat_kw(mut p, "UPDATE") || !sp_eat_kw(mut p, "SET") {
                    sp_err(mut p, "expected NOTHING or UPDATE SET")
                    break
                }
                while p.err == "" {
                    let cname = str.to_lower(sp_schema_column(mut p, plan.table_name))
                    if !sp_eat(mut p, ST_EQ) { sp_err(mut p, "expected assignment"); break }
                    let cexpr = sp_parse_expr(mut p, mut plan.ep)
                    plan.upsert_set_cols.push(cname)
                    plan.upsert_set_exprs.push(cexpr)
                    if !sp_eat(mut p, ST_COMMA) { break }
                }
                if sp_eat_kw(mut p, "WHERE") { predicate = sp_parse_expr(mut p, mut plan.ep) }
            }
            let untargeted = target.len() == 0
            plan.upserts.push(SqlUpsert {
                target: target, target_exprs: target_exprs, target_coll: target_coll, target_where: target_where,
                start: start, count: plan.upsert_set_cols.len() - start, predicate: predicate,
            })
            if untargeted { break }
        }
        plan.upsert_queries_end = plan.ep.queries.len()
        if sp_eat_kw(mut p, "RETURNING") {
            while true {
                let est = p.toks.starts[p.pos]
                let e = sp_parse_expr(mut p, mut plan.ep)
                let een = p.toks.starts[p.pos]
                var def_name = str.trim(str.slice(sql, est, een))
                if plan.ep.kind[e] == EX_COL { def_name = plan.ep.s.get(e) }
                let alias = sp_parse_alias_opt(mut p, def_name)
                if plan.ep.kind[e] == EX_STAR && plan.ep.s.get(e) != "" {
                    sp_err(mut p, "RETURNING does not allow table-qualified wildcards")
                }
                if expr_contains_agg(plan.ep, e) { sp_err(mut p, "aggregate functions are not allowed in RETURNING") }
                plan.ret_exprs.push(e); plan.ret_aliases.push(alias)
                if !sp_eat(mut p, ST_COMMA) { break }
            }
        }
    } else if sp_eat_kw(mut p, "UPDATE") {
        plan.kind = SK_UPDATE
        if sp_eat_kw(mut p, "OR") {
            if sp_eat_kw(mut p, "IGNORE") { plan.conflict_mode = CONF_IGNORE }
            else if sp_eat_kw(mut p, "REPLACE") { plan.conflict_mode = CONF_REPLACE }
            else if !sp_eat_kw(mut p, "ABORT") { sp_err(mut p, "unsupported UPDATE conflict policy") }
        }
        plan.table_name = str.to_lower(sp_schema_table(mut p))
        let alias_pos = p.pos
        plan.table_alias = str.to_lower(sp_parse_alias_opt(mut p, plan.table_name))
        if edit != 0 && p.pos != alias_pos { plan.ep.refs.explicit_alias[0] = 1 }
        if !sp_eat_kw(mut p, "SET") { sp_err(mut p, "expected SET") }
        while true {
            let cname = str.to_lower(sp_schema_column(mut p, plan.table_name))
            if !sp_eat(mut p, ST_EQ) { sp_err(mut p, "expected assignment") }
            let cexpr = sp_parse_expr(mut p, mut plan.ep)
            plan.set_cols.push(cname); plan.set_exprs.push(cexpr)
            if !sp_eat(mut p, ST_COMMA) { break }
        }
        if sp_eat_kw(mut p, "FROM") {
            let ftable = sp_select_source(mut p, mut plan, 1)
            let falias_pos = p.pos
            let falias = str.to_lower(sp_parse_alias_opt(mut p, ftable))
            if edit != 0 { plan.ep.refs.explicit_alias.push(if p.pos != falias_pos { 1 } else { 0 }) }
            plan.join_tables.push(ftable)
            plan.join_aliases.push(falias)
            plan.join_types.push(JOIN_CROSS)
            plan.join_ons.push(-1)
            plan.join_clauses.push(SqlJoinClause { natural: false, names: StrVec.new(), on_begin: 0, on_end: 0 })
            while p.err == "" && sp_join_clause(mut p, mut plan) {}
        }
        if sp_eat_kw(mut p, "WHERE") {
            plan.where_expr = sp_parse_expr(mut p, mut plan.ep)
        }
        if sp_eat_kw(mut p, "RETURNING") {
            while true {
                let est = p.toks.starts[p.pos]
                let e = sp_parse_expr(mut p, mut plan.ep)
                let een = p.toks.starts[p.pos]
                var def_name = str.trim(str.slice(sql, est, een))
                if plan.ep.kind[e] == EX_COL { def_name = plan.ep.s.get(e) }
                let alias = sp_parse_alias_opt(mut p, def_name)
                if plan.ep.kind[e] == EX_STAR && plan.ep.s.get(e) != "" {
                    sp_err(mut p, "RETURNING does not allow table-qualified wildcards")
                }
                if expr_contains_agg(plan.ep, e) { sp_err(mut p, "aggregate functions are not allowed in RETURNING") }
                plan.ret_exprs.push(e); plan.ret_aliases.push(alias)
                if !sp_eat(mut p, ST_COMMA) { break }
            }
        }
    } else if sp_eat_kw(mut p, "DELETE") {
        plan.kind = SK_DELETE
        if !sp_eat_kw(mut p, "FROM") { sp_err(mut p, "expected FROM") }
        plan.table_name = str.to_lower(sp_schema_table(mut p))
        let alias_pos = p.pos
        plan.table_alias = str.to_lower(sp_parse_alias_opt(mut p, plan.table_name))
        if edit != 0 && p.pos != alias_pos { plan.ep.refs.explicit_alias[0] = 1 }
        if sp_eat_kw(mut p, "WHERE") {
            plan.where_expr = sp_parse_expr(mut p, mut plan.ep)
        }
        if sp_eat_kw(mut p, "RETURNING") {
            while true {
                let est = p.toks.starts[p.pos]
                let e = sp_parse_expr(mut p, mut plan.ep)
                let een = p.toks.starts[p.pos]
                var def_name = str.trim(str.slice(sql, est, een))
                if plan.ep.kind[e] == EX_COL { def_name = plan.ep.s.get(e) }
                let alias = sp_parse_alias_opt(mut p, def_name)
                if plan.ep.kind[e] == EX_STAR && plan.ep.s.get(e) != "" {
                    sp_err(mut p, "RETURNING does not allow table-qualified wildcards")
                }
                if expr_contains_agg(plan.ep, e) { sp_err(mut p, "aggregate functions are not allowed in RETURNING") }
                plan.ret_exprs.push(e); plan.ret_aliases.push(alias)
                if !sp_eat(mut p, ST_COMMA) { break }
            }
        }
    } else if sp_eat_kw(mut p, "CREATE") {
        if sp_eat_kw(mut p, "TEMP") || sp_eat_kw(mut p, "TEMPORARY") { plan.ddl_temp = true }
        plan.is_unique = sp_eat_kw(mut p, "UNIQUE")
        if !plan.is_unique && sp_eat_kw(mut p, "TABLE") {
            plan.kind = SK_CREATE_TABLE
        } else if !plan.is_unique && sp_eat_kw(mut p, "TRIGGER") {
            plan.kind = SK_CREATE_TRIGGER
        } else if !plan.is_unique && sp_eat_kw(mut p, "VIEW") {
            plan.kind = SK_CREATE_VIEW
        } else if sp_eat_kw(mut p, "INDEX") {
            plan.kind = SK_CREATE_INDEX
        } else {
            sp_err(mut p, "unsupported CREATE statement")
        }
        if sp_eat_kw(mut p, "IF") {
            if !sp_eat_kw(mut p, "NOT") || !sp_eat_kw(mut p, "EXISTS") { sp_err(mut p, "expected IF NOT EXISTS") }
            plan.if_not_exists = true
        }
        let name_start = p.toks.starts[p.pos]
        plan.ddl_name = sp_s(p)
        if plan.kind == SK_CREATE_TRIGGER {
            sp_parse_trigger(mut p, mut plan)
        } else if plan.kind == SK_CREATE_VIEW {
            plan.table_name = str.to_lower(sp_expect_ident(mut p))
            if sp_eat(mut p, ST_LPAREN) {
                while p.err == "" {
                    plan.target_cols.push(sp_expect_ident(mut p))
                    if !sp_eat(mut p, ST_COMMA) { break }
                }
                if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected ')' after view columns") }
            }
            if !sp_eat_kw(mut p, "AS") || !sp_starts_query(p) { sp_err(mut p, "expected AS and a view query") }
            if p.err == "" { plan.view_query = sp_nested_query(mut p) }
            if p.param_count > 0 { sp_err(mut p, "parameters are not allowed in views") }
        } else if plan.kind == SK_CREATE_TABLE {
            plan.table_name = str.to_lower(sp_schema_table(mut p))
            if sp_eat(mut p, ST_LPAREN) {
                sp_parse_table(mut p, mut plan)
            } else if sp_eat_kw(mut p, "AS") && sp_at_kw(p, "SELECT") {
                let sst = p.toks.starts[p.pos]
                plan.select_src_sql = str.trim(str.slice(sql, sst, str.len(sql)))
                while sp_k(p) != ST_EOF { p.pos += 1 }
            } else { sp_err(mut p, "missing table definition") }
        } else if plan.kind == SK_CREATE_INDEX {
            plan.index_name = str.to_lower(sp_expect_ident(mut p))
            if !sp_eat_kw(mut p, "ON") { sp_err(mut p, "expected ON") }
            plan.table_name = str.to_lower(sp_schema_table(mut p))
            if !sp_eat(mut p, ST_LPAREN) { sp_err(mut p, "missing index column") }
            let expr_start = plan.ep.kind.len()
            while p.err == "" {
                let raw_e = sp_parse_expr(mut p, mut plan.ep)
                var inner = raw_e
                var icoll = 0
                while inner >= 0 && plan.ep.kind[inner] == EX_COLLATE {
                    if icoll == 0 { icoll = plan.ep.b[inner] }
                    inner = plan.ep.a[inner]
                }
                if inner >= 0 && plan.ep.kind[inner] == EX_COL && plan.ep.s2.get(inner) == "" {
                    plan.target_cols.push(plan.ep.s.get(inner))
                    plan.ddl_idx_exprs.push(-1)
                } else {
                    plan.target_cols.push("")
                    plan.ddl_idx_exprs.push(inner)
                }
                plan.ddl_coll.push(icoll)
                let desc = sp_eat_kw(mut p, "DESC")
                if !desc { let _ = sp_eat_kw(mut p, "ASC") }
                plan.ddl_desc.push(if desc { 1 } else { 0 })
                if !sp_eat(mut p, ST_COMMA) { break }
            }
            if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "expected ')' after index key list") }
            if str.len(p.err) == 0 && sp_eat_kw(mut p, "WHERE") {
                plan.where_expr = sp_parse_expr(mut p, mut plan.ep)
            }
            if str.len(p.err) == 0 {
                sp_validate_schema_expr(mut p, plan.ep, expr_start, "index")
                if p.edit != 0 && plan.table_name == p.edit.table {
                    for ei in expr_start..plan.ep.kind.len() {
                        if plan.ep.kind[ei] == EX_COL {
                            let cname = plan.ep.s.get(ei)
                            let owner = plan.ep.s2.get(ei)
                            if p.edit.column != "" && cname == p.edit.column && (owner == "" || owner == plan.table_name) {
                                sql_mark_name(mut p.edit, plan.ep.c[ei] - 1)
                            } else if p.edit.column == "" && owner == plan.table_name {
                                sql_mark_name(mut p.edit, plan.ep.d[ei] - 1)
                            }
                        }
                    }
                }
            }
        }
        if plan.kind != SK_CREATE_TRIGGER && str.len(p.err) == 0 && str.len(plan.select_src_sql) == 0 {
            // SQLite stores normalized CREATE prefixes without IF NOT EXISTS.
            let prefix = if plan.kind == SK_CREATE_VIEW { "CREATE VIEW " } else if plan.kind == SK_CREATE_TABLE { "CREATE TABLE " } else if plan.is_unique { "CREATE UNIQUE INDEX " } else { "CREATE INDEX " }
            plan.sql = prefix + str.slice(sql, name_start, p.toks.starts[p.pos - 1] + p.toks.lens[p.pos - 1])
        }
        if str.len(plan.table_name) == 0 || (str.starts_with(plan.table_name, "sqlite_") && !(internal && (sql == SEQUENCE_SQL || plan.table_name == "sqlite_stat1"))) ||
           str.starts_with(plan.index_name, "sqlite_") || (plan.kind == SK_CREATE_INDEX && str.len(plan.index_name) == 0) {
            sp_err(mut p, "empty or reserved schema object name")
        }
    } else if sp_eat_kw(mut p, "DROP") {
        if sp_eat_kw(mut p, "TRIGGER") {
            plan.kind = SK_DROP_TRIGGER
            if sp_eat_kw(mut p, "IF") {
                if !sp_eat_kw(mut p, "EXISTS") { sp_err(mut p, "expected IF EXISTS") }
                plan.if_exists = true
            }
            plan.ddl_name = str.to_lower(sp_expect_ident(mut p))
        } else if sp_eat_kw(mut p, "VIEW") {
            plan.kind = SK_DROP_VIEW
            if sp_eat_kw(mut p, "IF") {
                if !sp_eat_kw(mut p, "EXISTS") { sp_err(mut p, "expected IF EXISTS") }
                plan.if_exists = true
            }
            plan.table_name = str.to_lower(sp_expect_ident(mut p))
        } else if sp_eat_kw(mut p, "TABLE") {
            plan.kind = SK_DROP_TABLE
            if sp_eat_kw(mut p, "IF") { let _ = sp_eat_kw(mut p, "EXISTS"); plan.if_exists = true }
            plan.table_name = str.to_lower(sp_expect_ident(mut p))
        } else if sp_eat_kw(mut p, "INDEX") {
            plan.kind = SK_DROP_INDEX
            if sp_eat_kw(mut p, "IF") { let _ = sp_eat_kw(mut p, "EXISTS"); plan.if_exists = true }
            plan.index_name = str.to_lower(sp_expect_ident(mut p))
        } else {
            sp_err(mut p, "unsupported DROP statement")
        }
    } else if sp_eat_kw(mut p, "ALTER") {
        plan.kind = SK_ALTER_TABLE
        if !sp_eat_kw(mut p, "TABLE") { sp_err(mut p, "expected TABLE") }
        plan.table_name = str.to_lower(sp_expect_ident(mut p))
        if sp_eat_kw(mut p, "RENAME") {
            if !sp_eat_kw(mut p, "TO") {
                let _ = sp_eat_kw(mut p, "COLUMN")
                plan.rename_column = str.to_lower(sp_expect_ident(mut p))
                if plan.rename_column == "" || !sp_eat_kw(mut p, "TO") { sp_err(mut p, "expected column name and TO") }
            }
            plan.rename_to = sp_expect_ident(mut p)
            if plan.rename_to == "" { sp_err(mut p, "expected a nonempty new name") }
        } else if sp_eat_kw(mut p, "ADD") {
            let _ = sp_eat_kw(mut p, "COLUMN")
            let start = p.toks.starts[p.pos]
            sp_parse_column(mut p, mut plan)
            if str.len(p.err) == 0 {
                if (plan.ddl_col_flags[0] & (CF_UNIQUE | CF_PK)) != 0 { sp_err(mut p, "cannot add a key column") }
                plan.aux_name = str.slice(sql, start, p.toks.starts[p.pos - 1] + p.toks.lens[p.pos - 1])
            }
        } else if sp_eat_kw(mut p, "DROP") {
            let _ = sp_eat_kw(mut p, "COLUMN")
            plan.rename_column = str.to_lower(sp_expect_ident(mut p))
            if plan.rename_column == "" { sp_err(mut p, "expected column name after DROP COLUMN") }
            plan.aux_name = "drop_col"
        } else { sp_err(mut p, "expected ADD COLUMN, DROP COLUMN or RENAME") }
    } else if sp_eat_kw(mut p, "BEGIN") {
        plan.kind = SK_BEGIN
        if sp_eat_kw(mut p, "IMMEDIATE") || sp_eat_kw(mut p, "EXCLUSIVE") { plan.aux_name = "immediate" }
        else { let _ = sp_eat_kw(mut p, "DEFERRED") }
        let _ = sp_eat_kw(mut p, "TRANSACTION")
    } else if sp_eat_kw(mut p, "COMMIT") || sp_eat_kw(mut p, "END") {
        plan.kind = SK_COMMIT
        let _ = sp_eat_kw(mut p, "TRANSACTION")
    } else if sp_eat_kw(mut p, "ROLLBACK") {
        plan.kind = SK_ROLLBACK
        let _ = sp_eat_kw(mut p, "TRANSACTION")
        if sp_eat_kw(mut p, "TO") {
            let _ = sp_eat_kw(mut p, "SAVEPOINT")
            plan.aux_name = str.to_lower(sp_expect_ident(mut p))
        }
    } else if sp_eat_kw(mut p, "SAVEPOINT") {
        plan.kind = SK_SAVEPOINT
        plan.aux_name = str.to_lower(sp_expect_ident(mut p))
    } else if sp_eat_kw(mut p, "RELEASE") {
        plan.kind = SK_RELEASE
        let _ = sp_eat_kw(mut p, "SAVEPOINT")
        plan.aux_name = str.to_lower(sp_expect_ident(mut p))
    } else if sp_eat_kw(mut p, "VACUUM") {
        plan.kind = SK_VACUUM
        if sp_at_kw(p, "MAIN") { p.pos += 1 }
        if sp_eat_kw(mut p, "INTO") {
            plan.pragma_arg_expr = sp_parse_expr(mut p, mut plan.ep)
        }
    } else if sp_eat_kw(mut p, "REINDEX") {
        plan.kind = SK_REINDEX
        if sp_k(p) == ST_IDENT {
            let first = str.to_lower(sp_expect_ident(mut p))
            if first == "main" && sp_eat(mut p, ST_DOT) { plan.aux_name = str.to_lower(sp_expect_ident(mut p)) }
            else { plan.aux_name = first }
        }
    } else if sp_eat_kw(mut p, "ANALYZE") {
        plan.kind = SK_ANALYZE
        if sp_k(p) == ST_IDENT {
            let first = str.to_lower(sp_expect_ident(mut p))
            if first == "main" && sp_eat(mut p, ST_DOT) { plan.aux_name = str.to_lower(sp_expect_ident(mut p)) }
            else { plan.aux_name = first }
        }
    } else if sp_eat_kw(mut p, "PRAGMA") {
        plan.kind = SK_PRAGMA
        plan.pragma_name = str.to_lower(sp_expect_ident(mut p))
        if plan.pragma_name == "main" && sp_eat(mut p, ST_DOT) {
            plan.pragma_name = str.to_lower(sp_expect_ident(mut p))
        }
        if sp_eat(mut p, ST_EQ) {
            if sp_k(p) == ST_IDENT {
                plan.aux_name = sp_s(p); p.pos += 1
            } else {
                plan.pragma_arg_expr = sp_parse_expr(mut p, mut plan.ep)
            }
        } else if sp_eat(mut p, ST_LPAREN) {
            if sp_k(p) == ST_IDENT || sp_k(p) == ST_STR {
                plan.aux_name = sp_s(p); p.pos += 1
            } else {
                plan.pragma_arg_expr = sp_parse_expr(mut p, mut plan.ep)
            }
            if !sp_eat(mut p, ST_RPAREN) { sp_err(mut p, "missing closing parenthesis in PRAGMA") }
        }
    } else {
        sp_err(mut p, str.concat("unsupported SQL statement: `", str.concat(sp_s(p), "`")))
    }

    if common != 0 && plan.kind != SK_SELECT && plan.kind != SK_INSERT && plan.kind != SK_DELETE && plan.kind != SK_UPDATE {
        sp_err(mut p, "WITH requires SELECT, INSERT, UPDATE or DELETE")
    }
    plan.common = common
    plan.query_count = p.query_count
    while sp_eat(mut p, ST_SEMI) {}
    if sp_k(p) != ST_EOF { sp_err(mut p, "unsupported trailing clause") }
    plan.param_count = p.param_count
    plan.param_names = p.param_names
    plan.err = p.err
    plan.valid = str.len(p.err) == 0
    plan
}

// The lexer removes quoted semicolons and comments. In a trigger only END
// immediately following a statement terminator closes the body, so END in
// CASE expressions and quoted identifiers cannot split the outer batch.
fn sql_split_statements(sql: str) -> StrVec {
    var out = StrVec.with_capacity(4)
    if !str.contains(sql, ";") {
        let single = str.trim(sql)
        if single != "" { out.push(single) }
        return out
    }
    let toks = sql_lex(sql)
    var start: i64 = 0
    var first: i64 = 0
    var body = false
    var i: i64 = 0
    while i < toks.kinds.len() {
        let kind = toks.kinds[i]
        if i == first + 1 && toks.kinds[first] == ST_IDENT && kind == ST_IDENT &&
           toks.ints[first] == 0 && toks.ints[i] == 0 && str_eq_ci(toks.strs.get(first), "CREATE") &&
           str_eq_ci(toks.strs.get(i), "TRIGGER") { body = true }
        if body && i > first && toks.kinds[i - 1] == ST_SEMI && kind == ST_IDENT &&
           toks.ints[i] == 0 && str_eq_ci(toks.strs.get(i), "END") { body = false }
        if (kind == ST_SEMI && !body) || kind == ST_EOF {
            let part = str.trim(str.slice(sql, start, toks.starts[i]))
            if part != "" { out.push(part) }
            start = toks.starts[i] + 1
            first = i + 1
        }
        i += 1
    }
    out
}

// ===========================================================================
// 5. PAX 512-Row Columnar Storage Engine (`Sqlite`)
// ===========================================================================

struct SqlPlanSlot {
    pub plan: SqlPlan,
}

// A compiled CHECK program and its reusable candidate row. The final slot
// stores the implicit rowid when no declared column aliases it.
struct SqlCheckRow {
    tags: Vec[i64],
    vals: Vec[i64],
}

struct SqlChecks {
    roots: Vec[i64],
    labels: StrVec,
    gen_cols: Vec[i64],
    gen_roots: Vec[i64],
    ctx: EvalCtx,
}

// Each non-sequential table has its own map. A key retains all 64 bits
// of the signed rowid, independent of how many tables share a connection.
struct SqlRowIndex {
    entries: HashMap,
}

/// In-memory database with optional SQLite file storage.
pub struct Sqlite {
    pub path: str,
    pub is_memory: bool,
    pub readonly: bool,
    pub snapshot: bool,
    pub auto_flush: bool,
    pub dirty: bool,
    pub file_image: Bytes,
    pages: PageMap, // the parts of file_image that are in memory
    schema_cookie: i64,
    loaded_pages: i64,
    free_pages: i64,
    file_roots: Vec[i64],
    index_roots: Vec[i64],
    wal_mark: Bytes,
    patch_dirty: Bytes,
    patch_old: Bytes,
    patch_hdr: Bytes,
    patch_wal: Bytes,
    patch_pgs: Vec[i64],
    writer_fd: i64,
    pub file_exists: bool,
    pub page_size: i64,
    encoding: i64,
    auto_vacuum: i64,
    pending_size: i64,
    pending_vacuum: i64,
    pub valid: bool,
    pub closed: bool,
    pub last_err: str,
    pub last_code: i64,
    pub last_changes: i64,
    pub total_changes: i64,
    pub last_rowid: i64,
    pub schema_gen: i64,
    pub user_version: i64,
    pub application_id: i64,
    pub foreign_keys: bool,
    defer_foreign_keys: bool,
    fk_pending: i64,
    fks: Vec[SqlForeignKey],
    tbl_fk_start: Vec[i64],
    tbl_fk_count: Vec[i64],
    fk_heads: Vec[i64],
    fk_actions: Vec[SqlFkAction],
    fk_generation: i64,
    fk_depth: i64,
    fk_cascaded: bool,
    pub journal_mode: str,
    pub synchronous: str,
    wal_threshold: i64,
    data_version: i64,
    pub busy_timeout_ms: i64,
    pub temp_store: i64,
    pub cache_size: i64,
    pub journal_size_limit: i64,

    // Table schema SoA
    triggers: Vec[SqlTrigger],
    trigger_dropped: Vec[i64],
    trigger_name_map: StrMap,
    trigger_stack: Vec[i64],
    trigger_row: SqlTriggerRow,
    trigger_raise: i64,
    recursive_triggers: bool,
    views: Vec[SqlPlanSlot],
    view_names: StrMap,
    view_hidden: Bytes,
    view_stack: Vec[i64],
    view_runs: Vec[SqlViewRun],
    pub tbl_name_map: StrMap,
    pub tbl_names: StrVec,
    pub tbl_sql: StrVec,
    pub tbl_dropped: Vec[i64],
    pub tbl_col_start: Vec[i64],
    pub tbl_col_count: Vec[i64],
    pub tbl_pk_col: Vec[i64],
    pub tbl_without_rowid: Vec[i64],
    pub tbl_is_temp: Vec[i64],
    tbl_checks: Vec[i64], // -1 for unconstrained tables, otherwise an index into checks
    checks: Vec[SqlChecks],
    pub tbl_next_rowid: Vec[i64],
    pub tbl_row_count: Vec[i64],
    pub tbl_total_slots: Vec[i64],
    pub tbl_has_deletes: Vec[i64],
    pub tbl_seq_pk: Vec[i64],
    pub tbl_first_blk: Vec[i64],
    pub tbl_last_blk: Vec[i64],
    pub tbl_blk_count: Vec[i64],
    pub tbl_blk_map: HashMap,     // (tid << 24) | blk_ord -> blk_id

    // Column schema SoA
    pub col_names: StrVec,
    pub col_names_lower: StrVec,
    pub col_types: StrVec,
    pub col_defaults: StrVec,
    pub col_aff: Vec[i64],
    pub col_flags: Vec[i64],
    pub col_def_tag: Vec[i64],
    pub col_def_val: Vec[i64],
    pub col_def_expr: Vec[i64],
    def_pools: Vec[SqlPlanSlot],

    // Secondary Index SoA
    pub idx_name_map: StrMap,
    pub idx_names: StrVec,
    pub idx_sql: StrVec,
    pub idx_dropped: Vec[i64],
    pub idx_tid: Vec[i64],
    idx_keys: Vec[SqlIndexKey],
    pub idx_col: Vec[i64],
    pub idx_unique: Vec[i64],
    key_scratch: SqlCheckRow,
    multi_heads: Vec[SqlRowIndex],
    pub idx_int_head: HashMap,    // ((iid+1) << 48) | hash(int) -> chain node + 1
    pub idx_str_head: StrMap,     // "iid\x01text" -> chain node + 1
    pub idx_chain_loc: Vec[i64],  // (blk_id << BLK_SHIFT) | slot
    pub idx_chain_next: Vec[i64], // next chain node or -1

    row_indexes: Vec[SqlRowIndex],

    // PAX 512-row Columnar Block Pool
    pub blk_tid: Vec[i64],
    pub blk_count: Vec[i64],
    pub blk_next: Vec[i64],
    pub blk_cell_base: Vec[i64],
    pub blk_row_base: Vec[i64],
    pub cell_vals: Vec[i64],
    pub cell_tags: Bytes,
    pub row_ids: Vec[i64],
    pub row_alive: Bytes,
    pub blob_arena: Bytes,
    pub big_blobs: Bytes,
    pub big_blob_off: Vec[i64],
    pub big_blob_len: Vec[i64],
    // Where the value is in the file: (table << 16) | column and rowid, or -1. Its
    // offset in big_blobs is -1 while it is only there.
    big_key: Vec[i64],
    big_rid: Vec[i64],
    big_loaded: Vec[i64],
    big_min: i64,
    flushing: bool,
    loading: bool,
    big_pinned: bool, // a read transaction needs the values it started with
    big_floor: i64,   // bytes that the last db_big_evict had to keep
    cold_failed: i64, // why a value could not be read, or 0
    load_busy: i64,
    cold_unread: Vec[i64], // the values with zeros in place of their text because of that

    // Transaction and savepoint undo log
    pub tx_depth: i64,
    pub tx_dirty: bool,
    pub sp_dirty: Vec[i64],
    pub sp_names: StrVec,
    pub sp_marks: Vec[i64],
    pub undo_op: Vec[i64],
    pub undo_a: Vec[i64],
    pub undo_b: Vec[i64],
    pub undo_c: Vec[i64],
    pub undo_d: Vec[i64],

    // Connection-level O(1) compiled prepared statement cache
    pub stmt_cache_map: StrMap,
    pub stmt_cache_plans: Vec[SqlPlanSlot],
}

fn db_new_empty(path: str, is_mem: bool, readonly: bool, auto_flush: bool) -> Sqlite {
    Sqlite {
        path: sql_sdup(path), is_memory: is_mem, readonly: readonly, snapshot: false, auto_flush: auto_flush,
        dirty: false, valid: true, closed: false, writer_fd: -1, file_image: Bytes.new(), pages: pages_new(!is_mem), file_roots: Vec.new(), index_roots: Vec.new(), wal_mark: Bytes.new(), patch_dirty: Bytes.new(), patch_old: Bytes.new(), patch_hdr: Bytes.new(), patch_wal: Bytes.new(), patch_pgs: Vec.new(), file_exists: false, page_size: 4096, encoding: 1, auto_vacuum: 0, pending_size: 0, pending_vacuum: -1,
        last_err: "", last_code: SQLITE_OK, last_changes: 0, total_changes: 0, last_rowid: 0,
        schema_cookie: 0, loaded_pages: 0, free_pages: 0,
        schema_gen: 1, user_version: 0, application_id: 0, foreign_keys: false,
        defer_foreign_keys: false, fk_pending: 0, fks: Vec[SqlForeignKey].new(),
        tbl_fk_start: Vec.with_capacity(16), tbl_fk_count: Vec.with_capacity(16),
        fk_heads: Vec.new(), fk_actions: Vec[SqlFkAction].new(), fk_generation: -1, fk_depth: 0, fk_cascaded: false,
        journal_mode: if is_mem { "memory" } else { "delete" }, synchronous: "full", wal_threshold: 1000, data_version: 1, busy_timeout_ms: 0,
        temp_store: 0, cache_size: -2000, journal_size_limit: -1,
        triggers: Vec[SqlTrigger].new(), trigger_dropped: Vec.new(), trigger_name_map: StrMap.new(),
        trigger_stack: Vec.new(), trigger_row: 0 as SqlTriggerRow, trigger_raise: 0, recursive_triggers: false,
        views: Vec[SqlPlanSlot].new(), view_names: StrMap.new(), view_hidden: Bytes.new(), view_stack: Vec.new(), view_runs: Vec[SqlViewRun].new(),
        tbl_name_map: StrMap.with_capacity(16), tbl_names: StrVec.with_capacity(16),
        tbl_sql: StrVec.with_capacity(16), tbl_dropped: Vec.with_capacity(16),
        tbl_col_start: Vec.with_capacity(16), tbl_col_count: Vec.with_capacity(16),
        tbl_pk_col: Vec.with_capacity(16), tbl_without_rowid: Vec.with_capacity(16), tbl_is_temp: Vec.with_capacity(16), tbl_next_rowid: Vec.with_capacity(16),
        tbl_checks: Vec.with_capacity(16), checks: Vec[SqlChecks].new(),
        tbl_row_count: Vec.with_capacity(16), tbl_total_slots: Vec.with_capacity(16),
        tbl_has_deletes: Vec.with_capacity(16), tbl_seq_pk: Vec.with_capacity(16),
        tbl_first_blk: Vec.with_capacity(16), tbl_last_blk: Vec.with_capacity(16),
        tbl_blk_count: Vec.with_capacity(16), tbl_blk_map: HashMap.with_capacity(64),
        col_names: StrVec.with_capacity(64), col_names_lower: StrVec.with_capacity(64),
        col_types: StrVec.with_capacity(64), col_defaults: StrVec.with_capacity(64),
        col_aff: Vec.with_capacity(64), col_flags: Vec.with_capacity(64),
        col_def_tag: Vec.with_capacity(64), col_def_val: Vec.with_capacity(64),
        col_def_expr: Vec.with_capacity(64), def_pools: Vec[SqlPlanSlot].new(),
        idx_name_map: StrMap.with_capacity(16), idx_names: StrVec.with_capacity(16),
        idx_sql: StrVec.with_capacity(16), idx_dropped: Vec.with_capacity(16),
        idx_tid: Vec.with_capacity(16), idx_keys: Vec[SqlIndexKey].new(), idx_col: Vec.with_capacity(16),
        idx_unique: Vec.with_capacity(16),
        key_scratch: SqlCheckRow { tags: Vec.new(), vals: Vec.new() },
        multi_heads: Vec[SqlRowIndex].new(), idx_int_head: HashMap.with_capacity(64), idx_str_head: StrMap.with_capacity(64),
        idx_chain_loc: Vec.with_capacity(64), idx_chain_next: Vec.with_capacity(64),
        row_indexes: Vec[SqlRowIndex].new(),
        blk_tid: Vec.with_capacity(16), blk_count: Vec.with_capacity(16),
        blk_next: Vec.with_capacity(16), blk_cell_base: Vec.with_capacity(16),
        blk_row_base: Vec.with_capacity(16),
        cell_vals: Vec.with_capacity(4 * BLK_SIZE), cell_tags: Bytes.with_capacity(4 * BLK_SIZE),
        row_ids: Vec.with_capacity(BLK_SIZE), row_alive: Bytes.with_capacity(BLK_SIZE),
        blob_arena: Bytes.with_capacity(16384),
        big_blobs: Bytes.new(), big_blob_off: Vec.new(), big_blob_len: Vec.new(),
        big_key: Vec.new(), big_rid: Vec.new(), big_loaded: Vec.new(), big_min: if is_mem { DB_LARGE_VALUE } else { DB_COLD_VALUE }, cold_failed: 0, load_busy: 0, cold_unread: Vec.new(), flushing: false, loading: false, big_pinned: false, big_floor: 0,
        tx_depth: 0, tx_dirty: false, sp_dirty: Vec.new(), sp_names: StrVec.new(), sp_marks: Vec.new(),
        undo_op: Vec.new(), undo_a: Vec.new(), undo_b: Vec.new(), undo_c: Vec.new(), undo_d: Vec.new(),
        stmt_cache_map: StrMap.with_capacity(32),
        stmt_cache_plans: Vec[SqlPlanSlot].with_capacity(32),
    }
}

fn db_get_or_parse_plan(mut db: Sqlite, sql: str) -> SqlPlan of(db) {
    let idx = db.stmt_cache_map.get_or(sql, -1)
    if hint.likely(idx >= 0 && idx < db.stmt_cache_plans.len()) {
        return db.stmt_cache_plans[idx].plan
    }
    var plan = sp_parse_stmt(sql)
    if plan.valid {
        plan_compile_fast_paths(db, mut plan)
        if db.stmt_cache_plans.len() < 512 {
            let nid = db.stmt_cache_plans.len()
            db.stmt_cache_plans.push(SqlPlanSlot { plan: (__mem.ptr_of(plan) as SqlPlan) })
            db.stmt_cache_map.insert(sql, nid)
        }
    }
    plan
}

@inline
fn db_set_err(mut db: Sqlite, code: i64, msg: str) {
    db.last_code = code
    db.last_err = msg
}

@inline
fn db_clear_err(mut db: Sqlite) {
    db.last_code = SQLITE_OK
    db.last_err = ""
}

fn db_too_big(mut db: Sqlite) {
    db_set_err(mut db, SQLITE_TOOBIG, "string or blob too big")
}

// ---- Large values on disk ------------------------------------------------------

fn db_big_track(mut db: Sqlite, idx: i64) {
    while db.big_key.len() <= idx { db.big_key.push(-1); db.big_rid.push(0) }
    db.big_key[idx] = -1
    db.big_loaded.push(idx)
}

// Where large value `idx` is in db.big_blobs, after loading it if necessary.
@inline
fn db_big_at(db: Sqlite, idx: i64) -> i64 {
    let off = db.big_blob_off[idx]
    if hint.likely(off >= 0) { return off }
    db_big_load(db, idx)
}

fn db_big_load(shared: Sqlite, idx: i64) -> i64 {
    var db = (__mem.ptr_of(shared) as Sqlite)
    let off = db.big_blobs.len()
    let n = db.big_blob_len[idx]
    let open = db.pages.fd >= 0
    let ok = db_big_read(mut db, idx)
    if !open { pages_end(mut db.pages) }
    if !ok {
        // Every statement and commit checks this, so the zeros never get out.
        if db.cold_failed == 0 { db.cold_failed = if db.pages.failed != 0 { db.pages.failed } else { SQLITE_CORRUPT } }
        let _ = pager_error(mut db, db.cold_failed)
        db.big_blobs.set_len(off)
        db.big_blobs.push_bytes(Bytes.zeroed(n))
        db.cold_unread.push(idx)
    }
    db.big_blob_off[idx] = off
    db.big_loaded.push(idx)
    off
}

// The next statement reads the values again that this one could not.
fn db_cold_retry(mut db: Sqlite) {
    db.cold_failed = 0
    if db.cold_unread.len() == 0 { return }
    for i in 0..db.cold_unread.len() {
        let idx = db.cold_unread[i]
        if idx < db.big_blob_off.len() { db.big_blob_off[idx] = -1 }
    }
    db.cold_unread.clear()
    var n = 0
    for i in 0..db.big_loaded.len() {
        let idx = db.big_loaded[i]
        if idx < db.big_blob_off.len() && db.big_blob_off[idx] >= 0 { db.big_loaded[n] = idx; n += 1 }
    }
    db.big_loaded.set_len(n)
}

// Load page `pg`, counted from 1, of the file image.
@inline
fn db_page(mut db: Sqlite, pg: i64) -> bool {
    if hint.likely(db.pages.size == 0) { return true }
    pg > 0 && page_need(db.path, db.busy_timeout_ms, mut db.pages, mut db.file_image, db.wal_mark, pg - 1) == 0
}

fn db_all_pages(mut db: Sqlite) -> bool {
    if db.pages.size == 0 { return true }
    let rc = pages_all(db.path, db.busy_timeout_ms, mut db.pages, mut db.file_image, db.wal_mark)
    if rc != 0 { return pager_error(mut db, rc) }
    true
}

// Append the value from the table B-tree to db.big_blobs.
fn db_big_read(mut db: Sqlite, idx: i64) -> bool {
    let key = db.big_key[idx]
    if key < 0 { return false }
    let tid = key >> 16
    let col = key & 0xffff
    let rid = db.big_rid[idx]
    let n = db.big_blob_len[idx]
    let ps = db.page_size
    let image = db.file_image
    if tid >= db.file_roots.len() { return false }
    var width = Vec.zeroed(1)
    var pg = db.file_roots[tid]
    for depth in 0..33 {
        let base = (pg - 1) * ps
        let end = base + ps
        if pg < 2 || end > image.len() || !db_page(mut db, pg) { return false }
        let leaf = image[base] == 13
        if !leaf && image[base] != 5 { return false }
        let ptrs = base + (if leaf { 8 } else { 12 })
        let count = image.read_u16_be(base + 3)
        if ptrs + count * 2 > end { return false }
        var lo = 0
        var hi = count
        while lo < hi {
            let mid = (lo + hi) >> 1
            var at = base + image.read_u16_be(ptrs + mid * 2)
            if at < ptrs + count * 2 || at + 4 >= end { return false }
            var total = 0
            if leaf {
                total = sqlite_read_varint(image, at, end, mut width)
                if width[0] == 0 { return false }
                at += width[0]
            } else { at += 4 }
            let found = sqlite_read_varint(image, at, end, mut width)
            if width[0] == 0 { return false }
            if leaf && found == rid { return db_big_copy(mut db, at + width[0], end, total, col, n) }
            if found < rid { lo = mid + 1 } else { hi = mid }
        }
        if leaf { return false }
        pg = image.read_u32_be(if lo == count { base + 8 } else { base + image.read_u16_be(ptrs + lo * 2) })
    }
    false
}

// Column `col` of the record with `total` bytes at `pos`, if it has `n` bytes.
fn db_big_copy(mut db: Sqlite, pos: i64, end: i64, total: i64, col: i64, n: i64) -> bool {
    let ps = db.page_size
    let image = db.file_image
    let local = sqlite_local_payload(ps, total, false)
    if total <= 0 || pos + local + (if local < total { 4 } else { 0 }) > end { return false }
    var width = Vec.zeroed(1)
    let head = sqlite_read_varint(image, pos, pos + local, mut width)
    if width[0] == 0 || head > local { return false }
    var at = pos + width[0]
    var from = head
    for c in 0..(col + 1) {
        if at >= pos + head { return false }
        let st = sqlite_read_varint(image, at, pos + head, mut width)
        if width[0] == 0 || st < 0 { return false }
        at += width[0]
        let size = if st <= 4 { st } else if st == 5 { 6 } else if st <= 7 { 8 } else if st < 12 { 0 } else { (st - 12) >> 1 }
        if c < col { from += size } else if st < 12 || size != n { return false }
    }
    if from + n > total { return false }
    var left = n
    db.big_blobs.reserve(n)
    if from < local {
        let take_n = if local - from < left { local - from } else { left }
        db.big_blobs.push_bytes_slice(image, pos + from, take_n)
        left -= take_n
    }
    var start = local // of this overflow page in the record
    var pg = if left > 0 { image.read_u32_be(pos + local) } else { 0 }
    while left > 0 {
        let base = (pg - 1) * ps
        if pg < 2 || base + ps > image.len() || !db_page(mut db, pg) { return false }
        let skip = if from + n - left > start { from + n - left - start } else { 0 }
        if skip < ps - 4 {
            let take_n = if ps - 4 - skip < left { ps - 4 - skip } else { left }
            db.big_blobs.push_bytes_slice(image, base + 4 + skip, take_n)
            left -= take_n
        }
        start += ps - 4
        pg = image.read_u32_be(base)
    }
    true
}

// Undo what was added to db.big_blobs since it had `bytes` bytes in `count` values.
// Values loaded since then may be older ones.
fn db_big_rewind(mut db: Sqlite, bytes: i64, count: i64) {
    while db.big_loaded.len() > 0 {
        let idx = db.big_loaded[db.big_loaded.len() - 1]
        if idx < count && db.big_blob_off[idx] < bytes { break }
        if idx < count { db.big_blob_off[idx] = -1 }
        let _ = db.big_loaded.pop()
    }
    db.big_blobs.set_len(bytes)
    db.big_blob_off.set_len(count)
    db.big_blob_len.set_len(count)
}

// Between two rows of a statement nothing refers to the bytes of a value.
@inline
fn db_big_relax(shared: Sqlite) {
    if hint.unlikely(shared.big_blobs.len() > DB_COLD_LIMIT + 2 * shared.big_floor) {
        var db = (__mem.ptr_of(shared) as Sqlite)
        db_big_evict(mut db)
        // Pages are safe to drop unless a commit edits them or a load reads on
        if !db.flushing && !db.loading { pages_drop(mut db.pages, db.file_image) }
    }
}

// Drop the values that can be read again.
fn db_big_evict(mut db: Sqlite) {
    if db.big_pinned { return }
    var kept = Bytes.new()
    var n = 0
    for i in 0..db.big_loaded.len() {
        let idx = db.big_loaded[i]
        if idx >= db.big_blob_off.len() || db.big_blob_off[idx] < 0 { continue }
        if db.big_key[idx] >= 0 { db.big_blob_off[idx] = -1; continue }
        let off = kept.len()
        kept.push_bytes_slice(db.big_blobs, db.big_blob_off[idx], db.big_blob_len[idx])
        db.big_blob_off[idx] = off
        db.big_loaded[n] = idx
        n += 1
    }
    db.big_loaded.set_len(n)
    db.big_floor = kept.len()
    let _old = sql_take_bytes(__mem.ptr_of(db.big_blobs) as Bytes)
    db.big_blobs = take kept
}

fn db_big_load_all(mut db: Sqlite) -> bool {
    if db.big_blob_off.len() == 0 { return true }
    // Only live rows: the file has no value for the others
    for bid in 0..db.blk_count.len() {
        let tid = db.blk_tid[bid]
        if tid < 0 || db.tbl_dropped[tid] != 0 { continue }
        for slot in 0..db.blk_count[bid] {
            if db.row_alive[db.blk_row_base[bid] + slot] == 0 { continue }
            for c in 0..db.tbl_col_count[tid] {
                let at = db.blk_cell_base[bid] + c * BLK_SIZE + slot
                let v = db.cell_vals[at]
                if (db.cell_tags[at] == SQLITE_TEXT || db.cell_tags[at] == SQLITE_BLOB) && slab_ref_is_big(v) {
                    let _ = db_big_at(db, v & SLAB_BIG_MASK)
                }
            }
        }
    }
    db.cold_failed == 0
}

// The large values of this table can be found again through the rowid.
fn db_cold_table(db: Sqlite, tid: i64) -> bool {
    tid >= 0 && !db.is_memory && db.encoding == 1 && db.tbl_without_rowid[tid] == 0 && db.tbl_is_temp[tid] == 0 &&
        db.tbl_col_count[tid] <= 48 && !db_has_generated(db, tid)
}

// The cell in column `c` of row `loc` is in the file now.
fn db_big_stored(mut db: Sqlite, tid: i64, loc: i64, c: i64) {
    let at = db.blk_cell_base[loc >> BLK_SHIFT] + c * BLK_SIZE + (loc & BLK_MASK)
    let t = db.cell_tags[at]
    let v = db.cell_vals[at]
    if (t != SQLITE_TEXT && t != SQLITE_BLOB) || !slab_ref_is_big(v) { return }
    let idx = v & SLAB_BIG_MASK
    db.big_key[idx] = (tid << 16) | c
    db.big_rid[idx] = db.row_ids[db.blk_row_base[loc >> BLK_SHIFT] + (loc & BLK_MASK)]
}

// After a commit, `all` when it wrote every row anew.
fn db_big_commit(mut db: Sqlite, all: bool) {
    if db.big_blob_off.len() == 0 { return }
    if all {
        for i in 0..db.big_key.len() { db.big_key[i] = -1 }
        for tid in 0..db.tbl_names.len() {
            if db.tbl_dropped[tid] != 0 || !db_cold_table(db, tid) { continue }
            var bid = db.tbl_first_blk[tid]
            while bid >= 0 {
                for slot in 0..db.blk_count[bid] {
                    if db.row_alive[db.blk_row_base[bid] + slot] == 0 { continue }
                    for c in 0..db.tbl_col_count[tid] { db_big_stored(mut db, tid, (bid << BLK_SHIFT) | slot, c) }
                }
                bid = db.blk_next[bid]
            }
        }
        return
    }
    for i in 0..db.undo_op.len() {
        let op = db.undo_op[i]
        if op != UNDO_INSERT && op != UNDO_UPDATE_CELL { continue }
        let loc = db.undo_b[i]
        let bid = loc >> BLK_SHIFT
        let tid = db.blk_tid[bid]
        if !db_cold_table(db, tid) { continue }
        if op == UNDO_INSERT {
            for c in 0..db.tbl_col_count[tid] { db_big_stored(mut db, tid, loc, c) }
        } else { db_big_stored(mut db, tid, loc, (db.undo_a[i] - db.blk_cell_base[bid]) / BLK_SIZE) }
    }
}

// Before a commit overwrites values in the file: another row may share one.
fn db_big_detach(mut db: Sqlite) -> bool {
    var old = 0 as Bytes
    for i in 0..db.undo_op.len() {
        if db.undo_op[i] != UNDO_UPDATE_CELL || (db.undo_d[i] != SQLITE_TEXT && db.undo_d[i] != SQLITE_BLOB) ||
           !slab_ref_is_big(db.undo_c[i]) { continue }
        let idx = db.undo_c[i] & SLAB_BIG_MASK
        if idx >= db.big_key.len() || db.big_key[idx] < 0 { continue }
        if old == 0 { old = Bytes.zeroed(db.big_key.len()) }
        old[idx] = 1
    }
    if old == 0 { return true }
    for c in 0..db.cell_vals.len() {
        let v = db.cell_vals[c]
        if !slab_ref_is_big(v) || (db.cell_tags[c] != SQLITE_TEXT && db.cell_tags[c] != SQLITE_BLOB) { continue }
        let idx = v & SLAB_BIG_MASK
        if idx >= old.len() || old[idx] == 0 { continue }
        let _ = db_big_at(db, idx)
        if db.cold_failed != 0 { return false }
        db.big_key[idx] = -1
        old[idx] = 0
    }
    db.cold_failed == 0
}

// Appends raw bytes or string into db.blob_arena and returns packed slab ref
@inline
fn db_intern_str(mut db: Sqlite, s: str) -> i64 {
    let n = str.len(s)
    if hint.unlikely(n > SQLITE_MAX_LENGTH) { db_too_big(mut db); return 0 }
    if n < db.big_min && db.blob_arena.len() <= SLAB_MAX_OFF {
        let off = db.blob_arena.len()
        if n > 0 { db.blob_arena.push_str(s) }
        return pack_slab_ref(off, n)
    }
    let idx = db.big_blob_off.len()
    db.big_blob_off.push(db.big_blobs.len())
    db.big_blob_len.push(n)
    db.big_blobs.push_str(s)
    db_big_track(mut db, idx)
    SLAB_BIG_BIT | idx
}

@inline
fn db_intern_bytes(mut db: Sqlite, b: Bytes, off: i64, len: i64) -> i64 {
    if hint.unlikely(len > SQLITE_MAX_LENGTH) { db_too_big(mut db); return 0 }
    if len < db.big_min && db.blob_arena.len() <= SLAB_MAX_OFF {
        let dst_off = db.blob_arena.len()
        if len > 0 { db.blob_arena.push_bytes_slice(b, off, len) }
        return pack_slab_ref(dst_off, len)
    }
    let idx = db.big_blob_off.len()
    db.big_blob_off.push(db.big_blobs.len())
    db.big_blob_len.push(len)
    db.big_blobs.push_bytes_slice(b, off, len)
    db_big_track(mut db, idx)
    SLAB_BIG_BIT | idx
}

@inline
fn db_read_slab_str(db: Sqlite, v: i64) -> str {
    if hint.unlikely(slab_ref_is_big(v)) {
        let idx = v & SLAB_BIG_MASK
        return db.big_blobs.slice_str(db_big_at(db, idx), db.big_blob_len[idx])
    }
    db.blob_arena.slice_str(slab_ref_off(v), slab_ref_len(v))
}

@inline
fn db_read_slab_bytes(db: Sqlite, v: i64) -> Bytes {
    if hint.unlikely(slab_ref_is_big(v)) {
        let idx = v & SLAB_BIG_MASK
        return db.big_blobs.slice_copy(db_big_at(db, idx), db.big_blob_len[idx])
    }
    db.blob_arena.slice_copy(slab_ref_off(v), slab_ref_len(v))
}

@inline
fn db_slab_len(db: Sqlite, v: i64) -> i64 {
    if hint.unlikely(slab_ref_is_big(v)) {
        return db.big_blob_len[v & SLAB_BIG_MASK]
    }
    slab_ref_len(v)
}

@inline
fn db_slab_eq_str(db: Sqlite, v: i64, s: str) -> bool {
    if hint.unlikely(slab_ref_is_big(v)) {
        let idx = v & SLAB_BIG_MASK
        return db.big_blobs.slice_eq_str(db_big_at(db, idx), db.big_blob_len[idx], s)
    }
    db.blob_arena.slice_eq_str(slab_ref_off(v), slab_ref_len(v), s)
}

// Compare binary slices directly, including embedded zeroes. Converting
// large-object references to strings would truncate BLOB comparison keys.
fn slab_compare(a: Bytes, oa: i64, la: i64, b: Bytes, ob: i64, lb: i64) -> i64 {
    let n = if la < lb { la } else { lb }
    var i = 0
    while i + 8 <= n {
        let x = a.read_u64_be(oa + i)
        let y = b.read_u64_be(ob + i)
        if x != y { return if bits.ult(x, y) { -1 } else { 1 } }
        i += 8
    }
    while i < n {
        let diff = a[oa + i] - b[ob + i]
        if diff != 0 { return diff }
        i += 1
    }
    la - lb
}

@inline
fn db_col_coll(db: Sqlite, tid: i64, col: i64) -> i64 {
    if col < 0 { return COLL_BINARY }
    let c = (db.col_flags[db.tbl_col_start[tid] + col] >> CF_COLL_SHIFT) & 3
    if c == 0 { COLL_BINARY } else { c }
}

@inline
fn sql_ascii_lower(c: i64) -> i64 {
    if c >= 65 && c <= 90 { c + 32 } else { c }
}

fn slab_compare_coll(a: Bytes, oa: i64, la: i64, b: Bytes, ob: i64, lb: i64, coll: i64) -> i64 {
    if coll <= COLL_BINARY { return slab_compare(a, oa, la, b, ob, lb) }
    if coll == COLL_RTRIM {
        var na = la
        while na > 0 && a[oa + na - 1] == 32 { na -= 1 }
        var nb = lb
        while nb > 0 && b[ob + nb - 1] == 32 { nb -= 1 }
        return slab_compare(a, oa, na, b, ob, nb)
    }
    let n = if la < lb { la } else { lb }
    var i = 0
    while i < n {
        let diff = sql_ascii_lower(a[oa + i]) - sql_ascii_lower(b[ob + i])
        if diff != 0 { return diff }
        i += 1
    }
    la - lb
}

fn sql_coll_norm_str(s: str, coll: i64) -> str {
    if coll <= COLL_BINARY { return sql_sdup(s) }
    let n = str.len(s)
    if coll == COLL_RTRIM {
        var end = n
        while end > 0 && str.byte_at(s, end - 1) == 32 { end -= 1 }
        return if end == n { sql_sdup(s) } else { str.slice(s, 0, end) }
    }
    if coll == COLL_NOCASE {
        var need = false
        for i in 0..n {
            let b = str.byte_at(s, i)
            if b >= 65 && b <= 90 { need = true; break }
        }
        if !need { return sql_sdup(s) }
        var sb = StringBuilder.with_capacity(n)
        for i in 0..n { sb.push_byte(sql_ascii_lower(str.byte_at(s, i))) }
        return sb.finish()
    }
    sql_sdup(s)
}

fn sql_coll_hash_slice(b: Bytes, off: i64, len: i64, coll: i64) -> i64 {
    if coll <= COLL_BINARY { return b.slice_hash(off, len) }
    if coll == COLL_RTRIM {
        var n = len
        while n > 0 && b[off + n - 1] == 32 { n -= 1 }
        return b.slice_hash(off, n)
    }
    if coll == COLL_NOCASE {
        var norm = Bytes.with_capacity(len)
        for i in 0..len { norm.push(sql_ascii_lower(b[off + i])) }
        return norm.slice_hash(0, len)
    }
    b.slice_hash(off, len)
}

@inline
fn db_slab_off(db: Sqlite, v: i64) -> i64 {
    if hint.unlikely(slab_ref_is_big(v)) { return db_big_at(db, v & SLAB_BIG_MASK) }
    slab_ref_off(v)
}

@inline
fn db_slab_cmp(db: Sqlite, va: i64, vb: i64) -> i64 {
    if va == vb { return 0 }
    let a = if slab_ref_is_big(va) { db.big_blobs } else { db.blob_arena }
    let b = if slab_ref_is_big(vb) { db.big_blobs } else { db.blob_arena }
    slab_compare(a, db_slab_off(db, va), db_slab_len(db, va),
                 b, db_slab_off(db, vb), db_slab_len(db, vb))
}

@inline
fn db_slab_cmp_coll(db: Sqlite, va: i64, vb: i64, coll: i64) -> i64 {
    if va == vb { return 0 }
    let a = if slab_ref_is_big(va) { db.big_blobs } else { db.blob_arena }
    let b = if slab_ref_is_big(vb) { db.big_blobs } else { db.blob_arena }
    slab_compare_coll(a, db_slab_off(db, va), db_slab_len(db, va),
                      b, db_slab_off(db, vb), db_slab_len(db, vb), coll)
}

@inline
fn db_find_table(db: Sqlite, name_lower: str) -> i64 {
    let tid = db.tbl_name_map.get_or(name_lower, -1)
    if tid >= 0 && db.tbl_dropped[tid] == 0 { return tid }
    -1
}

@inline
fn db_find_col(db: Sqlite, tid: i64, col_lower: str) -> i64 {
    let cs = db.tbl_col_start[tid]
    let cc = db.tbl_col_count[tid]
    var i: i64 = 0
    while i < cc {
        if str.eq(db.col_names_lower.get(cs + i), col_lower) { return i }
        i += 1
    }
    -1
}

// Allocate a new 512-row PAX columnar block for table `tid`
fn db_alloc_block(mut db: Sqlite, tid: i64) -> i64 {
    let bid = db.blk_tid.len()
    let nc = db.tbl_col_count[tid]
    let cell_base = db.cell_vals.len()
    let row_base = db.row_ids.len()
    let need_cells = nc * BLK_SIZE
    // db_insert_row_raw initializes every column before making the slot visible.
    db.cell_vals.reserve(need_cells)
    db.cell_vals.set_len(cell_base + need_cells)
    db.cell_tags.reserve(need_cells)
    let old_ct = db.cell_tags.len()
    db.cell_tags.set_len(old_ct + need_cells)
    // Grow row_ids & row_alive contiguously
    db.row_ids.reserve(BLK_SIZE)
    db.row_ids.set_len(row_base + BLK_SIZE)
    db.row_alive.reserve(BLK_SIZE)
    let old_ra = db.row_alive.len()
    db.row_alive.set_len(old_ra + BLK_SIZE)

    db.blk_tid.push(tid)
    db.blk_count.push(0)
    db.blk_next.push(-1)
    db.blk_cell_base.push(cell_base)
    db.blk_row_base.push(row_base)

    let ord = db.tbl_blk_count[tid]
    db.tbl_blk_count[tid] = ord + 1
    db.tbl_blk_map.insert((tid << 24) | ord, bid)
    let prev = db.tbl_last_blk[tid]
    if prev < 0 {
        db.tbl_first_blk[tid] = bid
    } else {
        db.blk_next[prev] = bid
    }
    db.tbl_last_blk[tid] = bid
    bid
}

// Primary Key O(1) lookup: returns `(blk_id << BLK_SHIFT) | slot`, or `-1` if not found!
@hot
@inline
fn db_pk_lookup(db: Sqlite, tid: i64, rid: i64) -> i64 {
    // 1. 2-instruction direct fast path for sequential 1..N primary keys with no deletes!
    if hint.likely(db.tbl_seq_pk[tid] != 0) {
        if rid >= 1 && rid <= db.tbl_total_slots[tid] {
            let zero_idx = rid - 1
            let ord = zero_idx >> BLK_SHIFT
            let slot = zero_idx & BLK_MASK
            let bid = if ord == 0 { db.tbl_first_blk[tid] } else { db.tbl_blk_map.get_or((tid << 24) | ord, -1) }
            if bid >= 0 { return (bid << BLK_SHIFT) | slot }
        }
        return -1
    }
    db.row_indexes[tid].entries.get_or(rid, -1)
}

@inline
fn db_pk_insert_entry(mut db: Sqlite, tid: i64, rid: i64, loc: i64) {
    var index = db.row_indexes[tid]
    index.entries.insert(rid, loc)
}

@inline
fn db_pk_remove_entry(mut db: Sqlite, tid: i64, rid: i64) {
    var index = db.row_indexes[tid]
    let _ = index.entries.remove(rid)
}

// Secondary index helpers (O(1) SwissTable hash chains)
@inline
fn db_idx_int_key(iid: i64, tag: i64, v: i64) -> i64 {
    // A REAL and an exactly equal INTEGER share a bucket. Keep full-width
    // integer keys to distinguish adjacent values above 2^53.
    var key = v
    if hint.unlikely(tag == SQLITE_REAL) {
        let f = math.f64_from_bits(v)
        if f >= -9223372036854775808.0 && f < 9223372036854775808.0 {
            let i = f as i64
            if (i as f64) == f { key = i }
        }
    }
    ((iid + 1) << 48) ^ hash.wyhash_u64(key, 0)
}

fn db_idx_str_key_for(iid: i64, tag: i64, s: str, coll: i64) -> str {
    let norm = if tag == SQLITE_TEXT && coll > COLL_BINARY { sql_coll_norm_str(s, coll) } else { s }
    var sb = StringBuilder.with_capacity(str.len(norm) + 12)
    sb.push_i64(iid)
    sb.push_byte(if tag == SQLITE_BLOB { 2 } else { 1 })
    sb.push_str(norm)
    sb.finish()
}

fn db_idx_str_key_val(db: Sqlite, iid: i64, tag: i64, val: i64) -> str {
    let coll = if db.idx_keys[iid].coll.len() > 0 { db.idx_keys[iid].coll[0] } else { COLL_BINARY }
    db_idx_str_key_for(iid, tag, db_read_slab_str(db, val), coll)
}

// Composite indexes keep the leading-column chain for prefix probes and
// a second chain keyed by the complete tuple. NULL never conflicts. Every
// hash candidate is checked against live storage, including after rollback.
fn db_key_contains(key: SqlIndexKey, col: i64) -> bool {
    for c in key.cols { if c == col { return true } }
    false
}

@inline
fn db_loc_base(db: Sqlite, loc: i64) -> i64 {
    db.blk_cell_base[loc >> BLK_SHIFT] + (loc & BLK_MASK)
}

// The row that an index expression reads: the stored one at `base`, or the given values when there is none yet
fn db_idx_make_check_row(db: Sqlite, tid: i64, base: i64, tags: Vec, vals: Vec) -> SqlCheckRow {
    let nc = if base < 0 { tags.len() } else { db.tbl_col_count[tid] }
    var rtags = Vec.with_capacity(nc)
    var rvals = Vec.with_capacity(nc)
    for c in 0..nc {
        let at = base + c * BLK_SIZE
        rtags.push(if base < 0 { tags[c] } else { db.cell_tags[at] })
        rvals.push(if base < 0 { vals[c] } else { db.cell_vals[at] })
    }
    SqlCheckRow { tags: rtags, vals: rvals }
}

fn db_idx_row_matches(db: Sqlite, key: SqlIndexKey, tid: i64, base: i64, tags: Vec, vals: Vec) -> bool {
    if key.where_expr < 0 { return true }
    var ctx = eval_ctx_new(db, key.ep, sql_params_new(0))
    defer { sql_drop_ctx_all(mut ctx) }
    ctx.check_row = db_idx_make_check_row(db, tid, base, tags, vals)
    ev_eval(mut ctx, key.where_expr)
    ctx.out_tag != SQLITE_NULL && ev_is_truthy(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
}

fn db_multi_hash(db: Sqlite, iid: i64, base: i64, tags: Vec, vals: Vec) -> i64 {
    let key = db.idx_keys[iid]
    let tid = db.idx_tid[iid]
    if key.where_expr >= 0 && !db_idx_row_matches(db, key, tid, base, tags, vals) { return 0 }
    var ctx = 0 as EvalCtx
    defer { sql_drop_ctx_all(mut ctx) }
    if key.has_expr {
        ctx = eval_ctx_no_params(db, key.ep)
        ctx.check_row = db_idx_make_check_row(db, tid, base, tags, vals)
    }
    var h = iid
    for k in 0..key.cols.len() {
        let col = key.cols[k]
        var t: i64 = SQLITE_NULL
        var v: i64 = 0
        var src: i64 = 0
        if col >= 0 {
            let at = base + col * BLK_SIZE
            t = if base < 0 { tags[col] } else { db.cell_tags[at] }
            v = if base < 0 { vals[col] } else { db.cell_vals[at] }
        } else {
            ctx.tmp_slab.clear()
            ev_eval(mut ctx, key.exprs[k])
            t = ctx.out_tag
            v = ctx.out_val
            src = ctx.out_src
        }
        if t == SQLITE_NULL { return 0 }
        if t == SQLITE_TEXT || t == SQLITE_BLOB {
            let slab = if src == 2 { ctx.tmp_slab } else if slab_ref_is_big(v) { db.big_blobs } else { db.blob_arena }
            let off = if src == 2 { slab_ref_off(v) } else { db_slab_off(db, v) }
            let blen = if src == 2 { value_len(ctx.tmp_slab, v) } else { db_slab_len(db, v) }
            let coll = if t == SQLITE_TEXT && k < key.coll.len() { key.coll[k] } else { COLL_BINARY }
            h = hash.wyhash_u64(sql_coll_hash_slice(slab, off, blen, coll) ^ t, h)
        } else { h = hash.wyhash_u64(sql_join_number(t, v), h) }
    }
    if h == 0 { 1 } else { h }
}

fn db_multi_equal(db: Sqlite, iid: i64, base: i64, tags: Vec, vals: Vec, loc: i64) -> bool {
    let bid = loc >> BLK_SHIFT
    let slot = loc & BLK_MASK
    let tid = db.idx_tid[iid]
    if db.blk_tid[bid] != tid || db.row_alive[db.blk_row_base[bid] + slot] == 0 { return false }
    let other = db.blk_cell_base[bid] + slot
    let key = db.idx_keys[iid]
    let none = 0 as Vec[i64]
    if key.where_expr >= 0 {
        if !db_idx_row_matches(db, key, tid, base, tags, vals) { return false }
        if !db_idx_row_matches(db, key, tid, other, none, none) { return false }
    }
    var ctx_a = 0 as EvalCtx
    var ctx_b = 0 as EvalCtx
    defer { sql_drop_ctx_all(mut ctx_a); sql_drop_ctx_all(mut ctx_b) }
    if key.has_expr {
        ctx_a = eval_ctx_no_params(db, key.ep)
        ctx_a.check_row = db_idx_make_check_row(db, tid, base, tags, vals)
        ctx_b = eval_ctx_no_params(db, key.ep)
        ctx_b.check_row = db_idx_make_check_row(db, tid, other, none, none)
    }
    for k in 0..key.cols.len() {
        let col = key.cols[k]
        let coll = if k < key.coll.len() { key.coll[k] } else { COLL_BINARY }
        if col >= 0 {
            let at = base + col * BLK_SIZE
            let ct = if base < 0 { tags[col] } else { db.cell_tags[at] }
            let cv = if base < 0 { vals[col] } else { db.cell_vals[at] }
            let idx = other + col * BLK_SIZE
            if sqlite_val_cmp_coll(db, ct, cv, db.cell_tags[idx], db.cell_vals[idx], coll) != 0 { return false }
        } else {
            ctx_a.tmp_slab.clear()
            ev_eval(mut ctx_a, key.exprs[k])
            let ta = ctx_a.out_tag; let va = ctx_a.out_val; let sa = ctx_a.out_src
            ctx_b.tmp_slab.clear()
            ev_eval(mut ctx_b, key.exprs[k])
            let tb = ctx_b.out_tag; let vb = ctx_b.out_val; let sb = ctx_b.out_src
            if db_eval_pair_cmp(db, ctx_a, ta, va, sa, ctx_b, tb, vb, sb, coll) != 0 { return false }
        }
    }
    true
}

fn db_eval_pair_cmp(db: Sqlite, ctx_a: EvalCtx, ta: i64, va: i64, sa: i64, ctx_b: EvalCtx, tb: i64, vb: i64, sb: i64, coll: i64) -> i64 {
    if sa == 0 && sb == 0 { return sqlite_val_cmp_coll(db, ta, va, tb, vb, coll) }
    if ta == SQLITE_NULL && tb == SQLITE_NULL { return 0 }
    if ta == SQLITE_NULL { return -1 }
    if tb == SQLITE_NULL { return 1 }
    let na = ta == SQLITE_INT || ta == SQLITE_REAL
    let nb = tb == SQLITE_INT || tb == SQLITE_REAL
    if na && nb { return sqlite_val_cmp_coll(db, ta, va, tb, vb, COLL_BINARY) }
    if na { return -1 }
    if nb { return 1 }
    if ta == SQLITE_TEXT && tb == SQLITE_BLOB { return -1 }
    if ta == SQLITE_BLOB && tb == SQLITE_TEXT { return 1 }
    let ba = if sa == 2 { ctx_a.tmp_slab } else if slab_ref_is_big(va) { db.big_blobs } else { db.blob_arena }
    let bb = if sb == 2 { ctx_b.tmp_slab } else if slab_ref_is_big(vb) { db.big_blobs } else { db.blob_arena }
    let oa = if sa == 2 { slab_ref_off(va) } else { db_slab_off(db, va) }
    let ob = if sb == 2 { slab_ref_off(vb) } else { db_slab_off(db, vb) }
    let la = if sa == 2 { value_len(ctx_a.tmp_slab, va) } else { db_slab_len(db, va) }
    let lb = if sb == 2 { value_len(ctx_b.tmp_slab, vb) } else { db_slab_len(db, vb) }
    let eff = if ta == SQLITE_TEXT { coll } else { COLL_BINARY }
    slab_compare_coll(ba, oa, la, bb, ob, lb, eff)
}

fn db_multi_probe(db: Sqlite, iid: i64, base: i64, tags: Vec, vals: Vec, skip: i64) -> i64 {
    let key = db_multi_hash(db, iid, base, tags, vals)
    if key == 0 { return -1 }
    var node = db.multi_heads[iid].entries.get_or(key, -1)
    while node >= 0 {
        let loc = db.idx_chain_loc[node]
        if loc != skip && db_multi_equal(db, iid, base, tags, vals, loc) { return loc }
        node = db.idx_chain_next[node]
    }
    -1
}

fn db_multi_insert(mut db: Sqlite, iid: i64, loc: i64, updating: bool) {
    let none = 0 as Vec[i64]
    let key = db_multi_hash(db, iid, db_loc_base(db, loc), none, none)
    if key == 0 { return }
    let prev = db.multi_heads[iid].entries.get_or(key, -1)
    if updating {
        var node = prev
        while node >= 0 {
            if db.idx_chain_loc[node] == loc { return }
            node = db.idx_chain_next[node]
        }
    }
    var heads = db.multi_heads[iid]
    heads.entries.insert(key, db.idx_chain_loc.len())
    db.idx_chain_loc.push(loc)
    db.idx_chain_next.push(prev)
}

fn db_unique_probe(db: Sqlite, iid: i64, tags: Vec, vals: Vec) -> i64 {
    if db.idx_keys[iid].cols.len() > 1 || sql_idx_is_special(db.idx_keys[iid]) {
        return db_multi_probe(db, iid, -1, tags, vals, -1)
    }
    let c = db.idx_col[iid]
    db_idx_check_unique_conflict(db, iid, c, tags[c], vals[c], -1)
}

// The probe never outlives one lookup. No trigger, action or other SQL
// evaluation runs while the connection scratch row is borrowed.
fn db_key_scratch(db: Sqlite, width: i64) -> SqlCheckRow of(db) {
    var row = db.key_scratch
    while row.tags.len() < width { row.tags.push(0); row.vals.push(0) }
    row
}

// Validate the final tuple, never a partially applied SET list.
fn db_multi_update_conflicts(db: Sqlite, tid: i64, loc: i64, cols: Vec, tags: Vec, vals: Vec,
                             mode: i64, mut replace: Vec) -> bool {
    var row = 0 as SqlCheckRow
    for iid in 0..db.idx_tid.len() {
        if db.idx_tid[iid] != tid || db.idx_dropped[iid] != 0 || db.idx_unique[iid] == 0 { continue }
        let key = db.idx_keys[iid]
        let special = sql_idx_is_special(key)
        if key.cols.len() < 2 && !special { continue }
        var changed = special
        if !changed {
            for c in cols { if db_key_contains(key,c) { changed = true; break } }
        }
        if !changed { continue }
        if row == 0 {
            let n = db.tbl_col_count[tid]
            row = db_key_scratch(db,n)
            let base = db_loc_base(db,loc)
            for c in 0..n {
                row.tags[c] = db.cell_tags[base + c * BLK_SIZE]
                row.vals[c] = db.cell_vals[base + c * BLK_SIZE]
            }
            for k in 0..cols.len() {
                row.tags[cols[k]] = tags[k]
                row.vals[cols[k]] = vals[k]
            }
        }
        let clash = db_multi_probe(db, iid, -1, row.tags, row.vals, loc)
        if clash >= 0 {
            if mode != CONF_REPLACE { return true }
            replace.push(clash)
        }
    }
    false
}

fn db_idx_insert_row(mut db: Sqlite, iid: i64, loc: i64, tag: i64, val: i64) {
    if tag == SQLITE_NULL { return }
    let node = db.idx_chain_loc.len()
    db.idx_chain_loc.push(loc)
    if tag == SQLITE_INT || tag == SQLITE_REAL {
        let k = db_idx_int_key(iid, tag, val)
        let prev = db.idx_int_head.get_or(k, 0) - 1
        db.idx_chain_next.push(prev)
        db.idx_int_head.insert(k, node + 1)
    } else {
        let k = db_idx_str_key_val(db, iid, tag, val)
        let prev = db.idx_str_head.get_or(k, 0) - 1
        db.idx_chain_next.push(prev)
        db.idx_str_head.insert(k, node + 1)
    }
}

// Index chains retain old keys and filter by the current cell. Reusing a
// key after a rollback must not add the same row to that chain twice.
fn db_idx_update_row(mut db: Sqlite, iid: i64, loc: i64, tag: i64, val: i64) {
    if tag == SQLITE_NULL { return }
    var node: i64 = -1
    if tag == SQLITE_INT || tag == SQLITE_REAL {
        node = db.idx_int_head.get_or(db_idx_int_key(iid, tag, val), 0) - 1
    } else {
        node = db.idx_str_head.get_or(db_idx_str_key_val(db, iid, tag, val), 0) - 1
    }
    while node >= 0 {
        if db.idx_chain_loc[node] == loc { return }
        node = db.idx_chain_next[node]
    }
    db_idx_insert_row(mut db, iid, loc, tag, val)
}

fn db_idx_check_unique_conflict(db: Sqlite, iid: i64, col: i64, tag: i64, val: i64, skip_loc: i64) -> i64 {
    if tag == SQLITE_NULL { return -1 }
    var node: i64 = -1
    if tag == SQLITE_INT || tag == SQLITE_REAL {
        node = db.idx_int_head.get_or(db_idx_int_key(iid, tag, val), 0) - 1
    } else {
        node = db.idx_str_head.get_or(db_idx_str_key_val(db, iid, tag, val), 0) - 1
    }
    let coll = if db.idx_keys[iid].coll.len() > 0 { db.idx_keys[iid].coll[0] } else { COLL_BINARY }
    while node >= 0 {
        let loc = db.idx_chain_loc[node]
        if loc != skip_loc {
            let bid = loc >> BLK_SHIFT
            let slot = loc & BLK_MASK
            if db.blk_tid[bid] == db.idx_tid[iid] && db.row_alive[db.blk_row_base[bid] + slot] != 0 {
                let cidx = db.blk_cell_base[bid] + col * BLK_SIZE + slot
                let ct = db.cell_tags[cidx]
                let cv = db.cell_vals[cidx]
                if sqlite_val_cmp_coll(db, ct, cv, tag, val, coll) == 0 { return loc }
            }
        }
        node = db.idx_chain_next[node]
    }
    -1
}

// Promote a table from seq_pk=1 to full pk_map when a non-sequential rowid or delete occurs
fn db_materialize_pk_map(mut db: Sqlite, tid: i64) {
    if db.tbl_seq_pk[tid] == 0 { return }
    db.row_indexes[tid] = SqlRowIndex { entries: HashMap.with_capacity(db.tbl_row_count[tid] + 8) }
    db.tbl_seq_pk[tid] = 0
    // Prepared ORDER BY primary-key scans can no longer assume physical order.
    db.schema_gen += 1
    var bid = db.tbl_first_blk[tid]
    while bid >= 0 {
        let cnt = db.blk_count[bid]
        let rbase = db.blk_row_base[bid]
        var s: i64 = 0
        while s < cnt {
            if db.row_alive[rbase + s] != 0 {
                db_pk_insert_entry(mut db, tid, db.row_ids[rbase + s], (bid << BLK_SHIFT) | s)
            }
            s += 1
        }
        bid = db.blk_next[bid]
    }
}

// Coerce cell value to column affinity (SQLite type affinity rules)
@inline
fn db_apply_affinity(mut db: Sqlite, aff: i64, tag: i64, val: i64, mut out_tag: Vec) -> i64 {
    if tag == SQLITE_NULL || aff == AFF_BLOB || aff == AFF_NONE {
        out_tag[0] = tag
        return val
    }
    if aff == AFF_INT {
        if tag == SQLITE_INT { out_tag[0] = SQLITE_INT; return val }
        if tag == SQLITE_REAL {
            let f = math.f64_from_bits(val)
            if f > -9223372036854775808.0 && f < 9223372036854775808.0 {
                let iv = f as i64
                if (iv as f64) == f { out_tag[0] = SQLITE_INT; return iv }
            }
            out_tag[0] = SQLITE_REAL; return val
        }
        out_tag[0] = tag; return val
    }
    if aff == AFF_REAL {
        if tag == SQLITE_REAL { out_tag[0] = SQLITE_REAL; return val }
        if tag == SQLITE_INT { out_tag[0] = SQLITE_REAL; return math.f64_to_bits(val as f64) }
        out_tag[0] = tag; return val
    }
    if aff == AFF_TEXT {
        if tag == SQLITE_TEXT || tag == SQLITE_BLOB { out_tag[0] = tag; return val }
        if tag == SQLITE_INT { out_tag[0] = SQLITE_TEXT; return db_intern_str(mut db, str.from_i64(val)) }
        if tag == SQLITE_REAL { out_tag[0] = SQLITE_TEXT; return db_intern_str(mut db, str.from_f64(math.f64_from_bits(val), -1)) }
    }
    out_tag[0] = tag
    val
}

// Numeric affinity applies only to a complete decimal literal. Accumulate
// integer digits negatively to preserve the full signed range, including MIN.
fn sql_numeric_text(text: str, len: i64, aff: i64, val: i64, mut out_tag: Vec) -> i64 {
    sql_parse_number(text, len, aff, val, 0, mut out_tag)
}

// Affinity requires a full numeric value. CAST accepts the longest numeric
// prefix, stopping before a decimal point or an exponent for INTEGER.
const CAST_INTEGER: i64 = 1
const CAST_NUMERIC: i64 = 2
const CAST_REAL: i64 = 3

fn sql_parse_number(text: str, len: i64, aff: i64, val: i64, mode: i64, mut out_tag: Vec) -> i64 {
    out_tag[0] = if mode == 0 { SQLITE_TEXT } else { aff }
    if str.len(text) != len { return val }
    let s = str.trim(text)
    let n = str.len(s)
    if n == 0 { return val }
    let neg = str.byte_at(s, 0) == 45
    var i: i64 = if neg || str.byte_at(s, 0) == 43 { 1 } else { 0 }
    let start = i
    var number: i64 = 0
    var overflow = false
    while i < n && is_digit(str.byte_at(s, i)) {
        let digit = str.byte_at(s, i) - 48
        if number < -922337203685477580 || (number == -922337203685477580 && digit > (if neg { 8 } else { 7 })) {
            overflow = true
        } else if !overflow { number = number * 10 - digit }
        i += 1
    }
    if mode == CAST_INTEGER {
        if overflow { return if neg { -9223372036854775807 - 1 } else { 9223372036854775807 } }
        return if neg { number } else { -number }
    }
    let int_end = i
    if i == n && i > start && aff == AFF_INT && !overflow {
        out_tag[0] = SQLITE_INT
        return if neg { number } else { -number }
    }
    var digits = i - start
    if i < n && str.byte_at(s, i) == 46 {
        i += 1
        while i < n && is_digit(str.byte_at(s, i)) { digits += 1; i += 1 }
    }
    if digits == 0 { return val }
    if i < n && (str.byte_at(s, i) == 101 || str.byte_at(s, i) == 69) {
        i += 1
        if i < n && (str.byte_at(s, i) == 43 || str.byte_at(s, i) == 45) { i += 1 }
        let exp_start = i
        while i < n && is_digit(str.byte_at(s, i)) { i += 1 }
        if i == exp_start { i = exp_start - 1; if str.byte_at(s,i) == 43 || str.byte_at(s,i) == 45 { i -= 1 } }
    }
    if i != n && mode == 0 { return val }
    if mode == CAST_NUMERIC && i == int_end && !overflow { return if neg { number } else { -number } }
    let bits = str.parse_f64_bits(if i == n { s } else { str.slice(s, 0, i) })
    if aff == AFF_REAL { out_tag[0] = SQLITE_REAL; return bits }
    let f = math.f64_from_bits(bits)
    if mode == CAST_NUMERIC && (f < -2251799813685248.0 || f >= 2251799813685248.0) {
        out_tag[0] = SQLITE_REAL
        return bits
    }
    if f > -9223372036854775808.0 && f < 9223372036854775808.0 && (f as i64) as f64 == f {
        out_tag[0] = SQLITE_INT
        return f as i64
    }
    out_tag[0] = SQLITE_REAL
    bits
}

fn sql_real_text(val: i64) -> str {
    let x = math.f64_from_bits(val)
    if x == 0.0 { return "0.0" }
    let text = str.from_f64(x, -1)
    if text.contains(".") || !math.is_finite(x) { return text }
    if text.contains("e") { return text.replace_all("e", ".0e") }
    return text + ".0"
}

fn db_coerce_declared(mut db: Sqlite, aff: i64, tag: i64, val: i64, mut out_tag: Vec) -> i64 {
    if tag == SQLITE_TEXT && (aff == AFF_INT || aff == AFF_REAL) {
        return sql_numeric_text(db_read_slab_str(db, val), db_slab_len(db, val), aff, val, mut out_tag)
    }
    if tag == SQLITE_REAL && aff == AFF_TEXT {
        let s = sql_real_text(val)
        out_tag[0] = SQLITE_TEXT
        return db_intern_str(mut db, s)
    }
    db_apply_affinity(mut db, aff, tag, val, mut out_tag)
}

// STRICT's four concrete affinities correspond to the four storage classes.
// ANY has AFF_NONE and deliberately preserves numeric-looking text.
@inline
fn db_strict_valid(aff: i64, tag: i64) -> bool {
    tag == SQLITE_NULL || aff == AFF_NONE || aff == tag
}

@inline
fn db_column_value(mut db: Sqlite, ci: i64, tag: i64, val: i64, mut out_tag: Vec) -> i64 {
    let aff = db.col_aff[ci]
    let flags = db.col_flags[ci]
    if hint.likely((flags & CF_STRICT) == 0 && tag != SQLITE_TEXT && !(tag == SQLITE_REAL && aff == AFF_TEXT)) {
        return db_apply_affinity(mut db, aff, tag, val, mut out_tag)
    }
    let v = db_coerce_declared(mut db, aff, tag, val, mut out_tag)
    if (flags & CF_STRICT) != 0 && !db_strict_valid(aff, out_tag[0]) {
        db_set_err(mut db, SQLITE_CONSTRAINT, "type mismatch for STRICT column " + db.col_names.get(ci))
    }
    v
}

fn db_compile_checks(mut db: Sqlite, plan: SqlPlan) -> i64 {
    if plan.ddl_checks.len() == 0 && plan.ddl_gen_order.len() == 0 { return -1 }
    let width = plan.ddl_col_names.len() + 1
    var ctx = eval_ctx_new(0 as Sqlite, plan.ep, sql_params_new(0))
    ctx.check_row = SqlCheckRow { tags: Vec.zeroed(width), vals: Vec.zeroed(width) }
    var gen_roots = Vec.with_capacity(plan.ddl_gen_order.len())
    for c in plan.ddl_gen_order { gen_roots.push(plan.ddl_gen_exprs[c]) }
    let id = db.checks.len()
    let checks = SqlChecks {
        roots: plan.ddl_checks, labels: plan.ddl_check_names,
        gen_cols: plan.ddl_gen_order, gen_roots: gen_roots, ctx: ctx,
    }
    // The plan is kept as long as the database
    db.checks.push(__mem.ptr_of(checks) as SqlChecks)
    id
}

@inline
fn db_has_generated(db: Sqlite, tid: i64) -> bool {
    let cid = db.tbl_checks[tid]
    cid >= 0 && db.checks[cid].gen_cols.len() > 0
}

// Compute generated columns in dependency order. When loading from disk
// (`virtual_only == true`), preserve STORED disk values and compute VIRTUAL only.
fn db_eval_generated(mut db: Sqlite, tid: i64, rid: i64, mut tags: Vec[i64], mut vals: Vec[i64], virtual_only: bool) -> bool {
    let cid = db.tbl_checks[tid]
    if cid < 0 { return true }
    let checks = db.checks[cid]
    let ng = checks.gen_cols.len()
    if ng == 0 { return true }
    let n = db.tbl_col_count[tid]
    let cs = db.tbl_col_start[tid]
    let pkc = db.tbl_pk_col[tid]
    var ctx = checks.ctx
    var row = ctx.check_row
    for i in 0..n { row.tags[i] = tags[i]; row.vals[i] = vals[i] }
    row.tags[n] = SQLITE_INT; row.vals[n] = rid
    if pkc >= 0 { row.tags[pkc] = SQLITE_INT; row.vals[pkc] = rid }
    ctx.db = (__mem.ptr_of(db) as Sqlite)
    var out_t = Vec.zeroed(1)
    var ok = true
    for gi in 0..ng {
        let col = checks.gen_cols[gi]
        if virtual_only && (db.col_flags[cs + col] & CF_VIRTUAL) == 0 { continue }
        ctx.tmp_slab.clear()
        ev_eval(mut ctx, checks.gen_roots[gi])
        if db.last_code != SQLITE_OK { ok = false; break }
        let mv = ev_materialize_for_db(mut db, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
        let av = db_column_value(mut db, cs + col, ctx.out_tag, mv, mut out_t)
        if db.last_code != SQLITE_OK { ok = false; break }
        row.tags[col] = out_t[0]
        row.vals[col] = av
        tags[col] = out_t[0]
        vals[col] = av
    }
    ctx.db = 0 as Sqlite
    ok
}

// Extend an explicit column update with recomputed generated columns.
fn db_expand_generated_update(
    mut db: Sqlite, tid: i64, loc: i64,
    in_cols: Vec[i64], in_tags: Vec[i64], in_vals: Vec[i64],
    mut out_cols: Vec[i64], mut out_tags: Vec[i64], mut out_vals: Vec[i64]
) -> bool {
    let n = db.tbl_col_count[tid]
    let pkc = db.tbl_pk_col[tid]
    let bid = loc >> BLK_SHIFT
    let slot = loc & BLK_MASK
    let base = db.blk_cell_base[bid] + slot
    var full_tags = Vec.zeroed(n)
    var full_vals = Vec.zeroed(n)
    for c in 0..n {
        full_tags[c] = db.cell_tags[base + c * BLK_SIZE]
        full_vals[c] = db.cell_vals[base + c * BLK_SIZE]
    }
    var rid = db.row_ids[db.blk_row_base[bid] + slot]
    for i in 0..in_cols.len() {
        let c = in_cols[i]
        full_tags[c] = in_tags[i]
        full_vals[c] = in_vals[i]
        out_cols.push(c)
        out_tags.push(in_tags[i])
        out_vals.push(in_vals[i])
        if c == pkc && in_tags[i] == SQLITE_INT { rid = in_vals[i] }
    }
    if !db_eval_generated(mut db, tid, rid, mut full_tags, mut full_vals, false) { return false }
    let checks = db.checks[db.tbl_checks[tid]]
    for gi in 0..checks.gen_cols.len() {
        let col = checks.gen_cols[gi]
        out_cols.push(col)
        out_tags.push(full_tags[col])
        out_vals.push(full_vals[col])
    }
    true
}

// Evaluate the proposed row before changing any PAX cells or index entries.
// NULL satisfies CHECK. Only a non-NULL numeric zero is a violation.
fn db_check_candidate(mut db: Sqlite, tid: i64, mode: i64) -> i64 {
    let checks = db.checks[db.tbl_checks[tid]]
    var ctx = checks.ctx
    ctx.db = (__mem.ptr_of(db) as Sqlite)
    var status: i64 = 0
    var i: i64 = 0
    while i < checks.roots.len() {
        ctx.tmp_slab.clear()
        ev_eval(mut ctx, checks.roots[i])
        if db.last_code != SQLITE_OK { status = -1; break }
        if ctx.out_tag != SQLITE_NULL && !ev_is_truthy(ctx, ctx.out_tag, ctx.out_val, ctx.out_src) {
            if mode == CONF_IGNORE { status = -2 }
            else {
                db_set_err(mut db, SQLITE_CONSTRAINT, "CHECK constraint failed: " + checks.labels.get(i))
                status = -1
            }
            break
        }
        i += 1
    }
    ctx.db = 0 as Sqlite
    status
}

fn db_check_insert(mut db: Sqlite, tid: i64, rid: i64, tags: Vec, vals: Vec, mode: i64) -> i64 {
    var row = db.checks[db.tbl_checks[tid]].ctx.check_row
    let n = db.tbl_col_count[tid]
    var i: i64 = 0
    while i < n {
        row.tags[i] = tags[i]
        row.vals[i] = vals[i]
        i += 1
    }
    let key = if db.tbl_pk_col[tid] >= 0 { db.tbl_pk_col[tid] } else { n }
    row.tags[key] = SQLITE_INT
    row.vals[key] = rid
    db_check_candidate(mut db, tid, mode)
}

// UPDATE starts with a complete old row. Overlay every SET expression
// before evaluating a constraint that may refer to several columns.
fn db_check_stored(db: Sqlite, tid: i64, loc: i64) -> SqlCheckRow of(db) {
    var row = db.checks[db.tbl_checks[tid]].ctx.check_row
    let n = db.tbl_col_count[tid]
    let bid = loc >> BLK_SHIFT
    let slot = loc & BLK_MASK
    let base = db.blk_cell_base[bid] + slot
    var i: i64 = 0
    while i < n {
        row.tags[i] = db.cell_tags[base + i * BLK_SIZE]
        row.vals[i] = db.cell_vals[base + i * BLK_SIZE]
        i += 1
    }
    row.tags[n] = SQLITE_INT
    row.vals[n] = db.row_ids[db.blk_row_base[bid] + slot]
    row
}

fn db_check_update(mut db: Sqlite, tid: i64, loc: i64, cols: Vec, tags: Vec, vals: Vec, mode: i64) -> i64 {
    var row = db_check_stored(db, tid, loc)
    var i: i64 = 0
    while i < cols.len() {
        row.tags[cols[i]] = tags[i]
        row.vals[cols[i]] = vals[i]
        i += 1
    }
    db_check_candidate(mut db, tid, mode)
}

// A target is either the INTEGER PRIMARY KEY alias (-2), a live unique
// index (>= 0), or unresolved (-1). Resolution is deliberately late so
// parent creation order, DROP/CREATE and index changes remain visible.
// Match a permutation of the declared index columns exactly once each.
fn db_key_matches_coll(db: Sqlite, tid: i64, key: SqlIndexKey, names: StrVec, target_coll: Vec[i64]) -> bool {
    if key.cols.len() != names.len() { return false }
    let cs = db.tbl_col_start[tid]
    let check_coll = target_coll != 0 && target_coll.len() == names.len()
    if names.len() == 1 {
        let col = key.cols[0]
        if !str_eq_ci(db.col_names.get(cs + col), names.get(0)) { return false }
        if check_coll {
            let want = if target_coll[0] > 0 { target_coll[0] } else { db_col_coll(db, tid, col) }
            let have = if key.coll.len() > 0 { key.coll[0] } else { COLL_BINARY }
            if want != have { return false }
        }
        return true
    }
    var used = Bytes.zeroed(names.len())
    for i in 0..names.len() {
        var found = false
        for j in 0..key.cols.len() {
            let col = key.cols[j]
            if used[j] == 0 && str_eq_ci(db.col_names.get(cs + col), names.get(i)) {
                if check_coll {
                    let want = if target_coll[i] > 0 { target_coll[i] } else { db_col_coll(db, tid, col) }
                    let have = if j < key.coll.len() { key.coll[j] } else { COLL_BINARY }
                    if want != have { continue }
                }
                used[j] = 1
                found = true
                break
            }
        }
        if !found { return false }
    }
    true
}

fn db_key_matches(db: Sqlite, tid: i64, key: SqlIndexKey, names: StrVec) -> bool {
    db_key_matches_coll(db, tid, key, names, 0 as Vec[i64])
}

fn db_fk_key_matches_col_coll(db: Sqlite, parent: i64, key: SqlIndexKey) -> bool {
    for k in 0..key.cols.len() {
        let have = if k < key.coll.len() { key.coll[k] } else { COLL_BINARY }
        if have != db_col_coll(db, parent, key.cols[k]) { return false }
    }
    true
}

fn db_fk_parent_col(db: Sqlite, parent: i64, fk: SqlForeignKey, target: i64, i: i64) -> i64 {
    if target == -2 { return db.tbl_pk_col[parent] }
    if fk.keys.len() == 0 { return db.idx_keys[target].cols[i] }
    db_find_col(db, parent, fk.keys_lower.get(i))
}

fn db_fk_partial(db: Sqlite, fk: SqlForeignKey, loc: i64) -> bool {
    let base = db_loc_base(db,loc)
    for c in fk.child_cols { if db.cell_tags[base + c * BLK_SIZE] == SQLITE_NULL { return true } }
    false
}

// Parent affinity applies independently to each child component, without
// changing the stored child values or retaining temporary text conversions.
fn db_fk_tuple_read(mut db: Sqlite, parent: i64, target: i64, fk: SqlForeignKey, loc: i64, mut row: SqlCheckRow) {
    let base = db_loc_base(db,loc)
    let cs = db.tbl_col_start[parent]
    var actual = Vec.zeroed(1)
    for i in 0..fk.child_cols.len() {
        let c = db_fk_parent_col(db,parent,fk,target,i)
        let at = base + fk.child_cols[i] * BLK_SIZE
        let aff = db.col_aff[cs+c]
        let tag = db.cell_tags[at]
        let val = db.cell_vals[at]
        if aff == AFF_TEXT && (tag == SQLITE_REAL || tag == SQLITE_INT) {
            row.vals[c] = db_coerce_declared(mut db, AFF_TEXT, tag, val, mut actual)
            row.tags[c] = actual[0]
        } else if tag == SQLITE_TEXT && (aff == AFF_INT || aff == AFF_REAL) {
            row.vals[c] = sql_numeric_text(db_read_slab_str(db,val),db_slab_len(db,val),AFF_INT,val,mut actual)
            row.tags[c] = actual[0]
        } else {
            row.vals[c] = val
            row.tags[c] = tag
        }
    }
}

fn db_fk_tuple_equal(db: Sqlite, target: i64, row: SqlCheckRow, old: SqlCheckRow) -> bool {
    let key = db.idx_keys[target]
    for k in 0..key.cols.len() {
        let c = key.cols[k]
        let coll = if k < key.coll.len() { key.coll[k] } else { COLL_BINARY }
        if sqlite_val_cmp_coll(db,row.tags[c],row.vals[c],old.tags[c],old.vals[c],coll) != 0 { return false }
    }
    true
}

fn db_fk_tuple_matches(mut db: Sqlite, parent: i64, target: i64, fk: SqlForeignKey, child_loc: i64, old: SqlCheckRow) -> bool {
    if target < 0 || db_fk_partial(db,fk,child_loc) { return false }
    let mark = db.blob_arena.len()
    let big = db.big_blobs.len()
    let count = db.big_blob_off.len()
    defer {
        db.blob_arena.set_len(mark)
        if count != db.big_blob_off.len() {
            db_big_rewind(mut db, big, count)
        }
    }
    var row = db_key_scratch(db,db.tbl_col_count[parent])
    db_fk_tuple_read(mut db,parent,target,fk,child_loc,mut row)
    if old != 0 { return db_fk_tuple_equal(db,target,row,old) }
    db_multi_probe(db,target,-1,row.tags,row.vals,-1) >= 0
}

fn db_fk_invalid(mut db: Sqlite, parent: i64, target: i64, fk: SqlForeignKey, loc: i64) -> bool {
    if fk.child_cols.len() > 1 {
        return !db_fk_partial(db,fk,loc) && !db_fk_tuple_matches(mut db,parent,target,fk,loc,0 as SqlCheckRow)
    }
    let c = db_loc_base(db,loc) + fk.child_col * BLK_SIZE
    db.cell_tags[c] != SQLITE_NULL && !db_fk_matches(mut db,parent,target,db.cell_tags[c],db.cell_vals[c],0 as SqlRemovedKeys)
}

fn db_fk_target(db: Sqlite, parent: i64, fk: SqlForeignKey) -> i64 {
    if parent < 0 { return -1 }
    if fk.child_cols.len() > 1 {
        for j in 0..db.idx_tid.len() {
            if db.idx_tid[j] != parent || db.idx_unique[j] == 0 || (db.idx_dropped[j] != 0 && db.tbl_dropped[parent] == 0) { continue }
            let key = db.idx_keys[j]
            if sql_idx_is_special(key) || key.cols.len() != fk.child_cols.len() || !db_fk_key_matches_col_coll(db, parent, key) { continue }
            if fk.keys.len() == 0 {
                if key.primary { return j }
            } else if db_key_matches(db,parent,key,fk.keys) { return j }
        }
        return -1
    }
    var col: i64 = -1
    if fk.keys_lower.len() > 0 { col = db_find_col(db, parent, fk.keys_lower.get(0)) }
    else {
        let cs = db.tbl_col_start[parent]
        var i: i64 = 0
        while i < db.tbl_col_count[parent] {
            if (db.col_flags[cs + i] & CF_PK) != 0 { if col >= 0 { return -1 }; col = i }
            i += 1
        }
    }
    if col < 0 { return -1 }
    if col == db.tbl_pk_col[parent] { return -2 }
    var ii: i64 = 0
    while ii < db.idx_tid.len() {
        if db.idx_tid[ii] == parent && db.idx_unique[ii] != 0 && db.idx_col[ii] == col && db.idx_keys[ii].cols.len() == 1 &&
           !sql_idx_is_special(db.idx_keys[ii]) &&
           db_fk_key_matches_col_coll(db, parent, db.idx_keys[ii]) &&
           (db.idx_dropped[ii] == 0 || db.tbl_dropped[parent] != 0) { return ii }
        ii += 1
    }
    -1
}

fn db_fk_mismatch(mut db: Sqlite, parent: i64, fk: SqlForeignKey) {
    if parent < 0 { db_set_err(mut db, SQLITE_ERROR, "no such table: " + fk.parent) }
    else { db_set_err(mut db, SQLITE_ERROR, "foreign key mismatch: parent key is not unique in " + fk.parent) }
}

// A statement can remove many parent keys. Sort them once, then examine
// the referencing table once, even for a multi-row DELETE or UPDATE.
struct SqlRemovedKeys {
    tags: Vec[i64],
    vals: Vec[i64],
    ord: Vec[i64],
}

fn db_fk_find(db: Sqlite, parent: i64, target: i64, tag: i64, val: i64, removed: SqlRemovedKeys) -> bool {
    if removed != 0 {
        let coll = if target < 0 || db.idx_keys[target].coll.len() == 0 { COLL_BINARY } else { db.idx_keys[target].coll[0] }
        var lo: i64 = 0
        var hi = removed.ord.len()
        while lo < hi {
            let mid = (lo + hi) >> 1
            let i = removed.ord[mid]
            let cmp = sqlite_val_cmp_coll(db, removed.tags[i], removed.vals[i], tag, val, coll)
            if cmp == 0 { return true }
            if cmp < 0 { lo = mid + 1 } else { hi = mid }
        }
        return false
    }
    if target == -2 { return tag == SQLITE_INT && db_pk_lookup(db, parent, val) >= 0 }
    let col = db.idx_col[target]
    db_idx_check_unique_conflict(db, target, col, tag, val, -1) >= 0
}

// SQLite applies the parent's affinity to the child key, without changing
// the child's own stored value. Never scan a parent table for an insert.
fn db_fk_matches(mut db: Sqlite, parent: i64, target: i64, tag: i64, val: i64, removed: SqlRemovedKeys) -> bool {
    if tag == SQLITE_NULL || target == -1 { return false }
    if target == -2 && tag == SQLITE_INT && removed == 0 { return db_pk_lookup(db, parent, val) >= 0 }
    let aff = if target == -2 { AFF_INT } else { db.col_aff[db.tbl_col_start[parent] + db.idx_col[target]] }
    if aff == AFF_TEXT && (tag == SQLITE_INT || tag == SQLITE_REAL) {
        // The formatted key is temporary. Release the slab range immediately
        // after probing so foreign_key_check never accumulates conversions.
        let mark = db.blob_arena.len()
        let big = db.big_blobs.len()
        let count = db.big_blob_off.len()
        var out = Vec.zeroed(1)
        let v = db_coerce_declared(mut db, AFF_TEXT, tag, val, mut out)
        let result = db_fk_find(db, parent, target, SQLITE_TEXT, v, removed)
        db.blob_arena.set_len(mark)
        if db.big_blob_off.len() != count {
            db_big_rewind(mut db, big, count)
        }
        return result
    }
    var t = tag
    var v = val
    if tag == SQLITE_TEXT && (aff == AFF_INT || aff == AFF_REAL) {
        var out = Vec.zeroed(1)
        v = sql_numeric_text(db_read_slab_str(db, val), db_slab_len(db, val), AFF_INT, val, mut out)
        t = out[0]
    }
    if t == SQLITE_REAL {
        let real = math.f64_from_bits(v)
        if real >= -9223372036854775808.0 && real < 9223372036854775808.0 && (real as i64) as f64 == real {
            t = SQLITE_INT
            v = real as i64
        }
    }
    db_fk_find(db, parent, target, t, v, removed)
}

fn db_fk_violation(mut db: Sqlite, child: i64, loc: i64, fi: i64) {
    if db.defer_foreign_keys || db.fks[fi].deferred {
        // Track the row, not its former key. A later write may repair it.
        // Pending entries rewind with the same statement and savepoint marks.
        db_log_undo(mut db, UNDO_FK_PENDING, child, loc, fi, 0)
        db.fk_pending += 1
    } else { db_set_err(mut db, SQLITE_CONSTRAINT, "FOREIGN KEY constraint failed") }
}

fn db_fk_commit(mut db: Sqlite) -> bool {
    var i = db.undo_op.len() - 1
    var pending = db.fk_pending
    while i >= 0 && pending > 0 {
        if db.undo_op[i] == UNDO_FK_PENDING {
            pending -= 1
            let child = db.undo_a[i]
            let loc = db.undo_b[i]
            let fk = db.fks[db.undo_c[i]]
            let bid = loc >> BLK_SHIFT
            let s = loc & BLK_MASK
            if db.tbl_dropped[child] == 0 && db.row_alive[db.blk_row_base[bid] + s] != 0 {
                let parent = db_find_table(db, fk.parent_lower)
                let target = db_fk_target(db, parent, fk)
                if db_fk_invalid(mut db,parent,target,fk,loc) {
                    db_set_err(mut db, SQLITE_CONSTRAINT, "FOREIGN KEY constraint failed")
                    return false
                }
            }
        }
        i -= 1
    }
    true
}

// Validate only inserted rows or cells whose referencing column changed.
// Checking the final statement state permits forward and self references.
fn db_fk_child_changes(mut db: Sqlite, child: i64, mark: i64, end: i64) {
    let limit = db.tbl_fk_start[child] + db.tbl_fk_count[child]
    var fi = db.tbl_fk_start[child]
    while fi < limit {
        let fk = db.fks[fi]
        let parent = db_find_table(db, fk.parent_lower)
        let target = db_fk_target(db, parent, fk)
        var i = mark
        while i < end {
            let op = db.undo_op[i]
            if op == UNDO_INSERT || op == UNDO_UPDATE_CELL {
                let loc = db.undo_b[i]
                let bid = loc >> BLK_SHIFT
                let s = loc & BLK_MASK
                if db.blk_tid[bid] == child && db.row_alive[db.blk_row_base[bid] + s] != 0 {
                    var affected = op == UNDO_INSERT
                    if !affected {
                        let base = db.blk_cell_base[bid] + s
                        for c in fk.child_cols { if db.undo_a[i] == base + c * BLK_SIZE { affected = true; break } }
                    }
                    if affected {
                        if target == -1 && !(db.fk_cascaded && parent < 0) { db_fk_mismatch(mut db, parent, fk); return }
                        if db_fk_invalid(mut db,parent,target,fk,loc) {
                            db_fk_violation(mut db, child, loc, fi)
                            if db.last_code != SQLITE_OK { return }
                        }
                    }
                }
            }
            i += 1
        }
        fi += 1
    }
}

fn db_fk_child_index(db: Sqlite, child: i64, col: i64) -> i64 {
    if col == db.tbl_pk_col[child] { return -2 }
    var ii: i64 = 0
    while ii < db.idx_tid.len() {
        if db.idx_dropped[ii] == 0 && db.idx_tid[ii] == child && db.idx_col[ii] == col && !sql_idx_is_special(db.idx_keys[ii]) { return ii }
        ii += 1
    }
    -1
}

// A child hash probe is complete only when parent affinity and collation
// cannot make a differently encoded key equal. INT64_MIN can also be stored as REAL.
fn db_fk_indexable(db: Sqlite, index: i64, ci: i64, parent_aff: i64, parent_coll: i64, tag: i64, val: i64) -> bool {
    if index == -2 { return tag == SQLITE_INT }
    if index < 0 { return false }
    if tag == SQLITE_INT { return val != -9223372036854775807 - 1 && db.col_aff[ci] == AFF_INT }
    if tag == SQLITE_TEXT {
        let key = db.idx_keys[index]
        let col = ci - db.tbl_col_start[db.idx_tid[index]]
        var icoll = COLL_BINARY
        for k in 0..key.cols.len() {
            if key.cols[k] == col {
                if k < key.coll.len() { icoll = key.coll[k] }
                break
            }
        }
        return db.col_aff[ci] == AFF_TEXT && parent_aff == AFF_TEXT && icoll == parent_coll
    }
    tag == SQLITE_BLOB
}

// Reconstruct the initial key of every changed parent from undo entries.
// Group by row first so a multi-column SET never exposes intermediate keys.
// Store only the indexed fields, and probe the removed set once per child.
fn db_fk_parent_tuples(mut db: Sqlite, parent: i64, child: i64, fi: i64, target: i64, mark: i64, end: i64, dropped: bool) {
    let fk = db.fks[fi]
    let key = db.idx_keys[target]
    let cols = key.cols
    let n = cols.len()
    var tags = Vec.new()
    var vals = Vec.new()
    var links = Vec.new()
    var heads = HashMap.new()
    var by_loc = HashMap.new()
    var i = end
    while i > mark {
        i -= 1
        let op = db.undo_op[i]
        if op != UNDO_DELETE && op != UNDO_UPDATE_CELL && op != UNDO_INSERT { continue }
        let loc = db.undo_b[i]
        if db.blk_tid[loc >> BLK_SHIFT] != parent { continue }
        let base = db_loc_base(db,loc)
        var entry = by_loc.get_or(loc,-1)
        if op == UNDO_INSERT {
            if entry >= 0 { tags[entry * n] = SQLITE_NULL }
            continue
        }
        let col = if op == UNDO_DELETE { -1 } else { (db.undo_a[i] - base) / BLK_SIZE }
        if col >= 0 && !db_key_contains(key,col) { continue }
        if entry < 0 {
            entry = links.len()
            by_loc.insert(loc,entry)
            links.push(-1)
            for c in cols {
                tags.push(db.cell_tags[base + c * BLK_SIZE])
                vals.push(db.cell_vals[base + c * BLK_SIZE])
            }
        }
        if op == UNDO_UPDATE_CELL {
            for k in 0..n {
                if cols[k] == col {
                    tags[entry*n+k] = db.undo_d[i]
                    vals[entry*n+k] = db.undo_c[i]
                }
            }
        }
    }
    if !dropped && links.len() == 0 { return }
    let width = db.tbl_col_count[parent]
    var row = SqlCheckRow { tags: Vec.zeroed(width), vals: Vec.zeroed(width) }
    for j in 0..links.len() {
        for k in 0..n {
            row.tags[cols[k]] = tags[j*n+k]
            row.vals[cols[k]] = vals[j*n+k]
        }
        let h = db_multi_hash(db,target,-1,row.tags,row.vals)
        if h == 0 || (!dropped && db_multi_probe(db,target,-1,row.tags,row.vals,-1) >= 0) { continue }
        links[j] = heads.get_or(h,-1)
        heads.insert(h,j)
    }
    if !dropped && heads.len() == 0 { return }
    var bid = db.tbl_first_blk[child]
    while bid >= 0 {
        let start = db.blk_row_base[bid]
        for slot in 0..db.blk_count[bid] {
            let loc = (bid << BLK_SHIFT) | slot
            if db.row_alive[start+slot] == 0 || db_fk_partial(db,fk,loc) { continue }
            let slab = db.blob_arena.len()
            let big = db.big_blobs.len()
            let big_count = db.big_blob_off.len()
            db_fk_tuple_read(mut db,parent,target,fk,loc,mut row)
            let h = db_multi_hash(db,target,-1,row.tags,row.vals)
            var j = heads.get_or(h,-1)
            // DROP retains the original blocks if there were no actions.
            var hit = dropped && db_multi_probe(db,target,-1,row.tags,row.vals,-1) >= 0
            while j >= 0 && !hit {
                hit = true
                for k in 0..n {
                    let c = cols[k]
                    let coll = if k < key.coll.len() { key.coll[k] } else { COLL_BINARY }
                    if sqlite_val_cmp_coll(db,row.tags[c],row.vals[c],tags[j*n+k],vals[j*n+k],coll) != 0 {
                        hit = false
                        break
                    }
                }
                j = links[j]
            }
            db.blob_arena.set_len(slab)
            if db.big_blob_off.len() != big_count {
                db_big_rewind(mut db, big, big_count)
            }
            if hit {
                db_fk_violation(mut db,child,loc,fi)
                if db.last_code != SQLITE_OK { return }
            }
        }
        bid = db.blk_next[bid]
    }
}

fn db_fk_parent_changes(mut db: Sqlite, parent: i64, child: i64, fi: i64, mark: i64, end: i64, dropped: bool) {
    let fk = db.fks[fi]
    let target = db_fk_target(db, parent, fk)
    if target == -1 {
        if !dropped { db_fk_mismatch(mut db, parent, fk) }
        return
    }
    if fk.child_cols.len() > 1 {
        db_fk_parent_tuples(mut db, parent, child, fi, target, mark, end, dropped)
        return
    }
    let col = if target == -2 { db.tbl_pk_col[parent] } else { db.idx_col[target] }
    var removed = 0 as SqlRemovedKeys
    if !dropped {
        var i = mark
        while i < end {
            let op = db.undo_op[i]
            if op == UNDO_DELETE || op == UNDO_UPDATE_CELL {
                let loc = db.undo_b[i]
                let bid = loc >> BLK_SHIFT
                let c = db.blk_cell_base[bid] + col * BLK_SIZE + (loc & BLK_MASK)
                if db.blk_tid[bid] == parent && (op == UNDO_DELETE || db.undo_a[i] == c) {
                    let tag = if op == UNDO_DELETE { db.cell_tags[c] } else { db.undo_d[i] }
                    let val = if op == UNDO_DELETE { db.cell_vals[c] } else { db.undo_c[i] }
                    // REPLACE or a later row may restore the same parent key.
                    if tag != SQLITE_NULL && !db_fk_find(db, parent, target, tag, val, 0 as SqlRemovedKeys) {
                        if removed == 0 { removed = SqlRemovedKeys { tags: Vec.new(), vals: Vec.new(), ord: Vec.new() } }
                        removed.ord.push(removed.tags.len())
                        removed.tags.push(tag)
                        removed.vals.push(val)
                    }
                }
            }
            i += 1
        }
        if removed == 0 { return }
        let index = db_fk_child_index(db, child, fk.child_col)
        let parent_coll = if target == -2 || db.idx_keys[target].coll.len() == 0 { COLL_BINARY } else { db.idx_keys[target].coll[0] }
        if index != -1 {
            let ci = db.tbl_col_start[child] + fk.child_col
            let parent_aff = db.col_aff[db.tbl_col_start[parent] + col]
            i = 0
            while i < removed.tags.len() {
                let tag = removed.tags[i]
                let val = removed.vals[i]
                if !db_fk_indexable(db, index, ci, parent_aff, parent_coll, tag, val) { break }
                let hit = if index == -2 { db_pk_lookup(db, child, val) }
                    else { db_idx_check_unique_conflict(db, index, fk.child_col, tag, val, -1) }
                if hit >= 0 {
                    // Deferred checks track every referencing row, including
                    // duplicate entries in a non-unique child index.
                    if db.defer_foreign_keys || fk.deferred { break }
                    db_fk_violation(mut db, child, hit, fi)
                    return
                }
                i += 1
            }
            if i == removed.tags.len() { return }
        }
        sqlite_sort_index_entries_coll(db, mut removed.ord, removed.tags, removed.vals, removed.vals, parent_coll)
    }
    // DROP keeps the old blocks and indexes for rollback, so the table
    // itself is the set of removed keys. Ignore pre-existing orphans.
    var bid = db.tbl_first_blk[child]
    while bid >= 0 {
        let rbase = db.blk_row_base[bid]
        let cbase = db.blk_cell_base[bid] + fk.child_col * BLK_SIZE
        var s: i64 = 0
        while s < db.blk_count[bid] {
            if db.row_alive[rbase + s] != 0 && db_fk_matches(mut db, parent, target, db.cell_tags[cbase + s], db.cell_vals[cbase + s], removed) {
                db_fk_violation(mut db, child, (bid << BLK_SHIFT) | s, fi)
                if db.last_code != SQLITE_OK { return }
            }
            s += 1
        }
        bid = db.blk_next[bid]
    }
}

// Compile only the active action links, in SQLite's reverse declaration
// order. A plain REFERENCES still uses the indexed statement-end validator.
fn db_fk_prepare_actions(mut db: Sqlite) {
    if db.fk_generation == db.schema_gen { return }
    db.fk_heads.clear()
    db.fk_actions.clear()
    var tid: i64 = 0
    while tid < db.tbl_names.len() { db.fk_heads.push(-1); tid += 1 }
    tid = 0
    while tid < db.tbl_names.len() {
        if db.tbl_dropped[tid] == 0 {
            var fi = db.tbl_fk_start[tid]
            let end = fi + db.tbl_fk_count[tid]
            while fi < end {
                let fk = db.fks[fi]
                if fk.on_update != FK_NO_ACTION || fk.on_delete != FK_NO_ACTION {
                    let parent = db_find_table(db, fk.parent_lower)
                    let target = db_fk_target(db, parent, fk)
                    if target != -1 {
                        let child_index = if fk.child_cols.len() > 1 { db_fk_tuple_index(db, tid, fk) }
                            else { db_fk_child_index(db, tid, fk.child_col) }
                        db.fk_actions.push(SqlFkAction {
                            child: tid, child_index: child_index, fk: (__mem.ptr_of(fk) as SqlForeignKey), target: target, next: db.fk_heads[parent],
                        })
                        db.fk_heads[parent] = db.fk_actions.len() - 1
                    }
                }
                fi += 1
            }
        }
        tid += 1
    }
    db.fk_generation = db.schema_gen
}

// Shared by SQL UPDATE, UPSERT and foreign key actions after validation.
// Log both the stored value and any change to the integer primary key map.
fn db_write_cell(mut db: Sqlite, tid: i64, loc: i64, col: i64, tag: i64, val: i64) {
    let bid = loc >> BLK_SHIFT
    let s = loc & BLK_MASK
    let c = db.blk_cell_base[bid] + col * BLK_SIZE + s
    db_log_undo(mut db, UNDO_UPDATE_CELL, c, loc, db.cell_vals[c], db.cell_tags[c])
    db.cell_tags[c] = tag
    db.cell_vals[c] = val
    if col == db.tbl_pk_col[tid] {
        let row = db.blk_row_base[bid] + s
        let old = db.row_ids[row]
        if val != old {
            if db.tbl_seq_pk[tid] != 0 { db_materialize_pk_map(mut db, tid) }
            db_pk_remove_entry(mut db, tid, old)
            db.row_ids[row] = val
            db_pk_insert_entry(mut db, tid, val, loc)
            db_log_undo(mut db, UNDO_UPDATE_RID, tid, loc, old, val)
            if val >= db.tbl_next_rowid[tid] {
                db_log_undo(mut db, UNDO_NEXT_ROWID, tid, db.tbl_next_rowid[tid], 0, 0)
                db.tbl_next_rowid[tid] = if val == 9223372036854775807 { val } else { val + 1 }
            }
        }
    }
    var ii: i64 = 0
    while ii < db.idx_tid.len() {
        if db.idx_dropped[ii] == 0 && db.idx_tid[ii] == tid {
            let key = db.idx_keys[ii]
            let special = sql_idx_is_special(key)
            if !special && db.idx_col[ii] == col { db_idx_update_row(mut db, ii, loc, tag, val) }
            if special || (key.cols.len() > 1 && db_key_contains(key, col)) {
                db_multi_insert(mut db, ii, loc, true)
            }
        }
        ii += 1
    }
    db.dirty = true
}

// Build one complete SET list in declaration order. An explicit REFERENCES
// list may permute the columns of the unique index used for the lookup.
fn db_fk_values(mut db: Sqlite, parent: i64, base: i64, edge: SqlFkAction, deleted: bool, action: i64) -> SqlCheckRow {
    if action == FK_RESTRICT || (deleted && action == FK_CASCADE) { return 0 as SqlCheckRow }
    let fk = edge.fk
    let n = fk.child_cols.len()
    var patch = SqlCheckRow { tags: Vec.zeroed(n), vals: Vec.zeroed(n) }
    let cs = db.tbl_col_start[edge.child]
    var out = Vec.zeroed(1)
    for i in 0..n {
        let ci = cs + fk.child_cols[i]
        var tag = SQLITE_NULL
        var val: i64 = 0
        if action == FK_SET_DEFAULT {
            tag = db.col_def_tag[ci]
            val = db.col_def_val[ci]
        } else if action == FK_CASCADE {
            let pc = db_fk_parent_col(db, parent, fk, edge.target, i)
            let at = base + pc * BLK_SIZE
            tag = db.cell_tags[at]
            val = db.cell_vals[at]
        }
        patch.vals[i] = db_coerce_declared(mut db, db.col_aff[ci], tag, val, mut out)
        patch.tags[i] = out[0]
    }
    patch
}

// One FK action updates a child row once. Run row triggers, validate
// constraints and propagate to descendants using the same complete tuple.
fn db_fk_set(mut db: Sqlite, child: i64, loc: i64, cols: Vec, patch: SqlCheckRow) {
    var eff_cols = cols
    var tags = patch.tags
    var vals = patch.vals
    let explicit_n = cols.len()
    if hint.unlikely(db_has_generated(db, child)) {
        eff_cols = Vec.with_capacity(cols.len() + 4)
        tags = Vec.with_capacity(cols.len() + 4)
        vals = Vec.with_capacity(cols.len() + 4)
        if !db_expand_generated_update(mut db, child, loc, cols, patch.tags, patch.vals, mut eff_cols, mut tags, mut vals) { return }
    }
    let cs = db.tbl_col_start[child]
    var fired = 0 as SqlTriggerRow
    if db.triggers.len() > 0 {
        fired = db_trigger_update_n(db, child, loc, eff_cols, tags, vals, explicit_n)
        if !db_trigger_fire(mut db, fired, TR_BEFORE) ||
           db.row_alive[db.blk_row_base[loc >> BLK_SHIFT] + (loc & BLK_MASK)] == 0 { return }
    }
    for i in 0..eff_cols.len() {
        let col = eff_cols[i]
        let ci = cs + col
        let flags = db.col_flags[ci]
        let t = tags[i]
        if ((flags & CF_STRICT) != 0 && !db_strict_valid(db.col_aff[ci], t)) ||
           ((flags & CF_NOT_NULL) != 0 && t == SQLITE_NULL) || ((flags & CF_ROWID) != 0 && t != SQLITE_INT) {
            db_set_err(mut db, SQLITE_CONSTRAINT, "foreign key action violates column constraint: " + db.col_names.get(ci))
            return
        }
        let clash = if col == db.tbl_pk_col[child] { db_pk_lookup(db, child, vals[i]) }
            else { db_check_col_unique_conflict(db, child, col, t, vals[i], loc) }
        if clash >= 0 && clash != loc {
            db_set_err(mut db, SQLITE_CONSTRAINT, "foreign key action violates UNIQUE constraint: " + db.col_names.get(ci))
            return
        }
    }
    if db.tbl_checks[child] >= 0 && db_check_update(mut db, child, loc, eff_cols, tags, vals, CONF_ABORT) != 0 { return }
    var unused = 0 as Vec[i64]
    if db_multi_update_conflicts(db, child, loc, eff_cols, tags, vals, CONF_ABORT, mut unused) {
        db_set_err(mut db, SQLITE_CONSTRAINT, "foreign key action violates composite UNIQUE constraint")
        return
    }
    let mark = db.undo_op.len()
    for i in 0..eff_cols.len() { db_write_cell(mut db, child, loc, eff_cols[i], tags[i], vals[i]) }
    db.total_changes += 1
    if db.fk_heads[child] >= 0 { db_fk_fire(mut db, child, loc, mark) }
    if fired != 0 && db.last_code == SQLITE_OK { let _ = db_trigger_fire(mut db, fired, TR_AFTER) }
}

fn db_fk_apply(mut db: Sqlite, edge: SqlFkAction, loc: i64, deleted: bool, action: i64, patch: SqlCheckRow) {
    if action == FK_RESTRICT {
        db_set_err(mut db, SQLITE_CONSTRAINT, "FOREIGN KEY constraint failed")
        return
    }
    if db.fk_depth >= 1000 {
        db_set_err(mut db, SQLITE_ERROR, "too many levels of foreign key recursion")
        return
    }
    db.fk_depth += 1
    db.fk_cascaded = true
    if deleted && action == FK_CASCADE {
        if db_trigger_delete(mut db, edge.child, loc, true) { db.total_changes += 1 }
    } else { db_fk_set(mut db, edge.child, loc, edge.fk.child_cols, patch) }
    db.fk_depth -= 1
}

fn db_fk_tuple_index(db: Sqlite, child: i64, fk: SqlForeignKey) -> i64 {
    // FOREIGN KEY(x,x) is legal. An index on (x,y) cannot answer that
    // probe even though it contains each named field.
    for i in 0..fk.child_cols.len() {
        for j in 0..i { if fk.child_cols[i] == fk.child_cols[j] { return -1 } }
    }
    for i in 0..db.idx_tid.len() {
        if db.idx_dropped[i] != 0 || db.idx_tid[i] != child { continue }
        let key = db.idx_keys[i]
        if sql_idx_is_special(key) || key.cols.len() != fk.child_cols.len() { continue }
        var matches = true
        for col in fk.child_cols {
            if !db_key_contains(key, col) { matches = false; break }
        }
        if matches { return i }
    }
    -1
}

// Recover the parent key as it was before this UPDATE. Unassigned columns
// retain their live values. A partial NULL key cannot identify any children.
fn db_fk_fire_tuple(mut db: Sqlite, parent: i64, base: i64, edge: SqlFkAction, action: i64, mark: i64, end: i64) {
    let fk = edge.fk
    let deleted = mark < 0
    if !deleted {
        var relevant = false
        for i in mark..end {
            if db.undo_op[i] == UNDO_UPDATE_CELL && db_key_contains(db.idx_keys[edge.target], (db.undo_a[i] - base) / BLK_SIZE) {
                relevant = true
                break
            }
        }
        if !relevant { return }
    }
    let width = db.tbl_col_count[parent]
    var old = SqlCheckRow { tags: Vec.zeroed(width), vals: Vec.zeroed(width) }
    let child = edge.child
    let index = edge.child_index
    var indexed = index >= 0
    var changed = deleted
    let cs = db.tbl_col_start[child]
    let ps = db.tbl_col_start[parent]
    var probe = 0 as SqlCheckRow
    if indexed {
        let n = db.tbl_col_count[child]
        probe = SqlCheckRow { tags: Vec.zeroed(n), vals: Vec.zeroed(n) }
    }
    for i in 0..fk.child_cols.len() {
        let pc = db_fk_parent_col(db, parent, fk, edge.target, i)
        let at = base + pc * BLK_SIZE
        old.tags[pc] = db.cell_tags[at]
        old.vals[pc] = db.cell_vals[at]
        if !deleted {
            var u = mark
            while u < end {
                if db.undo_op[u] == UNDO_UPDATE_CELL && db.undo_a[u] == at {
                    old.tags[pc] = db.undo_d[u]
                    old.vals[pc] = db.undo_c[u]
                    if sqlite_val_cmp_coll(db, old.tags[pc], old.vals[pc], db.cell_tags[at], db.cell_vals[at], db_col_coll(db, parent, pc)) != 0 {
                        changed = true
                    }
                    break
                }
                u += 1
            }
        }
        if old.tags[pc] == SQLITE_NULL { return }
        if indexed {
            let cc = fk.child_cols[i]
            indexed = db_fk_indexable(db, index, cs + cc, db.col_aff[ps + pc], db_col_coll(db, parent, pc), old.tags[pc], old.vals[pc])
            probe.tags[cc] = old.tags[pc]
            probe.vals[cc] = old.vals[pc]
        }
    }
    if !changed { return }

    // Snapshot matching locations before nested triggers mutate an index or
    // append to the same table. The tuple comparison filters stale hash links.
    var hits = Vec.new()
    if indexed {
        let hash_key = db_multi_hash(db, index, -1, probe.tags, probe.vals)
        var node = db.multi_heads[index].entries.get_or(hash_key, -1)
        while node >= 0 {
            let loc = db.idx_chain_loc[node]
            let bid = loc >> BLK_SHIFT
            if db.blk_tid[bid] == child && db.row_alive[db.blk_row_base[bid] + (loc & BLK_MASK)] != 0 &&
               db_fk_tuple_matches(mut db, parent, edge.target, fk, loc, old) { hits.push(loc) }
            node = db.idx_chain_next[node]
        }
    } else {
        var bid = db.tbl_first_blk[child]
        while bid >= 0 {
            let rbase = db.blk_row_base[bid]
            for slot in 0..db.blk_count[bid] {
                let loc = (bid << BLK_SHIFT) | slot
                if db.row_alive[rbase + slot] != 0 && db_fk_tuple_matches(mut db, parent, edge.target, fk, loc, old) {
                    hits.push(loc)
                }
            }
            bid = db.blk_next[bid]
        }
    }
    if hits.len() == 0 { return }
    if hits.len() > 1 { sqlite_sort_keys(db, sql_index_key(false), 0 as SqliteScalarKeys, mut hits) }
    let patch = db_fk_values(mut db, parent, base, edge, deleted, action)
    for loc in hits {
        if db.row_alive[db.blk_row_base[loc >> BLK_SHIFT] + (loc & BLK_MASK)] == 0 { continue }
        db_fk_apply(mut db, edge, loc, deleted, action, patch)
        if db.last_code != SQLITE_OK { return }
    }
}

// Run one row's actions after it has changed, before continuing the outer
// statement. A deleted row is already invisible and an unchanged key does
// not fire UPDATE actions, so self-references and cycles terminate naturally.
// mark = -1 means DELETE. For an UPDATE the log supplies the original key.
fn db_fk_fire(mut db: Sqlite, parent: i64, loc: i64, mark: i64) {
    let deleted = mark < 0
    let base = db.blk_cell_base[loc >> BLK_SHIFT] + (loc & BLK_MASK)
    let end = db.undo_op.len()
    var link = db.fk_heads[parent]
    while link >= 0 {
        // A trigger may rebuild the list
        let edge = sql_fk_action_copy(db.fk_actions[link])
        link = edge.next
        let fk = edge.fk
        let action = if deleted { fk.on_delete } else { fk.on_update }
        if action == FK_NO_ACTION || (action == FK_RESTRICT && db.defer_foreign_keys) { continue }
        if fk.child_cols.len() > 1 {
            db_fk_fire_tuple(mut db, parent, base, edge, action, mark, end)
            if db.last_code != SQLITE_OK { return }
            continue
        }
        let key = if edge.target == -2 { db.tbl_pk_col[parent] } else { db.idx_col[edge.target] }
        let c = base + key * BLK_SIZE
        let new_tag = db.cell_tags[c]
        let new_val = db.cell_vals[c]
        var old_tag = new_tag
        var old_val = new_val
        if !deleted {
            var i = mark
            while i < end {
                if db.undo_op[i] == UNDO_UPDATE_CELL && db.undo_a[i] == c {
                    old_tag = db.undo_d[i]
                    old_val = db.undo_c[i]
                    break
                }
                i += 1
            }
            if i == end || sqlite_val_cmp_coll(db, old_tag, old_val, new_tag, new_val, db_col_coll(db, parent, key)) == 0 { continue }
        }
        if old_tag == SQLITE_NULL { continue }
        let child = edge.child
        let col = fk.child_col
        let ci = db.tbl_col_start[child] + col
        let patch = db_fk_values(mut db, parent, base, edge, deleted, action)
        // Probe a compatible child index directly. Different affinities
        // can make several representations of one key equivalent, so those
        // cases still compare each candidate using the parent's affinity.
        let index = edge.child_index
        if index == -2 && old_tag == SQLITE_INT {
            let hit = db_pk_lookup(db, child, old_val)
            if hit >= 0 { db_fk_apply(mut db, edge, hit, deleted, action, patch) }
            if db.last_code != SQLITE_OK { return }
            continue
        }
        let parent_aff = db.col_aff[db.tbl_col_start[parent] + key]
        let parent_coll = db_col_coll(db, parent, key)
        if index >= 0 && db_fk_indexable(db, index, ci, parent_aff, parent_coll, old_tag, old_val) {
            var node = if old_tag == SQLITE_INT { db.idx_int_head.get_or(db_idx_int_key(index, SQLITE_INT, old_val), 0) - 1 }
                else { db.idx_str_head.get_or(db_idx_str_key_val(db, index, old_tag, old_val), 0) - 1 }
            while node >= 0 {
                let hit = db.idx_chain_loc[node]
                node = db.idx_chain_next[node]
                let block = hit >> BLK_SHIFT
                let slot = hit & BLK_MASK
                let cell = db.blk_cell_base[block] + col * BLK_SIZE + slot
                if db.blk_tid[block] == child && db.row_alive[db.blk_row_base[block] + slot] != 0 &&
                   sqlite_val_cmp_coll(db, old_tag, old_val, db.cell_tags[cell], db.cell_vals[cell], parent_coll) == 0 {
                    db_fk_apply(mut db, edge, hit, deleted, action, patch)
                    if db.last_code != SQLITE_OK { return }
                }
            }
            continue
        }
        var removed = SqlRemovedKeys { tags: Vec.zeroed(1), vals: Vec.zeroed(1), ord: Vec.zeroed(1) }
        removed.tags[0] = old_tag
        removed.vals[0] = old_val
        var bid = db.tbl_first_blk[child]
        while bid >= 0 {
            let rbase = db.blk_row_base[bid]
            let cbase = db.blk_cell_base[bid] + col * BLK_SIZE
            var s: i64 = 0
            while s < db.blk_count[bid] {
                if db.row_alive[rbase + s] != 0 &&
                   db_fk_matches(mut db, parent, edge.target, db.cell_tags[cbase + s], db.cell_vals[cbase + s], removed) {
                    db_fk_apply(mut db, edge, (bid << BLK_SHIFT) | s, deleted, action, patch)
                    if db.last_code != SQLITE_OK { return }
                }
                s += 1
            }
            bid = db.blk_next[bid]
        }
    }
}

fn db_fk_validate_table(mut db: Sqlite, tid: i64, mark: i64, end: i64, check_child: bool, check_parent: bool, dropped: bool) {
    if check_child && db.tbl_dropped[tid] == 0 && db.tbl_fk_count[tid] > 0 {
        db_fk_child_changes(mut db, tid, mark, end)
        if db.last_code != SQLITE_OK { return }
    }
    if !check_parent { return }
    let parent = db.tbl_names.get(tid)
    var child: i64 = 0
    while child < db.tbl_names.len() {
        if db.tbl_dropped[child] == 0 && db.tbl_fk_count[child] > 0 {
            var fi = db.tbl_fk_start[child]
            let limit = fi + db.tbl_fk_count[child]
            while fi < limit {
                if str_eq_ci(db.fks[fi].parent, parent) {
                    db_fk_parent_changes(mut db, tid, child, fi, mark, end, dropped)
                    if db.last_code != SQLITE_OK { return }
                }
                fi += 1
            }
        }
        child += 1
    }
}

fn db_fk_statement(mut db: Sqlite, plan: SqlPlan, mark: i64) {
    let end = db.undo_op.len()
    if mark == end { return }
    let dropped = plan.kind == SK_DROP_TABLE
    if plan.kind != SK_INSERT && plan.kind != SK_UPDATE && plan.kind != SK_DELETE && !dropped { return }
    let tid = db.tbl_name_map.get_or(plan.table_name, -1)
    if tid < 0 && !db.fk_cascaded { return }
    if !db.fk_cascaded {
        let child = plan.kind == SK_INSERT || plan.kind == SK_UPDATE
        let parent = plan.kind != SK_INSERT || plan.conflict_mode == CONF_REPLACE || plan.upsert_set_cols.len() > 0
        db_fk_validate_table(mut db, tid, mark, end, child, parent, dropped)
        return
    }
    // A cascade may cross several tables. Recheck the final state only for
    // affected tables, including NO ACTION edges and SET DEFAULT targets.
    var changed = Vec.zeroed(db.tbl_names.len())
    var i = mark
    while i < end {
        let op = db.undo_op[i]
        if op == UNDO_INSERT || op == UNDO_DELETE || op == UNDO_UPDATE_CELL {
            let t = db.blk_tid[db.undo_b[i] >> BLK_SHIFT]
            changed[t] = changed[t] | (if op == UNDO_INSERT { 1 } else if op == UNDO_DELETE { 2 } else { 3 })
        }
        i += 1
    }
    i = 0
    while i < changed.len() {
        if changed[i] != 0 {
            db_fk_validate_table(mut db, i, mark, end, (changed[i] & 1) != 0, (changed[i] & 2) != 0, false)
            if db.last_code != SQLITE_OK { return }
        }
        i += 1
    }
}

// Delete a row at `loc = (bid << BLK_SHIFT) | slot`
fn db_delete_row_loc(mut db: Sqlite, tid: i64, loc: i64) {
    let bid = loc >> BLK_SHIFT
    let slot = loc & BLK_MASK
    let rbase = db.blk_row_base[bid]
    if db.row_alive[rbase + slot] == 0 { return }
    if db.tbl_seq_pk[tid] != 0 { db_materialize_pk_map(mut db, tid) }
    let rid = db.row_ids[rbase + slot]
    db.row_alive[rbase + slot] = 0
    db.tbl_row_count[tid] = db.tbl_row_count[tid] - 1
    db.tbl_has_deletes[tid] = 1
    db_pk_remove_entry(mut db, tid, rid)
    if db.tx_depth > 0 {
        db.undo_op.push(UNDO_DELETE)
        db.undo_a.push(tid)
        db.undo_b.push(loc)
        db.undo_c.push(rid)
        db.undo_d.push(0)
    }
    db.dirty = true
    if db.foreign_keys && db.fk_actions.len() > 0 && db.fk_heads[tid] >= 0 { db_fk_fire(mut db, tid, loc, -1) }
}

// Implicit and explicit single-column UNIQUE indexes are both live here.
fn db_check_col_unique_conflict(db: Sqlite, tid: i64, col: i64, tag: i64, val: i64, skip_loc: i64) -> i64 {
    if tag == SQLITE_NULL { return -1 }
    let nidx = db.idx_tid.len()
    var ii: i64 = 0
    while ii < nidx {
        if db.idx_dropped[ii] == 0 && db.idx_tid[ii] == tid && db.idx_unique[ii] != 0 && db.idx_col[ii] == col && db.idx_keys[ii].cols.len() == 1 && !sql_idx_is_special(db.idx_keys[ii]) {
            let clash = db_idx_check_unique_conflict(db, ii, col, tag, val, skip_loc)
            if clash >= 0 { return clash }
        }
        ii += 1
    }

    -1
}

@inline
fn db_autoincrement(db: Sqlite, tid: i64) -> bool {
    let pk = db.tbl_pk_col[tid]
    pk >= 0 && (db.col_flags[db.tbl_col_start[tid] + pk] & CF_AUTO) != 0
}

// sqlite_sequence is a normal, user-visible table. Read its live row so
// direct UPDATE/DELETE, savepoint rollback and file reload all agree.
fn db_sequence_loc(db: Sqlite, seq_tid: i64, tid: i64) -> i64 {
    let name = db.tbl_names.get(tid)
    var bid = db.tbl_first_blk[seq_tid]
    while bid >= 0 {
        let cells = db.blk_cell_base[bid]
        let rows = db.blk_row_base[bid]
        var s: i64 = 0
        while s < db.blk_count[bid] {
            if db.row_alive[rows + s] != 0 && db.cell_tags[cells + s] == SQLITE_TEXT &&
               db_slab_eq_str(db, db.cell_vals[cells + s], name) { return (bid << BLK_SHIFT) | s }
            s += 1
        }
        bid = db.blk_next[bid]
    }
    -1
}

fn db_auto_rowid(mut db: Sqlite, tid: i64, seq_loc: i64) -> i64 {
    var high: i64 = 0
    if seq_loc >= 0 {
        let c = db.blk_cell_base[seq_loc >> BLK_SHIFT] + BLK_SIZE + (seq_loc & BLK_MASK)
        if db.cell_tags[c] == SQLITE_INT && db.cell_vals[c] > 0 { high = db.cell_vals[c] }
    }
    // A manually lowered or cleared sequence (or UPDATE of the key) can
    // leave the cached next id above the sequence. Only in this case may
    // we need to look for the highest remaining row in the table.
    let next_id = db.tbl_next_rowid[tid]
    if next_id == 9223372036854775807 && db_pk_lookup(db, tid, next_id) >= 0 {
        high = next_id
    } else if next_id - 1 > high {
        if db_pk_lookup(db, tid, next_id - 1) >= 0 {
            high = next_id - 1
        } else {
            var bid = db.tbl_first_blk[tid]
            while bid >= 0 {
                let base = db.blk_row_base[bid]
                var i: i64 = 0
                while i < db.blk_count[bid] {
                    if db.row_alive[base + i] != 0 && db.row_ids[base + i] > high { high = db.row_ids[base + i] }
                    i += 1
                }
                bid = db.blk_next[bid]
            }
        }
    }
    if high == 9223372036854775807 {
        db_set_err(mut db, SQLITE_FULL, "AUTOINCREMENT rowid range exhausted")
        return -1
    }
    high + 1
}

fn db_record_sequence(mut db: Sqlite, tid: i64, seq_tid: i64, loc: i64, rid: i64) -> bool {
    let high = if rid > 0 { rid } else { 0 }
    if loc >= 0 {
        let c = db.blk_cell_base[loc >> BLK_SHIFT] + BLK_SIZE + (loc & BLK_MASK)
        if db.cell_tags[c] == SQLITE_INT && db.cell_vals[c] >= high { return true }
        db_log_undo(mut db, UNDO_UPDATE_CELL, c, loc, db.cell_vals[c], db.cell_tags[c])
        db.cell_tags[c] = SQLITE_INT
        db.cell_vals[c] = high
        db.dirty = true
        return true
    }
    var tags = Vec.with_capacity(2)
    var vals = Vec.with_capacity(2)
    tags.push(SQLITE_TEXT); tags.push(SQLITE_INT)
    vals.push(db_intern_str(mut db, db.tbl_names.get(tid))); vals.push(high)
    let previous = db.last_rowid
    let created = db_insert_row_raw(mut db, seq_tid, false, 0, tags, vals, CONF_ABORT)
    db.last_rowid = previous
    created >= 0
}

// Insert a row into `tid` given parallel `rtags` & `rvals` (length == ncols) and explicit rowid (or has_rid=false).
// Returns `loc >= 0` on insert, `-2` on IGNORE, `-1` on error.
@hot
fn db_insert_row_raw(
    mut db: Sqlite, tid: i64, has_rid: bool, explicit_rid: i64,
    rtags: Vec[i64], rvals: Vec[i64], conflict_mode: i64
) -> i64 {
    let nc = db.tbl_col_count[tid]
    let cs = db.tbl_col_start[tid]
    let pkc = db.tbl_pk_col[tid]

    var rid = explicit_rid
    var got_rid = has_rid
    if !got_rid && pkc >= 0 && rtags[pkc] == SQLITE_INT {
        rid = rvals[pkc]
        got_rid = true
    }
    let prev_next_rid = db.tbl_next_rowid[tid]
    var seq_tid: i64 = -1
    var seq_loc: i64 = -1
    if !has_rid && pkc >= 0 && (db.col_flags[cs + pkc] & CF_AUTO) != 0 {
        seq_tid = db_find_table(db, "sqlite_sequence")
        seq_loc = db_sequence_loc(db, seq_tid, tid)
    }
    if !got_rid {
        if pkc >= 0 && rtags[pkc] != SQLITE_NULL {
            db_set_err(mut db, SQLITE_CONSTRAINT, "INTEGER PRIMARY KEY requires an integer")
            return -1
        }
        if seq_tid >= 0 {
            rid = db_auto_rowid(mut db, tid, seq_loc)
            if rid < 0 { return -1 }
        } else {
            rid = prev_next_rid
            if rid == 9223372036854775807 && db_pk_lookup(db, tid, rid) >= 0 {
                db_set_err(mut db, SQLITE_FULL, "automatic rowid range exhausted")
                return -1
            }
        }
    }

    var tags_in = rtags
    var vals_in = rvals
    // Evaluate generated columns once the rowid is final (virtual-only when loading from disk).
    if hint.unlikely(db_has_generated(db, tid)) {
        var gtags = Vec.with_capacity(nc)
        var gvals = Vec.with_capacity(nc)
        for gi in 0..nc { gtags.push(rtags[gi]); gvals.push(rvals[gi]) }
        if !db_eval_generated(mut db, tid, rid, mut gtags, mut gvals, has_rid) {
            if conflict_mode == CONF_IGNORE {
                db_clear_err(mut db)
                if seq_tid >= 0 && !db_record_sequence(mut db, tid, seq_tid, seq_loc, rid) { return -1 }
                return -2
            }
            return -1
        }
        tags_in = gtags
        vals_in = gvals
    }

    // Validate omitted defaults, generated results and incoming file records as well as bound values.
    if (db.col_flags[cs] & CF_STRICT) != 0 {
        var i: i64 = 0
        while i < nc {
            if !db_strict_valid(db.col_aff[cs + i], tags_in[i]) {
                db_set_err(mut db, SQLITE_CONSTRAINT, "type mismatch for STRICT column " + db.col_names.get(cs + i))
                return -1
            }
            i += 1
        }
    }

    // 1. Check NOT NULL constraints before mutating any state or deleting CONF_REPLACE rows
    var c: i64 = 0
    while c < nc {
        if c != pkc && (db.col_flags[cs + c] & CF_NOT_NULL) != 0 && tags_in[c] == SQLITE_NULL {
            if conflict_mode == CONF_IGNORE {
                if seq_tid >= 0 && !db_record_sequence(mut db, tid, seq_tid, seq_loc, rid) { return -1 }
                return -2
            }
            db_set_err(mut db, SQLITE_CONSTRAINT, str.concat("NOT NULL constraint failed: ", db.col_names.get(cs + c)))
            return -1
        }
        c += 1
    }

    if hint.unlikely(db.tbl_checks[tid] >= 0) {
        let result = db_check_insert(mut db, tid, rid, tags_in, vals_in, conflict_mode)
        if result != 0 {
            if result == -2 && seq_tid >= 0 && !db_record_sequence(mut db, tid, seq_tid, seq_loc, rid) { return -1 }
            return result
        }
    }
    // IGNORE consumes the candidate id even when uniqueness skips the row.
    let ignore_unique = conflict_mode == CONF_IGNORE
    if seq_tid >= 0 && ignore_unique && !db_record_sequence(mut db, tid, seq_tid, seq_loc, rid) { return -1 }

    // 2. Check PK uniqueness
    var pk_clash: i64 = -1
    if got_rid {
        let existing_loc = db_pk_lookup(db, tid, rid)
        if hint.unlikely(existing_loc >= 0) {
            if ignore_unique { return -2 }
            if conflict_mode == CONF_REPLACE {
                pk_clash = existing_loc
            } else {
                db_set_err(mut db, SQLITE_CONSTRAINT, "UNIQUE constraint failed: PRIMARY KEY")
                return -1
            }
        }
    }

    // 3. Check UNIQUE secondary indexes
    let nidx = db.idx_tid.len()
    var replace_locs = if conflict_mode == CONF_REPLACE { Vec.new() } else { 0 as Vec[i64] }
    if pk_clash >= 0 { replace_locs.push(pk_clash) }
    var ii: i64 = 0
    while ii < nidx {
        if db.idx_dropped[ii] == 0 && db.idx_tid[ii] == tid && db.idx_unique[ii] != 0 {
            let ic = db.idx_col[ii]
            if (ic >= 0 && ic < nc) || sql_idx_is_special(db.idx_keys[ii]) {
                let clash = db_unique_probe(db, ii, tags_in, vals_in)
                if hint.unlikely(clash >= 0) {
                    if ignore_unique { return -2 }
                    if conflict_mode == CONF_REPLACE {
                        replace_locs.push(clash)
                    } else {
                        let cname = if ic >= 0 && ic < nc { db.col_names.get(cs + ic) } else { db.idx_names.get(ii) }
                        db_set_err(mut db, SQLITE_CONSTRAINT, str.concat("UNIQUE constraint failed: ", cname))
                        return -1
                    }
                }
            }
        }
        ii += 1
    }

    if seq_tid >= 0 && !ignore_unique && !db_record_sequence(mut db, tid, seq_tid, seq_loc, rid) { return -1 }

    // Apply CONF_REPLACE deletions only after all constraint checks succeed
    var rli: i64 = 0
    while conflict_mode == CONF_REPLACE && rli < replace_locs.len() {
        let _ = db_trigger_delete(mut db, tid, replace_locs[rli], db.recursive_triggers)
        if db.last_code != SQLITE_OK { return -1 }
        rli += 1
    }

    // Advance tbl_next_rowid with full transaction/savepoint undo logging!
    let new_next_rid = if rid == 9223372036854775807 { rid } else if rid >= prev_next_rid || (seq_tid >= 0 && !got_rid) { rid + 1 } else { prev_next_rid }
    if new_next_rid != prev_next_rid {
        if db.tx_depth > 0 {
            db.undo_op.push(UNDO_NEXT_ROWID)
            db.undo_a.push(tid)
            db.undo_b.push(prev_next_rid)
            db.undo_c.push(0)
            db.undo_d.push(0)
        }
        db.tbl_next_rowid[tid] = new_next_rid
    }

    // Append slot in PAX tail block
    var bid = db.tbl_last_blk[tid]
    if hint.unlikely(bid < 0 || db.blk_count[bid] >= BLK_SIZE) {
        bid = db_alloc_block(mut db, tid)
    }
    let slot = db.blk_count[bid]
    let cbase = db.blk_cell_base[bid]
    let rbase = db.blk_row_base[bid]
    db.blk_count[bid] = slot + 1
    db.row_ids[rbase + slot] = rid
    db.row_alive[rbase + slot] = 1

    c = 0
    while c < nc {
        let idx = cbase + c * BLK_SIZE + slot
        if c == pkc {
            db.cell_tags[idx] = SQLITE_INT
            db.cell_vals[idx] = rid
        } else {
            db.cell_tags[idx] = tags_in[c]
            db.cell_vals[idx] = vals_in[c]
        }
        c += 1
    }

    let loc = (bid << BLK_SHIFT) | slot
    let prev_total = db.tbl_total_slots[tid]
    db.tbl_total_slots[tid] = prev_total + 1
    db.tbl_row_count[tid] = db.tbl_row_count[tid] + 1

    // Maintain seq_pk invariant: rid == prev_total + 1 with no deletes!
    if db.tbl_seq_pk[tid] != 0 {
        if rid != prev_total + 1 {
            // Undo seq_pk and materialize pk_map for all rows including this one
            db_materialize_pk_map(mut db, tid)
        }
    } else {
        db_pk_insert_entry(mut db, tid, rid, loc)
    }

    // Maintain secondary indexes
    if hint.unlikely(nidx > 0) {
        ii = 0
        while ii < nidx {
            if db.idx_dropped[ii] == 0 && db.idx_tid[ii] == tid {
                let key = db.idx_keys[ii]
                if sql_idx_is_special(key) {
                    db_multi_insert(mut db, ii, loc, false)
                } else {
                    let ic = db.idx_col[ii]
                    if ic >= 0 && ic < nc {
                        let cidx = cbase + ic * BLK_SIZE + slot
                        db_idx_insert_row(mut db, ii, loc, db.cell_tags[cidx], db.cell_vals[cidx])
                        if key.cols.len() > 1 { db_multi_insert(mut db, ii, loc, false) }
                    }
                }
            }
            ii += 1
        }
    }

    if db.tx_depth > 0 {
        db.undo_op.push(UNDO_INSERT)
        db.undo_a.push(tid)
        db.undo_b.push(loc)
        db.undo_c.push(rid)
        db.undo_d.push(prev_total)
    }

    db.last_rowid = rid
    db.dirty = true
    loc
}

fn db_log_undo(mut db: Sqlite, op: i64, a: i64, b: i64, c: i64, d: i64) {
    if db.tx_depth == 0 { return }
    db.undo_op.push(op)
    db.undo_a.push(a); db.undo_b.push(b); db.undo_c.push(c); db.undo_d.push(d)
}

// Rewind undo log back to `mark` (used by ROLLBACK and ROLLBACK TO SAVEPOINT)
fn db_has_dyn_default(db: Sqlite, tid: i64) -> bool {
    let cs = db.tbl_col_start[tid]
    let nc = db.tbl_col_count[tid]
    var c: i64 = 0
    while c < nc {
        if (db.col_flags[cs + c] & CF_DYN_DEFAULT) != 0 { return true }
        c += 1
    }
    false
}

fn db_eval_col_default(mut db: Sqlite, ci: i64, mut out_t: Vec) -> i64 {
    let def_id = db.col_def_expr[ci]
    if def_id < 0 {
        out_t[0] = db.col_def_tag[ci]
        return db.col_def_val[ci]
    }
    let dp = db.def_pools[def_id].plan
    var ctx = eval_ctx_new(db, dp.ep, sql_params_new(0))
    defer { sql_drop_ctx_all(mut ctx) }
    ev_eval(mut ctx, dp.ddl_col_def_exprs[0])
    if db.last_code != SQLITE_OK { out_t[0] = SQLITE_NULL; return 0 }
    let mv = ev_materialize_for_db(mut db, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
    db_column_value(mut db, ci, ctx.out_tag, mv, mut out_t)
}

fn db_eval_col_default_plan(mut db: Sqlite, plan: SqlPlan, def_e: i64, aff: i64, flags: i64, mut out_t: Vec) -> i64 {
    var ctx = eval_ctx_new(db, plan.ep, sql_params_new(0))
    defer { sql_drop_ctx_all(mut ctx) }
    ev_eval(mut ctx, def_e)
    if db.last_code != SQLITE_OK { out_t[0] = SQLITE_NULL; return 0 }
    let mv = ev_materialize_for_db(mut db, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
    let av = db_coerce_declared(mut db, aff, ctx.out_tag, mv, mut out_t)
    if (flags & CF_STRICT) != 0 && !db_strict_valid(aff, out_t[0]) {
        db_set_err(mut db, SQLITE_CONSTRAINT, "invalid STRICT column default")
        out_t[0] = SQLITE_NULL
        return 0
    }
    av
}

fn db_register_dyn_default(mut db: Sqlite, plan: SqlPlan, def_e: i64) -> i64 {
    var dp = sql_plan_empty("")
    dp.ep = (__mem.ptr_of(plan.ep) as ExprPool)
    dp.ddl_col_def_exprs.push(def_e)
    let id = db.def_pools.len()
    db.def_pools.push(SqlPlanSlot { plan: (__mem.ptr_of(dp) as SqlPlan) })
    id
}

fn db_shift_table_cols(mut db: Sqlite, tid: i64, cut: i64, delta: i64) {
    if delta < 0 {
        if db.tbl_pk_col[tid] > cut { db.tbl_pk_col[tid] = db.tbl_pk_col[tid] - 1 }
        for ii in 0..db.idx_tid.len() {
            if db.idx_tid[ii] != tid || db.idx_dropped[ii] != 0 { continue }
            if db.idx_col[ii] > cut { db.idx_col[ii] = db.idx_col[ii] - 1 }
            var key = db.idx_keys[ii]
            for k in 0..key.cols.len() { if key.cols[k] > cut { key.cols[k] = key.cols[k] - 1 } }
            if key.ep != 0 {
                for e in 0..key.ep.kind.len() {
                    if key.ep.kind[e] == EX_CHECK_COL && key.ep.a[e] > cut { key.ep.a[e] = key.ep.a[e] - 1 }
                }
            }
        }
        let fstart = db.tbl_fk_start[tid]
        let fend = fstart + db.tbl_fk_count[tid]
        for fi in fstart..fend {
            var fk = db.fks[fi]
            if fk.child_col > cut { fk.child_col = fk.child_col - 1 }
            for k in 0..fk.child_cols.len() { if fk.child_cols[k] > cut { fk.child_cols[k] = fk.child_cols[k] - 1 } }
        }
    } else {
        if db.tbl_pk_col[tid] >= cut { db.tbl_pk_col[tid] = db.tbl_pk_col[tid] + 1 }
        for ii in 0..db.idx_tid.len() {
            if db.idx_tid[ii] != tid || db.idx_dropped[ii] != 0 { continue }
            if db.idx_col[ii] >= cut { db.idx_col[ii] = db.idx_col[ii] + 1 }
            var key = db.idx_keys[ii]
            for k in 0..key.cols.len() { if key.cols[k] >= cut { key.cols[k] = key.cols[k] + 1 } }
            if key.ep != 0 {
                for e in 0..key.ep.kind.len() {
                    if key.ep.kind[e] == EX_CHECK_COL && key.ep.a[e] >= cut { key.ep.a[e] = key.ep.a[e] + 1 }
                }
            }
        }
        let fstart = db.tbl_fk_start[tid]
        let fend = fstart + db.tbl_fk_count[tid]
        for fi in fstart..fend {
            var fk = db.fks[fi]
            if fk.child_col >= cut { fk.child_col = fk.child_col + 1 }
            for k in 0..fk.child_cols.len() { if fk.child_cols[k] >= cut { fk.child_cols[k] = fk.child_cols[k] + 1 } }
        }
    }
}

fn db_rewind_undo(mut db: Sqlite, mark: i64) {
    var i = db.undo_op.len() - 1
    while i >= mark {
        let op = db.undo_op[i]
        let a = db.undo_a[i]
        let b = db.undo_b[i]
        let c = db.undo_c[i]
        let d = db.undo_d[i]
        if op == UNDO_INSERT {
            let tid = a
            let loc = b
            let bid = loc >> BLK_SHIFT
            let slot = loc & BLK_MASK
            let rbase = db.blk_row_base[bid]
            if db.row_alive[rbase + slot] != 0 {
                if db.tbl_seq_pk[tid] != 0 { db_materialize_pk_map(mut db, tid) }
                db.row_alive[rbase + slot] = 0
                db.tbl_row_count[tid] = db.tbl_row_count[tid] - 1
                db.tbl_has_deletes[tid] = 1
                db_pk_remove_entry(mut db, tid, c)
            }
        } else if op == UNDO_DELETE {
            let tid = a
            let loc = b
            let bid = loc >> BLK_SHIFT
            let slot = loc & BLK_MASK
            let rbase = db.blk_row_base[bid]
            if db.row_alive[rbase + slot] == 0 {
                db.row_alive[rbase + slot] = 1
                db.tbl_row_count[tid] = db.tbl_row_count[tid] + 1
                db_pk_insert_entry(mut db, tid, c, loc)
            }
        } else if op == UNDO_UPDATE_CELL {
            let cidx = a
            db.cell_vals[cidx] = c
            db.cell_tags[cidx] = d
        } else if op == UNDO_UPDATE_RID {
            let tid = a
            let loc = b
            let old_rid = c
            let new_rid = d
            let bid = loc >> BLK_SHIFT
            let slot = loc & BLK_MASK
            db_pk_remove_entry(mut db, tid, new_rid)
            db.row_ids[db.blk_row_base[bid] + slot] = old_rid
            db_pk_insert_entry(mut db, tid, old_rid, loc)
        } else if op == UNDO_RENAME_TABLE {
            db_set_table_definition(mut db, a, db_read_slab_str(db, b), c)
            db.schema_gen += 1
        } else if op == UNDO_RENAME_INDEX {
            db_set_index_definition(mut db, a, db_read_slab_str(db, c), db_read_slab_str(db, b))
            db.schema_gen += 1
        } else if op == UNDO_RENAME_VIEW {
            db.views[a] = SqlPlanSlot { plan: sp_parse_stmt(db_read_slab_str(db, b)) }
            db.schema_gen += 1
        } else if op == UNDO_RENAME_TRIGGER {
            db_set_trigger_definition(mut db, a, db_read_slab_str(db, b), db_read_slab_str(db, c))
            db.schema_gen += 1
        } else if op == UNDO_VIEW {
            db.view_hidden[a] = b
            if b == 0 { db.view_names.insert(db.views[a].plan.table_name, a) }
            db.schema_gen += 1
        } else if op == UNDO_SCHEMA_COOKIE {
            db.schema_cookie = a
        } else if op == UNDO_PRAGMA {
            db.user_version = a
            db.application_id = b
        } else if op == UNDO_TRIGGER {
            db.trigger_dropped[a] = b
            if b == 0 { db.trigger_name_map.insert(db.triggers[a].name_lower, a) }
            db.schema_gen += 1
        } else if op == UNDO_TABLE {
            db.tbl_dropped[a] = b
            if b == 0 { db.tbl_name_map.insert(str.to_lower(db.tbl_names.get(a)), a) }
            db.schema_gen += 1
        } else if op == UNDO_INDEX {
            db.idx_dropped[a] = b
            if b == 0 { db.idx_name_map.insert(str.to_lower(db.idx_names.get(a)), a) }
            db.schema_gen += 1
        } else if op == UNDO_FK_SCHEMA {
            db.tbl_fk_start[a] = b
            db.tbl_fk_count[a] = c
        } else if op == UNDO_FK_PENDING {
            db.fk_pending -= 1
        } else if op == UNDO_CHECKS {
            db.tbl_checks[a] = b
        } else if op == UNDO_BLOCK_BASE {
            db.blk_cell_base[a] = b
        } else if op == UNDO_SHIFT_COL {
            db_shift_table_cols(mut db, a, b, 1)
        } else if op == UNDO_ADD_COLUMN {
            db.tbl_col_start[a] = b
            db.tbl_col_count[a] = c
            db.tbl_sql.set(a, db_read_slab_str(db, d))
            db.schema_gen += 1
        } else if op == UNDO_NEXT_ROWID {
            let tid = a
            if tid >= 0 && tid < db.tbl_next_rowid.len() {
                db.tbl_next_rowid[tid] = b
            }
        }
        i -= 1
    }
    db.undo_op.set_len(mark)
    db.undo_a.set_len(mark)
    db.undo_b.set_len(mark)
    db.undo_c.set_len(mark)
    db.undo_d.set_len(mark)
}

// Reparse each object against the old catalog and replace only marked
// identifiers. Everything between tokens (including strings and comments)
// is copied verbatim. Empty output means this definition did not change.
fn db_rename_sql(mut db: Sqlite, tid: i64, request: SqlPlan, sql: str) -> str {
    var edit = SqlRename {
        tid: tid, table: request.table_name, column: request.rename_column,
        new_lower: str.to_lower(request.rename_to), err: "", trigger_owner: "",
        marks: Bytes.zeroed(str.len(sql)), changed: false,
    }
    let original = sp_parse_scoped(sql, false, false, edit, 0)
    if !original.valid { db_set_err(mut db, SQLITE_ERROR, "invalid schema before rename: " + original.err); return "" }
    let err = db_schema_bind(db, original)
    if err != "" || edit.err != "" {
        db_set_err(mut db, SQLITE_ERROR, "cannot rename: " + err + edit.err)
        return ""
    }
    if !edit.changed { return "" }
    let replacement = "\"" + str.replace_all(request.rename_to, "\"", "\"\"") + "\""
    let tokens = sql_lex(sql)
    var result = StringBuilder.with_capacity(str.len(sql) + 32)
    var copied: i64 = 0
    for i in 0..tokens.kinds.len() {
        let pos = tokens.starts[i]
        if pos < edit.marks.len() && edit.marks[pos] != 0 {
            result.push_str(str.slice(sql, copied, pos))
            result.push_str(replacement)
            copied = pos + tokens.lens[i]
        }
    }
    result.push_str(str.slice(sql, copied, str.len(sql)))
    let rewritten = result.finish()
    let definition = sp_parse_stmt(rewritten)
    if !definition.valid || definition.kind != original.kind {
        db_set_err(mut db, SQLITE_ERROR, "invalid schema after rename: " + definition.err)
        return ""
    }
    rewritten
}

// Names can change without moving table data, indexes, or undo locations.
// In particular, a deferred foreign key keeps its declaration index across
// a rename. Its late parent lookup must see the new name at COMMIT.
fn db_set_table_definition(mut db: Sqlite, tid: i64, sql: str, restore_checks: i64) {
    let definition = sp_parse_stmt(sql)
    let old_name = db.tbl_names.get(tid)
    if old_name != definition.ddl_name {
        let _ = db.tbl_name_map.remove(str.to_lower(old_name))
        db.tbl_names.set(tid, definition.ddl_name)
        db.tbl_name_map.insert(definition.table_name, tid)
    }
    db.tbl_sql.set(tid, sql)
    let cs = db.tbl_col_start[tid]
    for i in 0..definition.ddl_col_names.len() {
        let name = definition.ddl_col_names.get(i)
        if db.col_names.get(cs + i) != name {
            db.col_names.set(cs + i, name)
            db.col_names_lower.set(cs + i, str.to_lower(name))
        }
    }
    for i in 0..definition.ddl_fks.len() {
        db.fks[db.tbl_fk_start[tid] + i] = sql_fk_clone(definition.ddl_fks[i])
    }
    let program = if restore_checks == -2 { db_compile_checks(mut db, definition) } else { restore_checks }
    db.tbl_checks[tid] = program
}

fn db_set_index_definition(mut db: Sqlite, iid: i64, name: str, sql: str) {
    let old_name = db.idx_names.get(iid)
    if old_name != name {
        let _ = db.idx_name_map.remove(str.to_lower(old_name))
        db.idx_names.set(iid, name)
        db.idx_name_map.insert(str.to_lower(name), iid)
    }
    db.idx_sql.set(iid, sql)
    if sql != "" && sql_idx_is_special(db.idx_keys[iid]) {
        let reparsed = sp_parse_stmt(sql)
        if reparsed.valid && reparsed.kind == SK_CREATE_INDEX {
            let tid = db.idx_tid[iid]
            let new_key = db_build_index_key(mut db, tid, reparsed)
            if db.last_code == SQLITE_OK { db.idx_keys[iid] = new_key }
        }
    }
}

fn db_set_trigger_definition(mut db: Sqlite, id: i64, sql: str, owner: str) {
    var tr = sp_parse_stmt(sql).trigger
    tr.table = str.slice(owner, 0, str.len(owner))
    db.triggers[id] = tr
}

fn db_rename_schema(mut db: Sqlite, tid: i64, plan: SqlPlan) {
    let table = plan.rename_column == ""
    let key = str.to_lower(plan.rename_to)
    if str.starts_with(plan.table_name, "sqlite_") {
        db_set_err(mut db, SQLITE_ERROR, "cannot rename a system table")
        return
    }
    if table {
        let index = db.idx_name_map.get_or(key, -1)
        if str.starts_with(key, "sqlite_") || db_find_table(db, key) >= 0 || db_find_view(db, key) >= 0 ||
           (index >= 0 && db.idx_dropped[index] == 0) {
            db_set_err(mut db, SQLITE_ERROR, "reserved or existing schema object name: " + plan.rename_to)
            return
        }
    } else {
        let col = db_find_col(db, tid, plan.rename_column)
        if col < 0 { db_set_err(mut db, SQLITE_ERROR, "no such column: " + plan.rename_column); return }
        if key != plan.rename_column && db_find_col(db, tid, key) >= 0 {
            db_set_err(mut db, SQLITE_ERROR, "duplicate column name: " + plan.rename_to)
            return
        }
    }

    // Stage against one unmodified snapshot. A view may reference a table
    // that appears later in the schema or shadow a name in an inner scope.
    var tables = StrVec.with_capacity(db.tbl_names.len())
    var indexes = StrVec.with_capacity(db.idx_names.len())
    var views = StrVec.with_capacity(db.views.len())
    var triggers = StrVec.with_capacity(db.triggers.len())
    for i in 0..db.tbl_names.len() {
        if db.tbl_dropped[i] != 0 || db.tbl_names.get(i) == "sqlite_sequence" { tables.push(""); continue }
        tables.push(db_rename_sql(mut db, tid, plan, db.tbl_sql.get(i)))
        if db.last_code != SQLITE_OK { return }
    }
    if tables.get(tid) == "" {
        db_set_err(mut db, SQLITE_ERROR, "rename target was not found in the stored definition")
        return
    }
    for i in 0..db.idx_names.len() {
        if db.idx_dropped[i] != 0 || db.idx_tid[i] != tid || db.idx_sql.get(i) == "" { indexes.push(""); continue }
        indexes.push(db_rename_sql(mut db, tid, plan, db.idx_sql.get(i)))
        if db.last_code != SQLITE_OK { return }
    }
    for i in 0..db.views.len() {
        if db.view_hidden[i] != 0 { views.push(""); continue }
        views.push(db_rename_sql(mut db, tid, plan, db.views[i].plan.sql))
        if db.last_code != SQLITE_OK { return }
    }
    for i in 0..db.triggers.len() {
        if db.trigger_dropped[i] != 0 { triggers.push(""); continue }
        triggers.push(db_rename_sql(mut db, tid, plan, db.triggers[i].sql))
        if db.last_code != SQLITE_OK { return }
    }

    if table && db_autoincrement(db, tid) {
        let seq = db_find_table(db, "sqlite_sequence")
        var loc = db_sequence_loc(db, seq, tid)
        while loc >= 0 {
            let value = db_intern_str(mut db, plan.rename_to)
            db_write_cell(mut db, seq, loc, 0, SQLITE_TEXT, value)
            loc = db_sequence_loc(db, seq, tid)
        }
    }
    for i in 0..tables.len() {
        let sql = tables.get(i)
        if sql == "" { continue }
        let old = db_intern_str(mut db, db.tbl_sql.get(i))
        db_log_undo(mut db, UNDO_RENAME_TABLE, i, old, db.tbl_checks[i], 0)
        db_set_table_definition(mut db, i, sql, -2)
    }
    for i in 0..indexes.len() {
        if db.idx_dropped[i] != 0 || db.idx_tid[i] != tid { continue }
        let sql = indexes.get(i)
        let old_name = db.idx_names.get(i)
        let old_sql = db.idx_sql.get(i)
        if sql == "" && (!table || old_sql != "") { continue }
        let old_sql_ref = db_intern_str(mut db, old_sql)
        let old_name_ref = db_intern_str(mut db, old_name)
        db_log_undo(mut db, UNDO_RENAME_INDEX, i, old_sql_ref, old_name_ref, 0)
        var name = old_name
        if old_sql == "" {
            let prefix = "sqlite_autoindex_"
            let at = str.len(prefix) + str.len(plan.table_name)
            name = prefix + plan.rename_to + str.slice(old_name, at, str.len(old_name))
        }
        db_set_index_definition(mut db, i, name, sql)
    }
    for i in 0..views.len() {
        let sql = views.get(i)
        if sql == "" { continue }
        let old = db_intern_str(mut db, db.views[i].plan.sql)
        db_log_undo(mut db, UNDO_RENAME_VIEW, i, old, 0, 0)
        db.views[i] = SqlPlanSlot { plan: sp_parse_stmt(sql) }
    }
    for i in 0..triggers.len() {
        let sql = triggers.get(i)
        if sql == "" { continue }
        let old = db_intern_str(mut db, db.triggers[i].sql)
        let owner = db_intern_str(mut db, db.triggers[i].table)
        db_log_undo(mut db, UNDO_RENAME_TRIGGER, i, old, owner, 0)
        let changed_owner = table && db.triggers[i].table_lower == plan.table_name
        db_set_trigger_definition(mut db, i, sql, if changed_owner { plan.rename_to } else { db.triggers[i].table })
    }
    db.schema_gen += 1
    db.dirty = true
    // Validate the complete new catalog. Ambiguous references or a missing
    // output of a dependent view abort the entire statement via its undo mark.
    for i in 0..db.views.len() {
        if db.view_hidden[i] != 0 { continue }
        let err = db_schema_bind(db, db.views[i].plan)
        if err != "" { db_set_err(mut db, SQLITE_ERROR, "invalid view after rename: " + err); return }
    }
    for i in 0..db.triggers.len() {
        if db.trigger_dropped[i] != 0 { continue }
        let err = db_schema_bind(db, sp_parse_stmt(db.triggers[i].sql))
        if err != "" { db_set_err(mut db, SQLITE_ERROR, "invalid trigger after rename: " + err); return }
    }
}

// Creates a table from a parsed CREATE TABLE plan
// Resolve projection metadata from declarations, never by executing a view.
// This also works for empty tables and recursive queries with no finite result.
struct SqlShape {
    err: str,
    rows: SqlRows,
    types: StrVec,
}

fn sql_shape(names: StrVec) -> SqlShape {
    var types = StrVec.with_capacity(names.len())
    for i in 0..names.len() { types.push("") }
    SqlShape { err: "", rows: sqlite_rows_with_cols(names, 0), types: types }
}

fn sql_shape_error(err: str) -> SqlShape {
    var shape = sql_shape(StrVec.new())
    shape.err = sql_sdup(err)
    shape
}

fn sql_shape_clone(src: SqlShape) -> SqlShape {
    var out = sql_shape(src.rows.col_names)
    out.err = sql_sdup(src.err)
    out.types = sql_strvec_clone(src.types)
    out
}

fn sql_rename_shape(mut shape: SqlShape, names: StrVec) {
    if shape.err != "" { return }
    if names.len() > 0 {
        if shape.rows.ncols != names.len() {
            shape.err = "column count does not match query"
            return
        }
        shape.rows.col_name_map.clear()
        for i in 0..names.len() { shape.rows.col_names.set(i, names.get(i)) }
    }
    sql_unique_columns(mut shape.rows)
}

// Metadata resolution never executes a SELECT or evaluates a scalar. A
// recursive CTE may bind its own seed columns while checking later terms.
struct SqlCteShape {
    id: i64,
    shape: SqlShape,
    next: SqlCteShape,
}

fn db_source_shape(db: Sqlite, name: str, scope: SqlScope, depth: i64) -> SqlShape {
    var frame = scope
    while frame != 0 {
        let id = frame.common.names.get_or(name, -1)
        if id >= 0 {
            var memo = frame.shapes
            while memo != 0 {
                if memo.id == id {
                    if memo.shape == 0 { return sql_shape_error("circular reference: " + name) }
                    return sql_shape_clone(memo.shape)
                }
                memo = memo.next
            }
            memo = SqlCteShape { id: id, next: frame.shapes, shape: 0 as SqlShape }
            frame.shapes = (__mem.ptr_of(memo) as SqlCteShape)
            let cte = frame.common.entries[id]
            var shape = db_query_shape(db, cte.query, frame, frame.parent, depth + 1,
                if cte.recursive_start > 0 { memo } else { 0 as SqlCteShape })
            sql_rename_shape(mut shape, cte.columns)
            memo.shape = sql_shape_clone(shape)
            return shape
        }
        frame = frame.outer
    }
    let id = db_find_view(db, name)
    if id >= 0 {
        let definition = db.views[id].plan
        var shape = db_select_shape(db, definition.view_query, 0 as SqlScope, depth + 1)
        sql_rename_shape(mut shape, definition.target_cols)
        return shape
    }
    if name == "sqlite_schema" || name == "sqlite_master" {
        return sql_shape("type,name,tbl_name,rootpage,sql".split(","))
    }
    sql_shape_error("no such table: " + name)
}

fn db_select_shape(db: Sqlite, query: SqlPlan, outer: SqlScope, depth: i64) -> SqlShape {
    db_query_shape(db, query, outer, 0 as EvalCtx, depth, 0 as SqlCteShape)
}

fn db_query_shape(db: Sqlite, query: SqlPlan, outer: SqlScope, parent: EvalCtx, depth: i64, recursive: SqlCteShape) -> SqlShape {
    if depth > 64 { return sql_shape_error("circular or excessively nested query") }
    var scope = outer
    if query.common != 0 {
        scope = SqlScope {
            shapes: 0 as SqlCteShape, local: 0 as SqlScopeRows,
            outer: outer, common: query.common, parent: parent, epoch: 0,
        }
    }
    let first_plan = if query.terms.len() > 0 { query.terms[0].plan } else { query }
    let refs = first_plan.ep.refs
    if refs != 0 && query.common != 0 {
        // Keep unused CTE definitions valid too. The shape cache already
        // handles recursive terms and nested lexical scopes.
        for i in 0..query.common.entries.len() {
            let shape = db_source_shape(db, query.common.entries[i].name, scope, depth + 1)
            if shape.err != "" { return shape }
        }
    }
    if query.terms.len() == 0 { return db_term_shape(db, query, scope, parent, depth) }
    var first = 0 as SqlShape
    for i in 0..query.terms.len() {
        let term = db_term_shape(db, query.terms[i].plan, scope, parent, depth)
        if term.err != "" { return term }
        if i == 0 {
            first = term
            if recursive != 0 {
                var seed = first
                sql_rename_shape(mut seed, outer.common.entries[recursive.id].columns)
                if seed.err != "" { return seed }
                var current = recursive
                current.shape = (__mem.ptr_of(seed) as SqlShape)
            }
        } else if term.rows.ncols != first.rows.ncols {
            return sql_shape_error("compound SELECT terms have different column counts")
        }
    }
    if refs != 0 && refs.exposes_column {
        var edit = refs.edit
        for i in 0..query.order_exprs.len() {
            let e = query.order_exprs[i]
            if query.ep.kind[e] == EX_COL && query.ep.s.get(e) == edit.column {
                sql_mark_name(mut edit, query.ep.c[e] - 1)
            }
        }
    }
    first
}

fn db_term_shape(db: Sqlite, plan: SqlPlan, scope: SqlScope, parent: EvalCtx, depth: i64) -> SqlShape {
    var args = sql_params_new(0)
    args.parent = (__mem.ptr_of(parent) as EvalCtx)
    args.scope = (__mem.ptr_of(scope) as SqlScope)
    var ctx = eval_ctx_new(db, plan.ep, args)
    defer { sql_drop_ctx_all(mut ctx) }
    var sources = Vec[SqlShape].new()
    if plan.table_name != "" || plan.derived.len() != 0 {
        for slot in 0..(plan.join_tables.len() + 1) {
            let name = if slot == 0 { plan.table_name } else { plan.join_tables.get(slot - 1) }
            let alias = if slot == 0 { plan.table_alias } else { plan.join_aliases.get(slot - 1) }
            let derived = slot < plan.derived.len() && plan.derived[slot].plan != 0
            var tid = db_find_table(db, name)
            var frame = scope
            while tid >= 0 && frame != 0 {
                if frame.common.names.contains(name) { tid = -1; break }
                frame = frame.outer
            }
            if derived || tid < 0 {
                var shape = if derived { db_query_shape(db, plan.derived[slot].plan, scope, parent, depth + 1, 0 as SqlCteShape) }
                    else { db_source_shape(db, name, scope, depth) }
                if shape.err != "" { return shape }
                sql_unique_columns(mut shape.rows)
                sources.push(shape)
                ctx.relations.push(SqlRowsSlot { rows: sql_shared_rows(sources[sources.len() - 1].rows) })
                tid = -sources.len()
            }
            ctx.tids.push(tid)
            ctx.aliases.push(alias)
            ctx.ntables += 1
        }
    }
    let err = ev_resolve_columns(mut ctx, plan)
    if err != "" { return sql_shape_error(err) }
    if plan.ep.refs != 0 {
        db_mark_rename(ctx)
        var refs = plan.ep.refs
        if refs.edit.column != "" {
            for i in 0..refs.output_alias.len() {
                if refs.output_alias[i] != 0 { continue }
                let e = plan.proj_exprs[i]
                if plan.ep.kind[e] == EX_COL && plan.ep.c[e] > 0 && refs.edit.marks[plan.ep.c[e] - 1] != 0 {
                    refs.exposes_column = true
                } else if plan.ep.kind[e] == EX_STAR {
                    for slot in 0..ctx.ntables {
                        if ctx.tids[slot] == refs.edit.tid && ev_matches_table(ctx, slot, plan.ep.s.get(e)) { refs.exposes_column = true }
                    }
                }
            }
        }
    }
    let nested = db_check_subqueries(mut ctx, plan, depth)
    if nested != "" { return sql_shape_error(nested) }
    if plan.val_row_starts.len() != 0 { return sql_shape(plan.proj_aliases) }
    var names = StrVec.new()
    var output = Vec.new()
    ev_select_outputs(ctx, plan, mut output, mut names)
    var result = sql_shape(names)
    for i in 0..output.len() {
        let e = output[i]
        if e >= 0 && plan.ep.kind[e] != EX_COL { continue }
        let loc = if e < 0 { -e } else { ctx.columns[e] }
        let frame = ev_column_frame(ctx, loc)
        let origin = ev_join_origin(frame, loc, frame.ntables, false)
        let tid = frame.tids[ev_column_slot(origin)]
        let col = ev_column_ordinal(origin)
        if col < 0 { result.types.set(i, "INTEGER") }
        else if tid >= 0 { result.types.set(i, db.col_types.get(db.tbl_col_start[tid] + col)) }
        else if (loc >> 48) == 0 { result.types.set(i, sources[-tid - 1].types.get(col)) }
    }
    result
}

// Record only references bound to the renamed table. The same spelling can
// name a CTE, an alias, a view output or a column in a different join input.
// The resolver also supplies the frame for correlated column references.
fn db_mark_rename(ctx: EvalCtx) {
    let ep = ctx.ep
    let refs = ep.refs
    var edit = refs.edit
    if edit.column == "" {
        for slot in 0..refs.source_offsets.len() {
            if ctx.tids[slot] != edit.tid { continue }
            var scope = ctx.params.scope
            while scope != 0 {
                if scope.common.names.contains(edit.new_lower) {
                    edit.err = "rename would shadow the table with a common table expression"
                    return
                }
                scope = scope.outer
            }
            sql_mark_name(mut edit, refs.source_offsets[slot])
        }
    }
    for e in 0..ep.kind.len() {
        if ep.kind[e] == EX_STAR && ep.d[e] > 0 && edit.column == "" {
            for slot in 0..ctx.ntables {
                if ctx.tids[slot] == edit.tid && ctx.aliases.get(slot) == ep.s.get(e) && refs.explicit_alias[slot] == 0 {
                    sql_mark_name(mut edit, ep.d[e] - 1)
                }
            }
        }
        if ep.kind[e] != EX_COL || ctx.columns.len() == 0 { continue }
        let loc = ctx.columns[e]
        let outer = ev_column_frame(ctx, loc)
        let slot = ev_column_slot(loc)
        if slot >= outer.ntables || outer.tids[slot] != edit.tid { continue }
        if edit.column != "" {
            if ev_column_ordinal(loc) >= 0 && ep.s.get(e) == edit.column { sql_mark_name(mut edit, ep.c[e] - 1) }
        } else if ep.d[e] > 0 && ep.s2.get(e) == edit.table && (loc & SQL_EXCLUDED) == 0 {
            if outer.ep.refs == 0 || outer.ep.refs.explicit_alias[slot] == 0 { sql_mark_name(mut edit, ep.d[e] - 1) }
        }
    }
}

// Bind trigger statements without executing them. The destination and
// INSERT/UPDATE column list are separate from OLD/NEW and SELECT scopes.
fn db_trigger_shape(db: Sqlite, plan: SqlPlan) -> str {
    if plan.kind == SK_SELECT { return db_select_shape(db, plan, 0 as SqlScope, 0).err }
    var ctx = eval_ctx_new(db, plan.ep, sql_params_new(0))
    defer { sql_drop_ctx_all(mut ctx) }
    if plan.kind != SK_CREATE_TRIGGER {
        var tid = db_find_table(db, plan.table_name)
        if tid < 0 {
            let shape = db_source_shape(db, plan.table_name, 0 as SqlScope, 0)
            if shape.err != "" { return shape.err }
            ctx.relations.push(SqlRowsSlot { rows: shape.rows })
            tid = -1
        }
        ctx.tids.push(tid)
        ctx.aliases.push(if plan.table_alias != "" { plan.table_alias } else { plan.table_name })
        ctx.ntables = 1
        ctx.has_excl = plan.upserts.len() > 0
        for i in 0..plan.target_cols.len() {
            let name = plan.target_cols.get(i)
            if ev_column_index(ctx, tid, name) < 0 { return "no such target column: " + name }
        }
        for i in 0..plan.set_cols.len() {
            let name = plan.set_cols.get(i)
            if ev_column_index(ctx, tid, name) < 0 { return "no such target column: " + name }
        }
        for i in 0..plan.upsert_set_cols.len() {
            let name = plan.upsert_set_cols.get(i)
            if ev_column_index(ctx, tid, name) < 0 { return "no such target column: " + name }
        }
        if plan.insert_query != 0 {
            let shape = db_select_shape(db, plan.insert_query, 0 as SqlScope, 0)
            if shape.err != "" { return shape.err }
        }
    }
    let err = ev_resolve_columns(mut ctx, plan)
    if err != "" { return err }
    if plan.ep.refs != 0 { db_mark_rename(ctx) }
    db_check_subqueries(mut ctx, plan, 0)
}

// OLD/NEW may belong to a view whose output names change indirectly.
// Check those bindings even when the trigger text did not need editing.
fn db_trigger_columns(plan: SqlPlan, names: StrMap) -> str {
    let ep = plan.ep
    for e in 0..ep.kind.len() {
        if ep.kind[e] == EX_TRIGGER_COL {
            let name = ep.s.get(e)
            if name != "oid" && name != "rowid" && name != "_rowid_" && !names.contains(name) {
                return "no such column: " + ep.s2.get(e) + "." + name
            }
        }
    }
    for i in 0..ep.queries.len() {
        let err = db_trigger_columns(ep.queries[i].plan, names)
        if err != "" { return err }
    }
    for i in 0..plan.derived.len() {
        if plan.derived[i].plan != 0 {
            let err = db_trigger_columns(plan.derived[i].plan, names)
            if err != "" { return err }
        }
    }
    for i in 0..plan.terms.len() {
        let err = db_trigger_columns(plan.terms[i].plan, names)
        if err != "" { return err }
    }
    if plan.insert_query != 0 { return db_trigger_columns(plan.insert_query, names) }
    ""
}

fn db_schema_bind(db: Sqlite, plan: SqlPlan) -> str {
    if plan.kind == SK_CREATE_VIEW {
        var shape = db_select_shape(db, plan.view_query, 0 as SqlScope, 0)
        sql_rename_shape(mut shape, plan.target_cols)
        return shape.err
    }
    if plan.kind == SK_CREATE_TRIGGER {
        if plan.trigger.timing == TR_INSTEAD {
            let owner = db_source_shape(db, plan.table_name, 0 as SqlScope, 0)
            if owner.err != "" { return owner.err }
            let predicate = db_trigger_columns(plan, owner.rows.col_name_map)
            if predicate != "" { return predicate }
            for i in 0..plan.trigger.steps.len() {
                let issue = db_trigger_columns(plan.trigger.steps[i].plan, owner.rows.col_name_map)
                if issue != "" { return issue }
            }
        }
        let err = db_trigger_shape(db, plan)
        if err != "" { return err }
        for i in 0..plan.trigger.steps.len() {
            let problem = db_trigger_shape(db, plan.trigger.steps[i].plan)
            if problem != "" { return problem }
        }
    }
    ""
}

fn db_check_subqueries(mut ctx: EvalCtx, plan: SqlPlan, depth: i64) -> str {
    let ep = plan.ep
    var results = ctx.params.results
    for i in 0..ep.queries.len() {
        let child = ep.queries[i].plan
        let id = child.query_id
        if results != 0 && results.checked[id] != 0 { continue }
        // VALUES has no target row. Only the DO UPDATE expressions and
        // their WHERE clauses can refer to the proposed excluded row.
        let n = ctx.ntables
        let excluded = ctx.has_excl
        if plan.kind == SK_INSERT {
            if i < plan.upsert_queries_start { ctx.ntables = 0 }
            ctx.has_excl = i >= plan.upsert_queries_start && i < plan.upsert_queries_end
        }
        let shape = db_query_shape(ctx.db, child, ctx.params.scope, ctx, depth + 1, 0 as SqlCteShape)
        ctx.ntables = n
        ctx.has_excl = excluded
        if shape.err != "" { return shape.err }
        if shape.rows.ncols != 1 {
            var exists = false
            for e in 0..ep.kind.len() {
                if ep.kind[e] == EX_CALL && ep.d[e] == SF_EXISTS && ep.a[ep.list[ep.a[e]]] == i {
                    exists = true
                    break
                }
            }
            if !exists { return "subquery must return one column" }
        }
        if results != 0 { results.checked[id] = 1 }
    }
    ""
}

fn db_validate_subqueries(mut ctx: EvalCtx, plan: SqlPlan) -> bool {
    if plan.ep.queries.len() == 0 { return true }
    let err = db_check_subqueries(mut ctx, plan, 0)
    if err == "" { return true }
    ev_failure(mut ctx, err)
    false
}

fn db_find_view(db: Sqlite, key: str) -> i64 {
    let id = db.view_names.get_or(key, -1)
    if id >= 0 && db.view_hidden[id] == 0 { return id }
    -1
}

// The same compiled body can run against many rows. Bind OLD and NEW to
// immutable images per firing, never to a cursor that a nested write moves.
fn db_has_trigger(db: Sqlite, table: str, event: i64) -> bool {
    for id in 0..db.triggers.len() {
        let tr = db.triggers[id]
        if db.trigger_dropped[id] == 0 && tr.event == event && str_eq_ci(tr.table_lower, table) { return true }
    }
    false
}

fn trigger_row(event: i64, owner: i64, n: i64) -> SqlTriggerRow {
    SqlTriggerRow {
        event: event, owner: owner, width: n, names: StrVec.new(),
        old_tags: Vec.zeroed(n + 1), old_vals: Vec.zeroed(n + 1),
        new_tags: Vec.zeroed(n + 1), new_vals: Vec.zeroed(n + 1),
        changed: Vec.zeroed(n),
    }
}

fn db_trigger_row(db: Sqlite, tid: i64, event: i64, loc: i64) -> SqlTriggerRow {
    let name = db.tbl_names.get(tid)
    if !db_has_trigger(db, name, event) { return 0 as SqlTriggerRow }
    let n = db.tbl_col_count[tid]
    var row = trigger_row(event, tid, n)
    if loc >= 0 {
        let bid = loc >> BLK_SHIFT
        let s = loc & BLK_MASK
        let base = db.blk_cell_base[bid] + s
        for c in 0..n {
            let cell = base + c * BLK_SIZE
            row.old_tags[c] = db.cell_tags[cell]
            row.old_vals[c] = db.cell_vals[cell]
            row.new_tags[c] = db.cell_tags[cell]
            row.new_vals[c] = db.cell_vals[cell]
        }
        row.old_tags[n] = SQLITE_INT
        row.old_vals[n] = db.row_ids[db.blk_row_base[bid] + s]
        row.new_tags[n] = SQLITE_INT
        row.new_vals[n] = row.old_vals[n]
    }
    row
}

fn db_trigger_insert(db: Sqlite, tid: i64, tags: Vec, vals: Vec) -> SqlTriggerRow {
    var row = db_trigger_row(db, tid, SK_INSERT, -1)
    if row == 0 { return row }
    let n = row.width
    for i in 0..n { row.new_tags[i] = tags[i]; row.new_vals[i] = vals[i] }
    // Before automatic rowid allocation SQLite exposes -1 to BEFORE INSERT.
    let pk = db.tbl_pk_col[tid]
    row.new_tags[n] = SQLITE_INT
    row.new_vals[n] = -1
    if pk >= 0 {
        if row.new_tags[pk] == SQLITE_NULL { row.new_tags[pk] = SQLITE_INT; row.new_vals[pk] = -1 }
        row.new_vals[n] = row.new_vals[pk]
    }
    row
}

fn db_trigger_update(db: Sqlite, tid: i64, loc: i64, cols: Vec, tags: Vec, vals: Vec) -> SqlTriggerRow {
    db_trigger_update_n(db, tid, loc, cols, tags, vals, cols.len())
}

fn db_trigger_update_n(db: Sqlite, tid: i64, loc: i64, cols: Vec, tags: Vec, vals: Vec, explicit_n: i64) -> SqlTriggerRow {
    var row = db_trigger_row(db, tid, SK_UPDATE, loc)
    if row == 0 { return row }
    for i in 0..cols.len() {
        let c = cols[i]
        if i < explicit_n { row.changed[c] = 1 }
        row.new_tags[c] = tags[i]
        row.new_vals[c] = vals[i]
        if c == db.tbl_pk_col[tid] { row.new_vals[row.width] = vals[i] }
    }
    row
}

fn trigger_applies(db: Sqlite, tr: SqlTrigger, row: SqlTriggerRow, timing: i64) -> bool {
    if tr.timing != timing || tr.event != row.event { return false }
    if row.owner >= 0 {
        if db_find_table(db, tr.table_lower) != row.owner { return false }
    } else if db_find_view(db, tr.table_lower) != -1 - row.owner { return false }
    if tr.update_of.len() == 0 { return true }
    for i in 0..row.width {
        if row.changed[i] != 0 {
            for j in 0..tr.update_of.len() {
                if row.owner >= 0 {
                    if db.col_names_lower.get(db.tbl_col_start[row.owner] + i) == tr.update_of.get(j) { return true }
                } else if str_eq_ci(row.names.get(i), tr.update_of.get(j)) { return true }
            }
        }
    }
    false
}

fn db_trigger_when(mut db: Sqlite, tr: SqlTrigger) -> bool {
    if tr.when_expr < 0 { return true }
    var scope = if tr.query_count > 0 { sql_plan_empty("") } else { 0 as SqlPlan }
    if tr.query_count > 0 { scope.query_count = tr.query_count }
    var args = if tr.query_count > 0 { sql_query_bindings(scope, sql_params_new(0)) } else { sql_params_new(0) }
    defer { if tr.query_count > 0 { sql_release_results(mut args.results) } }
    var ctx = eval_ctx_new(db, tr.ep, args)
    defer { sql_drop_ctx(mut ctx) }
    ev_eval(mut ctx, tr.when_expr)
    db.last_code == SQLITE_OK && ev_is_truthy(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
}

// A trigger step belongs to the outer statement's undo mark. In particular
// foreign keys are checked after the entire trigger chain, not between steps.
fn db_trigger_step(mut db: Sqlite, mut step: SqlPlan) {
    var args = sql_query_bindings(step, sql_params_new(0))
    defer { if step.query_count > 0 { sql_release_results(mut args.results) } }
    if step.kind != SK_SELECT { db.fk_cascaded = true }
    let _ = db_run_plan(mut db, mut step, args)
}

fn db_trigger_execute(mut db: Sqlite, row: SqlTriggerRow, id: i64) {
    if !db.recursive_triggers {
        for i in 0..db.trigger_stack.len() { if db.trigger_stack[i] == id { return } }
    }
    if db.trigger_stack.len() >= 64 {
        db_set_err(mut db, SQLITE_ERROR, "too many levels of trigger recursion")
        return
    }
    let previous_row = db.trigger_row
    let previous_id = db.last_rowid
    let previous_changes = db.last_changes
    db.trigger_row = (__mem.ptr_of(row) as SqlTriggerRow)
    db.trigger_stack.push(id)
    defer {
        let _ = db.trigger_stack.pop()
        db.trigger_row = previous_row
        db.last_rowid = previous_id
        db.last_changes = previous_changes
    }
    if !db_trigger_when(mut db, db.triggers[id]) { return }
    // A step may add triggers, which moves the list but not the steps of this one
    let steps = (__mem.ptr_of(db.triggers[id].steps) as Vec[SqlPlanSlot])
    for i in 0..steps.len() {
        var step = steps[i].plan
        db_trigger_step(mut db, mut step)
        if db.last_code != SQLITE_OK { return }
    }
}

fn db_trigger_fire(mut db: Sqlite, row: SqlTriggerRow, timing: i64) -> bool {
    if row == 0 { return true }
    var id = db.triggers.len()
    while id > 0 {
        id -= 1
        if db.trigger_dropped[id] == 0 && trigger_applies(db, db.triggers[id], row, timing) {
            db_trigger_execute(mut db, row, id)
            if db.trigger_raise == TR_IGNORE {
                db.trigger_raise = 0
                db_clear_err(mut db)
                return false
            }
            if db.last_code != SQLITE_OK { return false }
        }
    }
    true
}

fn db_trigger_delete(mut db: Sqlite, tid: i64, loc: i64, fire: bool) -> bool {
    let r = db.blk_row_base[loc >> BLK_SHIFT] + (loc & BLK_MASK)
    if db.row_alive[r] == 0 { return false }
    var row = 0 as SqlTriggerRow
    if fire && db.triggers.len() > 0 {
        row = db_trigger_row(db, tid, SK_DELETE, loc)
        if !db_trigger_fire(mut db, row, TR_BEFORE) || db.row_alive[r] == 0 { return false }
    }
    db_delete_row_loc(mut db, tid, loc)
    if row != 0 && db.last_code == SQLITE_OK { let _ = db_trigger_fire(mut db, row, TR_AFTER) }
    true
}

fn ev_trigger_value(mut ctx: EvalCtx, e: i64) {
    let row = ctx.db.trigger_row
    let is_new = ctx.ep.a[e] != 0
    let name = ctx.ep.s.get(e)
    if row == 0 || (is_new && row.event == SK_DELETE) || (!is_new && row.event == SK_INSERT) {
        ev_failure(mut ctx, "unavailable trigger column: " + ctx.ep.s2.get(e) + "." + name)
        return
    }
    var col: i64 = -1
    if row.owner >= 0 { col = db_find_col(ctx.db, row.owner, name) }
    else {
        for i in 0..row.width { if str_eq_ci(row.names.get(i), name) { col = i; break } }
    }
    if col < 0 && (row.owner < 0 || ctx.db.tbl_without_rowid[row.owner] == 0) && (name == "rowid" || name == "oid" || name == "_rowid_") { col = row.width }
    if col < 0 {
        ev_failure(mut ctx, "unknown trigger column: " + ctx.ep.s2.get(e) + "." + name)
        return
    }
    ctx.out_src = 0
    ctx.out_tag = if is_new { row.new_tags[col] } else { row.old_tags[col] }
    ctx.out_val = if is_new { row.new_vals[col] } else { row.old_vals[col] }
}

fn db_find_trigger(db: Sqlite, name: str) -> i64 {
    let id = db.trigger_name_map.get_or(name, -1)
    if id >= 0 && db.trigger_dropped[id] == 0 { return id }
    -1
}

fn db_create_trigger(mut db: Sqlite, plan: SqlPlan) -> bool {
    var tr = plan.trigger
    if db_find_trigger(db, tr.name_lower) >= 0 {
        if plan.if_not_exists { return true }
        db_set_err(mut db, SQLITE_ERROR, "trigger already exists: " + tr.name)
        return false
    }
    let view = db_find_view(db, tr.table_lower)
    if view < 0 && db_find_table(db, tr.table_lower) < 0 {
        db_set_err(mut db, SQLITE_ERROR, "no such table: " + tr.table)
        return false
    }
    if (view >= 0) != (tr.timing == TR_INSTEAD) {
        db_set_err(mut db, SQLITE_ERROR, "INSTEAD OF triggers require views; BEFORE and AFTER triggers require tables")
        return false
    }
    tr.table = if view >= 0 { db.views[view].plan.ddl_name } else { db.tbl_names.get(db_find_table(db, tr.table_lower)) }
    let id = db.triggers.len()
    // The plan keeps the trigger too, and may run again
    db.triggers.push((__mem.ptr_of(tr) as SqlTrigger))
    db.trigger_dropped.push(0)
    db.trigger_name_map.insert(tr.name_lower, id)
    db_log_undo(mut db, UNDO_TRIGGER, id, 1, 0, 0)
    db.schema_gen += 1
    db.dirty = true
    true
}

fn db_drop_trigger(mut db: Sqlite, id: i64) {
    db_log_undo(mut db, UNDO_TRIGGER, id, 0, 0, 0)
    db.trigger_dropped[id] = 1
    db.schema_gen += 1
    db.dirty = true
}

fn db_drop_table_triggers(mut db: Sqlite, table_lower: str) {
    for i in 0..db.triggers.len() {
        if db.trigger_dropped[i] == 0 && db.triggers[i].table_lower == table_lower { db_drop_trigger(mut db, i) }
    }
}

fn db_create_view(mut db: Sqlite, plan: SqlPlan) -> bool {
    let key = plan.table_name
    if db_find_table(db, key) >= 0 || db_find_view(db, key) >= 0 {
        if plan.if_not_exists { return true }
        db_set_err(mut db, SQLITE_ERROR, "table or view already exists: " + key)
        return false
    }
    let ix = db.idx_name_map.get_or(key, -1)
    if ix >= 0 && db.idx_dropped[ix] == 0 {
        db_set_err(mut db, SQLITE_ERROR, "index already exists: " + key)
        return false
    }
    let id = db.views.len()
    db.views.push(SqlPlanSlot { plan: (__mem.ptr_of(plan) as SqlPlan) })
    db.view_hidden.push(0)
    db.view_names.insert(key, id)
    db_log_undo(mut db, UNDO_VIEW, id, 1, 0, 0)
    db.schema_gen += 1
    db.dirty = true
    true
}

// Views run against the caller's snapshot but have their own lexical scope.
// In particular, a WITH clause outside the view must not capture its sources.
fn db_view_rows(mut db: Sqlite, id: i64) -> SqlRows {
    let view = db.views[id].plan
    for i in 0..db.view_stack.len() {
        if db.view_stack[i] == id {
            db_set_err(mut db, SQLITE_ERROR, "circular view definition: " + view.ddl_name)
            return sqlite_rows_empty()
        }
    }
    if db.view_stack.len() >= 64 {
        db_set_err(mut db, SQLITE_ERROR, "too many nested views")
        return sqlite_rows_empty()
    }
    db.view_stack.push(id)
    defer { let _ = db.view_stack.pop() }
    let args = sql_query_bindings(view, sql_params_new(0))
    db.view_runs.push(SqlViewRun { results: (__mem.ptr_of(args.results) as SqlMaterializations) })
    var rows = db_nested_query(mut db, view.view_query, args)
    if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
    if view.target_cols.len() != 0 {
        if view.target_cols.len() != rows.ncols {
            db_set_err(mut db, SQLITE_ERROR, "view column count does not match query: " + view.ddl_name)
            return sqlite_rows_empty()
        }
        rows.col_name_map.clear()
        for i in 0..rows.ncols {
            let name = view.target_cols.get(i)
            rows.col_names.set(i, name)
            rows.col_name_map.insert(str.to_lower(name), i)
        }
    }
    sql_unique_columns(mut rows)
    rows
}

fn db_exec_create_table(mut db: Sqlite, plan: SqlPlan, raw_sql: str) -> bool {
    let tname = plan.table_name
    let existing = db.idx_name_map.get_or(tname, -1)
    if !plan.valid || plan.ddl_col_names.len() == 0 || (existing >= 0 && db.idx_dropped[existing] == 0) {
        db_set_err(mut db, SQLITE_ERROR, "invalid table definition or conflicting index name: " + tname)
        return false
    }
    if db_find_table(db, tname) >= 0 || db_find_view(db, tname) >= 0 {
        if plan.if_not_exists { return true }
        db_set_err(mut db, SQLITE_ERROR, str.concat("table already exists: ", tname))
        return false
    }
    let tid = db.tbl_names.len()
    let cs = db.col_names.len()
    let nc = plan.ddl_col_names.len()
    var pk_col: i64 = -1
    let unique_cols = plan.ddl_index_cols
    var i: i64 = 0
    while i < nc {
        let cn = plan.ddl_col_names.get(i)
        let aff = plan.ddl_col_affs[i]
        let fl = plan.ddl_col_flags[i]
        let def_e = plan.ddl_col_def_exprs[i]
        var dtag: i64 = SQLITE_NULL
        var dval: i64 = 0
        if def_e >= 0 {
            let dk = plan.ep.kind[def_e]
            if dk == EX_INT { dtag = SQLITE_INT; dval = plan.ep.a[def_e] }
            else if dk == EX_REAL { dtag = SQLITE_REAL; dval = plan.ep.a[def_e] }
            else if dk == EX_STR { dtag = SQLITE_TEXT; dval = db_intern_str(mut db, plan.ep.s.get(def_e)) }
        }
        var def_expr_id: i64 = -1
        if (fl & CF_DYN_DEFAULT) != 0 && def_e >= 0 {
            def_expr_id = db_register_dyn_default(mut db, plan, def_e)
        }
        if dtag != SQLITE_NULL {
            // Apply the declared affinity even to defaults materialized while
            // decoding a row written before ALTER TABLE ADD COLUMN.
            var out = Vec.zeroed(1)
            dval = db_coerce_declared(mut db, aff, dtag, dval, mut out)
            dtag = out[0]
        }
        if (fl & CF_ROWID) != 0 { pk_col = i }
        db.col_names.push(cn)
        db.col_names_lower.push(str.to_lower(cn))
        db.col_types.push(plan.ddl_col_types.get(i))
        db.col_defaults.push(plan.ddl_col_defaults.get(i))
        db.col_aff.push(aff)
        db.col_flags.push(fl)
        db.col_def_tag.push(dtag)
        db.col_def_val.push(dval)
        db.col_def_expr.push(def_expr_id)
        i += 1
    }

    db.tbl_names.push(plan.ddl_name)
    db.tbl_sql.push(str.trim(raw_sql))
    db.tbl_dropped.push(0)
    db.tbl_col_start.push(cs)
    db.tbl_col_count.push(nc)
    db.tbl_pk_col.push(pk_col)
    db.tbl_without_rowid.push(if plan.ddl_without_rowid { 1 } else { 0 })
    db.tbl_is_temp.push(if plan.ddl_temp { 1 } else { 0 })
    let program = db_compile_checks(mut db, plan)
    db.tbl_checks.push(program)
    db.tbl_fk_start.push(db.fks.len())
    db.tbl_fk_count.push(plan.ddl_fks.len())
    i = 0
    while i < plan.ddl_fks.len() { db.fks.push(sql_fk_clone(plan.ddl_fks[i])); i += 1 }
    db.tbl_next_rowid.push(1)
    db.tbl_row_count.push(0)
    db.tbl_total_slots.push(0)
    db.tbl_has_deletes.push(0)
    db.tbl_seq_pk.push(1)
    db.row_indexes.push(SqlRowIndex { entries: 0 as HashMap })
    db.tbl_first_blk.push(-1)
    db.tbl_last_blk.push(-1)
    db.tbl_blk_count.push(0)
    db.tbl_name_map.insert(tname, tid)
    db_log_undo(mut db, UNDO_TABLE, tid, 1, 0, 0)
    db.schema_gen += 1
    db.dirty = true

    // Auto-create unique indexes for UNIQUE / non-integer PK columns
    i = 0
    while i < unique_cols.len() {
        let uc = unique_cols[i]
        let auto_name = str.concat("sqlite_autoindex_", str.concat(plan.ddl_name, str.concat("_", str.from_i64(i + 1))))
        if !db_create_index_internal(mut db, auto_name, tid, uc, true, "") { return false }
        i += 1
    }
    true
}

fn db_bind_index_ep(mut db: Sqlite, tid: i64, mut ep: ExprPool) -> bool {
    let tname = str.to_lower(db.tbl_names.get(tid))
    let cs = db.tbl_col_start[tid]
    for e in 0..ep.kind.len() {
        if ep.kind[e] == EX_COL {
            let cname = ep.s.get(e)
            let owner = ep.s2.get(e)
            if str.len(owner) > 0 && owner != tname {
                db_set_err(mut db, SQLITE_ERROR, "unknown table in index expression: " + owner)
                return false
            }
            let ci = db_find_col(db, tid, cname)
            if ci < 0 {
                db_set_err(mut db, SQLITE_ERROR, "no such column: " + cname)
                return false
            }
            ep.kind[e] = EX_CHECK_COL
            ep.a[e] = ci
            ep.b[e] = db.col_aff[cs + ci]
            ep.c[e] = (db.col_flags[cs + ci] >> CF_COLL_SHIFT) & 3
        }
    }
    true
}

fn db_build_index_key(mut db: Sqlite, tid: i64, plan: SqlPlan) -> SqlIndexKey {
    let n = plan.target_cols.len()
    var cols = Vec.with_capacity(n)
    var coll = Vec.with_capacity(n)
    var exprs = Vec.with_capacity(n)
    var has_expr = false
    for i in 0..n {
        let ex = if i < plan.ddl_idx_exprs.len() { plan.ddl_idx_exprs[i] } else { -1 }
        if ex >= 0 {
            has_expr = true
            cols.push(-2)
            exprs.push(ex)
            let c = if i < plan.ddl_coll.len() && plan.ddl_coll[i] > 0 { plan.ddl_coll[i] } else { COLL_BINARY }
            coll.push(c)
        } else {
            let name = plan.target_cols.get(i)
            let ci = db_find_col(db, tid, name)
            if ci < 0 { db_set_err(mut db, SQLITE_ERROR, "no such column: " + name); return sql_index_key(false) }
            cols.push(ci)
            exprs.push(-1)
            let c = if i < plan.ddl_coll.len() && plan.ddl_coll[i] > 0 { plan.ddl_coll[i] } else { db_col_coll(db, tid, ci) }
            coll.push(c)
        }
    }
    var ep = 0 as ExprPool
    if has_expr || plan.where_expr >= 0 {
        ep = plan.ep
        if !db_bind_index_ep(mut db, tid, mut ep) { return sql_index_key(false) }
    }
    var desc_copy = Vec.with_capacity(plan.ddl_desc.len())
    for i in 0..plan.ddl_desc.len() { desc_copy.push(plan.ddl_desc[i]) }
    SqlIndexKey {
        cols: take cols, desc: take desc_copy, coll: take coll,
        exprs: take exprs, where_expr: plan.where_expr, ep: (__mem.ptr_of(ep) as ExprPool), has_expr: has_expr, primary: false,
    }
}

fn db_create_named_index(mut db: Sqlite, tid: i64, plan: SqlPlan, sql: str) -> bool {
    let definition = db_build_index_key(mut db, tid, plan)
    if db.last_code != SQLITE_OK { return false }
    db_create_index_internal(mut db, plan.ddl_name, tid, definition, plan.is_unique, sql)
}

fn db_create_index_internal(mut db: Sqlite, idx_name: str, tid: i64, definition: SqlIndexKey, is_unique: bool, raw_sql: str) -> bool {
    let col = definition.cols[0]
    let special = sql_idx_is_special(definition)
    let key = str.to_lower(idx_name)
    if db_find_table(db, key) >= 0 || db_find_view(db, key) >= 0 {
        db_set_err(mut db, SQLITE_ERROR, "index name conflicts with table: " + idx_name)
        return false
    }
    let existing = db.idx_name_map.get_or(key, -1)
    if existing >= 0 && db.idx_dropped[existing] == 0 {
        return false
    }
    let iid = db.idx_names.len()
    db.idx_names.push(idx_name)
    db.idx_sql.push(str.trim(raw_sql))
    db.idx_dropped.push(0)
    db.idx_tid.push(tid)
    db.idx_keys.push(sql_index_key_clone(definition))
    let heads = if definition.cols.len() > 1 || special { HashMap.with_capacity(db.tbl_row_count[tid] + 16) } else { 0 as HashMap }
    db.multi_heads.push(SqlRowIndex { entries: heads })
    db.idx_col.push(col)
    db.idx_unique.push(if is_unique { 1 } else { 0 })
    db.idx_name_map.insert(key, iid)
    db_log_undo(mut db, UNDO_INDEX, iid, 1, 0, 0)

    // Populate index over all existing alive rows
    var bid = db.tbl_first_blk[tid]
    while bid >= 0 {
        let cnt = db.blk_count[bid]
        let cbase = db.blk_cell_base[bid] + (if col >= 0 { col * BLK_SIZE } else { 0 })
        let rbase = db.blk_row_base[bid]
        var s: i64 = 0
        while s < cnt {
            if db.row_alive[rbase + s] != 0 {
                let loc = (bid << BLK_SHIFT) | s
                let none = 0 as Vec[i64]
                if special {
                    let base = db_loc_base(db, loc)
                    if db_idx_row_matches(db, definition, tid, base, none, none) {
                        if is_unique && db_multi_probe(db, iid, base, none, none, loc) >= 0 {
                            db.idx_dropped[iid] = 1
                            db_set_err(mut db, SQLITE_CONSTRAINT, str.concat("UNIQUE constraint failed building index ", idx_name))
                            return false
                        }
                        db_multi_insert(mut db, iid, loc, false)
                    }
                } else {
                    let tag = db.cell_tags[cbase + s]
                    let val = db.cell_vals[cbase + s]
                    if is_unique && (if definition.cols.len() == 1 { db_idx_check_unique_conflict(db, iid, col, tag, val, loc) }
                                     else { db_multi_probe(db, iid, db_loc_base(db, loc), none, none, loc) }) >= 0 {
                        db.idx_dropped[iid] = 1
                        db_set_err(mut db, SQLITE_CONSTRAINT, str.concat("UNIQUE constraint failed building index ", idx_name))
                        return false
                    }
                    db_idx_insert_row(mut db, iid, loc, tag, val)
                    if definition.cols.len() > 1 { db_multi_insert(mut db, iid, loc, false) }
                }
            }
            s += 1
        }
        bid = db.blk_next[bid]
    }
    db.schema_gen += 1
    db.dirty = true
    true
}

// ===========================================================================
// 6. SQLite file reader and writer
// ===========================================================================

struct SqliteReader {
    pub file: Bytes,
    pub page_size: i64,   // Physical stride, including reserved bytes.
    pub usable: i64,      // Bytes available to SQLite on each page.
    pub seen: Bytes,
    largest_root: i64,
    pub types: StrVec,
    pub names: StrVec,
    pub tables: StrVec,
    pub roots: Vec[i64],
    pub sqls: StrVec,
    pub count: i64,
    pub last_rid: i64,
    pub last_loc: i64,
    pub leaf_depth: i64,
    skipped: i64, // overflow pages of values that stay on disk
}

// Auto-vacuum pointer maps occupy page 2 and every (usable/5 + 1)th
// page thereafter. Only the map that would cover the lock byte moves.
const PTR_ROOT: i64 = 1
const PTR_FREE: i64 = 2
const PTR_OVERFLOW: i64 = 3
const PTR_CONTINUATION: i64 = 4
const PTR_CHILD: i64 = 5

fn sqlite_map_page(pg: i64, size: i64, usable: i64) -> i64 {
    let stride = usable / 5 + 1
    let base = (pg - 2) / stride * stride + 2
    if base == 0x40000000 / size + 1 { base + 1 } else { base }
}

fn sqlite_map_entry(pg: i64, size: i64, usable: i64) -> i64 {
    let map = sqlite_map_page(pg, size, usable)
    (map - 1) * size + (pg - map - 1) * 5
}

// A page can belong to only one B-tree, overflow chain or freelist.
// Validate back-links as each forward edge is followed.
fn sqlite_claim_page(mut reader: SqliteReader, pg: i64, kind: i64, parent: i64) -> bool {
    if pg <= 0 || pg >= reader.seen.len() || reader.seen[pg] != 0 { return false }
    if reader.largest_root != 0 && pg != 1 {
        if (pg <= reader.largest_root) != (kind == PTR_ROOT) { return false }
        let at = sqlite_map_entry(pg, reader.page_size, reader.usable)
        if reader.file[at] != kind || reader.file.read_u32_be(at+1) != parent { return false }
    }
    reader.seen[pg] = 1
    true
}

fn sqlite_read_freelist(mut db: Sqlite, mut reader: SqliteReader) -> bool {
    let file = reader.file
    var pg = file.read_u32_be(32)
    var remaining = file.read_u32_be(36)
    while pg != 0 {
        if !sqlite_claim_page(mut reader, pg, PTR_FREE, 0) || !db_page(mut db, pg) { return false }
        let base = (pg - 1) * reader.page_size
        let n = file.read_u32_be(base + 4)
        if n > (reader.usable - 8) / 4 || n >= remaining { return false }
        var i: i64 = 0
        while i < n {
            if !sqlite_claim_page(mut reader, file.read_u32_be(base + 8 + i * 4), PTR_FREE, 0) { return false }
            i += 1
        }
        remaining -= n + 1
        pg = file.read_u32_be(base)
    }
    remaining == 0
}

// SQLite's payload fractions use the usable page size, even on page one.
// The 4-byte overflow pointer, when needed, follows these local bytes.
fn sqlite_local_payload(usable: i64, total: i64, is_index: bool) -> i64 {
    let max_local = if is_index { ((usable - 12) * 64 / 255) - 23 } else { usable - 35 }
    if total <= max_local { return total }
    let min_local = ((usable - 12) * 32 / 255) - 23
    let k = min_local + ((total - min_local) % (usable - 4))
    if k <= max_local { k } else { min_local }
}

// Return the end of the local cell, or -1 for a truncated or invalid payload.
fn sqlite_read_overflow_payload(
    mut db: Sqlite, mut reader: SqliteReader, pos: i64, page_end: i64, total: i64, is_index: bool, mut out: Bytes
) -> i64 {
    out.clear()
    let file = reader.file
    let usable = reader.usable
    if total <= 0 || total > file.len() || pos >= page_end { return -1 }
    let local_sz = sqlite_local_payload(usable, total, is_index)
    if total == local_sz || pos + local_sz + 4 > page_end { return -1 }
    out.push_bytes_slice(file, pos, local_sz)
    var pg = file.read_u32_be(pos + local_sz)
    var rem = total - local_sz
    var parent = pos / reader.page_size + 1
    var kind = PTR_OVERFLOW
    while rem > 0 {
        if !sqlite_claim_page(mut reader, pg, kind, parent) || !db_page(mut db, pg) { return -1 }
        parent = pg
        kind = PTR_CONTINUATION
        let base = (pg - 1) * reader.page_size
        let take_n = if rem > usable - 4 { usable - 4 } else { rem }
        out.push_bytes_slice(file, base + 4, take_n)
        rem -= take_n
        pg = file.read_u32_be(base)
    }
    if pg != 0 { return -1 }
    pos + local_sz + 4
}

fn sqlite_push_utf8_cp(mut out: Bytes, cp: i64) {
    if cp < 0x80 {
        out.push(cp)
    } else if cp < 0x800 {
        out.push(0xc0 | (cp >> 6))
        out.push(0x80 | (cp & 0x3f))
    } else if cp < 0x10000 {
        out.push(0xe0 | (cp >> 12))
        out.push(0x80 | ((cp >> 6) & 0x3f))
        out.push(0x80 | (cp & 0x3f))
    } else {
        out.push(0xf0 | (cp >> 18))
        out.push(0x80 | ((cp >> 12) & 0x3f))
        out.push(0x80 | ((cp >> 6) & 0x3f))
        out.push(0x80 | (cp & 0x3f))
    }
}

fn sqlite_utf16_to_utf8(src: Bytes, off: i64, len: i64, be: bool) -> Bytes {
    var out = Bytes.with_capacity(len)
    var i: i64 = 0
    while i + 1 < len {
        let u = if be { (src[off + i] << 8) | src[off + i + 1] } else { src[off + i] | (src[off + i + 1] << 8) }
        i += 2
        if u >= 0xd800 && u <= 0xdbff && i + 1 < len {
            let u2 = if be { (src[off + i] << 8) | src[off + i + 1] } else { src[off + i] | (src[off + i + 1] << 8) }
            if u2 >= 0xdc00 && u2 <= 0xdfff {
                i += 2
                sqlite_push_utf8_cp(mut out, 0x10000 + ((u - 0xd800) << 10) + (u2 - 0xdc00))
                continue
            }
            sqlite_push_utf8_cp(mut out, 0xfffd)
        } else if u >= 0xdc00 && u <= 0xdfff {
            sqlite_push_utf8_cp(mut out, 0xfffd)
        } else {
            sqlite_push_utf8_cp(mut out, u)
        }
    }
    out
}

fn sqlite_push_utf16_unit(mut out: Bytes, u: i64, be: bool) {
    if be { out.push((u >> 8) & 0xff); out.push(u & 0xff) }
    else { out.push(u & 0xff); out.push((u >> 8) & 0xff) }
}

fn sqlite_utf8_to_utf16(src: Bytes, off: i64, len: i64, be: bool) -> Bytes {
    var out = Bytes.with_capacity(len * 2)
    var i: i64 = 0
    while i < len {
        let b0 = src[off + i]
        var cp: i64 = b0
        if b0 < 0x80 {
            i += 1
        } else if (b0 & 0xe0) == 0xc0 && i + 1 < len {
            cp = ((b0 & 0x1f) << 6) | (src[off + i + 1] & 0x3f)
            i += 2
        } else if (b0 & 0xf0) == 0xe0 && i + 2 < len {
            cp = ((b0 & 0x0f) << 12) | ((src[off + i + 1] & 0x3f) << 6) | (src[off + i + 2] & 0x3f)
            i += 3
        } else if (b0 & 0xf8) == 0xf0 && i + 3 < len {
            cp = ((b0 & 0x07) << 18) | ((src[off + i + 1] & 0x3f) << 12) | ((src[off + i + 2] & 0x3f) << 6) | (src[off + i + 3] & 0x3f)
            i += 4
        } else {
            cp = 0xfffd
            i += 1
        }
        if cp >= 0x10000 {
            let v = cp - 0x10000
            sqlite_push_utf16_unit(mut out, 0xd800 + (v >> 10), be)
            sqlite_push_utf16_unit(mut out, 0xdc00 + (v & 0x3ff), be)
        } else {
            sqlite_push_utf16_unit(mut out, cp, be)
        }
    }
    out
}

// Read header and body with separate cursors over a bounded record. Inline
// records borrow the original page and overflow records use the page scratch.
// Check each serial type and payload width before consuming its data.
fn sqlite_decode_record(mut db: Sqlite, rec: Bytes, start: i64, end: i64, ncols: i64,
                        mut rtags: Vec, mut rvals: Vec, mut vlen: Vec) -> bool {
    sqlite_decode_part(mut db, rec, start, end, end, ncols, -1, 0, mut rtags, mut rvals, mut vlen)
}

// A row of a table that is read page by page. Large values stay on disk, and so
// do the overflow pages unless they hold something else. Returns the end of the
// cell, or -1.
fn sqlite_decode_cold(mut db: Sqlite, mut reader: SqliteReader, pos: i64, page_end: i64, total: i64, ncols: i64, tid: i64, rid: i64,
                      mut rtags: Vec, mut rvals: Vec, mut vlen: Vec) -> i64 {
    let usable = reader.usable
    let local = sqlite_local_payload(usable, total, false)
    let cell_end = pos + local + (if local < total { 4 } else { 0 })
    if total <= 0 || total > reader.file.len() || cell_end > page_end { return -1 }
    let bytes = db.big_blobs.len()
    let count = db.big_blob_off.len()
    if sqlite_decode_part(mut db, reader.file, pos, pos + total, pos + local, ncols, tid, rid, mut rtags, mut rvals, mut vlen) {
        if local < total {
            let pg = reader.file.read_u32_be(pos + local)
            if pg < 2 || pg >= reader.seen.len() { return -1 }
            reader.skipped += (total - local + usable - 5) / (usable - 4)
        }
        return cell_end
    }
    db_big_rewind(mut db, bytes, count)
    if local == total { return -1 }
    var payload = Bytes.new()
    let next = sqlite_read_overflow_payload(mut db, mut reader, pos, page_end, total, false, mut payload)
    if next < 0 || !sqlite_decode_part(mut db, payload, 0, total, total, ncols, tid, rid, mut rtags, mut rvals, mut vlen) { return -1 }
    next
}

// Only the bytes before `have` of the record up to `end` are there. Fails if a value
// other than a large one is beyond it. `cold` is the table, or -1 to keep everything.
fn sqlite_decode_part(mut db: Sqlite, rec: Bytes, start: i64, end: i64, have: i64, ncols: i64, cold: i64, rid: i64,
                      mut rtags: Vec, mut rvals: Vec, mut vlen: Vec) -> bool {
    rtags.clear(); rvals.clear()
    let size = sqlite_read_varint(rec, start, have, mut vlen)
    if vlen[0] == 0 || size <= vlen[0] || size > have - start { return false }
    let header_end = start + size
    var hp = start + vlen[0]
    var dp = header_end
    while hp < header_end {
        let st = sqlite_read_varint(rec, hp, header_end, mut vlen)
        if vlen[0] == 0 || st < 0 || st == 10 || st == 11 || rtags.len() >= ncols { return false }
        hp += vlen[0]
        let width = if st <= 4 { st } else if st == 5 { 6 } else if st <= 7 { 8 } else if st < 12 { 0 } else { (st - 12) >> 1 }
        if width > end - dp { return false }
        if cold >= 0 && st >= 12 && width >= DB_COLD_VALUE {
            if width > SQLITE_MAX_LENGTH { db_too_big(mut db); return false }
            let idx = db.big_blob_off.len()
            db.big_blob_off.push(-1)
            db.big_blob_len.push(width)
            while db.big_key.len() <= idx { db.big_key.push(-1); db.big_rid.push(0) }
            db.big_key[idx] = (cold << 16) | rtags.len()
            db.big_rid[idx] = rid
            rtags.push(if (st & 1) != 0 { SQLITE_TEXT } else { SQLITE_BLOB })
            rvals.push(SLAB_BIG_BIT | idx)
            dp += width
            continue
        }
        if width > have - dp && width > 0 { return false }
        if st == 0 {
            rtags.push(SQLITE_NULL); rvals.push(0)
        } else if st == 8 {
            rtags.push(SQLITE_INT); rvals.push(0)
        } else if st == 9 {
            rtags.push(SQLITE_INT); rvals.push(1)
        } else if st == 1 {
            var v = rec[dp]
            if v >= 128 { v -= 256 }
            dp += 1
            rtags.push(SQLITE_INT); rvals.push(v)
        } else if st == 2 {
            var v = rec.read_u16_be(dp)
            if v >= 32768 { v -= 65536 }
            dp += 2
            rtags.push(SQLITE_INT); rvals.push(v)
        } else if st == 3 {
            var v = (rec[dp] << 16) | (rec[dp + 1] << 8) | rec[dp + 2]
            if v >= 0x800000 { v -= 0x1000000 }
            dp += 3
            rtags.push(SQLITE_INT); rvals.push(v)
        } else if st == 4 {
            var v = rec.read_u32_be(dp)
            if v >= 0x80000000 { v -= 0x100000000 }
            dp += 4
            rtags.push(SQLITE_INT); rvals.push(v)
        } else if st == 5 {
            var v = (rec[dp] << 40) | (rec[dp + 1] << 32) | (rec[dp + 2] << 24) |
                    (rec[dp + 3] << 16) | (rec[dp + 4] << 8) | rec[dp + 5]
            if v >= 0x800000000000 { v -= 0x1000000000000 }
            dp += 6
            rtags.push(SQLITE_INT); rvals.push(v)
        } else if st == 6 {
            let v = rec.read_u64_be(dp)
            dp += 8
            rtags.push(SQLITE_INT); rvals.push(v)
        } else if st == 7 {
            let v = rec.read_u64_be(dp)
            dp += 8
            rtags.push(SQLITE_REAL); rvals.push(v)
        } else if st >= 12 {
            let blen = (st - 12) >> 1
            if blen > SQLITE_MAX_LENGTH { db_too_big(mut db); return false }
            let is_text = (st & 1) != 0
            var sref: i64 = 0
            if is_text && db.encoding > 1 {
                let u8 = sqlite_utf16_to_utf8(rec, dp, blen, db.encoding == 3)
                sref = db_intern_bytes(mut db, u8, 0, u8.len())
            } else {
                sref = db_intern_bytes(mut db, rec, dp, blen)
            }
            dp += blen
            rtags.push(if is_text { SQLITE_TEXT } else { SQLITE_BLOB })
            rvals.push(sref)
        } else {
            rtags.push(SQLITE_NULL); rvals.push(0)
        }
    }
    dp == end
}

fn db_without_rowid_pk(db: Sqlite, tid: i64) -> i64 {
    for j in 0..db.idx_tid.len() {
        if db.idx_tid[j] == tid && db.idx_dropped[j] == 0 && db.idx_keys[j].primary { return j }
    }
    -1
}

fn db_without_rowid_extra_cols(db: Sqlite, tid: i64, key: SqlIndexKey) -> Vec[i64] {
    var extra = Vec.new()
    if key.primary {
        let nc = db.tbl_col_count[tid]
        let cs = db.tbl_col_start[tid]
        for ci in 0..nc {
            if (db.col_flags[cs + ci] & CF_VIRTUAL) != 0 { continue }
            if !db_key_contains(key, ci) { extra.push(ci) }
        }
        return extra
    }
    let pk_iid = db_without_rowid_pk(db, tid)
    if pk_iid < 0 { return extra }
    let pk_key = db.idx_keys[pk_iid]
    for k in 0..pk_key.cols.len() {
        let pcol = pk_key.cols[k]
        let pcoll = if k < pk_key.coll.len() { pk_key.coll[k] } else { COLL_BINARY }
        var covered = false
        for j in 0..key.cols.len() {
            if key.cols[j] == pcol {
                let kcoll = if j < key.coll.len() { key.coll[j] } else { COLL_BINARY }
                if kcoll == pcoll { covered = true; break }
            }
        }
        if !covered { extra.push(pcol) }
    }
    extra
}

// Collect schema entries, import table rows, or check one index against its table.
fn sqlite_accept_record(
    mut db: Sqlite, mut reader: SqliteReader, tid: i64, iid: i64, rid: i64, tags: Vec, vals: Vec
) -> bool {
    if iid == -2 {
        // WITHOUT ROWID table B-tree record: [pk_cols..., non_pk_non_virtual_cols...]
        let pk_iid = db_without_rowid_pk(db, tid)
        if pk_iid < 0 { return false }
        let pk_key = (__mem.ptr_of(db.idx_keys[pk_iid]) as SqlIndexKey)
        let extra = db_without_rowid_extra_cols(db, tid, pk_key)
        let pkn = pk_key.cols.len()
        if tags.len() < pkn || tags.len() > pkn + extra.len() { return false }
        let nc = db.tbl_col_count[tid]
        let cs = db.tbl_col_start[tid]
        var rtags = Vec.with_capacity(nc)
        var rvals = Vec.with_capacity(nc)
        for ci in 0..nc { rtags.push(SQLITE_NULL); rvals.push(0) }
        for k in 0..pkn {
            let col = pk_key.cols[k]
            rtags[col] = tags[k]
            rvals[col] = vals[k]
        }
        for k in 0..extra.len() {
            let col = extra[k]
            if pkn + k < tags.len() {
                rtags[col] = tags[pkn + k]
                rvals[col] = vals[pkn + k]
            } else {
                let fl = db.col_flags[cs + col]
                if (fl & (CF_PK | CF_UNIQUE | CF_STORED)) != 0 { return false }
                rtags[col] = db.col_def_tag[cs + col]
                rvals[col] = db.col_def_val[cs + col]
            }
        }
        for ci in 0..nc {
            if rtags[ci] == SQLITE_INT && db.col_aff[cs + ci] == AFF_REAL {
                rtags[ci] = SQLITE_REAL
                rvals[ci] = math.f64_to_bits(rvals[ci] as f64)
            }
        }
        let loc = db_insert_row_raw(mut db, tid, false, 0, rtags, rvals, CONF_ABORT)
        if loc < 0 { return false }
        if reader.count > 0 {
            if sqlite_index_key_cmp(db, pk_key, reader.last_rid, loc) >= 0 { return false }
        }
        reader.last_rid = loc
        reader.count += 1
        return true
    }
    if iid >= 0 {
        let key = db.idx_keys[iid]
        let n = key.cols.len()
        if db.tbl_without_rowid[tid] != 0 {
            let pk_iid = db_without_rowid_pk(db, tid)
            if pk_iid < 0 { return false }
            let pk_key = db.idx_keys[pk_iid]
            let extra = db_without_rowid_extra_cols(db, tid, key)
            if tags.len() != n + extra.len() { return false }
            let nc = db.tbl_col_count[tid]
            var pk_tags = Vec.zeroed(nc)
            var pk_vals = Vec.zeroed(nc)
            for k in 0..n {
                if key.cols[k] >= 0 {
                    pk_tags[key.cols[k]] = tags[k]
                    pk_vals[key.cols[k]] = vals[k]
                }
            }
            for k in 0..extra.len() {
                pk_tags[extra[k]] = tags[n + k]
                pk_vals[extra[k]] = vals[n + k]
            }
            let loc = db_unique_probe(db, pk_iid, pk_tags, pk_vals)
            if loc < 0 { return false }
            let base = db.blk_cell_base[loc >> BLK_SHIFT] + (loc & BLK_MASK)
            let none = 0 as Vec[i64]
            if key.where_expr >= 0 && !db_idx_row_matches(db, key, tid, base, none, none) { return false }
            var ctx = 0 as EvalCtx
            defer { sql_drop_ctx_all(mut ctx) }
            if key.has_expr {
                ctx = eval_ctx_no_params(db, key.ep)
                ctx.check_row = db_idx_make_check_row(db, tid, base, none, none)
            }
            var has_null = false
            for i in 0..n {
                if tags[i] == SQLITE_NULL { has_null = true }
                if tags[i] == SQLITE_REAL && math.is_nan(math.f64_from_bits(vals[i])) { return false }
                let col = key.cols[i]
                if col >= 0 {
                    let c = base + col * BLK_SIZE
                    if sqlite_val_cmp(db, tags[i], vals[i], db.cell_tags[c], db.cell_vals[c]) != 0 { return false }
                } else {
                    ctx.tmp_slab.clear()
                    ev_eval(mut ctx, key.exprs[i])
                    if db_eval_pair_cmp(db, ctx, tags[i], vals[i], 0, ctx, ctx.out_tag, ctx.out_val, ctx.out_src, COLL_BINARY) != 0 { return false }
                }
            }
            for k in 0..extra.len() {
                let c = base + extra[k] * BLK_SIZE
                if sqlite_val_cmp(db, tags[n + k], vals[n + k], db.cell_tags[c], db.cell_vals[c]) != 0 { return false }
            }
            if reader.count > 0 {
                let prev = reader.last_rid
                let cmp = sqlite_index_key_cmp(db, key, prev, loc)
                if cmp > 0 { return false }
                if cmp == 0 {
                    if db.idx_unique[iid] != 0 && !has_null { return false }
                    if sqlite_index_key_cmp(db, pk_key, prev, loc) >= 0 { return false }
                }
            }
            reader.last_rid = loc
            reader.count += 1
            return true
        }
        if tags.len() != n + 1 || tags[n] != SQLITE_INT { return false }
        let loc = db_pk_lookup(db, tid, vals[n])
        if loc < 0 { return false }
        let base = db.blk_cell_base[loc >> BLK_SHIFT] + (loc & BLK_MASK)
        let none = 0 as Vec[i64]
        if key.where_expr >= 0 && !db_idx_row_matches(db, key, tid, base, none, none) { return false }
        var ctx = 0 as EvalCtx
        defer { sql_drop_ctx_all(mut ctx) }
        if key.has_expr {
            ctx = eval_ctx_no_params(db, key.ep)
            ctx.check_row = db_idx_make_check_row(db, tid, base, none, none)
        }
        var has_null = false
        for i in 0..n {
            if tags[i] == SQLITE_NULL { has_null = true }
            if tags[i] == SQLITE_REAL && math.is_nan(math.f64_from_bits(vals[i])) { return false }
            let col = key.cols[i]
            if col >= 0 {
                let c = base + col * BLK_SIZE
                if sqlite_val_cmp(db, tags[i], vals[i], db.cell_tags[c], db.cell_vals[c]) != 0 { return false }
            } else {
                ctx.tmp_slab.clear()
                ev_eval(mut ctx, key.exprs[i])
                if db_eval_pair_cmp(db, ctx, tags[i], vals[i], 0, ctx, ctx.out_tag, ctx.out_val, ctx.out_src, COLL_BINARY) != 0 { return false }
            }
        }
        if reader.count > 0 {
            let prev = reader.last_loc
            if prev < 0 { return false }
            let cmp = sqlite_index_key_cmp(db, key, prev, loc)
            if cmp > 0 || (cmp == 0 && (reader.last_rid >= vals[n] || (db.idx_unique[iid] != 0 && !has_null))) { return false }
        }
        reader.last_rid = vals[n]
        reader.last_loc = loc
    } else {
        if reader.count > 0 && rid <= reader.last_rid { return false }
        reader.last_rid = rid
        if tid < 0 {
            if tags[0] != SQLITE_TEXT || tags[1] != SQLITE_TEXT || tags[2] != SQLITE_TEXT ||
               tags[3] != SQLITE_INT || (tags[4] != SQLITE_TEXT && tags[4] != SQLITE_NULL) { return false }
            let typ = db_read_slab_str(db, vals[0])
            let name = db_read_slab_str(db, vals[1])
            let table = db_read_slab_str(db, vals[2])
            let sql = if tags[4] == SQLITE_TEXT { db_read_slab_str(db, vals[4]) } else { "" }
            if str.len(typ) != db_slab_len(db, vals[0]) || str.len(name) != db_slab_len(db, vals[1]) ||
               str.len(table) != db_slab_len(db, vals[2]) ||
               (tags[4] == SQLITE_TEXT && str.len(sql) != db_slab_len(db, vals[4])) { return false }
            if !str.is_valid_utf8(sql) || !str.is_valid_utf8(name) || !str.is_valid_utf8(table) ||
               (tags[4] == SQLITE_TEXT && str.len(sql) == 0) { return false }
            if typ != "table" && typ != "index" && typ != "view" && typ != "trigger" {
                db_set_err(mut db, SQLITE_ERROR, "unsupported SQLite schema object: " + typ)
                return false
            }
            if typ == "view" || typ == "trigger" {
                if vals[3] != 0 || sql == "" || (typ == "view" && name != table) { return false }
            } else if vals[3] <= 1 || vals[3] >= reader.seen.len() { return false }
            reader.types.push(typ)
            reader.names.push(str.to_lower(name))
            reader.tables.push(str.to_lower(table))
            reader.roots.push(vals[3])
            reader.sqls.push(sql)
        } else {
            let pk = db.tbl_pk_col[tid]
            if pk >= 0 && tags[pk] != SQLITE_NULL { return false }
            if db_insert_row_raw(mut db, tid, true, rid, tags, vals, CONF_ABORT) < 0 { return false }
        }
    }
    reader.count += 1
    true
}

fn sqlite_walk_btree(mut db: Sqlite, mut reader: SqliteReader, pg: i64, tid: i64, iid: i64, depth: i64, parent: i64) -> bool {
    if depth > 32 || !sqlite_claim_page(mut reader, pg, if depth == 0 { PTR_ROOT } else { PTR_CHILD }, parent) { return false }
    if !db_page(mut db, pg) { return false }
    if depth == 0 { reader.count = 0; reader.leaf_depth = -1 }
    let cold = db.pages.size != 0 && iid == -1 && db_cold_table(db, tid)
    let file = reader.file
    let usable = reader.usable
    let base = (pg - 1) * reader.page_size
    let end = base + usable
    let hdr = if pg == 1 { 100 } else { base }
    let kind = file[hdr]
    let is_wr_tbl = iid == -2
    let is_index = iid >= 0 || is_wr_tbl
    let interior = kind == 5 || kind == 2
    if is_index {
        if kind != 2 && kind != 10 { return false }
    } else if kind != 5 && kind != 13 { return false }
    if !interior {
        if reader.leaf_depth >= 0 && reader.leaf_depth != depth { return false }
        reader.leaf_depth = depth
    }
    let ptrs = hdr + (if interior { 12 } else { 8 })
    let n = file.read_u16_be(hdr + 3)
    var top = file.read_u16_be(hdr + 5)
    if top == 0 { top = 65536 }
    if top > usable || ptrs + 2 * n > base + top || file[hdr + 7] > 60 { return false }
    if n == 0 && (depth != 0 || (interior && pg != 1)) { return false }

    // Bound freeblocks and cells to this page and reject overlapping ranges.
    let max_inline = if is_index { ((usable - 12) * 64 / 255) - 23 } else { usable - 35 }
    var unclaimed = usable - top
    var free = file.read_u16_be(hdr + 1)
    // Packed leaves grow down from the page end. Their occupied suffix
    // needs only one boundary. Allocate a bitmap for fragmented ranges.
    var suffix = usable
    var used = if free == 0 { Bytes.new() } else { Bytes.zeroed(usable) }
    while free != 0 {
        if free < top || free + 4 > usable { return false }
        let next = file.read_u16_be(base + free)
        let len = file.read_u16_be(base + free + 2)
        if len < 4 || free + len > usable || (next != 0 && next < free + len) { return false }
        unclaimed -= len
        var j = free
        while j < free + len { used[j] = 1; j += 1 }
        free = next
    }
    var ncols: i64 = 0
    if is_wr_tbl {
        let cs = db.tbl_col_start[tid]
        for ci in 0..db.tbl_col_count[tid] {
            if (db.col_flags[cs + ci] & CF_VIRTUAL) == 0 { ncols += 1 }
        }
    } else if iid >= 0 {
        if db.tbl_without_rowid[tid] != 0 {
            ncols = db.idx_keys[iid].cols.len() + db_without_rowid_extra_cols(db, tid, db.idx_keys[iid]).len()
        } else {
            ncols = db.idx_keys[iid].cols.len() + 1
        }
    } else if tid < 0 { ncols = 5 } else { ncols = db.tbl_col_count[tid] }
    var disk_cols = ncols
    if tid >= 0 && !is_index {
        disk_cols = 0
        let cs = db.tbl_col_start[tid]
        for ci in 0..ncols {
            if (db.col_flags[cs + ci] & CF_VIRTUAL) == 0 { disk_cols += 1 }
        }
    }
    // Fast packed-leaf loader for ordinary integer/NULL rowid tables (zero per-row calls or PK lookups!).
    if !interior && !is_index && tid >= 0 && disk_cols == ncols && ncols <= 8 && free == 0 &&
       db.tbl_without_rowid[tid] == 0 && db.tbl_checks[tid] < 0 && db.tx_depth == 0 && !db_has_generated(db, tid) {
        let cs = db.tbl_col_start[tid]
        var simple = (db.col_flags[cs] & CF_STRICT) == 0
        if simple {
            for ci in 0..ncols {
                if db.col_aff[cs + ci] == AFF_REAL { simple = false; break }
            }
        }
        if simple {
            for ii in 0..db.idx_tid.len() {
                if db.idx_dropped[ii] == 0 && db.idx_tid[ii] == tid { simple = false; break }
            }
        }
        if simple {
            let pkc = db.tbl_pk_col[tid]
            var nn_mask: i64 = 0
            for ci in 0..ncols {
                if ci != pkc && (db.col_flags[cs + ci] & CF_NOT_NULL) != 0 { nn_mask = nn_mask | (1 << ci) }
            }
            let fptr = __mem.load_i64(__mem.ptr_of(file), 0)
            let tg_buf = __mem.stack_alloc(64)
            let vl_buf = __mem.stack_alloc(64)
            var fvlen = 0 as Vec[i64]
            var fpayload = 0 as Bytes
            var ftags = 0 as Vec[i64]
            var fvals = 0 as Vec[i64]
            var bid = db.tbl_last_blk[tid]
            if bid < 0 || db.blk_count[bid] >= BLK_SIZE { bid = db_alloc_block(mut db, tid) }
            var slot = db.blk_count[bid]
            var cbase = db.blk_cell_base[bid]
            var rbase = db.blk_row_base[bid]
            var vals_ptr = __mem.load_i64(__mem.ptr_of(db.cell_vals), 0)
            var tags_ptr = __mem.load_i64(__mem.ptr_of(db.cell_tags), 0)
            var rids_ptr = __mem.load_i64(__mem.ptr_of(db.row_ids), 0)
            var alive_ptr = __mem.load_i64(__mem.ptr_of(db.row_alive), 0)
            var seq_pk = db.tbl_seq_pk[tid]
            var total_slots = db.tbl_total_slots[tid]
            var row_count = db.tbl_row_count[tid]
            var next_rowid = db.tbl_next_rowid[tid]
            var last_rid = reader.last_rid
            var rcount = reader.count
            let fast_2col = ncols == 2 && pkc == 0
            let nn1 = (nn_mask & 2) != 0
            var i: i64 = 0
            // Ultra-tight bulk path when an entire packed 2-column integer leaf fits
            // inside the current PAX block with contiguous sequential rowids.
            if hint.likely(fast_2col && seq_pk != 0 && slot + n <= BLK_SIZE && used.len() == 0 && n > 0) {
                let start_slot = slot
                let p_rids = rids_ptr + (rbase + start_slot) * 8
                let p_c0 = vals_ptr + (cbase + start_slot) * 8
                let p_c1 = vals_ptr + (cbase + BLK_SIZE + start_slot) * 8
                var expect_rid = total_slots + 1
                var cur_suf = suffix
                var ok_bulk = true
                var bi_idx: i64 = 0
                while bi_idx < n {
                    let offset = (__mem.load_u8(fptr, ptrs + bi_idx * 2) << 8) | __mem.load_u8(fptr, ptrs + bi_idx * 2 + 1)
                    if hint.unlikely(offset < top || offset >= cur_suf) { ok_bulk = false; break }
                    var pos = base + offset
                    let plen = __mem.load_u8(fptr, pos)
                    if hint.unlikely(plen >= 128 || plen < 3) { ok_bulk = false; break }
                    pos += 1
                    var rid: i64 = 0
                    let r0 = __mem.load_u8(fptr, pos)
                    if r0 < 128 { rid = r0; pos += 1 }
                    else {
                        let r1 = __mem.load_u8(fptr, pos + 1)
                        if r1 < 128 { rid = ((r0 & 127) << 7) | r1; pos += 2 }
                        else {
                            let r2 = __mem.load_u8(fptr, pos + 2)
                            if r2 < 128 { rid = ((r0 & 127) << 14) | ((r1 & 127) << 7) | r2; pos += 3 }
                            else { ok_bulk = false; break }
                        }
                    }
                    if hint.unlikely(rid != expect_rid || pos + plen != base + cur_suf ||
                                     __mem.load_u8(fptr, pos) != 3 || __mem.load_u8(fptr, pos + 1) != 0) {
                        ok_bulk = false; break
                    }
                    let st = __mem.load_u8(fptr, pos + 2)
                    let vp = pos + 3
                    let rem = plen - 3
                    var v1: i64 = 0
                    if st == 5 && rem == 6 {
                        var h = __mem.load_u8(fptr, vp)
                        if h >= 128 { h -= 256 }
                        h = (h << 8) | __mem.load_u8(fptr, vp + 1)
                        v1 = (h << 32) | (__cpu.bswap32(__mem.load_u32(fptr, vp + 2)) & 0xFFFFFFFF)
                    } else if st == 4 && rem == 4 {
                        var v = __cpu.bswap32(__mem.load_u32(fptr, vp)) & 0xFFFFFFFF
                        if v >= 0x80000000 { v -= 0x100000000 }
                        v1 = v
                    } else if st == 2 && rem == 2 {
                        var v = (__mem.load_u8(fptr, vp) << 8) | __mem.load_u8(fptr, vp + 1)
                        if v >= 32768 { v -= 65536 }
                        v1 = v
                    } else if st == 1 && rem == 1 {
                        var v = __mem.load_u8(fptr, vp)
                        if v >= 128 { v -= 256 }
                        v1 = v
                    } else if st == 3 && rem == 3 {
                        var v = __mem.load_u8(fptr, vp)
                        if v >= 128 { v -= 256 }
                        v1 = (v << 16) | (__mem.load_u8(fptr, vp + 1) << 8) | __mem.load_u8(fptr, vp + 2)
                    } else if st == 6 && rem == 8 {
                        v1 = __cpu.bswap64(__mem.load_i64(fptr, vp))
                    } else if st == 8 && rem == 0 {
                        v1 = 0
                    } else if st == 9 && rem == 0 {
                        v1 = 1
                    } else {
                        ok_bulk = false; break
                    }
                    __mem.store_i64(p_rids, bi_idx * 8, rid)
                    __mem.store_i64(p_c0, bi_idx * 8, rid)
                    __mem.store_i64(p_c1, bi_idx * 8, v1)
                    cur_suf = offset
                    expect_rid += 1
                    bi_idx += 1
                }
                if hint.likely(bi_idx > 0) {
                    __mem.memset(alive_ptr + rbase + start_slot, 1, bi_idx)
                    __mem.memset(tags_ptr + cbase + start_slot, SQLITE_INT, bi_idx)
                    __mem.memset(tags_ptr + cbase + BLK_SIZE + start_slot, SQLITE_INT, bi_idx)
                    unclaimed -= suffix - cur_suf
                    suffix = cur_suf
                    slot = start_slot + bi_idx
                    total_slots += bi_idx
                    row_count += bi_idx
                    last_rid = expect_rid - 1
                    rcount += bi_idx
                    if last_rid >= next_rowid && last_rid < 9223372036854775807 { next_rowid = last_rid + 1 }
                    else if last_rid == 9223372036854775807 { next_rowid = last_rid }
                    i = bi_idx
                }
                if hint.likely(ok_bulk && i == n) {
                    db.blk_count[bid] = slot
                    db.tbl_total_slots[tid] = total_slots
                    db.tbl_row_count[tid] = row_count
                    db.tbl_next_rowid[tid] = next_rowid
                    db.last_rowid = last_rid
                    reader.last_rid = last_rid
                    reader.count = rcount
                    return unclaimed == file[hdr + 7]
                }
            }
            while i < n {
                let offset = (__mem.load_u8(fptr, ptrs + i * 2) << 8) | __mem.load_u8(fptr, ptrs + i * 2 + 1)
                if hint.unlikely(offset < top || offset >= usable) { return false }
                var pos = base + offset
                // Inline 1-2 byte varint for payload length
                var plen: i64 = 0
                if hint.likely(pos < end) {
                    let b0 = __mem.load_u8(fptr, pos)
                    if hint.likely(b0 < 128) { plen = b0; pos += 1 }
                    else if pos + 1 < end {
                        let b1 = __mem.load_u8(fptr, pos + 1)
                        if b1 < 128 { plen = ((b0 & 127) << 7) | b1; pos += 2 }
                        else {
                            if fvlen == 0 { fvlen = Vec.zeroed(1) }
                            plen = sqlite_read_varint(file, pos, end, mut fvlen)
                            if fvlen[0] == 0 { return false }
                            pos += fvlen[0]
                        }
                    } else { return false }
                } else { return false }
                // Inline 1-3 byte varint for rowid
                var rid: i64 = 0
                if hint.likely(pos < end) {
                    let b0 = __mem.load_u8(fptr, pos)
                    if b0 < 128 { rid = b0; pos += 1 }
                    else if pos + 1 < end {
                        let b1 = __mem.load_u8(fptr, pos + 1)
                        if b1 < 128 { rid = ((b0 & 127) << 7) | b1; pos += 2 }
                        else if pos + 2 < end {
                            let b2 = __mem.load_u8(fptr, pos + 2)
                            if b2 < 128 { rid = ((b0 & 127) << 14) | ((b1 & 127) << 7) | b2; pos += 3 }
                            else {
                                if fvlen == 0 { fvlen = Vec.zeroed(1) }
                                rid = sqlite_read_varint(file, pos, end, mut fvlen)
                                if fvlen[0] == 0 { return false }
                                pos += fvlen[0]
                            }
                        } else { return false }
                    } else { return false }
                } else { return false }
                if hint.unlikely(plen <= 0 || pos >= end) { return false }
                var fast_done = false
                if hint.likely(fast_2col && plen <= max_inline && plen <= end - pos && __mem.load_u8(fptr, pos) == 3 && __mem.load_u8(fptr, pos + 1) == 0) {
                    let st = __mem.load_u8(fptr, pos + 2)
                    var ok2 = true
                    var t1: i64 = SQLITE_INT
                    var v1: i64 = 0
                    let vp = pos + 3
                    let rem = plen - 3
                    if st == 5 && rem == 6 {
                        var h = __mem.load_u8(fptr, vp)
                        if h >= 128 { h -= 256 }
                        h = (h << 8) | __mem.load_u8(fptr, vp + 1)
                        v1 = (h << 32) | (__cpu.bswap32(__mem.load_u32(fptr, vp + 2)) & 0xFFFFFFFF)
                    } else if st == 4 && rem == 4 {
                        var v = __cpu.bswap32(__mem.load_u32(fptr, vp)) & 0xFFFFFFFF
                        if v >= 0x80000000 { v -= 0x100000000 }
                        v1 = v
                    } else if st == 2 && rem == 2 {
                        var v = (__mem.load_u8(fptr, vp) << 8) | __mem.load_u8(fptr, vp + 1)
                        if v >= 32768 { v -= 65536 }
                        v1 = v
                    } else if st == 1 && rem == 1 {
                        var v = __mem.load_u8(fptr, vp)
                        if v >= 128 { v -= 256 }
                        v1 = v
                    } else if st == 3 && rem == 3 {
                        var v = __mem.load_u8(fptr, vp)
                        if v >= 128 { v -= 256 }
                        v1 = (v << 16) | (__mem.load_u8(fptr, vp + 1) << 8) | __mem.load_u8(fptr, vp + 2)
                    } else if st == 6 && rem == 8 {
                        v1 = __cpu.bswap64(__mem.load_i64(fptr, vp))
                    } else if st == 8 && rem == 0 {
                        v1 = 0
                    } else if st == 9 && rem == 0 {
                        v1 = 1
                    } else if st == 0 && rem == 0 && !nn1 {
                        t1 = SQLITE_NULL
                    } else {
                        ok2 = false
                    }
                    if hint.likely(ok2) {
                        if hint.unlikely(rcount > 0 && rid <= last_rid) { return false }
                        last_rid = rid
                        rcount += 1
                        if rid >= next_rowid && rid < 9223372036854775807 { next_rowid = rid + 1 }
                        else if rid == 9223372036854775807 { next_rowid = rid }
                        if hint.unlikely(slot >= BLK_SIZE) {
                            db.blk_count[bid] = slot
                            bid = db_alloc_block(mut db, tid)
                            slot = 0
                            cbase = db.blk_cell_base[bid]
                            rbase = db.blk_row_base[bid]
                            vals_ptr = __mem.load_i64(__mem.ptr_of(db.cell_vals), 0)
                            tags_ptr = __mem.load_i64(__mem.ptr_of(db.cell_tags), 0)
                            rids_ptr = __mem.load_i64(__mem.ptr_of(db.row_ids), 0)
                            alive_ptr = __mem.load_i64(__mem.ptr_of(db.row_alive), 0)
                        }
                        __mem.store_i64(rids_ptr, (rbase + slot) * 8, rid)
                        __mem.store_u8(alive_ptr, rbase + slot, 1)
                        let idx0 = cbase + slot
                        let idx1 = cbase + BLK_SIZE + slot
                        __mem.store_u8(tags_ptr, idx0, SQLITE_INT)
                        __mem.store_i64(vals_ptr, idx0 * 8, rid)
                        __mem.store_u8(tags_ptr, idx1, t1)
                        __mem.store_i64(vals_ptr, idx1 * 8, v1)
                        let loc = (bid << BLK_SHIFT) | slot
                        slot += 1
                        total_slots += 1
                        row_count += 1
                        if hint.likely(seq_pk != 0) {
                            if hint.unlikely(rid != total_slots) {
                                db.blk_count[bid] = slot
                                db.tbl_total_slots[tid] = total_slots
                                db.tbl_row_count[tid] = row_count
                                db_materialize_pk_map(mut db, tid)
                                seq_pk = 0
                            }
                        } else {
                            db_pk_insert_entry(mut db, tid, rid, loc)
                        }
                        pos += plen
                        fast_done = true
                    }
                } else if hint.likely(!fast_2col && plen <= max_inline && plen <= end - pos) {
                    let rec_start = pos
                    let rec_end = pos + plen
                    let hlen = __mem.load_u8(fptr, rec_start)
                    if hint.likely(hlen >= 1 && hlen < 128 && hlen <= plen && hlen == 1 + ncols) {
                        var all_int = true
                        var vp = rec_start + hlen
                        var ci: i64 = 0
                        while ci < ncols {
                            let st = __mem.load_u8(fptr, rec_start + 1 + ci)
                            if st == 0 {
                                __mem.store_i64(tg_buf, ci * 8, SQLITE_NULL)
                                __mem.store_i64(vl_buf, ci * 8, 0)
                            } else if st == 8 {
                                __mem.store_i64(tg_buf, ci * 8, SQLITE_INT)
                                __mem.store_i64(vl_buf, ci * 8, 0)
                            } else if st == 9 {
                                __mem.store_i64(tg_buf, ci * 8, SQLITE_INT)
                                __mem.store_i64(vl_buf, ci * 8, 1)
                            } else if st >= 1 && st <= 6 {
                                let w = if st <= 4 { st } else if st == 5 { 6 } else { 8 }
                                if hint.unlikely(vp + w > rec_end) { all_int = false; break }
                                var v = __mem.load_u8(fptr, vp)
                                if v >= 128 { v -= 256 }
                                var bi: i64 = 1
                                while bi < w {
                                    v = (v << 8) | __mem.load_u8(fptr, vp + bi)
                                    bi += 1
                                }
                                __mem.store_i64(tg_buf, ci * 8, SQLITE_INT)
                                __mem.store_i64(vl_buf, ci * 8, v)
                                vp += w
                            } else {
                                all_int = false
                                break
                            }
                            ci += 1
                        }
                        if hint.likely(all_int && vp == rec_end) {
                            if hint.unlikely(rcount > 0 && rid <= last_rid) { return false }
                            if hint.unlikely(pkc >= 0 && __mem.load_i64(tg_buf, pkc * 8) != SQLITE_NULL) { return false }
                            if nn_mask != 0 {
                                var ck: i64 = 0
                                while ck < ncols {
                                    if ((nn_mask >> ck) & 1) != 0 && __mem.load_i64(tg_buf, ck * 8) == SQLITE_NULL { return false }
                                    ck += 1
                                }
                            }
                            last_rid = rid
                            rcount += 1
                            if rid >= next_rowid && rid < 9223372036854775807 { next_rowid = rid + 1 }
                            else if rid == 9223372036854775807 { next_rowid = rid }
                            if hint.unlikely(slot >= BLK_SIZE) {
                                db.blk_count[bid] = slot
                                bid = db_alloc_block(mut db, tid)
                                slot = 0
                                cbase = db.blk_cell_base[bid]
                                rbase = db.blk_row_base[bid]
                                vals_ptr = __mem.load_i64(__mem.ptr_of(db.cell_vals), 0)
                                tags_ptr = __mem.load_i64(__mem.ptr_of(db.cell_tags), 0)
                                rids_ptr = __mem.load_i64(__mem.ptr_of(db.row_ids), 0)
                                alive_ptr = __mem.load_i64(__mem.ptr_of(db.row_alive), 0)
                            }
                            __mem.store_i64(rids_ptr, (rbase + slot) * 8, rid)
                            __mem.store_u8(alive_ptr, rbase + slot, 1)
                            var cc: i64 = 0
                            while cc < ncols {
                                let idx = cbase + cc * BLK_SIZE + slot
                                if cc == pkc {
                                    __mem.store_u8(tags_ptr, idx, SQLITE_INT)
                                    __mem.store_i64(vals_ptr, idx * 8, rid)
                                } else {
                                    __mem.store_u8(tags_ptr, idx, __mem.load_i64(tg_buf, cc * 8))
                                    __mem.store_i64(vals_ptr, idx * 8, __mem.load_i64(vl_buf, cc * 8))
                                }
                                cc += 1
                            }
                            let loc = (bid << BLK_SHIFT) | slot
                            slot += 1
                            total_slots += 1
                            row_count += 1
                            if hint.likely(seq_pk != 0) {
                                if hint.unlikely(rid != total_slots) {
                                    db.blk_count[bid] = slot
                                    db.tbl_total_slots[tid] = total_slots
                                    db.tbl_row_count[tid] = row_count
                                    db_materialize_pk_map(mut db, tid)
                                    seq_pk = 0
                                }
                            } else {
                                db_pk_insert_entry(mut db, tid, rid, loc)
                            }
                            pos = rec_end
                            fast_done = true
                        }
                    }
                }
                if hint.unlikely(!fast_done) {
                    db.blk_count[bid] = slot
                    db.tbl_total_slots[tid] = total_slots
                    db.tbl_row_count[tid] = row_count
                    db.tbl_next_rowid[tid] = next_rowid
                    db.last_rowid = last_rid
                    reader.last_rid = last_rid
                    reader.count = rcount
                    if fvlen == 0 { fvlen = Vec.zeroed(1) }
                    if ftags == 0 { ftags = Vec.with_capacity(ncols); fvals = Vec.with_capacity(ncols) }
                    if cold {
                        pos = sqlite_decode_cold(mut db, mut reader, pos, end, plen, disk_cols, tid, rid, mut ftags, mut fvals, mut fvlen)
                        if pos < 0 { return false }
                    } else if plen <= max_inline {
                        if plen > end - pos || !sqlite_decode_record(mut db, file, pos, pos + plen, disk_cols, mut ftags, mut fvals, mut fvlen) { return false }
                        pos += plen
                    } else {
                        if fpayload == 0 { fpayload = Bytes.new() }
                        pos = sqlite_read_overflow_payload(mut db, mut reader, pos, end, plen, false, mut fpayload)
                        if pos < 0 || !sqlite_decode_record(mut db, fpayload, 0, fpayload.len(), disk_cols, mut ftags, mut fvals, mut fvlen) { return false }
                    }
                    if ftags.len() < ncols {
                        if db.tbl_sql.get(tid) == SEQUENCE_SQL { return false }
                        while ftags.len() < ncols {
                            let ci = cs + ftags.len()
                            if (db.col_flags[ci] & (CF_PK | CF_UNIQUE | CF_STORED)) != 0 { return false }
                            ftags.push(db.col_def_tag[ci])
                            fvals.push(db.col_def_val[ci])
                        }
                    }
                    if !sqlite_accept_record(mut db, mut reader, tid, iid, rid, ftags, fvals) { return false }
                    bid = db.tbl_last_blk[tid]
                    slot = db.blk_count[bid]
                    cbase = db.blk_cell_base[bid]
                    rbase = db.blk_row_base[bid]
                    vals_ptr = __mem.load_i64(__mem.ptr_of(db.cell_vals), 0)
                    tags_ptr = __mem.load_i64(__mem.ptr_of(db.cell_tags), 0)
                    rids_ptr = __mem.load_i64(__mem.ptr_of(db.row_ids), 0)
                    alive_ptr = __mem.load_i64(__mem.ptr_of(db.row_alive), 0)
                    seq_pk = db.tbl_seq_pk[tid]
                    total_slots = db.tbl_total_slots[tid]
                    row_count = db.tbl_row_count[tid]
                    next_rowid = db.tbl_next_rowid[tid]
                    last_rid = reader.last_rid
                    rcount = reader.count
                }
                unclaimed -= pos - base - offset
                if hint.unlikely(pos - base > suffix) { return false }
                if hint.likely(used.len() == 0 && pos - base == suffix) {
                    suffix = offset
                } else {
                    if used.len() == 0 { used = Bytes.zeroed(suffix) }
                    var k = offset
                    while k < pos - base {
                        if used[k] != 0 { return false }
                        used[k] = 1
                        k += 1
                    }
                }
                i += 1
            }
            db.blk_count[bid] = slot
            db.tbl_total_slots[tid] = total_slots
            db.tbl_row_count[tid] = row_count
            db.tbl_next_rowid[tid] = next_rowid
            db.last_rowid = last_rid
            reader.last_rid = last_rid
            reader.count = rcount
            return unclaimed == file[hdr + 7]
        }
    }

    let arena_mark = db.blob_arena.len()
    let big_mark = db.big_blobs.len()
    let big_count = db.big_blob_off.len()
    var vlen = Vec.zeroed(1)
    var payload = Bytes.new()
    var tags = Vec.with_capacity(ncols)
    var vals = Vec.with_capacity(ncols)
    var full_tags = if disk_cols < ncols { Vec.with_capacity(ncols) } else { 0 as Vec[i64] }
    var full_vals = if disk_cols < ncols { Vec.with_capacity(ncols) } else { 0 as Vec[i64] }
    var i: i64 = 0
    while i < n {
        let offset = file.read_u16_be(ptrs + i * 2)
        if offset < top || offset >= usable { return false }
        var pos = base + offset
        if interior {
            if pos + 4 >= end { return false }
            let child = file.read_u32_be(pos)
            if !sqlite_walk_btree(mut db, mut reader, child, tid, iid, depth + 1, pg) { return false }
            pos += 4
        }
        if interior && !is_index {
            let key = sqlite_read_varint(file, pos, end, mut vlen)
            if vlen[0] == 0 || key < reader.last_rid { return false }
            pos += vlen[0]
            reader.last_rid = key
        } else {
            let plen = sqlite_read_varint(file, pos, end, mut vlen)
            if vlen[0] == 0 || pos + vlen[0] >= end { return false }
            pos += vlen[0]
            var rid: i64 = 0
            if !is_index {
                rid = sqlite_read_varint(file, pos, end, mut vlen)
                if vlen[0] == 0 || pos + vlen[0] >= end { return false }
                pos += vlen[0]
            }
            if plen <= 0 { return false }
            if cold {
                pos = sqlite_decode_cold(mut db, mut reader, pos, end, plen, disk_cols, tid, rid, mut tags, mut vals, mut vlen)
                if pos < 0 { return false }
            } else if plen <= max_inline {
                if plen > end - pos || !sqlite_decode_record(mut db, file, pos, pos + plen, disk_cols, mut tags, mut vals, mut vlen) { return false }
                pos += plen
            } else {
                pos = sqlite_read_overflow_payload(mut db, mut reader, pos, end, plen, is_index, mut payload)
                if pos < 0 || !sqlite_decode_record(mut db, payload, 0, payload.len(), disk_cols, mut tags, mut vals, mut vlen) { return false }
            }
            // Expand virtual generated columns (absent from disk records) and fill
            // trailing non-virtual defaults for rows written before ALTER TABLE ADD COLUMN.
            if disk_cols < ncols {
                let cs = db.tbl_col_start[tid]
                full_tags.clear()
                full_vals.clear()
                var di: i64 = 0
                let dlen = tags.len()
                for ci in 0..ncols {
                    let fl = db.col_flags[cs + ci]
                    if (fl & CF_VIRTUAL) != 0 {
                        full_tags.push(SQLITE_NULL)
                        full_vals.push(0)
                    } else if di < dlen {
                        full_tags.push(tags[di])
                        full_vals.push(vals[di])
                        di += 1
                    } else {
                        if (fl & (CF_PK | CF_UNIQUE | CF_STORED)) != 0 { return false }
                        full_tags.push(db.col_def_tag[cs + ci])
                        full_vals.push(db.col_def_val[cs + ci])
                    }
                }
                tags.clear(); vals.clear()
                for ci in 0..ncols { tags.push(full_tags[ci]); vals.push(full_vals[ci]) }
            } else if tags.len() < ncols {
                if tid < 0 || is_index || db.tbl_sql.get(tid) == SEQUENCE_SQL { return false }
                let cs = db.tbl_col_start[tid]
                while tags.len() < ncols {
                    let ci = cs + tags.len()
                    if (db.col_flags[ci] & (CF_PK | CF_UNIQUE | CF_STORED)) != 0 { return false }
                    tags.push(db.col_def_tag[ci])
                    vals.push(db.col_def_val[ci])
                }
            }
            // SQLite can encode an integral REAL as an integer on disk.
            if tid >= 0 && iid < 0 {
                let cs = db.tbl_col_start[tid]
                var ci: i64 = 0
                while ci < ncols {
                    if tags[ci] == SQLITE_INT && db.col_aff[cs + ci] == AFF_REAL {
                        tags[ci] = SQLITE_REAL
                        vals[ci] = math.f64_to_bits(vals[ci] as f64)
                    }
                    ci += 1
                }
            }
            if !sqlite_accept_record(mut db, mut reader, tid, iid, rid, tags, vals) { return false }
            // Index values have been verified against the table. Do not
            // retain a second copy of every text and blob key in memory.
            if iid >= 0 {
                if db.blob_arena.len() != arena_mark { db.blob_arena.set_len(arena_mark) }
                if db.big_blob_off.len() != big_count {
                    db_big_rewind(mut db, big_mark, big_count)
                }
            }
        }
        unclaimed -= pos - base - offset
        if pos - base > suffix { return false }
        if used.len() == 0 && pos - base == suffix {
            suffix = offset
        } else {
            if used.len() == 0 { used = Bytes.zeroed(suffix) }
            var k = offset
            while k < pos - base {
                if used[k] != 0 { return false }
                used[k] = 1
                k += 1
            }
        }
        i += 1
    }
    if unclaimed != file[hdr + 7] { return false }
    if interior {
        let child = file.read_u32_be(hdr + 8)
        return sqlite_walk_btree(mut db, mut reader, child, tid, iid, depth + 1, pg)
    }
    true
}

fn sqlite_invalid(mut db: Sqlite, msg: str) -> bool {
    db.valid = false
    db.dirty = false
    if db.last_code == SQLITE_OK { db_set_err(mut db, SQLITE_ERROR, msg) }
    false
}

fn sqlite_signed_header(v: i64) -> i64 {
    if v >= 0x80000000 { return v - 0x100000000 }
    v
}

fn sqlite_load_from_bytes(mut db: Sqlite, file: Bytes) -> bool {
    if file.len() == 0 { return true }
    if file.len() < 100 || !file.slice_eq_str(0, 15, "SQLite format 3") || file[15] != 0 {
        return sqlite_invalid(mut db, "file is not a valid SQLite 3 database")
    }
    var size = file.read_u16_be(16)
    if size == 1 { size = 65536 }
    if size < 512 || (size & (size - 1)) != 0 || file.len() % size != 0 ||
       file.read_u32_be(28) != file.len() / size || file.read_u32_be(24) != file.read_u32_be(92) {
        return sqlite_invalid(mut db, "invalid or truncated SQLite file header")
    }
    if file[18] != file[19] || (file[18] != 1 && file[18] != 2) {
        return sqlite_invalid(mut db, "unsupported SQLite file version")
    }
    let format = file.read_u32_be(44)
    let encoding = file.read_u32_be(56)
    let empty = file[100] == 13 && file.read_u16_be(103) == 0
    let usable = size - file[20]
    let largest = file.read_u32_be(52)
    let incremental = file.read_u32_be(64)
    let enc_ok = encoding == 1 || encoding == 2 || encoding == 3 || (empty && encoding == 0)
    if usable < 480 || file[21] != 64 || file[22] != 32 || file[23] != 32 ||
       (format != 4 && !(empty && format == 0)) || !enc_ok ||
       largest > file.len() / size || (largest == 0 && incremental != 0) {
        return sqlite_invalid(mut db, "unsupported SQLite format, encoding, reserved space or auto-vacuum")
    }
    var reserved: i64 = 72
    while reserved < 92 {
        if file[reserved] != 0 { return sqlite_invalid(mut db, "unsupported SQLite header extension") }
        reserved += 1
    }
    if !db.is_memory { db.journal_mode = if file[18] == 2 { "wal" } else { "delete" } }
    db.page_size = size
    db.encoding = if encoding == 0 { 1 } else { encoding }
    db.auto_vacuum = if largest == 0 { 0 } else if incremental == 0 { 1 } else { 2 }
    db.schema_cookie = file.read_u32_be(40)
    db.loaded_pages = file.len() / size
    db.free_pages = file.read_u32_be(36)
    db.user_version = sqlite_signed_header(file.read_u32_be(60))
    db.application_id = sqlite_signed_header(file.read_u32_be(68))
    var reader = SqliteReader {
        file: file, page_size: size, usable: usable, largest_root: largest, seen: Bytes.zeroed(file.len() / size + 1),
        types: StrVec.new(), names: StrVec.new(), tables: StrVec.new(), roots: Vec.new(), sqls: StrVec.new(),
        count: 0, last_rid: 0, last_loc: -1, leaf_depth: -1, skipped: 0,
    }
    if file.len() >= 65536 && db.pages.size == 0 {
        db.blob_arena.reserve(file.len() / 2)
    }
    let lock_page = 0x40000000 / size + 1
    if lock_page < reader.seen.len() { reader.seen[lock_page] = 1 }
    if largest > 0 {
        let stride = usable / 5 + 1
        var pg = 2
        while pg < reader.seen.len() {
            let map = if pg == lock_page { pg + 1 } else { pg }
            if map >= reader.seen.len() - 1 || largest == map { return sqlite_invalid(mut db, "invalid SQLite pointer map") }
            reader.seen[map] = 1
            pg += stride
        }
        if largest == lock_page { return sqlite_invalid(mut db, "invalid SQLite largest root") }
    }
    if !sqlite_read_freelist(mut db, mut reader) || !sqlite_walk_btree(mut db, mut reader, 1, -1, -1, 0, 0) {
        return sqlite_invalid(mut db, "invalid SQLite freelist or schema B-tree")
    }

    // Create tables first. Only parse CREATE statements in schema records.
    var i: i64 = 0
    while i < reader.types.len() {
        if reader.types.get(i) == "table" {
            let name = reader.names.get(i)
            let sql = reader.sqls.get(i)
            if !str.starts_with(str.to_upper(sql), "CREATE TABLE ") || reader.tables.get(i) != name ||
               db_find_table(db, name) >= 0 || (str.starts_with(name, "sqlite_") && sql != SEQUENCE_SQL && name != "sqlite_stat1") {
                return sqlite_invalid(mut db, "unsupported SQLite table: " + name)
            }
            let plan = sp_parse_stmt_internal(sql, true)
            if !plan.valid || plan.kind != SK_CREATE_TABLE || plan.table_name != name ||
               plan.ddl_col_names.len() == 0 || !db_exec_create_table(mut db, plan, sql) {
                return sqlite_invalid(mut db, "unsupported SQLite table definition: " + name + " " + plan.err)
            }
            let tid = db_find_table(db, name)
            let root_pg = reader.roots[i]
            while db.file_roots.len() <= tid { db.file_roots.push(0) }
            if tid >= 0 { db.file_roots[tid] = root_pg }
            if !db_page(mut db, root_pg) { return sqlite_invalid(mut db, "cannot read SQLite table: " + name) }
            let root_hdr = if root_pg == 1 { 100 } else { (root_pg - 1) * size }
            if tid >= 0 && file.len() >= 65536 && db.tbl_without_rowid[tid] == 0 && root_hdr < file.len() && file[root_hdr] != 13 {
                let nc0 = db.tbl_col_count[tid]
                var est = file.len() / (nc0 * 6 + 2)
                if est > 131072 { est = 131072 }
                est = ((est + BLK_SIZE - 1) / BLK_SIZE) * BLK_SIZE
                if est > BLK_SIZE && db.pages.size == 0 {
                    db.cell_vals.reserve(est * nc0)
                    db.cell_tags.reserve(est * nc0)
                    db.row_ids.reserve(est)
                    db.row_alive.reserve(est)
                }
            }
            let walk_iid = if tid >= 0 && db.tbl_without_rowid[tid] != 0 { -2 } else { -1 }
            if tid < 0 || !sqlite_walk_btree(mut db, mut reader, reader.roots[i], tid, walk_iid, 0, 0) {
                return sqlite_invalid(mut db, "invalid or unsupported SQLite table B-tree: " + name)
            }
        }
        i += 1
    }

    if db_find_table(db, "sqlite_sequence") < 0 {
        i = 0
        while i < db.tbl_names.len() {
            if db_autoincrement(db, i) { return sqlite_invalid(mut db, "missing sqlite_sequence table") }
            i += 1
        }
    }

    for v in 0..reader.types.len() {
        if reader.types.get(v) != "view" { continue }
        let definition = sp_parse_stmt(reader.sqls.get(v))
        if !definition.valid || definition.kind != SK_CREATE_VIEW || definition.if_not_exists ||
           definition.table_name != reader.names.get(v) || !db_create_view(mut db, definition) {
            return sqlite_invalid(mut db, "invalid or unsupported SQLite view: " + reader.names.get(v))
        }
    }

    // NULL SQL is valid only for a matching constraint index created above.
    var auto_indexes = Bytes.zeroed(db.idx_names.len())
    for j in 0..db.idx_names.len() {
        if db.idx_dropped[j] == 0 && db.idx_keys[j].primary && db.tbl_without_rowid[db.idx_tid[j]] != 0 {
            auto_indexes[j] = 1
        }
    }
    i = 0
    while i < reader.types.len() {
        if reader.types.get(i) == "index" {
            let name = reader.names.get(i)
            let table = reader.tables.get(i)
            let tid = db_find_table(db, table)
            let sql = reader.sqls.get(i)
            if tid < 0 || db_find_table(db, name) >= 0 { return sqlite_invalid(mut db, "invalid SQLite index owner") }
            var iid = db.idx_name_map.get_or(name, -1)
            if str.len(sql) == 0 {
                if iid < 0 || iid >= auto_indexes.len() || auto_indexes[iid] != 0 || db.idx_tid[iid] != tid {
                    return sqlite_invalid(mut db, "unsupported SQLite constraint index: " + name)
                }
                auto_indexes[iid] = 1
            } else {
                let prefix = str.to_upper(sql)
                if iid >= 0 || !(str.starts_with(prefix, "CREATE INDEX ") || str.starts_with(prefix, "CREATE UNIQUE INDEX ")) {
                    return sqlite_invalid(mut db, "invalid SQLite index definition: " + name)
                }
                let plan = sp_parse_stmt(sql)
                if !plan.valid || plan.kind != SK_CREATE_INDEX || plan.index_name != name ||
                   plan.table_name != table || plan.target_cols.len() == 0 {
                    return sqlite_invalid(mut db, "unsupported SQLite index: " + name + " " + plan.err)
                }
                if !db_create_named_index(mut db, tid, plan, sql) {
                    return sqlite_invalid(mut db, "cannot build SQLite index: " + name)
                }
                iid = db.idx_names.len() - 1
            }
            var expected_idx_rows = db.tbl_row_count[tid]
            if db.idx_keys[iid].where_expr >= 0 {
                expected_idx_rows = 0
                let none = 0 as Vec[i64]
                var bid2 = db.tbl_first_blk[tid]
                while bid2 >= 0 {
                    let rb = db.blk_row_base[bid2]
                    for s2 in 0..db.blk_count[bid2] {
                        if db.row_alive[rb + s2] != 0 && db_idx_row_matches(db, db.idx_keys[iid], tid, db.blk_cell_base[bid2] + s2, none, none) {
                            expected_idx_rows += 1
                        }
                    }
                    bid2 = db.blk_next[bid2]
                }
            }
            if !sqlite_walk_btree(mut db, mut reader, reader.roots[i], tid, iid, 0, 0) || reader.count != expected_idx_rows {
                return sqlite_invalid(mut db, "invalid SQLite index B-tree: " + name)
            }
            while db.index_roots.len() <= iid { db.index_roots.push(0) }
            db.index_roots[iid] = reader.roots[i]
        }
        i += 1
    }
    // Install trigger programs only after all rows and indexes are loaded.
    // Reconstructing an image must never execute a stored trigger body.
    for t in 0..reader.types.len() {
        if reader.types.get(t) != "trigger" { continue }
        let definition = sp_parse_stmt(reader.sqls.get(t))
        if !definition.valid || definition.kind != SK_CREATE_TRIGGER || definition.if_not_exists ||
           definition.is_explain || definition.trigger.name_lower != reader.names.get(t) ||
           definition.trigger.table_lower != reader.tables.get(t) || !db_create_trigger(mut db, definition) {
            return sqlite_invalid(mut db, "invalid or unsupported SQLite trigger: " + reader.names.get(t))
        }
    }
    i = 0
    while i < auto_indexes.len() {
        if auto_indexes[i] == 0 { return sqlite_invalid(mut db, "missing SQLite constraint index") }
        i += 1
    }
    i = 1
    while i < reader.seen.len() {
        if reader.seen[i] == 0 {
            reader.skipped -= 1
            if reader.skipped < 0 { return sqlite_invalid(mut db, "unreferenced SQLite page") }
        }
        // A rebuild can preserve Apple's empty reservation, but cannot move
        // arbitrary extension data between pages. Check even freelist pages.
        if file[20] == 12 && !db.readonly {
            let end = i * size
            if file.read_u64_be(end - 12) != 0 || file.read_u32_be(end - 4) != 0 { db.readonly = true }
        }
        i += 1
    }
    if reader.skipped != 0 { return sqlite_invalid(mut db, "invalid SQLite overflow page") }
    if file[20] != 0 {
        if file[20] != 12 { db.readonly = true }
        // Keep the source for exact snapshots, independent of the caller's buffer.
        db_drop_image(mut db, file)
        db.file_image = if db.is_memory { file.slice_copy(0, file.len()) } else { (__mem.ptr_of(file) as Bytes) }
    }
    db.dirty = false
    db.last_rowid = 0
    db_clear_err(mut db)
    true
}

// Encodes one cell value into SQLite 3 serial type + body bytes
fn sqlite_serial_type_int(v: i64) -> i64 {
    if v == 0 { return 8 }
    if v == 1 { return 9 }
    if v >= -128 && v <= 127 { return 1 }
    if v >= -32768 && v <= 32767 { return 2 }
    if v >= -8388608 && v <= 8388607 { return 3 }
    if v >= -2147483648 && v <= 2147483647 { return 4 }
    if v >= -140737488355328 && v <= 140737488355327 { return 5 }
    6
}

fn sqlite_push_be_int(mut buf: Bytes, st: i64, v: i64) {
    if st == 1 { buf.push(v & 0xFF); return }
    if st == 2 { buf.push_u16_be(v); return }
    if st == 3 { buf.push_u24_be(v); return }
    if st == 4 { buf.push_u32_be(v); return }
    if st == 5 {
        buf.push((v >> 40) & 0xFF); buf.push((v >> 32) & 0xFF)
        buf.push_u32_be(v)
        return
    }
    if st == 6 { buf.push_u64_be(v) }
}

// Encodes a SQLite 3 record for a table row (setting INTEGER PRIMARY KEY column to NULL
// and omitting VIRTUAL generated columns per the SQLite 3 file format specification).
fn sqlite_encode_table_record(db: Sqlite, tid: i64, bid: i64, slot: i64, mut rec: Bytes, mut hdr: Bytes, mut body: Bytes) {
    hdr.clear(); body.clear(); rec.clear()
    db_big_relax(db)
    let nc = db.tbl_col_count[tid]
    let cs = db.tbl_col_start[tid]
    let pkc = db.tbl_pk_col[tid]
    let cbase = db.blk_cell_base[bid]
    var c: i64 = 0
    while c < nc {
        if (db.col_flags[cs + c] & CF_VIRTUAL) != 0 { c += 1; continue }
        let idx = cbase + c * BLK_SIZE + slot
        let tag = if c == pkc { SQLITE_NULL } else { db.cell_tags[idx] }
        let val = db.cell_vals[idx]
        if tag == SQLITE_NULL {
            sqlite_write_varint(mut hdr, 0)
        } else if tag == SQLITE_INT {
            let st = sqlite_serial_type_int(val)
            sqlite_write_varint(mut hdr, st)
            sqlite_push_be_int(mut body, st, val)
        } else if tag == SQLITE_REAL {
            sqlite_write_varint(mut hdr, 7)
            body.push_u64_be(val)
        } else if tag == SQLITE_TEXT || tag == SQLITE_BLOB {
            let slen = db_slab_len(db, val)
            if tag == SQLITE_TEXT && db.encoding > 1 {
                let src = if slab_ref_is_big(val) { db.big_blobs } else { db.blob_arena }
                let enc16 = sqlite_utf8_to_utf16(src, db_slab_off(db, val), slen, db.encoding == 3)
                sqlite_write_varint(mut hdr, 13 + enc16.len() * 2)
                body.push_bytes(enc16)
            } else {
                let st = (if tag == SQLITE_TEXT { 13 } else { 12 }) + slen * 2
                sqlite_write_varint(mut hdr, st)
                if slen > 0 {
                    if slab_ref_is_big(val) {
                        let bidx = val & SLAB_BIG_MASK
                        body.push_bytes_slice(db.big_blobs, db_big_at(db, bidx), slen)
                    } else {
                        body.push_bytes_slice(db.blob_arena, slab_ref_off(val), slen)
                    }
                }
            }
        }
        c += 1
    }
    var hsz = hdr.len() + sqlite_varint_size(hdr.len() + 1)
    if sqlite_varint_size(hsz) != hsz - hdr.len() {
        hsz = hdr.len() + sqlite_varint_size(hsz)
    }
    sqlite_write_varint(mut rec, hsz)
    rec.push_bytes(hdr)
    rec.push_bytes(body)
}

// Encodes a 5-column sqlite_schema record: (type, name, tbl_name, rootpage, sql)
fn sqlite_encode_schema_record(
    enc_mode: i64, typ: str, name: str, tbl_name: str, rootpage: i64, sql_text: str,
    mut rec: Bytes, mut hdr: Bytes, mut body: Bytes
) {
    hdr.clear(); body.clear(); rec.clear()
    let st3 = sqlite_serial_type_int(rootpage)
    if enc_mode > 1 {
        let be = enc_mode == 3
        let b0 = sqlite_utf8_to_utf16(Bytes.from_str(typ), 0, str.len(typ), be)
        let b1 = sqlite_utf8_to_utf16(Bytes.from_str(name), 0, str.len(name), be)
        let b2 = sqlite_utf8_to_utf16(Bytes.from_str(tbl_name), 0, str.len(tbl_name), be)
        sqlite_write_varint(mut hdr, 13 + b0.len() * 2)
        sqlite_write_varint(mut hdr, 13 + b1.len() * 2)
        sqlite_write_varint(mut hdr, 13 + b2.len() * 2)
        sqlite_write_varint(mut hdr, st3)
        body.push_bytes(b0); body.push_bytes(b1); body.push_bytes(b2)
        sqlite_push_be_int(mut body, st3, rootpage)
        if str.len(sql_text) > 0 {
            let b4 = sqlite_utf8_to_utf16(Bytes.from_str(sql_text), 0, str.len(sql_text), be)
            sqlite_write_varint(mut hdr, 13 + b4.len() * 2)
            body.push_bytes(b4)
        } else {
            sqlite_write_varint(mut hdr, 0)
        }
    } else {
        let l0 = str.len(typ); let l1 = str.len(name); let l2 = str.len(tbl_name)
        let l4 = str.len(sql_text)
        sqlite_write_varint(mut hdr, 13 + l0 * 2)
        sqlite_write_varint(mut hdr, 13 + l1 * 2)
        sqlite_write_varint(mut hdr, 13 + l2 * 2)
        sqlite_write_varint(mut hdr, st3)
        if l4 > 0 { sqlite_write_varint(mut hdr, 13 + l4 * 2) } else { sqlite_write_varint(mut hdr, 0) }
        body.push_str(typ); body.push_str(name); body.push_str(tbl_name)
        sqlite_push_be_int(mut body, st3, rootpage)
        if l4 > 0 { body.push_str(sql_text) }
    }
    var hsz = hdr.len() + sqlite_varint_size(hdr.len() + 1)
    if sqlite_varint_size(hsz) != hsz - hdr.len() { hsz = hdr.len() + sqlite_varint_size(hsz) }
    sqlite_write_varint(mut rec, hsz)
    rec.push_bytes(hdr)
    rec.push_bytes(body)
}

fn sqlite_valid_page_size(size: i64) -> bool {
    size >= 512 && size <= 65536 && (size & (size - 1)) == 0
}

fn sqlite_page_size_header(size: i64) -> i64 {
    if size == 65536 { 1 } else { size }
}

fn sqlite_db_is_empty(db: Sqlite) -> bool {
    if db.file_image.len() > 0 { return false }
    for i in 0..db.tbl_names.len() { if db.tbl_dropped[i] == 0 { return false } }
    for i in 0..db.views.len() { if db.view_hidden[i] == 0 { return false } }
    for i in 0..db.triggers.len() { if db.trigger_dropped[i] == 0 { return false } }
    true
}

struct SqliteWriter {
    pub pages: Bytes,
    pub zero_page: Bytes,
    pub page_size: i64,
    pub usable: i64,
    pub auto_vacuum: bool,
    pub lock_page: i64,
}

fn sqlite_writer_new(page_size: i64, usable: i64, auto_vacuum: bool) -> SqliteWriter {
    SqliteWriter {
        pages: Bytes.with_capacity(page_size * 4),
        zero_page: Bytes.zeroed(page_size),
        page_size: page_size,
        usable: usable,
        auto_vacuum: auto_vacuum,
        lock_page: 0x40000000 / page_size + 1,
    }
}

fn sqlite_alloc_raw_page(mut w: SqliteWriter) -> i64 {
    let pg = w.pages.len() / w.page_size + 1
    w.pages.push_bytes(w.zero_page)
    pg
}

// Allocate the next usable page, skipping the pending-byte lock page and
// reserving auto-vacuum pointer-map pages in their required positions.
fn sqlite_alloc_page(mut w: SqliteWriter) -> i64 {
    while true {
        let next = w.pages.len() / w.page_size + 1
        if next == w.lock_page {
            let _ = sqlite_alloc_raw_page(mut w)
            continue
        }
        if w.auto_vacuum && next >= 2 && sqlite_map_page(next, w.page_size, w.usable) == next {
            let _ = sqlite_alloc_raw_page(mut w)
            continue
        }
        return sqlite_alloc_raw_page(mut w)
    }
    0
}

fn sqlite_set_ptrmap(mut w: SqliteWriter, pg: i64, kind: i64, parent: i64) {
    if !w.auto_vacuum || pg <= 1 { return }
    let at = sqlite_map_entry(pg, w.page_size, w.usable)
    w.pages[at] = kind
    w.pages.write_u32_be(at + 1, parent)
}

// Write local bytes and, if needed, the pointer to a new overflow chain.
fn sqlite_write_cell_payload(
    mut w: SqliteWriter, owner_pg: i64, mut cell: Bytes, payload: Bytes, off: i64, total: i64, is_index: bool
) {
    let usable = w.usable
    let local_sz = sqlite_local_payload(usable, total, is_index)
    cell.push_bytes_slice(payload, off, local_sz)
    var rem = total - local_sz
    if rem == 0 { return }
    let first_pg = sqlite_alloc_page(mut w)
    sqlite_set_ptrmap(mut w, first_pg, PTR_OVERFLOW, owner_pg)
    cell.push_u32_be(first_pg)
    var cur_pg = first_pg
    var pos = off + local_sz
    while rem > 0 {
        let take_n = if rem > usable - 4 { usable - 4 } else { rem }
        let next_pg = if rem > take_n { sqlite_alloc_page(mut w) } else { 0 }
        if next_pg != 0 { sqlite_set_ptrmap(mut w, next_pg, PTR_CONTINUATION, cur_pg) }
        let pbase = (cur_pg - 1) * w.page_size
        w.pages.write_u32_be(pbase, next_pg)
        w.pages.copy_from(pbase + 4, payload, pos, take_n)
        pos += take_n
        rem -= take_n
        cur_pg = next_pg
    }
}

// Builds a leaf table B-tree page (0x0D) or multi-level interior B-tree (0x05) from sorted (rowids, cell_bytes).
// Returns the root page number (1-based). If `fixed_root > 0`, places the root on that page.
fn sqlite_write_table_btree(
    mut w: SqliteWriter, rowids: Vec[i64], cell_blob: Bytes, cell_offs: Vec[i64], cell_lens: Vec[i64],
    fixed_root: i64
) -> i64 {
    let n = rowids.len()
    let usable = w.usable
    let ps = w.page_size

    // Build leaf pages (and split when a leaf page fills)
    var leaf_pages = Vec.with_capacity(8)
    var leaf_max_rid = Vec.with_capacity(8)

    var cur_pg: i64 = 0
    if fixed_root > 0 {
        let hdr0 = if fixed_root == 1 { 100 } else { 0 }
        var est: i64 = hdr0 + 8
        var ti: i64 = 0
        while ti < n && est <= usable {
            let pl = cell_lens[ti]
            let loc = sqlite_local_payload(usable, pl, false)
            est += 2 + sqlite_varint_size(pl) + sqlite_varint_size(rowids[ti]) + loc
            if loc < pl { est += 4 }
            ti += 1
        }
        if est <= usable {
            cur_pg = fixed_root
        } else {
            cur_pg = sqlite_alloc_page(mut w)
        }
    } else {
        cur_pg = sqlite_alloc_page(mut w)
    }

    var hdr_off = if cur_pg == 1 { 100 } else { 0 }
    var pbase = (cur_pg - 1) * ps
    var cell_top = usable
    var ncells: i64 = 0
    var last_rid: i64 = 0
    var cell_tmp = Bytes.with_capacity(512)

    var i: i64 = 0
    while i < n {
        let rid = rowids[i]
        let coff = cell_offs[i]
        let plen = cell_lens[i]
        let loc_sz = sqlite_local_payload(usable, plen, false)
        let csz = sqlite_varint_size(plen) + sqlite_varint_size(rid) + loc_sz + (if loc_sz < plen { 4 } else { 0 })
        let need_top = hdr_off + 8 + (ncells + 1) * 2
        if ncells > 0 && cell_top - csz < need_top {
            // Finalize current leaf page before allocating any overflow for the next cell.
            w.pages[pbase + hdr_off] = 0x0D
            w.pages.write_u16_be(pbase + hdr_off + 3, ncells)
            w.pages.write_u16_be(pbase + hdr_off + 5, cell_top & 0xffff)
            leaf_pages.push(cur_pg)
            leaf_max_rid.push(last_rid)
            cur_pg = sqlite_alloc_page(mut w)
            hdr_off = 0
            pbase = (cur_pg - 1) * ps
            cell_top = usable
            ncells = 0
        }
        cell_tmp.clear()
        sqlite_write_varint(mut cell_tmp, plen)
        sqlite_write_varint(mut cell_tmp, rid)
        sqlite_write_cell_payload(mut w, cur_pg, mut cell_tmp, cell_blob, coff, plen, false)
        cell_top -= csz
        w.pages.copy_from(pbase + cell_top, cell_tmp, 0, csz)
        w.pages.write_u16_be(pbase + hdr_off + 8 + ncells * 2, cell_top)
        ncells += 1
        last_rid = rid
        i += 1
    }
    // Finalize last leaf page
    w.pages[pbase + hdr_off] = 0x0D
    w.pages.write_u16_be(pbase + hdr_off + 3, ncells)
    w.pages.write_u16_be(pbase + hdr_off + 5, cell_top & 0xffff)
    leaf_pages.push(cur_pg)
    leaf_max_rid.push(last_rid)

    if leaf_pages.len() == 1 && (fixed_root == 0 || leaf_pages[0] == fixed_root) {
        return leaf_pages[0]
    }

    // Build interior B-tree levels (0x05) bottom-up until 1 root page remains!
    var cur_kids = leaf_pages
    var cur_keys = leaf_max_rid
    while cur_kids.len() > 1 {
        var next_kids = Vec.with_capacity(8)
        var next_keys = Vec.with_capacity(8)
        let nk = cur_kids.len()
        var single_parent = false
        if fixed_root > 0 {
            let hdr0 = if fixed_root == 1 { 100 } else { 0 }
            var est = hdr0 + 12
            var ti: i64 = 0
            while ti < nk - 1 && est <= usable {
                est += 2 + 4 + sqlite_varint_size(cur_keys[ti])
                ti += 1
            }
            single_parent = est <= usable
        }
        var ppg = if single_parent { fixed_root } else { sqlite_alloc_page(mut w) }
        var phdr = if ppg == 1 { 100 } else { 0 }
        var ppbase = (ppg - 1) * ps
        var ptop = usable
        var pnc: i64 = 0
        var ki: i64 = 0
        while ki < nk - 1 {
            cell_tmp.clear()
            cell_tmp.push_u32_be(cur_kids[ki])
            sqlite_write_varint(mut cell_tmp, cur_keys[ki])
            let csz = cell_tmp.len()
            let need = phdr + 12 + (pnc + 1) * 2
            // Leave at least two children for the next interior page.
            if pnc > 0 && (ptop - csz < need || (ki == nk - 3 && ptop - csz < need + 15)) {
                // Close interior page using cur_kids[ki] as rightmost child!
                w.pages[ppbase + phdr] = 0x05
                w.pages.write_u16_be(ppbase + phdr + 3, pnc)
                w.pages.write_u16_be(ppbase + phdr + 5, ptop & 0xffff)
                w.pages.write_u32_be(ppbase + phdr + 8, cur_kids[ki])
                sqlite_set_ptrmap(mut w, cur_kids[ki], PTR_CHILD, ppg)
                next_kids.push(ppg)
                next_keys.push(cur_keys[ki])
                ppg = sqlite_alloc_page(mut w)
                phdr = 0
                ppbase = (ppg - 1) * ps
                ptop = usable
                pnc = 0
                ki += 1
                continue
            }
            ptop -= csz
            w.pages.copy_from(ppbase + ptop, cell_tmp, 0, csz)
            w.pages.write_u16_be(ppbase + phdr + 12 + pnc * 2, ptop)
            sqlite_set_ptrmap(mut w, cur_kids[ki], PTR_CHILD, ppg)
            pnc += 1
            ki += 1
        }
        w.pages[ppbase + phdr] = 0x05
        w.pages.write_u16_be(ppbase + phdr + 3, pnc)
        w.pages.write_u16_be(ppbase + phdr + 5, ptop & 0xffff)
        w.pages.write_u32_be(ppbase + phdr + 8, cur_kids[nk - 1])
        sqlite_set_ptrmap(mut w, cur_kids[nk - 1], PTR_CHILD, ppg)
        next_kids.push(ppg)
        next_keys.push(cur_keys[nk - 1])
        cur_kids = next_kids
        cur_keys = next_keys
    }
    // A single leaf can fit on a normal page but exceed page one's
    // reduced capacity. Use the schema's allowed zero-cell interior root.
    if fixed_root == 1 && cur_kids[0] != 1 {
        w.pages[100] = 5
        w.pages.write_u16_be(105, usable & 0xffff)
        w.pages.write_u32_be(108, cur_kids[0])
        sqlite_set_ptrmap(mut w, cur_kids[0], PTR_CHILD, 1)
        return 1
    }
    cur_kids[0]
}

// SQLite 3 canonical sort order compare for index keys (NULL < INT/REAL < TEXT < BLOB)
// Avoid rounding an integer to its adjacent binary64 value before comparison.
fn sqlite_int_real_cmp(integer: i64, real: f64) -> i64 {
    if real >= 9223372036854775808.0 { return -1 }
    if real < -9223372036854775808.0 { return 1 }
    let truncated = real as i64
    if integer < truncated { return -1 }
    if integer > truncated { return 1 }
    let exact = truncated as f64
    if exact < real { return -1 }
    if exact > real { return 1 }
    0
}

fn sqlite_val_cmp_coll(db: Sqlite, ta: i64, va: i64, tb: i64, vb: i64, coll: i64) -> i64 {
    if ta == SQLITE_NULL {
        if tb == SQLITE_NULL { return 0 }
        return -1
    }
    if tb == SQLITE_NULL { return 1 }
    let na = ta == SQLITE_INT || ta == SQLITE_REAL
    let nb = tb == SQLITE_INT || tb == SQLITE_REAL
    if na && nb {
        if ta == SQLITE_INT && tb == SQLITE_INT {
            if va < vb { return -1 }
            if va > vb { return 1 }
            return 0
        }
        if ta == SQLITE_INT { return sqlite_int_real_cmp(va, math.f64_from_bits(vb)) }
        if tb == SQLITE_INT { return 0 - sqlite_int_real_cmp(vb, math.f64_from_bits(va)) }
        let fa = math.f64_from_bits(va)
        let fb = math.f64_from_bits(vb)
        if fa < fb { return -1 }
        if fa > fb { return 1 }
        return 0
    }
    if na { return -1 }
    if nb { return 1 }
    if ta == SQLITE_TEXT && tb == SQLITE_BLOB { return -1 }
    if ta == SQLITE_BLOB && tb == SQLITE_TEXT { return 1 }
    if ta == SQLITE_TEXT && coll > COLL_BINARY { return db_slab_cmp_coll(db, va, vb, coll) }
    db_slab_cmp(db, va, vb)
}

@inline
fn sqlite_val_cmp(db: Sqlite, ta: i64, va: i64, tb: i64, vb: i64) -> i64 {
    sqlite_val_cmp_coll(db, ta, va, tb, vb, COLL_BINARY)
}

// SQLite orders each declared key independently. Rowid, always ascending,
// is the final tie breaker and is not part of the UNIQUE constraint.
fn sqlite_index_key_cmp(db: Sqlite, key: SqlIndexKey, left: i64, right: i64) -> i64 {
    let lb = left >> BLK_SHIFT
    let rb = right >> BLK_SHIFT
    let a = db.blk_cell_base[lb] + (left & BLK_MASK)
    let b = db.blk_cell_base[rb] + (right & BLK_MASK)
    let none = 0 as Vec[i64]
    var ctx_a = 0 as EvalCtx
    var ctx_b = 0 as EvalCtx
    defer { sql_drop_ctx_all(mut ctx_a); sql_drop_ctx_all(mut ctx_b) }
    if key.has_expr {
        let tid = db.blk_tid[lb]
        ctx_a = eval_ctx_no_params(db, key.ep)
        ctx_a.check_row = db_idx_make_check_row(db, tid, a, none, none)
        ctx_b = eval_ctx_no_params(db, key.ep)
        ctx_b.check_row = db_idx_make_check_row(db, tid, b, none, none)
    }
    var k: i64 = 0
    while k < key.cols.len() {
        let col = key.cols[k]
        let coll = if k < key.coll.len() { key.coll[k] } else { COLL_BINARY }
        var cmp: i64 = 0
        if col >= 0 {
            let off = col * BLK_SIZE
            cmp = sqlite_val_cmp_coll(db, db.cell_tags[a + off], db.cell_vals[a + off],
                                      db.cell_tags[b + off], db.cell_vals[b + off], coll)
        } else {
            ctx_a.tmp_slab.clear()
            ev_eval(mut ctx_a, key.exprs[k])
            let ta = ctx_a.out_tag; let va = ctx_a.out_val; let sa = ctx_a.out_src
            ctx_b.tmp_slab.clear()
            ev_eval(mut ctx_b, key.exprs[k])
            cmp = db_eval_pair_cmp(db, ctx_a, ta, va, sa, ctx_b, ctx_b.out_tag, ctx_b.out_val, ctx_b.out_src, coll)
        }
        if cmp != 0 { return if key.desc[k] != 0 { -cmp } else { cmp } }
        k += 1
    }
    0
}

@inline
fn sqlite_index_rid(db: Sqlite, loc: i64) -> i64 {
    db.row_ids[db.blk_row_base[loc >> BLK_SHIFT] + (loc & BLK_MASK)]
}

// The foreign key validator sorts detached scalar values. Index creation
// sorts compact locations and reads keys directly from the PAX blocks.
struct SqliteScalarKeys {
    tags: Vec[i64],
    vals: Vec[i64],
    rids: Vec[i64],
    coll: i64,
}

fn sqlite_order_before(db: Sqlite, key: SqlIndexKey, scalar: SqliteScalarKeys, a: i64, b: i64) -> bool {
    if key == 0 {
        let cmp = sqlite_val_cmp_coll(db, scalar.tags[a], scalar.vals[a], scalar.tags[b], scalar.vals[b], scalar.coll)
        return cmp < 0 || (cmp == 0 && scalar.rids[a] < scalar.rids[b])
    }
    let cmp = sqlite_index_key_cmp(db, key, a, b)
    if cmp != 0 { return cmp < 0 }
    let tid = db.blk_tid[a >> BLK_SHIFT]
    if db.tbl_without_rowid[tid] != 0 && !key.primary {
        let pk_iid = db_without_rowid_pk(db, tid)
        if pk_iid >= 0 { return sqlite_index_key_cmp(db, db.idx_keys[pk_iid], a, b) < 0 }
    }
    sqlite_index_rid(db, a) < sqlite_index_rid(db, b)
}

fn sqlite_sort_index_entries_coll(db: Sqlite, mut ord: Vec, tags: Vec[i64], vals: Vec[i64], rids: Vec[i64], coll: i64) {
    let scalar = SqliteScalarKeys { tags: tags, vals: vals, rids: rids, coll: coll }
    sqlite_sort_keys(db, 0 as SqlIndexKey, scalar, mut ord)
}

fn sqlite_sort_index_entries(db: Sqlite, mut ord: Vec, tags: Vec[i64], vals: Vec[i64], rids: Vec[i64]) {
    sqlite_sort_index_entries_coll(db, mut ord, tags, vals, rids, COLL_BINARY)
}

// Bottom-up merging bounds work for adversarial orderings. Skip allocation
// for already ordered entries, including the common rowid-index case.
fn sqlite_sort_keys(db: Sqlite, key: SqlIndexKey, scalar: SqliteScalarKeys, mut ord: Vec) {
    let n = ord.len()
    if n < 2 { return }
    var i: i64 = 1
    while i < n && !sqlite_order_before(db, key, scalar, ord[i], ord[i-1]) { i += 1 }
    if i == n { return }
    if i == 1 {
        while i < n && !sqlite_order_before(db, key, scalar, ord[i-1], ord[i]) { i += 1 }
        if i == n {
            i = 0
            while i < n / 2 {
                let tmp = ord[i]
                ord[i] = ord[n - i - 1]
                ord[n - i - 1] = tmp
                i += 1
            }
            return
        }
    }
    var src = ord
    var dst = Vec.zeroed(n)
    var width: i64 = 1
    var flipped = false
    while width < n {
        var first: i64 = 0
        while first < n {
            let mid = if first + width < n { first + width } else { n }
            let end = if mid + width < n { mid + width } else { n }
            var a = first
            var b = mid
            var out = first
            while a < mid && b < end {
                if sqlite_order_before(db, key, scalar, src[b], src[a]) { dst[out] = src[b]; b += 1 }
                else { dst[out] = src[a]; a += 1 }
                out += 1
            }
            while a < mid { dst[out] = src[a]; a += 1; out += 1 }
            while b < end { dst[out] = src[b]; b += 1; out += 1 }
            first = end
        }
        let swap = src
        src = dst
        dst = swap
        flipped = !flipped
        width *= 2
    }
    if flipped {
        i = 0
        while i < n { ord[i] = src[i]; i += 1 }
    }
}

// Append the serial-type header first, then copy each value straight from
// its source slab. The scratch record is reused even for overflow keys.
fn sqlite_encode_index_record(db: Sqlite, key: SqlIndexKey, loc: i64, mut rec: Bytes, mut hdr: Bytes) {
    let bid = loc >> BLK_SHIFT
    let tid = db.blk_tid[bid]
    let base = db.blk_cell_base[bid] + (loc & BLK_MASK)
    let is_wr = db.tbl_without_rowid[tid] != 0
    hdr.clear()
    rec.clear()
    var body = Bytes.with_capacity(64)
    let none = 0 as Vec[i64]
    var ctx = 0 as EvalCtx
    defer { sql_drop_ctx_all(mut ctx) }
    if key.has_expr {
        ctx = eval_ctx_no_params(db, key.ep)
        ctx.check_row = db_idx_make_check_row(db, tid, base, none, none)
    }
    for i in 0..key.cols.len() {
        let col = key.cols[i]
        var tag: i64 = SQLITE_NULL
        var val: i64 = 0
        var src: i64 = 0
        if col >= 0 {
            let c = base + col * BLK_SIZE
            tag = db.cell_tags[c]
            val = db.cell_vals[c]
        } else {
            ctx.tmp_slab.clear()
            ev_eval(mut ctx, key.exprs[i])
            tag = ctx.out_tag
            val = ctx.out_val
            src = ctx.out_src
        }
        if tag == SQLITE_INT {
            let st = sqlite_serial_type_int(val)
            sqlite_write_varint(mut hdr, st)
            sqlite_push_be_int(mut body, st, val)
        } else if tag == SQLITE_REAL {
            hdr.push(7)
            body.push_u64_be(val)
        } else if tag == SQLITE_NULL {
            hdr.push(0)
        } else {
            let bytes = if src == 2 { ctx.tmp_slab } else if slab_ref_is_big(val) { db.big_blobs } else { db.blob_arena }
            let off = if src == 2 { slab_ref_off(val) } else { db_slab_off(db, val) }
            let blen = if src == 2 { value_len(ctx.tmp_slab, val) } else { db_slab_len(db, val) }
            if tag == SQLITE_TEXT && db.encoding > 1 {
                let enc16 = sqlite_utf8_to_utf16(bytes, off, blen, db.encoding == 3)
                sqlite_write_varint(mut hdr, 13 + 2 * enc16.len())
                body.push_bytes(enc16)
            } else {
                let st = (if tag == SQLITE_TEXT { 13 } else { 12 }) + 2 * blen
                sqlite_write_varint(mut hdr, st)
                body.push_bytes_slice(bytes, off, blen)
            }
        }
    }
    if is_wr {
        let extra = db_without_rowid_extra_cols(db, tid, key)
        for k in 0..extra.len() {
            let c = base + extra[k] * BLK_SIZE
            let tag = db.cell_tags[c]
            let val = db.cell_vals[c]
            if tag == SQLITE_INT {
                let st = sqlite_serial_type_int(val)
                sqlite_write_varint(mut hdr, st)
                sqlite_push_be_int(mut body, st, val)
            } else if tag == SQLITE_REAL {
                hdr.push(7)
                body.push_u64_be(val)
            } else if tag == SQLITE_NULL {
                hdr.push(0)
            } else {
                let bytes = if slab_ref_is_big(val) { db.big_blobs } else { db.blob_arena }
                let off = db_slab_off(db, val)
                let blen = db_slab_len(db, val)
                if tag == SQLITE_TEXT && db.encoding > 1 {
                    let enc16 = sqlite_utf8_to_utf16(bytes, off, blen, db.encoding == 3)
                    sqlite_write_varint(mut hdr, 13 + 2 * enc16.len())
                    body.push_bytes(enc16)
                } else {
                    let st = (if tag == SQLITE_TEXT { 13 } else { 12 }) + 2 * blen
                    sqlite_write_varint(mut hdr, st)
                    body.push_bytes_slice(bytes, off, blen)
                }
            }
        }
    } else {
        let rid = sqlite_index_rid(db, loc)
        let rst = sqlite_serial_type_int(rid)
        hdr.push(rst)
        sqlite_push_be_int(mut body, rst, rid)
    }
    var hsz = hdr.len() + sqlite_varint_size(hdr.len() + 1)
    hsz = hdr.len() + sqlite_varint_size(hsz)
    sqlite_write_varint(mut rec, hsz)
    rec.push_bytes(hdr)
    rec.push_bytes(body)
}

// Include the overflow pointer in the local cell size. Split before allocating
// overflow pages so promoted keys own only a single chain.
fn sqlite_index_cell_size(usable: i64, plen: i64) -> i64 {
    let loc = sqlite_local_payload(usable, plen, true)
    sqlite_varint_size(plen) + loc + (if loc < plen { 4 } else { 0 })
}

// Sort locations, then stream records directly into leaf and interior
// pages. Promoting an entry moves its entire key, including the rowid.
fn sqlite_write_index_btree(db: Sqlite, mut w: SqliteWriter, tid: i64, iid: i64, fixed_root: i64) -> i64 {
    let key = db.idx_keys[iid]
    let usable = w.usable
    let ps = w.page_size
    let none = 0 as Vec[i64]
    var ord = Vec.with_capacity(db.tbl_row_count[tid])
    var bid = db.tbl_first_blk[tid]
    while bid >= 0 {
        let cnt = db.blk_count[bid]
        let rbase = db.blk_row_base[bid]
        var s: i64 = 0
        while s < cnt {
            if db.row_alive[rbase + s] != 0 {
                let loc = (bid << BLK_SHIFT) | s
                if key.where_expr < 0 || db_idx_row_matches(db, key, tid, db.blk_cell_base[bid] + s, none, none) {
                    ord.push(loc)
                }
            }
            s += 1
        }
        bid = db.blk_next[bid]
    }
    sqlite_sort_keys(db, key, 0 as SqliteScalarKeys, mut ord)
    let n = ord.len()
    var hdr = Bytes.with_capacity(key.cols.len() + 8)
    var rec = Bytes.with_capacity(80)
    // Reserve space for the final entry when deciding whether to promote
    // the penultimate one, avoiding an empty rightmost child.
    var last_size: i64 = 0
    if n > 1 {
        sqlite_encode_index_record(db, key, ord[n - 1], mut rec, mut hdr)
        last_size = sqlite_index_cell_size(usable, rec.len())
    }

    var single_leaf = false
    if fixed_root > 0 {
        var est: i64 = 8
        var ti: i64 = 0
        while ti < n && est <= usable {
            sqlite_encode_index_record(db, key, ord[ti], mut rec, mut hdr)
            est += 2 + sqlite_index_cell_size(usable, rec.len())
            ti += 1
        }
        single_leaf = est <= usable
    }

    // Build index B-tree leaf pages (0x0A) + interior pages (0x02) if needed!
    var leaf_pgs = Vec.with_capacity(4)
    var sep_idx = Vec.with_capacity(4) // divider entry indices promoted to interior parent

    var cur_pg = if single_leaf { fixed_root } else { sqlite_alloc_page(mut w) }
    var pbase = (cur_pg - 1) * ps
    var ctop = usable
    var ncells: i64 = 0
    var cell_tmp = Bytes.with_capacity(256)

    var i: i64 = 0
    while i < n {
        sqlite_encode_index_record(db, key, ord[i], mut rec, mut hdr)
        let plen = rec.len()
        let space = ctop - 8 - (ncells + 1) * 2 - sqlite_index_cell_size(usable, plen)
        if ncells > 0 && (space < 0 || (i == n - 2 && space < 2 + last_size)) {
            // Finalize leaf; promote entry `i` as interior separator key!
            w.pages[pbase] = 0x0A
            w.pages.write_u16_be(pbase + 3, ncells)
            w.pages.write_u16_be(pbase + 5, ctop & 0xffff)
            leaf_pgs.push(cur_pg)
            sep_idx.push(i)
            cur_pg = sqlite_alloc_page(mut w)
            pbase = (cur_pg - 1) * ps
            ctop = usable
            ncells = 0
            i += 1
            continue
        }
        cell_tmp.clear()
        sqlite_write_varint(mut cell_tmp, plen)
        sqlite_write_cell_payload(mut w, cur_pg, mut cell_tmp, rec, 0, plen, true)
        let csz = cell_tmp.len()
        ctop -= csz
        w.pages.copy_from(pbase + ctop, cell_tmp, 0, csz)
        w.pages.write_u16_be(pbase + 8 + ncells * 2, ctop)
        ncells += 1
        i += 1
    }
    w.pages[pbase] = 0x0A
    w.pages.write_u16_be(pbase + 3, ncells)
    w.pages.write_u16_be(pbase + 5, ctop & 0xffff)
    leaf_pgs.push(cur_pg)

    if leaf_pgs.len() == 1 { return leaf_pgs[0] }

    // Build interior index B-tree levels (0x02) bottom-up
    var kids = leaf_pgs
    var seps = sep_idx
    while kids.len() > 1 {
        var nkids = Vec.new()
        var nseps = Vec.new()
        var single_parent = false
        if fixed_root > 0 {
            var est: i64 = 12
            var ti: i64 = 0
            while ti < seps.len() && est <= usable {
                sqlite_encode_index_record(db, key, ord[seps[ti]], mut rec, mut hdr)
                est += 2 + 4 + sqlite_index_cell_size(usable, rec.len())
                ti += 1
            }
            single_parent = est <= usable
        }
        var ppg = if single_parent { fixed_root } else { sqlite_alloc_page(mut w) }
        var ppbase = (ppg - 1) * ps
        var ptop = usable
        var pnc: i64 = 0
        var si: i64 = 0
        if seps.len() > 1 {
            sqlite_encode_index_record(db, key, ord[seps[seps.len() - 1]], mut rec, mut hdr)
            last_size = sqlite_index_cell_size(usable, rec.len())
        }
        while si < seps.len() {
            let eidx = seps[si]
            sqlite_encode_index_record(db, key, ord[eidx], mut rec, mut hdr)
            let plen = rec.len()
            let space = ptop - 12 - (pnc + 1) * 2 - 4 - sqlite_index_cell_size(usable, plen)
            if pnc > 0 && (space < 0 || (si == seps.len() - 2 && space < 6 + last_size)) {
                w.pages[ppbase] = 0x02
                w.pages.write_u16_be(ppbase + 3, pnc)
                w.pages.write_u16_be(ppbase + 5, ptop & 0xffff)
                w.pages.write_u32_be(ppbase + 8, kids[si])
                sqlite_set_ptrmap(mut w, kids[si], PTR_CHILD, ppg)
                nkids.push(ppg)
                nseps.push(eidx)
                ppg = sqlite_alloc_page(mut w)
                ppbase = (ppg - 1) * ps
                ptop = usable
                pnc = 0
                si += 1
                continue
            }
            cell_tmp.clear()
            cell_tmp.push_u32_be(kids[si])
            sqlite_write_varint(mut cell_tmp, plen)
            sqlite_write_cell_payload(mut w, ppg, mut cell_tmp, rec, 0, plen, true)
            let csz = cell_tmp.len()
            ptop -= csz
            w.pages.copy_from(ppbase + ptop, cell_tmp, 0, csz)
            w.pages.write_u16_be(ppbase + 12 + pnc * 2, ptop)
            sqlite_set_ptrmap(mut w, kids[si], PTR_CHILD, ppg)
            pnc += 1
            si += 1
        }
        w.pages[ppbase] = 0x02
        w.pages.write_u16_be(ppbase + 3, pnc)
        w.pages.write_u16_be(ppbase + 5, ptop & 0xffff)
        w.pages.write_u32_be(ppbase + 8, kids[kids.len() - 1])
        sqlite_set_ptrmap(mut w, kids[kids.len() - 1], PTR_CHILD, ppg)
        nkids.push(ppg)
        kids = nkids
        seps = nseps
    }
    kids[0]
}

// Serialize the supported tables and indexes to a new SQLite image.
fn sqlite_encode_to_bytes(db: Sqlite) -> Bytes {
    var roots = Vec.new()
    var indexes = Vec.new()
    sqlite_build_image(db, mut roots, mut indexes)
}

fn sqlite_build_image(db: Sqlite, mut roots: Vec, mut indexes: Vec) -> Bytes {
    sqlite_build_image_opts(db, db.page_size, db.auto_vacuum, mut roots, mut indexes)
}

fn sqlite_build_image_opts(db: Sqlite, page_size: i64, av_mode: i64, mut roots: Vec, mut indexes: Vec) -> Bytes {
    let reserved = if db.file_image.len() >= 100 { db.file_image[20] } else { 0 }
    if reserved != 0 && db.readonly {
        return db.file_image.slice_copy(0, db.file_image.len())
    }
    let ps = if sqlite_valid_page_size(page_size) { page_size } else { 4096 }
    let usable = ps - reserved
    let av = av_mode != 0
    var w = sqlite_writer_new(ps, usable, av)
    // Reserve page 1 for the 100-byte SQLite header + sqlite_schema root B-tree
    let _ = sqlite_alloc_raw_page(mut w)

    let nt = db.tbl_names.len()
    let ni = db.idx_names.len()
    var pre_tbl_roots = Vec.zeroed(nt)
    var pre_idx_roots = Vec.zeroed(ni)
    var largest_root: i64 = if av { 1 } else { 0 }
    if av {
        // Auto-vacuum requires all B-tree root pages to occupy pages <= largest_root,
        // before any non-root B-tree or overflow page is allocated.
        var tid0: i64 = 0
        while tid0 < nt {
            if db.tbl_dropped[tid0] == 0 && db.tbl_is_temp[tid0] == 0 {
                let rp = sqlite_alloc_page(mut w)
                sqlite_set_ptrmap(mut w, rp, PTR_ROOT, 0)
                pre_tbl_roots[tid0] = rp
                largest_root = rp
            }
            tid0 += 1
        }
        var iid0: i64 = 0
        while iid0 < ni {
            let itid0 = db.idx_tid[iid0]
            if db.idx_dropped[iid0] == 0 && db.tbl_dropped[itid0] == 0 && db.tbl_is_temp[itid0] == 0 &&
               !(db.tbl_without_rowid[itid0] != 0 && db.idx_keys[iid0].primary) {
                let rp = sqlite_alloc_page(mut w)
                sqlite_set_ptrmap(mut w, rp, PTR_ROOT, 0)
                pre_idx_roots[iid0] = rp
                largest_root = rp
            }
            iid0 += 1
        }
    }

    var sch_rids = Vec.with_capacity(16)
    var sch_blob = Bytes.with_capacity(512)
    var sch_offs = Vec.with_capacity(16)
    var sch_lens = Vec.with_capacity(16)
    var hdr = Bytes.with_capacity(64)
    var body = Bytes.with_capacity(256)
    var rec = Bytes.with_capacity(320)
    var sch_next_rid: i64 = 1

    // 1. Write each live table's B-tree
    var tid: i64 = 0
    while tid < nt {
        if db.tbl_dropped[tid] == 0 && db.tbl_is_temp[tid] == 0 {
            var root_pg: i64 = 0
            if db.tbl_without_rowid[tid] != 0 {
                let pk_iid = db_without_rowid_pk(db, tid)
                root_pg = sqlite_write_index_btree(db, mut w, tid, pk_iid, pre_tbl_roots[tid])
            } else {
                // Gather alive (rowid, bid, slot) sorted by rowid!
                let rc = db.tbl_row_count[tid]
                var rids = Vec.with_capacity(rc + 1)
                var locs = Vec.with_capacity(rc + 1)
                var sorted = true
                var prev_rid: i64 = -9223372036854775807
                var bid = db.tbl_first_blk[tid]
                while bid >= 0 {
                    let cnt = db.blk_count[bid]
                    let rbase = db.blk_row_base[bid]
                    var s: i64 = 0
                    while s < cnt {
                        if db.row_alive[rbase + s] != 0 {
                            let rid = db.row_ids[rbase + s]
                            if rid < prev_rid { sorted = false }
                            prev_rid = rid
                            rids.push(rid)
                            locs.push((bid << BLK_SHIFT) | s)
                        }
                        s += 1
                    }
                    bid = db.blk_next[bid]
                }
                // Sort by rowid if needed (SQLite requires strictly ascending rowid order in table B-trees!)
                let rn = rids.len()
                if !sorted && rn > 1 {
                    var stk = Vec.with_capacity(64)
                    stk.push(0); stk.push(rn - 1)
                    while stk.len() > 0 {
                        let hi = stk.pop(); let lo = stk.pop()
                        let piv = rids[lo + ((hi - lo) >> 1)]
                        var li = lo; var ri = hi
                        while li <= ri {
                            while rids[li] < piv { li += 1 }
                            while rids[ri] > piv { ri -= 1 }
                            if li <= ri {
                                let tr = rids[li]; rids[li] = rids[ri]; rids[ri] = tr
                                let tl = locs[li]; locs[li] = locs[ri]; locs[ri] = tl
                                li += 1; ri -= 1
                            }
                        }
                        if lo < ri { stk.push(lo); stk.push(ri) }
                        if li < hi { stk.push(li); stk.push(hi) }
                    }
                }
                var cblob = Bytes.with_capacity(rn * 24 + 16)
                var coffs = Vec.with_capacity(rn)
                var clens = Vec.with_capacity(rn)
                var ri2: i64 = 0
                while ri2 < rn {
                    let loc = locs[ri2]
                    sqlite_encode_table_record(db, tid, loc >> BLK_SHIFT, loc & BLK_MASK, mut rec, mut hdr, mut body)
                    coffs.push(cblob.len()); clens.push(rec.len()); cblob.push_bytes(rec)
                    ri2 += 1
                }
                root_pg = sqlite_write_table_btree(mut w, rids, cblob, coffs, clens, pre_tbl_roots[tid])
            }
            while roots.len() <= tid { roots.push(0) }
            roots[tid] = root_pg
            let tname = db.tbl_names.get(tid)
            let tsql = db.tbl_sql.get(tid)
            sqlite_encode_schema_record(db.encoding, "table", tname, tname, root_pg, tsql, mut rec, mut hdr, mut body)
            sch_rids.push(sch_next_rid); sch_next_rid += 1
            sch_offs.push(sch_blob.len()); sch_lens.push(rec.len()); sch_blob.push_bytes(rec)
        }
        tid += 1
    }

    // 2. Write each live index's B-tree (including autoindexes for UNIQUE columns)
    var iid: i64 = 0
    while iid < ni {
        if db.idx_dropped[iid] == 0 {
            let itid = db.idx_tid[iid]
            if db.tbl_dropped[itid] == 0 && db.tbl_is_temp[itid] == 0 && !(db.tbl_without_rowid[itid] != 0 && db.idx_keys[iid].primary) {
                let iroot = sqlite_write_index_btree(db, mut w, itid, iid, pre_idx_roots[iid])
                while indexes.len() <= iid { indexes.push(0) }
                indexes[iid] = iroot
                let iname = db.idx_names.get(iid)
                let tname = db.tbl_names.get(itid)
                let isql = db.idx_sql.get(iid)
                sqlite_encode_schema_record(db.encoding, "index", iname, tname, iroot, isql, mut rec, mut hdr, mut body)
                sch_rids.push(sch_next_rid); sch_next_rid += 1
                sch_offs.push(sch_blob.len()); sch_lens.push(rec.len()); sch_blob.push_bytes(rec)
            }
        }
        iid += 1
    }

    for v in 0..db.views.len() {
        if db.view_hidden[v] != 0 { continue }
        let view = db.views[v].plan
        sqlite_encode_schema_record(db.encoding, "view", view.ddl_name, view.ddl_name, 0, view.sql, mut rec, mut hdr, mut body)
        sch_rids.push(sch_next_rid); sch_next_rid += 1
        sch_offs.push(sch_blob.len()); sch_lens.push(rec.len()); sch_blob.push_bytes(rec)
    }

    // Keep registration order across rebuilds. Triggers have no root page.
    for t in 0..db.triggers.len() {
        if db.trigger_dropped[t] != 0 { continue }
        let trigger = db.triggers[t]
        sqlite_encode_schema_record(db.encoding, "trigger", trigger.name, trigger.table, 0, trigger.sql, mut rec, mut hdr, mut body)
        sch_rids.push(sch_next_rid); sch_next_rid += 1
        sch_offs.push(sch_blob.len()); sch_lens.push(rec.len()); sch_blob.push_bytes(rec)
    }

    // 3. Write sqlite_schema B-tree rooted on Page 1 (offset 100)
    let _ = sqlite_write_table_btree(mut w, sch_rids, sch_blob, sch_offs, sch_lens, 1)

    // 4. Write exact 100-byte SQLite 3 database header at offset 0 of Page 1
    let magic = "SQLite format 3"
    var mi: i64 = 0
    while mi < 15 { w.pages[mi] = str.byte_at(magic, mi); mi += 1 }
    w.pages[15] = 0
    w.pages.write_u16_be(16, sqlite_page_size_header(ps))
    w.pages[18] = if db.journal_mode == "wal" { 2 } else { 1 }
    w.pages[19] = w.pages[18]
    w.pages[20] = reserved                 // reserved bytes per page
    w.pages[21] = 64                       // max embedded payload fraction
    w.pages[22] = 32                       // min embedded payload fraction
    w.pages[23] = 32                       // leaf payload fraction
    let change = if db.file_image.len() >= 100 { db.file_image.read_u32_be(24) + 1 } else { 1 }
    w.pages.write_u32_be(24, change)       // file change counter
    let total_pages = w.pages.len() / ps
    w.pages.write_u32_be(28, total_pages)  // database size in pages
    w.pages.write_u32_be(32, 0)            // first freelist trunk page
    w.pages.write_u32_be(36, 0)            // total freelist pages
    // A rebuild can relocate roots without SQL DDL. Invalidate cached
    // schema mappings held by other SQLite readers in that case too.
    var cookie = db.schema_cookie
    if db.file_image.len() >= 100 && cookie == db.file_image.read_u32_be(40) {
        var moved = false
        for j in 0..roots.len() {
            if roots[j] != 0 && (j >= db.file_roots.len() || roots[j] != db.file_roots[j]) { moved = true; break }
        }
        for j in 0..indexes.len() {
            if indexes[j] != 0 && (j >= db.index_roots.len() || indexes[j] != db.index_roots[j]) { moved = true; break }
        }
        if moved { cookie = (cookie + 1) & 0xffffffff }
    }
    w.pages.write_u32_be(40, cookie)
    w.pages.write_u32_be(44, 4)            // schema format number = 4
    if db.file_image.len() >= 100 { w.pages.write_u32_be(48, db.file_image.read_u32_be(48)) }
    w.pages.write_u32_be(52, largest_root)
    w.pages.write_u32_be(56, db.encoding)  // text encoding: 1=UTF-8, 2=UTF-16le, 3=UTF-16be
    w.pages.write_u32_be(60, db.user_version)
    w.pages.write_u32_be(64, if av_mode == 2 { 1 } else { 0 })
    w.pages.write_u32_be(68, db.application_id)
    w.pages.write_u32_be(92, change)       // version-valid-for number
    w.pages.write_u32_be(96, 0)            // written by Grace, not a libsqlite3 release
    w.pages
}

fn sqlite_open_file(path: str, readonly: bool, auto_flush: bool) -> Sqlite {
    var db = db_new_empty(pager_path(path), false, readonly, auto_flush)
    if !db_refresh(mut db) {
        if !readonly && db.last_code == SQLITE_BUSY {
            // Another connection holds a transient lock at open time; keep the
            // handle valid so the caller can configure `PRAGMA busy_timeout`
            // before the first statement refreshes the snapshot.
            db_clear_err(mut db)
        } else {
            db.valid = false
        }
    }
    db.data_version = 1
    db
}

fn pager_error(mut db: Sqlite, rc: i64) -> bool {
    if rc == SQLITE_BUSY { db_set_err(mut db, rc, "database busy or snapshot changed") }
    else if rc == SQLITE_CANTOPEN { db_set_err(mut db, rc, "cannot open SQLite file: " + db.path) }
    else if rc == SQLITE_CORRUPT { db_set_err(mut db, rc, "invalid or unsupported SQLite journal") }
    else { db_set_err(mut db, rc, "SQLite storage failure: " + db.path) }
    false
}

// Keep the connection identity stable for existing prepared statements.
// Reuse the column buffers, invalidating compiled plans by generation.
fn db_refresh(mut db: Sqlite) -> bool {
    db_refresh_timeout(mut db, db.busy_timeout_ms)
}

// Frees the image of the whole file before `next` replaces it. Loading may
// already have installed `next`, which then has to stay.
fn db_drop_image(mut db: Sqlite, next: Bytes) {
    let old = __mem.ptr_of(db.file_image)
    if old == 0 || old == __mem.ptr_of(next) { return }
    let _old = sql_take_bytes(old as Bytes)
    db.file_image = Bytes.new()
}

fn sqlite_open_snapshot(path: str) -> Sqlite {
    var db = db_new_empty(pager_path(path), false, true, false)
    db.pages.want = false
    db.valid = db_refresh(mut db) || db.last_code == SQLITE_BUSY
    db.data_version = 1
    if db.valid {
        db.snapshot = true
        db_drop_image(mut db, Bytes.new())
    }
    db
}

fn db_refresh_timeout(mut db: Sqlite, wait: i64) -> bool {
    let start = if db.is_memory || db.tx_depth != 0 { 0 } else { pager_clock() }
    while true {
        if db_refresh_once(mut db, wait) { return true }
        // Another program changed the file while it was loading: start over
        if db.load_busy == 0 || !pager_retry(start, if wait < 250 { 250 } else { wait }) { return false }
        db_clear_err(mut db)
    }
    false
}

fn db_refresh_once(mut db: Sqlite, wait: i64) -> bool {
    db.load_busy = 0
    if !db_check_open(mut db) { return false }
    if db.is_memory || db.snapshot || db.tx_depth != 0 || db.dirty { return true }
    db_trim(mut db)
    var data = Bytes.new()
    var next = pages_new(db.pages.want)
    let rc = pager_open_pages(db.path, db.readonly, wait, db.file_image, mut data, mut db.wal_mark, mut next)
    if rc == -1 { return true }
    if rc == -2 && !db.file_exists { return true }
    if rc == -2 { return pager_error(mut db, SQLITE_CANTOPEN) }
    if rc != 0 { return pager_error(mut db, rc) }
    db.file_exists = true
    if next.size == 0 && db.pages.size == 0 && db.file_image.eq(data) { return true }
    let rowid = db.last_rowid
    let total = db.total_changes
    let changes = db.last_changes
    db.schema_gen += 1
    db.file_roots.clear()
    db.index_roots.clear()
    db.views.clear(); db.view_names.clear(); db.view_hidden.clear(); db.view_stack.clear()
    db.triggers.clear(); db.trigger_dropped.clear(); db.trigger_name_map.clear()
    db.tbl_name_map.clear()
    db.tbl_names.clear()
    db.tbl_sql.clear()
    db.tbl_dropped.clear()
    db.tbl_col_start.clear()
    db.tbl_col_count.clear()
    db.tbl_pk_col.clear()
    db.tbl_without_rowid.clear()
    db.tbl_is_temp.clear()
    db.fks.clear()
    db.tbl_fk_start.clear()
    db.tbl_fk_count.clear()
    db.fk_heads.clear()
    db.fk_actions.clear()
    db.fk_generation = -1
    db.tbl_checks.clear()
    db.checks.clear()
    db.tbl_next_rowid.clear()
    db.tbl_row_count.clear()
    db.tbl_total_slots.clear()
    db.tbl_has_deletes.clear()
    db.tbl_seq_pk.clear()
    db.tbl_first_blk.clear()
    db.tbl_last_blk.clear()
    db.tbl_blk_count.clear()
    db.tbl_blk_map.clear()
    db.col_names.clear()
    db.col_names_lower.clear()
    db.col_types.clear()
    db.col_defaults.clear()
    db.col_aff.clear()
    db.col_flags.clear()
    db.col_def_tag.clear()
    db.col_def_val.clear()
    db.col_def_expr.clear()
    db.def_pools.clear()
    db.idx_name_map.clear()
    db.idx_names.clear()
    db.idx_sql.clear()
    db.idx_dropped.clear()
    db.idx_tid.clear()
    db.idx_keys.clear()
    db.idx_col.clear()
    db.idx_unique.clear()
    db.multi_heads.clear()
    db.idx_int_head.clear()
    db.idx_str_head.clear()
    db.idx_chain_loc.clear()
    db.idx_chain_next.clear()
    db.row_indexes.clear()
    db.blk_tid.clear()
    db.blk_count.clear()
    db.blk_next.clear()
    db.blk_cell_base.clear()
    db.blk_row_base.clear()
    db.cell_vals.clear()
    db.cell_tags.clear()
    db.row_ids.clear()
    db.row_alive.clear()
    db.blob_arena.clear()
    db.big_blobs.clear()
    db.big_blob_off.clear()
    db.big_blob_len.clear()
    db.big_key.clear()
    db.big_rid.clear()
    db.big_loaded.clear()
    db.cold_unread.clear()
    db.schema_cookie = 0
    db.loaded_pages = 0
    db.free_pages = 0
    db.encoding = 1
    db.auto_vacuum = 0
    db.pending_size = 0
    db.pending_vacuum = -1
    db.user_version = 0
    db.application_id = 0
    // Values may be needed while loading, so the image has to be in place.
    db_drop_image(mut db, data)
    db.file_image = take data
    db.pages = take next
    db.loading = true
    let loaded = sqlite_load_from_bytes(mut db, db.file_image)
    db.loading = false
    pages_end(mut db.pages)
    if !loaded || db.cold_failed != 0 {
        if db.pages.failed == SQLITE_BUSY || db.cold_failed == SQLITE_BUSY { db.load_busy = 1 }
        let failed = db.pages.failed
        db.wal_mark.clear()
        pages_whole(mut db.pages)
        db_drop_image(mut db, Bytes.new())
        if loaded { return pager_error(mut db, db.cold_failed) }
        // Not a damaged file, but one that could not be read. The next statement loads it.
        if failed != 0 { db.valid = true; return pager_error(mut db, failed) }
        return false
    }
    pages_drop(mut db.pages, db.file_image)
    // Only a newly observed external snapshot changes data_version.
    // Our own commits already installed their image in db_flush_internal.
    db.data_version = (db.data_version + 1) & 0xffffffff
    db.last_rowid = rowid
    db.total_changes = total
    db.last_changes = changes
    true
}

// Between statements everything that is also on disk can go.
fn db_trim(mut db: Sqlite) {
    db_cold_retry(mut db)
    db.big_pinned = false
    if db.pages.size == 0 && db.pages.untried { let _ = pages_find(db.path, mut db.pages, db.file_image, db.wal_mark) }
    if db.big_blobs.len() > DB_COLD_KEEP + 2 * db.big_floor { db_big_evict(mut db) }
    pages_drop(mut db.pages, db.file_image)
}

fn db_release_writer(mut db: Sqlite) {
    if db.writer_fd >= 0 {
        pager_release(db.writer_fd)
        db.writer_fd = -1
    }
}

fn db_check_open(mut db: Sqlite) -> bool {
    if !db.valid { return false }
    if db.closed {
        db_set_err(mut db, SQLITE_MISUSE, "database is closed")
        return false
    }
    true
}

// Called by commit before discarding the undo log, or outside a transaction.
// Seek a rowid through the committed table B-tree. A replacement that fits
// the original inline payload leaves every pointer and separator unchanged.
fn sqlite_record_offset(shared: Sqlite, image: Bytes, ps: i64, root: i64, rid: i64, size: i64, mut width: Vec) -> i64 {
    if root < 2 || size > sqlite_local_payload(ps, size, false) { return -1 }
    let img_len = image.len()
    let fptr = __mem.load_i64(__mem.ptr_of(image), 0)
    var pg = root
    for depth in 0..33 {
        let base = (pg - 1) * ps
        let end = base + ps
        if pg < 2 || end > img_len { return -1 }
        var db = (__mem.ptr_of(shared) as Sqlite)
        if !db_page(mut db, pg) { return -1 }
        let kind = __mem.load_u8(fptr, base)
        let leaf = kind == 13
        if !leaf && kind != 5 { return -1 }
        let ptr = base + (if leaf { 8 } else { 12 })
        let count = (__mem.load_u8(fptr, base + 3) << 8) | __mem.load_u8(fptr, base + 4)
        let ptr_end = ptr + 2 * count
        if ptr_end > end { return -1 }
        var lo = 0
        var hi = count
        while lo < hi {
            let mid = (lo + hi) >> 1
            let cell = base + ((__mem.load_u8(fptr, ptr + mid * 2) << 8) | __mem.load_u8(fptr, ptr + mid * 2 + 1))
            if cell < ptr_end || cell >= end { return -1 }
            var key_at = cell + 4
            var plen = 0
            if leaf {
                let b0 = __mem.load_u8(fptr, cell)
                if hint.likely(b0 < 128) {
                    plen = b0
                    key_at = cell + 1
                } else if cell + 1 < end && __mem.load_u8(fptr, cell + 1) < 128 {
                    plen = ((b0 & 127) << 7) | __mem.load_u8(fptr, cell + 1)
                    key_at = cell + 2
                } else {
                    plen = sqlite_read_varint(image, cell, end, mut width)
                    if width[0] == 0 { return -1 }
                    key_at = cell + width[0]
                }
            }
            if key_at >= end { return -1 }
            var key: i64 = 0
            var klen: i64 = 0
            let k0 = __mem.load_u8(fptr, key_at)
            if k0 < 128 {
                key = k0; klen = 1
            } else if key_at + 1 < end && __mem.load_u8(fptr, key_at + 1) < 128 {
                key = ((k0 & 127) << 7) | __mem.load_u8(fptr, key_at + 1); klen = 2
            } else if key_at + 2 < end && __mem.load_u8(fptr, key_at + 2) < 128 {
                key = ((k0 & 127) << 14) | ((__mem.load_u8(fptr, key_at + 1) & 127) << 7) | __mem.load_u8(fptr, key_at + 2); klen = 3
            } else {
                key = sqlite_read_varint(image, key_at, end, mut width)
                klen = width[0]
                if klen == 0 { return -1 }
            }
            if leaf && key == rid {
                let off = key_at + klen
                if plen < 0 || plen > ps - 35 || off + plen > end { return -1 }
                // A zero offset requests repacking or in-place shrink. The pointer
                // slot stays stable across all replacements on this leaf.
                if plen != size {
                    width[1] = ptr + mid * 2
                    if width.len() >= 3 {
                        width[0] = cell
                        width[2] = off + plen - cell
                    }
                    return 0
                }
                return off
            }
            if key < rid { lo = mid + 1 } else { hi = mid }
        }
        if leaf { return -1 }
        let child = if lo == count { base + 8 } else { base + ((__mem.load_u8(fptr, ptr + lo * 2) << 8) | __mem.load_u8(fptr, ptr + lo * 2 + 1)) }
        if child + 4 > end { return -1 }
        pg = __cpu.bswap32(__mem.load_u32(fptr, child)) & 0xFFFFFFFF
    }
    -1
}

// Repack one rowid leaf, keeping all original keys and overflow links.
// Slot offsets index the replacement records. The page base itself is
// reserved as the visited marker, since slot offsets start at base + 8.
fn sqlite_repack_leaf(mut out: Bytes, ps: i64, base: i64, replacements: HashMap, cells: Bytes, mut page: Bytes, mut width: Vec) -> bool {
    let count = out.read_u16_be(base + 3)
    let min = 8 + count * 2
    let end = base + ps
    var top = ps
    for i in 0..count {
        let ptr = 8 + i * 2
        let changed = replacements.get_or(base + ptr, -1)
        if changed >= 0 {
            let n = cells.read_u16_be(changed)
            top -= n
            if top < min { return false }
            page.copy_from(top, cells, changed + 2, n)
        } else {
            let start = base + out.read_u16_be(base + ptr)
            if start < base + min || start >= end { return false }
            let payload = sqlite_read_varint(out, start, end, mut width)
            if width[0] == 0 || payload < 0 || payload > out.len() { return false }
            let key = start + width[0]
            let _ = sqlite_read_varint(out, key, end, mut width)
            if width[0] == 0 { return false }
            let local = sqlite_local_payload(ps, payload, false)
            let n = key - start + width[0] + local + (if local < payload { 4 } else { 0 })
            top -= n
            if top < min || start + n > end { return false }
            page.copy_from(top, out, start, n)
        }
        page.write_u16_be(ptr, top)
    }
    page[0] = 13
    page.write_u16_be(1, 0)
    page.write_u16_be(3, count)
    page.write_u16_be(5, top & 0xffff)
    page[7] = 0
    // Do not leave old values or bytes from a previous leaf in free space.
    for i in min..top { page[i] = 0 }
    out.copy_from(base, page, 0, ps)
    true
}

// Equal-size updates overwrite their payload directly. Batch resized
// cells by leaf so a growing record can use space freed by another row.
// Page splits, overflow changes and indexed keys require a tree rebuild.
// Populates `dirty_hint` with the exact modified page bitmap when ps >= 4096.
fn sqlite_patch_updates(db: Sqlite, mut dirty_hint: Bytes) -> Bytes {
    dirty_hint.clear()
    let image = db.file_image
    let n = db.undo_op.len()
    let ps = db.page_size
    if db.tx_depth == 0 || db.tx_dirty || n == 0 || db.encoding != 1 || !sqlite_valid_page_size(ps) ||
       image.len() < ps || image[20] != 0 || (image[18] == 2) != (db.journal_mode == "wal") ||
       image.read_u16_be(16) != sqlite_page_size_header(ps) {
        return Bytes.new()
    }
    for i in 0..n {
        if db.undo_op[i] != UNDO_UPDATE_CELL { return Bytes.new() }
        let bid = db.undo_b[i] >> BLK_SHIFT
        let tid = db.blk_tid[bid]
        if tid >= db.file_roots.len() || db.tbl_without_rowid[tid] != 0 { return Bytes.new() }
        let col = (db.undo_a[i] - db.blk_cell_base[bid]) / BLK_SIZE
        if col == db.tbl_pk_col[tid] { return Bytes.new() }
        for j in 0..db.idx_tid.len() {
            if db.idx_dropped[j] == 0 && db.idx_tid[j] == tid && (sql_idx_is_special(db.idx_keys[j]) || db_key_contains(db.idx_keys[j], col)) { return Bytes.new() }
        }
    }
    let pages = image.len() / ps
    let track_dirty = ps >= 4096 && image.len() == pages * ps
    if track_dirty {
        dirty_hint.push_bytes(Bytes.zeroed(pages))
        dirty_hint[0] = 1
    }
    var out = image.slice_copy(0, image.len())
    let out_ptr = __mem.load_i64(__mem.ptr_of(out), 0)
    var rec = Bytes.with_capacity(64)
    var hdr = Bytes.with_capacity(16)
    var body = Bytes.with_capacity(48)
    var shrink_buf = Bytes.with_capacity(64)
    var width = Vec.zeroed(3)
    var replacements = 0 as HashMap
    var leaves = Vec.new()
    var cells = Bytes.new()
    for i in 0..n {
        let loc = db.undo_b[i]
        if i > 0 && loc == db.undo_b[i - 1] { continue }
        let bid = loc >> BLK_SHIFT
        let slot = loc & BLK_MASK
        let tid = db.blk_tid[bid]
        let rid = db.row_ids[db.blk_row_base[bid] + slot]
        sqlite_encode_table_record(db, tid, bid, slot, mut rec, mut hdr, mut body)
        let off = sqlite_record_offset(db, out, ps, db.file_roots[tid], rid, rec.len(), mut width)
        if off < 0 { dirty_hint.clear(); return Bytes.new() }
        if off > 0 {
            __mem.memcpy(out_ptr + off, __mem.load_i64(__mem.ptr_of(rec), 0), rec.len())
            if track_dirty { dirty_hint[off / ps] = 1 }
            continue
        }
        let ptr = width[1]
        let base = (ptr / ps) * ps
        let cell_start = width[0]
        let old_cell_len = width[2]
        let new_cell_len = sqlite_varint_size(rec.len()) + sqlite_varint_size(rid) + rec.len()
        let diff = old_cell_len - new_cell_len
        if diff > 0 && diff <= 60 {
            let cur_frag = __mem.load_u8(out_ptr, base + 7)
            if cur_frag + diff <= 60 {
                shrink_buf.clear()
                sqlite_write_varint(mut shrink_buf, rec.len())
                sqlite_write_varint(mut shrink_buf, rid)
                shrink_buf.push_bytes(rec)
                __mem.memcpy(out_ptr + cell_start, __mem.load_i64(__mem.ptr_of(shrink_buf), 0), new_cell_len)
                __mem.memset(out_ptr + cell_start + new_cell_len, 0, diff)
                __mem.store_u8(out_ptr, base + 7, cur_frag + diff)
                if track_dirty { dirty_hint[base / ps] = 1 }
                continue
            }
        }
        if replacements == 0 { replacements = HashMap.with_capacity(16) }
        if replacements.contains(ptr) { continue }
        if !replacements.contains(base) {
            replacements.insert(base, 1)
            leaves.push(base)
        }
        replacements.insert(ptr, cells.len())
        cells.push_u16_be(new_cell_len)
        sqlite_write_varint(mut cells, rec.len())
        sqlite_write_varint(mut cells, rid)
        cells.push_bytes(rec)
    }
    if leaves.len() > 0 {
        var page = Bytes.zeroed(ps)
        for base in leaves {
            if !sqlite_repack_leaf(mut out, ps, base, replacements, cells, mut page, mut width) {
                dirty_hint.clear()
                return Bytes.new()
            }
            if track_dirty { dirty_hint[base / ps] = 1 }
        }
    }
    let change = image.read_u32_be(24) + 1
    out.write_u32_be(24, change)
    out.write_u32_be(92, change)
    out.write_u32_be(96, 0)
    out
}

fn sqlite_restore_backup(mut image: Bytes, old_pgs: Vec[i64], old_data: Bytes, ps: i64) {
    for i in 0..old_pgs.len() {
        image.copy_from(old_pgs[i] * ps, old_data, i * ps, ps)
    }
}

// Fast zero-HashMap leaf repacker using a pre-sorted list of changed cell slots
// for this leaf page and direct raw-pointer varint decoding + memcpy/memset.
fn sqlite_repack_leaf_fast(mut out: Bytes, ps: i64, base: i64, chg_slots: Vec[i64], chg_offs: Vec[i64], nchg: i64, cells: Bytes, mut page: Bytes, mut width: Vec) -> bool {
    let optr = __mem.load_i64(__mem.ptr_of(out), 0)
    let pptr = __mem.load_i64(__mem.ptr_of(page), 0)
    let cptr = __mem.load_i64(__mem.ptr_of(cells), 0)
    let out_len = out.len()
    let count = (__mem.load_u8(optr, base + 3) << 8) | __mem.load_u8(optr, base + 4)
    let min = 8 + count * 2
    let end = base + ps
    let max_inline = ps - 35
    var top = ps
    var ci: i64 = 0
    var next_slot = if nchg > 0 { chg_slots[0] } else { -1 }
    var i: i64 = 0
    while i < count {
        let ptr = 8 + i * 2
        if hint.unlikely(i == next_slot) {
            let co = chg_offs[ci]
            let n = (__mem.load_u8(cptr, co) << 8) | __mem.load_u8(cptr, co + 1)
            top -= n
            if top < min { return false }
            __mem.memcpy(pptr + top, cptr + co + 2, n)
            ci += 1
            next_slot = if ci < nchg { chg_slots[ci] } else { -1 }
        } else {
            let start = base + ((__mem.load_u8(optr, base + ptr) << 8) | __mem.load_u8(optr, base + ptr + 1))
            if hint.unlikely(start < base + min || start >= end) { return false }
            var payload: i64 = 0
            var key = start
            let b0 = __mem.load_u8(optr, start)
            if hint.likely(b0 < 128) {
                payload = b0; key = start + 1
            } else if start + 1 < end && __mem.load_u8(optr, start + 1) < 128 {
                payload = ((b0 & 127) << 7) | __mem.load_u8(optr, start + 1); key = start + 2
            } else {
                payload = sqlite_read_varint(out, start, end, mut width)
                if width[0] == 0 || payload < 0 || payload > out_len { return false }
                key = start + width[0]
            }
            var klen: i64 = 0
            if hint.likely(key < end) {
                let k0 = __mem.load_u8(optr, key)
                if k0 < 128 { klen = 1 }
                else if key + 1 < end && __mem.load_u8(optr, key + 1) < 128 { klen = 2 }
                else if key + 2 < end && __mem.load_u8(optr, key + 2) < 128 { klen = 3 }
                else {
                    let _ = sqlite_read_varint(out, key, end, mut width)
                    klen = width[0]
                    if klen == 0 { return false }
                }
            } else { return false }
            let n = if hint.likely(payload <= max_inline) {
                (key - start) + klen + payload
            } else {
                let local = sqlite_local_payload(ps, payload, false)
                (key - start) + klen + local + (if local < payload { 4 } else { 0 })
            }
            top -= n
            if hint.unlikely(top < min || start + n > end) { return false }
            __mem.memcpy(pptr + top, optr + start, n)
        }
        __mem.store_u8(pptr, ptr, (top >> 8) & 0xFF)
        __mem.store_u8(pptr, ptr + 1, top & 0xFF)
        i += 1
    }
    __mem.store_u8(pptr, 0, 13)
    __mem.store_u8(pptr, 1, 0)
    __mem.store_u8(pptr, 2, 0)
    __mem.store_u8(pptr, 3, (count >> 8) & 0xFF)
    __mem.store_u8(pptr, 4, count & 0xFF)
    __mem.store_u8(pptr, 5, (top >> 8) & 0xFF)
    __mem.store_u8(pptr, 6, top & 0xFF)
    __mem.store_u8(pptr, 7, 0)
    if top > min { __mem.memset(pptr + min, 0, top - min) }
    __mem.memcpy(optr + base, pptr, ps)
    true
}

// Incremental in-place B-tree patcher for commits containing `UNDO_INSERT`,
// non-indexed `UNDO_UPDATE_CELL`, `UNDO_NEXT_ROWID`, and `UNDO_FK_PENDING`.
// Preserves all untouched pages and B-tree roots across commits, appending new
// leaf/overflow pages at the tail of `db.file_image` when leaves split so WAL
// writes stay O(touched pages) instead of rebuilding the entire database image.

fn sqlite_patch_restore(mut db: Sqlite, old_len: i64, ps: i64) {
    if db.file_image.len() != old_len {
        db.file_image.truncate(old_len)
        pages_resize(mut db.pages, old_len / ps)
    }
    sqlite_restore_backup(mut db.file_image, db.patch_pgs, db.patch_old, ps)
}

@inline
fn sqlite_patch_mark_dirty(mut db: Sqlite, pg0: i64, old_pages: i64, ps: i64) {
    if db.patch_dirty[pg0] == 0 {
        db.patch_dirty[pg0] = 1
        if pg0 < old_pages {
            db.patch_pgs.push(pg0)
            db.patch_old.push_bytes_slice(db.file_image, pg0 * ps, ps)
        }
    }
}

fn sqlite_patch_alloc_page(mut db: Sqlite, ps: i64) -> i64 {
    let pg0 = db.file_image.len() / ps
    let pg1 = pg0 + 1
    let lock_page = 0x40000000 / ps + 1
    if pg1 == lock_page || pg1 >= 0x7fffffff { return 0 }
    let old_len = db.file_image.len()
    db.file_image.reserve(ps)
    db.file_image.set_len(old_len + ps)
    let fptr = __mem.load_i64(__mem.ptr_of(db.file_image), 0)
    __mem.memset(fptr + old_len, 0, ps)
    db.patch_dirty.push(1)
    pages_resize(mut db.pages, pg1)
    pg1
}

@inline
fn sqlite_patch_serial_len(st: i64) -> i64 {
    if st == 0 || st == 8 || st == 9 { return 0 }
    if st >= 1 && st <= 4 { return st }
    if st == 5 { return 6 }
    if st == 6 || st == 7 { return 8 }
    if st >= 12 { return (st - 12) >> 1 }
    -1
}

@inline
fn sqlite_patch_read_sint(buf: Bytes, off: i64, st: i64) -> i64 {
    if st == 8 { return 0 }
    if st == 9 { return 1 }
    let b0 = buf[off]
    var v: i64 = if b0 >= 128 { b0 - 256 } else { b0 }
    if st == 1 { return v }
    v = (v << 8) | buf[off + 1]
    if st == 2 { return v }
    v = (v << 8) | buf[off + 2]
    if st == 3 { return v }
    v = (v << 8) | buf[off + 3]
    if st == 4 { return v }
    v = (v << 8) | buf[off + 4]
    v = (v << 8) | buf[off + 5]
    if st == 5 { return v }
    v = (v << 8) | buf[off + 6]
    (v << 8) | buf[off + 7]
}

fn sqlite_patch_cmp_bytes(a: Bytes, a_off: i64, a_len: i64, b: Bytes, b_off: i64, b_len: i64, coll: i64) -> i64 {
    var la = a_len
    var lb = b_len
    if coll == COLL_RTRIM {
        while la > 0 && a[a_off + la - 1] == 32 { la -= 1 }
        while lb > 0 && b[b_off + lb - 1] == 32 { lb -= 1 }
    }
    let lim = if la < lb { la } else { lb }
    var i: i64 = 0
    if coll == COLL_NOCASE {
        while i < lim {
            var ca = a[a_off + i]
            var cb = b[b_off + i]
            if ca >= 65 && ca <= 90 { ca += 32 }
            if cb >= 65 && cb <= 90 { cb += 32 }
            if ca != cb { return if ca < cb { -1 } else { 1 } }
            i += 1
        }
    } else {
        while i < lim {
            let ca = a[a_off + i]
            let cb = b[b_off + i]
            if ca != cb { return if ca < cb { -1 } else { 1 } }
            i += 1
        }
    }
    if la < lb { return -1 }
    if la > lb { return 1 }
    0
}

// Compares an inline SQLite index record `a` (inside `img` at `a_off..a_off+a_len`)
// against newly encoded index record `b` (`0..b.len()`) under `key`.
// Returns -1, 0, 1 on success, or -999 if a record is malformed/unsupported.
fn sqlite_patch_cmp_index_recs(img: Bytes, a_off: i64, a_len: i64, b: Bytes, key: SqlIndexKey, mut width: Vec) -> i64 {
    let a_end = a_off + a_len
    let b_len = b.len()
    if a_off < 0 || a_end > img.len() || b_len < 2 { return -999 }
    let ah_len = sqlite_read_varint(img, a_off, a_end, mut width)
    let ah_vl = width[0]
    if ah_vl == 0 || ah_len < ah_vl || a_off + ah_len > a_end { return -999 }
    let bh_len = sqlite_read_varint(b, 0, b_len, mut width)
    let bh_vl = width[0]
    if bh_vl == 0 || bh_len < bh_vl || bh_len > b_len { return -999 }
    var ah = a_off + ah_vl
    let ah_end = a_off + ah_len
    var bh = bh_vl
    let bh_end = bh_len
    var ad = ah_end
    var bd = bh_end
    let nkey = key.cols.len()
    let ncols = nkey + 1
    var c: i64 = 0
    while c < ncols {
        if ah >= ah_end || bh >= bh_end { return -999 }
        let sta = sqlite_read_varint(img, ah, ah_end, mut width)
        if width[0] == 0 { return -999 }
        ah += width[0]
        let stb = sqlite_read_varint(b, bh, bh_end, mut width)
        if width[0] == 0 { return -999 }
        bh += width[0]
        let la = sqlite_patch_serial_len(sta)
        let lb = sqlite_patch_serial_len(stb)
        if la < 0 || lb < 0 || ad + la > a_end || bd + lb > b_len { return -999 }

        let cla = if sta == 0 { 0 } else if sta <= 9 { 1 } else if (sta & 1) == 1 { 2 } else { 3 }
        let clb = if stb == 0 { 0 } else if stb <= 9 { 1 } else if (stb & 1) == 1 { 2 } else { 3 }
        var cmp: i64 = 0
        if cla != clb {
            cmp = if cla < clb { -1 } else { 1 }
        } else if cla == 1 {
            if sta != 7 && stb != 7 {
                let va = sqlite_patch_read_sint(img, ad, sta)
                let vb = sqlite_patch_read_sint(b, bd, stb)
                cmp = if va < vb { -1 } else if va > vb { 1 } else { 0 }
            } else if sta == 7 && stb == 7 {
                let fa = math.f64_from_bits(img.read_u64_be(ad))
                let fb = math.f64_from_bits(b.read_u64_be(bd))
                cmp = if fa < fb { -1 } else if fa > fb { 1 } else { 0 }
            } else if sta == 7 {
                cmp = 0 - sqlite_int_real_cmp(sqlite_patch_read_sint(b, bd, stb), math.f64_from_bits(img.read_u64_be(ad)))
            } else {
                cmp = sqlite_int_real_cmp(sqlite_patch_read_sint(img, ad, sta), math.f64_from_bits(b.read_u64_be(bd)))
            }
        } else if cla == 2 {
            let coll = if c < key.coll.len() { key.coll[c] } else { COLL_BINARY }
            cmp = sqlite_patch_cmp_bytes(img, ad, la, b, bd, lb, coll)
        } else if cla == 3 {
            cmp = sqlite_patch_cmp_bytes(img, ad, la, b, bd, lb, COLL_BINARY)
        }
        if cmp != 0 {
            if c < nkey && key.desc[c] != 0 { return -cmp }
            return cmp
        }
        ad += la
        bd += lb
        c += 1
    }
    0
}

// Appends a newly inserted rowid cell to the rightmost leaf of table `tid`'s B-tree,
// splitting the rightmost leaf and promoting into its parent interior page when full.
fn sqlite_patch_table_insert(
    mut db: Sqlite, tid: i64, bid: i64, slot: i64, rid: i64, old_pages: i64, ps: i64,
    mut rec: Bytes, mut hdr: Bytes, mut body: Bytes, mut cell: Bytes, mut anc: Vec[i64], mut width: Vec,
) -> bool {
    let root = db.file_roots[tid]
    if root < 2 { return false }
    anc.clear()
    var pg = root
    var depth: i64 = 0
    while depth < 32 {
        let base = (pg - 1) * ps
        if pg < 2 || base + ps > db.file_image.len() || !db_page(mut db, pg) { return false }
        let kind = db.file_image[base]
        if kind == 13 { break }
        if kind != 5 { return false }
        anc.push(pg)
        pg = db.file_image.read_u32_be(base + 8)
        depth += 1
    }
    if depth >= 32 { return false }
    let lbase = (pg - 1) * ps
    if db.file_image[lbase] != 13 { return false }
    let first_fb = db.file_image.read_u16_be(lbase + 1)
    let count = db.file_image.read_u16_be(lbase + 3)
    var top = if count == 0 { ps } else { db.file_image.read_u16_be(lbase + 5) }
    if top == 0 { top = 65536 }
    if top > ps || top < 8 + count * 2 { return false }

    // Require strictly ascending rowid append at the rightmost leaf.
    var last_rid: i64 = 0
    if count > 0 {
        let lp = db.file_image.read_u16_be(lbase + 8 + (count - 1) * 2)
        if lp < 8 + count * 2 || lp >= ps { return false }
        let coff = lbase + lp
        let _plen = sqlite_read_varint(db.file_image, coff, lbase + ps, mut width)
        if width[0] == 0 { return false }
        let r_off = coff + width[0]
        last_rid = sqlite_read_varint(db.file_image, r_off, lbase + ps, mut width)
        if width[0] == 0 || rid <= last_rid { return false }
    }

    sqlite_encode_table_record(db, tid, bid, slot, mut rec, mut hdr, mut body)
    let plen = rec.len()
    let local = sqlite_local_payload(ps, plen, false)
    var first_ovfl: i64 = 0
    if local < plen {
        first_ovfl = sqlite_patch_alloc_page(mut db, ps)
        if first_ovfl == 0 { return false }
        var cur_opg = first_ovfl
        var pos = local
        var rem = plen - local
        let chunk_max = ps - 4
        while rem > 0 {
            let take_n = if rem > chunk_max { chunk_max } else { rem }
            let next_opg = if rem > take_n { sqlite_patch_alloc_page(mut db, ps) } else { 0 }
            if rem > take_n && next_opg == 0 { return false }
            let obase = (cur_opg - 1) * ps
            db.file_image.write_u32_be(obase, next_opg)
            db.file_image.copy_from(obase + 4, rec, pos, take_n)
            pos += take_n
            rem -= take_n
            cur_opg = next_opg
        }
    }

    cell.clear()
    sqlite_write_varint(mut cell, plen)
    sqlite_write_varint(mut cell, rid)
    cell.push_bytes_slice(rec, 0, local)
    if local < plen { cell.push_u32_be(first_ovfl) }
    let csz = cell.len()
    let min_off = 8 + (count + 1) * 2

    // Fast path: fits directly on the existing rightmost leaf page.
    if first_fb == 0 && top - csz >= min_off {
        sqlite_patch_mark_dirty(mut db, pg - 1, old_pages, ps)
        let new_top = top - csz
        db.file_image.copy_from(lbase + new_top, cell, 0, csz)
        db.file_image.write_u16_be(lbase + 8 + count * 2, new_top)
        db.file_image.write_u16_be(lbase + 3, count + 1)
        db.file_image.write_u16_be(lbase + 5, new_top & 0xffff)
        return true
    }

    // Rightmost leaf split: leave old leaf packed, place new cell on a fresh leaf.
    if count == 0 || 8 + 2 + csz > ps { return false }
    let new_pg = sqlite_patch_alloc_page(mut db, ps)
    if new_pg == 0 { return false }
    let nbase = (new_pg - 1) * ps
    let ntop = ps - csz
    db.file_image[nbase] = 13
    db.file_image.write_u16_be(nbase + 3, 1)
    db.file_image.write_u16_be(nbase + 5, ntop & 0xffff)
    db.file_image.write_u16_be(nbase + 8, ntop)
    db.file_image.copy_from(nbase + ntop, cell, 0, csz)

    // Promote `(old_leaf, last_rid)` into parent interior page (preserving root page number).
    if anc.len() == 0 {
        sqlite_patch_mark_dirty(mut db, root - 1, old_pages, ps)
        let left_pg = sqlite_patch_alloc_page(mut db, ps)
        if left_pg == 0 { return false }
        let rbase = (root - 1) * ps
        let left_base = (left_pg - 1) * ps
        db.file_image.copy_from(left_base, db.file_image, rbase, ps)
        let fptr = __mem.load_i64(__mem.ptr_of(db.file_image), 0)
        __mem.memset(fptr + rbase, 0, ps)
        cell.clear()
        cell.push_u32_be(left_pg)
        sqlite_write_varint(mut cell, last_rid)
        let itop = ps - cell.len()
        db.file_image[rbase] = 5
        db.file_image.write_u16_be(rbase + 3, 1)
        db.file_image.write_u16_be(rbase + 5, itop & 0xffff)
        db.file_image.write_u32_be(rbase + 8, new_pg)
        db.file_image.write_u16_be(rbase + 12, itop)
        db.file_image.copy_from(rbase + itop, cell, 0, cell.len())
        return true
    }

    let parent = anc[anc.len() - 1]
    let pbase = (parent - 1) * ps
    let pfb = db.file_image.read_u16_be(pbase + 1)
    let pcount = db.file_image.read_u16_be(pbase + 3)
    var ptop = if pcount == 0 { ps } else { db.file_image.read_u16_be(pbase + 5) }
    if ptop == 0 { ptop = 65536 }
    cell.clear()
    cell.push_u32_be(pg)
    sqlite_write_varint(mut cell, last_rid)
    let icsz = cell.len()
    if pfb != 0 || ptop - icsz < 12 + (pcount + 1) * 2 { return false }
    sqlite_patch_mark_dirty(mut db, parent - 1, old_pages, ps)
    let new_ptop = ptop - icsz
    db.file_image.copy_from(pbase + new_ptop, cell, 0, icsz)
    db.file_image.write_u16_be(pbase + 12 + pcount * 2, new_ptop)
    db.file_image.write_u16_be(pbase + 3, pcount + 1)
    db.file_image.write_u16_be(pbase + 5, new_ptop & 0xffff)
    db.file_image.write_u32_be(pbase + 8, new_pg)
    true
}

// Writes a slice `[lo..hi)` of `all_cells` into an index leaf page (0x0A) at `pg1`.
fn sqlite_patch_write_index_leaf(
    mut img: Bytes, pg1: i64, ps: i64, all_cells: Bytes, all_offs: Vec[i64], all_lens: Vec[i64], lo: i64, hi: i64
) -> bool {
    let base = (pg1 - 1) * ps
    let fptr = __mem.load_i64(__mem.ptr_of(img), 0)
    __mem.memset(fptr + base, 0, ps)
    let cnt = hi - lo
    let min_off = 8 + cnt * 2
    var top = ps
    var i: i64 = 0
    while i < cnt {
        let len = all_lens[lo + i]
        top -= len
        if top < min_off { return false }
        img.copy_from(base + top, all_cells, all_offs[lo + i], len)
        img.write_u16_be(base + 8 + i * 2, top)
        i += 1
    }
    img[base] = 10
    img.write_u16_be(base + 3, cnt)
    img.write_u16_be(base + 5, top & 0xffff)
    true
}

// Inserts one inline index entry for row `loc` into index `iid`'s B-tree,
// splitting the leaf and promoting its separator cell to its parent when full.
fn sqlite_patch_index_insert(
    mut db: Sqlite, iid: i64, loc: i64, old_pages: i64, ps: i64,
    mut irec: Bytes, mut ihdr: Bytes, mut icell: Bytes, mut anc_pgs: Vec[i64], mut anc_slots: Vec[i64], mut width: Vec,
) -> bool {
    let root = db.index_roots[iid]
    if root < 2 { return false }
    let key = db.idx_keys[iid]
    sqlite_encode_index_record(db, key, loc, mut irec, mut ihdr)
    let plen = irec.len()
    let max_loc = sqlite_local_payload(ps, plen, true)
    if plen > max_loc { return false }
    icell.clear()
    sqlite_write_varint(mut icell, plen)
    icell.push_bytes(irec)
    let csz = icell.len()

    anc_pgs.clear()
    anc_slots.clear()
    var pg = root
    var pos: i64 = 0
    var depth: i64 = 0
    while depth < 32 {
        let base = (pg - 1) * ps
        if pg < 2 || base + ps > db.file_image.len() || !db_page(mut db, pg) { return false }
        let kind = db.file_image[base]
        let is_leaf = kind == 10
        if !is_leaf && kind != 2 { return false }
        let hdr_sz = if is_leaf { 8 } else { 12 }
        let count = db.file_image.read_u16_be(base + 3)
        if hdr_sz + count * 2 > ps { return false }
        var lo: i64 = 0
        var hi = count
        while lo < hi {
            let mid = (lo + hi) >> 1
            let ptr = db.file_image.read_u16_be(base + hdr_sz + mid * 2)
            if ptr < hdr_sz + count * 2 || ptr >= ps { return false }
            let p_off = base + ptr + (if is_leaf { 0 } else { 4 })
            let mlen = sqlite_read_varint(db.file_image, p_off, base + ps, mut width)
            let mvl = width[0]
            if mvl == 0 || mlen > sqlite_local_payload(ps, mlen, true) || p_off + mvl + mlen > base + ps { return false }
            let cmp = sqlite_patch_cmp_index_recs(db.file_image, p_off + mvl, mlen, irec, key, mut width)
            if cmp == -999 || cmp == 0 { return false }
            if cmp < 0 { lo = mid + 1 } else { hi = mid }
        }
        if is_leaf {
            pos = lo
            break
        }
        anc_pgs.push(pg)
        anc_slots.push(lo)
        if lo < count {
            let ptr = db.file_image.read_u16_be(base + 12 + lo * 2)
            pg = db.file_image.read_u32_be(base + ptr)
        } else {
            pg = db.file_image.read_u32_be(base + 8)
        }
        depth += 1
    }
    if depth >= 32 { return false }

    let lbase = (pg - 1) * ps
    let first_fb = db.file_image.read_u16_be(lbase + 1)
    let count = db.file_image.read_u16_be(lbase + 3)
    var top = if count == 0 { ps } else { db.file_image.read_u16_be(lbase + 5) }
    if top == 0 { top = 65536 }
    if top > ps || top < 8 + count * 2 { return false }
    let min_off = 8 + (count + 1) * 2

    // Fast path: fits directly on existing index leaf page.
    if first_fb == 0 && top - csz >= min_off {
        sqlite_patch_mark_dirty(mut db, pg - 1, old_pages, ps)
        let new_top = top - csz
        db.file_image.copy_from(lbase + new_top, icell, 0, csz)
        var k = count
        while k > pos {
            let prev_p = db.file_image.read_u16_be(lbase + 8 + (k - 1) * 2)
            db.file_image.write_u16_be(lbase + 8 + k * 2, prev_p)
            k -= 1
        }
        db.file_image.write_u16_be(lbase + 8 + pos * 2, new_top)
        db.file_image.write_u16_be(lbase + 3, count + 1)
        db.file_image.write_u16_be(lbase + 5, new_top & 0xffff)
        return true
    }

    // Index leaf split: collect sorted cells, promote separator to parent.
    if count < 2 { return false }
    let total = count + 1
    var all_cells = Bytes.with_capacity(ps + csz)
    var all_offs = Vec.with_capacity(total)
    var all_lens = Vec.with_capacity(total)
    var ci: i64 = 0
    while ci <= count {
        if ci == pos {
            all_offs.push(all_cells.len())
            all_lens.push(csz)
            all_cells.push_bytes(icell)
        }
        if ci < count {
            let ptr = db.file_image.read_u16_be(lbase + 8 + ci * 2)
            let c_off = lbase + ptr
            let clen = sqlite_read_varint(db.file_image, c_off, lbase + ps, mut width)
            let cvl = width[0]
            if cvl == 0 || clen > sqlite_local_payload(ps, clen, true) || c_off + cvl + clen > lbase + ps { return false }
            let tot_c = cvl + clen
            all_offs.push(all_cells.len())
            all_lens.push(tot_c)
            all_cells.push_bytes_slice(db.file_image, c_off, tot_c)
        }
        ci += 1
    }
    let sep = if pos == count { count - 1 } else { total >> 1 }
    let sep_off = all_offs[sep]
    let sep_len = all_lens[sep]

    if anc_pgs.len() == 0 {
        sqlite_patch_mark_dirty(mut db, root - 1, old_pages, ps)
        let left_pg = sqlite_patch_alloc_page(mut db, ps)
        let right_pg = sqlite_patch_alloc_page(mut db, ps)
        if left_pg == 0 || right_pg == 0 { return false }
        if !sqlite_patch_write_index_leaf(mut db.file_image, left_pg, ps, all_cells, all_offs, all_lens, 0, sep) { return false }
        if !sqlite_patch_write_index_leaf(mut db.file_image, right_pg, ps, all_cells, all_offs, all_lens, sep + 1, total) { return false }
        let rbase = (root - 1) * ps
        let fptr = __mem.load_i64(__mem.ptr_of(db.file_image), 0)
        __mem.memset(fptr + rbase, 0, ps)
        let icsz = 4 + sep_len
        let itop = ps - icsz
        if itop < 14 { return false }
        db.file_image[rbase] = 2
        db.file_image.write_u16_be(rbase + 3, 1)
        db.file_image.write_u16_be(rbase + 5, itop & 0xffff)
        db.file_image.write_u32_be(rbase + 8, right_pg)
        db.file_image.write_u16_be(rbase + 12, itop)
        db.file_image.write_u32_be(rbase + itop, left_pg)
        db.file_image.copy_from(rbase + itop + 4, all_cells, sep_off, sep_len)
        return true
    }

    let parent = anc_pgs[anc_pgs.len() - 1]
    let pslot = anc_slots[anc_slots.len() - 1]
    let pbase = (parent - 1) * ps
    let pfb = db.file_image.read_u16_be(pbase + 1)
    let pcount = db.file_image.read_u16_be(pbase + 3)
    var ptop = if pcount == 0 { ps } else { db.file_image.read_u16_be(pbase + 5) }
    if ptop == 0 { ptop = 65536 }
    let icsz = 4 + sep_len
    if pfb != 0 || ptop - icsz < 12 + (pcount + 1) * 2 { return false }

    sqlite_patch_mark_dirty(mut db, pg - 1, old_pages, ps)
    sqlite_patch_mark_dirty(mut db, parent - 1, old_pages, ps)
    let right_pg = sqlite_patch_alloc_page(mut db, ps)
    if right_pg == 0 { return false }
    if !sqlite_patch_write_index_leaf(mut db.file_image, pg, ps, all_cells, all_offs, all_lens, 0, sep) { return false }
    if !sqlite_patch_write_index_leaf(mut db.file_image, right_pg, ps, all_cells, all_offs, all_lens, sep + 1, total) { return false }

    let new_ptop = ptop - icsz
    db.file_image.write_u32_be(pbase + new_ptop, pg)
    db.file_image.copy_from(pbase + new_ptop + 4, all_cells, sep_off, sep_len)
    var pk = pcount
    while pk > pslot {
        let prev_p = db.file_image.read_u16_be(pbase + 12 + (pk - 1) * 2)
        db.file_image.write_u16_be(pbase + 12 + pk * 2, prev_p)
        pk -= 1
    }
    db.file_image.write_u16_be(pbase + 12 + pslot * 2, new_ptop)
    if pslot == pcount {
        db.file_image.write_u32_be(pbase + 8, right_pg)
    } else {
        let nxt_ptr = db.file_image.read_u16_be(pbase + 12 + (pslot + 1) * 2)
        db.file_image.write_u32_be(pbase + nxt_ptr, right_pg)
    }
    db.file_image.write_u16_be(pbase + 3, pcount + 1)
    db.file_image.write_u16_be(pbase + 5, new_ptop & 0xffff)
    true
}

// In-place DML patcher for verified commits (both `UNDO_INSERT` and non-indexed
// `UNDO_UPDATE_CELL`). Saves only the original bytes of touched pre-existing pages
// and appends new pages at the tail of `db.file_image` on leaf splits or overflow.
fn sqlite_patch_updates_inplace(mut db: Sqlite) -> bool {
    db.patch_dirty.clear()
    db.patch_pgs.clear()
    db.patch_old.clear()
    db.patch_hdr.clear()
    let ps = db.page_size
    let old_len = db.file_image.len()
    if db.tx_depth == 0 || db.tx_dirty || db.undo_op.len() == 0 || db.encoding != 1 || ps < 4096 ||
       db.auto_vacuum != 0 || !sqlite_valid_page_size(ps) || old_len < ps || old_len % ps != 0 ||
       db.file_image[20] != 0 || (db.file_image[18] == 2) != (db.journal_mode == "wal") ||
       db.file_image.read_u16_be(16) != sqlite_page_size_header(ps) {
        return false
    }
    let n = db.undo_op.len()
    var has_inserts = false
    var has_updates = false
    var ins_locs = Vec.new()
    var ins_tids = Vec.new()
    var ins_rids = Vec.new()
    for i in 0..n {
        let op = db.undo_op[i]
        if op == UNDO_NEXT_ROWID || op == UNDO_FK_PENDING { continue }
        if op == UNDO_INSERT {
            let tid = db.undo_a[i]
            let loc = db.undo_b[i]
            let bid = loc >> BLK_SHIFT
            let slot = loc & BLK_MASK
            if tid < 0 || tid >= db.file_roots.len() || db.file_roots[tid] < 2 || db.tbl_without_rowid[tid] != 0 { return false }
            if db.row_alive[db.blk_row_base[bid] + slot] == 0 { return false }
            for j in 0..db.idx_tid.len() {
                if db.idx_dropped[j] == 0 && db.idx_tid[j] == tid {
                    if j >= db.index_roots.len() || db.index_roots[j] < 2 || sql_idx_is_special(db.idx_keys[j]) { return false }
                }
            }
            ins_locs.push(loc)
            ins_tids.push(tid)
            ins_rids.push(db.row_ids[db.blk_row_base[bid] + slot])
            has_inserts = true
            continue
        }
        if op != UNDO_UPDATE_CELL { return false }
        let loc = db.undo_b[i]
        var is_new_row = false
        for k in 0..ins_locs.len() {
            if ins_locs[k] == loc { is_new_row = true; break }
        }
        if is_new_row { continue }
        let bid = loc >> BLK_SHIFT
        let tid = db.blk_tid[bid]
        if tid >= db.file_roots.len() || db.file_roots[tid] < 2 || db.tbl_without_rowid[tid] != 0 { return false }
        let col = (db.undo_a[i] - db.blk_cell_base[bid]) / BLK_SIZE
        if col == db.tbl_pk_col[tid] { return false }
        for j in 0..db.idx_tid.len() {
            if db.idx_dropped[j] == 0 && db.idx_tid[j] == tid && (sql_idx_is_special(db.idx_keys[j]) || db_key_contains(db.idx_keys[j], col)) { return false }
        }
        has_updates = true
    }
    if !has_inserts && !has_updates { return false }

    let old_pages = old_len / ps
    db.patch_dirty.reserve(old_pages + 16)
    db.patch_dirty.set_len(old_pages)
    __mem.memset(__mem.load_i64(__mem.ptr_of(db.patch_dirty), 0), 0, old_pages)
    db.patch_hdr.push_bytes_slice(db.file_image, 0, 100)
    db.patch_old.reserve(ps * 8)

    var rec = Bytes.with_capacity(128)
    var hdr = Bytes.with_capacity(32)
    var body = Bytes.with_capacity(96)
    var width = Vec.zeroed(3)

    // 1. Apply all row inserts (table B-tree rightmost append + index B-tree inserts).
    if has_inserts {
        var cell = Bytes.with_capacity(256)
        var anc = Vec[i64].with_capacity(16)
        var anc_slots = Vec[i64].with_capacity(16)
        var irec = Bytes.with_capacity(128)
        var ihdr = Bytes.with_capacity(32)
        var icell = Bytes.with_capacity(160)
        for k in 0..ins_locs.len() {
            let loc = ins_locs[k]
            let tid = ins_tids[k]
            let rid = ins_rids[k]
            let bid = loc >> BLK_SHIFT
            let slot = loc & BLK_MASK
            if !sqlite_patch_table_insert(mut db, tid, bid, slot, rid, old_pages, ps, mut rec, mut hdr, mut body, mut cell, mut anc, mut width) {
                sqlite_patch_restore(mut db, old_len, ps)
                db.patch_dirty.clear()
                return false
            }
            for j in 0..db.idx_tid.len() {
                if db.idx_dropped[j] == 0 && db.idx_tid[j] == tid {
                    if !sqlite_patch_index_insert(mut db, j, loc, old_pages, ps, mut irec, mut ihdr, mut icell, mut anc, mut anc_slots, mut width) {
                        sqlite_patch_restore(mut db, old_len, ps)
                        db.patch_dirty.clear()
                        return false
                    }
                }
            }
        }
    }

    // 2. Apply all non-indexed cell updates on pre-existing rows.
    if has_updates {
        var leaves = 0 as Vec[i64]
        var chg_base = 0 as Vec[i64]
        var chg_slot = 0 as Vec[i64]
        var chg_off = 0 as Vec[i64]
        var cells = 0 as Bytes
        var shrink_buf = Bytes.with_capacity(64)
        let img_ptr = __mem.load_i64(__mem.ptr_of(db.file_image), 0)
        for i in 0..n {
            if db.undo_op[i] != UNDO_UPDATE_CELL { continue }
            let loc = db.undo_b[i]
            if i > 0 && db.undo_op[i - 1] == UNDO_UPDATE_CELL && loc == db.undo_b[i - 1] { continue }
            if has_inserts {
                var is_new_row = false
                for k in 0..ins_locs.len() {
                    if ins_locs[k] == loc { is_new_row = true; break }
                }
                if is_new_row { continue }
            }
            let bid = loc >> BLK_SHIFT
            let slot = loc & BLK_MASK
            let tid = db.blk_tid[bid]
            let rid = db.row_ids[db.blk_row_base[bid] + slot]
            sqlite_encode_table_record(db, tid, bid, slot, mut rec, mut hdr, mut body)
            let off = sqlite_record_offset(db, db.file_image, ps, db.file_roots[tid], rid, rec.len(), mut width)
            if off < 0 {
                sqlite_patch_restore(mut db, old_len, ps)
                db.patch_dirty.clear()
                return false
            }
            if off > 0 {
                let pg = off / ps
                sqlite_patch_mark_dirty(mut db, pg, old_pages, ps)
                __mem.memcpy(img_ptr + off, __mem.load_i64(__mem.ptr_of(rec), 0), rec.len())
                continue
            }
            let ptr = width[1]
            let base = (ptr / ps) * ps
            let cell_start = width[0]
            let old_cell_len = width[2]
            let new_cell_len = sqlite_varint_size(rec.len()) + sqlite_varint_size(rid) + rec.len()
            let diff = old_cell_len - new_cell_len
            if diff > 0 && diff <= 60 {
                let cur_frag = __mem.load_u8(img_ptr, base + 7)
                if cur_frag + diff <= 60 {
                    let pg = base / ps
                    sqlite_patch_mark_dirty(mut db, pg, old_pages, ps)
                    shrink_buf.clear()
                    sqlite_write_varint(mut shrink_buf, rec.len())
                    sqlite_write_varint(mut shrink_buf, rid)
                    shrink_buf.push_bytes(rec)
                    __mem.memcpy(img_ptr + cell_start, __mem.load_i64(__mem.ptr_of(shrink_buf), 0), new_cell_len)
                    __mem.memset(img_ptr + cell_start + new_cell_len, 0, diff)
                    __mem.store_u8(img_ptr, base + 7, cur_frag + diff)
                    continue
                }
            }
            if leaves == 0 {
                leaves = Vec.with_capacity(8)
                chg_base = Vec.with_capacity(16)
                chg_slot = Vec.with_capacity(16)
                chg_off = Vec.with_capacity(16)
                cells = Bytes.with_capacity(256)
            }
            let cslot = (ptr - base - 8) >> 1
            var dup = false
            for k in 0..chg_base.len() {
                if chg_base[k] == base && chg_slot[k] == cslot { dup = true; break }
            }
            if dup { continue }
            var seen_leaf = false
            for k in 0..leaves.len() {
                if leaves[k] == base { seen_leaf = true; break }
            }
            if !seen_leaf { leaves.push(base) }
            chg_base.push(base)
            chg_slot.push(cslot)
            chg_off.push(cells.len())
            cells.push_u16_be(new_cell_len)
            sqlite_write_varint(mut cells, rec.len())
            sqlite_write_varint(mut cells, rid)
            cells.push_bytes(rec)
        }
        if leaves != 0 && leaves.len() > 0 {
            var page = Bytes.with_capacity(ps)
            page.set_len(ps)
            var lslots = Vec.with_capacity(16)
            var loffs = Vec.with_capacity(16)
            let n_all = chg_base.len()
            for base in leaves {
                let pg = base / ps
                sqlite_patch_mark_dirty(mut db, pg, old_pages, ps)
                lslots.clear()
                loffs.clear()
                for k in 0..n_all {
                    if chg_base[k] == base {
                        let s = chg_slot[k]
                        let o = chg_off[k]
                        var pos = lslots.len()
                        lslots.push(s)
                        loffs.push(o)
                        while pos > 0 && lslots[pos - 1] > s {
                            lslots[pos] = lslots[pos - 1]
                            loffs[pos] = loffs[pos - 1]
                            pos -= 1
                        }
                        lslots[pos] = s
                        loffs[pos] = o
                    }
                }
                if !sqlite_repack_leaf_fast(mut db.file_image, ps, base, lslots, loffs, lslots.len(), cells, mut page, mut width) {
                    sqlite_patch_restore(mut db, old_len, ps)
                    db.patch_dirty.clear()
                    return false
                }
            }
        }
    }

    let new_pages = db.file_image.len() / ps
    // The first transaction of a log has the header page, to repair a torn checkpoint
    if new_pages > old_pages || db.journal_mode != "wal" || pager_log_empty(db.wal_mark) {
        sqlite_patch_mark_dirty(mut db, 0, old_pages, ps)
        let change = db.file_image.read_u32_be(24) + 1
        db.file_image.write_u32_be(24, change)
        db.file_image.write_u32_be(28, new_pages)
        db.file_image.write_u32_be(92, change)
        db.file_image.write_u32_be(96, 0)
    }
    db.patch_pgs.len() > 0 || new_pages > old_pages
}

@inline
fn db_sync_mode(db: Sqlite) -> i64 {
    if db.synchronous == "normal" { return 0 }
    if db.synchronous == "extra" { return 2 }
    1
}

fn db_checkpoint(mut db: Sqlite, wait: i64, mut counts: Vec[i64]) -> i64 {
    // The pages in the log are enough, unless it turns out to be another log.
    for attempt in 0..2 {
        let sparse = db.pages.size != 0
        var rc = if attempt == 0 { pages_dirty(db.path, wait, mut db.pages, mut db.file_image, db.wal_mark) }
            else { pages_all(db.path, wait, mut db.pages, mut db.file_image, db.wal_mark) }
        if rc != 0 { return rc }
        rc = pager_transact_ex(db.path, -1, db.file_image, db.file_image, Bytes.new(), wait, true, db_sync_mode(db), 0, true, mut db.wal_mark, mut counts)
        if rc == 0 { pages_stored(mut db.pages) }
        if rc != SQLITE_BUSY || !sparse || attempt == 1 { return rc }
    }
    SQLITE_BUSY
}

fn db_flush_internal(mut db: Sqlite) -> bool {
    db.flushing = true
    let ok = db_flush_image(mut db)
    db.flushing = false
    ok
}

fn db_flush_image(mut db: Sqlite) -> bool {
    if !db_check_open(mut db) { return false }
    if db.is_memory || !db.dirty { return true }
    if db.readonly {
        db_set_err(mut db, SQLITE_READONLY, "database is read-only")
        return false
    }
    // Incremental in-place DML fast path (INSERT + non-indexed UPDATE):
    // patches only touched B-tree pages and appends new pages at EOF, avoiding
    // full-database rebuilds even on the first commit after opening an existing file.
    if db.cold_failed != 0 || !db_big_detach(mut db) { return pager_error(mut db, db.cold_failed) }
    if db.page_size >= 4096 && db.file_image.len() >= db.page_size {
        let old_len = db.file_image.len()
        let old_img_ptr = __mem.ptr_of(db.file_image)
        let patched = sqlite_patch_updates_inplace(mut db)
        pages_end(mut db.pages)
        if db.cold_failed != 0 {
            if patched { sqlite_patch_restore(mut db, old_len, db.page_size) }
            return pager_error(mut db, db.cold_failed)
        }
        if patched {
            if db.wal_mark.len() >= 48 { // a verified log or WAL-index, see rt_sqlite_pager
                let rc = pager_transact_inplace(db.path, db.writer_fd, db.file_image, db.patch_dirty, db.patch_pgs, db.patch_old, db.patch_hdr,
                                                old_len, old_img_ptr, db.busy_timeout_ms, db_sync_mode(db), db.wal_threshold, mut db.wal_mark, mut db.patch_wal, mut db.pages)
                if rc == 0 {
                    db_big_commit(mut db, false)
                    db.loaded_pages = db.file_image.len() / db.page_size
                    db.file_exists = true
                    db.dirty = false
                    return true
                }
                if rc != -99 {
                    sqlite_patch_restore(mut db, old_len, db.page_size)
                    return pager_error(mut db, rc)
                }
            }
            // First commit after open or fast-path miss (e.g. external writer / threshold):
            // commit the already-patched incremental image via full snapshot validation.
            if db.pages.size != 0 && !db_all_pages(mut db) {
                sqlite_patch_restore(mut db, old_len, db.page_size)
                return false
            }
            let after = db.file_image.slice_copy(0, db.file_image.len())
            sqlite_patch_restore(mut db, old_len, db.page_size)
            if db.journal_mode == "wal" && db.patch_dirty[0] == 0 {
                let change = after.read_u32_be(24) + 1
                after.write_u32_be(24, change)
                after.write_u32_be(92, change)
                after.write_u32_be(96, 0)
                db.patch_dirty[0] = 1
            }
            var counts = Vec.new()
            let rc2 = pager_transact_ex(db.path, db.writer_fd, db.file_image, after, db.patch_dirty, db.busy_timeout_ms, false,
                                        db_sync_mode(db), db.wal_threshold, true, mut db.wal_mark, mut counts)
            if rc2 != 0 { return pager_error(mut db, rc2) }
            pages_whole(mut db.pages)
            db.pages.untried = true
            db_big_commit(mut db, false)
            db_drop_image(mut db, after)
            db.file_image = take after
            db.loaded_pages = db.file_image.len() / db.page_size
            db.file_exists = true
            db.dirty = false
            return true
        }
    }
    if !db_all_pages(mut db) { return false }
    var roots = Vec.new()
    var dirty_hint = Bytes.new()
    var data = sqlite_patch_updates(db, mut dirty_hint)
    let rebuild = data.len() == 0
    var indexes = Vec.new()
    if rebuild { data = sqlite_build_image(db, mut roots, mut indexes) }
    if db.cold_failed != 0 { return pager_error(mut db, db.cold_failed) }
    var counts = Vec.new()
    let rc = pager_transact_ex(db.path, db.writer_fd, db.file_image, data, dirty_hint, db.busy_timeout_ms, false,
                               db_sync_mode(db), db.wal_threshold, true, mut db.wal_mark, mut counts)
    if rc != 0 { return pager_error(mut db, rc) }
    pages_whole(mut db.pages)
    db.pages.untried = true
    if rebuild {
        db.file_roots = take roots
        db.index_roots = take indexes
        db.schema_cookie = data.read_u32_be(40)
        db.loaded_pages = data.len() / db.page_size
        db.free_pages = 0
    }
    db_drop_image(mut db, data)
    db.file_image = take data
    db_big_commit(mut db, rebuild)
    db.file_exists = true
    db.dirty = false
    true
}

// ===========================================================================
// 7. Expression Evaluator, Compiled Fast Paths & Full SQL Execution Engine
// ===========================================================================

// Only plans live in the statement cache. Each execution has its own
// lexical WITH scopes, materialized rows, and borrowed parameter buffers.
struct SqlRowsSlot {
    rows: SqlRows,
}

struct SqlScopeRows {
    rows: SqlRows,
    next: SqlScopeRows,
}

struct SqlScope {
    shapes: SqlCteShape,
    local: SqlScopeRows,
    parent: EvalCtx,
    epoch: i64,
    outer: SqlScope,
    common: SqlCommon,
}

struct SqlViewRun {
    results: SqlMaterializations,
}

struct SqlMaterializations {
    checked: Bytes,
    affinities: Bytes,
    scans: Vec[SqlScanSlot],
    read_only: bool,
    stack: Vec[i64],         // active query id at each evaluation level
    dependencies: Vec[i64], // outermost referenced level + 1, or zero
    epochs: Vec[i64],        // parent evaluation that owns the cached rows
    next_epoch: i64,
    states: Bytes, // 0 = unevaluated, 1 = resolving, 2 = materialized
    cache: Vec[SqlRowsSlot],
    depth: i64,
}

fn scoped_bindings(params: SqlParams, scope: SqlScope) -> SqlParams of(params, scope) {
    SqlParams {
        probe: params.probe, parent: params.parent, epoch: params.epoch, expr_id: params.expr_id, expr_mode: params.expr_mode,
        scope: scope, results: params.results, too_big: params.too_big, tags: params.tags,
        vals: params.vals, slab: params.slab,
    }
}

fn sql_query_bindings(plan: SqlPlan, params: SqlParams) -> SqlParams of(plan, params) {
    if plan.common == 0 && plan.query_count == 0 { return params }
    var scope = params.scope
    if plan.common != 0 { scope = SqlScope { shapes: 0 as SqlCteShape, local: 0 as SqlScopeRows, outer: params.scope, common: plan.common, parent: params.parent, epoch: params.epoch } }
    var bound = scoped_bindings(params, scope)
    // Only the root plan owns the statement's total number of subqueries.
    let n = plan.query_count
    if n > 0 {
        var cache = Vec[SqlRowsSlot].with_capacity(n)
        var scans = Vec[SqlScanSlot].with_capacity(n)
        for i in 0..n {
            cache.push(SqlRowsSlot { rows: 0 as SqlRows })
            scans.push(SqlScanSlot { scan: 0 as SqlQueryScan })
        }
        bound.results = SqlMaterializations {
            checked: Bytes.zeroed(n), affinities: Bytes.zeroed(n), scans: scans, read_only: plan.kind == SK_SELECT,
            stack: Vec.zeroed(64), dependencies: Vec.zeroed(n), epochs: Vec.zeroed(n), next_epoch: 0,
            states: Bytes.zeroed(n), cache: cache, depth: 0,
        }
    }
    bound
}

// Nested SELECT results never escape directly. Projection and write paths
// copy each value into the output or database slab before this cleanup runs.
fn sql_take_values(take v: Vec[i64]) -> Vec[i64] { v }
fn sql_take_bytes(take b: Bytes) -> Bytes { b }
fn sql_take_names(take s: StrVec) -> StrVec { s }
fn sql_take_name_map(take m: StrMap) -> StrMap { m }
fn sql_take_cache(take v: Vec[SqlRowsSlot]) -> Vec[SqlRowsSlot] { v }

// Structs here refer to each other freely, so the compiler does not free them
fn sql_free_box(p: i64, bytes: i64) { __rt.free_struct(p, bytes) }

// `rows` and everything in it, when nobody else has it
fn sql_drop_rows(mut rows: SqlRows) {
    sql_release_rows(mut rows)
    sql_free_box(__mem.ptr_of(rows), sizeof(SqlRows))
}

// The result of a statement, which now belongs to the caller alone
fn sql_give_rows(mut rows: SqlRows) -> SqliteRows {
    let names = take rows.col_names; rows.col_names = 0 as StrVec
    let map = take rows.col_name_map; rows.col_name_map = 0 as StrMap
    let vals = take rows.vals; rows.vals = 0 as Vec[i64]
    let tags = take rows.tags; rows.tags = 0 as Bytes
    let slab = take rows.slab; rows.slab = 0 as Bytes
    let given = SqliteRows {
        projection: 0 as SqlProjectionTypes, nrows: rows.nrows, ncols: rows.ncols, col_names: names,
        col_name_map: map, vals: vals, tags: tags, slab: slab,
    }
    sql_release_rows(mut rows)
    sql_free_box(__mem.ptr_of(rows), sizeof(SqlRows))
    given
}

fn sql_drop_params(mut params: SqlParams) {
    __rt.vec_free(__mem.ptr_of(params.tags))
    __rt.vec_free(__mem.ptr_of(params.vals))
    __rt.bytes_free(__mem.ptr_of(params.slab))
    sql_free_box(__mem.ptr_of(params), sizeof(SqlParams))
}

// What `sql_query_bindings` added to `args` for the time of a statement
fn sql_drop_bindings(plan: SqlPlan, mut params: SqlParams, args: SqlParams) {
    if __mem.ptr_of(params) == __mem.ptr_of(args) { return }
    if plan.query_count > 0 { sql_release_results(mut params.results) }
    if plan.common != 0 { sql_free_box(__mem.ptr_of(params.scope), sizeof(SqlScope)) }
    sql_free_box(__mem.ptr_of(params), sizeof(SqlParams))
}

// The work space of a context. The database, the expressions and the parameters belong to others.
fn sql_drop_ctx(mut ctx: EvalCtx) {
    if ctx == 0 { return }
    if ctx.joins != 0 {
        __rt.vec_free(__mem.ptr_of(ctx.joins.deferred))
        __rt.bytes_free(__mem.ptr_of(ctx.joins.skip_on))
        for i in 0..ctx.joins.steps.len() { __rt.vec_free(__mem.ptr_of(ctx.joins.steps[i].keys)) }
        __rt.vec_free(__mem.ptr_of(ctx.joins.steps))
        __rt.map_free(__mem.ptr_of(ctx.joins.hidden))
        __rt.map_free(__mem.ptr_of(ctx.joins.merged))
        __rt.vec_free(__mem.ptr_of(ctx.joins.links))
        sql_free_box(__mem.ptr_of(ctx.joins), sizeof(SqlJoinBindings))
    }
    __rt.vec_free(__mem.ptr_of(ctx.cast_tag))
    __rt.vec_free(__mem.ptr_of(ctx.columns))
    __rt.vec_free(__mem.ptr_of(ctx.relations))
    __rt.vec_free(__mem.ptr_of(ctx.tids))
    __rt.strvec_free(__mem.ptr_of(ctx.aliases))
    __rt.vec_free(__mem.ptr_of(ctx.row_bids))
    __rt.vec_free(__mem.ptr_of(ctx.row_slots))
    __rt.bytes_free(__mem.ptr_of(ctx.tmp_slab))
    sql_free_box(__mem.ptr_of(ctx), sizeof(EvalCtx))
}

// A context that was made with parameters of its own
fn sql_drop_ctx_all(mut ctx: EvalCtx) {
    if ctx == 0 { return }
    sql_drop_params(mut ctx.params)
    if ctx.check_row != 0 {
        __rt.vec_free(__mem.ptr_of(ctx.check_row.tags))
        __rt.vec_free(__mem.ptr_of(ctx.check_row.vals))
        sql_free_box(__mem.ptr_of(ctx.check_row), sizeof(SqlCheckRow))
    }
    sql_drop_ctx(mut ctx)
}

fn sql_release_rows(mut rows: SqlRows) {
    if rows.projection != 0 {
        if rows.projection.affinity != 0 { let _types = sql_take_bytes(take rows.projection.affinity); rows.projection.affinity = 0 as Bytes }
        if rows.projection.collation != 0 { let _colls = sql_take_bytes(take rows.projection.collation); rows.projection.collation = 0 as Bytes }
        sql_free_box(__mem.ptr_of(rows.projection), sizeof(SqlProjectionTypes))
        rows.projection = 0 as SqlProjectionTypes
    }
    if rows.col_names != 0 { let _names = sql_take_names(take rows.col_names); rows.col_names = 0 as StrVec }
    if rows.col_name_map != 0 { let _columns = sql_take_name_map(take rows.col_name_map); rows.col_name_map = 0 as StrMap }
    if rows.vals != 0 { let _values = sql_take_values(take rows.vals); rows.vals = 0 as Vec[i64] }
    if rows.tags != 0 { let _tags = sql_take_bytes(take rows.tags); rows.tags = 0 as Bytes }
    if rows.slab != 0 { let _slab = sql_take_bytes(take rows.slab); rows.slab = 0 as Bytes }
}

// Release `old` after its rows were copied into `new`, which took over the
// column types.
fn sql_replace_rows(mut old: SqlRows, new: SqlRows) {
    if __mem.ptr_of(old.projection) == __mem.ptr_of(new.projection) { old.projection = 0 as SqlProjectionTypes }
    sql_release_rows(mut old)
}

fn sql_release_scope(scope: SqlScope) {
    var entry = scope.local
    while entry != 0 {
        sql_release_rows(mut entry.rows)
        entry = entry.next
    }
}

fn sql_release_results(mut results: SqlMaterializations) {
    for i in 0..results.cache.len() {
        var scan = results.scans[i].scan
        if scan != 0 { sql_close_scan(mut scan) }
        var rows = results.cache[i].rows
        if rows == 0 { continue }
        sql_release_rows(mut rows)
    }
    if results.scans != 0 { let _scans = sql_take_scans(take results.scans); results.scans = 0 as Vec[SqlScanSlot] }
    if results.stack != 0 { let _stack = sql_take_values(take results.stack); results.stack = 0 as Vec[i64] }
    if results.dependencies != 0 { let _dependencies = sql_take_values(take results.dependencies); results.dependencies = 0 as Vec[i64] }
    if results.epochs != 0 { let _epochs = sql_take_values(take results.epochs); results.epochs = 0 as Vec[i64] }
    if results.checked != 0 { let _checked = sql_take_bytes(take results.checked); results.checked = 0 as Bytes }
    if results.affinities != 0 { let _aff = sql_take_bytes(take results.affinities); results.affinities = 0 as Bytes }
    if results.states != 0 { let _states = sql_take_bytes(take results.states); results.states = 0 as Bytes }
    if results.cache != 0 { let _cache = sql_take_cache(take results.cache); results.cache = 0 as Vec[SqlRowsSlot] }
    sql_free_box(__mem.ptr_of(results), sizeof(SqlMaterializations))
}

// Resolving a reference to an outer row makes every intervening query
// dependent on that row, including a parent that only uses the reference
// through a grandchild, a derived table, or a CTE.
fn sql_note_outer(mut results: SqlMaterializations, owner: i64) {
    if results == 0 { return }
    for level in owner..results.depth {
        let id = results.stack[level]
        if results.dependencies[id] == 0 || results.dependencies[id] > owner + 1 {
            results.dependencies[id] = owner + 1
        }
    }
}

// A materialization stays in the cache and is read by everyone who asks for it
@inline
fn sql_shared_rows(rows: SqlRows) -> SqlRows { __mem.ptr_of(rows) as SqlRows }

// Independent expressions execute once per statement. A correlated
// materialization belongs to a single outer evaluation. References to a
// shared CTE inherit the evaluation in which the CTE was defined.
fn sql_cached_rows(mut results: SqlMaterializations, id: i64, epoch: i64) -> SqlRows {
    if results.states[id] != 2 { return 0 as SqlRows }
    let dependency = results.dependencies[id]
    if dependency == 0 { return sql_shared_rows(results.cache[id].rows) }
    if results.epochs[id] == epoch {
        sql_note_outer(mut results, dependency - 1)
        return sql_shared_rows(results.cache[id].rows)
    }
    var previous = sql_shared_rows(results.cache[id].rows)
    results.cache[id] = SqlRowsSlot { rows: 0 as SqlRows }
    if results.scans[id].scan == 0 { sql_release_rows(mut previous) }
    results.states[id] = 0
    0 as SqlRows
}

fn sql_enter_query(mut results: SqlMaterializations, id: i64, epoch: i64) {
    results.states[id] = 1
    results.stack[results.depth] = id
    results.epochs[id] = epoch
    results.depth += 1
    if results.dependencies[id] != 0 { sql_note_outer(mut results, results.dependencies[id] - 1) }
}

const QUERY_SCALAR: i64 = 1
const QUERY_EXISTS: i64 = 2
const QUERY_IN: i64 = 3

// Only expression subqueries introduce an outer row. FROM subqueries
// inherit enclosing query rows and cannot see siblings from the same FROM.
fn ev_subquery(mut ctx: EvalCtx, e: i64, mode: i64) -> SqlRows {
    let plan = ctx.ep.queries[ctx.ep.a[e]].plan
    var results = ctx.params.results
    let id = plan.query_id
    if results != 0 && id >= 0 && id < results.cache.len() {
        if results.states[id] == 2 && results.dependencies[id] == 0 { return sql_shared_rows(results.cache[id].rows) }
        results.next_epoch += 1
    }
    var args = scoped_bindings(ctx.params, ctx.params.scope)
    args.parent = (__mem.ptr_of(ctx) as EvalCtx)
    args.epoch = if results != 0 { results.next_epoch } else { 0 }
    args.expr_id = id
    args.expr_mode = mode
    db_nested_query(mut ctx.db, plan, args)
}

fn db_nested_query(mut db: Sqlite, plan: SqlPlan, args: SqlParams) -> SqlRows {
    if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
    var results = args.results
    let id = plan.query_id
    if results == 0 || id < 0 || id >= results.cache.len() {
        db_set_err(mut db, SQLITE_ERROR, "subquery outside a statement")
        return sqlite_rows_empty()
    }
    let cached = sql_cached_rows(mut results, id, args.epoch)
    if cached != 0 { return cached }
    if results.states[id] == 1 {
        db_set_err(mut db, SQLITE_ERROR, "circular reference in WITH clause")
        return sqlite_rows_empty()
    }
    if results.depth >= 64 {
        db_set_err(mut db, SQLITE_ERROR, "too many nested SELECT statements")
        return sqlite_rows_empty()
    }
    sql_enter_query(mut results, id, args.epoch)
    let params = sql_query_bindings(plan, args)
    let rows = if plan.terms.len() > 0 { db_compound_select(mut db, plan, params) }
        else { db_exec_select_general(mut db, plan, params) }
    if plan.common != 0 { sql_release_scope(params.scope) }
    results.depth -= 1
    results.cache[id] = SqlRowsSlot { rows: sql_shared_rows(rows) }
    results.states[id] = 2
    rows
}

fn db_cte_rows(mut db: Sqlite, params: SqlParams, name: str) -> SqlRows {
    var scope = params.scope
    while scope != 0 {
        let id = scope.common.names.get_or(name, -1)
        if id < 0 { scope = scope.outer; continue }
        let entry = scope.common.entries[id]
        let key = entry.query.query_id
        var results = params.results
        let cached = sql_cached_rows(mut results, key, scope.epoch)
        if cached != 0 { return cached }
        var bound = scoped_bindings(params, scope)
        bound.parent = (__mem.ptr_of(scope.parent) as EvalCtx)
        bound.epoch = scope.epoch
        // An outer CTE resolves names at its definition, even if an inner
        // WITH clause shadows one of its dependencies.
        var rows = if entry.recursive_start >= 0 { db_recursive_entry(mut db, entry, bound, 0 as SqlPlan) }
            else { db_nested_query(mut db, entry.query, bound) }
        if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
        if results.dependencies[key] != 0 {
            // Each cursor of a correlated CTE is evaluated independently.
            // A sibling may still be reading the earlier cursor's rows.
            scope.local = SqlScopeRows { rows: sql_shared_rows(rows), next: (__mem.ptr_of(scope.local) as SqlScopeRows) }
            results.cache[key] = SqlRowsSlot { rows: 0 as SqlRows }
            results.states[key] = 0
        }
        if entry.recursive_start < 0 && entry.columns.len() > 0 {
            if rows.ncols != entry.columns.len() {
                db_set_err(mut db, SQLITE_ERROR, "CTE column count does not match its query: " + name)
                return sqlite_rows_empty()
            }
            rows.col_name_map.clear()
            for i in 0..rows.ncols {
                let col = entry.columns.get(i)
                rows.col_names.set(i, col)
                let low = str.to_lower(col)
                if !rows.col_name_map.contains(low) { rows.col_name_map.insert(low, i) }
            }
        }
        return rows
    }
    0 as SqlRows
}

fn db_recursive_entry(mut db: Sqlite, entry: SqlCte, params: SqlParams, consumer: SqlPlan) -> SqlRows {
    var results = params.results
    let key = entry.query.query_id
    if results.states[key] != 0 || results.depth >= 64 {
        db_set_err(mut db, SQLITE_ERROR, "circular or excessively nested reference: " + entry.name)
        return sqlite_rows_empty()
    }
    sql_enter_query(mut results, key, params.epoch)
    let rows = db_recursive_rows(mut db, entry, params, consumer)
    results.depth -= 1
    if consumer == 0 {
        results.cache[key] = SqlRowsSlot { rows: sql_shared_rows(rows) }
        results.states[key] = 2
    } else { results.states[key] = 0 }
    rows
}

// A SELECT may return duplicate names. Once the result becomes a table,
// each column needs its own name so the caller can reference it directly.
fn sql_unique_columns(mut rows: SqlRows) {
    if rows.col_name_map.len() == rows.ncols { return }
    rows.col_name_map.clear()
    for i in 0..rows.ncols {
        let name = rows.col_names.get(i)
        var key = str.to_lower(name)
        if rows.col_name_map.contains(key) {
            var end = str.len(name)
            var pos = end
            while pos > 0 && name[pos - 1] >= 48 && name[pos - 1] <= 57 { pos -= 1 }
            if pos < end && pos > 0 && name[pos - 1] == 58 { end = pos - 1 }
            let base = str.slice(name, 0, end) + ":"
            var index: i64 = 1
            while true {
                let candidate = base + str.from_i64(index)
                key = str.to_lower(candidate)
                if !rows.col_name_map.contains(key) {
                    rows.col_names.set(i, candidate)
                    break
                }
                index += 1
            }
        }
        rows.col_name_map.insert(key, i)
    }
}

// Nonnegative table ids use the persistent PAX blocks. Negative ids index
// immutable materialized row sets owned solely by this SELECT. A row set
// uses its zero-based row number as the tuple location.
fn ev_bind_source(mut ctx: EvalCtx, plan: SqlPlan, slot: i64, name: str, alias: str) -> bool {
    var rows = 0 as SqlRows
    if slot < plan.derived.len() && plan.derived[slot].plan != 0 {
        rows = db_nested_query(mut ctx.db, plan.derived[slot].plan, ctx.params)
    } else if ctx.params.scope != 0 {
        rows = db_cte_rows(mut ctx.db, ctx.params, name)
    }
    if ctx.db.last_code != SQLITE_OK { return false }
    if rows == 0 && ctx.db.views.len() > 0 {
        let view = db_find_view(ctx.db, name)
        if view >= 0 {
            rows = db_view_rows(mut ctx.db, view)
            if ctx.db.last_code != SQLITE_OK { return false }
        }
    }
    if rows == 0 && (name == "sqlite_master" || name == "sqlite_schema") {
        rows = db_query_sqlite_schema(ctx.db, plan)
    }
    if rows != 0 {
        sql_unique_columns(mut rows)
        ctx.relations.push(SqlRowsSlot { rows: rows })
        ctx.tids.push(-ctx.relations.len())
    } else {
        let tid = db_find_table(ctx.db, name)
        if tid < 0 {
            db_set_err(mut ctx.db, SQLITE_ERROR, "no such table: " + name)
            return false
        }
        ctx.tids.push(tid)
    }
    ctx.aliases.push(alias)
    ctx.row_bids.push(-1)
    ctx.row_slots.push(0)
    ctx.ntables += 1
    true
}

@inline
fn ev_relation(ctx: EvalCtx, tid: i64) -> SqlRows of(ctx) {
    ctx.relations[-tid - 1].rows
}

@inline
fn ev_column_index(ctx: EvalCtx, tid: i64, name: str) -> i64 {
    if tid >= 0 { return db_find_col(ctx.db, tid, name) }
    ev_relation(ctx, tid).col_name_map.get_or(name, -1)
}

@inline
fn ev_matches_table(ctx: EvalCtx, ti: i64, name: str) -> bool {
    name == "" || name == ctx.aliases.get(ti)
}

// USING compares a visible column of the entire left input with a physical
// right column. Keep both physical columns available for qualified reads.
const SQL_MERGED: i64 = 0x40000000

struct SqlJoinKey {
    left: i64, right: i64, // expression indices, or negative column locations
    left_aff: i64, right_aff: i64,
    left_conv: i64, right_conv: i64,
    coll: i64,
}

struct SqlJoinStep {
    keys: Vec[SqlJoinKey],
    kind: i64,
    on: i64,
    slot: i64,
}

struct SqlJoinMerge {
    original: i64,
    right: i64,
    kind: i64,
}

struct SqlJoinBindings {
    deferred: Vec[i64],
    skip_on: Bytes,
    steps: Vec[SqlJoinStep],
    hidden: HashMap,
    merged: HashMap,
    links: Vec[SqlJoinMerge],
}

// Return the physical origin for a merged key. RIGHT chooses the right
// input even for matches. FULL keeps the left value whenever that input
// exists. Earlier join predicates must ignore later merges of the same key.
fn ev_join_origin(frame: EvalCtx, loc: i64, through: i64, reading: bool) -> i64 {
    if (loc & SQL_MERGED) == 0 { return loc }
    let base = loc & 0x0000ffff3fffffff
    var value = base
    for i in 0..frame.joins.links.len() {
        let link = frame.joins.links[i]
        if link.original != base { continue }
        let right = ev_column_slot(link.right)
        if right >= through { break }
        if reading && frame.row_bids[right] < 0 { continue }
        if link.kind == JOIN_RIGHT || (reading && frame.row_bids[ev_column_slot(value)] < 0) {
            value = link.right
        }
    }
    value
}

fn ev_join_location(frame: EvalCtx, raw: i64) -> i64 {
    if frame.joins != 0 && frame.joins.merged.contains(raw) { return raw | SQL_MERGED }
    raw
}

fn ev_join_key_affinity(ctx: EvalCtx, ref: i64, slot: i64) -> i64 {
    if ref >= 0 { return ev_affinity(ctx, ref) }
    let loc = ev_join_origin(ctx, -ref, slot, false)
    let aff = sql_probe_affinity(ctx, loc)
    if aff < 0 { AFF_NONE } else { aff }
}

fn ev_join_key_coll(ctx: EvalCtx, ref: i64, slot: i64) -> i64 {
    if ref >= 0 { return ev_expr_coll(ctx, ref) }
    let loc = ev_join_origin(ctx, -ref, slot, false)
    sql_probe_collation(ctx, loc)
}

fn ev_join_key(ctx: EvalCtx, left: i64, right: i64, slot: i64) -> SqlJoinKey {
    let la = ev_join_key_affinity(ctx, left, slot)
    let ra = ev_join_key_affinity(ctx, right, slot + 1)
    let lc = ev_join_key_coll(ctx, left, slot)
    let rc = ev_join_key_coll(ctx, right, slot + 1)
    SqlJoinKey {
        left: left, right: right, left_aff: la, right_aff: ra,
        left_conv: sql_comparison_affinity(la, ra), right_conv: sql_comparison_affinity(ra, la),
        coll: sql_resolve_coll(lc, rc),
    }
}

fn ev_using_keys(mut ctx: EvalCtx, clause: SqlJoinClause, mut step: SqlJoinStep) -> str {
    let slot = step.slot
    let tid = ctx.tids[slot]
    var count = clause.names.len()
    if clause.natural { count = if tid < 0 { ev_relation(ctx, tid).ncols } else { ctx.db.tbl_col_count[tid] } }
    for i in 0..count {
        let name = if !clause.natural { clause.names.get(i) }
            else if tid < 0 { str.to_lower(ev_relation(ctx, tid).col_names.get(i)) }
            else { ctx.db.col_names_lower.get(ctx.db.tbl_col_start[tid] + i) }
        let ci = if clause.natural { i } else { ev_column_index(ctx, tid, name) }
        let right = (slot << 32) | (ci + 1)
        if ctx.joins.hidden.contains(right) { continue }
        var base: i64 = -1
        for ti in 0..slot {
            let col = ev_column_index(ctx, ctx.tids[ti], name)
            if col < 0 { continue }
            let raw = (ti << 32) | (col + 1)
            if ctx.joins.hidden.contains(raw) { continue }
            if base >= 0 {
                if step.kind == JOIN_RIGHT || step.kind == JOIN_FULL { return "ambiguous reference to " + name + " in USING()" }
                break
            }
            base = raw
        }
        if base < 0 || ci < 0 {
            if clause.natural { continue }
            return "cannot join using column " + name + " - column not present in both tables"
        }
        let left = ev_join_location(ctx, base)
        step.keys.push(ev_join_key(ctx, -left, -right, slot))
        ctx.joins.hidden.insert(right, 1)
        if step.kind == JOIN_RIGHT || step.kind == JOIN_FULL {
            ctx.joins.merged.insert(base, 1)
            ctx.joins.links.push(SqlJoinMerge { original: base, right: right, kind: step.kind })
        }
    }
    ""
}

fn ev_bind_joins(mut ctx: EvalCtx, plan: SqlPlan) -> str {
    ctx.joins = SqlJoinBindings {
        deferred: Vec.new(), skip_on: Bytes.zeroed(plan.join_clauses.len()),
        steps: Vec[SqlJoinStep].new(), hidden: HashMap.new(), merged: HashMap.new(), links: Vec[SqlJoinMerge].new(),
    }
    for i in 0..plan.join_clauses.len() {
        let clause = plan.join_clauses[i]
        var step = SqlJoinStep { keys: Vec[SqlJoinKey].new(), kind: plan.join_types[i], on: plan.join_ons[i], slot: i + 1 }
        if clause.natural || clause.names.len() > 0 {
            let err = ev_using_keys(mut ctx, clause, mut step)
            if err != "" { return err }
        }
        ctx.joins.steps.push(step)
    }
    ""
}

fn ev_join_on_keys(mut ctx: EvalCtx) {
    for i in 0..ctx.joins.steps.len() {
        if ctx.joins.skip_on[i] != 0 { continue }
        var step = ctx.joins.steps[i]
        let on = step.on
        if on < 0 || ctx.ep.kind[on] != EX_BIN || ctx.ep.a[on] != BOP_EQ { continue }
        let a = ctx.ep.b[on]
        let b = ctx.ep.c[on]
        if ctx.ep.kind[b] == EX_COL && (ctx.columns[b] >> 32) == step.slot && ev_can_probe(ctx, a, step.slot) {
            step.keys.push(ev_join_key(ctx, a, b, step.slot))
        } else if ctx.ep.kind[a] == EX_COL && (ctx.columns[a] >> 32) == step.slot && ev_can_probe(ctx, b, step.slot) {
            step.keys.push(ev_join_key(ctx, b, a, step.slot))
        }
    }
}

// Bound locations use the high 16 bits for lexical depth, then 16 bits
// for the source slot. Bits 31 and 30 mark UPSERT candidates and merged
// join columns. The low 30 bits are column + 1. Zero denotes rowid.
const SQL_EXCLUDED: i64 = 0x80000000
@inline
fn ev_column_ordinal(loc: i64) -> i64 { (loc & 0x3fffffff) - 1 }

@inline
fn ev_column_slot(loc: i64) -> i64 { (loc >> 32) & 0xffff }

@inline
fn ev_column_frame(ctx: EvalCtx, loc: i64) -> EvalCtx of(ctx) {
    var frame = ctx
    var levels = loc >> 48
    while levels > 0 {
        frame = frame.params.parent
        levels -= 1
    }
    frame
}

// Resolve each column once per SELECT execution, including empty scans.
fn ev_bind_columns(mut ctx: EvalCtx, plan: SqlPlan) -> bool {
    let err = ev_resolve_columns(mut ctx, plan)
    if err == "" {
        if !db_validate_subqueries(mut ctx, plan) { return false }
        if plan.query_id >= 0 && plan.query_id == ctx.params.expr_id && plan.proj_exprs.len() == 1 {
            let expr = plan.proj_exprs[0]
            var affinity = ev_affinity(ctx, expr)
            if plan.ep.kind[expr] == EX_STAR && ctx.ntables == 1 && ctx.tids[0] >= 0 {
                let tid = ctx.tids[0]
                if ctx.db.tbl_col_count[tid] == 1 { affinity = ctx.db.col_aff[ctx.db.tbl_col_start[tid]] }
            }
            ctx.params.results.affinities[plan.query_id] = affinity
        }
        return true
    }
    ev_failure(mut ctx, err)
    false
}

// An unqualified wildcard emits a merged RIGHT/FULL key by name. A
// later ON join exposing that name independently would make it ambiguous.
fn ev_join_star_error(ctx: EvalCtx) -> str {
    for i in 0..ctx.joins.links.len() {
        let base = ctx.joins.links[i].original
        let tid = ctx.tids[ev_column_slot(base)]
        let col = ev_column_ordinal(base)
        let name = if tid < 0 { str.to_lower(ev_relation(ctx, tid).col_names.get(col)) }
            else { ctx.db.col_names_lower.get(ctx.db.tbl_col_start[tid] + col) }
        for slot in 0..ctx.ntables {
            let ci = ev_column_index(ctx, ctx.tids[slot], name)
            if ci < 0 { continue }
            let loc = (slot << 32) | (ci + 1)
            if loc != base && !ctx.joins.hidden.contains(loc) { return "ambiguous column name: " + name }
        }
    }
    ""
}

fn ev_resolve_columns(mut ctx: EvalCtx, plan: SqlPlan) -> str {
    if plan.join_clauses.len() > 0 {
        let error = ev_bind_joins(mut ctx, plan)
        if error != "" { return error }
    }
    let ep = plan.ep
    for e in 0..ep.kind.len() {
        if ep.kind[e] == EX_STAR {
            let source = ep.s.get(e)
            if source == "" && ctx.joins != 0 {
                let err = ev_join_star_error(ctx)
                if err != "" { return err }
            }
            var found = false
            for ti in 0..ctx.ntables { if ev_matches_table(ctx, ti, source) { found = true; break } }
            if !found {
                return "no such source for *: " + source
            }
            continue
        }
        if ep.kind[e] != EX_COL { continue }
        let name = ep.s.get(e)
        let source = ep.s2.get(e)
        // ORDER BY output aliases are resolved after projection.
        var alias = false
        if source == "" {
            for i in 0..plan.order_exprs.len() {
                if plan.order_exprs[i] != e { continue }
                for k in 0..plan.proj_aliases.len() {
                    if !str_eq_ci(name, plan.proj_aliases.get(k)) { continue }
                    let pe = plan.proj_exprs[k]
                    if ep.kind[pe] != EX_COL || ep.s.get(pe) != name { alias = true; break }
                }
                break
            }
        }
        if alias { continue }
        var loc: i64 = -1
        var max_slot = ctx.ntables
        for i in 0..plan.join_clauses.len() {
            let clause = plan.join_clauses[i]
            if e >= clause.on_begin && e < clause.on_end { max_slot = i + 2; break }
        }
        var frame = ctx
        var levels: i64 = 0
        while frame != 0 {
            for ti in 0..frame.ntables {
                if !ev_matches_table(frame, ti, source) { continue }
                let tid = frame.tids[ti]
                let ci = ev_column_index(frame, tid, name)
                if ci < 0 && (tid < 0 || frame.db.tbl_without_rowid[tid] != 0 || (name != "rowid" && name != "_rowid_" && name != "oid")) { continue }
                var raw = (ti << 32) | (ci + 1)
                if source == "" && frame.joins != 0 {
                    if frame.joins.hidden.contains(raw) { continue }
                    raw = ev_join_location(frame, raw)
                }
                if loc >= 0 { return "ambiguous column name: " + name }
                loc = (levels << 48) | raw
            }
            if loc < 0 && frame.has_excl && source == "excluded" && frame.ntables > 0 {
                let tid = frame.tids[0]
                let ci = db_find_col(frame.db, tid, name)
                if ci >= 0 { loc = (levels << 48) | SQL_EXCLUDED | (ci + 1) }
                else if frame.db.tbl_without_rowid[tid] == 0 && (name == "rowid" || name == "_rowid_" || name == "oid") {
                    loc = (levels << 48) | SQL_EXCLUDED | (frame.db.tbl_pk_col[tid] + 1)
                }
            }
            if loc >= 0 {
                if levels > 0 { sql_note_outer(mut ctx.params.results, frame.level) }
                break
            }
            frame = frame.params.parent
            levels += 1
        }
        if loc < 0 {
            return "no such column: " + name
        }
        if levels == 0 && ev_column_slot(loc) >= max_slot {
            // SQLite allows forward references for an inner join predicate
            // when it can be applied after all referenced inputs are bound.
            let j = max_slot - 2
            if plan.join_types[j] == JOIN_LEFT || plan.join_types[j] >= JOIN_RIGHT {
                return "ON clause references tables to its right"
            }
            for i in (j + 1)..plan.join_types.len() {
                if plan.join_types[i] >= JOIN_RIGHT { return "ON clause references tables to its right" }
            }
            if ctx.joins.skip_on[j] == 0 {
                ctx.joins.skip_on[j] = 1
                ctx.joins.deferred.push(plan.join_ons[j])
            }
        }
        if ctx.columns.len() == 0 { ctx.columns = Vec.zeroed(ep.kind.len()) }
        ctx.columns[e] = loc
    }
    if ctx.joins != 0 { ev_join_on_keys(mut ctx) }
    ""
}

@inline
fn ev_read_cell(mut ctx: EvalCtx, ti: i64, ci: i64) {
    ev_read_frame_cell(mut ctx, ctx, ti, ci)
}

// A parent owns its tuple locations. The child owns the evaluation output
// and any temporary copies of text or binary cells.
fn ev_read_frame_cell(mut ctx: EvalCtx, frame: EvalCtx, ti: i64, ci: i64) {
    let bid = frame.row_bids[ti]
    if bid < 0 { ev_null(mut ctx); return }
    let slot = frame.row_slots[ti]
    let tid = frame.tids[ti]
    if ci < 0 {
        if tid < 0 { ev_null(mut ctx); return }
        ev_int(mut ctx, ctx.db.row_ids[ctx.db.blk_row_base[bid] + slot])
        return
    }
    if tid < 0 {
        let rows = ev_relation(frame, tid)
        let index = ((bid << BLK_SHIFT) | slot) * rows.ncols + ci
        ev_result_cell(mut ctx, rows, index)
        return
    }
    let index = ctx.db.blk_cell_base[bid] + ci * BLK_SIZE + slot
    ctx.out_tag = ctx.db.cell_tags[index]
    ctx.out_val = ctx.db.cell_vals[index]
    ctx.out_src = 0
}

fn ev_read_excluded(mut ctx: EvalCtx, frame: EvalCtx, ci: i64) {
    if ci < 0 {
        ev_int(mut ctx, frame.db.tbl_next_rowid[frame.tids[0]])
        return
    }
    ctx.out_tag = frame.excl_tags[ci]
    ctx.out_val = frame.excl_vals[ci]
    ctx.out_src = 0
}

fn ev_result_cell(mut ctx: EvalCtx, rows: SqlRows, index: i64) {
    let tag = rows.tags[index]
    let value = rows.vals[index]
    ctx.out_tag = tag
    if tag == SQLITE_TEXT || tag == SQLITE_BLOB {
        ctx.out_val = copy_value(mut ctx.tmp_slab, rows.slab, value)
        ctx.out_src = 2
    } else {
        ctx.out_val = value
        ctx.out_src = 0
    }
}

// Star expansion is execution-local: never append transient column
// expressions to a cached plan, even if a later run sees a new schema.
fn ev_project(mut ctx: EvalCtx, expr: i64) {
    if expr >= 0 { ev_eval(mut ctx, expr); return }
    let loc = ev_join_origin(ctx, -expr, ctx.ntables, true)
    ev_read_cell(mut ctx, ev_column_slot(loc), ev_column_ordinal(loc))
}

fn db_select_values(db: Sqlite, plan: SqlPlan, params: SqlParams, mode: i64) -> SqlRows {
    var ctx = eval_ctx_new(db, plan.ep, params)
    defer { sql_drop_ctx(mut ctx) }
    if !ev_bind_columns(mut ctx, plan) { return sqlite_rows_empty() }
    if mode == QUERY_EXISTS { return sql_exists_rows(mut ctx, plan, plan.val_row_starts.len()) }
    let count = if mode == QUERY_SCALAR { 1 } else { plan.val_row_starts.len() }
    var rows = sqlite_rows_with_cols(plan.proj_aliases, count)
    for r in 0..count {
        ctx.tmp_slab.clear()
        let start = plan.val_row_starts[r]
        for i in 0..rows.ncols {
            ev_eval(mut ctx, plan.val_exprs[start + i])
            if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
            ev_push_to_rows(mut rows, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
        }
        rows.nrows += 1
    }
    rows
}

// Bind slots use zero-based storage for SQLite 1-based parameters.
struct SqlMultiProbe {
    fields: Vec[SqlProbe],
    text: Bytes,
}

struct SqlParams {
    probe: SqlMultiProbe,
    parent: EvalCtx,
    epoch: i64,
    expr_id: i64,
    expr_mode: i64,
    results: SqlMaterializations,
    scope: SqlScope,
    pub too_big: bool,
    pub tags: Vec[i64],
    pub vals: Vec[i64], // int, f64 bits, or slab ref into `slab`
    pub slab: Bytes,
}

fn sql_params_new(n: i64) -> SqlParams {
    let sz = if n < 4 { 4 } else { n }
    SqlParams {
        probe: 0 as SqlMultiProbe, parent: 0 as EvalCtx, epoch: 0, expr_id: -1, expr_mode: 0,
        results: 0 as SqlMaterializations, scope: 0 as SqlScope, too_big: false,
        tags: Vec.with_capacity(sz),
        vals: Vec.with_capacity(sz),
        slab: Bytes.with_capacity(128),
    }
}

// Group state is installed only for an aggregate projection or HAVING clause.
// Scalar expressions can therefore evaluate their children with the same
// rules and short-circuit behavior as an ordinary SELECT.
struct EvalGroup {
    tuples: Vec[i64],
    next: Vec[i64],
    head: i64,
    first: i64,
    active: bool,
}

struct EvalCtx {
    joins: SqlJoinBindings,
    window: SqlWindowData,
    cast_tag: Vec[i64],
    level: i64,
    columns: Vec[i64],
    group: EvalGroup,
    relations: Vec[SqlRowsSlot],
    check_row: SqlCheckRow,
    pub db: Sqlite,
    pub ep: ExprPool,
    pub params: SqlParams,
    // Row context for 1..N joined tables
    pub ntables: i64,
    pub tids: Vec[i64],      // table ids
    pub aliases: StrVec,     // lowercased table aliases
    pub row_bids: Vec[i64],  // current block id per table (-1 for LEFT JOIN unmatched NULL row)
    pub row_slots: Vec[i64], // current slot per table
    // Temporary text/blob slab for computed expressions (CONCAT, LOWER, etc.)
    pub tmp_slab: Bytes,
    // Evaluation output registers (avoids struct allocation per expression!)
    pub out_tag: i64,
    pub out_val: i64, // int, f64 bits, or slab ref (in db.blob_arena if out_src==0, params.slab if 1, tmp_slab if 2)
    pub out_src: i64, // 0=db.blob_arena, 1=params.slab, 2=tmp_slab
    // For UPSERT `excluded.col`
    pub has_excl: bool,
    pub excl_tags: Vec[i64],
    pub excl_vals: Vec[i64],
}

fn eval_ctx_new(db: Sqlite, ep: ExprPool, params: SqlParams) -> EvalCtx of(db, ep, params) {
    EvalCtx {
        joins: 0 as SqlJoinBindings,
        window: 0 as SqlWindowData,
        cast_tag: Vec.zeroed(1), level: if params.results == 0 { 0 } else { params.results.depth },
        columns: Vec.new(), group: 0 as EvalGroup, relations: Vec[SqlRowsSlot].new(), check_row: 0 as SqlCheckRow,
        db: db, ep: ep, params: params,
        ntables: 0, tids: Vec.with_capacity(4), aliases: StrVec.with_capacity(4),
        row_bids: Vec.with_capacity(4), row_slots: Vec.with_capacity(4),
        tmp_slab: Bytes.with_capacity(256),
        out_tag: SQLITE_NULL, out_val: 0, out_src: 0,
        has_excl: false, excl_tags: 0 as Vec[i64], excl_vals: 0 as Vec[i64], // the values of the row being inserted
    }
}

fn eval_ctx_no_params(db: Sqlite, ep: ExprPool) -> EvalCtx of(db, ep) {
    EvalCtx {
        joins: 0 as SqlJoinBindings,
        window: 0 as SqlWindowData,
        cast_tag: Vec.zeroed(1), level: 0,
        columns: Vec.new(), group: 0 as EvalGroup, relations: Vec[SqlRowsSlot].new(), check_row: 0 as SqlCheckRow,
        db: db, ep: ep, params: sql_params_new(0),
        ntables: 0, tids: Vec.with_capacity(4), aliases: StrVec.with_capacity(4),
        row_bids: Vec.with_capacity(4), row_slots: Vec.with_capacity(4),
        tmp_slab: Bytes.with_capacity(256),
        out_tag: SQLITE_NULL, out_val: 0, out_src: 0,
        has_excl: false, excl_tags: 0 as Vec[i64], excl_vals: 0 as Vec[i64], // the values of the row being inserted
    }
}

fn ev_read_str(ctx: EvalCtx, src: i64, v: i64) -> str {
    if src == 0 { return db_read_slab_str(ctx.db, v) }
    if src == 1 { return ctx.params.slab.slice_str(slab_ref_off(v), value_len(ctx.params.slab, v)) }
    ctx.tmp_slab.slice_str(slab_ref_off(v), value_len(ctx.tmp_slab, v))
}

fn ev_read_bytes(ctx: EvalCtx, src: i64, v: i64) -> Bytes {
    if src == 0 { return db_read_slab_bytes(ctx.db, v) }
    if src == 1 { return ctx.params.slab.slice_copy(slab_ref_off(v), value_len(ctx.params.slab, v)) }
    ctx.tmp_slab.slice_copy(slab_ref_off(v), value_len(ctx.tmp_slab, v))
}

fn ev_to_str(ctx: EvalCtx, tag: i64, val: i64, src: i64) -> str {
    if tag == SQLITE_TEXT || tag == SQLITE_BLOB { return ev_read_str(ctx, src, val) }
    if tag == SQLITE_INT { return str.from_i64(val) }
    if tag == SQLITE_REAL { return sql_real_text(val) }
    ""
}

fn ev_to_f64(ctx: EvalCtx, tag: i64, val: i64, src: i64) -> f64 {
    if tag == SQLITE_REAL { return math.f64_from_bits(val) }
    if tag == SQLITE_INT { return val as f64 }
    if tag == SQLITE_TEXT || tag == SQLITE_BLOB { return str.parse_f64_or(ev_read_str(ctx, src, val), 0.0) }
    0.0
}

fn ev_to_i64(ctx: EvalCtx, tag: i64, val: i64, src: i64) -> i64 {
    if tag == SQLITE_INT { return val }
    if tag == SQLITE_REAL { return math.f64_from_bits(val) as i64 }
    if tag == SQLITE_TEXT || tag == SQLITE_BLOB {
        let text = ev_read_str(ctx, src, val)
        return str.parse_i64_or(text, str.parse_f64_or(text, 0.0) as i64)
    }
    0
}

@inline
fn ev_is_truthy(ctx: EvalCtx, tag: i64, val: i64, src: i64) -> bool {
    if tag == SQLITE_NULL { return false }
    if tag == SQLITE_INT { return val != 0 }
    if tag == SQLITE_REAL { return math.f64_from_bits(val) != 0.0 }
    ev_to_f64(ctx, tag, val, src) != 0.0
}

@inline
fn ev_too_big(mut ctx: EvalCtx) {
    db_too_big(mut ctx.db)
    ctx.out_tag = SQLITE_NULL
    ctx.out_val = 0
    ctx.out_src = 0
}

@inline
fn ev_value_len(ctx: EvalCtx, src: i64, v: i64) -> i64 {
    if src == 0 { return db_slab_len(ctx.db, v) }
    if src == 1 { return value_len(ctx.params.slab, v) }
    value_len(ctx.tmp_slab, v)
}

@inline
fn ev_put_tmp_str(mut ctx: EvalCtx, s: str) {
    if hint.unlikely(str.len(s) > SQLITE_MAX_LENGTH) { ev_too_big(mut ctx); return }
    ctx.out_tag = SQLITE_TEXT
    ctx.out_val = slab_append_str(mut ctx.tmp_slab, s)
    ctx.out_src = 2
}

@inline
fn ev_put_tmp_bytes(mut ctx: EvalCtx, b: Bytes) {
    if hint.unlikely(b.len() > SQLITE_MAX_LENGTH) { ev_too_big(mut ctx); return }
    ctx.out_tag = SQLITE_BLOB
    ctx.out_val = slab_append(mut ctx.tmp_slab, b, 0, b.len())
    ctx.out_src = 2
}

// Copies evaluated cell into db.blob_arena if TEXT/BLOB so it is safe to store in PAX table!
@inline
fn ev_materialize_for_db(mut db: Sqlite, ctx: EvalCtx, tag: i64, val: i64, src: i64) -> i64 {
    if tag != SQLITE_TEXT && tag != SQLITE_BLOB { return val }
    if src == 0 { return val }
    if src == 1 { return db_intern_bytes(mut db, ctx.params.slab, slab_ref_off(val), value_len(ctx.params.slab, val)) }
    db_intern_bytes(mut db, ctx.tmp_slab, slab_ref_off(val), value_len(ctx.tmp_slab, val))
}

// Copy the payload into the destination's own storage. In particular,
// a database big-blob index is never meaningful in a detached result.
@inline
fn db_copy_value(mut dst: Bytes, db: Sqlite, v: i64) -> i64 {
    if hint.unlikely(slab_ref_is_big(v)) {
        let i = v & SLAB_BIG_MASK
        let at = db_big_at(db, i)
        return slab_append(mut dst, db.big_blobs, at, db.big_blob_len[i])
    }
    slab_append(mut dst, db.blob_arena, slab_ref_off(v), slab_ref_len(v))
}

@inline
fn copy_value(mut dst: Bytes, src: Bytes, v: i64) -> i64 {
    slab_append(mut dst, src, slab_ref_off(v), value_len(src, v))
}

@inline
fn ev_copy_value(mut dst: Bytes, ctx: EvalCtx, src: i64, v: i64) -> i64 {
    if src == 0 { return db_copy_value(mut dst, ctx.db, v) }
    if src == 1 { return copy_value(mut dst, ctx.params.slab, v) }
    copy_value(mut dst, ctx.tmp_slab, v)
}

@inline
fn ev_push_to_rows(mut rows: SqlRows, ctx: EvalCtx, tag: i64, val: i64, src: i64) {
    rows.tags.push(tag)
    if tag == SQLITE_TEXT || tag == SQLITE_BLOB {
        rows.vals.push(ev_copy_value(mut rows.slab, ctx, src, val))
    } else {
        rows.vals.push(val)
    }
}

fn ev_cmp_vals_coll(ctx: EvalCtx, ta: i64, va: i64, sa: i64, tb: i64, vb: i64, sb: i64, coll: i64) -> i64 {
    if ta == SQLITE_NULL && tb == SQLITE_NULL { return 0 }
    if ta == SQLITE_NULL { return -1 }
    if tb == SQLITE_NULL { return 1 }
    let na = ta == SQLITE_INT || ta == SQLITE_REAL
    let nb = tb == SQLITE_INT || tb == SQLITE_REAL
    if na && nb {
        if ta == SQLITE_INT && tb == SQLITE_INT {
            if va < vb { return -1 }
            if va > vb { return 1 }
            return 0
        }
        if ta == SQLITE_INT { return sqlite_int_real_cmp(va, math.f64_from_bits(vb)) }
        if tb == SQLITE_INT { return 0 - sqlite_int_real_cmp(vb, math.f64_from_bits(va)) }
        let fa = math.f64_from_bits(va)
        let fb = math.f64_from_bits(vb)
        if fa < fb { return -1 }
        if fa > fb { return 1 }
        return 0
    }
    if na { return -1 }
    if nb { return 1 }
    if ta == SQLITE_TEXT && tb == SQLITE_BLOB { return -1 }
    if ta == SQLITE_BLOB && tb == SQLITE_TEXT { return 1 }
    let eff = if ta == SQLITE_TEXT { coll } else { COLL_BINARY }
    if sa == 0 && sb == 0 { return db_slab_cmp_coll(ctx.db, va, vb, eff) }
    let a = if sa == 1 { ctx.params.slab } else if sa == 2 { ctx.tmp_slab }
        else if slab_ref_is_big(va) { ctx.db.big_blobs } else { ctx.db.blob_arena }
    let b = if sb == 1 { ctx.params.slab } else if sb == 2 { ctx.tmp_slab }
        else if slab_ref_is_big(vb) { ctx.db.big_blobs } else { ctx.db.blob_arena }
    let oa = if sa == 0 { db_slab_off(ctx.db, va) } else { slab_ref_off(va) }
    let ob = if sb == 0 { db_slab_off(ctx.db, vb) } else { slab_ref_off(vb) }
    slab_compare_coll(a, oa, ev_value_len(ctx, sa, va), b, ob, ev_value_len(ctx, sb, vb), eff)
}

@inline
fn ev_cmp_vals(ctx: EvalCtx, ta: i64, va: i64, sa: i64, tb: i64, vb: i64, sb: i64) -> i64 {
    ev_cmp_vals_coll(ctx, ta, va, sa, tb, vb, sb, COLL_BINARY)
}

// The parser binds CHECK column affinities once. Comparison uses numeric
// affinity for a numeric column's text operand and text affinity for an
// untyped operand of a text column. Values in an IN list have no affinity.
fn ev_affinity(ctx: EvalCtx, e: i64) -> i64 {
    if e < 0 { return AFF_NONE }
    let ep = ctx.ep
    if ep.kind[e] == EX_COLLATE { return ev_affinity(ctx, ep.a[e]) }
    if ep.kind[e] == EX_CHECK_COL || ep.kind[e] == EX_CAST { return ep.b[e] }
    if ep.kind[e] == EX_SUBQ && ctx.params.results != 0 {
        let id = ep.queries[ep.a[e]].plan.query_id
        if id >= 0 && id < ctx.params.results.affinities.len() { return ctx.params.results.affinities[id] }
    }
    if ep.kind[e] != EX_COL { return AFF_NONE }
    if ctx.columns.len() > e {
        let aff = sql_probe_affinity(ctx, ctx.columns[e])
        return if aff < 0 { AFF_NONE } else { aff }
    }
    // UPDATE, DELETE and UPSERT resolve their columns directly.
    let source = ep.s2.get(e)
    let name = ep.s.get(e)
    for ti in 0..ctx.ntables {
        if !ev_matches_table(ctx, ti, source) && !(ctx.has_excl && source == "excluded" && ti == 0) { continue }
        let tid = ctx.tids[ti]
        if tid < 0 { continue }
        if name == "rowid" || name == "_rowid_" || name == "oid" { return AFF_INT }
        let ci = ev_column_index(ctx, tid, name)
        if ci >= 0 { return ctx.db.col_aff[ctx.db.tbl_col_start[tid] + ci] }
    }
    AFF_NONE
}

// Returns 0 (none), 1..3 (column/implicit), or COLL_EXPLICIT | 1..3 (explicit COLLATE).
fn ev_expr_coll(ctx: EvalCtx, e: i64) -> i64 {
    if e < 0 { return COLL_NONE }
    let ep = ctx.ep
    let k = ep.kind[e]
    if k == EX_COLLATE { return COLL_EXPLICIT | ep.b[e] }
    if k == EX_CAST { return ev_expr_coll(ctx, ep.a[e]) }
    if k == EX_CHECK_COL {
        let c = ep.c[e]
        return if c > 0 { c } else { COLL_BINARY }
    }
    if k == EX_TRIGGER_COL {
        let row = ctx.db.trigger_row
        if row != 0 && row.owner >= 0 {
            let col = db_find_col(ctx.db, row.owner, ep.s.get(e))
            if col >= 0 { return db_col_coll(ctx.db, row.owner, col) }
        }
        return COLL_NONE
    }
    if k != EX_COL { return COLL_NONE }
    if ctx.columns.len() > e { return sql_probe_collation(ctx, ctx.columns[e]) }
    let source = ep.s2.get(e)
    let name = ep.s.get(e)
    for ti in 0..ctx.ntables {
        if !ev_matches_table(ctx, ti, source) && !(ctx.has_excl && source == "excluded" && ti == 0) { continue }
        let tid = ctx.tids[ti]
        if tid < 0 { continue }
        if name == "rowid" || name == "_rowid_" || name == "oid" { return COLL_BINARY }
        let ci = ev_column_index(ctx, tid, name)
        if ci >= 0 { return db_col_coll(ctx.db, tid, ci) }
    }
    COLL_NONE
}

@inline
fn sql_resolve_coll(lc: i64, rc: i64) -> i64 {
    if (lc & COLL_EXPLICIT) != 0 { return lc & 3 }
    if (rc & COLL_EXPLICIT) != 0 { return rc & 3 }
    if (lc & 3) != 0 { return lc & 3 }
    if (rc & 3) != 0 { return rc & 3 }
    COLL_BINARY
}

// SQLite compares both operands in a common domain. A FULL JOIN's
// unqualified key can hold either input's storage class while retaining
// the left column's affinity, so even its own value may need conversion.
fn sql_comparison_affinity(own: i64, other: i64) -> i64 {
    if own == AFF_INT || own == AFF_REAL || other == AFF_INT || other == AFF_REAL { return AFF_INT }
    if (other == AFF_TEXT && own == AFF_NONE) || (own == AFF_TEXT && other == AFF_NONE) { return AFF_TEXT }
    AFF_NONE
}

fn ev_expr_cmp(mut ctx: EvalCtx, left: i64, right: i64, ta: i64, va: i64, sa: i64, tb: i64, vb: i64, sb: i64) -> i64 {
    if ta != SQLITE_TEXT && tb != SQLITE_TEXT { return ev_cmp_vals(ctx, ta, va, sa, tb, vb, sb) }
    let coll = sql_resolve_coll(ev_expr_coll(ctx, left), ev_expr_coll(ctx, right))
    ev_affinity_cmp_coll(mut ctx, ev_affinity(ctx, left), ev_affinity(ctx, right), ta, va, sa, tb, vb, sb, coll)
}

fn ev_affinity_cmp_coll(mut ctx: EvalCtx, a: i64, b: i64, ta: i64, va: i64, sa: i64, tb: i64, vb: i64, sb: i64, coll: i64) -> i64 {
    if ta == SQLITE_TEXT || tb == SQLITE_TEXT {
        let conv = sql_comparison_affinity(a, b)
        if conv == AFF_INT {
            var at = ta; var av = va
            var bt = tb; var bv = vb
            if ta == SQLITE_TEXT {
                av = sql_numeric_text(ev_read_str(ctx, sa, va), ev_value_len(ctx, sa, va), AFF_INT, va, mut ctx.cast_tag)
                at = ctx.cast_tag[0]
            }
            if tb == SQLITE_TEXT {
                bv = sql_numeric_text(ev_read_str(ctx, sb, vb), ev_value_len(ctx, sb, vb), AFF_INT, vb, mut ctx.cast_tag)
                bt = ctx.cast_tag[0]
            }
            return ev_cmp_vals_coll(ctx, at, av, sa, bt, bv, sb, coll)
        }
        if conv == AFF_TEXT && (tb == SQLITE_INT || tb == SQLITE_REAL) {
            let v = slab_append_str(mut ctx.tmp_slab, ev_to_str(ctx, tb, vb, sb))
            return ev_cmp_vals_coll(ctx, ta, va, sa, SQLITE_TEXT, v, 2, coll)
        }
        if conv == AFF_TEXT && (ta == SQLITE_INT || ta == SQLITE_REAL) {
            let v = slab_append_str(mut ctx.tmp_slab, ev_to_str(ctx, ta, va, sa))
            return ev_cmp_vals_coll(ctx, SQLITE_TEXT, v, 2, tb, vb, sb, coll)
        }
    }
    ev_cmp_vals_coll(ctx, ta, va, sa, tb, vb, sb, coll)
}

@inline
fn ev_affinity_cmp(mut ctx: EvalCtx, a: i64, b: i64, ta: i64, va: i64, sa: i64, tb: i64, vb: i64, sb: i64) -> i64 {
    ev_affinity_cmp_coll(mut ctx, a, b, ta, va, sa, tb, vb, sb, COLL_BINARY)
}

@inline
fn ev_null(mut ctx: EvalCtx) {
    ctx.out_tag = SQLITE_NULL
    ctx.out_val = 0
    ctx.out_src = 0
}

@inline
fn ev_int(mut ctx: EvalCtx, value: i64) {
    ctx.out_tag = SQLITE_INT
    ctx.out_val = value
    ctx.out_src = 0
}

fn ev_failure(mut ctx: EvalCtx, msg: str) {
    db_set_err(mut ctx.db, SQLITE_ERROR, msg)
    ev_null(mut ctx)
}

fn ev_text_bytes(mut ctx: EvalCtx, data: Bytes) {
    ev_put_tmp_bytes(mut ctx, data)
    if ctx.out_tag == SQLITE_BLOB { ctx.out_tag = SQLITE_TEXT }
}

// Keep existing spans, including any embedded zeroes. Convert numbers only
// when a function actually asks for their text representation.
fn ev_text_arg(mut ctx: EvalCtx, arg: i64) {
    ev_eval(mut ctx, ctx.ep.list[arg])
    if ctx.out_tag == SQLITE_INT || ctx.out_tag == SQLITE_REAL {
        ev_put_tmp_str(mut ctx, ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src))
    }
}

fn ev_buffer(ctx: EvalCtx) -> Bytes {
    if ctx.out_tag == SQLITE_TEXT || ctx.out_tag == SQLITE_BLOB {
        return ev_read_bytes(ctx, ctx.out_src, ctx.out_val)
    }
    Bytes.from_str(ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src))
}

fn ev_length(mut ctx: EvalCtx, octets: bool) {
    if ctx.out_tag == SQLITE_NULL { return }
    if ctx.out_tag != SQLITE_TEXT && ctx.out_tag != SQLITE_BLOB {
        ev_int(mut ctx, str.len(ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)))
        return
    }
    let s = ctx.out_src
    let v = ctx.out_val
    let n = ev_value_len(ctx, s, v)
    if octets || ctx.out_tag == SQLITE_BLOB { ev_int(mut ctx, n); return }
    let data = if s == 1 { ctx.params.slab } else if s == 2 { ctx.tmp_slab }
        else if slab_ref_is_big(v) { ctx.db.big_blobs } else { ctx.db.blob_arena }
    let off = if s == 0 { db_slab_off(ctx.db, v) } else { slab_ref_off(v) }
    ev_int(mut ctx, sql_char_count(data, off, off + n))
}

fn ev_substr(mut ctx: EvalCtx, start: i64, n: i64) {
    ev_text_arg(mut ctx, start)
    if ctx.out_tag == SQLITE_NULL { return }
    let blob = ctx.out_tag == SQLITE_BLOB
    let v = ctx.out_val
    let s = ctx.out_src
    ev_eval(mut ctx, ctx.ep.list[start + 1])
    if ctx.out_tag == SQLITE_NULL { return }
    let pos = ev_to_i64(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
    var span = SQLITE_MAX_LENGTH + 1
    if n == 3 {
        ev_eval(mut ctx, ctx.ep.list[start + 2])
        if ctx.out_tag == SQLITE_NULL { return }
        span = ev_to_i64(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
    }
    let data = if s == 1 { ctx.params.slab } else if s == 2 { ctx.tmp_slab }
        else if slab_ref_is_big(v) { ctx.db.big_blobs } else { ctx.db.blob_arena }
    let off = if s == 0 { db_slab_off(ctx.db, v) } else { slab_ref_off(v) }
    let bytes = ev_value_len(ctx, s, v)
    let end = off + bytes
    // First form an interval in character space, then clip it. SQLite's
    // position zero starts one character before the string.
    var anchor = 0
    if pos < 0 {
        anchor = pos + (if blob { bytes } else { sql_char_count(data, off, end) })
    } else { anchor = pos - 1 }
    let other = if n == 2 { bytes } else { math.saturating_add(anchor, span) }
    let lo = math.clamp(if span < 0 { other } else { anchor }, 0, bytes)
    let hi = math.clamp(if span < 0 { anchor } else { other }, 0, bytes)
    let a = if blob { off + lo } else { sql_advance(data, off, end, lo) }
    let b = if blob { off + hi } else { sql_advance(data, a, end, hi - lo) }
    if a <= SLAB_MAX_OFF && b - a <= SLAB_LEN_MASK && !(s == 0 && slab_ref_is_big(v)) {
        ctx.out_src = s
        ctx.out_val = pack_slab_ref(a, b - a)
    } else {
        ctx.out_src = 2
        ctx.out_val = slab_append(mut ctx.tmp_slab, data, a, b - a)
    }
    ctx.out_tag = if blob { SQLITE_BLOB } else { SQLITE_TEXT }
}

fn ev_instr(mut ctx: EvalCtx, start: i64) {
    ev_text_arg(mut ctx, start)
    if ctx.out_tag == SQLITE_NULL { return }
    let t = ctx.out_tag
    let v = ctx.out_val
    let s = ctx.out_src
    ev_text_arg(mut ctx, start + 1)
    if ctx.out_tag == SQLITE_NULL { return }
    let blob = t == SQLITE_BLOB && ctx.out_tag == SQLITE_BLOB
    let sv = ctx.out_val
    let ss = ctx.out_src
    let m = ev_value_len(ctx, ss, sv)
    if m == 0 { ev_int(mut ctx, 1); return }
    let data = if s == 1 { ctx.params.slab } else if s == 2 { ctx.tmp_slab }
        else if slab_ref_is_big(v) { ctx.db.big_blobs } else { ctx.db.blob_arena }
    let needle = if ss == 1 { ctx.params.slab } else if ss == 2 { ctx.tmp_slab }
        else if slab_ref_is_big(sv) { ctx.db.big_blobs } else { ctx.db.blob_arena }
    let off = if s == 0 { db_slab_off(ctx.db, v) } else { slab_ref_off(v) }
    let sub = if ss == 0 { db_slab_off(ctx.db, sv) } else { slab_ref_off(sv) }
    let end = off + ev_value_len(ctx, s, v)
    let first = needle[sub]
    var i = off
    var pos = 1
    while i <= end - m {
        if data[i] == first && (m == 1 || data.slice_eq(i, m, needle, sub)) {
            ev_int(mut ctx, pos)
            return
        }
        i = if blob { i + 1 } else { sql_next(data, i, end) }
        pos += 1
    }
    ev_int(mut ctx, 0)
}

fn ev_trim(mut ctx: EvalCtx, fn_id: i64, start: i64, n: i64) {
    let data = ev_buffer(ctx)
    if n == 2 {
        ev_eval(mut ctx, ctx.ep.list[start + 1])
        if ctx.out_tag == SQLITE_NULL { return }
    }
    let chars = if n == 2 { Bytes.from_str(ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)) } else { Bytes.from_str(" ") }
    var a = 0
    var b = data.len()
    while a < b && fn_id != SF_RTRIM {
        let end = sql_next(data, a, b)
        if !sql_trim_char(data, a, end, chars) { break }
        a = end
    }
    while b > a && fn_id != SF_LTRIM {
        var prev = b - 1
        while prev > a && (data[prev] & 192) == 128 { prev -= 1 }
        if !sql_trim_char(data, prev, b, chars) { break }
        b = prev
    }
    ctx.out_tag = SQLITE_TEXT
    ctx.out_val = slab_append(mut ctx.tmp_slab, data, a, b - a)
    ctx.out_src = 2
}

fn sql_trim_char(data: Bytes, start: i64, end: i64, chars: Bytes) -> bool {
    var i = 0
    while i < chars.len() {
        let j = sql_next(chars, i, chars.len())
        if j - i == end - start && data.slice_eq(start, j - i, chars, i) { return true }
        i = j
    }
    false
}

fn ev_match(mut ctx: EvalCtx, text: str, pat: str, glob: bool, escape_expr: i64, neg: bool) {
    if str.len(pat) > 50000 { ev_failure(mut ctx, "LIKE or GLOB pattern too complex"); return }
    var escape = -1
    if escape_expr >= 0 {
        ev_eval(mut ctx, escape_expr)
        if ctx.out_tag == SQLITE_NULL { return }
        let data = ev_buffer(ctx)
        if data.len() == 0 || sql_next(data, 0, data.len()) != data.len() {
            ev_failure(mut ctx, "ESCAPE expression must be a single character")
            return
        }
        escape = sql_codepoint(data, 0, data.len())
    }
    let matched = sql_pattern(text, pat, glob, escape)
    ev_int(mut ctx, if matched != neg { 1 } else { 0 })
}

fn sql_nibble(c: i64) -> i64 {
    if c >= 48 && c <= 57 { return c - 48 }
    let lower = c | 32
    if lower >= 97 && lower <= 102 { return lower - 87 }
    -1
}

fn ev_unhex(mut ctx: EvalCtx, start: i64, n: i64) {
    let data = ev_buffer(ctx)
    if n == 2 {
        ev_eval(mut ctx, ctx.ep.list[start + 1])
        if ctx.out_tag == SQLITE_NULL { return }
    }
    let ignored = if n == 2 { ev_buffer(ctx) } else { Bytes.new() }
    var out = Bytes.with_capacity(data.len() / 2)
    var i = 0
    while i < data.len() {
        let hi = sql_nibble(data[i])
        if hi < 0 && ignored.find_byte(data[i], 0) >= 0 { i += 1; continue }
        if hi < 0 || i + 1 == data.len() { ev_null(mut ctx); return }
        let lo = sql_nibble(data[i + 1])
        if lo < 0 { ev_null(mut ctx); return }
        out.push((hi << 4) | lo)
        i += 2
    }
    ev_put_tmp_bytes(mut ctx, out)
}

fn ev_unistr(mut ctx: EvalCtx) {
    let data = ev_buffer(ctx)
    var out = Bytes.with_capacity(data.len())
    var i = 0
    while i < data.len() {
        let c = data[i]
        i += 1
        if c != 92 { out.push(c); continue }
        if i == data.len() { ev_failure(mut ctx, "invalid Unicode escape"); return }
        if data[i] == 92 { out.push(92); i += 1; continue }
        var digits = 4
        if data[i] == 117 { i += 1 }
        else if data[i] == 85 { digits = 8; i += 1 }
        else if data[i] == 43 { digits = 6; i += 1 }
        if i + digits > data.len() { ev_failure(mut ctx, "invalid Unicode escape"); return }
        var cp = 0
        for j in 0..digits {
            let nibble = sql_nibble(data[i + j])
            if nibble < 0 { ev_failure(mut ctx, "invalid Unicode escape"); return }
            cp = (cp << 4) | nibble
        }
        i += digits
        if cp > 0x10ffff { ev_failure(mut ctx, "invalid Unicode escape"); return }
        sql_push_cp(mut out, cp)
    }
    ev_text_bytes(mut ctx, out)
}

fn sql_quote_string(text: str, unicode: bool) -> str {
    let data = Bytes.from_str(text)
    var controls = false
    if unicode {
        for i in 0..data.len() {
            if data[i] < 32 { controls = true; break }
        }
    }
    var sb = StringBuilder.with_capacity(data.len() + 12)
    if controls { sb.push_str("unistr(") }
    sb.push_byte(39)
    for i in 0..data.len() {
        let c = data[i]
        if controls && c < 32 {
            sb.push_str("\\u00")
            sb.push_byte(str.byte_at("0123456789abcdef", c >> 4))
            sb.push_byte(str.byte_at("0123456789abcdef", c & 15))
        } else {
            if c == 39 || (controls && c == 92) { sb.push_byte(c) }
            sb.push_byte(c)
        }
    }
    sb.push_byte(39)
    if controls { sb.push_byte(41) }
    sb.finish()
}

fn ev_concat(mut ctx: EvalCtx, start: i64, n: i64, with_sep: bool) {
    if with_sep {
        ev_eval(mut ctx, ctx.ep.list[start])
        if ctx.out_tag == SQLITE_NULL { return }
    }
    let sep = if with_sep { ev_buffer(ctx) } else { Bytes.new() }
    var buf = Bytes.new()
    var any = false
    var i = if with_sep { 1 } else { 0 }
    while i < n {
        ev_text_arg(mut ctx, start + i)
        if ctx.out_tag != SQLITE_NULL {
            let v = ctx.out_val
            let s = ctx.out_src
            let len = ev_value_len(ctx, s, v)
            let data = if s == 1 { ctx.params.slab } else if s == 2 { ctx.tmp_slab }
                else if slab_ref_is_big(v) { ctx.db.big_blobs } else { ctx.db.blob_arena }
            let off = if s == 0 { db_slab_off(ctx.db, v) } else { slab_ref_off(v) }
            if buf.len() + len + (if any { sep.len() } else { 0 }) > SQLITE_MAX_LENGTH {
                ev_too_big(mut ctx); return
            }
            if any { buf.push_bytes(sep) }
            buf.push_bytes_slice(data, off, len)
            any = true
        }
        i += 1
    }
    ev_text_bytes(mut ctx, buf)
}

fn sql_signed_numeric(text: str) -> bool {
    let b = Bytes.from_str(str.trim(text))
    let n = b.len()
    var i = 0
    if i < n && (b[i] == 43 || b[i] == 45) { i += 1 }
    let first = i
    while i < n && b[i] >= 48 && b[i] <= 57 { i += 1 }
    var digits = i - first
    if i < n && b[i] == 46 {
        i += 1
        let frac = i
        while i < n && b[i] >= 48 && b[i] <= 57 { i += 1 }
        digits += i - frac
    }
    if digits == 0 { return false }
    if i < n && (b[i] == 69 || b[i] == 101) {
        i += 1
        if i < n && (b[i] == 43 || b[i] == 45) { i += 1 }
        let exp = i
        while i < n && b[i] >= 48 && b[i] <= 57 { i += 1 }
        if i == exp { return false }
    }
    i == n
}

fn sql_soundex(input: str) -> str {
    let data = Bytes.from_str(input)
    let codes = "01230120022455012623010202"
    var out = Bytes.from_str("?000")
    var prev = 0
    var n = 0
    for i in 0..data.len() {
        let c = ascii_lower_byte(data[i])
        if c < 97 || c > 122 { prev = 0; continue }
        let digit = str.byte_at(codes, c - 97) - 48
        if n == 0 { out[0] = c - 32; n = 1 }
        else if digit != 0 && digit != prev {
            out[n] = digit + 48
            n += 1
            if n == 4 { break }
        }
        prev = digit
    }
    out.to_str()
}

fn ev_replace(mut ctx: EvalCtx, start: i64) {
    let text = ev_buffer(ctx)
    ev_eval(mut ctx, ctx.ep.list[start + 1])
    if ctx.out_tag == SQLITE_NULL { return }
    let pattern = ev_buffer(ctx)
    ev_eval(mut ctx, ctx.ep.list[start + 2])
    if ctx.out_tag == SQLITE_NULL { return }
    let repl = ev_buffer(ctx)
    let m = pattern.len()
    if m == 0 || pattern[0] == 0 { ev_text_bytes(mut ctx, text); return }
    var out = Bytes.with_capacity(text.len())
    var from = 0
    var i = 0
    while i <= text.len() - m {
        if text[i] == pattern[0] && text.slice_eq(i, m, pattern, 0) {
            if out.len() + (i - from) + repl.len() > SQLITE_MAX_LENGTH { ev_too_big(mut ctx); return }
            out.push_bytes_slice(text, from, i - from)
            out.push_bytes(repl)
            i += m
            from = i
        } else { i += 1 }
    }
    if out.len() + (text.len() - from) > SQLITE_MAX_LENGTH { ev_too_big(mut ctx); return }
    out.push_bytes_slice(text, from, text.len() - from)
    ev_text_bytes(mut ctx, out)
}

fn sql_base_string(value: i64, base: i64, upper: bool) -> str {
    let digits = if upper { "0123456789ABCDEF" } else { "0123456789abcdef" }
    var buf = Bytes.zeroed(22)
    var i = 22
    var x = value
    while true {
        i -= 1
        buf[i] = str.byte_at(digits, bits.urem(x, base))
        x = bits.udiv(x, base)
        if x == 0 { break }
    }
    buf.slice_str(i, 22 - i)
}

// The standard formatter rounds exact ties to even. SQLite rounds them
// away from zero. At p decimal places, a positive tie has x*2^(p+1)
// integral and odd. Its low two bits also determine parity after scaling
// by 5^p, since 5 is 1 modulo 4.
fn sql_fixed(x: f64, p: i64) -> str {
    let digits = math.min(p, 15)
    var text = str.from_f64(x, digits)
    let twice = x * ((1 << (digits + 1)) as f64)
    if twice < 9007199254740992.0 {
        let v = twice as i64
        if (v & 3) == 1 && (v as f64) == twice {
            var buf = Bytes.from_str(text)
            let last = buf.len() - 1
            if (buf[last] & 1) == 0 { buf[last] += 1 }
            text = buf.to_str()
        }
    }
    if p > digits { return text + str.repeat("0", p - digits) }
    text
}

fn sql_float_format(x: f64, spec: i64, precision: i64, alt: bool, point: bool) -> str {
    if !math.is_finite(x) { return if math.is_inf(x) { "Inf" } else { "NaN" } }
    let general = spec == 103 || spec == 71
    let digits = if general && precision == 0 { 1 } else { precision }
    var power = 0
    var normalized = x
    if spec != 102 && normalized > 0.0 {
        while normalized >= 10.0 { normalized /= 10.0; power += 1 }
        while normalized < 1.0 { normalized *= 10.0; power -= 1 }
    }
    var scientific = spec == 101 || spec == 69 || (general && (power < -4 || power >= digits))
    var places = if general { digits - 1 - (if scientific { 0 } else { power }) } else { digits }
    var text = sql_fixed(if scientific { normalized } else { x }, places)
    if scientific && (text == "10" || text.starts_with("10.")) {
        power += 1
        text = sql_fixed(1.0, places)
    } else if general && !scientific && text.len() > digits && !text.contains(".") {
        power = text.len() - 1
        scientific = true
        places = digits - 1
        text = sql_fixed(1.0, places)
    }
    if (general && !alt) || point {
        if text.contains(".") {
            var end = text.len()
            while end > 0 && text[end - 1] == 48 { end -= 1 }
            if end > 0 && text[end - 1] == 46 { end -= 1 }
            text = str.slice(text, 0, end)
        }
    }
    if !text.contains(".") {
        if point { text += ".0" }
        else if alt { text += "." }
    }
    if scientific {
        let mark = if spec == 69 || spec == 71 { "E" } else { "e" }
        let sign = if power < 0 { "-" } else { "+" }
        return text + mark + sign + str.pad_left(str.from_i64(math.abs(power)), 2, "0")
    }
    text
}

fn ev_format_arg(mut ctx: EvalCtx, arg: i64, end: i64) {
    if arg < end { ev_eval(mut ctx, ctx.ep.list[arg]) }
    else { ev_null(mut ctx) }
}

fn ev_format(mut ctx: EvalCtx, start: i64, n: i64) {
    let fmt = ev_buffer(ctx)
    let len = fmt.len()
    var i = 0
    var arg = start + 1
    var out = StringBuilder.new()
    while i < len {
        let c = fmt[i]
        i += 1
        if c != 37 || i == len { out.push_byte(c); continue }
        var left = false
        var zero = false
        var plus = ""
        var alt = false
        var char_width = false
        while i < len {
            if fmt[i] == 45 { left = true }
            else if fmt[i] == 48 { zero = true }
            else if fmt[i] == 43 { plus = "+" }
            else if fmt[i] == 32 && plus == "" { plus = " " }
            else if fmt[i] == 35 { alt = true }
            else if fmt[i] == 33 { char_width = true }
            else { break }
            i += 1
        }
        var width = 0
        var precision = -1
        for pass in 0..2 {
            if pass == 1 {
                if i >= len || fmt[i] != 46 { break }
                i += 1
            }
            var number = 0
            if i < len && fmt[i] == 42 {
                ev_format_arg(mut ctx, arg, start + n)
                arg += 1
                i += 1
                number = ev_to_i64(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
                if number < -SQLITE_MAX_LENGTH { ev_too_big(mut ctx); return }
                if number < 0 {
                    number = -number
                    if pass == 0 { left = true }
                }
            } else {
                while i < len && fmt[i] >= 48 && fmt[i] <= 57 {
                    number = number * 10 + fmt[i] - 48
                    if number > SQLITE_MAX_LENGTH { ev_too_big(mut ctx); return }
                    i += 1
                }
            }
            if number > SQLITE_MAX_LENGTH { ev_too_big(mut ctx); return }
            if pass == 0 { width = number } else { precision = number }
        }
        while i < len && fmt[i] == 108 { i += 1 }
        if i == len { break }
        let spec = fmt[i]
        i += 1
        if spec == 37 { out.push_byte(37); continue }
        if spec == 110 { continue }
        ev_format_arg(mut ctx, arg, start + n)
        arg += 1
        let tag = ctx.out_tag
        let val = ctx.out_val
        let src = ctx.out_src
        var text = ""
        var prefix = ""
        var numeric = false
        if spec == 100 || spec == 105 || spec == 117 || spec == 111 || spec == 120 || spec == 88 || spec == 112 {
            numeric = true
            let iv = ev_to_i64(ctx, tag, val, src)
            if spec == 100 || spec == 105 {
                text = str.from_i64(iv)
                if iv < 0 { prefix = "-"; text = str.slice(text, 1, str.len(text)) }
                else { prefix = plus }
            } else {
                let base = if spec == 117 { 10 } else if spec == 111 { 8 } else { 16 }
                text = sql_base_string(iv, base, spec == 88 || spec == 112)
                if alt && iv != 0 {
                    if base == 8 { prefix = "0" }
                    if base == 16 { prefix = if spec == 120 { "0x" } else { "0X" } }
                }
            }
            if precision > text.len() { text = text.pad_left(precision, "0") }
        } else if spec == 102 || spec == 103 || spec == 71 || spec == 101 || spec == 69 {
            numeric = true
            let x = ev_to_f64(ctx, tag, val, src)
            prefix = if x < 0.0 { "-" } else { plus }
            let digits = if precision < 0 { 6 } else { precision }
            if digits > SQLITE_MAX_LENGTH - 325 { ev_too_big(mut ctx); return }
            text = sql_float_format(math.fabs(x), spec, digits, alt, char_width)
        } else if spec == 115 || spec == 122 || spec == 99 || spec == 113 || spec == 81 || spec == 119 {
            text = ev_to_str(ctx, tag, val, src)
            if spec == 99 {
                let bytes = Bytes.from_str(text)
                if bytes.len() > 0 { text = bytes.slice_str(0, sql_next(bytes, 0, bytes.len())) }
                if precision > 1 { text = str.repeat(text, precision) }
            } else if precision >= 0 {
                if char_width {
                    let bytes = Bytes.from_str(text)
                    text = bytes.slice_str(0, sql_advance(bytes, 0, bytes.len(), precision))
                } else { text = str.slice(text, 0, precision) }
            }
            if spec == 81 {
                text = if tag == SQLITE_NULL { "NULL" } else { sql_quote_string(text, alt) }
            } else if spec == 113 || spec == 119 {
                if tag == SQLITE_NULL { text = "(NULL)" }
                else if spec == 113 { text = str.replace_all(text, "'", "''") }
                else { text = str.replace_all(text, "\"", "\"\"") }
            }
        } else {
            ev_failure(mut ctx, "unsupported format conversion")
            return
        }
        var used = str.len(text) + str.len(prefix)
        if char_width && !numeric {
            let bytes = Bytes.from_str(text)
            used = sql_char_count(bytes, 0, bytes.len())
        }
        let pad = if width > used { width - used } else { 0 }
        if out.len() + pad + text.len() + prefix.len() > SQLITE_MAX_LENGTH { ev_too_big(mut ctx); return }
        if numeric && zero && !left {
            out.push_str(prefix)
            out.push_str(str.repeat("0", pad))
        } else {
            if !left { out.push_str(str.repeat(" ", pad)) }
            out.push_str(prefix)
        }
        out.push_str(text)
        if left { out.push_str(str.repeat(" ", pad)) }
    }
    ev_put_tmp_str(mut ctx, out.finish())
}

// ===========================================================================
// 7c. SQLite Date/Time and JSON1 Helpers
// ===========================================================================

fn sql_dt_is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn sql_dt_days_in_month(y: i64, m: i64) -> i64 {
    if m == 2 { return if sql_dt_is_leap(y) { 29 } else { 28 } }
    if m == 4 || m == 6 || m == 9 || m == 11 { return 30 }
    31
}

fn sql_dt_days_from_civil(y0: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y0 - 1 } else { y0 }
    let era = if y >= 0 { y / 400 } else { (y - 399) / 400 }
    let yoe = y - era * 400
    let doy = (153 * (m + (if m > 2 { -3 } else { 9 })) + 2) / 5 + d - 1
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
    era * 146097 + doe - 719468
}

struct SqlDateTime {
    valid: bool,
    ms: i64, // milliseconds since 1970-01-01T00:00:00Z
    subsec: bool,
}

fn sql_dt_from_ms(ms: i64, mut ymdhms: Vec) {
    var sec = ms / 1000
    var rem_ms = ms % 1000
    if rem_ms < 0 { sec -= 1; rem_ms += 1000 }
    var days = sec / 86400
    var rem = sec % 86400
    if rem < 0 { days -= 1; rem += 86400 }
    let h = rem / 3600
    let mi = (rem % 3600) / 60
    let s = rem % 60
    var wday = (days + 4) % 7
    if wday < 0 { wday += 7 }
    let z = days + 719468
    let era = if z >= 0 { z / 146097 } else { (z - 146096) / 146097 }
    let doe = z - era * 146097
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365
    var y = yoe + era * 400
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
    let mp = (5 * doy + 2) / 153
    let d = doy - (153 * mp + 2) / 5 + 1
    let m = mp + (if mp < 10 { 3 } else { -9 })
    if m <= 2 { y += 1 }
    let jan1 = sql_dt_days_from_civil(y, 1, 1)
    let yday = days - jan1 + 1
    ymdhms[0] = y; ymdhms[1] = m; ymdhms[2] = d
    ymdhms[3] = h; ymdhms[4] = mi; ymdhms[5] = s
    ymdhms[6] = rem_ms; ymdhms[7] = wday; ymdhms[8] = yday
}

fn sql_dt_parse_digits(s: str, off: i64, n: i64) -> i64 {
    if off + n > str.len(s) { return -1 }
    var v: i64 = 0
    for i in 0..n {
        let b = str.byte_at(s, off + i)
        if b < 48 || b > 57 { return -1 }
        v = v * 10 + (b - 48)
    }
    v
}

fn sql_dt_parse_text(raw: str) -> SqlDateTime {
    let s = str.trim(raw)
    let low = str.to_lower(s)
    if low == "now" { return SqlDateTime { valid: true, ms: time.unix_ms(), subsec: false } }
    let n = str.len(s)
    // YYYY-MM-DD [HH:MM[:SS[.SSS]][Z|+-HH:MM]]
    if n >= 10 && str.byte_at(s, 4) == 45 && str.byte_at(s, 7) == 45 {
        let y = sql_dt_parse_digits(s, 0, 4)
        let mo = sql_dt_parse_digits(s, 5, 2)
        let d = sql_dt_parse_digits(s, 8, 2)
        if y < 0 || mo < 1 || mo > 12 || d < 1 || d > sql_dt_days_in_month(y, mo) {
            return SqlDateTime { valid: false, ms: 0, subsec: false }
        }
        var h: i64 = 0; var mi: i64 = 0; var sec: i64 = 0; var ms: i64 = 0
        var tz_min: i64 = 0
        var p: i64 = 10
        if p < n && (str.byte_at(s, p) == 32 || str.byte_at(s, p) == 84 || str.byte_at(s, p) == 116) {
            p += 1
            h = sql_dt_parse_digits(s, p, 2); p += 2
            if p >= n || str.byte_at(s, p) != 58 { return SqlDateTime { valid: false, ms: 0, subsec: false } }
            p += 1
            mi = sql_dt_parse_digits(s, p, 2); p += 2
            if h < 0 || h > 23 || mi < 0 || mi > 59 { return SqlDateTime { valid: false, ms: 0, subsec: false } }
            if p < n && str.byte_at(s, p) == 58 {
                p += 1
                sec = sql_dt_parse_digits(s, p, 2); p += 2
                if sec < 0 || sec > 59 { return SqlDateTime { valid: false, ms: 0, subsec: false } }
                if p < n && str.byte_at(s, p) == 46 {
                    p += 1
                    var scale: i64 = 100
                    while p < n && str.byte_at(s, p) >= 48 && str.byte_at(s, p) <= 57 {
                        if scale > 0 { ms += (str.byte_at(s, p) - 48) * scale; scale /= 10 }
                        p += 1
                    }
                }
            }
            if p < n {
                let c = str.byte_at(s, p)
                if c == 90 || c == 122 { p += 1 }
                else if (c == 43 || c == 45) && p + 6 <= n && str.byte_at(s, p + 3) == 58 {
                    let th = sql_dt_parse_digits(s, p + 1, 2)
                    let tm = sql_dt_parse_digits(s, p + 4, 2)
                    if th < 0 || tm < 0 { return SqlDateTime { valid: false, ms: 0, subsec: false } }
                    tz_min = (th * 60 + tm) * (if c == 43 { 1 } else { -1 })
                    p += 6
                }
            }
        }
        if p != n { return SqlDateTime { valid: false, ms: 0, subsec: false } }
        let days = sql_dt_days_from_civil(y, mo, d)
        let total_ms = (days * 86400 + h * 3600 + mi * 60 + sec - tz_min * 60) * 1000 + ms
        return SqlDateTime { valid: true, ms: total_ms, subsec: false }
    }
    // HH:MM[:SS[.SSS]] (SQLite uses 2000-01-01 as base date)
    if n >= 5 && str.byte_at(s, 2) == 58 {
        let h = sql_dt_parse_digits(s, 0, 2)
        let mi = sql_dt_parse_digits(s, 3, 2)
        if h < 0 || h > 23 || mi < 0 || mi > 59 { return SqlDateTime { valid: false, ms: 0, subsec: false } }
        var sec: i64 = 0; var ms: i64 = 0; var p: i64 = 5
        if p < n && str.byte_at(s, p) == 58 {
            p += 1
            sec = sql_dt_parse_digits(s, p, 2); p += 2
            if sec < 0 || sec > 59 { return SqlDateTime { valid: false, ms: 0, subsec: false } }
            if p < n && str.byte_at(s, p) == 46 {
                p += 1
                var scale: i64 = 100
                while p < n && str.byte_at(s, p) >= 48 && str.byte_at(s, p) <= 57 {
                    if scale > 0 { ms += (str.byte_at(s, p) - 48) * scale; scale /= 10 }
                    p += 1
                }
            }
        }
        if p != n { return SqlDateTime { valid: false, ms: 0, subsec: false } }
        let days = sql_dt_days_from_civil(2000, 1, 1)
        return SqlDateTime { valid: true, ms: (days * 86400 + h * 3600 + mi * 60 + sec) * 1000 + ms, subsec: false }
    }
    // Numeric Julian day string
    var tag = Vec.zeroed(1)
    let fbits = sql_parse_number(s, n, AFF_REAL, 0, CAST_REAL, mut tag)
    if sql_signed_numeric(s) {
        let jd = math.f64_from_bits(fbits)
        let ms = math.round((jd - 2440587.5) * 86400000.0) as i64
        return SqlDateTime { valid: true, ms: ms, subsec: false }
    }
    SqlDateTime { valid: false, ms: 0, subsec: false }
}

fn sql_dt_apply_mod(mut dt: SqlDateTime, mod_raw: str, raw_num: f64, has_num: bool) -> bool {
    let m = str.to_lower(str.trim(mod_raw))
    if m == "unixepoch" {
        if !has_num { return false }
        dt.ms = math.round(raw_num * 1000.0) as i64
        dt.valid = true
        return true
    }
    if m == "auto" {
        if has_num {
            if raw_num >= 0.0 && raw_num < 5373484.5 {
                dt.ms = math.round((raw_num - 2440587.5) * 86400000.0) as i64
            } else {
                dt.ms = math.round(raw_num * 1000.0) as i64
            }
            dt.valid = true
        }
        return dt.valid
    }
    if m == "subsec" || m == "subsecond" { dt.subsec = true; return dt.valid }
    if m == "utc" || m == "localtime" { return dt.valid }
    if !dt.valid { return false }
    if m == "start of day" {
        var rem = dt.ms % 86400000
        if rem < 0 { rem += 86400000 }
        dt.ms -= rem
        return true
    }
    var parts = Vec.zeroed(9)
    sql_dt_from_ms(dt.ms, mut parts)
    if m == "start of month" {
        dt.ms = sql_dt_days_from_civil(parts[0], parts[1], 1) * 86400000
        return true
    }
    if m == "start of year" {
        dt.ms = sql_dt_days_from_civil(parts[0], 1, 1) * 86400000
        return true
    }
    if str.starts_with(m, "weekday ") {
        let wd = str.parse_i64_or(str.trim(str.slice(m, 8, str.len(m))), -1)
        if wd < 0 || wd > 6 { return false }
        var diff = wd - parts[7]
        if diff < 0 { diff += 7 }
        dt.ms += diff * 86400000
        return true
    }
    // [+-]N unit (seconds, minutes, hours, days, months, years)
    var sp_idx: i64 = -1
    for si in 0..str.len(m) { if str.byte_at(m, si) == 32 { sp_idx = si; break } }
    if sp_idx <= 0 { return false }
    let num_s = str.slice(m, 0, sp_idx)
    let unit = str.trim(str.slice(m, sp_idx + 1, str.len(m)))
    if !sql_signed_numeric(num_s) { return false }
    let amt = str.parse_f64_or(num_s, 0.0)
    if unit == "second" || unit == "seconds" { dt.ms += math.round(amt * 1000.0) as i64; return true }
    if unit == "minute" || unit == "minutes" { dt.ms += math.round(amt * 60000.0) as i64; return true }
    if unit == "hour" || unit == "hours" { dt.ms += math.round(amt * 3600000.0) as i64; return true }
    if unit == "day" || unit == "days" { dt.ms += math.round(amt * 86400000.0) as i64; return true }
    if unit == "month" || unit == "months" {
        let im = amt as i64
        var total_m = (parts[0] * 12 + (parts[1] - 1)) + im
        var ny = total_m / 12
        var nm = total_m % 12
        if nm < 0 { nm += 12; ny -= 1 }
        nm += 1
        var nd = parts[2]
        let dim = sql_dt_days_in_month(ny, nm)
        if nd > dim { nd = dim }
        let day_ms = (parts[3] * 3600 + parts[4] * 60 + parts[5]) * 1000 + parts[6]
        dt.ms = sql_dt_days_from_civil(ny, nm, nd) * 86400000 + day_ms
        return true
    }
    if unit == "year" || unit == "years" {
        let ny = parts[0] + (amt as i64)
        var nd = parts[2]
        let dim = sql_dt_days_in_month(ny, parts[1])
        if nd > dim { nd = dim }
        let day_ms = (parts[3] * 3600 + parts[4] * 60 + parts[5]) * 1000 + parts[6]
        dt.ms = sql_dt_days_from_civil(ny, parts[1], nd) * 86400000 + day_ms
        return true
    }
    false
}

fn sql_dt_pad(mut sb: StringBuilder, v: i64, width: i64) {
    if v < 0 { sb.push_byte(45); sql_dt_pad(mut sb, -v, width); return }
    let s = str.from_i64(v)
    var pad = width - str.len(s)
    while pad > 0 { sb.push_byte(48); pad -= 1 }
    sb.push_str(s)
}

fn sql_dt_strftime(fmt: str, ms: i64) -> str {
    var p = Vec.zeroed(9)
    sql_dt_from_ms(ms, mut p)
    var sb = StringBuilder.with_capacity(str.len(fmt) + 16)
    let n = str.len(fmt)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(fmt, i)
        if c == 37 && i + 1 < n {
            let f = str.byte_at(fmt, i + 1)
            i += 2
            if f == 37 { sb.push_byte(37) }
            else if f == 89 { sql_dt_pad(mut sb, p[0], 4) } // %Y
            else if f == 109 { sql_dt_pad(mut sb, p[1], 2) } // %m
            else if f == 100 { sql_dt_pad(mut sb, p[2], 2) } // %d
            else if f == 72 { sql_dt_pad(mut sb, p[3], 2) } // %H
            else if f == 77 { sql_dt_pad(mut sb, p[4], 2) } // %M
            else if f == 83 { sql_dt_pad(mut sb, p[5], 2) } // %S
            else if f == 102 { sql_dt_pad(mut sb, p[5], 2); sb.push_byte(46); sql_dt_pad(mut sb, p[6], 3) } // %f
            else if f == 106 { sql_dt_pad(mut sb, p[8], 3) } // %j
            else if f == 119 { sb.push_i64(p[7]) } // %w
            else if f == 87 { sql_dt_pad(mut sb, (p[8] + 6 - ((p[7] + 6) % 7)) / 7, 2) } // %W
            else if f == 115 {
                var sec = ms / 1000
                if ms < 0 && ms % 1000 != 0 { sec -= 1 }
                sb.push_i64(sec)
            } else if f == 74 {
                sb.push_str(str.from_f64(2440587.5 + (ms as f64) / 86400000.0, 6))
            } else { sb.push_byte(37); sb.push_byte(f) }
        } else {
            sb.push_byte(c)
            i += 1
        }
    }
    sb.finish()
}

fn ev_datetime_fn(mut ctx: EvalCtx, code: i64, start: i64, n: i64) {
    var fmt = ""
    var arg0 = start
    if code == SF_STRFTIME {
        ev_eval(mut ctx, ctx.ep.list[start])
        if ctx.out_tag == SQLITE_NULL { return }
        fmt = ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
        arg0 = start + 1
    }
    var dt = SqlDateTime { valid: true, ms: time.unix_ms(), subsec: false }
    var raw_num: f64 = 0.0
    var has_num = false
    if arg0 < start + n {
        ev_eval(mut ctx, ctx.ep.list[arg0])
        if ctx.out_tag == SQLITE_NULL { return }
        if ctx.out_tag == SQLITE_INT || ctx.out_tag == SQLITE_REAL {
            raw_num = ev_to_f64(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
            has_num = true
            dt = SqlDateTime { valid: true, ms: math.round((raw_num - 2440587.5) * 86400000.0) as i64, subsec: false }
        } else {
            let ts = ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
            if sql_signed_numeric(str.trim(ts)) {
                raw_num = str.parse_f64_or(str.trim(ts), 0.0)
                has_num = true
            }
            dt = sql_dt_parse_text(ts)
        }
        var mi = arg0 + 1
        while mi < start + n {
            ev_eval(mut ctx, ctx.ep.list[mi])
            if ctx.out_tag == SQLITE_NULL { return }
            let ms = ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
            if !sql_dt_apply_mod(mut dt, ms, raw_num, has_num) { ev_null(mut ctx); return }
            mi += 1
        }
    }
    if !dt.valid { ev_null(mut ctx); return }
    if code == SF_JULIANDAY {
        ctx.out_tag = SQLITE_REAL
        ctx.out_val = math.f64_to_bits(2440587.5 + (dt.ms as f64) / 86400000.0)
        ctx.out_src = 0
        return
    }
    if code == SF_UNIXEPOCH {
        if dt.subsec {
            ctx.out_tag = SQLITE_REAL
            ctx.out_val = math.f64_to_bits((dt.ms as f64) / 1000.0)
            ctx.out_src = 0
        } else {
            var sec = dt.ms / 1000
            if dt.ms < 0 && dt.ms % 1000 != 0 { sec -= 1 }
            ev_int(mut ctx, sec)
        }
        return
    }
    if code == SF_DATE { ev_put_tmp_str(mut ctx, sql_dt_strftime("%Y-%m-%d", dt.ms)); return }
    if code == SF_TIME {
        ev_put_tmp_str(mut ctx, sql_dt_strftime(if dt.subsec { "%H:%M:%f" } else { "%H:%M:%S" }, dt.ms))
        return
    }
    if code == SF_DATETIME {
        ev_put_tmp_str(mut ctx, sql_dt_strftime(if dt.subsec { "%Y-%m-%d %H:%M:%f" } else { "%Y-%m-%d %H:%M:%S" }, dt.ms))
        return
    }
    ev_put_tmp_str(mut ctx, sql_dt_strftime(fmt, dt.ms))
}

fn sql_json_skip_ws(s: str, mut pos: i64) {
    let n = str.len(s)
    while pos < n {
        let c = str.byte_at(s, pos)
        if c == 32 || c == 9 || c == 10 || c == 13 { pos += 1 } else { break }
    }
}

fn sql_json_skip_val(s: str, pos: i64) -> i64 {
    let n = str.len(s)
    var p = pos
    sql_json_skip_ws(s, mut p)
    if p >= n { return -1 }
    let c = str.byte_at(s, p)
    if c == 34 { // string
        p += 1
        while p < n {
            let ch = str.byte_at(s, p)
            if ch == 92 { p += 2 }
            else if ch == 34 { return p + 1 }
            else { p += 1 }
        }
        return -1
    }
    if c == 123 || c == 91 { // { or [
        let close = if c == 123 { 125 } else { 93 }
        var depth: i64 = 1
        p += 1
        while p < n && depth > 0 {
            let ch = str.byte_at(s, p)
            if ch == 34 {
                p += 1
                while p < n {
                    let sc = str.byte_at(s, p)
                    if sc == 92 { p += 2 }
                    else if sc == 34 { p += 1; break }
                    else { p += 1 }
                }
            } else if ch == c { depth += 1; p += 1 }
            else if ch == close { depth -= 1; p += 1 }
            else { p += 1 }
        }
        return if depth == 0 { p } else { -1 }
    }
    while p < n {
        let ch = str.byte_at(s, p)
        if ch == 44 || ch == 93 || ch == 125 || ch == 32 || ch == 9 || ch == 10 || ch == 13 { break }
        p += 1
    }
    p
}

fn sql_json_unescape_str(raw: str) -> str {
    let n = str.len(raw)
    if n < 2 || str.byte_at(raw, 0) != 34 || str.byte_at(raw, n - 1) != 34 { return sql_sdup(raw) }
    var sb = StringBuilder.with_capacity(n - 2)
    var i: i64 = 1
    while i < n - 1 {
        let c = str.byte_at(raw, i)
        if c == 92 && i + 1 < n - 1 {
            let e = str.byte_at(raw, i + 1)
            if e == 34 { sb.push_byte(34); i += 2 }
            else if e == 92 { sb.push_byte(92); i += 2 }
            else if e == 47 { sb.push_byte(47); i += 2 }
            else if e == 98 { sb.push_byte(8); i += 2 }
            else if e == 102 { sb.push_byte(12); i += 2 }
            else if e == 110 { sb.push_byte(10); i += 2 }
            else if e == 114 { sb.push_byte(13); i += 2 }
            else if e == 116 { sb.push_byte(9); i += 2 }
            else if e == 117 && i + 5 < n - 1 {
                let hx = str.slice(raw, i + 2, i + 6)
                var cp: i64 = 0
                for k in 0..4 {
                    let hc = str.byte_at(hx, k)
                    let d = if hc >= 48 && hc <= 57 { hc - 48 } else if hc >= 65 && hc <= 70 { hc - 55 } else if hc >= 97 && hc <= 102 { hc - 87 } else { 0 }
                    cp = (cp << 4) | d
                }
                var tmp = Bytes.with_capacity(4)
                sql_push_cp(mut tmp, cp)
                sb.push_str(tmp.to_str())
                i += 6
            } else { sb.push_byte(e); i += 2 }
        } else {
            sb.push_byte(c)
            i += 1
        }
    }
    sb.finish()
}

// Locate a JSON sub-value by SQLite JSON path (e.g. "$", "$.a.b[0]", "a", "[1]").
// Returns empty string if not found; otherwise returns the exact trimmed JSON slice.
fn sql_json_find_path(js: str, path_raw: str) -> str {
    var cur = str.trim(js)
    if str.len(cur) == 0 { return "" }
    var path = path_raw
    if path == "$" { return cur }
    if str.starts_with(path, "$") { path = str.slice(path, 1, str.len(path)) }
    else if !str.starts_with(path, "[") && !str.starts_with(path, ".") { path = "." + path }
    let pn = str.len(path)
    var pi: i64 = 0
    while pi < pn {
        let pc = str.byte_at(path, pi)
        if pc == 46 { // .key
            pi += 1
            var key = ""
            if pi < pn && str.byte_at(path, pi) == 34 {
                let kend = sql_json_skip_val(path, pi)
                if kend < 0 { return "" }
                key = sql_json_unescape_str(str.slice(path, pi, kend))
                pi = kend
            } else {
                let ks = pi
                while pi < pn && str.byte_at(path, pi) != 46 && str.byte_at(path, pi) != 91 { pi += 1 }
                key = str.slice(path, ks, pi)
            }
            if str.len(cur) == 0 || str.byte_at(cur, 0) != 123 { return "" }
            var p: i64 = 1
            let cn = str.len(cur)
            var found = ""
            while p < cn {
                sql_json_skip_ws(cur, mut p)
                if p >= cn || str.byte_at(cur, p) == 125 { break }
                let ke = sql_json_skip_val(cur, p)
                if ke < 0 { return "" }
                let kstr = sql_json_unescape_str(str.slice(cur, p, ke))
                p = ke
                sql_json_skip_ws(cur, mut p)
                if p >= cn || str.byte_at(cur, p) != 58 { return "" }
                p += 1
                sql_json_skip_ws(cur, mut p)
                let vs = p
                let ve = sql_json_skip_val(cur, p)
                if ve < 0 { return "" }
                if kstr == key { found = str.trim(str.slice(cur, vs, ve)); break }
                p = ve
                sql_json_skip_ws(cur, mut p)
                if p < cn && str.byte_at(cur, p) == 44 { p += 1 }
            }
            if str.len(found) == 0 { return "" }
            cur = found
        } else if pc == 91 { // [idx]
            pi += 1
            let is_s = pi
            while pi < pn && str.byte_at(path, pi) != 93 { pi += 1 }
            if pi >= pn { return "" }
            let idx_s = str.slice(path, is_s, pi)
            pi += 1
            if str.len(cur) == 0 || str.byte_at(cur, 0) != 91 { return "" }
            let target = str.parse_i64_or(idx_s, -999999999)
            if target == -999999999 { return "" }
            // Collect element spans to support both non-negative and negative (from end) indices
            var p: i64 = 1
            let cn = str.len(cur)
            var starts = Vec.new()
            var ends = Vec.new()
            while p < cn {
                sql_json_skip_ws(cur, mut p)
                if p >= cn || str.byte_at(cur, p) == 93 { break }
                let vs = p
                let ve = sql_json_skip_val(cur, p)
                if ve < 0 { return "" }
                starts.push(vs); ends.push(ve)
                p = ve
                sql_json_skip_ws(cur, mut p)
                if p < cn && str.byte_at(cur, p) == 44 { p += 1 }
            }
            var ti = target
            if ti < 0 { ti = starts.len() + ti }
            if ti < 0 || ti >= starts.len() { return "" }
            cur = str.trim(str.slice(cur, starts[ti], ends[ti]))
        } else { return "" }
    }
    cur
}

fn sql_json_typeof(val: str) -> str {
    let s = str.trim(val)
    if str.len(s) == 0 { return "" }
    let c = str.byte_at(s, 0)
    if c == 34 { return "text" }
    if c == 91 { return "array" }
    if c == 123 { return "object" }
    if s == "null" { return "null" }
    if s == "true" { return "true" }
    if s == "false" { return "false" }
    if str.contains(s, ".") || str.contains(s, "e") || str.contains(s, "E") { return "real" }
    "integer"
}

fn sql_json_push_sql_val(mut sb: StringBuilder, ctx: EvalCtx, t: i64, v: i64, s: i64) {
    if t == SQLITE_NULL { sb.push_str("null") }
    else if t == SQLITE_INT { sb.push_i64(v) }
    else if t == SQLITE_REAL {
        let f = math.f64_from_bits(v)
        if !math.is_finite(f) { sb.push_str("null") } else { json.write_f64(mut sb, f) }
    } else {
        let jb = Bytes.from_str(ev_to_str(ctx, t, v, s))
        json_push_escaped(mut sb, jb, 0, jb.len())
    }
}

fn ev_json_decode_sql(mut ctx: EvalCtx, val: str) {
    let s = str.trim(val)
    if str.len(s) == 0 || s == "null" { ev_null(mut ctx); return }
    let c = str.byte_at(s, 0)
    if c == 34 { ev_put_tmp_str(mut ctx, sql_json_unescape_str(s)); return }
    if s == "true" { ev_int(mut ctx, 1); return }
    if s == "false" { ev_int(mut ctx, 0); return }
    if c == 91 || c == 123 { ev_put_tmp_str(mut ctx, s); return }
    if !str.contains(s, ".") && !str.contains(s, "e") && !str.contains(s, "E") {
        let iv = str.parse_i64_or(s, -9223372036854775807)
        if iv != -9223372036854775807 || s == "-9223372036854775807" { ev_int(mut ctx, iv); return }
    }
    ctx.out_tag = SQLITE_REAL
    ctx.out_val = math.f64_to_bits(str.parse_f64_or(s, 0.0))
    ctx.out_src = 0
}

fn ev_json_arrow(mut ctx: EvalCtx, js: str, rt: i64, rv: i64, rs: i64, unwrap: bool) {
    if !json.validate(js) { ev_failure(mut ctx, "malformed JSON"); return }
    var path = ""
    if rt == SQLITE_INT { path = "$[" + str.from_i64(rv) + "]" }
    else { path = ev_to_str(ctx, rt, rv, rs) }
    let found = sql_json_find_path(js, path)
    if str.len(found) == 0 { ev_null(mut ctx); return }
    if unwrap { ev_json_decode_sql(mut ctx, found) }
    else { ev_put_tmp_str(mut ctx, json.minify(found)) }
}

fn ev_call(mut ctx: EvalCtx, e: i64) {
    let code = ctx.ep.d[e]
    let start = ctx.ep.a[e]
    let n = ctx.ep.b[e]
    if code == SF_EXISTS {
        let sq = ctx.ep.list[start]
        let rows = ev_subquery(mut ctx, sq, QUERY_EXISTS)
        ev_int(mut ctx, if rows.nrows > 0 { 1 } else { 0 })
        return
    }
    if code == SF_CHANGES { ev_int(mut ctx, ctx.db.last_changes); return }
    if code == SF_TOTAL_CHANGES { ev_int(mut ctx, ctx.db.total_changes); return }
    if code == SF_LAST_INSERT_ROWID { ev_int(mut ctx, ctx.db.last_rowid); return }
    if code == SF_CURRENT {
        let iso = time.format_iso8601(time.unix_sec())
        let name = ctx.ep.s.get(e)
        if name == "current_date" { ev_put_tmp_str(mut ctx, str.slice(iso, 0, 10)) }
        else if name == "current_time" { ev_put_tmp_str(mut ctx, str.slice(iso, 11, 19)) }
        else { ev_put_tmp_str(mut ctx, str.slice(iso, 0, 10) + " " + str.slice(iso, 11, 19)) }
        return
    }
    if code == SF_RANDOM {
        let x = crypto.random_bytes(8).read_u64_le(0)
        ev_int(mut ctx, if x == (1 << 63) { 0 } else { x })
        return
    }
    if code == SF_CHAR {
        var text = Bytes.with_capacity(n * 2)
        for i in 0..n {
            ev_eval(mut ctx, ctx.ep.list[start + i])
            sql_push_cp(mut text, ev_to_i64(ctx, ctx.out_tag, ctx.out_val, ctx.out_src))
        }
        ev_text_bytes(mut ctx, text)
        return
    }
    if code == SF_CONCAT || code == SF_CONCAT_WS { ev_concat(mut ctx, start, n, code == SF_CONCAT_WS); return }
    if code == SF_COALESCE || code == SF_IFNULL {
        for i in 0..n {
            ev_eval(mut ctx, ctx.ep.list[start + i])
            if ctx.out_tag != SQLITE_NULL || ctx.db.last_code != SQLITE_OK { return }
        }
        return
    }
    if code == SF_IIF {
        var i = 0
        while i + 1 < n {
            ev_eval(mut ctx, ctx.ep.list[start + i])
            if ev_is_truthy(ctx, ctx.out_tag, ctx.out_val, ctx.out_src) {
                ev_eval(mut ctx, ctx.ep.list[start + i + 1])
                return
            }
            i += 2
        }
        if i < n { ev_eval(mut ctx, ctx.ep.list[start + i]) }
        else { ev_null(mut ctx) }
        return
    }
    if code == SF_SUBSTR { ev_substr(mut ctx, start, n); return }
    if code == SF_INSTR { ev_instr(mut ctx, start); return }
    if code == SF_FORMAT && n == 0 { ev_null(mut ctx); return }
    if code >= SF_DATE && code <= SF_STRFTIME { ev_datetime_fn(mut ctx, code, start, n); return }
    if code == SF_JSON_ARRAY {
        var sb = StringBuilder.with_capacity(32)
        sb.push_byte(91)
        for i in 0..n {
            if i > 0 { sb.push_byte(44) }
            ev_eval(mut ctx, ctx.ep.list[start + i])
            if ctx.db.last_code != SQLITE_OK { return }
            sql_json_push_sql_val(mut sb, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
        }
        sb.push_byte(93)
        ev_put_tmp_str(mut ctx, sb.finish())
        return
    }
    if code == SF_JSON_OBJECT {
        if (n & 1) != 0 { ev_failure(mut ctx, "json_object() requires an even number of arguments"); return }
        var sb = StringBuilder.with_capacity(32)
        sb.push_byte(123)
        var i: i64 = 0
        while i < n {
            if i > 0 { sb.push_byte(44) }
            ev_eval(mut ctx, ctx.ep.list[start + i])
            if ctx.db.last_code != SQLITE_OK { return }
            if ctx.out_tag == SQLITE_NULL { ev_failure(mut ctx, "json_object() labels must be TEXT"); return }
            let kb = Bytes.from_str(ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src))
            json_push_escaped(mut sb, kb, 0, kb.len())
            sb.push_byte(58)
            ev_eval(mut ctx, ctx.ep.list[start + i + 1])
            if ctx.db.last_code != SQLITE_OK { return }
            sql_json_push_sql_val(mut sb, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
            i += 2
        }
        sb.push_byte(125)
        ev_put_tmp_str(mut ctx, sb.finish())
        return
    }
    if code == SF_JSON_QUOTE {
        ev_eval(mut ctx, ctx.ep.list[start])
        if ctx.db.last_code != SQLITE_OK { return }
        var sb = StringBuilder.with_capacity(32)
        sql_json_push_sql_val(mut sb, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
        ev_put_tmp_str(mut ctx, sb.finish())
        return
    }
    if code <= AGG_GROUP_CONCAT {
        if ctx.group == 0 || !ctx.group.active {
            ev_failure(mut ctx, "misuse of aggregate function " + ctx.ep.s.get(e))
            return
        }
        ctx.group.active = false
        ev_aggregate(mut ctx, e, code)
        ev_group_row(mut ctx, ctx.group.first)
        ctx.group.active = true
        return
    }

    ev_eval(mut ctx, ctx.ep.list[start])
    let t = ctx.out_tag
    let v = ctx.out_val
    let s = ctx.out_src
    if code == SF_LIKELY || code == SF_LIKELIHOOD { return }
    if code == SF_TYPEOF {
        let name = if t == SQLITE_INT { "integer" } else if t == SQLITE_REAL { "real" }
            else if t == SQLITE_BLOB { "blob" } else if t == SQLITE_TEXT { "text" } else { "null" }
        ev_put_tmp_str(mut ctx, name)
        return
    }
    if code == SF_LENGTH || code == SF_OCTET_LENGTH { ev_length(mut ctx, code == SF_OCTET_LENGTH); return }
    if code == SF_ZEROBLOB || code == SF_RANDOMBLOB {
        let len = ev_to_i64(ctx, t, v, s)
        if len > SQLITE_MAX_LENGTH { ev_too_big(mut ctx); return }
        if code == SF_ZEROBLOB { ev_put_tmp_bytes(mut ctx, Bytes.zeroed(math.max(len, 0))) }
        else { ev_put_tmp_bytes(mut ctx, crypto.random_bytes(math.max(len, 1))) }
        return
    }
    if code == SF_HEX || code == SF_QUOTE || code == SF_UNISTR_QUOTE {
        if code == SF_HEX || t == SQLITE_BLOB {
            if (t == SQLITE_TEXT || t == SQLITE_BLOB) && ev_value_len(ctx, s, v) > (SQLITE_MAX_LENGTH - 3) / 2 {
                ev_too_big(mut ctx); return
            }
            let hex = str.to_upper(enc.hex_encode_bytes(ev_buffer(ctx)))
            if code == SF_HEX { ev_put_tmp_str(mut ctx, hex) }
            else { ev_put_tmp_str(mut ctx, "X'" + hex + "'") }
        } else if t == SQLITE_NULL { ev_put_tmp_str(mut ctx, "NULL") }
        else if t == SQLITE_TEXT { ev_put_tmp_str(mut ctx, sql_quote_string(ev_to_str(ctx, t, v, s), code == SF_UNISTR_QUOTE)) }
        else { ev_put_tmp_str(mut ctx, ev_to_str(ctx, t, v, s)) }
        return
    }
    if code == SF_SOUNDEX { ev_put_tmp_str(mut ctx, sql_soundex(ev_to_str(ctx, t, v, s))); return }
    if t == SQLITE_NULL { return }
    if code == SF_NULLIF {
        ev_eval(mut ctx, ctx.ep.list[start + 1])
        let coll = sql_resolve_coll(ev_expr_coll(ctx, ctx.ep.list[start]), ev_expr_coll(ctx, ctx.ep.list[start + 1]))
        if ev_cmp_vals_coll(ctx, t, v, s, ctx.out_tag, ctx.out_val, ctx.out_src, coll) == 0 { ev_null(mut ctx) }
        else { ctx.out_tag = t; ctx.out_val = v; ctx.out_src = s }
        return
    }
    if code == SF_MIN || code == SF_MAX {
        var coll = COLL_NONE
        for i in 0..n {
            let ac = ev_expr_coll(ctx, ctx.ep.list[start + i])
            if (ac & COLL_EXPLICIT) != 0 { coll = ac & 3; break }
            if coll == COLL_NONE && (ac & 3) != 0 { coll = ac & 3 }
        }
        if coll == COLL_NONE { coll = COLL_BINARY }
        var bt = t
        var bv = v
        var bs = s
        for i in 1..n {
            ev_eval(mut ctx, ctx.ep.list[start + i])
            if ctx.out_tag == SQLITE_NULL { return }
            let c = ev_cmp_vals_coll(ctx, ctx.out_tag, ctx.out_val, ctx.out_src, bt, bv, bs, coll)
            if (code == SF_MAX && c > 0) || (code == SF_MIN && c <= 0) {
                bt = ctx.out_tag; bv = ctx.out_val; bs = ctx.out_src
            }
        }
        ctx.out_tag = bt; ctx.out_val = bv; ctx.out_src = bs
        return
    }
    if code == SF_ABS {
        if t == SQLITE_INT {
            if v == (1 << 63) { ev_failure(mut ctx, "integer overflow"); return }
            ev_int(mut ctx, math.abs(v))
        } else {
            ctx.out_val = math.f64_to_bits(math.fabs(ev_to_f64(ctx, t, v, s)))
            ctx.out_tag = SQLITE_REAL; ctx.out_src = 0
        }
        return
    }
    if code == SF_SIGN {
        if t == SQLITE_BLOB || (t == SQLITE_TEXT && !sql_signed_numeric(ev_to_str(ctx, t, v, s))) { ev_null(mut ctx); return }
        let x = ev_to_f64(ctx, t, v, s)
        ev_int(mut ctx, if x < 0.0 { -1 } else if x > 0.0 { 1 } else { 0 })
        return
    }
    if code == SF_ROUND {
        let x = ev_to_f64(ctx, t, v, s)
        var digits = 0
        if n == 2 {
            ev_eval(mut ctx, ctx.ep.list[start + 1])
            if ctx.out_tag == SQLITE_NULL { return }
            digits = math.clamp(ev_to_i64(ctx, ctx.out_tag, ctx.out_val, ctx.out_src), 0, 30)
        }
        var result = x
        if math.fabs(x) < 4503599627370496.0 {
            if digits == 0 { result = math.round(x) }
            else if digits <= 15 {
                let rounded = str.parse_f64_or(sql_fixed(math.fabs(x), digits), math.fabs(x))
                result = math.copysign(rounded, x)
            }
        }
        ctx.out_tag = SQLITE_REAL; ctx.out_val = math.f64_to_bits(result); ctx.out_src = 0
        return
    }
    if code == SF_UPPER || code == SF_LOWER {
        var buf = ev_buffer(ctx)
        for i in 0..buf.len() {
            let c = buf[i]
            if code == SF_UPPER && c >= 97 && c <= 122 { buf[i] = c - 32 }
            if code == SF_LOWER && c >= 65 && c <= 90 { buf[i] = c + 32 }
        }
        ev_text_bytes(mut ctx, buf)
        return
    }
    if code == SF_TRIM || code == SF_LTRIM || code == SF_RTRIM { ev_trim(mut ctx, code, start, n); return }
    if code == SF_UNICODE {
        let data = ev_buffer(ctx)
        if data.len() == 0 || data[0] == 0 { ev_null(mut ctx) }
        else { ev_int(mut ctx, sql_codepoint(data, 0, data.len())) }
        return
    }
    if code == SF_UNHEX { ev_unhex(mut ctx, start, n); return }
    if code == SF_UNISTR { ev_unistr(mut ctx); return }
    if code == SF_FORMAT { ev_format(mut ctx, start, n); return }
    if code == SF_REPLACE { ev_replace(mut ctx, start); return }
    if code == SF_LIKE || code == SF_GLOB {
        let pattern = ev_to_str(ctx, t, v, s)
        ev_eval(mut ctx, ctx.ep.list[start + 1])
        if ctx.out_tag == SQLITE_NULL { return }
        let text = ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
        let escape = if n == 3 { ctx.ep.list[start + 2] } else { -1 }
        ev_match(mut ctx, text, pattern, code == SF_GLOB, escape, false)
        return
    }
    if code == SF_JSON_VALID {
        if t == SQLITE_BLOB { ev_int(mut ctx, 0); return }
        let js = ev_to_str(ctx, t, v, s)
        ev_int(mut ctx, if json.validate(js) { 1 } else { 0 })
        return
    }
    if code == SF_JSON {
        let js = ev_to_str(ctx, t, v, s)
        if !json.validate(js) { ev_failure(mut ctx, "malformed JSON"); return }
        ev_put_tmp_str(mut ctx, json.minify(js))
        return
    }
    if code == SF_JSON_TYPE {
        let js = ev_to_str(ctx, t, v, s)
        if !json.validate(js) { ev_failure(mut ctx, "malformed JSON"); return }
        var target = js
        if n == 2 {
            ev_eval(mut ctx, ctx.ep.list[start + 1])
            if ctx.out_tag == SQLITE_NULL { return }
            target = sql_json_find_path(js, ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src))
        }
        let jt = sql_json_typeof(target)
        if str.len(jt) == 0 { ev_null(mut ctx) } else { ev_put_tmp_str(mut ctx, jt) }
        return
    }
    if code == SF_JSON_ARRAY_LEN {
        let js = ev_to_str(ctx, t, v, s)
        if !json.validate(js) { ev_failure(mut ctx, "malformed JSON"); return }
        var target = str.trim(js)
        if n == 2 {
            ev_eval(mut ctx, ctx.ep.list[start + 1])
            if ctx.out_tag == SQLITE_NULL { return }
            target = sql_json_find_path(js, ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src))
        }
        if str.len(target) == 0 || str.byte_at(target, 0) != 91 { ev_null(mut ctx); return }
        var p: i64 = 1
        let tn = str.len(target)
        var cnt: i64 = 0
        while p < tn {
            sql_json_skip_ws(target, mut p)
            if p >= tn || str.byte_at(target, p) == 93 { break }
            let ve = sql_json_skip_val(target, p)
            if ve < 0 { ev_null(mut ctx); return }
            cnt += 1
            p = ve
            sql_json_skip_ws(target, mut p)
            if p < tn && str.byte_at(target, p) == 44 { p += 1 }
        }
        ev_int(mut ctx, cnt)
        return
    }
    if code == SF_JSON_EXTRACT {
        let js = ev_to_str(ctx, t, v, s)
        if !json.validate(js) { ev_failure(mut ctx, "malformed JSON"); return }
        if n == 2 {
            ev_eval(mut ctx, ctx.ep.list[start + 1])
            if ctx.out_tag == SQLITE_NULL { return }
            let found = sql_json_find_path(js, ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src))
            if str.len(found) == 0 { ev_null(mut ctx) } else { ev_json_decode_sql(mut ctx, found) }
            return
        }
        var sb = StringBuilder.with_capacity(32)
        sb.push_byte(91)
        for i in 1..n {
            if i > 1 { sb.push_byte(44) }
            ev_eval(mut ctx, ctx.ep.list[start + i])
            if ctx.out_tag == SQLITE_NULL { sb.push_str("null") }
            else {
                let found = sql_json_find_path(js, ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src))
                if str.len(found) == 0 { sb.push_str("null") } else { sb.push_str(json.minify(found)) }
            }
        }
        sb.push_byte(93)
        ev_put_tmp_str(mut ctx, sb.finish())
        return
    }
    ev_failure(mut ctx, "no such function: " + ctx.ep.s.get(e))
}

// Evaluates expression node `e` in `ctx`, writing result to `ctx.out_tag / out_val / out_src`
fn ev_eval(mut ctx: EvalCtx, e: i64) {
    if e < 0 { ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0; return }
    let k = ctx.ep.kind[e]

    if k == EX_WINDOW {
        if ctx.window == 0 { ev_failure(mut ctx, "misuse of window function"); return }
        ev_result_cell(mut ctx, ctx.window.values, ctx.window.row * ctx.window.values.ncols + ctx.ep.c[e])
        return
    }
    if k == EX_INT {
        ctx.out_tag = SQLITE_INT; ctx.out_val = ctx.ep.a[e]; ctx.out_src = 0; return
    }
    if k == EX_REAL {
        ctx.out_tag = SQLITE_REAL; ctx.out_val = ctx.ep.a[e]; ctx.out_src = 0; return
    }
    if k == EX_NULL {
        ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0; return
    }
    if k == EX_STR {
        ev_put_tmp_str(mut ctx, ctx.ep.s.get(e)); return
    }
    if k == EX_BLOB {
        ev_put_tmp_bytes(mut ctx, enc.hex_decode(ctx.ep.s.get(e))); return
    }
    if k == EX_PARAM {
        let idx = ctx.ep.a[e] - 1
        if idx >= 0 && idx < ctx.params.tags.len() {
            ctx.out_tag = ctx.params.tags[idx]
            ctx.out_val = ctx.params.vals[idx]
            ctx.out_src = 1
        } else {
            ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0
        }
        return
    }
    if k == EX_TRIGGER_COL { ev_trigger_value(mut ctx, e); return }
    if k == EX_RAISE {
        var message = ""
        if ctx.ep.b[e] >= 0 {
            ev_eval(mut ctx, ctx.ep.b[e])
            if ctx.db.last_code != SQLITE_OK { return }
            message = ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
        }
        ctx.db.trigger_raise = ctx.ep.a[e]
        db_set_err(mut ctx.db, SQLITE_CONSTRAINT, message)
        ev_null(mut ctx)
        return
    }
    if k == EX_CHECK_COL {
        let col = ctx.ep.a[e]
        ctx.out_tag = ctx.check_row.tags[col]
        ctx.out_val = ctx.check_row.vals[col]
        ctx.out_src = 0
        return
    }
    if k == EX_COL {
        if ctx.columns.len() > 0 {
            let bound = ctx.columns[e]
            let frame = ev_column_frame(ctx, bound)
            let loc = ev_join_origin(frame, bound, frame.ntables, true)
            let ci = ev_column_ordinal(loc)
            if (loc & SQL_EXCLUDED) != 0 { ev_read_excluded(mut ctx, frame, ci) }
            else { ev_read_frame_cell(mut ctx, frame, ev_column_slot(loc), ci) }
            return
        }
        let col_low = ctx.ep.s.get(e)
        let tbl_low = ctx.ep.s2.get(e)
        // UPSERT excluded.col
        if ctx.has_excl && str.eq(tbl_low, "excluded") && ctx.ntables > 0 {
            let ci = db_find_col(ctx.db, ctx.tids[0], col_low)
            if ci >= 0 && ci < ctx.excl_tags.len() { ev_read_excluded(mut ctx, ctx, ci); return }
            if col_low == "rowid" || col_low == "_rowid_" || col_low == "oid" {
                ev_read_excluded(mut ctx, ctx, ctx.db.tbl_pk_col[ctx.tids[0]])
                return
            }
        }
        var ti: i64 = 0
        while ti < ctx.ntables {
            if ev_matches_table(ctx, ti, tbl_low) {
                let tid = ctx.tids[ti]
                if tid >= 0 && (col_low == "rowid" || col_low == "_rowid_" || col_low == "oid") {
                    let bid = ctx.row_bids[ti]
                    if bid < 0 { ev_null(mut ctx); return }
                    ev_int(mut ctx, ctx.db.row_ids[ctx.db.blk_row_base[bid] + ctx.row_slots[ti]])
                    return
                }
                let ci = ev_column_index(ctx, tid, col_low)
                if ci >= 0 { ev_read_cell(mut ctx, ti, ci); return }
            }
            ti += 1
        }
        ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0
        return
    }
    if k == EX_UNARY {
        let op = ctx.ep.a[e]
        ev_eval(mut ctx, ctx.ep.b[e])
        if op == 2 { // NOT
            if ctx.out_tag == SQLITE_NULL { return }
            let b = ev_is_truthy(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
            ctx.out_tag = SQLITE_INT; ctx.out_val = if b { 0 } else { 1 }; ctx.out_src = 0
            return
        }
        if ctx.out_tag == SQLITE_NULL { return }
        if op == 1 { // NEG
            if ctx.out_tag == SQLITE_INT { ctx.out_val = 0 - ctx.out_val; return }
            let f = 0.0 - ev_to_f64(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
            ctx.out_tag = SQLITE_REAL; ctx.out_val = math.f64_to_bits(f); ctx.out_src = 0
            return
        }
        if op == 3 { // ~
            let iv = ev_to_i64(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
            ctx.out_tag = SQLITE_INT; ctx.out_val = ~iv; ctx.out_src = 0
            return
        }
        return
    }
    if k == EX_ISNULL {
        ev_eval(mut ctx, ctx.ep.b[e])
        let isn = ctx.out_tag == SQLITE_NULL
        let neg = ctx.ep.a[e] != 0
        ctx.out_tag = SQLITE_INT
        ctx.out_val = if (if neg { !isn } else { isn }) { 1 } else { 0 }
        ctx.out_src = 0
        return
    }
    if k == EX_BIN {
        let op = ctx.ep.a[e]
        // Short-circuit AND / OR with 3-valued SQL NULL logic
        if op == BOP_AND {
            ev_eval(mut ctx, ctx.ep.b[e])
            let lt = ctx.out_tag; let lv = ctx.out_val; let ls = ctx.out_src
            if lt != SQLITE_NULL && !ev_is_truthy(ctx, lt, lv, ls) {
                ctx.out_tag = SQLITE_INT; ctx.out_val = 0; ctx.out_src = 0; return
            }
            ev_eval(mut ctx, ctx.ep.c[e])
            let rt = ctx.out_tag; let rv = ctx.out_val; let rs = ctx.out_src
            if rt != SQLITE_NULL && !ev_is_truthy(ctx, rt, rv, rs) {
                ctx.out_tag = SQLITE_INT; ctx.out_val = 0; ctx.out_src = 0; return
            }
            if lt == SQLITE_NULL || rt == SQLITE_NULL {
                ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0; return
            }
            ctx.out_tag = SQLITE_INT; ctx.out_val = 1; ctx.out_src = 0; return
        }
        if op == BOP_OR {
            ev_eval(mut ctx, ctx.ep.b[e])
            let lt = ctx.out_tag; let lv = ctx.out_val; let ls = ctx.out_src
            if lt != SQLITE_NULL && ev_is_truthy(ctx, lt, lv, ls) {
                ctx.out_tag = SQLITE_INT; ctx.out_val = 1; ctx.out_src = 0; return
            }
            ev_eval(mut ctx, ctx.ep.c[e])
            let rt = ctx.out_tag; let rv = ctx.out_val; let rs = ctx.out_src
            if rt != SQLITE_NULL && ev_is_truthy(ctx, rt, rv, rs) {
                ctx.out_tag = SQLITE_INT; ctx.out_val = 1; ctx.out_src = 0; return
            }
            if lt == SQLITE_NULL || rt == SQLITE_NULL {
                ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0; return
            }
            ctx.out_tag = SQLITE_INT; ctx.out_val = 0; ctx.out_src = 0; return
        }

        ev_eval(mut ctx, ctx.ep.b[e])
        let lt = ctx.out_tag; let lv = ctx.out_val; let ls = ctx.out_src
        ev_eval(mut ctx, ctx.ep.c[e])
        let rt = ctx.out_tag; let rv = ctx.out_val; let rs = ctx.out_src

        if op == BOP_IS || op == BOP_ISNOT {
            let eq = ev_expr_cmp(mut ctx, ctx.ep.b[e], ctx.ep.c[e], lt, lv, ls, rt, rv, rs) == 0
            ctx.out_tag = SQLITE_INT
            ctx.out_val = if (if op == BOP_IS { eq } else { !eq }) { 1 } else { 0 }
            ctx.out_src = 0
            return
        }
        if lt == SQLITE_NULL || rt == SQLITE_NULL {
            ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0; return
        }
        if op == BOP_ARROW || op == BOP_ARROW2 {
            ev_json_arrow(mut ctx, ev_to_str(ctx, lt, lv, ls), rt, rv, rs, op == BOP_ARROW2)
            return
        }
        if op == BOP_CONCAT {
            if (lt == SQLITE_TEXT || lt == SQLITE_BLOB) && (rt == SQLITE_TEXT || rt == SQLITE_BLOB) &&
               ev_value_len(ctx, ls, lv) + ev_value_len(ctx, rs, rv) > SQLITE_MAX_LENGTH {
                ev_too_big(mut ctx); return
            }
            var bytes = if lt == SQLITE_TEXT || lt == SQLITE_BLOB { ev_read_bytes(ctx, ls, lv) }
                else { Bytes.from_str(ev_to_str(ctx, lt, lv, ls)) }
            if rt == SQLITE_TEXT || rt == SQLITE_BLOB {
                let data = if rs == 1 { ctx.params.slab } else if rs == 2 { ctx.tmp_slab }
                    else if slab_ref_is_big(rv) { ctx.db.big_blobs } else { ctx.db.blob_arena }
                let off = if rs == 0 { db_slab_off(ctx.db, rv) } else { slab_ref_off(rv) }
                bytes.push_bytes_slice(data, off, ev_value_len(ctx, rs, rv))
            } else { bytes.push_str(ev_to_str(ctx, rt, rv, rs)) }
            ev_text_bytes(mut ctx, bytes)
            return
        }
        if op >= BOP_EQ && op <= BOP_GE {
            let c = ev_expr_cmp(mut ctx, ctx.ep.b[e], ctx.ep.c[e], lt, lv, ls, rt, rv, rs)
            var ok = false
            if op == BOP_EQ { ok = c == 0 }
            else if op == BOP_NE { ok = c != 0 }
            else if op == BOP_LT { ok = c < 0 }
            else if op == BOP_LE { ok = c <= 0 }
            else if op == BOP_GT { ok = c > 0 }
            else if op == BOP_GE { ok = c >= 0 }
            ctx.out_tag = SQLITE_INT; ctx.out_val = if ok { 1 } else { 0 }; ctx.out_src = 0
            return
        }
        if op >= BOP_BITAND && op <= BOP_SHR {
            let a = ev_to_i64(ctx, lt, lv, ls)
            let b = ev_to_i64(ctx, rt, rv, rs)
            var r: i64 = 0
            if op == BOP_BITAND { r = a & b }
            else if op == BOP_BITOR { r = a | b }
            else if op == BOP_SHL { r = a << (b & 63) }
            else if op == BOP_SHR { r = a >> (b & 63) }
            ctx.out_tag = SQLITE_INT; ctx.out_val = r; ctx.out_src = 0
            return
        }
        // Arithmetic (+, -, *, /, %)
        if lt == SQLITE_INT && rt == SQLITE_INT {
            if op == BOP_ADD { ctx.out_tag = SQLITE_INT; ctx.out_val = lv + rv; ctx.out_src = 0; return }
            if op == BOP_SUB { ctx.out_tag = SQLITE_INT; ctx.out_val = lv - rv; ctx.out_src = 0; return }
            if op == BOP_MUL { ctx.out_tag = SQLITE_INT; ctx.out_val = lv * rv; ctx.out_src = 0; return }
            if op == BOP_DIV {
                if rv == 0 { ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0; return }
                ctx.out_tag = SQLITE_INT; ctx.out_val = lv / rv; ctx.out_src = 0; return
            }
            if op == BOP_MOD {
                if rv == 0 { ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0; return }
                ctx.out_tag = SQLITE_INT; ctx.out_val = lv % rv; ctx.out_src = 0; return
            }
        }
        let fa = ev_to_f64(ctx, lt, lv, ls)
        let fb = ev_to_f64(ctx, rt, rv, rs)
        var fr: f64 = 0.0
        if op == BOP_ADD { fr = fa + fb }
        else if op == BOP_SUB { fr = fa - fb }
        else if op == BOP_MUL { fr = fa * fb }
        else if op == BOP_DIV {
            if fb == 0.0 { ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0; return }
            fr = fa / fb
        } else if op == BOP_MOD {
            let ib = fb as i64
            if ib == 0 { ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0; return }
            ctx.out_tag = SQLITE_INT; ctx.out_val = (fa as i64) % ib; ctx.out_src = 0; return
        }
        ctx.out_tag = SQLITE_REAL; ctx.out_val = math.f64_to_bits(fr); ctx.out_src = 0
        return
    }
    if k == EX_BETWEEN {
        ev_eval(mut ctx, ctx.ep.b[e])
        let vt = ctx.out_tag; let vv = ctx.out_val; let vs = ctx.out_src
        ev_eval(mut ctx, ctx.ep.c[e])
        let lot = ctx.out_tag; let lov = ctx.out_val; let los = ctx.out_src
        ev_eval(mut ctx, ctx.ep.d[e])
        let hit = ctx.out_tag; let hiv = ctx.out_val; let his = ctx.out_src
        // BETWEEN is the three-valued AND of its two comparisons. A
        // definite failure dominates an unknown bound. SQLite uses only the
        // LHS expression's collation for both comparisons.
        if vt == SQLITE_NULL { ev_null(mut ctx); return }
        let bc = ev_expr_coll(ctx, ctx.ep.b[e]) & 3
        let coll = if bc > 0 { bc } else { COLL_BINARY }
        let la = ev_affinity(ctx, ctx.ep.b[e])
        let ok = (lot == SQLITE_NULL || ev_affinity_cmp_coll(mut ctx, la, ev_affinity(ctx, ctx.ep.c[e]), vt, vv, vs, lot, lov, los, coll) >= 0) &&
                 (hit == SQLITE_NULL || ev_affinity_cmp_coll(mut ctx, la, ev_affinity(ctx, ctx.ep.d[e]), vt, vv, vs, hit, hiv, his, coll) <= 0)
        if ok && (lot == SQLITE_NULL || hit == SQLITE_NULL) { ev_null(mut ctx); return }
        let neg = ctx.ep.a[e] != 0
        ctx.out_tag = SQLITE_INT
        ctx.out_val = if (if neg { !ok } else { ok }) { 1 } else { 0 }
        ctx.out_src = 0
        return
    }
    if k == EX_LIKE {
        ev_eval(mut ctx, ctx.ep.b[e])
        let lt = ctx.out_tag; let lv = ctx.out_val; let ls = ctx.out_src
        ev_eval(mut ctx, ctx.ep.c[e])
        let rt = ctx.out_tag; let rv = ctx.out_val; let rs = ctx.out_src
        if lt == SQLITE_NULL || rt == SQLITE_NULL {
            ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0; return
        }
        let ts = ev_to_str(ctx, lt, lv, ls)
        let ps = ev_to_str(ctx, rt, rv, rs)
        let mode = ctx.ep.d[e]
        ev_match(mut ctx, ts, ps, mode == 1, mode - 2, ctx.ep.a[e] != 0)
        return
    }
    if k == EX_IN {
        if ctx.ep.d[e] == 0 { ev_int(mut ctx, ctx.ep.a[e]); return }
        ev_eval(mut ctx, ctx.ep.b[e])
        let lt = ctx.out_tag; let lv = ctx.out_val; let ls = ctx.out_src
        if lt == SQLITE_NULL && ctx.ep.d[e] >= 0 { ev_null(mut ctx); return }
        let neg = ctx.ep.a[e] != 0
        var found = false
        var saw_null = false
        if ctx.ep.d[e] < 0 {
            // IN (SELECT ...)
            let sq_node = ctx.ep.c[e]
            let sub_rows = ev_subquery(mut ctx, sq_node, QUERY_IN)
            if ctx.db.last_code != SQLITE_OK { ev_null(mut ctx); return }
            if sub_rows.ncols != 1 { ev_failure(mut ctx, "IN subquery must return one column"); return }
            if sub_rows.nrows == 0 { ev_int(mut ctx, ctx.ep.a[e]); return }
            if lt == SQLITE_NULL { ev_null(mut ctx); return }
            let sub_coll = if sub_rows.projection != 0 && sub_rows.projection.collation != 0 && sub_rows.projection.collation.len() > 0 { sub_rows.projection.collation[0] } else { COLL_NONE }
            let coll = sql_resolve_coll(ev_expr_coll(ctx, ctx.ep.b[e]), sub_coll)
            let la = ev_affinity(ctx, ctx.ep.b[e])
            let ra = ev_affinity(ctx, sq_node)
            let mark = ctx.tmp_slab.len()
            for r in 0..sub_rows.nrows {
                if sub_rows.tags[r] == SQLITE_NULL { saw_null = true; continue }
                ev_result_cell(mut ctx, sub_rows, r)
                found = ev_affinity_cmp_coll(mut ctx, la, ra, lt, lv, ls, ctx.out_tag, ctx.out_val, ctx.out_src, coll) == 0
                ctx.tmp_slab.truncate(mark)
                if found { break }
            }
        } else {
            let lstart = ctx.ep.c[e]
            let llen = ctx.ep.d[e]
            var i: i64 = 0
            while i < llen {
                ev_eval(mut ctx, ctx.ep.list[lstart + i])
                if ctx.out_tag == SQLITE_NULL { saw_null = true }
                else if ev_expr_cmp(mut ctx, ctx.ep.b[e], -1, lt, lv, ls, ctx.out_tag, ctx.out_val, ctx.out_src) == 0 {
                    found = true; break
                }
                i += 1
            }
        }
        if !found && saw_null { ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0; return }
        ctx.out_tag = SQLITE_INT
        ctx.out_val = if (if neg { !found } else { found }) { 1 } else { 0 }
        ctx.out_src = 0
        return
    }
    if k == EX_SUBQ {
        let rows = ev_subquery(mut ctx, e, QUERY_SCALAR)
        if ctx.db.last_code != SQLITE_OK { ev_null(mut ctx); return }
        if rows.ncols != 1 { ev_failure(mut ctx, "scalar subquery must return one column"); return }
        if rows.nrows == 0 { ev_null(mut ctx); return }
        ev_result_cell(mut ctx, rows, 0)
        return
    }
    if k == EX_CASE {
        let base_e = ctx.ep.a[e]
        let has_base = base_e >= 0
        var bt: i64 = SQLITE_NULL; var bv: i64 = 0; var bs: i64 = 0
        if has_base {
            ev_eval(mut ctx, base_e)
            bt = ctx.out_tag; bv = ctx.out_val; bs = ctx.out_src
        }
        let wstart = ctx.ep.b[e]
        let wcnt = ctx.ep.c[e]
        var i: i64 = 0
        while i < wcnt {
            let we = ctx.ep.list[wstart + i * 2]
            let te = ctx.ep.list[wstart + i * 2 + 1]
            ev_eval(mut ctx, we)
            let matched = if has_base {
                bt != SQLITE_NULL && ctx.out_tag != SQLITE_NULL &&
                    ev_expr_cmp(mut ctx, base_e, we, bt, bv, bs, ctx.out_tag, ctx.out_val, ctx.out_src) == 0
            } else {
                ev_is_truthy(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
            }
            if matched {
                ev_eval(mut ctx, te)
                return
            }
            i += 1
        }
        if ctx.ep.d[e] >= 0 {
            ev_eval(mut ctx, ctx.ep.d[e])
            return
        }
        ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0
        return
    }
    if k == EX_CAST {
        ev_eval(mut ctx, ctx.ep.a[e])
        if ctx.out_tag == SQLITE_NULL { return }
        let aff = ctx.ep.b[e]
        if (aff == AFF_INT || aff == AFF_REAL) && (ctx.out_tag == SQLITE_TEXT || ctx.out_tag == SQLITE_BLOB) {
            let text = ev_read_str(ctx, ctx.out_src, ctx.out_val)
            let mode = if aff == AFF_REAL { CAST_REAL } else if ctx.ep.c[e] != 0 { CAST_NUMERIC } else { CAST_INTEGER }
            ctx.out_val = sql_parse_number(text, str.len(text), aff, 0, mode, mut ctx.cast_tag)
            ctx.out_tag = ctx.cast_tag[0]
            ctx.out_src = 0
        } else if aff == AFF_INT {
            if ctx.ep.c[e] != 0 { return }
            if ctx.out_tag == SQLITE_REAL && math.f64_from_bits(ctx.out_val) >= 9223372036854775808.0 {
                ev_int(mut ctx, 9223372036854775807)
                return
            }
            let iv = ev_to_i64(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
            ctx.out_tag = SQLITE_INT; ctx.out_val = iv; ctx.out_src = 0
        } else if aff == AFF_REAL {
            let fv = ev_to_f64(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
            ctx.out_tag = SQLITE_REAL; ctx.out_val = math.f64_to_bits(fv); ctx.out_src = 0
        } else if aff == AFF_TEXT || aff == AFF_BLOB {
            if ctx.out_tag != SQLITE_TEXT && ctx.out_tag != SQLITE_BLOB {
                ev_put_tmp_str(mut ctx, ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src))
            }
            ctx.out_tag = if aff == AFF_BLOB { SQLITE_BLOB } else { SQLITE_TEXT }
        }
        return
    }
    if k == EX_COLLATE { ev_eval(mut ctx, ctx.ep.a[e]); return }
    if k == EX_CALL { ev_call(mut ctx, e); return }
    ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0
}

// ===========================================================================
// 8. Compiled Fast-Path Analyzer (Runs Once Per Prepare / Schema Change!)
// ===========================================================================

// ORDER BY can name a projected alias instead of a table column.
fn fp_order_column(db: Sqlite, plan: SqlPlan, key: i64) -> i64 {
    let expr = plan.order_exprs[key]
    if plan.ep.kind[expr] != EX_COL { return -1 }
    let name = plan.ep.s.get(expr)
    let projected = plan.fp_out_name_map.get_or(name, -1)
    if projected >= 0 { return plan.fp_col_map[projected] }
    db_find_col(db, plan.fp_tid, name)
}

// Find column = literal/parameter terms under AND only. Keep the entire
// WHERE predicate for exact typed checks, extra filters and stale chains.
fn sql_key_term(db: Sqlite, tid: i64, ep: ExprPool, e: i64, col: i64) -> i64 {
    if e < 0 || ep.kind[e] != EX_BIN { return -1 }
    let left = ep.b[e]
    let right = ep.c[e]
    if ep.a[e] == BOP_AND {
        let found = sql_key_term(db, tid, ep, left, col)
        if found >= 0 { return found }
        return sql_key_term(db, tid, ep, right, col)
    }
    if ep.a[e] != BOP_EQ { return -1 }
    let ref = if ep.kind[left] == EX_COL { left } else { right }
    let value = if ref == left { right } else { left }
    if ep.kind[ref] != EX_COL || db_find_col(db, tid, ep.s.get(ref)) != col { return -1 }
    let k = ep.kind[value]
    if k == EX_INT || k == EX_REAL || k == EX_STR || k == EX_PARAM || k == EX_NULL { return value }
    -1
}

fn sql_conjuncts(ep: ExprPool, e: i64) -> i64 {
    if ep.kind[e] == EX_BIN && ep.a[e] == BOP_AND {
        return sql_conjuncts(ep, ep.b[e]) + sql_conjuncts(ep, ep.c[e])
    }
    1
}

fn sql_direct_composite(db: Sqlite, plan: SqlPlan) -> bool {
    if db.idx_unique[plan.fp_idx_id] == 0 || plan.order_exprs.len() != 0 || plan.limit_expr >= 0 ||
       plan.offset_expr >= 0 || plan.having_expr >= 0 || sql_conjuncts(plan.ep,plan.where_expr) != plan.fp_multi.len() { return false }
    for i in 0..plan.fp_multi.len() {
        for j in 0..i { if plan.fp_multi[i] == plan.fp_multi[j] { return false } }
    }
    for e in 0..plan.ep.kind.len() {
        if plan.ep.kind[e] == EX_COL && plan.ep.s2.get(e) != "" && plan.ep.s2.get(e) != plan.table_alias { return false }
        if plan.ep.kind[e] == EX_STAR && plan.ep.s.get(e) != "" { return false }
    }
    true
}

fn sql_plan_composite(db: Sqlite, tid: i64, mut plan: SqlPlan) -> bool {
    let e = plan.where_expr
    if e < 0 || plan.ep.kind[e] != EX_BIN || plan.ep.a[e] != BOP_AND { return false }
    for iid in 0..db.idx_tid.len() {
        if db.idx_tid[iid] != tid || db.idx_dropped[iid] != 0 { continue }
        let key = db.idx_keys[iid]
        if key.cols.len() < 2 || sql_idx_is_special(key) { continue }
        var binary_ok = true
        for k in 0..key.cols.len() {
            let kc = if k < key.coll.len() { key.coll[k] } else { COLL_BINARY }
            if kc > COLL_BINARY || db_col_coll(db, tid, key.cols[k]) > COLL_BINARY { binary_ok = false; break }
        }
        if !binary_ok { continue }
        for c in key.cols {
            let expr = sql_key_term(db, tid, plan.ep, e, c)
            if expr < 0 { break }
            plan.fp_multi.push(expr)
        }
        if plan.fp_multi.len() == key.cols.len() {
            plan.fp_idx_id = iid
            return true
        }
        plan.fp_multi.clear()
    }
    false
}

fn sql_composite_scan(mut ctx: EvalCtx, plan: SqlPlan, mut tuples: Vec) {
    let iid = plan.fp_idx_id
    let db = ctx.db
    let cols = db.idx_keys[iid].cols
    let cs = db.tbl_col_start[plan.fp_tid]
    var h = iid
    for i in 0..cols.len() {
        ctx.tmp_slab.clear()
        ev_eval(mut ctx, plan.fp_multi[i])
        if ctx.out_tag == SQLITE_NULL { return }
        let conversion = sql_comparison_affinity(AFF_NONE, db.col_aff[cs + cols[i]])
        h = hash.wyhash_u64(sql_join_key(mut ctx, conversion, COLL_BINARY), h)
    }
    var node = db.multi_heads[iid].entries.get_or(if h == 0 { 1 } else { h }, -1)
    while node >= 0 {
        let loc = db.idx_chain_loc[node]
        let bid = loc >> BLK_SHIFT
        let slot = loc & BLK_MASK
        if db.row_alive[db.blk_row_base[bid] + slot] != 0 {
            ctx.row_bids[0] = bid
            ctx.row_slots[0] = slot
            if sql_row_matches(mut ctx, plan.where_expr) { tuples.push(loc) }
        }
        node = db.idx_chain_next[node]
    }
}

fn plan_compile_fast_paths(db: Sqlite, mut plan: SqlPlan) {
    if plan.schema_gen == db.schema_gen { return }
    plan.schema_gen = db.schema_gen
    plan.fast_path = FP_NONE
    plan.fp_tid = -1
    plan.fp_idx_id = -1
    plan.fp_multi.clear()
    plan.fp_col_map.clear()
    plan.fp_src_kind.clear()
    plan.fp_src_val.clear()
    plan.fp_src_str.clear()
    plan.fp_out_names.clear()
    plan.fp_out_name_map.clear()

    if plan.terms.len() > 0 || plan.query_count > 0 || plan.ep.windows != 0 { return }
    if db.triggers.len() > 0 && plan.kind >= SK_INSERT && plan.kind <= SK_DELETE &&
       (db_has_trigger(db, plan.table_name, plan.kind) || (plan.kind == SK_INSERT && db.recursive_triggers && plan.conflict_mode == CONF_REPLACE)) { return }
    if plan.kind == SK_INSERT {
        let tid = db_find_table(db, plan.table_name)
        if tid < 0 || db_has_generated(db, tid) || db_has_dyn_default(db, tid) { return }
        plan.fp_tid = tid
        // Fast single-row INSERT with simple param/literal values and no RETURNING / UPSERT DO UPDATE
        if plan.val_row_starts.len() == 1 && plan.ret_exprs.len() == 0 && plan.upserts.len() == 0 {
            let nc = db.tbl_col_count[tid]
            let rstart = plan.val_row_starts[0]
            let rlen = plan.val_row_lens[0]
            var col_map = Vec.with_capacity(nc)
            if plan.target_cols.len() == 0 {
                if rlen == nc {
                    var i: i64 = 0
                    while i < nc { col_map.push(i); i += 1 }
                }
            } else if plan.target_cols.len() == rlen {
                var i: i64 = 0
                while i < rlen {
                    let ci = db_find_col(db, tid, plan.target_cols.get(i))
                    if ci < 0 { return }
                    col_map.push(ci)
                    i += 1
                }
            }
            if col_map.len() == rlen && rlen > 0 {
                // Map each table column 0..nc-1 to its source (default, param, int, real, str)
                var sk = Vec.zeroed(nc)
                var sv = Vec.zeroed(nc)
                var ss = StrVec.with_capacity(nc)
                var i: i64 = 0
                while i < nc { ss.push(""); i += 1 }
                var all_simple = true
                i = 0
                while i < rlen {
                    let tc = col_map[i]
                    let ex = plan.val_exprs[rstart + i]
                    let ek = plan.ep.kind[ex]
                    if ek == EX_PARAM { sk[tc] = 1; sv[tc] = plan.ep.a[ex] - 1 }
                    else if ek == EX_INT { sk[tc] = 2; sv[tc] = plan.ep.a[ex] }
                    else if ek == EX_REAL { sk[tc] = 3; sv[tc] = plan.ep.a[ex] }
                    else if ek == EX_STR { sk[tc] = 4; ss.set(tc, plan.ep.s.get(ex)) }
                    else if ek == EX_NULL { sk[tc] = 5 }
                    else { all_simple = false; break }
                    i += 1
                }
                if all_simple {
                    plan.fast_path = FP_INSERT_FAST
                    plan.fp_src_kind = take sk
                    plan.fp_src_val = take sv
                    plan.fp_src_str = take ss
                }
            }
        }
        return
    }

    if plan.kind == SK_SELECT {
        if str.len(plan.table_name) == 0 || plan.join_tables.len() > 0 { return }
        if str.eq(plan.table_name, "sqlite_master") || str.eq(plan.table_name, "sqlite_schema") { return }
        let tid = db_find_table(db, plan.table_name)
        if tid < 0 { return }
        plan.fp_tid = tid
        let nc = db.tbl_col_count[tid]
        let cs = db.tbl_col_start[tid]

        let composite = sql_plan_composite(db, tid, mut plan)

        // 1. Check simple single-aggregate fast path: `SELECT COUNT(*)/SUM(c)/AVG(c)/MIN(c)/MAX(c) FROM t [WHERE col op val]`
        if plan.fp_has_agg && plan.proj_exprs.len() == 1 && plan.group_exprs.len() == 0 &&
           plan.having_expr < 0 && plan.order_exprs.len() == 0 && plan.limit_expr < 0
        {
            let pe = plan.proj_exprs[0]
            if plan.ep.kind[pe] == EX_CALL {
                let ak = plan.ep.d[pe]
                if ak >= AGG_COUNT_STAR && ak <= AGG_MAX && (plan.ep.c[pe] & 1) == 0 && (plan.ep.c[pe] >> 2) == 0 {
                    var agg_col: i64 = -1
                    var agg_ok = ak == AGG_COUNT_STAR
                    if !agg_ok && plan.ep.b[pe] == 1 {
                        let a0 = plan.ep.list[plan.ep.a[pe]]
                        if plan.ep.kind[a0] == EX_COL {
                            agg_col = db_find_col(db, tid, plan.ep.s.get(a0))
                            if agg_col >= 0 { agg_ok = true }
                        }
                    }
                    if agg_ok {
                        var w_ok = plan.where_expr < 0
                        var w_col: i64 = -1
                        var w_op: i64 = 0
                        var w_rhs: i64 = -1
                        if !w_ok && plan.ep.kind[plan.where_expr] == EX_BIN {
                            let bop = plan.ep.a[plan.where_expr]
                            let lhs = plan.ep.b[plan.where_expr]
                            let rhs = plan.ep.c[plan.where_expr]
                            if bop >= BOP_EQ && bop <= BOP_GE && plan.ep.kind[lhs] == EX_COL &&
                               (plan.ep.kind[rhs] == EX_PARAM || plan.ep.kind[rhs] == EX_INT || plan.ep.kind[rhs] == EX_REAL || plan.ep.kind[rhs] == EX_STR)
                            {
                                w_col = db_find_col(db, tid, plan.ep.s.get(lhs))
                                if w_col >= 0 { w_ok = true; w_op = bop; w_rhs = rhs }
                            }
                        }
                        if w_ok && (w_col < 0 || db_col_coll(db, tid, w_col) <= COLL_BINARY) &&
                           ((ak != AGG_MIN && ak != AGG_MAX) || agg_col < 0 || db_col_coll(db, tid, agg_col) <= COLL_BINARY) {
                            plan.fast_path = FP_COL_AGG
                            plan.fp_agg_kind = ak
                            plan.fp_agg_col = agg_col
                            plan.fp_key_col = w_col
                            plan.fp_key_op = w_op
                            plan.fp_key_expr = w_rhs
                            plan.fp_out_names.push(plan.proj_aliases.get(0))
                            plan.fp_out_name_map.insert(str.to_lower(plan.proj_aliases.get(0)), 0)
                            return
                        }
                    }
                }
            }
        }

        if plan.fp_has_agg || plan.group_exprs.len() > 0 || plan.distinct { return }

        // Expand projection list if all items are `*` or plain table columns!
        var cols = Vec.with_capacity(nc)
        var names = StrVec.with_capacity(nc)
        var all_cols = true
        var pi: i64 = 0
        while pi < plan.proj_exprs.len() {
            let pe = plan.proj_exprs[pi]
            let pk = plan.ep.kind[pe]
            if pk == EX_STAR {
                var ci: i64 = 0
                while ci < nc {
                    cols.push(ci)
                    names.push(db.col_names.get(cs + ci))
                    ci += 1
                }
            } else if pk == EX_COL {
                let cname = plan.ep.s.get(pe)
                if str.eq(cname, "rowid") || str.eq(cname, "_rowid_") || str.eq(cname, "oid") {
                    if db.tbl_without_rowid[tid] != 0 { all_cols = false; break }
                    cols.push(-2) // sentinel for rowid
                    names.push(plan.proj_aliases.get(pi))
                } else {
                    let ci = db_find_col(db, tid, cname)
                    if ci < 0 { all_cols = false; break }
                    cols.push(ci)
                    names.push(plan.proj_aliases.get(pi))
                }
            } else {
                all_cols = false; break
            }
            pi += 1
        }
        if !all_cols { return }
        plan.fp_col_map = take cols
        plan.fp_out_names = take names
        var ni: i64 = 0
        while ni < plan.fp_out_names.len() {
            let low = str.to_lower(plan.fp_out_names.get(ni))
            if !plan.fp_out_name_map.contains(low) { plan.fp_out_name_map.insert(low, ni) }
            ni += 1
        }

        if composite {
            if sql_direct_composite(db, plan) { plan.fast_path = FP_COMPOSITE }
            return
        }
        let norder = plan.order_exprs.len()
        for k in 0..norder { if plan.order_desc[k] > 1 { return } }
        if norder > 0 {
            // Leave LIMIT/OFFSET expressions that fp_eval_rhs cannot evaluate
            // (including unary minus) to the general executor.
            let lim = plan.limit_expr
            let off = plan.offset_expr
            if lim >= 0 && plan.ep.kind[lim] != EX_INT && plan.ep.kind[lim] != EX_PARAM { return }
            if off >= 0 && plan.ep.kind[off] != EX_INT && plan.ep.kind[off] != EX_PARAM { return }
        }
        // A sequential INTEGER PRIMARY KEY already satisfies ascending scan order.
        // Equality searches may walk an index chain in reverse, so keep their sort.
        let pk = db.tbl_pk_col[tid]
        let ordered_scan = norder == 1 && plan.order_desc[0] == 0 && pk >= 0 &&
            db.tbl_seq_pk[tid] != 0 && fp_order_column(db, plan, 0) == pk &&
            (plan.where_expr < 0 || (plan.ep.kind[plan.where_expr] == EX_BIN && plan.ep.a[plan.where_expr] != BOP_EQ))

        // Indexed Top-K can break ties by the INTEGER PRIMARY KEY in either direction.
        if norder > 0 && !ordered_scan {
            let supported = norder == 1 || (norder == 2 && pk >= 0 && fp_order_column(db, plan, 1) == pk)
            if supported && plan.offset_expr < 0 &&
               plan.where_expr >= 0 && plan.ep.kind[plan.where_expr] == EX_BIN &&
               plan.ep.a[plan.where_expr] == BOP_EQ && plan.ep.kind[plan.order_exprs[0]] == EX_COL
            {
                let lhs = plan.ep.b[plan.where_expr]
                let rhs = plan.ep.c[plan.where_expr]
                let ord_ci = fp_order_column(db, plan, 0)
                if ord_ci >= 0 && plan.ep.kind[lhs] == EX_COL &&
                   (plan.ep.kind[rhs] == EX_PARAM || plan.ep.kind[rhs] == EX_INT || plan.ep.kind[rhs] == EX_REAL || plan.ep.kind[rhs] == EX_STR)
                {
                    let ci = db_find_col(db, tid, plan.ep.s.get(lhs))
                    if ci >= 0 && db_col_coll(db, tid, ci) <= COLL_BINARY && db_col_coll(db, tid, ord_ci) <= COLL_BINARY {
                        var ii: i64 = 0
                        while ii < db.idx_tid.len() {
                            let ic = if db.idx_keys[ii].coll.len() > 0 { db.idx_keys[ii].coll[0] } else { COLL_BINARY }
                            if db.idx_dropped[ii] == 0 && db.idx_tid[ii] == tid && db.idx_col[ii] == ci && !sql_idx_is_special(db.idx_keys[ii]) && ic <= COLL_BINARY {
                                plan.fast_path = FP_IDX_ORDER_LIMIT
                                plan.fp_idx_id = ii
                                plan.fp_key_col = ci
                                plan.fp_key_op = BOP_EQ
                                plan.fp_key_expr = rhs
                                plan.fp_ord_col = ord_ci
                                plan.fp_ord_desc = plan.order_desc[0] != 0
                                return
                            }
                            ii += 1
                        }
                    }
                }
            }
            return
        }

        // 2. Check O(1) PK or Secondary Index point lookup (`WHERE col = param/lit`)!
        if plan.where_expr >= 0 && plan.ep.kind[plan.where_expr] == EX_BIN {
            let bop = plan.ep.a[plan.where_expr]
            let lhs = plan.ep.b[plan.where_expr]
            let rhs = plan.ep.c[plan.where_expr]
            if bop == BOP_EQ && plan.ep.kind[lhs] == EX_COL &&
               (plan.ep.kind[rhs] == EX_PARAM || plan.ep.kind[rhs] == EX_INT || plan.ep.kind[rhs] == EX_REAL || plan.ep.kind[rhs] == EX_STR)
            {
                let lname = plan.ep.s.get(lhs)
                let pkc = db.tbl_pk_col[tid]
                let is_rid = db.tbl_without_rowid[tid] == 0 && (str.eq(lname, "rowid") || str.eq(lname, "_rowid_") || str.eq(lname, "oid"))
                let ci = if is_rid { -2 } else { db_find_col(db, tid, lname) }
                if plan.offset_expr >= 0 { return }
                if plan.limit_expr >= 0 && (plan.ep.kind[plan.limit_expr] != EX_INT || plan.ep.a[plan.limit_expr] == 0) { return }
                if is_rid || (pkc >= 0 && ci == pkc) {
                    plan.fast_path = FP_PK_SELECT
                    plan.fp_key_col = ci
                    plan.fp_key_op = BOP_EQ
                    plan.fp_key_expr = rhs
                    return
                }
                if ci >= 0 && db_col_coll(db, tid, ci) <= COLL_BINARY {
                    // Check if a secondary index exists on `(tid, ci)`!
                    var ii: i64 = 0
                    while ii < db.idx_tid.len() {
                        let ic = if db.idx_keys[ii].coll.len() > 0 { db.idx_keys[ii].coll[0] } else { COLL_BINARY }
                        if db.idx_dropped[ii] == 0 && db.idx_tid[ii] == tid && db.idx_col[ii] == ci && !sql_idx_is_special(db.idx_keys[ii]) && ic <= COLL_BINARY {
                            plan.fast_path = FP_IDX_SELECT
                            plan.fp_idx_id = ii
                            plan.fp_key_col = ci
                            plan.fp_key_op = BOP_EQ
                            plan.fp_key_expr = rhs
                            return
                        }
                        ii += 1
                    }
                    // Simple single-column predicate scan
                    plan.fast_path = FP_SIMPLE_SCAN
                    plan.fp_key_col = ci
                    plan.fp_key_op = bop
                    plan.fp_key_expr = rhs
                    return
                }
            } else if bop >= BOP_EQ && bop <= BOP_GE && plan.ep.kind[lhs] == EX_COL &&
                      (plan.ep.kind[rhs] == EX_PARAM || plan.ep.kind[rhs] == EX_INT || plan.ep.kind[rhs] == EX_REAL || plan.ep.kind[rhs] == EX_STR)
            {
                let ci = db_find_col(db, tid, plan.ep.s.get(lhs))
                if ci >= 0 && db_col_coll(db, tid, ci) <= COLL_BINARY {
                    plan.fast_path = FP_SIMPLE_SCAN
                    plan.fp_key_col = ci
                    plan.fp_key_op = bop
                    plan.fp_key_expr = rhs
                    return
                }
            }
        }
        if plan.where_expr < 0 {
            plan.fast_path = FP_SIMPLE_SCAN
            plan.fp_key_col = -1
            plan.fp_key_op = 0
            plan.fp_key_expr = -1
            return
        }
    }

    if plan.kind == SK_UPDATE && plan.ret_exprs.len() == 0 && plan.set_cols.len() == 1 && plan.where_expr >= 0 && plan.join_tables.len() == 0 {
        let tid = db_find_table(db, plan.table_name)
        if tid >= 0 && !db_has_generated(db, tid) && plan.ep.kind[plan.where_expr] == EX_BIN && plan.ep.a[plan.where_expr] == BOP_EQ {
            let lhs = plan.ep.b[plan.where_expr]
            let rhs = plan.ep.c[plan.where_expr]
            if plan.ep.kind[lhs] == EX_COL && (plan.ep.kind[rhs] == EX_PARAM || plan.ep.kind[rhs] == EX_INT || plan.ep.kind[rhs] == EX_STR || plan.ep.kind[rhs] == EX_REAL) {
                let pkc = db.tbl_pk_col[tid]
                let wci = db_find_col(db, tid, plan.ep.s.get(lhs))
                let uci = db_find_col(db, tid, plan.set_cols.get(0))
                let uex = plan.set_exprs[0]
                let uek = plan.ep.kind[uex]
                if pkc >= 0 && wci == pkc && uci >= 0 && uci != pkc &&
                   (uek == EX_PARAM || uek == EX_INT || uek == EX_REAL || uek == EX_STR || uek == EX_NULL)
                {
                    for j in 0..db.idx_tid.len() {
                        if db.idx_tid[j] == tid && db.idx_dropped[j] == 0 &&
                           (sql_idx_is_special(db.idx_keys[j]) || (db.idx_unique[j] != 0 && db.idx_keys[j].cols.len() > 1 && db_key_contains(db.idx_keys[j], uci))) { return }
                    }
                    plan.fast_path = FP_PK_UPDATE
                    plan.fp_tid = tid
                    plan.fp_key_expr = rhs
                    plan.fp_upd_col = uci
                    plan.fp_upd_expr = uex
                }
            }
        }
        return
    }

    if plan.kind == SK_DELETE && plan.ret_exprs.len() == 0 && plan.where_expr >= 0 {
        let tid = db_find_table(db, plan.table_name)
        if tid >= 0 && plan.ep.kind[plan.where_expr] == EX_BIN && plan.ep.a[plan.where_expr] == BOP_EQ {
            let lhs = plan.ep.b[plan.where_expr]
            let rhs = plan.ep.c[plan.where_expr]
            if plan.ep.kind[lhs] == EX_COL && (plan.ep.kind[rhs] == EX_PARAM || plan.ep.kind[rhs] == EX_INT || plan.ep.kind[rhs] == EX_STR || plan.ep.kind[rhs] == EX_REAL) {
                let pkc = db.tbl_pk_col[tid]
                let wci = db_find_col(db, tid, plan.ep.s.get(lhs))
                if pkc >= 0 && wci == pkc {
                    plan.fast_path = FP_PK_DELETE
                    plan.fp_tid = tid
                    plan.fp_key_expr = rhs
                }
            }
        }
    }
}

// Helper: extract literal/param key value for fast-path predicates
@inline
fn fp_eval_rhs(ep: ExprPool, params: SqlParams, rhs: i64, mut out_tag: Vec, mut out_src: Vec) -> i64 {
    let k = ep.kind[rhs]
    if k == EX_PARAM {
        let idx = ep.a[rhs] - 1
        if idx >= 0 && idx < params.tags.len() {
            out_tag[0] = params.tags[idx]
            out_src[0] = 1
            return params.vals[idx]
        }
        out_tag[0] = SQLITE_NULL; out_src[0] = 0; return 0
    }
    if k == EX_INT { out_tag[0] = SQLITE_INT; out_src[0] = 0; return ep.a[rhs] }
    if k == EX_REAL { out_tag[0] = SQLITE_REAL; out_src[0] = 0; return ep.a[rhs] }
    if k == EX_STR { out_tag[0] = SQLITE_TEXT; out_src[0] = 2; return rhs }
    out_tag[0] = SQLITE_NULL; out_src[0] = 0; return 0
}

// An equality probe and a scan must use the same converted value. Convert
// the bound literal once, before the index lookup or the first scanned row.
struct SqlProbe {
    tag: i64,
    val: i64,
    text: str,
    bound: bool,
}

fn fp_probe(db: Sqlite, plan: SqlPlan, params: SqlParams) -> SqlProbe {
    var probe = SqlProbe { tag: SQLITE_NULL, val: 0, text: "", bound: false }
    if plan.fp_key_expr >= 0 && plan.fp_key_col >= 0 {
        fp_fill_probe(db, plan, params, plan.fp_key_expr, plan.fp_key_col, mut probe)
    }
    probe
}

fn fp_fill_probe(db: Sqlite, plan: SqlPlan, params: SqlParams, e: i64, col: i64, mut probe: SqlProbe) {
    probe.tag = SQLITE_NULL
    probe.bound = false
    let kind = plan.ep.kind[e]
    if kind == EX_PARAM {
        let i = plan.ep.a[e] - 1
        if i < 0 || i >= params.tags.len() { return }
        probe.bound = true
        probe.tag = params.tags[i]
        probe.val = params.vals[i]
    } else if kind == EX_INT || kind == EX_REAL {
        probe.tag = if kind == EX_INT { SQLITE_INT } else { SQLITE_REAL }
        probe.val = plan.ep.a[e]
    } else if kind == EX_STR {
        probe.tag = SQLITE_TEXT
        probe.text = plan.ep.s.get(e)
    }
    let aff = db.col_aff[db.tbl_col_start[plan.fp_tid] + col]
    if probe.tag == SQLITE_TEXT && (aff == AFF_INT || aff == AFF_REAL) {
        let n = if probe.bound { value_len(params.slab, probe.val) } else { str.len(probe.text) }
        let s = if probe.bound { params.slab.slice_str(slab_ref_off(probe.val), n) } else { probe.text }
        var actual = Vec.zeroed(1)
        probe.val = sql_numeric_text(s, n, AFF_INT, probe.val, mut actual)
        probe.tag = actual[0]
    } else if aff == AFF_TEXT && (probe.tag == SQLITE_INT || probe.tag == SQLITE_REAL) {
        probe.text = if probe.tag == SQLITE_INT { str.from_i64(probe.val) } else { sql_real_text(probe.val) }
        probe.tag = SQLITE_TEXT
        probe.bound = false
    }
}

// Prepared statements own their scratch fields independently. Hash the
// converted parameters once, then compare every component on a candidate.
fn fp_composite_loc(db: Sqlite, plan: SqlPlan, params: SqlParams) -> i64 {
    let iid = plan.fp_idx_id
    let cols = db.idx_keys[iid].cols
    var args = params
    if args.probe == 0 {
        args.probe = SqlMultiProbe { fields: Vec[SqlProbe].new(), text: Bytes.new() }
    }
    var scratch = args.probe
    while scratch.fields.len() < cols.len() {
        scratch.fields.push(SqlProbe { tag: SQLITE_NULL, val: 0, text: "", bound: false })
    }
    var h = iid
    for k in 0..cols.len() {
        var field = scratch.fields[k]
        fp_fill_probe(db, plan, params, plan.fp_multi[k], cols[k], mut field)
        let t = field.tag
        let v = field.val
        if t == SQLITE_NULL { return -1 }
        if t == SQLITE_INT || t == SQLITE_REAL {
            h = hash.wyhash_u64(sql_join_number(t,v),h)
        } else if field.bound {
            h = hash.wyhash_u64(params.slab.slice_hash(slab_ref_off(v), value_len(params.slab,v)) ^ t,h)
        } else {
            scratch.text.clear()
            scratch.text.push_str(field.text)
            h = hash.wyhash_u64(scratch.text.slice_hash(0,scratch.text.len()) ^ t,h)
        }
    }
    var node = db.multi_heads[iid].entries.get_or(if h == 0 { 1 } else { h }, -1)
    while node >= 0 {
        let loc = db.idx_chain_loc[node]
        if db.row_alive[db.blk_row_base[loc >> BLK_SHIFT] + (loc & BLK_MASK)] != 0 {
            let base = db_loc_base(db,loc)
            var equal = true
            for k in 0..cols.len() {
                let at = base + cols[k]*BLK_SIZE
                if !fp_match_cell(db,params,BOP_EQ,db.cell_tags[at],db.cell_vals[at],scratch.fields[k]) {
                    equal = false
                    break
                }
            }
            if equal { return loc }
        }
        node = db.idx_chain_next[node]
    }
    -1
}

@inline
fn fp_cmp_result(op: i64, cmp: i64) -> bool {
    if op == BOP_EQ { return cmp == 0 }
    if op == BOP_NE { return cmp != 0 }
    if op == BOP_LT { return cmp < 0 }
    if op == BOP_LE { return cmp <= 0 }
    if op == BOP_GT { return cmp > 0 }
    cmp >= 0
}

@inline
fn fp_match_cell(db: Sqlite, params: SqlParams, op: i64, ct: i64, cv: i64, key: SqlProbe) -> bool {
    let rt = key.tag
    let rv = key.val
    if hint.unlikely(ct == SQLITE_NULL || rt == SQLITE_NULL) { return false }
    if hint.likely(ct == SQLITE_INT && rt == SQLITE_INT) {
        if op == BOP_EQ { return cv == rv }
        if op == BOP_NE { return cv != rv }
        if op == BOP_LT { return cv < rv }
        if op == BOP_LE { return cv <= rv }
        if op == BOP_GT { return cv > rv }
        return cv >= rv
    }
    if ct != rt || ct == SQLITE_REAL {
        return fp_cmp_result(op, sqlite_val_cmp(db, ct, cv, rt, rv))
    }
    if !key.bound {
        if op == BOP_EQ { return db_slab_eq_str(db, cv, key.text) }
        return fp_cmp_result(op, str.cmp(db_read_slab_str(db, cv), key.text))
    }
    let data = if slab_ref_is_big(cv) { db.big_blobs } else { db.blob_arena }
    let off = db_slab_off(db, cv)
    let len = db_slab_len(db, cv)
    let rhs = slab_ref_off(rv)
    let n = value_len(params.slab, rv)
    if op == BOP_EQ { return len == n && data.slice_eq(off, len, params.slab, rhs) }
    fp_cmp_result(op, slab_compare(data, off, len, params.slab, rhs, n))
}

// Push one table row (given `loc` and `col_map`) into `SqlRows`
@inline
fn fp_append_row_loc(db: Sqlite, mut rows: SqlRows, col_map: Vec[i64], loc: i64) {
    db_big_relax(db)
    let bid = loc >> BLK_SHIFT
    let slot = loc & BLK_MASK
    let cbase = db.blk_cell_base[bid]
    let nc = col_map.len()
    var i: i64 = 0
    while i < nc {
        let ci = col_map[i]
        if ci == -2 {
            rows.tags.push(SQLITE_INT)
            rows.vals.push(db.row_ids[db.blk_row_base[bid] + slot])
        } else {
            let idx = cbase + ci * BLK_SIZE + slot
            let t = db.cell_tags[idx]
            let v = db.cell_vals[idx]
            rows.tags.push(t)
            if t == SQLITE_TEXT || t == SQLITE_BLOB {
                rows.vals.push(db_copy_value(mut rows.slab, db, v))
            } else {
                rows.vals.push(v)
            }
        }
        i += 1
    }
    rows.nrows += 1
}

// Executes a fast columnar aggregation over PAX 512-row contiguous column slices!
@hot
fn fp_exec_col_agg(db: Sqlite, plan: SqlPlan, params: SqlParams) -> SqlRows {
    var rows = sqlite_rows_with_cols(plan.fp_out_names, 1)
    let tid = plan.fp_tid
    let ak = plan.fp_agg_kind
    let acol = plan.fp_agg_col
    let wcol = plan.fp_key_col
    let wop = plan.fp_key_op

    // O(1) instant COUNT(*) without WHERE!
    if ak == AGG_COUNT_STAR && wcol < 0 {
        rows.tags.push(SQLITE_INT)
        rows.vals.push(db.tbl_row_count[tid])
        rows.nrows = 1
        return rows
    }

    let key = fp_probe(db, plan, params)
    let no_del = db.tbl_has_deletes[tid] == 0

    var cnt: i64 = 0
    var sum_i: i64 = 0
    var sum_f: f64 = 0.0
    var has_float = false
    var has_val = false
    var best_tag: i64 = SQLITE_NULL
    var best_val: i64 = 0

    var bid = db.tbl_first_blk[tid]
    while bid >= 0 {
        let n = db.blk_count[bid]
        let rbase = db.blk_row_base[bid]
        let cbase = db.blk_cell_base[bid]
        let abase = if acol >= 0 { cbase + acol * BLK_SIZE } else { 0 }

        if wcol < 0 && no_del && ak == AGG_SUM && !has_float {
            // Ultra-tight contiguous PAX column sum loop (auto-vectorizes to AVX2/AVX-512!)
            var s: i64 = 0
            while s < n {
                let t = db.cell_tags[abase + s]
                if hint.likely(t == SQLITE_INT) {
                    sum_i += db.cell_vals[abase + s]
                    has_val = true
                } else if t == SQLITE_REAL {
                    sum_f = (sum_i as f64) + math.f64_from_bits(db.cell_vals[abase + s])
                    has_float = true
                    has_val = true
                    s += 1
                    while s < n {
                        let t2 = db.cell_tags[abase + s]
                        if t2 == SQLITE_REAL { sum_f += math.f64_from_bits(db.cell_vals[abase + s]) }
                        else if t2 == SQLITE_INT { sum_f += db.cell_vals[abase + s] as f64 }
                        s += 1
                    }
                    break
                }
                s += 1
            }
            bid = db.blk_next[bid]
            continue
        }

        let wbase = if wcol >= 0 { cbase + wcol * BLK_SIZE } else { 0 }
        var s: i64 = 0
        while s < n {
            if !no_del && db.row_alive[rbase + s] == 0 { s += 1; continue }
            if wcol >= 0 {
                if !fp_match_cell(db, params, wop, db.cell_tags[wbase + s], db.cell_vals[wbase + s], key) {
                    s += 1; continue
                }
            }
            if ak == AGG_COUNT_STAR {
                cnt += 1
            } else {
                let t = db.cell_tags[abase + s]
                if t != SQLITE_NULL {
                    let v = db.cell_vals[abase + s]
                    cnt += 1
                    if ak == AGG_SUM || ak == AGG_AVG {
                        has_val = true
                        if !has_float && t == SQLITE_INT {
                            sum_i += v
                        } else {
                            if !has_float { sum_f = sum_i as f64; has_float = true }
                            if t == SQLITE_REAL { sum_f += math.f64_from_bits(v) }
                            else if t == SQLITE_INT { sum_f += v as f64 }
                        }
                    } else if ak == AGG_MIN || ak == AGG_MAX {
                        if !has_val {
                            has_val = true; best_tag = t; best_val = v
                        } else {
                            let c = sqlite_val_cmp(db, t, v, best_tag, best_val)
                            if (ak == AGG_MIN && c < 0) || (ak == AGG_MAX && c > 0) {
                                best_tag = t; best_val = v
                            }
                        }
                    }
                }
            }
            s += 1
        }
        bid = db.blk_next[bid]
    }

    if ak == AGG_COUNT_STAR || ak == AGG_COUNT {
        rows.tags.push(SQLITE_INT); rows.vals.push(cnt)
    } else if ak == AGG_SUM {
        if !has_val { rows.tags.push(SQLITE_NULL); rows.vals.push(0) }
        else if has_float { rows.tags.push(SQLITE_REAL); rows.vals.push(math.f64_to_bits(sum_f)) }
        else { rows.tags.push(SQLITE_INT); rows.vals.push(sum_i) }
    } else if ak == AGG_AVG {
        if cnt == 0 { rows.tags.push(SQLITE_NULL); rows.vals.push(0) }
        else {
            let tot = if has_float { sum_f } else { sum_i as f64 }
            rows.tags.push(SQLITE_REAL); rows.vals.push(math.f64_to_bits(tot / (cnt as f64)))
        }
    } else {
        if !has_val { rows.tags.push(SQLITE_NULL); rows.vals.push(0) }
        else {
            rows.tags.push(best_tag)
            if best_tag == SQLITE_TEXT || best_tag == SQLITE_BLOB {
                rows.vals.push(db_copy_value(mut rows.slab, db, best_val))
            } else {
                rows.vals.push(best_val)
            }
        }
    }
    rows.nrows = 1
    rows
}

// Fast-path INSERT execution (~30 ns straight into PAX block!)
@hot
fn fp_exec_insert_fast(mut db: Sqlite, plan: SqlPlan, params: SqlParams) -> i64 {
    let tid = plan.fp_tid
    let nc = db.tbl_col_count[tid]
    let cs = db.tbl_col_start[tid]
    var rtags = Vec.with_capacity(nc)
    var rvals = Vec.with_capacity(nc)
    var out_t = Vec.zeroed(1)
    var c: i64 = 0
    while c < nc {
        let sk = plan.fp_src_kind[c]
        var t: i64 = SQLITE_NULL
        var v: i64 = 0
        if sk == 1 {
            let pidx = plan.fp_src_val[c]
            if pidx >= 0 && pidx < params.tags.len() {
                t = params.tags[pidx]
                v = params.vals[pidx]
                if t == SQLITE_TEXT || t == SQLITE_BLOB {
                    v = db_intern_bytes(mut db, params.slab, slab_ref_off(v), value_len(params.slab, v))
                }
            }
        } else if sk == 2 {
            t = SQLITE_INT; v = plan.fp_src_val[c]
        } else if sk == 3 {
            t = SQLITE_REAL; v = plan.fp_src_val[c]
        } else if sk == 4 {
            t = SQLITE_TEXT; v = db_intern_str(mut db, plan.fp_src_str.get(c))
        } else if sk == 0 {
            t = db.col_def_tag[cs + c]; v = db.col_def_val[cs + c]
        }
        v = db_column_value(mut db, cs + c, t, v, mut out_t)
        rtags.push(out_t[0])
        rvals.push(v)
        c += 1
    }
    if hint.unlikely(db.last_code != SQLITE_OK) { return -1 }
    let loc = db_insert_row_raw(mut db, tid, false, 0, rtags, rvals, plan.conflict_mode)
    if loc == -1 { return -1 }
    if loc == -2 { db.last_changes = 0; return 0 }
    db.last_changes = 1
    db.total_changes += 1
    1
}

// Fast-path PK point SELECT (`WHERE id = ?`) -> O(1) lookup!
@hot
// Keep integer binds allocation-free. Apply rowid affinity to other values
// once, before lookup. Fractional, out-of-range and NULL keys cannot match.
fn fp_convert_key(db: Sqlite, tid: i64, tag: i64, val: i64, text: str, size: i64) -> i64 {
    if tag == SQLITE_REAL {
        let f = math.f64_from_bits(val)
        if f >= -9223372036854775808.0 && f < 9223372036854775808.0 {
            let rid = f as i64
            if (rid as f64) == f { return db_pk_lookup(db, tid, rid) }
        }
    } else if tag == SQLITE_TEXT {
        var actual = Vec.zeroed(1)
        let rid = sql_numeric_text(text, size, AFF_INT, val, mut actual)
        if actual[0] == SQLITE_INT { return db_pk_lookup(db, tid, rid) }
    }
    -1
}

@inline
fn fp_pk_loc(db: Sqlite, plan: SqlPlan, params: SqlParams) -> i64 {
    if plan.fast_path == FP_COMPOSITE { return fp_composite_loc(db,plan,params) }
    let expr = plan.fp_key_expr
    let kind = plan.ep.kind[expr]
    let tid = plan.fp_tid
    let v = plan.ep.a[expr]
    if hint.likely(kind == EX_PARAM) {
        let i = v - 1
        if i < 0 || i >= params.tags.len() { return -1 }
        let tag = params.tags[i]
        let key = params.vals[i]
        if hint.likely(tag == SQLITE_INT) { return db_pk_lookup(db, tid, key) }
        if tag == SQLITE_TEXT {
            let n = value_len(params.slab, key)
            return fp_convert_key(db, tid, tag, key, params.slab.slice_str(slab_ref_off(key), n), n)
        }
        return fp_convert_key(db, tid, tag, key, "", 0)
    }
    if kind == EX_INT { return db_pk_lookup(db, tid, v) }
    if kind == EX_STR {
        let text = plan.ep.s.get(expr)
        return fp_convert_key(db, tid, SQLITE_TEXT, 0, text, str.len(text))
    }
    if kind == EX_REAL { return fp_convert_key(db, tid, SQLITE_REAL, v, "", 0) }
    -1
}

fn fp_exec_pk_select(db: Sqlite, plan: SqlPlan, params: SqlParams) -> SqlRows {
    var rows = sqlite_rows_with_cols(plan.fp_out_names, 1)
    let loc = fp_pk_loc(db, plan, params)
    if loc >= 0 {
        fp_append_row_loc(db, mut rows, plan.fp_col_map, loc)
    }
    rows
}

// Fast-path Secondary Index SELECT (`WHERE indexed_col = ?`) -> O(1) SwissTable chain walk!
@hot
fn fp_exec_idx_select(db: Sqlite, plan: SqlPlan, params: SqlParams) -> SqlRows {
    var rows = sqlite_rows_with_cols(plan.fp_out_names, 8)
    let key = fp_probe(db, plan, params)
    let rt = key.tag
    let rv = key.val
    if rt == SQLITE_NULL { return rows }

    let iid = plan.fp_idx_id
    let col = plan.fp_key_col
    var lim: i64 = -1
    if plan.limit_expr >= 0 {
        var lt_v = Vec.zeroed(1); var ls_v = Vec.zeroed(1)
        lim = fp_eval_rhs(plan.ep, params, plan.limit_expr, mut lt_v, mut ls_v)
    }
    var node: i64 = -1
    if rt == SQLITE_INT || rt == SQLITE_REAL {
        node = db.idx_int_head.get_or(db_idx_int_key(iid, rt, rv), 0) - 1
    } else if rt == SQLITE_TEXT || rt == SQLITE_BLOB {
        let ks = if !key.bound { key.text } else { params.slab.slice_str(slab_ref_off(rv), value_len(params.slab, rv)) }
        node = db.idx_str_head.get_or(db_idx_str_key_for(iid, rt, ks, COLL_BINARY), 0) - 1
    }
    while node >= 0 {
        let loc = db.idx_chain_loc[node]
        let bid = loc >> BLK_SHIFT
        let slot = loc & BLK_MASK
        if db.blk_tid[bid] == db.idx_tid[iid] && db.row_alive[db.blk_row_base[bid] + slot] != 0 {
            let cidx = db.blk_cell_base[bid] + col * BLK_SIZE + slot
            if fp_match_cell(db, params, BOP_EQ, db.cell_tags[cidx], db.cell_vals[cidx], key) {
                fp_append_row_loc(db, mut rows, plan.fp_col_map, loc)
                if lim >= 0 && rows.nrows >= lim { break }
            }
        }
        node = db.idx_chain_next[node]
    }
    rows
}

// SQLite secondary indexes order equal keys by rowid. Apply the same tie-break
// to both the bounded buffer and full sort, including comparisons at the cutoff.
@inline
fn fp_order_before(
    db: Sqlite, desc: bool, rid_desc: bool,
    ta: i64, va: i64, la: i64, tb: i64, vb: i64, lb: i64
) -> bool {
    let cmp = sqlite_val_cmp(db, ta, va, tb, vb)
    if cmp != 0 { return if desc { cmp > 0 } else { cmp < 0 } }
    let a = db.row_ids[db.blk_row_base[la >> BLK_SHIFT] + (la & BLK_MASK)]
    let b = db.row_ids[db.blk_row_base[lb >> BLK_SHIFT] + (lb & BLK_MASK)]
    if rid_desc { a > b } else { a < b }
}

// Indexed Top-K Fast Path (`WHERE indexed_col = ? ORDER BY ord_col [ASC|DESC] [, pk] [LIMIT k]`)
// Walks O(1) SwissTable secondary index, maintains bounded Top-K directly over PAX columns,
// and materializes ONLY the final K rows!
@hot
fn fp_exec_idx_order_limit(db: Sqlite, plan: SqlPlan, params: SqlParams) -> SqlRows {
    let key = fp_probe(db, plan, params)
    let rt = key.tag
    let rv = key.val
    var lim: i64 = -1
    if plan.limit_expr >= 0 {
        var lt_v = Vec.zeroed(1); var ls_v = Vec.zeroed(1)
        lim = fp_eval_rhs(plan.ep, params, plan.limit_expr, mut lt_v, mut ls_v)
    }
    var rows = sqlite_rows_with_cols(plan.fp_out_names, if lim > 0 && lim < 64 { lim } else { 16 })
    if rt == SQLITE_NULL || lim == 0 { return rows }

    let iid = plan.fp_idx_id
    let col = plan.fp_key_col
    let ocol = plan.fp_ord_col
    let desc = plan.fp_ord_desc
    let rid_desc = plan.order_desc.len() == 2 && plan.order_desc[1] != 0

    var node: i64 = -1
    if rt == SQLITE_INT || rt == SQLITE_REAL {
        node = db.idx_int_head.get_or(db_idx_int_key(iid, rt, rv), 0) - 1
    } else if rt == SQLITE_TEXT || rt == SQLITE_BLOB {
        let ks = if !key.bound { key.text } else { params.slab.slice_str(slab_ref_off(rv), value_len(params.slab, rv)) }
        node = db.idx_str_head.get_or(db_idx_str_key_for(iid, rt, ks, COLL_BINARY), 0) - 1
    }
    if node < 0 { return rows }

    // Bounded insertion buffer for small LIMITs. Larger results use the full sort below.
    if lim > 0 && lim <= 128 {
        var top_loc = Vec.with_capacity(lim + 1)
        var top_tag = Vec.with_capacity(lim + 1)
        var top_val = Vec.with_capacity(lim + 1)
        while node >= 0 {
            let loc = db.idx_chain_loc[node]
            let bid = loc >> BLK_SHIFT
            let slot = loc & BLK_MASK
            if db.blk_tid[bid] == db.idx_tid[iid] && db.row_alive[db.blk_row_base[bid] + slot] != 0 {
                let cbase = db.blk_cell_base[bid]
                let cidx = cbase + col * BLK_SIZE + slot
                if fp_match_cell(db, params, BOP_EQ, db.cell_tags[cidx], db.cell_vals[cidx], key) {
                    let oidx = cbase + ocol * BLK_SIZE + slot
                    let ot = db.cell_tags[oidx]
                    let ov = db.cell_vals[oidx]
                    let n = top_loc.len()
                    if n < lim || fp_order_before(db, desc, rid_desc,
                        ot, ov, loc, top_tag[n - 1], top_val[n - 1], top_loc[n - 1]) {
                        if n < lim {
                            top_loc.push(loc); top_tag.push(ot); top_val.push(ov)
                        }
                        var pos = top_loc.len() - 1
                        while pos > 0 && fp_order_before(db, desc, rid_desc,
                            ot, ov, loc, top_tag[pos - 1], top_val[pos - 1], top_loc[pos - 1]) {
                            top_loc[pos] = top_loc[pos - 1]
                            top_tag[pos] = top_tag[pos - 1]
                            top_val[pos] = top_val[pos - 1]
                            pos -= 1
                        }
                        top_loc[pos] = loc; top_tag[pos] = ot; top_val[pos] = ov
                    }
                }
            }
            node = db.idx_chain_next[node]
        }
        var k: i64 = 0
        while k < top_loc.len() {
            fp_append_row_loc(db, mut rows, plan.fp_col_map, top_loc[k])
            k += 1
        }
        return rows
    }

    // General indexed ORDER BY (no small LIMIT): collect matching locs + insertion/shell sort
    var locs = Vec.with_capacity(64)
    var tags = Vec.with_capacity(64)
    var vals = Vec.with_capacity(64)
    while node >= 0 {
        let loc = db.idx_chain_loc[node]
        let bid = loc >> BLK_SHIFT; let slot = loc & BLK_MASK
        if db.blk_tid[bid] == db.idx_tid[iid] && db.row_alive[db.blk_row_base[bid] + slot] != 0 {
            let cbase = db.blk_cell_base[bid]
            let cidx = cbase + col * BLK_SIZE + slot
            if fp_match_cell(db, params, BOP_EQ, db.cell_tags[cidx], db.cell_vals[cidx], key) {
                let oidx = cbase + ocol * BLK_SIZE + slot
                locs.push(loc); tags.push(db.cell_tags[oidx]); vals.push(db.cell_vals[oidx])
            }
        }
        node = db.idx_chain_next[node]
    }
    let m = locs.len()
    var gap = m / 2
    while gap > 0 {
        var i = gap
        while i < m {
            let tl = locs[i]; let tt = tags[i]; let tv = vals[i]
            var j = i
            while j >= gap {
                if !fp_order_before(db, desc, rid_desc, tt, tv, tl, tags[j - gap], vals[j - gap], locs[j - gap]) { break }
                locs[j] = locs[j - gap]; tags[j] = tags[j - gap]; vals[j] = vals[j - gap]
                j -= gap
            }
            locs[j] = tl; tags[j] = tt; vals[j] = tv
            i += 1
        }
        gap = gap / 2
    }
    let out_n = if lim >= 0 && lim < m { lim } else { m }
    var k: i64 = 0
    while k < out_n { fp_append_row_loc(db, mut rows, plan.fp_col_map, locs[k]); k += 1 }
    rows
}

// Fast-path simple table scan with optional single-column WHERE + LIMIT/OFFSET + sequential-PK early stop!
@hot
fn fp_exec_simple_scan(db: Sqlite, plan: SqlPlan, params: SqlParams) -> SqlRows {
    let tid = plan.fp_tid
    var lim: i64 = -1
    var off: i64 = 0
    if plan.limit_expr >= 0 {
        var lt_v = Vec.zeroed(1); var ls_v = Vec.zeroed(1)
        lim = fp_eval_rhs(plan.ep, params, plan.limit_expr, mut lt_v, mut ls_v)
    }
    if plan.offset_expr >= 0 {
        var ot_v = Vec.zeroed(1); var os_v = Vec.zeroed(1)
        off = fp_eval_rhs(plan.ep, params, plan.offset_expr, mut ot_v, mut os_v)
        if off < 0 { off = 0 }
    }
    let wcol = plan.fp_key_col
    let wop = plan.fp_key_op
    let key = fp_probe(db, plan, params)
    let rval = key.val
    let rt = key.tag
    let seq_pk_upper = wcol >= 0 && wcol == db.tbl_pk_col[tid] && db.tbl_seq_pk[tid] != 0 && rt == SQLITE_INT && (wop == BOP_LE || wop == BOP_LT)

    var est = db.tbl_row_count[tid]
    if seq_pk_upper && rval >= 0 && rval < est { est = rval + 1 }
    if lim >= 0 && lim < est { est = lim }
    var rows = sqlite_rows_with_cols(plan.fp_out_names, est)
    if lim == 0 { return rows }

    let no_del = db.tbl_has_deletes[tid] == 0
    var skipped: i64 = 0

    var bid = db.tbl_first_blk[tid]
    while bid >= 0 {
        let n = db.blk_count[bid]
        let rbase = db.blk_row_base[bid]
        let wbase = if wcol >= 0 { db.blk_cell_base[bid] + wcol * BLK_SIZE } else { 0 }
        var s: i64 = 0
        while s < n {
            if !no_del && db.row_alive[rbase + s] == 0 { s += 1; continue }
            if wcol >= 0 {
                if seq_pk_upper {
                    let pv = db.cell_vals[wbase + s]
                    if (wop == BOP_LE && pv > rval) || (wop == BOP_LT && pv >= rval) { return rows }
                } else if !fp_match_cell(db, params, wop, db.cell_tags[wbase + s], db.cell_vals[wbase + s], key) {
                    s += 1; continue
                }
            }
            if skipped < off { skipped += 1; s += 1; continue }
            fp_append_row_loc(db, mut rows, plan.fp_col_map, (bid << BLK_SHIFT) | s)
            if lim >= 0 && rows.nrows >= lim { return rows }
            s += 1
        }
        bid = db.blk_next[bid]
    }
    rows
}

// Stream matching PAX cells directly into JSON without materializing rows.
@hot
fn fp_exec_simple_scan_to_json(db: Sqlite, plan: SqlPlan, params: SqlParams) -> str {
    let tid = plan.fp_tid
    var lim: i64 = -1
    var off: i64 = 0
    if plan.limit_expr >= 0 {
        var lt_v = Vec.zeroed(1); var ls_v = Vec.zeroed(1)
        lim = fp_eval_rhs(plan.ep, params, plan.limit_expr, mut lt_v, mut ls_v)
    }
    if plan.offset_expr >= 0 {
        var ot_v = Vec.zeroed(1); var os_v = Vec.zeroed(1)
        off = fp_eval_rhs(plan.ep, params, plan.offset_expr, mut ot_v, mut os_v)
        if off < 0 { off = 0 }
    }
    if lim == 0 { return "[]" }

    let wcol = plan.fp_key_col
    let wop = plan.fp_key_op
    let key = fp_probe(db, plan, params)
    let rval = key.val
    let rt = key.tag
    let seq_pk_upper = wcol >= 0 && wcol == db.tbl_pk_col[tid] && db.tbl_seq_pk[tid] != 0 && rt == SQLITE_INT && (wop == BOP_LE || wop == BOP_LT)

    let nc = plan.fp_col_map.len()
    var koff = Vec.with_capacity(nc + 1)
    let kbuf = json_keys(plan.fp_out_names, 0, nc, mut koff)

    var est = db.tbl_row_count[tid]
    if seq_pk_upper && rval >= 0 && rval < est { est = rval + 1 }
    if lim >= 0 && lim < est { est = lim }
    var sb = StringBuilder.with_capacity(est * nc * 18 + 32)
    sb.push_byte(91) // [
    let no_del = db.tbl_has_deletes[tid] == 0
    var skipped: i64 = 0
    var emitted: i64 = 0
    let cmap = plan.fp_col_map

    var bid = db.tbl_first_blk[tid]
    while bid >= 0 {
        let n = db.blk_count[bid]
        let rbase = db.blk_row_base[bid]
        let cbase = db.blk_cell_base[bid]
        let wbase = if wcol >= 0 { cbase + wcol * BLK_SIZE } else { 0 }
        var s: i64 = 0
        while s < n {
            if !no_del && db.row_alive[rbase + s] == 0 { s += 1; continue }
            if wcol >= 0 {
                if seq_pk_upper {
                    let pv = db.cell_vals[wbase + s]
                    if (wop == BOP_LE && pv > rval) || (wop == BOP_LT && pv >= rval) {
                        sb.push_byte(93); return sb.finish()
                    }
                } else if !fp_match_cell(db, params, wop, db.cell_tags[wbase + s], db.cell_vals[wbase + s], key) {
                    s += 1; continue
                }
            }
            if skipped < off { skipped += 1; s += 1; continue }
            if emitted > 0 { sb.push_byte(44) }
            var c: i64 = 0
            while c < nc {
                json_push_key(mut sb, kbuf, koff[c], koff[c + 1])
                let tc = cmap[c]
                if tc == -2 {
                    sb.push_i64(db.row_ids[rbase + s])
                } else {
                    let idx = cbase + tc * BLK_SIZE + s
                    let t = db.cell_tags[idx]
                    if t == SQLITE_INT {
                        sb.push_i64(db.cell_vals[idx])
                    } else if t == SQLITE_REAL {
                        json.write_f64(mut sb, math.f64_from_bits(db.cell_vals[idx]))
                    } else if t == SQLITE_TEXT {
                        let v = db.cell_vals[idx]
                        if hint.unlikely(slab_ref_is_big(v)) {
                            let bi = v & SLAB_BIG_MASK
                            json_push_escaped(mut sb, db.big_blobs, db_big_at(db, bi), db.big_blob_len[bi])
                        } else {
                            json_push_escaped(mut sb, db.blob_arena, slab_ref_off(v), slab_ref_len(v))
                        }
                    } else if t == SQLITE_BLOB {
                        let b = db_read_slab_bytes(db, db.cell_vals[idx])
                        sb.push_byte(34); sb.push_str(enc.base64_encode_bytes(b)); sb.push_byte(34)
                    } else {
                        sb.push_str("null")
                    }
                }
                c += 1
            }
            if nc == 0 { sb.push_byte(123) }
            sb.push_byte(125) // }
            emitted += 1
            if lim >= 0 && emitted >= lim { sb.push_byte(93); return sb.finish() }
            s += 1
        }
        bid = db.blk_next[bid]
    }
    sb.push_byte(93) // ]
    sb.finish()
}

// Virtual query for `sqlite_master` / `sqlite_schema`
fn db_query_sqlite_schema(db: Sqlite, plan: SqlPlan) -> SqlRows {
    var roots = db.file_roots
    var indexes = db.index_roots
    if db.dirty {
        roots = Vec.new()
        indexes = Vec.new()
        let _ = sqlite_build_image(db, mut roots, mut indexes)
    }
    var cols = StrVec.with_capacity(5)
    cols.push("type"); cols.push("name"); cols.push("tbl_name"); cols.push("rootpage"); cols.push("sql")
    var rows = sqlite_rows_with_cols(cols, db.tbl_names.len() + db.idx_names.len() + 2)
    var tid: i64 = 0
    while tid < db.tbl_names.len() {
        if db.tbl_dropped[tid] == 0 {
            let tn = db.tbl_names.get(tid); let tsql = db.tbl_sql.get(tid)
            rows.tags.push(SQLITE_TEXT); rows.vals.push(slab_append_str(mut rows.slab, "table"))
            rows.tags.push(SQLITE_TEXT); rows.vals.push(slab_append_str(mut rows.slab, tn))
            rows.tags.push(SQLITE_TEXT); rows.vals.push(slab_append_str(mut rows.slab, tn))
            rows.tags.push(SQLITE_INT); rows.vals.push(roots[tid])
            rows.tags.push(SQLITE_TEXT); rows.vals.push(slab_append_str(mut rows.slab, tsql))
            rows.nrows += 1
        }
        tid += 1
    }
    var iid: i64 = 0
    while iid < db.idx_names.len() {
        if db.idx_dropped[iid] == 0 && db.tbl_dropped[db.idx_tid[iid]] == 0 {
            let iname = db.idx_names.get(iid)
            let tn = db.tbl_names.get(db.idx_tid[iid])
            let isql = db.idx_sql.get(iid)
            rows.tags.push(SQLITE_TEXT); rows.vals.push(slab_append_str(mut rows.slab, "index"))
            rows.tags.push(SQLITE_TEXT); rows.vals.push(slab_append_str(mut rows.slab, iname))
            rows.tags.push(SQLITE_TEXT); rows.vals.push(slab_append_str(mut rows.slab, tn))
            rows.tags.push(SQLITE_INT); rows.vals.push(indexes[iid])
            if str.len(isql) > 0 {
                rows.tags.push(SQLITE_TEXT); rows.vals.push(slab_append_str(mut rows.slab, isql))
            } else {
                rows.tags.push(SQLITE_NULL); rows.vals.push(0)
            }
            rows.nrows += 1
        }
        iid += 1
    }
    for v in 0..db.views.len() {
        if db.view_hidden[v] != 0 { continue }
        let view = db.views[v].plan
        meta_text(mut rows, "view")
        meta_text(mut rows, view.ddl_name)
        meta_text(mut rows, view.ddl_name)
        meta_int(mut rows, 0)
        meta_text(mut rows, view.sql)
        rows.nrows += 1
    }
    for t in 0..db.triggers.len() {
        if db.trigger_dropped[t] != 0 { continue }
        let trigger = db.triggers[t]
        meta_text(mut rows, "trigger")
        meta_text(mut rows, trigger.name)
        meta_text(mut rows, trigger.table)
        meta_int(mut rows, 0)
        meta_text(mut rows, trigger.sql)
        rows.nrows += 1
    }
    rows
}

// ===========================================================================
// 9. General SELECT Executor (JOINs w/ Hash Join, GROUP BY, HAVING, ORDER BY, DISTINCT)
// ===========================================================================

// Equal integers and reals must probe the same bucket. The final comparison
// still uses the full integer, including when two i64s round to one f64.
@inline
fn sql_join_number(tag: i64, v: i64) -> i64 {
    if tag == SQLITE_INT { return math.f64_to_bits(v as f64) }
    if math.f64_from_bits(v) == 0.0 { return 0 }
    v
}

// A hash probe can only depend on input rows that precede this JOIN.
// Expressions depending on the right row are evaluated by the general join.
fn ev_can_probe(ctx: EvalCtx, e: i64, right: i64) -> bool {
    let kind = ctx.ep.kind[e]
    if kind == EX_COL { return (ctx.columns[e] >> 32) < right }
    if kind == EX_BIN { return ev_can_probe(ctx, ctx.ep.b[e], right) && ev_can_probe(ctx, ctx.ep.c[e], right) }
    if kind == EX_UNARY { return ev_can_probe(ctx, ctx.ep.b[e], right) }
    if kind == EX_CAST || kind == EX_COLLATE { return ev_can_probe(ctx, ctx.ep.a[e], right) }
    kind == EX_PARAM || kind == EX_INT || kind == EX_REAL || kind == EX_STR || kind == EX_BLOB
}

// Bind sort keys once. A qualified reference must resolve to its actual
// source column even when several projected columns share the same name.
fn ev_sort_column(ctx: EvalCtx, raw_e: i64, rows: SqlRows, outputs: Vec[i64]) -> i64 {
    var e = raw_e
    while e >= 0 && ctx.ep.kind[e] == EX_COLLATE { e = ctx.ep.a[e] }
    if e < 0 { return -1 }
    if ctx.ep.kind[e] == EX_INT { return ctx.ep.a[e] - 1 }
    if ctx.ep.kind[e] != EX_COL { return -1 }
    if ctx.ep.s2.get(e) == "" && (ctx.columns.len() == 0 || (ctx.columns[e] & SQL_MERGED) == 0) {
        return rows.col_name_map.get_or(ctx.ep.s.get(e), -1)
    }
    let loc = ctx.columns[e]
    for i in 0..outputs.len() {
        let col = outputs[i]
        if col < 0 {
            if -col == loc { return i }
        } else if ctx.ep.kind[col] == EX_COL && ctx.columns[col] == loc { return i }
    }
    -1
}

fn ev_select_outputs(ctx: EvalCtx, plan: SqlPlan, mut out_exprs: Vec[i64], mut out_names: StrVec) {
    let db = ctx.db
    let nt = ctx.ntables
    var pi: i64 = 0
    while pi < plan.proj_exprs.len() {
        let pe = plan.proj_exprs[pi]
        if plan.ep.kind[pe] == EX_STAR {
            let star_tbl = plan.ep.s.get(pe)
            var ti: i64 = 0
            while ti < nt {
                if ev_matches_table(ctx, ti, star_tbl) {
                    let tid = ctx.tids[ti]
                    let cc = if tid < 0 { ev_relation(ctx, tid).ncols } else { db.tbl_col_count[tid] }
                    for ci in 0..cc {
                        var loc = (ti << 32) | (ci + 1)
                        if star_tbl == "" && ctx.joins != 0 {
                            if ctx.joins.hidden.contains(loc) { continue }
                            loc = ev_join_location(ctx, loc)
                        }
                        out_exprs.push(-loc)
                        if tid < 0 { out_names.push(ev_relation(ctx, tid).col_names.get(ci)) }
                        else { out_names.push(db.col_names.get(db.tbl_col_start[tid] + ci)) }
                    }
                }
                ti += 1
            }
        } else {
            out_exprs.push(pe)
            out_names.push(plan.proj_aliases.get(pi))
        }
        pi += 1
    }
}

// Recursive UNION uses a queue of whole rows. FIFO is implicit in the row
// index. An ORDER BY clause adds a stable min-heap of pending row indices,
// so it changes traversal order, not just the order of the finished result.
struct SqlWorkQueue {
    rows: SqlRows,
    head: i64,
    order: Vec[i64],
    desc: Vec[i64],
    heap: Vec[i64],
    seen: HashMap,
    links: Vec[i64],
    unique_from: i64,
    retain_rows: bool,
}

struct SqlRecursiveStep {
    right_outer: bool,
    index: SqlLookup,
    plan: SqlPlan,
    ctx: EvalCtx,
    outputs: Vec[i64],
    cursor: i64,
}

fn sql_take_hash(take h: HashMap) -> HashMap { h }

fn sql_free_queue(mut q: SqlWorkQueue) {
    if q.heap != 0 { let _heap = sql_take_values(take q.heap); q.heap = 0 as Vec[i64] }
    if q.seen != 0 { let _seen = sql_take_hash(take q.seen); q.seen = 0 as HashMap }
    if q.links != 0 { let _links = sql_take_values(take q.links); q.links = 0 as Vec[i64] }
    if q.order != 0 { let _order = sql_take_values(take q.order); q.order = 0 as Vec[i64] }
    if !q.retain_rows { sql_release_rows(mut q.rows) }
}

fn sql_queue_before(q: SqlWorkQueue, a: i64, b: i64) -> bool {
    let rows = q.rows
    for k in 0..q.order.len() {
        let i = a * rows.ncols + q.order[k]
        let j = b * rows.ncols + q.order[k]
        let ta = rows.tags[i]; let tb = rows.tags[j]
        let coll = (q.desc[k] >> 2) & 3
        let cmp = sql_cell_order_coll(ta, rows.vals[i], tb, rows.vals[j], rows.slab, coll)
        if cmp != 0 {
            var reverse = (q.desc[k] & 1) != 0
            if (q.desc[k] & 2) != 0 && (ta == SQLITE_NULL || tb == SQLITE_NULL) { reverse = !reverse }
            return if reverse { cmp > 0 } else { cmp < 0 }
        }
    }
    a < b
}

fn sql_queue_pop(mut q: SqlWorkQueue) -> i64 {
    let next = q.head
    q.head += 1
    if q.order.len() == 0 { return next }
    let row = q.heap[0]
    let end = q.heap.pop()
    let n = q.heap.len()
    if n > 0 {
        var i: i64 = 0
        while 2 * i + 1 < n {
            var child = 2 * i + 1
            if child + 1 < n && sql_queue_before(q, q.heap[child + 1], q.heap[child]) { child += 1 }
            if !sql_queue_before(q, q.heap[child], end) { break }
            q.heap[i] = q.heap[child]
            i = child
        }
        q.heap[i] = end
    }
    row
}

// Hash equality is only a candidate. Recheck every typed cell, including
// integer/real pairs above 2^53, NULLs, and BLOBs with embedded zeroes.
fn sql_row_hash(rows: SqlRows, r: i64) -> i64 {
    var key: i64 = 0
    for i in 0..rows.ncols {
        let idx = r * rows.ncols + i
        let t = rows.tags[idx]
        let v = rows.vals[idx]
        if t == SQLITE_TEXT || t == SQLITE_BLOB {
            let coll = if t == SQLITE_TEXT && rows.projection != 0 && rows.projection.collation != 0 && i < rows.projection.collation.len() { rows.projection.collation[i] & 3 } else { COLL_BINARY }
            key = hash.wyhash_u64(sql_coll_hash_slice(rows.slab, slab_ref_off(v), value_len(rows.slab, v), coll), key ^ t)
        } else if t == SQLITE_NULL { key = hash.wyhash_u64(0, key) }
        else { key = hash.wyhash_u64(sql_join_number(t, v), key ^ SQLITE_INT) }
    }
    key
}

fn sql_rows_equal(rows: SqlRows, a: i64, b: i64) -> bool {
    for i in 0..rows.ncols {
        let x = a * rows.ncols + i
        let y = b * rows.ncols + i
        let coll = if rows.projection != 0 && rows.projection.collation != 0 && i < rows.projection.collation.len() { rows.projection.collation[i] & 3 } else { COLL_BINARY }
        if sql_cell_order_coll(rows.tags[x], rows.vals[x], rows.tags[y], rows.vals[y], rows.slab, coll) != 0 { return false }
    }
    true
}

// A complete candidate occupies the final row. Reject duplicates before
// they can enter the queue, even if a previous copy has already been popped.
fn sql_queue_push(mut q: SqlWorkQueue, mark: i64, mut db: Sqlite) {
    let row = q.rows.nrows - 1
    if q.unique_from >= 0 {
        let h = sql_row_hash(q.rows, row)
        let first = q.seen.get_or(h, -1)
        var other = first
        while other >= q.unique_from {
            if sql_rows_equal(q.rows, other, row) {
                q.rows.nrows = row
                q.rows.tags.truncate(row * q.rows.ncols)
                for i in 0..q.rows.ncols { let _ = q.rows.vals.pop() }
                q.rows.slab.truncate(mark)
                return
            }
            other = q.links[other]
        }
        while q.links.len() < row { q.links.push(-1) }
        q.links.push(first)
        q.seen.insert(h, row)
    }
    // Limit the bytes retained by a runaway materialization, independent
    // of recursion depth. A finite sequence is not limited to 64 iterations.
    if q.rows.tags.len() * 9 + q.rows.slab.len() + q.heap.len() * 8 + q.links.len() * 8 > SQLITE_MAX_LENGTH {
        db_set_err(mut db, SQLITE_TOOBIG, "recursive query exceeds the materialization limit")
        return
    }
    if q.order.len() == 0 { return }
    var i = q.heap.len()
    q.heap.push(row)
    while i > 0 {
        let parent = (i - 1) >> 1
        let old = q.heap[parent]
        if !sql_queue_before(q, row, old) { break }
        q.heap[i] = old
        i = parent
    }
    q.heap[i] = row
}

fn sql_recursive_bind(mut ctx: EvalCtx, plan: SqlPlan, name: str, rows: SqlRows) -> i64 {
    var cursor: i64 = -1
    for slot in 0..(plan.join_tables.len() + 1) {
        let source = if slot == 0 { plan.table_name } else { plan.join_tables.get(slot - 1) }
        let alias = if slot == 0 { plan.table_alias } else { plan.join_aliases.get(slot - 1) }
        if source == name {
            cursor = slot
            ctx.relations.push(SqlRowsSlot { rows: sql_shared_rows(rows) })
            ctx.tids.push(-ctx.relations.len())
            ctx.aliases.push(alias)
            ctx.row_bids.push(0)
            ctx.row_slots.push(0)
            ctx.ntables += 1
        } else if !ev_bind_source(mut ctx, plan, slot, source, alias) { return -1 }
    }
    if !ev_bind_columns(mut ctx, plan) { return -1 }
    cursor
}

fn sql_row_matches(mut ctx: EvalCtx, expr: i64) -> bool {
    if expr < 0 { return true }
    ctx.tmp_slab.clear()
    db_big_relax(ctx.db)
    ev_eval(mut ctx, expr)
    ev_is_truthy(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
}

fn sql_project_row(mut ctx: EvalCtx, outputs: Vec[i64], mut dest: SqlRows) {
    ctx.tmp_slab.clear()
    db_big_relax(ctx.db)
    for k in 0..outputs.len() {
        ev_project(mut ctx, outputs[k])
        ev_push_to_rows(mut dest, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
    }
    dest.nrows += 1
}

// For the common graph walk, index the fixed relation once and reuse it
// across queue pops. Each collision chain keeps input order. The original
// predicate still verifies equality, so hash collisions cannot join rows.
struct SqlLookup {
    conversion: i64,
    coll: i64,
    probe: i64,
    heads: HashMap,
    locs: Vec[i64],
    next: Vec[i64],
}

// Apply the same conversion as ev_expr_cmp before hashing either side.
// The original typed cells remain available for the exact comparison.
fn sql_join_key(mut ctx: EvalCtx, conversion: i64, coll: i64) -> i64 {
    let t = ctx.out_tag
    let v = ctx.out_val
    let src = ctx.out_src
    if t == SQLITE_INT || t == SQLITE_REAL {
        if conversion == AFF_TEXT {
            let start = ctx.tmp_slab.len()
            ctx.tmp_slab.push_str(ev_to_str(ctx, t, v, src))
            let h = sql_coll_hash_slice(ctx.tmp_slab, start, ctx.tmp_slab.len() - start, coll)
            ctx.tmp_slab.truncate(start)
            return h ^ SQLITE_TEXT
        }
        return sql_join_number(t, v)
    }
    if conversion == AFF_INT && t == SQLITE_TEXT {
        let number = sql_numeric_text(ev_read_str(ctx, src, v), ev_value_len(ctx, src, v), AFF_INT, v, mut ctx.cast_tag)
        if ctx.cast_tag[0] != SQLITE_TEXT { return sql_join_number(ctx.cast_tag[0], number) }
    }
    let slab = if src == 2 { ctx.tmp_slab } else if src == 1 { ctx.params.slab }
        else if slab_ref_is_big(v) { ctx.db.big_blobs } else { ctx.db.blob_arena }
    let off = if src == 0 { db_slab_off(ctx.db, v) } else { slab_ref_off(v) }
    let eff = if t == SQLITE_TEXT { coll } else { COLL_BINARY }
    sql_coll_hash_slice(slab, off, ev_value_len(ctx, src, v), eff) ^ t
}

fn sql_recursive_index(mut ctx: EvalCtx, plan: SqlPlan, cursor: i64) -> SqlLookup {
    if ctx.ntables != 2 || plan.join_types[0] >= JOIN_RIGHT || (cursor == 1 && plan.join_types[0] == JOIN_LEFT) { return 0 as SqlLookup }
    if plan.join_ons[0] < 0 && ctx.joins.steps[0].keys.len() > 0 {
        let key = ctx.joins.steps[0].keys[0]
        if cursor == 0 { return sql_build_lookup(mut ctx, 1, key.right, key.left) }
        return sql_build_lookup(mut ctx, 0, key.left, key.right)
    }
    var predicate = plan.join_ons[0]
    if predicate < 0 && plan.join_types[0] != 1 { predicate = plan.where_expr }
    if predicate < 0 || ctx.ep.kind[predicate] != EX_BIN || ctx.ep.a[predicate] != BOP_EQ { return 0 as SqlLookup }
    let lhs = ctx.ep.b[predicate]
    let rhs = ctx.ep.c[predicate]
    if ctx.ep.kind[lhs] != EX_COL || ctx.ep.kind[rhs] != EX_COL { return 0 as SqlLookup }
    let a = ctx.columns[lhs] >> 32
    let b = ctx.columns[rhs] >> 32
    if a == b || a > 1 || b > 1 { return 0 as SqlLookup }
    let key = if a == cursor { rhs } else { lhs }
    return sql_build_lookup(mut ctx, 1 - cursor, key, if a == cursor { lhs } else { rhs })
}

@inline
fn ev_join_value(mut ctx: EvalCtx, ref: i64, through: i64) {
    if ref >= 0 { ev_eval(mut ctx, ref); return }
    let loc = ev_join_origin(ctx, -ref, through, true)
    ev_read_cell(mut ctx, ev_column_slot(loc), ev_column_ordinal(loc))
}

fn ev_join_matches(mut ctx: EvalCtx, step: SqlJoinStep) -> bool {
    if step.on >= 0 { return ctx.joins.skip_on[step.slot - 1] != 0 || sql_row_matches(mut ctx, step.on) }
    if step.keys.len() == 0 { return true }
    ctx.tmp_slab.clear()
    for i in 0..step.keys.len() {
        let key = step.keys[i]
        ev_join_value(mut ctx, key.left, step.slot)
        let t = ctx.out_tag; let v = ctx.out_val; let s = ctx.out_src
        if t == SQLITE_NULL { return false }
        ev_join_value(mut ctx, key.right, step.slot + 1)
        if ctx.out_tag == SQLITE_NULL || ev_affinity_cmp_coll(mut ctx, key.left_aff, key.right_aff,
            t, v, s, ctx.out_tag, ctx.out_val, ctx.out_src, key.coll) != 0 { return false }
    }
    true
}

fn ev_join_filter(mut ctx: EvalCtx, plan: SqlPlan) -> bool {
    if ctx.joins != 0 {
        for i in 0..ctx.joins.deferred.len() {
            if !sql_row_matches(mut ctx, ctx.joins.deferred[i]) { return false }
        }
    }
    sql_row_matches(mut ctx, plan.where_expr)
}

fn sql_join_hash(mut ctx: EvalCtx, step: SqlJoinStep, right: bool) -> i64 {
    ctx.tmp_slab.clear()
    var h: i64 = 0
    for i in 0..step.keys.len() {
        let key = step.keys[i]
        if right { ev_join_value(mut ctx, key.right, step.slot + 1) }
        else { ev_join_value(mut ctx, key.left, step.slot) }
        if ctx.out_tag == SQLITE_NULL { return 0 }
        let part = sql_join_key(mut ctx, if right { key.right_conv } else { key.left_conv }, key.coll)
        h = if i == 0 { part } else { hash.wyhash_u64(part, h) }
    }
    h
}

// Preserve the scan order and position of every right row, including NULL
// keys. Only non-NULL keys enter hash chains. A RIGHT/FULL join uses the
// same stable ordinals to emit unmatched rows after probing all left rows.
fn sql_join_index(mut ctx: EvalCtx, step: SqlJoinStep, scan: i64, fixed: i64) -> SqlLookup {
    let tid = ctx.tids[scan]
    let n = if fixed >= 0 { 1 } else if tid < 0 { ev_relation(ctx, tid).nrows } else { ctx.db.tbl_row_count[tid] }
    let indexed = step.keys.len() > 0
    let cap = if indexed { n + 1 } else { 1 }
    var idx = SqlLookup {
        conversion: if indexed { step.keys[0].left_conv } else { AFF_NONE },
        coll: if indexed { step.keys[0].coll } else { COLL_BINARY },
        probe: if indexed { step.keys[0].left } else { -1 },
        heads: HashMap.with_capacity(cap), locs: Vec.with_capacity(n), next: Vec.with_capacity(cap),
    }
    var tails = HashMap.with_capacity(cap)
    var bid = if tid < 0 { 0 } else { ctx.db.tbl_first_blk[tid] }
    while bid >= 0 {
        let count = if tid < 0 { n } else { ctx.db.blk_count[bid] }
        ctx.row_bids[scan] = bid
        for s in 0..count {
            if tid >= 0 && ctx.db.row_alive[ctx.db.blk_row_base[bid] + s] == 0 { continue }
            let slot = if fixed >= 0 { fixed } else { s }
            let pos = idx.locs.len()
            idx.locs.push((bid << BLK_SHIFT) | slot)
            if !indexed { continue }
            idx.next.push(-1)
            ctx.row_slots[scan] = slot
            let h = sql_join_hash(mut ctx, step, true)
            if ctx.out_tag == SQLITE_NULL { continue }
            let tail = tails.get_or(h, -1)
            if tail < 0 { idx.heads.insert(h, pos) }
            else { idx.next[tail] = pos }
            tails.insert(h, pos)
        }
        bid = if tid < 0 { -1 } else { ctx.db.blk_next[bid] }
    }
    idx
}

fn sql_build_lookup(mut ctx: EvalCtx, scan: i64, key: i64, probe: i64) -> SqlLookup {
    var keys = Vec[SqlJoinKey].new()
    keys.push(ev_join_key(ctx, probe, key, scan))
    sql_join_index(mut ctx, SqlJoinStep { keys: keys, slot: scan, kind: JOIN_INNER, on: -1 }, scan, -1)
}

fn ev_join_left(mut ctx: EvalCtx, tuples: Vec[i64], base: i64, width: i64) {
    for i in 0..width {
        let loc = tuples[base + i]
        ctx.row_bids[i] = if loc < 0 { -1 } else { loc >> BLK_SHIFT }
        ctx.row_slots[i] = if loc < 0 { 0 } else { loc & BLK_MASK }
    }
}

fn ev_join_append(mut out: Vec[i64], tuples: Vec[i64], base: i64, slot: i64, right: i64, nt: i64) {
    for i in 0..slot { out.push(if base < 0 { -1 } else { tuples[base + i] }) }
    out.push(right)
    for i in (slot + 1)..nt { out.push(-1) }
}

// Equality joins probe an input-order hash chain. Arbitrary ON conditions
// scan the same ordered location list. Recheck predicates for all candidates.
fn ev_execute_join(mut ctx: EvalCtx, step: SqlJoinStep, tuples: Vec[i64], fixed: i64) -> Vec[i64] {
    let slot = step.slot
    let nt = ctx.ntables
    let indexed = step.keys.len() > 0
    let preserve_left = step.kind == JOIN_LEFT || step.kind == JOIN_FULL
    let preserve_right = step.kind == JOIN_RIGHT || step.kind == JOIN_FULL
    var idx = sql_join_index(mut ctx, step, slot, fixed)
    defer { sql_close_lookup(mut idx) }
    var hits = Bytes.zeroed(if preserve_right { idx.locs.len() } else { 0 })
    var out = Vec.with_capacity(tuples.len() + nt)
    for row in 0..(tuples.len() / nt) {
        let base = row * nt
        ev_join_left(mut ctx, tuples, base, slot)
        var matched = false
        var pos: i64 = 0
        if indexed {
            let h = sql_join_hash(mut ctx, step, false)
            pos = if ctx.out_tag == SQLITE_NULL { -1 } else { idx.heads.get_or(h, -1) }
        }
        while pos >= 0 && pos < idx.locs.len() {
            let loc = idx.locs[pos]
            ctx.row_bids[slot] = loc >> BLK_SHIFT
            ctx.row_slots[slot] = loc & BLK_MASK
            if ev_join_matches(mut ctx, step) {
                matched = true
                if preserve_right { hits[pos] = 1 }
                ev_join_append(mut out, tuples, base, slot, loc, nt)
            }
            if ctx.db.last_code != SQLITE_OK { return out }
            pos = if indexed { idx.next[pos] } else { pos + 1 }
        }
        if !matched && preserve_left { ev_join_append(mut out, tuples, base, slot, -1, nt) }
    }
    if preserve_right {
        for pos in 0..idx.locs.len() {
            if hits[pos] == 0 { ev_join_append(mut out, tuples, -1, slot, idx.locs[pos], nt) }
        }
    }
    out
}

// A right-preserving recursive term must see the entire left relation for
// a queue pop before deciding whether the one recursive input row matched.
fn sql_recursive_outer(mut q: SqlWorkQueue, step: SqlRecursiveStep, mut ctx: EvalCtx, row: i64) {
    let nt = ctx.ntables
    var tuples = Vec.new()
    if step.cursor == 0 {
        tuples.push(row)
        for i in 1..nt { tuples.push(-1) }
    } else {
        let tid = ctx.tids[0]
        var bid = if tid < 0 { 0 } else { ctx.db.tbl_first_blk[tid] }
        while bid >= 0 {
            let n = if tid < 0 { ev_relation(ctx, tid).nrows } else { ctx.db.blk_count[bid] }
            for s in 0..n {
                if tid >= 0 && ctx.db.row_alive[ctx.db.blk_row_base[bid] + s] == 0 { continue }
                tuples.push((bid << BLK_SHIFT) | s)
                for i in 1..nt { tuples.push(-1) }
            }
            bid = if tid < 0 { -1 } else { ctx.db.blk_next[bid] }
        }
    }
    for i in 0..ctx.joins.steps.len() {
        let fixed = if step.cursor == i + 1 { row } else { -1 }
        tuples = ev_execute_join(mut ctx, ctx.joins.steps[i], tuples, fixed)
        if ctx.db.last_code != SQLITE_OK { return }
    }
    for i in 0..(tuples.len() / nt) {
        ev_join_left(mut ctx, tuples, i * nt, nt)
        sql_recursive_expand(mut q, step, mut ctx, nt, row)
    }
}

fn sql_recursive_probe(mut q: SqlWorkQueue, step: SqlRecursiveStep, mut ctx: EvalCtx, row: i64) {
    let idx = step.index
    let scan = 1 - step.cursor
    ctx.row_bids[step.cursor] = 0
    ctx.row_slots[step.cursor] = row
    ctx.tmp_slab.clear()
    ev_join_value(mut ctx, idx.probe, ctx.ntables)
    var matched = false
    if ctx.out_tag != SQLITE_NULL {
        var pos = idx.heads.get_or(sql_join_key(mut ctx, idx.conversion, idx.coll), -1)
        while pos >= 0 && ctx.db.last_code == SQLITE_OK {
            let loc = idx.locs[pos]
            ctx.row_bids[scan] = loc >> BLK_SHIFT
            ctx.row_slots[scan] = loc & BLK_MASK
            if ev_join_matches(mut ctx, ctx.joins.steps[0]) {
                matched = true
                sql_recursive_expand(mut q, step, mut ctx, 2, row)
            }
            pos = idx.next[pos]
        }
    }
    if !matched && step.plan.join_types[0] == 1 {
        ctx.row_bids[scan] = -1
        sql_recursive_expand(mut q, step, mut ctx, 2, row)
    }
}

fn sql_close_lookup(mut idx: SqlLookup) {
    if idx.heads != 0 { let _heads = sql_take_hash(take idx.heads); idx.heads = 0 as HashMap }
    if idx.locs != 0 { let _locs = sql_take_values(take idx.locs); idx.locs = 0 as Vec[i64] }
    if idx.next != 0 { let _next = sql_take_values(take idx.next); idx.next = 0 as Vec[i64] }
}

fn sql_close_steps(steps: Vec[SqlRecursiveStep]) {
    for i in 0..steps.len() {
        var idx = steps[i].index
        if idx != 0 { sql_close_lookup(mut idx) }
        var ctx = steps[i].ctx
        sql_drop_ctx(mut ctx)
    }
}

// One recursive input row per iteration. Only the number of sources in a
// single JOIN controls this call depth. The recursive CTE itself is iterative.
fn sql_recursive_expand(mut q: SqlWorkQueue, step: SqlRecursiveStep, mut ctx: EvalCtx, ti: i64, row: i64) {
    if ctx.db.last_code != SQLITE_OK { return }
    let plan = step.plan
    if ti == ctx.ntables {
        if !ev_join_filter(mut ctx, plan) { return }
        let mark = q.rows.slab.len()
        sql_project_row(mut ctx, step.outputs, mut q.rows)
        sql_queue_push(mut q, mark, mut ctx.db)
        return
    }
    let tid = ctx.tids[ti]
    var matched = false
    var bid = if tid < 0 { 0 } else { ctx.db.tbl_first_blk[tid] }
    while bid >= 0 && ctx.db.last_code == SQLITE_OK {
        let count = if ti == step.cursor { 1 } else if tid < 0 { ev_relation(ctx, tid).nrows }
            else { ctx.db.blk_count[bid] }
        for s in 0..count {
            if tid >= 0 && ctx.db.row_alive[ctx.db.blk_row_base[bid] + s] == 0 { continue }
            ctx.row_bids[ti] = bid
            ctx.row_slots[ti] = if ti == step.cursor { row } else { s }
            if ti > 0 && !ev_join_matches(mut ctx, ctx.joins.steps[ti - 1]) { continue }
            matched = true
            sql_recursive_expand(mut q, step, mut ctx, ti + 1, row)
            if ctx.db.last_code != SQLITE_OK { return }
        }
        bid = if tid < 0 { -1 } else { ctx.db.blk_next[bid] }
    }
    if !matched && ti > 0 && plan.join_types[ti - 1] == 1 {
        ctx.row_bids[ti] = -1
        sql_recursive_expand(mut q, step, mut ctx, ti + 1, row)
    }
}

fn sql_limit_value(mut ctx: EvalCtx, e: i64) -> i64 {
    if e < 0 { return -1 }
    ev_eval(mut ctx, e)
    if ctx.db.last_code != SQLITE_OK { return 0 }
    let v = ctx.out_val
    if ctx.out_tag == SQLITE_INT { return v }
    if ctx.out_tag == SQLITE_REAL {
        let f = math.f64_from_bits(v)
        if f >= -9223372036854775808.0 && f < 9223372036854775808.0 && (f as i64) as f64 == f { return f as i64 }
    }
    if ctx.out_tag == SQLITE_TEXT {
        var tag = Vec.zeroed(1)
        let n = sql_numeric_text(ev_read_str(ctx, ctx.out_src, v), ev_value_len(ctx, ctx.out_src, v), AFF_INT, v, mut tag)
        if tag[0] == SQLITE_INT { return n }
    }
    ev_failure(mut ctx, "datatype mismatch in LIMIT or OFFSET")
    0
}

// Compound ORDER BY expressions may match an output expression in any
// term. Compare parsed structure so whitespace and parentheses do not
// affect the match, and never evaluate it against an unrelated source row.
fn sql_same_expr(a: ExprPool, x: i64, b: ExprPool, y: i64) -> bool {
    if x < 0 || y < 0 { return x == y }
    let k = a.kind[x]
    if k != b.kind[y] || k == EX_STAR { return false }
    if k == EX_COLLATE { return a.b[x] == b.b[y] && sql_same_expr(a, a.a[x], b, b.a[y]) }
    if k >= EX_SUBQ { return false }
    if k == EX_NULL { return true }
    if k == EX_STR || k == EX_BLOB { return a.s.get(x) == b.s.get(y) }
    if k == EX_COL { return a.s.get(x) == b.s.get(y) && a.s2.get(x) == b.s2.get(y) }
    if k == EX_INT || k == EX_REAL || k == EX_PARAM { return a.a[x] == b.a[y] }
    if k == EX_CAST { return a.b[x] == b.b[y] && a.c[x] == b.c[y] && sql_same_expr(a, a.a[x], b, b.a[y]) }
    if k == EX_CALL {
        if a.s.get(x) != b.s.get(y) || a.b[x] != b.b[y] || a.c[x] != b.c[y] { return false }
        for i in 0..a.b[x] {
            if !sql_same_expr(a, a.list[a.a[x] + i], b, b.list[b.a[y] + i]) { return false }
        }
        return true
    }
    if k == EX_CASE {
        if a.c[x] != b.c[y] || !sql_same_expr(a, a.a[x], b, b.a[y]) || !sql_same_expr(a, a.d[x], b, b.d[y]) { return false }
        for i in 0..(a.c[x] * 2) {
            if !sql_same_expr(a, a.list[a.b[x] + i], b, b.list[b.b[y] + i]) { return false }
        }
        return true
    }
    if a.a[x] != b.a[y] || !sql_same_expr(a, a.b[x], b, b.b[y]) { return false }
    if k == EX_UNARY || k == EX_ISNULL { return true }
    if k == EX_IN {
        if a.d[x] < 0 || a.d[x] != b.d[y] { return false }
        for i in 0..a.d[x] {
            if !sql_same_expr(a, a.list[a.c[x] + i], b, b.list[b.c[y] + i]) { return false }
        }
        return true
    }
    if !sql_same_expr(a, a.c[x], b, b.c[y]) { return false }
    if k == EX_BETWEEN { return sql_same_expr(a, a.d[x], b, b.d[y]) }
    if k == EX_LIKE { return sql_same_expr(a, a.d[x] - 2, b, b.d[y] - 2) }
    k == EX_BIN
}

fn sql_compound_column(plan: SqlPlan, seed: SqlRows, raw_e: i64) -> i64 {
    var e = raw_e
    while e >= 0 && plan.ep.kind[e] == EX_COLLATE { e = plan.ep.a[e] }
    if e < 0 { return -1 }
    if plan.ep.kind[e] == EX_INT {
        let ord = plan.ep.a[e]
        return if ord > 0 && ord <= seed.ncols { ord - 1 } else { -1 }
    }
    let alias = if plan.ep.kind[e] == EX_COL { plan.ep.s.get(e) } else { "" }
    if alias != "" {
        let first = seed.col_name_map.get_or(alias, -1)
        if first >= 0 { return first }
    }
    for i in 0..plan.terms.len() {
        let term = plan.terms[i].plan
        if term.proj_exprs.len() != seed.ncols { continue }
        for k in 0..seed.ncols {
            if alias != "" && str_eq_ci(alias, term.proj_aliases.get(k)) { return k }
            if sql_same_expr(plan.ep, e, term.ep, term.proj_exprs[k]) { return k }
        }
    }
    -1
}

fn db_recursive_rows(mut db: Sqlite, entry: SqlCte, args: SqlParams, consumer: SqlPlan) -> SqlRows {
    let plan = entry.query
    let start = entry.recursive_start
    let params = sql_query_bindings(plan, args)
    defer { if plan.common != 0 { sql_release_scope(params.scope) } }
    if start == 0 || (plan.set_ops[start - 1] != SET_UNION && plan.set_ops[start - 1] != SET_ALL) {
        db_set_err(mut db, SQLITE_ERROR, "circular reference: " + entry.name)
        return sqlite_rows_empty()
    }
    let dedup = plan.set_ops[start - 1] == SET_UNION
    for i in start..plan.terms.len() {
        let term = plan.terms[i].plan
        if plan.set_ops[i - 1] != plan.set_ops[start - 1] || sql_source_count(term, entry.name) != 1 ||
           sql_nested_reference(term, entry.name) {
            db_set_err(mut db, SQLITE_ERROR, "invalid recursive references: " + entry.name)
            return sqlite_rows_empty()
        }
        if sp_window_count(term.ep) > 0 {
            db_set_err(mut db, SQLITE_ERROR, "recursive queries cannot use window functions")
            return sqlite_rows_empty()
        }
        var aggregate = term.fp_has_agg || term.group_exprs.len() != 0 || term.having_expr >= 0
        for e in 0..term.ep.kind.len() {
            if term.ep.kind[e] == EX_CALL && term.ep.d[e] > AGG_NONE && term.ep.d[e] <= AGG_GROUP_CONCAT {
                aggregate = true
                break
            }
        }
        if aggregate {
            db_set_err(mut db, SQLITE_ERROR, "recursive aggregate queries are unsupported")
            return sqlite_rows_empty()
        }
        if term.join_tables.len() >= 64 {
            db_set_err(mut db, SQLITE_ERROR, "too many tables in recursive JOIN")
            return sqlite_rows_empty()
        }
    }
    var limits = eval_ctx_new(db, plan.ep, params)
    defer { sql_drop_ctx(mut limits) }
    let limit = sql_limit_value(mut limits, plan.limit_expr)
    var skip = sql_limit_value(mut limits, plan.offset_expr)
    if db.last_code != SQLITE_OK { return sqlite_rows_empty() }

    // Evaluate all nonrecursive terms using the normal compound machinery.
    var seed = db_exec_select_general(mut db, plan.terms[0].plan, params)
    for i in 1..start {
        var rhs = db_exec_select_general(mut db, plan.terms[i].plan, params)
        if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
        if rhs.ncols != seed.ncols {
            db_set_err(mut db, SQLITE_ERROR, "compound SELECT terms have different column counts")
            return sqlite_rows_empty()
        }
        seed = sqlite_set_rows(take seed, rhs, plan.set_ops[i - 1])
        sql_release_rows(mut rhs)
    }
    if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
    defer { sql_release_rows(mut seed) }
    if entry.columns.len() > 0 && entry.columns.len() != seed.ncols {
        db_set_err(mut db, SQLITE_ERROR, "CTE column count does not match its query: " + entry.name)
        return sqlite_rows_empty()
    }
    let names = if entry.columns.len() > 0 { entry.columns } else { seed.col_names }
    var q = SqlWorkQueue {
        rows: sqlite_rows_with_cols(names, seed.nrows), head: 0, retain_rows: false,
        order: Vec.new(), desc: Vec.new(), heap: Vec.new(),
        seen: HashMap.new(), links: Vec.new(), unique_from: if dedup { 0 } else { -1 },
    }
    defer { sql_free_queue(mut q) }
    sql_unique_columns(mut q.rows)
    if seed.projection != 0 {
        q.rows.projection = SqlProjectionTypes {
            affinity: seed.projection.affinity.slice_copy(0, seed.ncols),
            collation: if seed.projection.collation != 0 { seed.projection.collation.slice_copy(0, seed.ncols) } else { Bytes.zeroed(seed.ncols) },
        }
    }
    for k in 0..plan.order_exprs.len() {
        let oe = plan.order_exprs[k]
        let col = sql_compound_column(plan, seed, oe)
        if col < 0 {
            db_set_err(mut db, SQLITE_ERROR, "ORDER BY does not match a recursive result column")
            return sqlite_rows_empty()
        }
        q.order.push(col)
        var coll = if plan.ep.kind[oe] == EX_COLLATE { plan.ep.b[oe] }
            else if seed.projection != 0 && seed.projection.collation != 0 && col < seed.projection.collation.len() { seed.projection.collation[col] & 3 }
            else { COLL_BINARY }
        if coll == 0 { coll = COLL_BINARY }
        q.desc.push(plan.order_desc[k] | (coll << 2))
    }

    // Compile source and column bindings once. Every iteration reuses the
    // same expression context and reads just its current work-queue row.
    var steps = Vec[SqlRecursiveStep].new()
    defer { sql_close_steps(steps) }
    for i in start..plan.terms.len() {
        let term = plan.terms[i].plan
        var ctx = eval_ctx_new(db, term.ep, params)
        let cursor = sql_recursive_bind(mut ctx, term, entry.name, q.rows)
        if cursor < 0 { return sqlite_rows_empty() }
        var exprs = Vec.new()
        var cols = StrVec.new()
        ev_select_outputs(ctx, term, mut exprs, mut cols)
        if exprs.len() != seed.ncols {
            db_set_err(mut db, SQLITE_ERROR, "recursive SELECT terms have different column counts")
            return sqlite_rows_empty()
        }
        let index = sql_recursive_index(mut ctx, term, cursor)
        var right_outer = false
        for j in 0..term.join_types.len() { if term.join_types[j] >= JOIN_RIGHT { right_outer = true; break } }
        steps.push(SqlRecursiveStep { plan: (__mem.ptr_of(term) as SqlPlan), ctx: (__mem.ptr_of(ctx) as EvalCtx), outputs: take exprs, cursor: cursor, index: index, right_outer: right_outer })
    }

    // Direct SELECTs with LIMIT can stop production as soon as the final
    // matching row is read, even if the UNION ALL source has no end.
    var reader = 0 as EvalCtx
    defer { sql_drop_ctx(mut reader) }
    var outputs = Vec.new()
    var cols = StrVec.new()
    var take_n: i64 = -1
    var drop_n: i64 = 0
    if consumer != 0 {
        reader = eval_ctx_new(db, consumer.ep, args)
        if sql_recursive_bind(mut reader, consumer, entry.name, q.rows) < 0 { return sqlite_rows_empty() }
        ev_select_outputs(reader, consumer, mut outputs, mut cols)
        take_n = sql_limit_value(mut reader, consumer.limit_expr)
        drop_n = sql_limit_value(mut reader, consumer.offset_expr)
    }
    // For a FIFO result without OFFSET, the queue itself already owns
    // the materialization in output order. Keep just the emitted prefix.
    let direct = consumer == 0 && q.order.len() == 0 && skip <= 0
    var out = if direct { sql_shared_rows(q.rows) }
        else { sqlite_rows_with_cols(if consumer != 0 { cols } else { q.rows.col_names }, seed.nrows) }
    if !direct && consumer == 0 && seed.projection != 0 {
        out.projection = SqlProjectionTypes {
            affinity: seed.projection.affinity.slice_copy(0, seed.ncols),
            collation: if seed.projection.collation != 0 { seed.projection.collation.slice_copy(0, seed.ncols) } else { Bytes.zeroed(seed.ncols) },
        }
    }
    if limit == 0 || take_n == 0 || db.last_code != SQLITE_OK {
        q.retain_rows = direct
        return out
    }
    for i in 0..seed.nrows {
        let mark = q.rows.slab.len()
        copy_row_between(seed, i, mut q.rows)
        sql_queue_push(mut q, mark, mut db)
        if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
    }

    var emitted: i64 = 0
    while q.head < q.rows.nrows && db.last_code == SQLITE_OK {
        let row = sql_queue_pop(mut q)
        if skip > 0 { skip -= 1 }
        else {
            emitted += 1
            if consumer == 0 {
                if !direct { copy_row_between(q.rows, row, mut out) }
            } else {
                reader.row_slots[0] = row
                if sql_row_matches(mut reader, consumer.where_expr) {
                    if drop_n > 0 { drop_n -= 1 }
                    else if consumer.query_id >= 0 && consumer.query_id == args.expr_id && args.expr_mode == QUERY_EXISTS {
                        out.nrows = 1
                        break
                    } else { sql_project_row(mut reader, outputs, mut out) }
                }
            }
            if emitted == limit || out.nrows == take_n { break }
        }
        for k in 0..steps.len() {
            let step = steps[k]
            var ctx = step.ctx
            if !dedup { q.unique_from = if step.plan.distinct { q.rows.nrows } else { -1 } }
            if step.right_outer { sql_recursive_outer(mut q, step, mut ctx, row) }
            else if step.index != 0 { sql_recursive_probe(mut q, step, mut ctx, row) }
            else { sql_recursive_expand(mut q, step, mut ctx, 0, row) }
        }
    }
    if direct {
        q.retain_rows = true
        out.nrows = emitted
        if emitted * out.ncols < out.tags.len() {
            out.tags.truncate(emitted * out.ncols)
            while out.vals.len() > out.tags.len() { let _ = out.vals.pop() }
        }
    }
    out
}

// A statement-local scan retains resolved columns, scratch vectors and
// (for read-only equality searches) an input-order index. Rebinding only
// changes the enclosing cursor. No row or lookup survives statement reset.
struct SqlQueryScan {
    ctx: EvalCtx,
    index: SqlLookup,
    outputs: Vec[i64],
    rows: SqlRows,
    skip: i64,
    limit: i64,
}

struct SqlScanSlot {
    scan: SqlQueryScan,
}

fn sql_take_scans(take v: Vec[SqlScanSlot]) -> Vec[SqlScanSlot] { v }

fn sql_close_scan(mut scan: SqlQueryScan) {
    if scan.index != 0 { sql_close_lookup(mut scan.index) }
    if scan.ctx.group != 0 {
        if scan.ctx.group.tuples != 0 { let _tuples = sql_take_values(take scan.ctx.group.tuples); scan.ctx.group.tuples = 0 as Vec[i64] }
        if scan.ctx.group.next != 0 { let _next = sql_take_values(take scan.ctx.group.next); scan.ctx.group.next = 0 as Vec[i64] }
    }
    if scan.outputs != 0 { let _outputs = sql_take_values(take scan.outputs); scan.outputs = 0 as Vec[i64] }
    if scan.ctx.cast_tag != 0 { let _cast = sql_take_values(take scan.ctx.cast_tag); scan.ctx.cast_tag = 0 as Vec[i64] }
    if scan.ctx.columns != 0 { let _columns = sql_take_values(take scan.ctx.columns); scan.ctx.columns = 0 as Vec[i64] }
    if scan.ctx.tids != 0 { let _tids = sql_take_values(take scan.ctx.tids); scan.ctx.tids = 0 as Vec[i64] }
    if scan.ctx.aliases != 0 { let _aliases = sql_take_names(take scan.ctx.aliases); scan.ctx.aliases = 0 as StrVec }
    if scan.ctx.row_bids != 0 { let _bids = sql_take_values(take scan.ctx.row_bids); scan.ctx.row_bids = 0 as Vec[i64] }
    if scan.ctx.row_slots != 0 { let _slots = sql_take_values(take scan.ctx.row_slots); scan.ctx.row_slots = 0 as Vec[i64] }
    if scan.ctx.tmp_slab != 0 { let _slab = sql_take_bytes(take scan.ctx.tmp_slab); scan.ctx.tmp_slab = 0 as Bytes }
    if scan.ctx.relations != 0 { let _relations = sql_take_cache(take scan.ctx.relations); scan.ctx.relations = 0 as Vec[SqlRowsSlot] }
    if scan.ctx.excl_tags != 0 { let _excl_tags = sql_take_values(take scan.ctx.excl_tags); scan.ctx.excl_tags = 0 as Vec[i64] }
    if scan.ctx.excl_vals != 0 { let _excl_vals = sql_take_values(take scan.ctx.excl_vals); scan.ctx.excl_vals = 0 as Vec[i64] }
}

fn sql_probe_affinity(ctx: EvalCtx, loc: i64) -> i64 {
    let frame = ev_column_frame(ctx, loc)
    let origin = ev_join_origin(frame, loc, frame.ntables, false)
    let tid = frame.tids[ev_column_slot(origin)]
    let col = ev_column_ordinal(origin)
    if tid < 0 {
        let types = ev_relation(frame, tid).projection
        if types != 0 && col >= 0 && col < types.affinity.len() { return types.affinity[col] }
        return AFF_NONE
    }
    if col < 0 { return AFF_INT }
    ctx.db.col_aff[ctx.db.tbl_col_start[tid] + col]
}

fn sql_probe_collation(ctx: EvalCtx, loc: i64) -> i64 {
    let frame = ev_column_frame(ctx, loc)
    let origin = ev_join_origin(frame, loc, frame.ntables, false)
    let tid = frame.tids[ev_column_slot(origin)]
    let col = ev_column_ordinal(origin)
    if tid < 0 {
        let types = ev_relation(frame, tid).projection
        if types != 0 && types.collation != 0 && col >= 0 && col < types.collation.len() { return types.collation[col] }
        return COLL_NONE
    }
    if col < 0 { return COLL_BINARY }
    db_col_coll(ctx.db, tid, col)
}

fn sql_project_types(mut rows: SqlRows, ctx: EvalCtx, outputs: Vec[i64]) {
    var types = Bytes.zeroed(outputs.len())
    var colls = Bytes.zeroed(outputs.len())
    for i in 0..outputs.len() {
        let e = outputs[i]
        let affinity = if e < 0 { sql_probe_affinity(ctx, -e) } else { ev_affinity(ctx, e) }
        if affinity > 0 { types[i] = affinity }
        let coll = if e < 0 { sql_probe_collation(ctx, -e) } else { ev_expr_coll(ctx, e) }
        if coll > 0 { colls[i] = coll }
    }
    rows.projection = SqlProjectionTypes { affinity: types, collation: colls }
}

fn sql_outer_lookup(mut ctx: EvalCtx, e: i64) -> SqlLookup {
    if e < 0 || ctx.ep.kind[e] != EX_BIN { return 0 as SqlLookup }
    let left = ctx.ep.b[e]
    let right = ctx.ep.c[e]
    if ctx.ep.a[e] == BOP_AND {
        let first = sql_outer_lookup(mut ctx, left)
        if first != 0 { return first }
        return sql_outer_lookup(mut ctx, right)
    }
    if ctx.ep.a[e] != BOP_EQ || ctx.ep.kind[left] != EX_COL || ctx.ep.kind[right] != EX_COL { return 0 as SqlLookup }
    let a = ctx.columns[left]
    let b = ctx.columns[right]
    if ((a >> 48) == 0) == ((b >> 48) == 0) { return 0 as SqlLookup }
    if (a >> 48) == 0 { return sql_build_lookup(mut ctx, 0, left, right) }
    sql_build_lookup(mut ctx, 0, right, left)
}

fn sql_scan_row(mut scan: SqlQueryScan, mut ctx: EvalCtx, plan: SqlPlan, loc: i64) -> bool {
    if ctx.ntables > 0 {
        ctx.row_bids[0] = loc >> BLK_SHIFT
        ctx.row_slots[0] = loc & BLK_MASK
    }
    if !sql_row_matches(mut ctx, plan.where_expr) { return ctx.db.last_code != SQLITE_OK }
    if plan.fp_has_agg {
        if ctx.params.expr_mode == QUERY_EXISTS && plan.having_expr < 0 { return true }
        let n = ctx.group.tuples.len()
        if n > 0 { ctx.group.next[n - 1] = n }
        ctx.group.tuples.push(loc)
        ctx.group.next.push(-1)
        return false
    }
    if scan.skip > 0 { scan.skip -= 1; return false }
    if ctx.params.expr_mode == QUERY_EXISTS { scan.rows.nrows = 1; return true }
    sql_project_row(mut ctx, scan.outputs, mut scan.rows)
    ctx.params.expr_mode == QUERY_SCALAR || scan.rows.nrows == scan.limit || ctx.db.last_code != SQLITE_OK
}

fn sql_scan_subquery(mut db: Sqlite, plan: SqlPlan, params: SqlParams) -> SqlRows {
    var results = params.results
    let id = plan.query_id
    var scan = results.scans[id].scan
    if scan == 0 {
        var bound = eval_ctx_new(db, plan.ep, params)
        if plan.table_name != "" && !ev_bind_source(mut bound, plan, 0, plan.table_name, plan.table_alias) {
            return sqlite_rows_empty()
        }
        if !ev_bind_columns(mut bound, plan) { return sqlite_rows_empty() }
        var names = StrVec.new()
        var outputs = Vec.new()
        ev_select_outputs(bound, plan, mut outputs, mut names)
        var index = 0 as SqlLookup
        if results.read_only && bound.ntables == 1 && bound.tids[0] >= 0 {
            index = sql_outer_lookup(mut bound, plan.where_expr)
        }
        if plan.fp_has_agg {
            bound.group = EvalGroup { tuples: Vec.new(), next: Vec.new(), head: -1, first: -1, active: false }
        }
        var created = SqlQueryScan {
            ctx: bound, index: index, outputs: outputs, rows: sqlite_rows_with_cols(names, 1), skip: 0, limit: -1,
        }
        sql_project_types(mut created.rows, created.ctx, created.outputs)
        results.scans[id] = SqlScanSlot { scan: (__mem.ptr_of(created) as SqlQueryScan) }
        scan = results.scans[id].scan
    }
    var ctx = scan.ctx
    ctx.params = (__mem.ptr_of(params) as SqlParams)
    ctx.level = results.depth
    ctx.tmp_slab.clear()
    scan.rows.nrows = 0
    scan.rows.vals.clear()
    scan.rows.tags.clear()
    scan.rows.slab.clear()
    scan.limit = sql_limit_value(mut ctx, plan.limit_expr)
    scan.skip = sql_limit_value(mut ctx, plan.offset_expr)
    if scan.limit == 0 || db.last_code != SQLITE_OK { return sql_shared_rows(scan.rows) }
    if plan.fp_has_agg {
        ctx.group.active = false
        ctx.group.tuples.clear()
        ctx.group.next.clear()
        if scan.skip > 0 { return sql_shared_rows(scan.rows) }
        if params.expr_mode == QUERY_EXISTS && plan.having_expr < 0 { scan.rows.nrows = 1; return sql_shared_rows(scan.rows) }
    }
    if ctx.ntables == 0 {
        let _ = sql_scan_row(mut scan, mut ctx, plan, 0)
    } else if scan.index != 0 {
        ev_eval(mut ctx, scan.index.probe)
        if ctx.out_tag != SQLITE_NULL {
            var pos = scan.index.heads.get_or(sql_join_key(mut ctx, scan.index.conversion, scan.index.coll), -1)
            while pos >= 0 {
                if sql_scan_row(mut scan, mut ctx, plan, scan.index.locs[pos]) { break }
                pos = scan.index.next[pos]
            }
        }
    } else {
        var bid = db.tbl_first_blk[ctx.tids[0]]
        var done = false
        while bid >= 0 && !done {
            for slot in 0..db.blk_count[bid] {
                if db.row_alive[db.blk_row_base[bid] + slot] == 0 { continue }
                if sql_scan_row(mut scan, mut ctx, plan, (bid << BLK_SHIFT) | slot) { done = true; break }
            }
            bid = db.blk_next[bid]
        }
    }
    if plan.fp_has_agg && db.last_code == SQLITE_OK {
        ctx.group.active = true
        ctx.group.head = if ctx.group.tuples.len() == 0 { -1 } else { 0 }
        ctx.group.first = ctx.group.head
        ev_group_row(mut ctx, ctx.group.head)
        if sql_row_matches(mut ctx, plan.having_expr) {
            if params.expr_mode == QUERY_EXISTS { scan.rows.nrows = 1 }
            else { sql_project_row(mut ctx, scan.outputs, mut scan.rows) }
        }
    }
    sql_shared_rows(scan.rows)
}

fn sql_exists_rows(mut ctx: EvalCtx, plan: SqlPlan, count: i64) -> SqlRows {
    let limit = sql_limit_value(mut ctx, plan.limit_expr)
    let skip = sql_limit_value(mut ctx, plan.offset_expr)
    var rows = sqlite_rows_empty()
    if limit != 0 && count > 0 && skip < count { rows.nrows = 1 }
    rows
}

// The result grid is indexed by the original row number, so scalar
// expressions can combine windows with different orderings. A grouped row
// stores the head of its aggregate chain instead of a physical tuple id.
struct SqlWindowData {
    values: SqlRows,
    row: i64,
    perm: Vec[i64],
    tuples: Vec[i64],
    groups: Vec[i64],
}

struct SqlWindowOrder {
    width: i64,
    tags: Vec[i64],
    vals: Vec[i64],
    coll: Vec[i64],
    slab: Bytes,
    sorted: Vec[i64],
}

fn sql_window_row(mut ctx: EvalCtx, row: i64) {
    ctx.window.row = row
    if ctx.group != 0 {
        let head = ctx.window.groups[row]
        ctx.group.head = head
        ctx.group.first = head
        ev_group_row(mut ctx, head)
    } else {
        for ti in 0..ctx.ntables {
            let loc = ctx.window.tuples[row * ctx.ntables + ti]
            ctx.row_bids[ti] = if loc < 0 { -1 } else { loc >> BLK_SHIFT }
            ctx.row_slots[ti] = if loc < 0 { 0 } else { loc & BLK_MASK }
        }
    }
    ctx.tmp_slab.clear()
}

fn sql_window_same_order(ep: ExprPool, a: SqlWindowSpec, b: SqlWindowSpec) -> bool {
    if a == 0 || a.order.len() != b.order.len() || a.partition.len() != b.partition.len() { return false }
    for i in 0..a.partition.len() {
        if a.partition[i] != b.partition[i] && !sql_same_expr(ep, a.partition[i], ep, b.partition[i]) { return false }
    }
    for i in 0..a.order.len() {
        if a.desc[i] != b.desc[i] { return false }
        if a.order[i] != b.order[i] && !sql_same_expr(ep, a.order[i], ep, b.order[i]) { return false }
    }
    true
}

fn sql_window_sort(mut ctx: EvalCtx, spec: SqlWindowSpec) -> SqlWindowOrder {
    let n = ctx.window.perm.len()
    let np = spec.partition.len()
    let width = np + spec.order.len()
    var keys = SqlWindowOrder {
        width: width, tags: Vec.with_capacity(n * width), vals: Vec.with_capacity(n * width),
        coll: Vec.with_capacity(width), slab: Bytes.new(), sorted: Vec.with_capacity(n),
    }
    if width == 0 { return keys }
    var desc = Vec.zeroed(width)
    for k in 0..width {
        let expr = if k < np { spec.partition[k] } else { spec.order[k - np] }
        let ec = ev_expr_coll(ctx, expr) & 3
        let c = if ec > 0 { ec } else { COLL_BINARY }
        keys.coll.push(c)
        let d = if k < np { 0 } else { spec.desc[k - np] }
        desc[k] = d | (c << 2)
    }
    for i in 0..n {
        sql_window_row(mut ctx, ctx.window.perm[i])
        keys.sorted.push(i)
        for k in 0..width {
            let expr = if k < np { spec.partition[k] } else { spec.order[k - np] }
            ev_eval(mut ctx, expr)
            keys.tags.push(ctx.out_tag)
            if ctx.out_tag == SQLITE_TEXT || ctx.out_tag == SQLITE_BLOB {
                keys.vals.push(ev_copy_value(mut keys.slab, ctx, ctx.out_src, ctx.out_val))
            } else { keys.vals.push(ctx.out_val) }
        }
    }
    sort_rows_by_keys(mut keys.sorted, width, keys.tags, keys.vals, keys.slab, desc)
    var ordered = Vec.with_capacity(n)
    for i in 0..n { ordered.push(ctx.window.perm[keys.sorted[i]]) }
    if ctx.window.perm != 0 { let _old = sql_take_values(take ctx.window.perm); ctx.window.perm = 0 as Vec[i64] }
    ctx.window.perm = take ordered
    keys
}

fn sql_free_window_order(mut keys: SqlWindowOrder) {
    if keys.tags != 0 { let _tags = sql_take_values(take keys.tags); keys.tags = 0 as Vec[i64] }
    if keys.vals != 0 { let _vals = sql_take_values(take keys.vals); keys.vals = 0 as Vec[i64] }
    if keys.coll != 0 { let _coll = sql_take_values(take keys.coll); keys.coll = 0 as Vec[i64] }
    if keys.slab != 0 { let _slab = sql_take_bytes(take keys.slab); keys.slab = 0 as Bytes }
    if keys.sorted != 0 { let _sorted = sql_take_values(take keys.sorted); keys.sorted = 0 as Vec[i64] }
}

fn sql_window_peers(keys: SqlWindowOrder, a: i64, b: i64, width: i64) -> bool {
    if width == 0 { return true }
    let x = keys.sorted[a] * keys.width
    let y = keys.sorted[b] * keys.width
    for k in 0..width {
        let c = if k < keys.coll.len() { keys.coll[k] } else { COLL_BINARY }
        if sql_cell_order_coll(keys.tags[x+k], keys.vals[x+k], keys.tags[y+k], keys.vals[y+k], keys.slab, c) != 0 { return false }
    }
    true
}

struct SqlFrameEdge {
    direction: i64,
    tag: i64,
    value: i64,
}

fn sql_frame_edge(mut ctx: EvalCtx, bound: SqlWindowBound, unit: i64) -> SqlFrameEdge {
    var tag = SQLITE_INT
    var v: i64 = 0
    if bound.expr >= 0 {
        ctx.tmp_slab.clear()
        db_big_relax(ctx.db)
        ev_eval(mut ctx, bound.expr)
        tag = ctx.out_tag
        v = ctx.out_val
        if tag == SQLITE_TEXT {
            v = sql_numeric_text(ev_read_str(ctx, ctx.out_src, v), ev_value_len(ctx, ctx.out_src, v), AFF_INT, v, mut ctx.cast_tag)
            tag = ctx.cast_tag[0]
        }
        if tag == SQLITE_REAL {
            let f = math.f64_from_bits(v)
            if f >= 0.0 && f < 9223372036854775808.0 && (f as i64) as f64 == f {
                tag = SQLITE_INT
                v = f as i64
            }
        }
        if !(tag == SQLITE_INT && v >= 0) && !(unit == WIN_RANGE && tag == SQLITE_REAL && math.f64_from_bits(v) >= 0.0) {
            ev_failure(mut ctx, "frame offset must be non-negative and integral for ROWS or GROUPS")
            v = 0
        }
    }
    SqlFrameEdge { direction: bound.direction, tag: tag, value: v }
}

// Search the ordered key for the first row at or beyond the frame edge.
// Preserve exact comparisons of integer keys outside binary64 precision.
fn sql_range_edge(keys: SqlWindowOrder, desc: i64, edge: SqlFrameEdge, row: i64, begin: i64, end: i64, peer: i64, upper: bool) -> i64 {
    let idx = keys.sorted[row] * keys.width + keys.width - 1
    let tag = keys.tags[idx]
    if tag != SQLITE_INT && tag != SQLITE_REAL { return peer }
    let value = keys.vals[idx]
    let add = (edge.direction > 0) != ((desc & 1) != 0)
    var bound = value
    var kind = SQLITE_REAL
    if tag == SQLITE_INT && edge.tag == SQLITE_INT {
        let delta = if add { edge.value } else { -edge.value }
        bound = bits.add_wrap(value, delta)
        if ((value ^ bound) & (delta ^ bound)) >= 0 { kind = SQLITE_INT }
    }
    if kind == SQLITE_REAL {
        let x = if tag == SQLITE_INT { value as f64 } else { math.f64_from_bits(value) }
        let d = if edge.tag == SQLITE_INT { edge.value as f64 } else { math.f64_from_bits(edge.value) }
        bound = math.f64_to_bits(if add { x + d } else { x - d })
    }
    var lo = begin
    var hi = end
    while lo < hi {
        let mid = lo + ((hi-lo) >> 1)
        let k = keys.sorted[mid] * keys.width + keys.width - 1
        let t = keys.tags[k]
        var cmp = sql_cell_order(t, keys.vals[k], kind, bound, keys.slab)
        if (desc & 1) != 0 { cmp = -cmp }
        if t == SQLITE_NULL && (desc & 2) != 0 { cmp = -cmp }
        if cmp < 0 || (upper && cmp == 0) { lo = mid + 1 } else { hi = mid }
    }
    lo
}

// Both endpoints are half-open array positions. Clamp before arithmetic
// so even a saturated SQL offset cannot wrap around to the opposite edge.
fn sql_frame_index(keys: SqlWindowOrder, spec: SqlWindowSpec, edge: SqlFrameEdge, peers: Vec[i64], g: i64, row: i64, upper: bool) -> i64 {
    let begin = peers[0]
    let end = peers[peers.len()-1]
    if edge.direction == -2 { return begin }
    if edge.direction == 2 { return end }
    let extra = if upper { 1 } else { 0 }
    if spec.unit == 0 || spec.unit == WIN_RANGE {
        let current = peers[g + extra]
        if edge.direction == 0 { return current }
        return sql_range_edge(keys, spec.desc[0], edge, row, begin, end, current, upper)
    }
    let grouped = spec.unit == WIN_GROUPS
    let x = if grouped { g } else { row }
    let l = if grouped { 0 } else { begin }
    let r = if grouped { peers.len()-1 } else { end }
    if edge.direction < 0 && edge.value > x - l { return begin }
    if edge.direction > 0 && edge.value >= r - x { return end }
    let pos = x + edge.direction * edge.value + extra
    if grouped { peers[pos] } else { pos }
}

fn sql_frame_excluded(mode: i64, row: i64, item: i64, first: i64, end: i64) -> bool {
    if mode == 1 { return row == item }
    if mode == 2 { return item >= first && item < end }
    if mode == 3 { return row != item && item >= first && item < end }
    false
}

fn sql_window_args(mut ctx: EvalCtx, call: SqlWindowSlot) -> SqlRows {
    let e = call.expr
    let argc = ctx.ep.b[e]
    let count = ctx.window.perm.len()
    var args = sqlite_rows_empty()
    args.ncols = if argc > 0 { argc } else { 1 }
    args.nrows = count
    if argc == 0 && ctx.ep.d[e] != AGG_COUNT_STAR { return args }
    for i in 0..count {
        sql_window_row(mut ctx, ctx.window.perm[i])
        let active = sql_row_matches(mut ctx, call.filter)
        for k in 0..args.ncols {
            if !active { ev_null(mut ctx) }
            else if argc == 0 { ev_int(mut ctx, 1) }
            else { ev_eval(mut ctx, ctx.ep.list[ctx.ep.a[e]+k]) }
            ev_push_to_rows(mut args, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
        }
    }
    args
}

fn sql_window_argument(mut ctx: EvalCtx, args: SqlRows, idx: i64, fallback: i64) -> i64 {
    let tag = args.tags[idx]
    let value = args.vals[idx]
    if tag == SQLITE_INT { return value }
    if tag == SQLITE_REAL {
        let f = math.f64_from_bits(value)
        if f >= -9223372036854775808.0 && f < 9223372036854775808.0 && (f as i64) as f64 == f { return f as i64 }
    }
    if tag == SQLITE_TEXT {
        let n = value_len(args.slab, value)
        let number = sql_numeric_text(args.slab.slice_str(slab_ref_off(value), n), n, AFF_INT, value, mut ctx.cast_tag)
        if ctx.cast_tag[0] == SQLITE_INT { return number }
    }
    fallback
}

fn sql_window_copy(mut output: SqlRows, dst: i64, args: SqlRows, src: i64) {
    if src < 0 { return }
    let tag = args.tags[src]
    let value = args.vals[src]
    output.tags[dst] = tag
    output.vals[dst] = if tag == SQLITE_TEXT || tag == SQLITE_BLOB { copy_value(mut output.slab, args.slab, value) } else { value }
}

fn sql_window_value(mut ctx: EvalCtx, args: SqlRows, code: i64, row: i64, lo: i64, hi: i64, peer: i64, after: i64, exclude: i64) -> i64 {
    var nth: i64 = 1
    if code == WIN_NTH {
        nth = sql_window_argument(mut ctx, args, row * args.ncols + 1, -1)
        if nth < 1 { ev_failure(mut ctx, "second argument to nth_value must be a positive integer"); return -1 }
    }
    if hi <= lo || nth > hi - lo { return -1 }
    if exclude == 0 { return if code == WIN_LAST { hi - 1 } else { lo + nth - 1 } }
    var pos = if code == WIN_LAST { hi - 1 } else { lo }
    while pos >= lo && pos < hi {
        if !sql_frame_excluded(exclude, row, pos, peer, after) {
            nth -= 1
            if nth == 0 { return pos }
        }
        pos += if code == WIN_LAST { -1 } else { 1 }
    }
    -1
}

// Moving counts and sums use inverse updates. Extrema maintain a deque of
// still-eligible input positions, so every position is added and dropped at
// most once as the frame advances.
struct SqlWindowAcc {
    count: i64,
    integer: i64,
    floating: bool,
    sum: f64,
    correction: f64,
    deque: Vec[i64],
    front: i64,
}

fn sql_window_reset(mut acc: SqlWindowAcc) {
    acc.count = 0
    acc.integer = 0
    acc.floating = false
    acc.sum = 0.0
    acc.correction = 0.0
    acc.deque.clear()
    acc.front = 0
}

fn sql_window_change(mut ctx: EvalCtx, mut acc: SqlWindowAcc, args: SqlRows, code: i64, item: i64, remove: bool, coll: i64) {
    var tag = args.tags[item]
    if tag == SQLITE_NULL { return }
    acc.count += if remove { -1 } else { 1 }
    if code == AGG_COUNT || code == AGG_COUNT_STAR { return }
    var v = args.vals[item]
    if code == AGG_MIN || code == AGG_MAX {
        if remove {
            if acc.front < acc.deque.len() && acc.deque[acc.front] == item { acc.front += 1 }
            return
        }
        while acc.deque.len() > acc.front {
            let last = acc.deque[acc.deque.len()-1]
            let cmp = sql_cell_order_coll(tag, v, args.tags[last], args.vals[last], args.slab, coll)
            if (code == AGG_MIN && cmp >= 0) || (code == AGG_MAX && cmp <= 0) { break }
            let _ = acc.deque.pop()
        }
        acc.deque.push(item)
        return
    }
    if tag == SQLITE_TEXT || tag == SQLITE_BLOB {
        let n = value_len(args.slab, v)
        let text = args.slab.slice_str(slab_ref_off(v), n)
        v = sql_numeric_text(text, n, AFF_INT, 0, mut ctx.cast_tag)
        tag = ctx.cast_tag[0]
        if tag == SQLITE_TEXT {
            tag = SQLITE_REAL
            v = sql_parse_number(text, n, AFF_REAL, 0, CAST_REAL, mut ctx.cast_tag)
        }
    }
    if tag == SQLITE_INT && !acc.floating {
        let old = acc.integer
        let next = if remove { bits.sub_wrap(old, v) } else { bits.add_wrap(old, v) }
        let overflow = if remove { ((old ^ next) & (old ^ v)) < 0 } else { ((old ^ next) & (v ^ next)) < 0 }
        if !overflow { acc.integer = next; return }
        if code == AGG_SUM { ev_failure(mut ctx, "integer overflow"); return }
    }
    if !acc.floating {
        acc.sum = acc.integer as f64
        acc.floating = true
    }
    let x = if tag == SQLITE_INT { v as f64 } else { math.f64_from_bits(v) }
    let delta = if remove { 0.0 - x } else { x }
    let next = acc.sum + delta
    let a = if acc.sum < 0.0 { 0.0 - acc.sum } else { acc.sum }
    let b = if delta < 0.0 { 0.0 - delta } else { delta }
    acc.correction += if a >= b { (acc.sum - next) + delta } else { (delta - next) + acc.sum }
    acc.sum = next
}

fn sql_window_result(mut out: SqlRows, dst: i64, acc: SqlWindowAcc, args: SqlRows, code: i64) {
    if code == AGG_COUNT || code == AGG_COUNT_STAR {
        out.tags[dst] = SQLITE_INT
        out.vals[dst] = acc.count
    } else if acc.count == 0 {
        if code == AGG_TOTAL { out.tags[dst] = SQLITE_REAL; out.vals[dst] = 0 }
    } else if code == AGG_MIN || code == AGG_MAX {
        sql_window_copy(mut out, dst, args, acc.deque[acc.front])
    } else if code == AGG_SUM && !acc.floating {
        out.tags[dst] = SQLITE_INT
        out.vals[dst] = acc.integer
    } else {
        let sum = if acc.floating { acc.sum + acc.correction } else { acc.integer as f64 }
        out.tags[dst] = SQLITE_REAL
        out.vals[dst] = math.f64_to_bits(if code == AGG_AVG { sum / (acc.count as f64) } else { sum })
    }
}

fn sql_window_append(mut ctx: EvalCtx, mut buf: Bytes, args: SqlRows, i: i64) {
    let tag = args.tags[i]
    let v = args.vals[i]
    if tag == SQLITE_TEXT || tag == SQLITE_BLOB {
        let n = value_len(args.slab, v)
        if n + buf.len() > SQLITE_MAX_LENGTH { ev_too_big(mut ctx); return }
        buf.push_bytes_slice(args.slab, slab_ref_off(v), n)
    } else if tag != SQLITE_NULL { buf.push_str(ev_to_str(ctx, tag, v, 0)) }
}

fn sql_window_concat(mut ctx: EvalCtx, args: SqlRows, dst: i64, lo: i64, hi: i64, row: i64, peer: i64, after: i64, exclude: i64) {
    var buf = Bytes.new()
    var any = false
    for item in lo..hi {
        let idx = item * args.ncols
        if args.tags[idx] == SQLITE_NULL || sql_frame_excluded(exclude, row, item, peer, after) { continue }
        if any {
            if args.ncols == 1 { buf.push(44) }
            else { sql_window_append(mut ctx, mut buf, args, idx + 1) }
        }
        sql_window_append(mut ctx, mut buf, args, idx)
        if ctx.db.last_code != SQLITE_OK { return }
        any = true
    }
    if any {
        ctx.window.values.tags[dst] = SQLITE_TEXT
        ctx.window.values.vals[dst] = slab_append(mut ctx.window.values.slab, buf, 0, buf.len())
    }
}

fn sql_window_compute_call(mut ctx: EvalCtx, keys: SqlWindowOrder, call: SqlWindowSlot) {
    let e = call.expr
    let spec = call.spec
    let code = ctx.ep.d[e]
    let col = ctx.ep.c[e]
    let n = ctx.window.perm.len()
    let width = ctx.window.values.ncols
    let argc = ctx.ep.b[e]
    let arg_coll = if argc >= 1 { let c = ev_expr_coll(ctx, ctx.ep.list[ctx.ep.a[e]]) & 3; if c > 0 { c } else { COLL_BINARY } } else { COLL_BINARY }
    var out = ctx.window.values
    var args = sql_window_args(mut ctx, call)
    defer { sql_release_rows(mut args) }
    if n == 0 || ctx.db.last_code != SQLITE_OK { return }
    let frame = code <= AGG_GROUP_CONCAT || code >= WIN_FIRST
    let start = if frame { sql_frame_edge(mut ctx, spec.first, spec.unit) } else { 0 as SqlFrameEdge }
    let stop = if frame { sql_frame_edge(mut ctx, spec.last, spec.unit) } else { 0 as SqlFrameEdge }
    if ctx.db.last_code != SQLITE_OK { return }
    var acc = SqlWindowAcc {
        count: 0, integer: 0, floating: false, sum: 0.0, correction: 0.0, deque: Vec.new(), front: 0,
    }
    defer { let _deque = sql_take_values(take acc.deque) }
    var peers = Vec.new()
    var begin: i64 = 0
    while begin < n && ctx.db.last_code == SQLITE_OK {
        peers.clear()
        peers.push(begin)
        var end = begin + 1
        while end < n && sql_window_peers(keys, begin, end, spec.partition.len()) {
            if !sql_window_peers(keys, end - 1, end, keys.width) { peers.push(end) }
            end += 1
        }
        peers.push(end)
        let size = end - begin
        var tiles: i64 = 0
        if code == WIN_NTILE {
            let tag = args.tags[begin]
            let value = args.vals[begin]
            if tag == SQLITE_INT { tiles = value }
            else if tag == SQLITE_REAL { tiles = math.f64_from_bits(value) as i64 }
            else if tag == SQLITE_TEXT || tag == SQLITE_BLOB {
                let n = value_len(args.slab, value)
                tiles = sql_parse_number(args.slab.slice_str(slab_ref_off(value), n), n, AFF_INT, 0, CAST_INTEGER, mut ctx.cast_tag)
            }
            if tiles < 1 { ev_failure(mut ctx, "argument of ntile must be a positive integer"); return }
        }
        sql_window_reset(mut acc)
        var group: i64 = 0
        var left = begin
        var right = begin
        var old_dst: i64 = -1
        for row in begin..end {
            if ctx.db.last_code != SQLITE_OK { return }
            if row >= peers[group+1] { group += 1 }
            let peer = peers[group]
            let after = peers[group+1]
            let dst = ctx.window.perm[row] * width + col
            if code >= WIN_ROW_NUMBER && code <= WIN_NTILE {
                let pos = row - begin
                out.tags[dst] = SQLITE_INT
                if code == WIN_ROW_NUMBER { out.vals[dst] = pos + 1 }
                else if code == WIN_RANK { out.vals[dst] = peer - begin + 1 }
                else if code == WIN_DENSE_RANK { out.vals[dst] = group + 1 }
                else if code == WIN_PERCENT_RANK {
                    out.tags[dst] = SQLITE_REAL
                    out.vals[dst] = math.f64_to_bits(if size == 1 { 0.0 } else { ((peer - begin) as f64) / ((size - 1) as f64) })
                } else if code == WIN_CUME_DIST {
                    out.tags[dst] = SQLITE_REAL
                    out.vals[dst] = math.f64_to_bits(((after - begin) as f64) / (size as f64))
                } else {
                    let q = size / tiles
                    let r = size % tiles
                    let split = (q + 1) * r
                    if pos < split { out.vals[dst] = pos / (q + 1) + 1 }
                    else { out.vals[dst] = r + (pos - split) / q + 1 }
                }
                continue
            }
            if code == WIN_LAG || code == WIN_LEAD {
                var offset: i64 = 1
                if argc > 1 {
                    let k = row * argc + 1
                    if args.tags[k] == SQLITE_TEXT || args.tags[k] == SQLITE_BLOB {
                        let v = args.vals[k]
                        let n = value_len(args.slab, v)
                        let text = args.slab.slice_str(slab_ref_off(v), n)
                        let x = math.f64_from_bits(sql_parse_number(text, n, AFF_REAL, 0, CAST_REAL, mut ctx.cast_tag))
                        offset = if x > (0.0 - (size as f64)) && x < (size as f64) && (x as i64) as f64 == x { x as i64 } else { size }
                    } else { offset = sql_window_argument(mut ctx, args, k, size) }
                }
                var src: i64 = -1
                if offset > -size && offset < size {
                    let target = if code == WIN_LAG { row - offset } else { row + offset }
                    if target >= begin && target < end { src = target * argc }
                }
                if src < 0 && argc == 3 { src = row * argc + 2 }
                sql_window_copy(mut out, dst, args, src)
                continue
            }
            let lo = sql_frame_index(keys, spec, start, peers, group, row, false)
            var hi = sql_frame_index(keys, spec, stop, peers, group, row, true)
            if hi < lo { hi = lo }
            if code >= WIN_FIRST {
                let index = sql_window_value(mut ctx, args, code, row, lo, hi, peer, after, spec.exclude)
                if index >= 0 { sql_window_copy(mut out, dst, args, index * argc) }
                continue
            }
            if old_dst >= 0 && spec.exclude == 0 && lo == left && hi == right {
                out.tags[dst] = out.tags[old_dst]
                out.vals[dst] = out.vals[old_dst]
                continue
            }
            if code == AGG_GROUP_CONCAT {
                sql_window_concat(mut ctx, args, dst, lo, hi, row, peer, after, spec.exclude)
            } else {
                if spec.exclude != 0 || lo < left || hi < right || lo >= right {
                    sql_window_reset(mut acc)
                    left = lo
                    right = lo
                }
                while left < lo {
                    sql_window_change(mut ctx, mut acc, args, code, left, true, arg_coll)
                    left += 1
                }
                while right < hi {
                    if !sql_frame_excluded(spec.exclude, row, right, peer, after) {
                        sql_window_change(mut ctx, mut acc, args, code, right, false, arg_coll)
                    }
                    right += 1
                }
                sql_window_result(mut out, dst, acc, args, code)
            }
            left = lo
            right = hi
            old_dst = dst
        }
        begin = end
    }
}

fn sql_compute_windows(mut ctx: EvalCtx, tuples: Vec[i64], groups: Vec[i64], count: i64) {
    let calls = ctx.ep.windows.calls
    let width = calls.len()
    let cells = count * width
    var values = SqlRows {
        projection: 0 as SqlProjectionTypes,
        ncols: width, nrows: count, tags: Bytes.zeroed(cells), vals: Vec.zeroed(cells),
        col_names: StrVec.new(), col_name_map: StrMap.new(), slab: Bytes.new(),
    }
    var perm = Vec.with_capacity(count)
    for i in 0..count { perm.push(i) }
    ctx.window = SqlWindowData { values: take values, row: 0, perm: take perm, tuples: (__mem.ptr_of(tuples) as Vec[i64]), groups: (__mem.ptr_of(groups) as Vec[i64]) }
    var previous = 0 as SqlWindowSpec
    var keys = 0 as SqlWindowOrder
    var i = width
    while i > 0 && ctx.db.last_code == SQLITE_OK {
        i -= 1
        let call = calls[i]
        if !sql_window_same_order(ctx.ep, previous, call.spec) {
            if keys != 0 { sql_free_window_order(mut keys) }
            keys = sql_window_sort(mut ctx, call.spec)
        }
        previous = call.spec
        sql_window_compute_call(mut ctx, keys, call)
    }
    if keys != 0 { sql_free_window_order(mut keys) }
}

fn sql_window_project(mut ctx: EvalCtx, mut rows: SqlRows, outputs: Vec[i64], tuples: Vec[i64], groups: Vec[i64], count: i64) {
    sql_compute_windows(mut ctx, tuples, groups, count)
    if ctx.db.last_code != SQLITE_OK { return }
    for r in 0..count {
        sql_window_row(mut ctx, ctx.window.perm[r])
        sql_project_row(mut ctx, outputs, mut rows)
        if ctx.db.last_code != SQLITE_OK { break }
    }
}

fn sql_window_cleanup(mut ctx: EvalCtx) {
    if ctx.window == 0 { return }
    sql_release_rows(mut ctx.window.values)
    if ctx.window.perm != 0 { let _perm = sql_take_values(take ctx.window.perm); ctx.window.perm = 0 as Vec[i64] }
}

// Collects all matching row-loc tuples across 1..N joined tables (uses O(N+M) Hash Join for equi-joins!)
fn db_exec_select_general(mut db: Sqlite, plan: SqlPlan, params: SqlParams) -> SqlRows {
    let mode = if plan.query_id >= 0 && plan.query_id == params.expr_id { params.expr_mode } else { 0 }
    db_exec_select_mode(mut db, plan, params, mode)
}

fn db_exec_select_mode(mut db: Sqlite, plan: SqlPlan, params: SqlParams, mode: i64) -> SqlRows {
    let exists = mode == QUERY_EXISTS
    let windowed = sp_window_count(plan.ep) > 0 && !exists
    if plan.val_row_starts.len() != 0 { return db_select_values(db, plan, params, mode) }
    if mode != 0 && plan.ep.windows == 0 && plan.query_id >= 0 && params.scope == 0 && plan.derived.len() == 0 && plan.join_tables.len() == 0 &&
       plan.group_exprs.len() == 0 && (plan.having_expr < 0 || plan.fp_has_agg) &&
       (exists || (plan.order_exprs.len() == 0 && !plan.distinct)) &&
       (plan.table_name == "" || db_find_table(db, plan.table_name) >= 0) {
        return sql_scan_subquery(mut db, plan, params)
    }
    // 1. Table-less SELECT (e.g. `SELECT 1 + 2, UPPER('grace')`)
    if str.len(plan.table_name) == 0 && plan.derived.len() == 0 {
        var rows = sqlite_rows_with_cols(plan.proj_aliases, 1)
        var ctx = eval_ctx_new(db, plan.ep, params)
        defer { sql_drop_ctx(mut ctx) }
        if !ev_bind_columns(mut ctx, plan) { return sqlite_rows_empty() }
        if mode != QUERY_EXISTS { sql_project_types(mut rows, ctx, plan.proj_exprs) }
        var has_row = true
        if plan.where_expr >= 0 {
            ev_eval(mut ctx, plan.where_expr)
            has_row = ev_is_truthy(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
        }
        if plan.fp_has_agg {
            var links = Vec[i64].new()
            links.push(-1)
            ctx.group = EvalGroup {
                next: (__mem.ptr_of(links) as Vec), tuples: links, head: if has_row { 0 } else { -1 }, first: -1, active: true,
            }
        } else if !has_row { return rows }
        if exists { return sql_exists_rows(mut ctx, plan, 1) }
        if windowed {
            var group = Vec.new()
            group.push(if has_row { 0 } else { -1 })
            sql_window_project(mut ctx, mut rows, plan.proj_exprs, Vec.new(), group, 1)
            sql_window_cleanup(mut ctx)
            return sqlite_limit_rows(take rows, plan, mut ctx)
        }
        var i: i64 = 0
        while i < plan.proj_exprs.len() {
            ev_eval(mut ctx, plan.proj_exprs[i])
            ev_push_to_rows(mut rows, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
            i += 1
        }
        rows.nrows = 1
        return sqlite_limit_rows(take rows, plan, mut ctx)
    }
    if plan.ep.windows == 0 && plan.common != 0 && plan.limit_expr >= 0 && plan.join_tables.len() == 0 &&
       plan.order_exprs.len() == 0 && plan.group_exprs.len() == 0 && plan.ep.queries.len() == 0 &&
       !plan.distinct && !plan.fp_has_agg && plan.having_expr < 0 {
        let id = plan.common.names.get_or(plan.table_name, -1)
        if id >= 0 && plan.common.entries[id].recursive_start >= 0 {
            return db_recursive_entry(mut db, plan.common.entries[id], params, plan)
        }
    }
    var ctx = eval_ctx_new(db, plan.ep, params)
    defer { sql_drop_ctx(mut ctx) }
    defer { if windowed { sql_window_cleanup(mut ctx) } }
    if !ev_bind_source(mut ctx, plan, 0, plan.table_name, plan.table_alias) { return sqlite_rows_empty() }
    let tid0 = ctx.tids[0]
    let nj = plan.join_tables.len()
    for ji in 0..nj {
        if !ev_bind_source(mut ctx, plan, ji + 1, plan.join_tables.get(ji), plan.join_aliases.get(ji)) {
            return sqlite_rows_empty()
        }
    }
    if !ev_bind_columns(mut ctx, plan) { return sqlite_rows_empty() }
    let nt = ctx.ntables
    let source_count = if tid0 < 0 { ev_relation(ctx, tid0).nrows } else { db.tbl_row_count[tid0] }
    // Each location packs a block number and slot. A materialized row
    // already has the same numbering and needs no persistent row id.
    let composite = plan.fp_multi.len() > 0 && plan.fp_tid == tid0 && nj == 0
    var tuples = Vec.with_capacity(if composite { 8 } else { (source_count + 1) * nt })
    if composite { sql_composite_scan(mut ctx, plan, mut tuples) }
    var bid = if composite { -1 } else if tid0 < 0 { 0 } else { db.tbl_first_blk[tid0] }
    while bid >= 0 {
        let cnt = if tid0 < 0 { source_count } else { db.blk_count[bid] }
        let rbase = if tid0 < 0 { 0 } else { db.blk_row_base[bid] }
        var s: i64 = 0
        while s < cnt {
            if tid0 < 0 || db.row_alive[rbase + s] != 0 {
                let loc = (bid << BLK_SHIFT) | s
                if nj == 0 && plan.where_expr >= 0 {
                    ctx.row_bids[0] = bid; ctx.row_slots[0] = s
                    ctx.tmp_slab.clear()
                    db_big_relax(ctx.db)
                    ev_eval(mut ctx, plan.where_expr)
                    if !ev_is_truthy(ctx, ctx.out_tag, ctx.out_val, ctx.out_src) { s += 1; continue }
                }
                tuples.push(loc)
                var pad: i64 = 1
                while pad < nt { tuples.push(-1); pad += 1 }
            }
            s += 1
        }
        bid = if tid0 < 0 { -1 } else { db.blk_next[bid] }
    }

    for ji in 0..nj {
        tuples = ev_execute_join(mut ctx, ctx.joins.steps[ji], tuples, -1)
        if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
    }

    // Apply WHERE filter for joined queries
    if nj > 0 && (plan.where_expr >= 0 || ctx.joins.deferred.len() > 0) {
        let cur_n = tuples.len() / nt
        var filt = Vec.with_capacity(tuples.len())
        var ri: i64 = 0
        while ri < cur_n {
            var ti: i64 = 0
            while ti < nt {
                let loc = tuples[ri * nt + ti]
                ctx.row_bids[ti] = if loc >= 0 { loc >> BLK_SHIFT } else { -1 }
                ctx.row_slots[ti] = if loc >= 0 { loc & BLK_MASK } else { 0 }
                ti += 1
            }
            if ev_join_filter(mut ctx, plan) {
                ti = 0
                while ti < nt { filt.push(tuples[ri * nt + ti]); ti += 1 }
            }
            ri += 1
        }
        tuples = filt
    }

    // Expand projection list (`*` and `alias.*`)
    var out_exprs = Vec.with_capacity(plan.proj_exprs.len() + 4)
    var out_names = StrVec.with_capacity(plan.proj_exprs.len() + 4)
    ev_select_outputs(ctx, plan, mut out_exprs, mut out_names)

    let n_tuples = tuples.len() / nt
    if exists && plan.group_exprs.len() == 0 && !plan.fp_has_agg { return sql_exists_rows(mut ctx, plan, n_tuples) }
    let n_out = out_exprs.len()
    var rows = sqlite_rows_with_cols(out_names, if n_tuples < 16 { 16 } else { n_tuples })
    if mode != QUERY_EXISTS { sql_project_types(mut rows, ctx, out_exprs) }

    // Keep the visible group heads alive until final ORDER BY evaluation.
    var visible = Vec.new()
    // 2. GROUP BY or Aggregate query
    if plan.group_exprs.len() > 0 || plan.fp_has_agg {
        // Group tuple indices by GROUP BY key string (single group "" if no GROUP BY)
        var grp_map = StrMap.with_capacity(32)
        var grp_head = Vec.with_capacity(32)
        var grp_next = Vec.with_capacity(n_tuples + 1)
        var grp_tail = Vec.with_capacity(32)

        // Iterate in scan order, including for GROUP_CONCAT and mixed
        // expressions that also use the group's first row.
        if plan.group_exprs.len() == 0 {
            grp_head.push(if n_tuples == 0 { -1 } else { 0 })
            for ri in 0..n_tuples { grp_next.push(if ri + 1 < n_tuples { ri + 1 } else { -1 }) }
        } else {
            var ri: i64 = 0
            while ri < n_tuples { grp_next.push(-1); ri += 1 }
            ri = 0
            while ri < n_tuples {
                var ti: i64 = 0
                while ti < nt {
                    let loc = tuples[ri * nt + ti]
                    ctx.row_bids[ti] = if loc >= 0 { loc >> BLK_SHIFT } else { -1 }
                    ctx.row_slots[ti] = if loc >= 0 { loc & BLK_MASK } else { 0 }
                    ti += 1
                }
                ctx.tmp_slab.clear()
                db_big_relax(ctx.db)
                var ksb = StringBuilder.with_capacity(32)
                var gi: i64 = 0
                while gi < plan.group_exprs.len() {
                    if gi > 0 { ksb.push_byte(31) }
                    let ge = plan.group_exprs[gi]
                    ev_eval(mut ctx, ge)
                    ksb.push_i64(ctx.out_tag); ksb.push_byte(58)
                    if ctx.out_tag != SQLITE_NULL {
                        if ctx.out_tag == SQLITE_BLOB {
                            ksb.push_str(enc.hex_encode_bytes(ev_read_bytes(ctx, ctx.out_src, ctx.out_val)))
                        } else if ctx.out_tag == SQLITE_TEXT {
                            let gc = ev_expr_coll(ctx, ge) & 3
                            ksb.push_str(sql_coll_norm_str(ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src), if gc > 0 { gc } else { COLL_BINARY }))
                        } else {
                            ksb.push_str(ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src))
                        }
                    }
                    gi += 1
                }
                let gkey = ksb.finish()
                var gid = grp_map.get_or(gkey, -1)
                if gid < 0 {
                    gid = grp_head.len()
                    grp_map.insert(gkey, gid)
                    grp_head.push(ri)
                    grp_tail.push(ri)
                } else {
                    grp_next[grp_tail[gid]] = ri
                    grp_tail[gid] = ri
                }
                ri += 1
            }
        }

        // Evaluate each group's projections + HAVING
        ctx.group = EvalGroup { tuples: (__mem.ptr_of(tuples) as Vec[i64]), next: grp_next, head: -1, first: -1, active: true }
        var gid: i64 = 0
        while gid < grp_head.len() {
            ctx.tmp_slab.clear()
            db_big_relax(ctx.db)
            ctx.group.head = grp_head[gid]
            ctx.group.first = grp_head[gid]
            ev_group_row(mut ctx, grp_head[gid])
            // Check HAVING if present (using simple aggregate evaluation on group)
            if plan.having_expr >= 0 {
                ev_eval(mut ctx, plan.having_expr)
                if !ev_is_truthy(ctx, ctx.out_tag, ctx.out_val, ctx.out_src) {
                    gid += 1; continue
                }
            }
            if windowed { visible.push(grp_head[gid]); gid += 1; continue }
            var oi: i64 = 0
            while !exists && oi < n_out {
                ev_project(mut ctx, out_exprs[oi])
                ev_push_to_rows(mut rows, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
                oi += 1
            }
            rows.nrows += 1
            gid += 1
        }
        if windowed { sql_window_project(mut ctx, mut rows, out_exprs, tuples, visible, visible.len()) }
    } else if windowed {
        sql_window_project(mut ctx, mut rows, out_exprs, tuples, Vec.new(), n_tuples)
    } else {
        // 3. Regular (non-aggregate) query: materialize rows (with ORDER BY keys if needed!)
        var ri: i64 = 0
        while ri < n_tuples {
            var ti: i64 = 0
            while ti < nt {
                let loc = tuples[ri * nt + ti]
                ctx.row_bids[ti] = if loc >= 0 { loc >> BLK_SHIFT } else { -1 }
                ctx.row_slots[ti] = if loc >= 0 { loc & BLK_MASK } else { 0 }
                ti += 1
            }
            ctx.tmp_slab.clear()
            db_big_relax(ctx.db)
            var oi: i64 = 0
            while oi < n_out {
                ev_project(mut ctx, out_exprs[oi])
                ev_push_to_rows(mut rows, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
                oi += 1
            }
            rows.nrows += 1
            ri += 1
        }
    }

    if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
    if exists { return sql_exists_rows(mut ctx, plan, rows.nrows) }
    if plan.distinct && rows.nrows > 1 {
        rows = sqlite_set_rows(take rows, sqlite_rows_empty(), SET_DISTINCT)
    }

    // 5. ORDER BY sorting
    if plan.order_exprs.len() > 0 && rows.nrows > 1 {
        let nr = rows.nrows
        let n_ord = plan.order_exprs.len()
        var sort_columns = Vec.with_capacity(n_ord)
        var eff_desc = Vec.with_capacity(n_ord)
        for i in 0..n_ord {
            let oe = plan.order_exprs[i]
            let col = ev_sort_column(ctx, oe, rows, out_exprs)
            sort_columns.push(col)
            var coll = COLL_NONE
            if plan.ep.kind[oe] == EX_COLLATE { coll = plan.ep.b[oe] }
            else if col >= 0 && col < rows.ncols && rows.projection != 0 && rows.projection.collation != 0 && col < rows.projection.collation.len() {
                coll = rows.projection.collation[col] & 3
            }
            if coll == COLL_NONE { coll = ev_expr_coll(ctx, oe) & 3 }
            if coll == COLL_NONE { coll = COLL_BINARY }
            eff_desc.push(plan.order_desc[i] | (coll << 2))
        }
        // Evaluate order keys for each output row
        var key_tags = Vec.with_capacity(nr * n_ord)
        var key_vals = Vec.with_capacity(nr * n_ord)
        var key_slab = Bytes.with_capacity(nr * 16)
        var r: i64 = 0
        while r < nr {
            var oi: i64 = 0
            while oi < n_ord {
                let oe = plan.order_exprs[oi]
                var resolved = false
                let col = sort_columns[oi]
                if col >= 0 && col < rows.ncols {
                    let idx = r * rows.ncols + col
                    let t = rows.tags[idx]; let v = rows.vals[idx]
                    key_tags.push(t)
                    if t == SQLITE_TEXT || t == SQLITE_BLOB {
                        key_vals.push(copy_value(mut key_slab, rows.slab, v))
                    } else { key_vals.push(v) }
                    resolved = true
                }
                if !resolved && (windowed || (r < n_tuples && plan.group_exprs.len() == 0 && !plan.fp_has_agg)) {
                    if windowed { sql_window_row(mut ctx, ctx.window.perm[r]) }
                    else {
                        var ti: i64 = 0
                        while ti < nt {
                            let loc = tuples[r * nt + ti]
                            ctx.row_bids[ti] = if loc >= 0 { loc >> BLK_SHIFT } else { -1 }
                            ctx.row_slots[ti] = if loc >= 0 { loc & BLK_MASK } else { 0 }
                            ti += 1
                        }
                        ctx.tmp_slab.clear()
                        db_big_relax(ctx.db)
                    }
                    ev_eval(mut ctx, oe)
                    key_tags.push(ctx.out_tag)
                    if ctx.out_tag == SQLITE_TEXT || ctx.out_tag == SQLITE_BLOB {
                        key_vals.push(ev_copy_value(mut key_slab, ctx, ctx.out_src, ctx.out_val))
                    } else { key_vals.push(ctx.out_val) }
                    resolved = true
                }
                if !resolved { key_tags.push(SQLITE_NULL); key_vals.push(0) }
                oi += 1
            }
            r += 1
        }
        var perm = Vec.with_capacity(nr)
        r = 0
        while r < nr { perm.push(r); r += 1 }
        sort_rows_by_keys(mut perm, n_ord, key_tags, key_vals, key_slab, eff_desc)
        var sorted_rows = sqlite_rows_with_cols(out_names, nr)
        sorted_rows.projection = (__mem.ptr_of(rows.projection) as SqlProjectionTypes)
        r = 0
        while r < nr {
            copy_row_between(rows, perm[r], mut sorted_rows)
            r += 1
        }
        sql_replace_rows(mut rows, sorted_rows)
        rows = sorted_rows
    }

    sqlite_limit_rows(take rows, plan, mut ctx)
}

fn sqlite_limit_rows(take input: SqlRows, plan: SqlPlan, mut ctx: EvalCtx) -> SqlRows {
    var rows = take input
    // 6. LIMIT / OFFSET slicing
    if plan.limit_expr >= 0 || plan.offset_expr >= 0 {
        var lim: i64 = rows.nrows
        var off: i64 = 0
        if plan.limit_expr >= 0 {
            ev_eval(mut ctx, plan.limit_expr)
            lim = ev_to_i64(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
            if lim < 0 { lim = rows.nrows }
        }
        if plan.offset_expr >= 0 {
            ev_eval(mut ctx, plan.offset_expr)
            off = ev_to_i64(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
            if off < 0 { off = 0 }
        }
        if off > 0 || lim < rows.nrows {
            if off > rows.nrows { off = rows.nrows }
            let end = if lim > rows.nrows - off { rows.nrows } else { off + lim }
            var sliced = sqlite_rows_with_cols(rows.col_names, end - off)
            sliced.projection = (__mem.ptr_of(rows.projection) as SqlProjectionTypes)
            var r = off
            while r < end {
                copy_row_between(rows, r, mut sliced)
                r += 1
            }
            sql_replace_rows(mut rows, sliced)
            rows = sliced
        }
    }
    rows
}

// Set operations compare typed cells, including embedded NULs in blobs.
// The sorted permutation also gives SQLite's key order for distinct sets.
fn sqlite_set_rows(take left: SqlRows, right: SqlRows, op: i64) -> SqlRows {
    var rows = take left
    let boundary = rows.nrows
    for r in 0..right.nrows { copy_row_between(right, r, mut rows) }
    if op == SET_ALL || rows.nrows == 0 { return rows }
    var order = Vec.with_capacity(rows.nrows)
    var tags = Vec.with_capacity(rows.tags.len())
    for i in 0..rows.tags.len() { tags.push(rows.tags[i]) }
    for i in 0..rows.nrows { order.push(i) }
    var desc = Vec.zeroed(rows.ncols)
    for c in 0..rows.ncols {
        let lc = if rows.projection != 0 && rows.projection.collation != 0 && c < rows.projection.collation.len() { rows.projection.collation[c] } else { COLL_NONE }
        let rc = if op != SET_DISTINCT && right.projection != 0 && right.projection.collation != 0 && c < right.projection.collation.len() { right.projection.collation[c] } else { COLL_NONE }
        desc[c] = sql_resolve_coll(lc, rc) << 2
    }
    sort_rows_by_keys(mut order, rows.ncols, tags, rows.vals, rows.slab, desc)
    var out = sqlite_rows_with_cols(rows.col_names, rows.nrows)
    out.projection = (__mem.ptr_of(rows.projection) as SqlProjectionTypes)
    var i = 0
    var keep = Bytes.zeroed(if op == SET_DISTINCT { rows.nrows } else { 0 })
    while i < rows.nrows {
        let first = order[i]
        var j = i + 1
        while j < rows.nrows && cmp_key_values(first, order[j], rows.ncols, tags, rows.vals, rows.slab, desc) == 0 {
            j += 1
        }
        let last = order[j - 1]
        if op == SET_DISTINCT { keep[first] = 1 }
        else if op == SET_UNION || (op == SET_EXCEPT && last < boundary) ||
                (op == SET_INTERSECT && first < boundary && last >= boundary) {
            copy_row_between(rows, if op == SET_UNION { last } else { first }, mut out)
        }
        i = j
    }
    if op == SET_DISTINCT {
        for r in 0..rows.nrows {
            if keep[r] != 0 { copy_row_between(rows, r, mut out) }
        }
    }
    sql_replace_rows(mut rows, out)
    out
}

fn db_compound_select(mut db: Sqlite, plan: SqlPlan, params: SqlParams) -> SqlRows {
    var rows = sqlite_rows_empty()
    // Without an offset, a UNION has a row as soon as any term has one.
    // EXCEPT and INTERSECT still require actual values for set membership.
    if plan.query_id >= 0 && plan.query_id == params.expr_id && params.expr_mode == QUERY_EXISTS && plan.offset_expr < 0 {
        var union_only = true
        for i in 0..plan.set_ops.len() {
            if plan.set_ops[i] != SET_UNION && plan.set_ops[i] != SET_ALL { union_only = false; break }
        }
        if union_only {
            var limits = eval_ctx_new(db, plan.ep, params)
            defer { sql_drop_ctx(mut limits) }
            if sql_limit_value(mut limits, plan.limit_expr) == 0 { return rows }
            for i in 0..plan.terms.len() {
                let term = db_exec_select_mode(mut db, plan.terms[i].plan, params, QUERY_EXISTS)
                if db.last_code != SQLITE_OK || term.nrows > 0 { return term }
            }
            return rows
        }
    }
    for i in 0..plan.terms.len() {
        let term = plan.terms[i].plan
        var rhs = db_exec_select_general(mut db, term, params)
        if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
        if i == 0 { rows = rhs }
        else if rows.ncols != rhs.ncols {
            db_set_err(mut db, SQLITE_ERROR, "compound SELECT terms have different column counts")
            return sqlite_rows_empty()
        } else {
            rows = sqlite_set_rows(take rows, rhs, plan.set_ops[i - 1])
            sql_release_rows(mut rhs)
        }
    }
    var ctx = eval_ctx_new(db, plan.ep, params)
    defer { sql_drop_ctx(mut ctx) }
    if plan.order_exprs.len() > 0 {
        var columns = Vec.new()
        var eff_desc = Vec.new()
        for k in 0..plan.order_exprs.len() {
            let e = plan.order_exprs[k]
            let col = sql_compound_column(plan, rows, e)
            if col < 0 || col >= rows.ncols {
                db_set_err(mut db, SQLITE_ERROR, "ORDER BY does not match a compound result column")
                return sqlite_rows_empty()
            }
            columns.push(col)
            var coll = if plan.ep.kind[e] == EX_COLLATE { plan.ep.b[e] }
                else if rows.projection != 0 && rows.projection.collation != 0 && col < rows.projection.collation.len() { rows.projection.collation[col] & 3 }
                else { COLL_BINARY }
            if coll == 0 { coll = COLL_BINARY }
            eff_desc.push(plan.order_desc[k] | (coll << 2))
        }
        var order = Vec.with_capacity(rows.nrows)
        var tags = Vec.with_capacity(rows.nrows * columns.len())
        var vals = Vec.with_capacity(rows.nrows * columns.len())
        for r in 0..rows.nrows {
            order.push(r)
            for k in 0..columns.len() {
                let cell = r * rows.ncols + columns[k]
                tags.push(rows.tags[cell])
                vals.push(rows.vals[cell])
            }
        }
        sort_rows_by_keys(mut order, columns.len(), tags, vals, rows.slab, eff_desc)
        var sorted = sqlite_rows_with_cols(rows.col_names, rows.nrows)
        sorted.projection = (__mem.ptr_of(rows.projection) as SqlProjectionTypes)
        for r in 0..rows.nrows { copy_row_between(rows, order[r], mut sorted) }
        sql_replace_rows(mut rows, sorted)
        rows = sorted
    }
    sqlite_limit_rows(take rows, plan, mut ctx)
}

fn copy_row_between(src: SqlRows, r: i64, mut dst: SqlRows) {
    let nc = src.ncols
    let base = r * nc
    var c: i64 = 0
    while c < nc {
        let t = src.tags[base + c]
        let v = src.vals[base + c]
        dst.tags.push(t)
        if t == SQLITE_TEXT || t == SQLITE_BLOB {
            dst.vals.push(copy_value(mut dst.slab, src.slab, v))
        } else {
            dst.vals.push(v)
        }
        c += 1
    }
    dst.nrows += 1
}

fn cmp_order_key_row(
    ra: i64, rb: i64, n_ord: i64,
    key_tags: Vec[i64], key_vals: Vec[i64], key_slab: Bytes, desc: Vec[i64]
) -> i64 {
    let cmp = cmp_key_values(ra, rb, n_ord, key_tags, key_vals, key_slab, desc)
    if cmp == 0 { ra - rb } else { cmp }
}

fn sql_cell_order_coll(ta: i64, va: i64, tb: i64, vb: i64, key_slab: Bytes, coll: i64) -> i64 {
    var c: i64 = 0
    if ta == SQLITE_NULL && tb == SQLITE_NULL { c = 0 }
    else if ta == SQLITE_NULL { c = -1 }
    else if tb == SQLITE_NULL { c = 1 }
    else if ta == SQLITE_INT && tb == SQLITE_INT {
        c = if va < vb { -1 } else if va > vb { 1 } else { 0 }
    } else if (ta == SQLITE_INT || ta == SQLITE_REAL) && (tb == SQLITE_INT || tb == SQLITE_REAL) {
        if ta == SQLITE_INT { c = sqlite_int_real_cmp(va, math.f64_from_bits(vb)) }
        else if tb == SQLITE_INT { c = 0 - sqlite_int_real_cmp(vb, math.f64_from_bits(va)) }
        else {
            let fa = math.f64_from_bits(va)
            let fb = math.f64_from_bits(vb)
            c = if fa < fb { -1 } else if fa > fb { 1 } else { 0 }
        }
    } else if ta == SQLITE_INT || ta == SQLITE_REAL { c = -1 }
    else if tb == SQLITE_INT || tb == SQLITE_REAL { c = 1 }
    else if ta != tb { c = ta - tb }
    else {
        let eff = if ta == SQLITE_TEXT { coll } else { COLL_BINARY }
        c = slab_compare_coll(key_slab, slab_ref_off(va), value_len(key_slab, va),
                              key_slab, slab_ref_off(vb), value_len(key_slab, vb), eff)
    }
    c
}

@inline
fn sql_cell_order(ta: i64, va: i64, tb: i64, vb: i64, key_slab: Bytes) -> i64 {
    sql_cell_order_coll(ta, va, tb, vb, key_slab, COLL_BINARY)
}

fn cmp_key_values(
    ra: i64, rb: i64, n_ord: i64,
    key_tags: Vec[i64], key_vals: Vec[i64], key_slab: Bytes, desc: Vec[i64]
) -> i64 {
    var oi: i64 = 0
    while oi < n_ord {
        let ia = ra * n_ord + oi
        let ib = rb * n_ord + oi
        let ta = key_tags[ia]; let va = key_vals[ia]
        let tb = key_tags[ib]; let vb = key_vals[ib]
        let coll = (desc[oi] >> 2) & 3
        let c = sql_cell_order_coll(ta, va, tb, vb, key_slab, coll)
        if c != 0 {
            var reverse = (desc[oi] & 1) != 0
            if (desc[oi] & 2) != 0 && (ta == SQLITE_NULL || tb == SQLITE_NULL) { reverse = !reverse }
            if reverse { return 0 - c }
            return c
        }
        oi += 1
    }
    0
}

fn sort_rows_by_keys(
    mut perm: Vec, n_ord: i64,
    key_tags: Vec[i64], key_vals: Vec[i64], key_slab: Bytes, desc: Vec[i64]
) {
    let n = perm.len()
    if n <= 1 { return }
    var stk = Vec.with_capacity(64)
    stk.push(0); stk.push(n - 1)
    while stk.len() > 0 {
        let hi = stk.pop(); let lo = stk.pop()
        if hi - lo <= 16 {
            var i = lo + 1
            while i <= hi {
                let k = perm[i]
                var j = i - 1
                while j >= lo && cmp_order_key_row(perm[j], k, n_ord, key_tags, key_vals, key_slab, desc) > 0 {
                    perm[j + 1] = perm[j]; j -= 1
                }
                perm[j + 1] = k
                i += 1
            }
            continue
        }
        let piv = perm[lo + ((hi - lo) >> 1)]
        var i = lo; var j = hi
        while i <= j {
            while cmp_order_key_row(perm[i], piv, n_ord, key_tags, key_vals, key_slab, desc) < 0 { i += 1 }
            while cmp_order_key_row(perm[j], piv, n_ord, key_tags, key_vals, key_slab, desc) > 0 { j -= 1 }
            if i <= j {
                let tmp = perm[i]; perm[i] = perm[j]; perm[j] = tmp
                i += 1; j -= 1
            }
        }
        if lo < j { stk.push(lo); stk.push(j) }
        if i < hi { stk.push(i); stk.push(hi) }
    }
}

// Restore the representative tuple after each aggregate child of a scalar expression.
fn ev_group_row(mut ctx: EvalCtx, row: i64) {
    for i in 0..ctx.ntables {
        let loc = if row < 0 { -1 } else { ctx.group.tuples[row * ctx.ntables + i] }
        ctx.row_bids[i] = if loc >= 0 { loc >> BLK_SHIFT } else { -1 }
        ctx.row_slots[i] = if loc >= 0 { loc & BLK_MASK } else { 0 }
    }
}

fn ev_aggregate(mut ctx: EvalCtx, e: i64, ak: i64) {
    let distinct = (ctx.ep.c[e] & 1) != 0
    let alen = ctx.ep.b[e]
    let a0 = if alen >= 1 { ctx.ep.list[ctx.ep.a[e]] } else { -1 }
    let a0_coll_raw = ev_expr_coll(ctx, a0) & 3
    let a0_coll = if a0_coll_raw > 0 { a0_coll_raw } else { COLL_BINARY }
    var seen = StrMap.new()
    var cnt: i64 = 0
    var sum_i: i64 = 0
    var sum_f: f64 = 0.0
    var has_float = false
    var has_val = false
    var bt: i64 = SQLITE_NULL
    var bv: i64 = 0
    var bs: i64 = 0
    var gcsb = StringBuilder.new()

    var ri = ctx.group.head
    while ri >= 0 {
        ev_group_row(mut ctx, ri)
        let filter = (ctx.ep.c[e] >> 2) - 1
        if filter >= 0 {
            ev_eval(mut ctx, filter)
            if !ev_is_truthy(ctx, ctx.out_tag, ctx.out_val, ctx.out_src) { ri = ctx.group.next[ri]; continue }
        }
        if ak == AGG_COUNT_STAR {
            cnt += 1
        } else {
            ev_eval(mut ctx, a0)
            let t = ctx.out_tag; let v = ctx.out_val; let s = ctx.out_src
            if t != SQLITE_NULL {
                var skip = false
                if distinct {
                    let dk = if t == SQLITE_BLOB { "blob:" + enc.hex_encode_bytes(ev_read_bytes(ctx, s, v)) }
                        else if t == SQLITE_TEXT { "3:" + sql_coll_norm_str(ev_to_str(ctx, t, v, s), a0_coll) }
                        else { str.from_i64(t) + ":" + ev_to_str(ctx, t, v, s) }
                    if seen.contains(dk) { skip = true } else { seen.insert(dk, 1) }
                }
                if !skip {
                    cnt += 1
                    if ak == AGG_SUM || ak == AGG_AVG || ak == AGG_TOTAL {
                        has_val = true
                        if !has_float && t == SQLITE_INT {
                            let next = bits.add_wrap(sum_i, v)
                            if ((sum_i ^ next) & (v ^ next)) < 0 {
                                if ak == AGG_SUM { ev_failure(mut ctx, "integer overflow"); return }
                                has_float = true
                                sum_f = (sum_i as f64) + (v as f64)
                            } else { sum_i = next }
                        } else {
                            if !has_float { sum_f = sum_i as f64; has_float = true }
                            sum_f += ev_to_f64(ctx, t, v, s)
                        }
                    } else if ak == AGG_MIN || ak == AGG_MAX {
                        let cmp = if has_val { ev_cmp_vals_coll(ctx, t, v, s, bt, bv, bs, a0_coll) } else { 0 }
                        if !has_val || (ak == AGG_MIN && cmp < 0) || (ak == AGG_MAX && cmp > 0) {
                            has_val = true; bt = t; bv = v; bs = s
                        }
                    } else if ak == AGG_GROUP_CONCAT {
                        if has_val {
                            if alen == 2 {
                                ev_eval(mut ctx, ctx.ep.list[ctx.ep.a[e] + 1])
                                gcsb.push_str(ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src))
                            } else { gcsb.push_byte(44) }
                        }
                        gcsb.push_str(ev_to_str(ctx, t, v, s))
                        has_val = true
                    }
                }
            }
        }
        ri = ctx.group.next[ri]
    }
    if ak == AGG_COUNT_STAR || ak == AGG_COUNT {
        ctx.out_tag = SQLITE_INT; ctx.out_val = cnt; ctx.out_src = 0
    } else if ak == AGG_TOTAL {
        let tot = if has_float { sum_f } else { sum_i as f64 }
        ctx.out_tag = SQLITE_REAL; ctx.out_val = math.f64_to_bits(tot); ctx.out_src = 0
    } else if ak == AGG_SUM {
        if !has_val { ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0 }
        else if has_float { ctx.out_tag = SQLITE_REAL; ctx.out_val = math.f64_to_bits(sum_f); ctx.out_src = 0 }
        else { ctx.out_tag = SQLITE_INT; ctx.out_val = sum_i; ctx.out_src = 0 }
    } else if ak == AGG_AVG {
        if cnt == 0 { ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0 }
        else {
            let tot = if has_float { sum_f } else { sum_i as f64 }
            ctx.out_tag = SQLITE_REAL; ctx.out_val = math.f64_to_bits(tot / (cnt as f64)); ctx.out_src = 0
        }
    } else if ak == AGG_GROUP_CONCAT {
        if !has_val { ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0 }
        else { ev_put_tmp_str(mut ctx, gcsb.finish()) }
    } else {
        if !has_val { ctx.out_tag = SQLITE_NULL; ctx.out_val = 0; ctx.out_src = 0 }
        else { ctx.out_tag = bt; ctx.out_val = bv; ctx.out_src = bs }
    }
}

fn db_exec_select_sql(mut db: Sqlite, sql: str, params: SqlParams) -> SqlRows {
    var plan = sp_parse_stmt(sql)
    if !plan.valid {
        db_set_err(mut db, SQLITE_ERROR, plan.err)
        return sqlite_rows_empty()
    }
    db_exec_plan_rows(mut db, mut plan, params)
}

// General UPDATE / DELETE / INSERT / DDL / PRAGMA dispatcher returning `SqlRows` (for RETURNING / SELECT / PRAGMA)
// Runs a statement. Outside a transaction, a write that another connection got
// ahead of starts over on the new snapshot until the busy timeout.
fn db_exec_plan_rows(mut db: Sqlite, mut plan: SqlPlan, args: SqlParams) -> SqlRows {
    let again = !db.is_memory && db.tx_depth == 0 && db.busy_timeout_ms > 0 &&
        (plan.kind == SK_INSERT || plan.kind == SK_UPDATE || plan.kind == SK_DELETE)
    let start = if again { pager_clock() } else { 0 }
    var rows = db_exec_plan_once(mut db, mut plan, args)
    while hint.unlikely(again && db.last_code == SQLITE_BUSY && db.tx_depth == 0) &&
          pager_retry(start, db.busy_timeout_ms) {
        sql_drop_rows(mut rows)
        rows = db_exec_plan_once(mut db, mut plan, args)
    }
    rows
}

fn db_exec_plan_once(mut db: Sqlite, mut plan: SqlPlan, args: SqlParams) -> SqlRows {
    if !db_check_open(mut db) { return sqlite_rows_empty() }
    db_clear_err(mut db)
    var params = sql_query_bindings(plan, args)
    let view_mark = db.view_runs.len()
    defer {
        sql_drop_bindings(plan, mut params, args)
        while db.view_runs.len() > view_mark {
            let j = db.view_runs.len() - 1
            var result = db.view_runs[j].results
            sql_release_results(mut result)
            db.view_runs.set_len(j)
        }
    }
    let header_write = plan.kind == SK_PRAGMA && (plan.pragma_name == "user_version" || plan.pragma_name == "application_id") &&
                       (plan.pragma_arg_expr >= 0 || str.len(plan.aux_name) > 0)
    let object_ddl = plan.kind == SK_CREATE_VIEW || plan.kind == SK_DROP_VIEW ||
                     plan.kind == SK_CREATE_TRIGGER || plan.kind == SK_DROP_TRIGGER ||
                     plan.kind == SK_REINDEX || plan.kind == SK_ANALYZE
    let write = (plan.kind >= SK_INSERT && plan.kind <= SK_ALTER_TABLE) || object_ddl || header_write
    let local_pragma = plan.pragma_name == "busy_timeout" || plan.pragma_name == "synchronous" ||
                       plan.pragma_name == "wal_autocheckpoint" || plan.pragma_name == "wal_checkpoint" ||
                       plan.pragma_name == "journal_mode" || plan.pragma_name == "temp_store" ||
                       plan.pragma_name == "cache_size" || plan.pragma_name == "journal_size_limit"
    if (plan.kind == SK_SELECT || (plan.kind == SK_PRAGMA && !header_write && !local_pragma)) && !db.is_memory {
        if !db_refresh(mut db) { return sqlite_rows_empty() }
        if plan.schema_gen != db.schema_gen { plan_compile_fast_paths(db, mut plan) }
    }
    if !write || !plan.valid || plan.is_explain {
        var rows = db_run_plan(mut db, mut plan, params)
        // Another connection replaced the snapshot while this read from it
        let start = if hint.unlikely(db.cold_failed == SQLITE_BUSY) { pager_clock() } else { 0 }
        while hint.unlikely(db.cold_failed == SQLITE_BUSY) && db.tx_depth == 0 && plan.kind == SK_SELECT &&
              pager_retry(start, if db.busy_timeout_ms < 1000 { 1000 } else { db.busy_timeout_ms }) {
            sql_drop_rows(mut rows)
            db_clear_err(mut db)
            if !db_refresh(mut db) { return sqlite_rows_empty() }
            if plan.schema_gen != db.schema_gen { plan_compile_fast_paths(db, mut plan) }
            // This time nobody gets ahead of it
            let held = pages_hold(db.path, mut db.pages, db.file_image, db.wal_mark)
            rows = if held { db_run_plan(mut db, mut plan, params) } else { sqlite_rows_empty() }
            pages_end(mut db.pages)
            if !held { db.cold_failed = SQLITE_BUSY }
        }
        if hint.unlikely(db.cold_failed != 0) { let _ = pager_error(mut db, db.cold_failed) }
        if hint.unlikely(db.last_code != SQLITE_OK) { return sqlite_rows_empty() }
        return rows
    }
    if db.readonly {
        db_set_err(mut db, SQLITE_READONLY, "attempt to write a readonly database")
        return sqlite_rows_empty()
    }

    // Keep a statement mark even inside an explicit transaction. A failed
    // statement (including a failed autocommit write) must not leak into close.
    let implicit = db.tx_depth == 0
    if implicit {
        if db.auto_flush && !db.is_memory {
            if !db.begin_immediate() { return sqlite_rows_empty() }
        } else if !db.begin() { return sqlite_rows_empty() }
    }
    if plan.schema_gen != db.schema_gen { plan_compile_fast_paths(db, mut plan) }
    let mark = db.undo_op.len()
    let dirty = db.dirty
    let total = db.total_changes
    let schema = db.schema_gen
    db.trigger_raise = 0
    if db.foreign_keys && db.fks.len() > 0 {
        db.fk_cascaded = false
        db_fk_prepare_actions(mut db)
    }
    let result = db_run_plan(mut db, mut plan, params)
    if db.cold_failed != 0 && db.last_code == SQLITE_OK { let _ = pager_error(mut db, db.cold_failed) }
    if db.last_code == SQLITE_OK && db.foreign_keys && db.fks.len() > 0 { db_fk_statement(mut db, plan, mark) }
    if db.last_code == SQLITE_OK && (object_ddl || (plan.kind >= SK_CREATE_TABLE && plan.kind <= SK_ALTER_TABLE)) && schema != db.schema_gen {
        db_log_undo(mut db, UNDO_SCHEMA_COOKIE, db.schema_cookie, 0, 0, 0)
        db.schema_cookie = (db.schema_cookie + 1) & 0xffffffff
    }
    if db.last_code == SQLITE_OK && (!implicit || db.commit()) { return result }
    if db.trigger_raise == TR_FAIL {
        // FAIL preserves earlier successful writes, subject to the same
        // referential checks as a successful statement.
        let message = db.last_err
        db_clear_err(mut db)
        if db.foreign_keys && db.fks.len() > 0 { db_fk_statement(mut db, plan, mark) }
        if db.last_code == SQLITE_OK && (!implicit || db.commit()) {
            db_set_err(mut db, SQLITE_CONSTRAINT, message)
            return sqlite_rows_empty()
        }
    }
    if implicit || db.trigger_raise == TR_ROLLBACK { let _ = db.rollback() }
    else { db_rewind_undo(mut db, mark); db.dirty = dirty }
    db.last_changes = 0
    db.total_changes = total
    sqlite_rows_empty()
}

fn db_run_plan(mut db: Sqlite, mut plan: SqlPlan, params: SqlParams) -> SqlRows {
    if !plan.valid {
        db_set_err(mut db, SQLITE_ERROR, plan.err)
        return sqlite_rows_empty()
    }
    if plan.kind == SK_EMPTY { return sqlite_rows_empty() }
    plan_compile_fast_paths(db, mut plan)

    // EXPLAIN QUERY PLAN
    if plan.is_explain {
        var ecols = StrVec.with_capacity(2)
        ecols.push("id"); ecols.push("detail")
        var erows = sqlite_rows_with_cols(ecols, 1)
        var det = "GENERAL PLAN"
        if plan.fp_multi.len() > 0 { det = "SEARCH " + plan.table_name + " USING INDEX " + db.idx_names.get(plan.fp_idx_id) + " (composite equality)" }
        if plan.fast_path == FP_PK_SELECT { det = str.concat("SEARCH ", str.concat(plan.table_name, " USING INTEGER PRIMARY KEY (rowid=?) [O(1) PAX]")) }
        else if plan.fast_path == FP_IDX_SELECT { det = str.concat("SEARCH ", str.concat(plan.table_name, " USING INDEX [O(1) SwissTable]")) }
        else if plan.fast_path == FP_IDX_ORDER_LIMIT { det = str.concat("SEARCH ", str.concat(plan.table_name, " USING INDEX [ORDER BY]")) }
        else if plan.fast_path == FP_COL_AGG { det = str.concat("COLUMNAR AGGREGATE ", str.concat(plan.table_name, " [PAX 512-row SIMD]")) }
        else if plan.fast_path == FP_SIMPLE_SCAN { det = str.concat("SCAN ", str.concat(plan.table_name, " [PAX 512-row]")) }
        else if plan.fast_path == FP_INSERT_FAST { det = str.concat("FAST INSERT ", str.concat(plan.table_name, " [PAX direct append]")) }
        else if plan.fast_path == FP_PK_UPDATE { det = str.concat("SEARCH UPDATE ", str.concat(plan.table_name, " USING INTEGER PRIMARY KEY")) }
        else if plan.fast_path == FP_PK_DELETE { det = str.concat("SEARCH DELETE ", str.concat(plan.table_name, " USING INTEGER PRIMARY KEY")) }
        erows.tags.push(SQLITE_INT); erows.vals.push(0)
        erows.tags.push(SQLITE_TEXT); erows.vals.push(slab_append_str(mut erows.slab, det))
        erows.nrows = 1
        return erows
    }

    // Ultra-fast paths (only when no UNION clause)!
    if plan.terms.len() == 0 {
        if plan.fast_path == FP_PK_SELECT || plan.fast_path == FP_COMPOSITE { return fp_exec_pk_select(db, plan, params) }
        if plan.fast_path == FP_IDX_SELECT { return fp_exec_idx_select(db, plan, params) }
        if plan.fast_path == FP_IDX_ORDER_LIMIT { return fp_exec_idx_order_limit(db, plan, params) }
        if plan.fast_path == FP_COL_AGG { return fp_exec_col_agg(db, plan, params) }
        if plan.fast_path == FP_SIMPLE_SCAN { return fp_exec_simple_scan(db, plan, params) }
    }
    if plan.fast_path == FP_INSERT_FAST {
        if db.readonly { db_set_err(mut db, SQLITE_READONLY, "database is read-only"); return sqlite_rows_empty() }
        let _ = fp_exec_insert_fast(mut db, plan, params)
        return sqlite_rows_empty()
    }

    if plan.kind == SK_SELECT {
        if plan.terms.len() > 0 { return db_compound_select(mut db, plan, params) }
        return db_exec_select_general(mut db, plan, params)
    }

    if plan.kind == SK_BEGIN {
        if plan.aux_name == "immediate" { let _ = db.begin_immediate() }
        else { let _ = db.begin() }
        return sqlite_rows_empty()
    }
    if plan.kind == SK_COMMIT {
        let _ = db.commit()
        return sqlite_rows_empty()
    }
    if plan.kind == SK_ROLLBACK {
        if str.len(plan.aux_name) > 0 { let _ = db.rollback_to(plan.aux_name) }
        else { let _ = db.rollback() }
        return sqlite_rows_empty()
    }
    if plan.kind == SK_SAVEPOINT {
        let _ = db.savepoint(plan.aux_name)
        return sqlite_rows_empty()
    }
    if plan.kind == SK_RELEASE {
        let _ = db.release(plan.aux_name)
        return sqlite_rows_empty()
    }
    if plan.kind == SK_PRAGMA {
        return db_exec_pragma(mut db, plan, params)
    }
    if plan.kind == SK_VACUUM {
        if db.tx_depth != 0 {
            db_set_err(mut db, SQLITE_ERROR, "cannot VACUUM from within a transaction")
            return sqlite_rows_empty()
        }
        if !db.is_memory && !db_refresh(mut db) { return sqlite_rows_empty() }
        let target_ps = if db.pending_size > 0 { db.pending_size } else { db.page_size }
        let target_av = if db.pending_vacuum >= 0 { db.pending_vacuum } else { db.auto_vacuum }
        let reserved = if db.file_image.len() >= 100 { db.file_image[20] } else { 0 }
        if target_ps - reserved < 480 {
            db_set_err(mut db, SQLITE_ERROR, "invalid page size for reserved page space")
            return sqlite_rows_empty()
        }
        if plan.pragma_arg_expr >= 0 {
            var ctx = eval_ctx_new(db, plan.ep, params)
            defer { sql_drop_ctx(mut ctx) }
            ev_eval(mut ctx, plan.pragma_arg_expr)
            if ctx.out_tag != SQLITE_TEXT {
                db_set_err(mut db, SQLITE_ERROR, "VACUUM INTO requires a text file path")
                return sqlite_rows_empty()
            }
            let dst = ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
            if str.len(dst) == 0 || pager_exists(dst) {
                db_set_err(mut db, SQLITE_ERROR, "VACUUM INTO target already exists or is invalid")
                return sqlite_rows_empty()
            }
            var roots = Vec.new()
            var indexes = Vec.new()
            let data = sqlite_build_image_opts(db, target_ps, target_av, mut roots, mut indexes)
            if data.len() == 0 || !pager_backup(db.path, dst, data) {
                db_set_err(mut db, SQLITE_IOERR, "VACUUM INTO failed")
                return sqlite_rows_empty()
            }
            db.pending_size = 0
            db.pending_vacuum = -1
            return sqlite_rows_empty()
        }
        if db.readonly {
            db_set_err(mut db, SQLITE_READONLY, "attempt to write a readonly database")
            return sqlite_rows_empty()
        }
        let prev_ps = db.page_size
        let prev_av = db.auto_vacuum
        let prev_dirty = db.dirty
        db.page_size = target_ps
        db.auto_vacuum = target_av
        if !db.is_memory {
            db.dirty = true
            if !db_flush_internal(mut db) {
                db.page_size = prev_ps
                db.auto_vacuum = prev_av
                db.dirty = prev_dirty
                return sqlite_rows_empty()
            }
        } else {
            db.free_pages = 0
        }
        db.pending_size = 0
        db.pending_vacuum = -1
        return sqlite_rows_empty()
    }

    if db.readonly {
        db_set_err(mut db, SQLITE_READONLY, "attempt to write a readonly database")
        return sqlite_rows_empty()
    }

    if plan.kind == SK_REINDEX {
        let target = plan.aux_name
        var matched = target == "" || target == "binary" || target == "nocase" || target == "rtrim"
        let target_tid = if !matched { db_find_table(db, target) } else { -1 }
        let target_iid = if !matched && target_tid < 0 { db.idx_name_map.get_or(target, -1) } else { -1 }
        if !matched && target_tid < 0 && (target_iid < 0 || db.idx_dropped[target_iid] != 0) {
            db_set_err(mut db, SQLITE_ERROR, "unable to identify the object to be reindexed: " + target)
            return sqlite_rows_empty()
        }
        // Rebuild matching live index hash chains cleanly
        for iid in 0..db.idx_names.len() {
            if db.idx_dropped[iid] != 0 { continue }
            let itid = db.idx_tid[iid]
            if db.tbl_dropped[itid] != 0 { continue }
            if target_tid >= 0 && itid != target_tid { continue }
            if target_iid >= 0 && iid != target_iid { continue }
            let key = db.idx_keys[iid]
            let special = sql_idx_is_special(key)
            if key.cols.len() > 1 || special {
                db.multi_heads[iid] = SqlRowIndex { entries: HashMap.with_capacity(db.tbl_row_count[itid] + 16) }
            }
            let col = db.idx_col[iid]
            let none = 0 as Vec[i64]
            var bid = db.tbl_first_blk[itid]
            while bid >= 0 {
                let rbase = db.blk_row_base[bid]
                for s in 0..db.blk_count[bid] {
                    if db.row_alive[rbase + s] == 0 { continue }
                    let loc = (bid << BLK_SHIFT) | s
                    if special {
                        db_multi_insert(mut db, iid, loc, true)
                    } else if col >= 0 {
                        let cidx = db.blk_cell_base[bid] + col * BLK_SIZE + s
                        db_idx_update_row(mut db, iid, loc, db.cell_tags[cidx], db.cell_vals[cidx])
                        if key.cols.len() > 1 { db_multi_insert(mut db, iid, loc, true) }
                    }
                }
                bid = db.blk_next[bid]
            }
        }
        db.dirty = true
        return sqlite_rows_empty()
    }
    if plan.kind == SK_ANALYZE {
        let target = plan.aux_name
        var target_tid: i64 = -1
        if target != "" {
            target_tid = db_find_table(db, target)
            if target_tid < 0 {
                let tiid = db.idx_name_map.get_or(target, -1)
                if tiid >= 0 && db.idx_dropped[tiid] == 0 { target_tid = db.idx_tid[tiid] }
            }
            if target_tid < 0 {
                db_set_err(mut db, SQLITE_ERROR, "no such table or index: " + target)
                return sqlite_rows_empty()
            }
        }
        var stat_tid = db_find_table(db, "sqlite_stat1")
        if stat_tid < 0 {
            let sp = sp_parse_stmt_internal(STAT1_SQL, true)
            if !db_exec_create_table(mut db, sp, STAT1_SQL) { return sqlite_rows_empty() }
            stat_tid = db_find_table(db, "sqlite_stat1")
        }
        // Remove existing stat rows for analyzed table(s)
        var sbid = db.tbl_first_blk[stat_tid]
        while sbid >= 0 {
            let rbase = db.blk_row_base[sbid]
            let cbase = db.blk_cell_base[sbid]
            for s in 0..db.blk_count[sbid] {
                if db.row_alive[rbase + s] == 0 { continue }
                if target_tid < 0 || (db.cell_tags[cbase + s] == SQLITE_TEXT && str_eq_ci(db_read_slab_str(db, db.cell_vals[cbase + s]), db.tbl_names.get(target_tid))) {
                    db_delete_row_loc(mut db, stat_tid, (sbid << BLK_SHIFT) | s)
                }
            }
            sbid = db.blk_next[sbid]
        }
        var rtags = Vec.zeroed(3)
        var rvals = Vec.zeroed(3)
        for tid in 0..db.tbl_names.len() {
            if db.tbl_dropped[tid] != 0 || db.tbl_is_temp[tid] != 0 { continue }
            if target_tid >= 0 && tid != target_tid { continue }
            let tname = db.tbl_names.get(tid)
            if str.starts_with(str.to_lower(tname), "sqlite_") { continue }
            let rc = db.tbl_row_count[tid]
            if rc == 0 { continue }
            var had_idx = false
            for iid in 0..db.idx_names.len() {
                if db.idx_dropped[iid] != 0 || db.idx_tid[iid] != tid { continue }
                had_idx = true
                var sb = StringBuilder.with_capacity(16)
                sb.push_i64(rc)
                for _k in 0..db.idx_keys[iid].cols.len() { sb.push_str(" 1") }
                rtags[0] = SQLITE_TEXT; rvals[0] = db_intern_str(mut db, tname)
                rtags[1] = SQLITE_TEXT; rvals[1] = db_intern_str(mut db, db.idx_names.get(iid))
                rtags[2] = SQLITE_TEXT; rvals[2] = db_intern_str(mut db, sb.finish())
                let _ = db_insert_row_raw(mut db, stat_tid, false, 0, rtags, rvals, CONF_ABORT)
            }
            if !had_idx {
                rtags[0] = SQLITE_TEXT; rvals[0] = db_intern_str(mut db, tname)
                rtags[1] = SQLITE_NULL; rvals[1] = 0
                rtags[2] = SQLITE_TEXT; rvals[2] = db_intern_str(mut db, str.from_i64(rc))
                let _ = db_insert_row_raw(mut db, stat_tid, false, 0, rtags, rvals, CONF_ABORT)
            }
        }
        db.dirty = true
        return sqlite_rows_empty()
    }
    if plan.kind == SK_CREATE_TRIGGER {
        let _ = db_create_trigger(mut db, plan)
        return sqlite_rows_empty()
    }
    if plan.kind == SK_DROP_TRIGGER {
        let id = db_find_trigger(db, plan.ddl_name)
        if id >= 0 { db_drop_trigger(mut db, id) }
        else if !plan.if_exists { db_set_err(mut db, SQLITE_ERROR, "no such trigger: " + plan.ddl_name) }
        return sqlite_rows_empty()
    }
    if plan.kind == SK_CREATE_VIEW {
        let _ = db_create_view(mut db, plan)
        return sqlite_rows_empty()
    }
    if plan.kind == SK_DROP_VIEW {
        let id = db_find_view(db, plan.table_name)
        if id < 0 {
            if db_find_table(db, plan.table_name) >= 0 { db_set_err(mut db, SQLITE_ERROR, "use DROP TABLE for " + plan.table_name) }
            else if !plan.if_exists { db_set_err(mut db, SQLITE_ERROR, "no such view: " + plan.table_name) }
        } else {
            db_drop_table_triggers(mut db, plan.table_name)
            db_log_undo(mut db, UNDO_VIEW, id, 0, 0, 0)
            db.view_hidden[id] = 1
            db.schema_gen += 1
            db.dirty = true
        }
        return sqlite_rows_empty()
    }
    if plan.kind == SK_CREATE_TABLE {
        if db_find_view(db, plan.table_name) >= 0 {
            if !plan.if_not_exists { db_set_err(mut db, SQLITE_ERROR, "view already exists: " + plan.table_name) }
            return sqlite_rows_empty()
        }
        if str.len(plan.select_src_sql) > 0 {
            // CREATE TABLE [IF NOT EXISTS] tbl AS SELECT ...
            if plan.if_not_exists && db_find_table(db, plan.table_name) >= 0 { return sqlite_rows_empty() }
            let src_rows = db_exec_select_sql(mut db, plan.select_src_sql, params)
            if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
            var ddl = StringBuilder.with_capacity(128)
            ddl.push_str("CREATE TABLE \""); ddl.push_str(str.replace_all(plan.ddl_name, "\"", "\"\"")); ddl.push_str("\" (")
            var ci: i64 = 0
            while ci < src_rows.ncols {
                if ci > 0 { ddl.push_str(", ") }
                ddl.push_byte(34)
                ddl.push_str(str.replace_all(src_rows.col_names.get(ci), "\"", "\"\""))
                ddl.push_byte(34)
                ci += 1
            }
            ddl.push_byte(41)
            let csql = ddl.finish()
            var cplan = sp_parse_stmt(csql)
            if !cplan.valid || cplan.ddl_col_names.len() != src_rows.ncols {
                db_set_err(mut db, SQLITE_ERROR, "unsupported CREATE TABLE AS column names")
                return sqlite_rows_empty()
            }
            cplan.if_not_exists = plan.if_not_exists
            if db_exec_create_table(mut db, cplan, csql) {
                let ntid = db_find_table(db, plan.table_name)
                if ntid >= 0 {
                    var rtags = Vec.zeroed(src_rows.ncols)
                    var rvals = Vec.zeroed(src_rows.ncols)
                    var r: i64 = 0
                    while r < src_rows.nrows {
                        var c: i64 = 0
                        while c < src_rows.ncols {
                            let t = src_rows.tags[r * src_rows.ncols + c]
                            let v = src_rows.vals[r * src_rows.ncols + c]
                            rtags[c] = t
                            if t == SQLITE_TEXT || t == SQLITE_BLOB {
                                rvals[c] = db_intern_bytes(mut db, src_rows.slab, slab_ref_off(v), value_len(src_rows.slab, v))
                            } else { rvals[c] = v }
                            c += 1
                        }
                        if db_insert_row_raw(mut db, ntid, false, 0, rtags, rvals, CONF_ABORT) < 0 { break }
                        r += 1
                    }
                }
            }
            return sqlite_rows_empty()
        }
        if db_exec_create_table(mut db, plan, plan.sql) {
            let tid = db_find_table(db, plan.table_name)
            if db_autoincrement(db, tid) && db_find_table(db, "sqlite_sequence") < 0 {
                let seq = sp_parse_stmt_internal(SEQUENCE_SQL, true)
                let _ = db_exec_create_table(mut db, seq, SEQUENCE_SQL)
            }
        }
        return sqlite_rows_empty()
    }
    if plan.kind == SK_DROP_TABLE {
        if db_find_view(db, plan.table_name) >= 0 {
            db_set_err(mut db, SQLITE_ERROR, "use DROP VIEW for " + plan.table_name)
            return sqlite_rows_empty()
        }
        let tid = db_find_table(db, plan.table_name)
        if tid < 0 {
            if !plan.if_exists { db_set_err(mut db, SQLITE_ERROR, str.concat("no such table: ", plan.table_name)) }
            return sqlite_rows_empty()
        }
        if plan.table_name == "sqlite_sequence" {
            db_set_err(mut db, SQLITE_ERROR, "sqlite_sequence may not be dropped")
            return sqlite_rows_empty()
        }
        // DROP removes the table's triggers before its implicit DELETE.
        // Both changes share the enclosing statement's undo mark.
        db_drop_table_triggers(mut db, plan.table_name)
        // SQLite performs an implicit DELETE before dropping a parent.
        // Keep the rows in the undo log for actions and transaction rollback.
        if db.foreign_keys && db.fk_actions.len() > 0 && db.fk_heads[tid] >= 0 {
            db.fk_cascaded = true
            var bid = db.tbl_first_blk[tid]
            while bid >= 0 {
                let base = db.blk_row_base[bid]
                var slot: i64 = 0
                while slot < db.blk_count[bid] {
                    if db.row_alive[base + slot] != 0 {
                        db_delete_row_loc(mut db, tid, (bid << BLK_SHIFT) | slot)
                        if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
                    }
                    slot += 1
                }
                bid = db.blk_next[bid]
            }
        }
        if db_autoincrement(db, tid) {
            let seq_tid = db_find_table(db, "sqlite_sequence")
            var loc = db_sequence_loc(db, seq_tid, tid)
            while loc >= 0 {
                db_delete_row_loc(mut db, seq_tid, loc)
                loc = db_sequence_loc(db, seq_tid, tid)
            }
        }
        db_log_undo(mut db, UNDO_TABLE, tid, 0, 0, 0)
        db.tbl_dropped[tid] = 1
        var ii: i64 = 0
        while ii < db.idx_tid.len() {
            if db.idx_tid[ii] == tid && db.idx_dropped[ii] == 0 {
                db_log_undo(mut db, UNDO_INDEX, ii, 0, 0, 0)
                db.idx_dropped[ii] = 1
            }
            ii += 1
        }
        db.schema_gen += 1; db.dirty = true
        return sqlite_rows_empty()
    }
    if plan.kind == SK_CREATE_INDEX {
        let tid = db_find_table(db, plan.table_name)
        if tid < 0 { db_set_err(mut db, SQLITE_ERROR, str.concat("no such table: ", plan.table_name)); return sqlite_rows_empty() }
        if plan.target_cols.len() == 0 { db_set_err(mut db, SQLITE_ERROR, "CREATE INDEX missing column"); return sqlite_rows_empty() }
        let ex = db.idx_name_map.get_or(plan.index_name, -1)
        if ex >= 0 && db.idx_dropped[ex] == 0 {
            if !plan.if_not_exists { db_set_err(mut db, SQLITE_ERROR, str.concat("index already exists: ", plan.index_name)) }
            return sqlite_rows_empty()
        }
        let _ = db_create_named_index(mut db, tid, plan, plan.sql)
        return sqlite_rows_empty()
    }
    if plan.kind == SK_DROP_INDEX {
        let iid = db.idx_name_map.get_or(plan.index_name, -1)
        if iid < 0 || db.idx_dropped[iid] != 0 {
            if !plan.if_exists { db_set_err(mut db, SQLITE_ERROR, str.concat("no such index: ", plan.index_name)) }
            return sqlite_rows_empty()
        }
        if str.len(db.idx_sql.get(iid)) == 0 {
            db_set_err(mut db, SQLITE_ERROR, "cannot drop a constraint index")
            return sqlite_rows_empty()
        }
        db_log_undo(mut db, UNDO_INDEX, iid, 0, 0, 0)
        db.idx_dropped[iid] = 1
        db.schema_gen += 1; db.dirty = true
        return sqlite_rows_empty()
    }
    if plan.kind == SK_ALTER_TABLE {
        let tid = db_find_table(db, plan.table_name)
        if tid < 0 { db_set_err(mut db, SQLITE_ERROR, str.concat("no such table: ", plan.table_name)); return sqlite_rows_empty() }
        if plan.rename_to != "" {
            db_rename_schema(mut db, tid, plan)
            return sqlite_rows_empty()
        }
        if plan.aux_name == "drop_col" {
            if plan.table_name == "sqlite_sequence" || plan.table_name == "sqlite_stat1" {
                db_set_err(mut db, SQLITE_ERROR, "system table may not be altered")
                return sqlite_rows_empty()
            }
            let old_cs = db.tbl_col_start[tid]
            let old_cc = db.tbl_col_count[tid]
            let drop_ci = db_find_col(db, tid, plan.rename_column)
            if drop_ci < 0 {
                db_set_err(mut db, SQLITE_ERROR, "no such column: " + plan.rename_column)
                return sqlite_rows_empty()
            }
            if old_cc <= 1 {
                db_set_err(mut db, SQLITE_ERROR, "cannot drop the only column of table " + plan.table_name)
                return sqlite_rows_empty()
            }
            let dflags = db.col_flags[old_cs + drop_ci]
            if (dflags & (CF_PK | CF_UNIQUE)) != 0 || drop_ci == db.tbl_pk_col[tid] {
                db_set_err(mut db, SQLITE_ERROR, "cannot drop PRIMARY KEY or UNIQUE column: " + plan.rename_column)
                return sqlite_rows_empty()
            }
            // Reject if referenced by any active index
            for ii in 0..db.idx_tid.len() {
                if db.idx_dropped[ii] != 0 || db.idx_tid[ii] != tid { continue }
                let key = db.idx_keys[ii]
                if db_key_contains(key, drop_ci) {
                    db_set_err(mut db, SQLITE_ERROR, "cannot drop indexed column: " + plan.rename_column)
                    return sqlite_rows_empty()
                }
                if key.ep != 0 {
                    for e in 0..key.ep.kind.len() {
                        if key.ep.kind[e] == EX_CHECK_COL && key.ep.a[e] == drop_ci {
                            db_set_err(mut db, SQLITE_ERROR, "cannot drop column used in index: " + plan.rename_column)
                            return sqlite_rows_empty()
                        }
                    }
                }
            }
            // Reject if referenced by any FK (child or parent)
            let fstart = db.tbl_fk_start[tid]
            for fi in fstart..(fstart + db.tbl_fk_count[tid]) {
                for fc in db.fks[fi].child_cols {
                    if fc == drop_ci {
                        db_set_err(mut db, SQLITE_ERROR, "cannot drop foreign key column: " + plan.rename_column)
                        return sqlite_rows_empty()
                    }
                }
            }
            for otid in 0..db.tbl_names.len() {
                if db.tbl_dropped[otid] != 0 { continue }
                let ofs = db.tbl_fk_start[otid]
                for fi in ofs..(ofs + db.tbl_fk_count[otid]) {
                    let fk = db.fks[fi]
                    if fk.parent_lower == plan.table_name {
                        for k in 0..fk.keys_lower.len() {
                            if fk.keys_lower.get(k) == plan.rename_column {
                                db_set_err(mut db, SQLITE_ERROR, "cannot drop column referenced by foreign key: " + plan.rename_column)
                                return sqlite_rows_empty()
                            }
                        }
                    }
                }
            }
            // Reject if referenced by any CHECK or other generated column
            let chk_id = db.tbl_checks[tid]
            if chk_id >= 0 {
                let chk = db.checks[chk_id]
                let cep = chk.ctx.ep
                for e in 0..cep.kind.len() {
                    if cep.kind[e] == EX_CHECK_COL && cep.a[e] == drop_ci {
                        db_set_err(mut db, SQLITE_ERROR, "cannot drop column referenced by CHECK or generated column: " + plan.rename_column)
                        return sqlite_rows_empty()
                    }
                }
            }
            // Reject if referenced by any view or trigger
            var probe_plan = sql_plan_empty("")
            probe_plan.table_name = plan.table_name
            probe_plan.rename_column = plan.rename_column
            probe_plan.rename_to = "__grace_drop_probe__"
            for vi in 0..db.views.len() {
                if db.view_hidden[vi] != 0 { continue }
                let rew = db_rename_sql(mut db, tid, probe_plan, db.views[vi].plan.sql)
                if db.last_code != SQLITE_OK || rew != "" {
                    db_set_err(mut db, SQLITE_ERROR, "cannot drop column referenced by view: " + plan.rename_column)
                    return sqlite_rows_empty()
                }
            }
            for ti in 0..db.triggers.len() {
                if db.trigger_dropped[ti] != 0 { continue }
                let rew = db_rename_sql(mut db, tid, probe_plan, db.triggers[ti].sql)
                if db.last_code != SQLITE_OK || rew != "" {
                    db_set_err(mut db, SQLITE_ERROR, "cannot drop column referenced by trigger: " + plan.rename_column)
                    return sqlite_rows_empty()
                }
            }
            // Rewrite CREATE TABLE SQL removing drop_ci's column span cleanly
            let old_sql = db.tbl_sql.get(tid)
            let orig = sp_parse_stmt(old_sql)
            if !orig.valid || orig.ddl_col_starts.len() != old_cc {
                db_set_err(mut db, SQLITE_ERROR, "cannot rewrite table definition for DROP COLUMN")
                return sqlite_rows_empty()
            }
            var cut_lo = orig.ddl_col_starts[drop_ci]
            var cut_hi = orig.ddl_col_ends[drop_ci]
            if drop_ci + 1 < old_cc {
                cut_hi = orig.ddl_col_starts[drop_ci + 1]
            } else {
                var back = cut_lo - 1
                while back >= 0 && str.byte_at(old_sql, back) != 44 { back -= 1 }
                if back < 0 {
                    db_set_err(mut db, SQLITE_ERROR, "cannot locate separator for DROP COLUMN")
                    return sqlite_rows_empty()
                }
                cut_lo = back
            }
            let new_sql = str.slice(old_sql, 0, cut_lo) + str.slice(old_sql, cut_hi, str.len(old_sql))
            let def2 = sp_parse_stmt(new_sql)
            if !def2.valid || def2.ddl_col_names.len() != old_cc - 1 {
                db_set_err(mut db, SQLITE_ERROR, "DROP COLUMN produced invalid schema: " + def2.err)
                return sqlite_rows_empty()
            }
            if db.tx_depth > 0 {
                let old_sql_ref = db_intern_str(mut db, old_sql)
                db_log_undo(mut db, UNDO_ADD_COLUMN, tid, old_cs, old_cc, old_sql_ref)
                db_log_undo(mut db, UNDO_SHIFT_COL, tid, drop_ci, 0, 0)
            }
            let new_cs = db.col_names.len()
            for ci in 0..old_cc {
                if ci == drop_ci { continue }
                db.col_names.push(db.col_names.get(old_cs + ci))
                db.col_names_lower.push(db.col_names_lower.get(old_cs + ci))
                db.col_types.push(db.col_types.get(old_cs + ci))
                db.col_defaults.push(db.col_defaults.get(old_cs + ci))
                db.col_aff.push(db.col_aff[old_cs + ci])
                db.col_flags.push(db.col_flags[old_cs + ci])
                db.col_def_tag.push(db.col_def_tag[old_cs + ci])
                db.col_def_val.push(db.col_def_val[old_cs + ci])
                db.col_def_expr.push(db.col_def_expr[old_cs + ci])
            }
            db.tbl_col_start[tid] = new_cs
            db.tbl_col_count[tid] = old_cc - 1
            db_shift_table_cols(mut db, tid, drop_ci, -1)
            let new_nc = old_cc - 1
            var bid = db.tbl_first_blk[tid]
            while bid >= 0 {
                let old_base = db.blk_cell_base[bid]
                let new_base = db.cell_vals.len()
                let need = new_nc * BLK_SIZE
                db.cell_vals.reserve(need)
                db.cell_tags.reserve(need)
                for ci in 0..old_cc {
                    if ci == drop_ci { continue }
                    let src_off = old_base + ci * BLK_SIZE
                    for k in 0..BLK_SIZE {
                        db.cell_vals.push(db.cell_vals[src_off + k])
                        db.cell_tags.push(db.cell_tags[src_off + k])
                    }
                }
                db_log_undo(mut db, UNDO_BLOCK_BASE, bid, old_base, 0, 0)
                db.blk_cell_base[bid] = new_base
                bid = db.blk_next[bid]
            }
            if db.tbl_checks[tid] >= 0 || def2.ddl_checks.len() > 0 || def2.ddl_gen_order.len() > 0 {
                db_log_undo(mut db, UNDO_CHECKS, tid, db.tbl_checks[tid], 0, 0)
                db.tbl_checks[tid] = db_compile_checks(mut db, def2)
            }
            db.tbl_sql.set(tid, new_sql)
            db.schema_gen += 1
            db.dirty = true
            return sqlite_rows_empty()
        }
        if plan.ddl_col_names.len() > 0 {
            // ADD COLUMN: cleanly append column metadata + extend every PAX block of this table!
            let new_cn = plan.ddl_col_names.get(0)
            var new_aff = plan.ddl_col_affs[0]
            if plan.table_name == "sqlite_sequence" {
                db_set_err(mut db, SQLITE_ERROR, "sqlite_sequence may not be altered")
                return sqlite_rows_empty()
            }
            var new_fl = plan.ddl_col_flags[0]
            if (db.col_flags[db.tbl_col_start[tid]] & CF_STRICT) != 0 {
                if !sql_strict_type(plan.ddl_col_types.get(0)) {
                    db_set_err(mut db, SQLITE_ERROR, "invalid or missing STRICT column type")
                    return sqlite_rows_empty()
                }
                if str_eq_ci(plan.ddl_col_types.get(0), "ANY") { new_aff = AFF_NONE }
                new_fl = new_fl | CF_STRICT
            }
            var dtag: i64 = SQLITE_NULL
            var dval: i64 = 0
            let de = plan.ddl_col_def_exprs[0]
            if de >= 0 {
                let dk = plan.ep.kind[de]
                if dk == EX_INT { dtag = SQLITE_INT; dval = plan.ep.a[de] }
                else if dk == EX_REAL { dtag = SQLITE_REAL; dval = plan.ep.a[de] }
                else if dk == EX_STR { dtag = SQLITE_TEXT; dval = db_intern_str(mut db, plan.ep.s.get(de)) }
            }
            var def_expr_id: i64 = -1
            if (new_fl & CF_DYN_DEFAULT) != 0 && de >= 0 {
                if db.tbl_row_count[tid] > 0 {
                    // Reject non-constant dynamic defaults (like CURRENT_TIMESTAMP / random) on non-empty tables
                    var is_nondet = false
                    for ei in 0..plan.ep.kind.len() {
                        if plan.ep.kind[ei] == EX_CALL {
                            let ccode = plan.ep.d[ei]
                            if ccode == SF_CURRENT || ccode == SF_RANDOM || ccode == SF_RANDOMBLOB { is_nondet = true; break }
                        }
                    }
                    if is_nondet {
                        db_set_err(mut db, SQLITE_ERROR, "Cannot add a column with non-constant default")
                        return sqlite_rows_empty()
                    }
                }
                def_expr_id = db_register_dyn_default(mut db, plan, de)
                var eval_t = Vec.zeroed(1)
                let eval_ctx_val = db_eval_col_default_plan(mut db, plan, de, new_aff, new_fl, mut eval_t)
                if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
                dtag = eval_t[0]; dval = eval_ctx_val
            }
            if db_find_col(db, tid, str.to_lower(new_cn)) >= 0 || db.tbl_col_count[tid] >= 2000 {
                db_set_err(mut db, SQLITE_ERROR, "duplicate column or too many columns")
                return sqlite_rows_empty()
            }
            if dtag != SQLITE_NULL {
                var out = Vec.zeroed(1)
                dval = db_coerce_declared(mut db, new_aff, dtag, dval, mut out)
                dtag = out[0]
                if (new_fl & CF_STRICT) != 0 && db.tbl_row_count[tid] > 0 && !db_strict_valid(new_aff, dtag) {
                    db_set_err(mut db, SQLITE_CONSTRAINT, "invalid STRICT column default")
                    return sqlite_rows_empty()
                }
            }
            if (new_fl & CF_STORED) != 0 && db.tbl_row_count[tid] > 0 {
                db_set_err(mut db, SQLITE_ERROR, "cannot add a STORED column")
                return sqlite_rows_empty()
            }
            if db.foreign_keys && plan.ddl_fks.len() > 0 && dtag != SQLITE_NULL && db.tbl_row_count[tid] > 0 {
                db_set_err(mut db, SQLITE_ERROR, "cannot add a REFERENCES column with a non-NULL default")
                return sqlite_rows_empty()
            }
            if (new_fl & CF_NOT_NULL) != 0 && (new_fl & CF_GENERATED) == 0 && dtag == SQLITE_NULL && db.tbl_row_count[tid] > 0 {
                db_set_err(mut db, SQLITE_CONSTRAINT, "NOT NULL column needs a default")
                return sqlite_rows_empty()
            }
            let old_sql = db.tbl_sql.get(tid)
            let original = sp_parse_stmt(old_sql)
            let rp = original.ddl_insert_at
            if !original.valid || rp <= 0 {
                db_set_err(mut db, SQLITE_ERROR, "cannot extend table definition")
                return sqlite_rows_empty()
            }
            let new_sql = str.slice(old_sql, 0, rp) + ", " + plan.aux_name + str.slice(old_sql, rp, str.len(old_sql))
            // Resolve ADD COLUMN checks against the entire new table, before
            // publishing any metadata. Recompile old checks if rowid moves.
            let definition = sp_parse_stmt(new_sql)
            if !definition.valid {
                db_set_err(mut db, SQLITE_ERROR, definition.err)
                return sqlite_rows_empty()
            }
            new_fl = definition.ddl_col_flags[definition.ddl_col_flags.len() - 1]
            let old_cs = db.tbl_col_start[tid]
            let old_cc = db.tbl_col_count[tid]
            if db.tx_depth > 0 {
                let old_sql_ref = db_intern_str(mut db, old_sql)
                db_log_undo(mut db, UNDO_ADD_COLUMN, tid, old_cs, old_cc, old_sql_ref)
            }
            let new_cs = db.col_names.len()
            // Copy existing column descriptors contiguously + append new column
            var ci: i64 = 0
            while ci < old_cc {
                db.col_names.push(db.col_names.get(old_cs + ci))
                db.col_names_lower.push(db.col_names_lower.get(old_cs + ci))
                db.col_types.push(db.col_types.get(old_cs + ci))
                db.col_defaults.push(db.col_defaults.get(old_cs + ci))
                db.col_aff.push(db.col_aff[old_cs + ci])
                db.col_flags.push(definition.ddl_col_flags[ci])
                db.col_def_tag.push(db.col_def_tag[old_cs + ci])
                db.col_def_val.push(db.col_def_val[old_cs + ci])
                db.col_def_expr.push(db.col_def_expr[old_cs + ci])
                ci += 1
            }
            db.col_names.push(new_cn)
            db.col_names_lower.push(str.to_lower(new_cn))
            db.col_types.push(plan.ddl_col_types.get(0))
            db.col_defaults.push(plan.ddl_col_defaults.get(0))
            db.col_aff.push(new_aff)
            db.col_flags.push(new_fl)
            db.col_def_tag.push(dtag)
            db.col_def_val.push(dval)
            db.col_def_expr.push(def_expr_id)
            db.tbl_col_start[tid] = new_cs
            db.tbl_col_count[tid] = old_cc + 1
            // Extend each PAX block's cell slice to `(old_cc + 1) * BLK_SIZE`
            let new_nc = old_cc + 1
            var bid = db.tbl_first_blk[tid]
            while bid >= 0 {
                let old_base = db.blk_cell_base[bid]
                let new_base = db.cell_vals.len()
                let need = new_nc * BLK_SIZE
                db.cell_vals.reserve(need)
                var k: i64 = 0
                while k < old_cc * BLK_SIZE { db.cell_vals.push(db.cell_vals[old_base + k]); k += 1 }
                k = 0
                while k < BLK_SIZE { db.cell_vals.push(dval); k += 1 }
                db.cell_tags.reserve(need)
                k = 0
                while k < old_cc * BLK_SIZE { db.cell_tags.push(db.cell_tags[old_base + k]); k += 1 }
                k = 0
                while k < BLK_SIZE { db.cell_tags.push(dtag); k += 1 }
                db_log_undo(mut db, UNDO_BLOCK_BASE, bid, old_base, 0, 0)
                db.blk_cell_base[bid] = new_base
                bid = db.blk_next[bid]
            }
            if definition.ddl_checks.len() > 0 || definition.ddl_gen_order.len() > 0 {
                db_log_undo(mut db, UNDO_CHECKS, tid, db.tbl_checks[tid], 0, 0)
                let program = db_compile_checks(mut db, definition)
                db.tbl_checks[tid] = program
                if (new_fl & CF_GENERATED) != 0 && db.tbl_row_count[tid] > 0 {
                    var rtags = Vec.zeroed(new_nc)
                    var rvals = Vec.zeroed(new_nc)
                    bid = db.tbl_first_blk[tid]
                    while bid >= 0 {
                        let rbase = db.blk_row_base[bid]
                        let cbase = db.blk_cell_base[bid]
                        var slot: i64 = 0
                        while slot < db.blk_count[bid] {
                            if db.row_alive[rbase + slot] != 0 {
                                for c in 0..new_nc {
                                    rtags[c] = db.cell_tags[cbase + c * BLK_SIZE + slot]
                                    rvals[c] = db.cell_vals[cbase + c * BLK_SIZE + slot]
                                }
                                let rid = db.row_ids[rbase + slot]
                                if !db_eval_generated(mut db, tid, rid, mut rtags, mut rvals, false) { return sqlite_rows_empty() }
                                let nt = rtags[old_cc]
                                let nv = rvals[old_cc]
                                if (new_fl & CF_NOT_NULL) != 0 && nt == SQLITE_NULL {
                                    db_set_err(mut db, SQLITE_CONSTRAINT, "NOT NULL constraint failed: " + new_cn)
                                    return sqlite_rows_empty()
                                }
                                let cidx = cbase + old_cc * BLK_SIZE + slot
                                db.cell_tags[cidx] = nt
                                db.cell_vals[cidx] = nv
                            }
                            slot += 1
                        }
                        bid = db.blk_next[bid]
                    }
                }
                if plan.ddl_checks.len() > 0 {
                    bid = db.tbl_first_blk[tid]
                    while bid >= 0 {
                        let base = db.blk_row_base[bid]
                        var slot: i64 = 0
                        while slot < db.blk_count[bid] {
                            if db.row_alive[base + slot] != 0 {
                                let _ = db_check_stored(db, tid, (bid << BLK_SHIFT) | slot)
                                if db_check_candidate(mut db, tid, CONF_ABORT) != 0 { return sqlite_rows_empty() }
                            }
                            slot += 1
                        }
                        bid = db.blk_next[bid]
                    }
                }
            }
            if plan.ddl_fks.len() > 0 {
                db_log_undo(mut db, UNDO_FK_SCHEMA, tid, db.tbl_fk_start[tid], db.tbl_fk_count[tid], 0)
                db.tbl_fk_start[tid] = db.fks.len()
                db.tbl_fk_count[tid] = definition.ddl_fks.len()
                var fk: i64 = 0
                while fk < definition.ddl_fks.len() { db.fks.push(sql_fk_clone(definition.ddl_fks[fk])); fk += 1 }
            }
            db.tbl_sql.set(tid, new_sql)
            db.schema_gen += 1; db.dirty = true
        }
        return sqlite_rows_empty()
    }

    if db.views.len() != 0 && plan.kind >= SK_INSERT && plan.kind <= SK_DELETE {
        let view = db_find_view(db, plan.table_name)
        if view >= 0 { return db_exec_view_write(mut db, plan, params, view) }
    }
    if plan.kind == SK_INSERT {
        return db_exec_insert_general(mut db, plan, params)
    }
    if plan.kind == SK_UPDATE {
        return db_exec_update_general(mut db, plan, params)
    }
    if plan.kind == SK_DELETE {
        return db_exec_delete_general(mut db, plan, params)
    }
    sqlite_rows_empty()
}

// Expand the current schema on each execution: ALTER TABLE can change the
// shape of a cached RETURNING * without changing the original query text.
fn db_returning_names(db: Sqlite, plan: SqlPlan, tid: i64) -> StrVec {
    var names = StrVec.with_capacity(plan.ret_exprs.len())
    for i in 0..plan.ret_exprs.len() {
        if plan.ep.kind[plan.ret_exprs[i]] == EX_STAR {
            for c in 0..db.tbl_col_count[tid] { names.push(db.col_names.get(db.tbl_col_start[tid] + c)) }
        } else { names.push(plan.ret_aliases.get(i)) }
    }
    names
}

fn db_returning_row(mut rows: SqlRows, mut ctx: EvalCtx, plan: SqlPlan) {
    let db = ctx.db
    let tid = ctx.tids[0]
    let bid = ctx.row_bids[0]
    let slot = ctx.row_slots[0]
    for i in 0..plan.ret_exprs.len() {
        let e = plan.ret_exprs[i]
        if plan.ep.kind[e] == EX_STAR {
            let start = db.blk_cell_base[bid] + slot
            for col in 0..db.tbl_col_count[tid] {
                let cell = start + col * BLK_SIZE
                ev_push_to_rows(mut rows, ctx, db.cell_tags[cell], db.cell_vals[cell], 0)
            }
        } else {
            ctx.tmp_slab.clear()
            ev_eval(mut ctx, e)
            ev_push_to_rows(mut rows, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
        }
    }
    rows.nrows += 1
}

// Compare an unbound AST node in `a` (from ON CONFLICT) against a bound
// schema AST node in `b` (from a partial or expression index on `tid`).
fn sql_same_bound_expr(db: Sqlite, tid: i64, a: ExprPool, x: i64, b: ExprPool, y: i64) -> bool {
    if x < 0 || y < 0 { return x == y }
    let kx = a.kind[x]
    let ky = b.kind[y]
    if kx == EX_COL && ky == EX_CHECK_COL {
        let owner = a.s2.get(x)
        if str.len(owner) > 0 && owner != str.to_lower(db.tbl_names.get(tid)) { return false }
        return db_find_col(db, tid, a.s.get(x)) == b.a[y]
    }
    if kx != ky || kx == EX_STAR { return false }
    if kx == EX_COLLATE { return a.b[x] == b.b[y] && sql_same_bound_expr(db, tid, a, a.a[x], b, b.a[y]) }
    if kx >= EX_SUBQ { return false }
    if kx == EX_NULL { return true }
    if kx == EX_STR || kx == EX_BLOB { return a.s.get(x) == b.s.get(y) }
    if kx == EX_COL { return a.s.get(x) == b.s.get(y) && a.s2.get(x) == b.s2.get(y) }
    if kx == EX_INT || kx == EX_REAL || kx == EX_PARAM { return a.a[x] == b.a[y] }
    if kx == EX_CAST { return a.b[x] == b.b[y] && a.c[x] == b.c[y] && sql_same_bound_expr(db, tid, a, a.a[x], b, b.a[y]) }
    if kx == EX_CALL {
        if a.s.get(x) != b.s.get(y) || a.b[x] != b.b[y] || a.c[x] != b.c[y] { return false }
        for i in 0..a.b[x] {
            if !sql_same_bound_expr(db, tid, a, a.list[a.a[x] + i], b, b.list[b.a[y] + i]) { return false }
        }
        return true
    }
    if kx == EX_CASE {
        if a.c[x] != b.c[y] || !sql_same_bound_expr(db, tid, a, a.a[x], b, b.a[y]) || !sql_same_bound_expr(db, tid, a, a.d[x], b, b.d[y]) { return false }
        for i in 0..(a.c[x] * 2) {
            if !sql_same_bound_expr(db, tid, a, a.list[a.b[x] + i], b, b.list[b.b[y] + i]) { return false }
        }
        return true
    }
    if a.a[x] != b.a[y] || !sql_same_bound_expr(db, tid, a, a.b[x], b, b.b[y]) { return false }
    if kx == EX_UNARY || kx == EX_ISNULL { return true }
    if kx == EX_IN {
        if a.d[x] < 0 || a.d[x] != b.d[y] { return false }
        for i in 0..a.d[x] {
            if !sql_same_bound_expr(db, tid, a, a.list[a.c[x] + i], b, b.list[b.c[y] + i]) { return false }
        }
        return true
    }
    if !sql_same_bound_expr(db, tid, a, a.c[x], b, b.c[y]) { return false }
    if kx == EX_BETWEEN { return sql_same_bound_expr(db, tid, a, a.d[x], b, b.d[y]) }
    if kx == EX_LIKE { return sql_same_bound_expr(db, tid, a, a.d[x] - 2, b, b.d[y] - 2) }
    kx == EX_BIN
}

fn db_upsert_matches_index(db: Sqlite, tid: i64, key: SqlIndexKey, ep: ExprPool, u: SqlUpsert) -> bool {
    if key.cols.len() != u.target.len() { return false }
    if (key.where_expr >= 0) != (u.target_where >= 0) { return false }
    if key.where_expr >= 0 && !sql_same_bound_expr(db, tid, ep, u.target_where, key.ep, key.where_expr) { return false }
    if !key.has_expr && u.target_where < 0 {
        for i in 0..u.target_exprs.len() { if u.target_exprs[i] >= 0 { return false } }
        return db_key_matches_coll(db, tid, key, u.target, u.target_coll)
    }
    let cs = db.tbl_col_start[tid]
    let n = u.target.len()
    var used = Bytes.zeroed(n)
    for i in 0..n {
        let te = u.target_exprs[i]
        var found = false
        for j in 0..n {
            if used[j] != 0 { continue }
            let col = key.cols[j]
            let have_coll = if j < key.coll.len() { key.coll[j] } else { COLL_BINARY }
            if te < 0 {
                if col < 0 || !str_eq_ci(db.col_names.get(cs + col), u.target.get(i)) { continue }
                let want_coll = if u.target_coll[i] > 0 { u.target_coll[i] } else { db_col_coll(db, tid, col) }
                if want_coll != have_coll { continue }
            } else {
                if col >= 0 || !sql_same_bound_expr(db, tid, ep, te, key.ep, key.exprs[j]) { continue }
                let want_coll = if u.target_coll[i] > 0 { u.target_coll[i] } else { COLL_BINARY }
                if want_coll != have_coll { continue }
            }
            used[j] = 1
            found = true
            break
        }
        if !found { return false }
    }
    true
}

// Resolve against the current schema for every execution, including empty
// INSERT SELECTs. A dropped unique index invalidates its conflict target.
fn db_conflict_targets(mut db: Sqlite, tid: i64, plan: SqlPlan) -> Vec[i64] {
    var keys = Vec.with_capacity(plan.upserts.len())
    for i in 0..plan.upserts.len() {
        let u = plan.upserts[i]
        let target = u.target
        if target.len() == 0 { keys.push(-2); continue }
        let name = target.get(0)
        if target.len() == 1 && u.target_where < 0 && u.target_exprs[0] < 0 {
            let col = db_find_col(db, tid, name)
            if (col >= 0 && db.tbl_pk_col[tid] == col) || (col < 0 && db.tbl_without_rowid[tid] == 0 && (name == "rowid" || name == "_rowid_" || name == "oid")) {
                keys.push(-1)
                continue
            }
        }
        var idx = -1
        for j in 0..db.idx_tid.len() {
            if db.idx_tid[j] != tid || db.idx_dropped[j] != 0 || db.idx_unique[j] == 0 { continue }
            if db_upsert_matches_index(db, tid, db.idx_keys[j], plan.ep, u) { idx = j; break }
        }
        if idx < 0 {
            db_set_err(mut db, SQLITE_ERROR, "ON CONFLICT target is not a primary or unique key: " + name)
            return keys
        }
        keys.push(idx)
    }
    for i in 0..plan.upsert_set_cols.len() {
        if db_find_col(db, tid, plan.upsert_set_cols.get(i)) < 0 {
            db_set_err(mut db, SQLITE_ERROR, "no such column: " + plan.upsert_set_cols.get(i))
            break
        }
    }
    keys
}

fn db_conflict_loc(db: Sqlite, tid: i64, key: i64, tags: Vec, vals: Vec) -> i64 {
    let pk = db.tbl_pk_col[tid]
    if key < 0 && pk >= 0 && tags[pk] == SQLITE_INT {
        let loc = db_pk_lookup(db, tid, vals[pk])
        if loc >= 0 { return loc }
    }
    if key == -1 { return -1 }
    if key >= 0 {
        return db_unique_probe(db, key, tags, vals)
    }
    // A final untargeted clause handles any remaining unique key.
    var i = db.idx_tid.len()
    while i > 0 {
        i -= 1
        if db.idx_dropped[i] == 0 && db.idx_tid[i] == tid && db.idx_unique[i] != 0 {
            let loc = db_unique_probe(db, i, tags, vals)
            if loc >= 0 { return loc }
        }
    }
    -1
}

// View writes operate on a stable SELECT snapshot. INSTEAD OF programs do
// the actual writes, so changes() stays zero while total_changes() includes
// the commands in the body. No temporary schema objects are created.
fn db_exec_view_write(mut db: Sqlite, plan: SqlPlan, params: SqlParams, view: i64) -> SqlRows {
    if !db_has_trigger(db, plan.table_name, plan.kind) {
        db_set_err(mut db, SQLITE_ERROR, "cannot modify view without an INSTEAD OF trigger: " + plan.table_name)
        return sqlite_rows_empty()
    }
    if plan.upserts.len() > 0 {
        db_set_err(mut db, SQLITE_ERROR, "cannot UPSERT a view")
        return sqlite_rows_empty()
    }
    let insert = plan.kind == SK_INSERT
    var rows = 0 as SqlRows
    if insert {
        let shape = db_source_shape(db, plan.table_name, 0 as SqlScope, 0)
        if shape.err != "" { db_set_err(mut db, SQLITE_ERROR, shape.err); return sqlite_rows_empty() }
        rows = shape.rows
    } else {
        rows = db_view_rows(mut db, view)
        if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
    }
    let n = rows.ncols
    var cols = Vec.with_capacity(n)
    let requested = if insert { plan.target_cols } else { plan.set_cols }
    if insert && requested.len() == 0 {
        for i in 0..n { cols.push(i) }
    } else {
        for i in 0..requested.len() {
            let c = rows.col_name_map.get_or(requested.get(i), -1)
            if c < 0 {
                db_set_err(mut db, SQLITE_ERROR, "no such view column: " + requested.get(i))
                return sqlite_rows_empty()
            }
            cols.push(c)
        }
    }
    if plan.kind == SK_UPDATE {
        var probe = trigger_row(SK_UPDATE, -1 - view, n)
        for c in 0..n { probe.names.push(rows.col_names.get(c)) }
        for i in 0..cols.len() { probe.changed[cols[i]] = 1 }
        var found = false
        for id in 0..db.triggers.len() {
            if db.trigger_dropped[id] == 0 && trigger_applies(db, db.triggers[id], probe, TR_INSTEAD) { found = true; break }
        }
        if !found {
            db_set_err(mut db, SQLITE_ERROR, "no INSTEAD OF trigger for updated view columns")
            return sqlite_rows_empty()
        }
    }
    var source = 0 as SqlRows
    var count = if insert { plan.val_row_starts.len() } else { rows.nrows }
    if insert && plan.insert_query != 0 {
        source = db_nested_query(mut db, plan.insert_query, params)
        if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
        if source.ncols != cols.len() {
            db_set_err(mut db, SQLITE_ERROR, "INSERT column count does not match view")
            return sqlite_rows_empty()
        }
        count = source.nrows
    }
    var ctx = eval_ctx_new(db, plan.ep, params)
    defer { sql_drop_ctx(mut ctx) }
    ctx.relations.push(SqlRowsSlot { rows: sql_shared_rows(rows) })
    ctx.tids.push(-1); ctx.ntables = 1
    ctx.aliases.push(if plan.table_alias == "" { plan.table_name } else { plan.table_alias })
    ctx.row_bids.push(-1); ctx.row_slots.push(0)
    var names = StrVec.new()
    for i in 0..plan.ret_exprs.len() {
        if plan.ep.kind[plan.ret_exprs[i]] == EX_STAR {
            for c in 0..n { names.push(rows.col_names.get(c)) }
        } else { names.push(plan.ret_aliases.get(i)) }
    }
    var result = sqlite_rows_with_cols(names, if names.len() == 0 { 0 } else { count })
    var returning = sqlite_rows_with_cols(rows.col_names, 1)
    for i in 0..count {
        ctx.row_bids[0] = if insert { -1 } else { i >> BLK_SHIFT }
        ctx.row_slots[0] = i & BLK_MASK
        if plan.where_expr >= 0 {
            ctx.tmp_slab.clear()
            ev_eval(mut ctx, plan.where_expr)
            if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
            if !ev_is_truthy(ctx, ctx.out_tag, ctx.out_val, ctx.out_src) { continue }
        }
        var image = trigger_row(plan.kind, -1 - view, n)
        for c in 0..n {
            image.names.push(rows.col_names.get(c))
            if !insert {
                let at = i * n + c
                let tag = rows.tags[at]
                var val = rows.vals[at]
                if tag == SQLITE_TEXT || tag == SQLITE_BLOB {
                    val = db_intern_bytes(mut db, rows.slab, slab_ref_off(val), value_len(rows.slab, val))
                }
                image.old_tags[c] = tag; image.old_vals[c] = val
                image.new_tags[c] = tag; image.new_vals[c] = val
            }
        }
        if insert {
            image.new_tags[n] = SQLITE_INT
            image.new_vals[n] = -1
        }
        let arity = if insert && source == 0 { plan.val_row_lens[i] } else { cols.len() }
        if arity != 0 && arity != cols.len() {
            db_set_err(mut db, SQLITE_ERROR, "INSERT column count does not match view")
            return sqlite_rows_empty()
        }
        for j in 0..arity {
            let c = cols[j]
            ctx.tmp_slab.clear()
            if source != 0 { ev_result_cell(mut ctx, source, i * source.ncols + j) }
            else {
                let e = if insert { plan.val_exprs[plan.val_row_starts[i] + j] } else { plan.set_exprs[j] }
                ev_eval(mut ctx, e)
            }
            if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
            image.changed[c] = 1
            image.new_tags[c] = ctx.out_tag
            image.new_vals[c] = ev_materialize_for_db(mut db, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
        }
        if !db_trigger_fire(mut db, image, TR_INSTEAD) {
            if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
            continue
        }
        if names.len() > 0 {
            returning.tags.clear(); returning.vals.clear(); returning.slab.clear()
            for c in 0..n { ev_push_to_rows(mut returning, ctx, image.new_tags[c], image.new_vals[c], 0) }
            returning.nrows = 1
            ctx.relations[0].rows = sql_shared_rows(returning)
            ctx.row_bids[0] = 0; ctx.row_slots[0] = 0
            for k in 0..plan.ret_exprs.len() {
                let e = plan.ret_exprs[k]
                if plan.ep.kind[e] == EX_STAR {
                    for c in 0..n { ev_push_to_rows(mut result, ctx, image.new_tags[c], image.new_vals[c], 0) }
                } else {
                    ctx.tmp_slab.clear()
                    ev_eval(mut ctx, e)
                    if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
                    ev_push_to_rows(mut result, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
                }
            }
            result.nrows += 1
            ctx.relations[0].rows = sql_shared_rows(rows)
        }
    }
    db.last_changes = 0
    result
}

fn db_exec_insert_general(mut db: Sqlite, plan: SqlPlan, params: SqlParams) -> SqlRows {
    let tid = db_find_table(db, plan.table_name)
    if tid < 0 {
        db_set_err(mut db, SQLITE_ERROR, str.concat("no such table: ", plan.table_name))
        return sqlite_rows_empty()
    }
    let nc = db.tbl_col_count[tid]
    let cs = db.tbl_col_start[tid]
    let pkc = db.tbl_pk_col[tid]

    let keys = db_conflict_targets(mut db, tid, plan)
    if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
    var col_map = Vec.with_capacity(nc)
    if plan.target_cols.len() == 0 {
        var i: i64 = 0
        while i < nc {
            if (db.col_flags[cs + i] & CF_GENERATED) == 0 { col_map.push(i) }
            i += 1
        }
    } else {
        var i: i64 = 0
        while i < plan.target_cols.len() {
            let ci = db_find_col(db, tid, plan.target_cols.get(i))
            if ci < 0 {
                db_set_err(mut db, SQLITE_ERROR, str.concat("no such column: ", plan.target_cols.get(i)))
                return sqlite_rows_empty()
            }
            if (db.col_flags[cs + ci] & CF_GENERATED) != 0 {
                db_set_err(mut db, SQLITE_ERROR, "cannot INSERT into generated column \"" + db.col_names.get(cs + ci) + "\"")
                return sqlite_rows_empty()
            }
            col_map.push(ci)
            i += 1
        }
    }

    let has_ret = plan.ret_exprs.len() > 0
    var ret_rows = if has_ret { sqlite_rows_with_cols(db_returning_names(db, plan, tid), plan.val_row_starts.len()) } else { sqlite_rows_empty() }
    var ctx = eval_ctx_new(db, plan.ep, params)
    defer { sql_drop_ctx(mut ctx) }
    ctx.tids.push(tid); ctx.aliases.push(plan.table_name); ctx.row_bids.push(-1); ctx.row_slots.push(0); ctx.ntables = 1
    if !db_validate_subqueries(mut ctx, plan) { return sqlite_rows_empty() }

    var changed: i64 = 0
    var out_t = Vec.zeroed(1)
    var rtags = Vec.zeroed(nc)
    var rvals = Vec.zeroed(nc)

    // Read the complete source snapshot before modifying the destination,
    // then use the same constraints, UPSERT, and RETURNING path as VALUES.
    var src_rows = 0 as SqlRows
    var count = plan.val_row_starts.len()
    if plan.insert_query != 0 {
        src_rows = db_nested_query(mut db, plan.insert_query, params)
        if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
        if src_rows.ncols != col_map.len() {
            db_set_err(mut db, SQLITE_ERROR, "INSERT column count does not match SELECT")
            return sqlite_rows_empty()
        }
        count = src_rows.nrows
    }

    let has_dyn_def = db_has_dyn_default(db, tid)
    var ri: i64 = 0
    while ri < count {
        var c: i64 = 0
        while c < nc {
            if has_dyn_def && db.col_def_expr[cs + c] >= 0 {
                let dv = db_eval_col_default(mut db, cs + c, mut out_t)
                if hint.unlikely(db.last_code != SQLITE_OK) { return sqlite_rows_empty() }
                rtags[c] = out_t[0]
                rvals[c] = dv
            } else {
                rtags[c] = db.col_def_tag[cs + c]
                rvals[c] = db.col_def_val[cs + c]
            }
            c += 1
        }
        let rstart = if src_rows != 0 { ri * src_rows.ncols } else { plan.val_row_starts[ri] }
        let rlen = if src_rows != 0 { src_rows.ncols } else { plan.val_row_lens[ri] }
        if rlen != 0 && rlen != col_map.len() {
            db_set_err(mut db, SQLITE_ERROR, "INSERT column count does not match VALUES")
            return sqlite_rows_empty()
        }
        var vi: i64 = 0
        while vi < rlen && vi < col_map.len() {
            let tc = col_map[vi]
            var tag: i64 = SQLITE_NULL
            var mv: i64 = 0
            if src_rows != 0 {
                tag = src_rows.tags[rstart + vi]
                mv = src_rows.vals[rstart + vi]
                if tag == SQLITE_TEXT || tag == SQLITE_BLOB {
                    mv = db_intern_bytes(mut db, src_rows.slab, slab_ref_off(mv), value_len(src_rows.slab, mv))
                }
            } else {
                ctx.tmp_slab.clear()
                ev_eval(mut ctx, plan.val_exprs[rstart + vi])
                if hint.unlikely(db.last_code != SQLITE_OK) { return sqlite_rows_empty() }
                tag = ctx.out_tag
                mv = ev_materialize_for_db(mut db, ctx, tag, ctx.out_val, ctx.out_src)
            }
            let av = db_column_value(mut db, cs + tc, tag, mv, mut out_t)
            if hint.unlikely(db.last_code != SQLITE_OK) { return sqlite_rows_empty() }
            rtags[tc] = out_t[0]
            rvals[tc] = av
            vi += 1
        }

        let has_gen = db_has_generated(db, tid)
        if has_gen && (db.triggers.len() > 0 || keys.len() > 0) {
            let pre_rid = if pkc >= 0 && rtags[pkc] == SQLITE_INT { rvals[pkc] } else { -1 }
            if !db_eval_generated(mut db, tid, pre_rid, mut rtags, mut rvals, false) {
                if plan.conflict_mode == CONF_IGNORE {
                    db_clear_err(mut db)
                    ri += 1
                    continue
                }
                break
            }
        }
        var fired = 0 as SqlTriggerRow
        if db.triggers.len() > 0 {
            fired = db_trigger_insert(db, tid, rtags, rvals)
            if !db_trigger_fire(mut db, fired, TR_BEFORE) {
                if db.last_code != SQLITE_OK { break }
                ri += 1
                continue
            }
        }
        var upserted_loc: i64 = -1
        if keys.len() > 0 {
            var clause = 0
            var clash_loc = -1
            while clause < keys.len() {
                clash_loc = db_conflict_loc(db, tid, keys[clause], rtags, rvals)
                if clash_loc >= 0 { break }
                clause += 1
            }
            if clash_loc >= 0 {
                let action = plan.upserts[clause]
                if pkc >= 0 && rtags[pkc] != SQLITE_INT && rtags[pkc] != SQLITE_NULL {
                    db_set_err(mut db, SQLITE_CONSTRAINT, "INTEGER PRIMARY KEY requires an integer")
                    return sqlite_rows_empty()
                }
                if db_autoincrement(db, tid) {
                    let seq_tid = db_find_table(db, "sqlite_sequence")
                    let seq_loc = db_sequence_loc(db, seq_tid, tid)
                    var candidate = rvals[pkc]
                    if rtags[pkc] == SQLITE_NULL {
                        candidate = db_auto_rowid(mut db, tid, seq_loc)
                        if candidate < 0 { return sqlite_rows_empty() }
                        rtags[pkc] = SQLITE_INT
                        rvals[pkc] = candidate
                    } else if rtags[pkc] != SQLITE_INT {
                        db_set_err(mut db, SQLITE_CONSTRAINT, "INTEGER PRIMARY KEY requires an integer")
                        return sqlite_rows_empty()
                    }
                    if !db_record_sequence(mut db, tid, seq_tid, seq_loc, candidate) { return sqlite_rows_empty() }
                }
                if pkc >= 0 && rtags[pkc] == SQLITE_NULL {
                    rtags[pkc] = SQLITE_INT
                    rvals[pkc] = db.tbl_next_rowid[tid]
                }
                if has_gen {
                    let candidate_id = if pkc >= 0 { rvals[pkc] } else { db.tbl_next_rowid[tid] }
                    if !db_eval_generated(mut db, tid, candidate_id, mut rtags, mut rvals, false) {
                        return sqlite_rows_empty()
                    }
                }
                var skip = false
                for col in 0..nc {
                    if (db.col_flags[cs + col] & CF_NOT_NULL) != 0 && rtags[col] == SQLITE_NULL {
                        if plan.conflict_mode == CONF_IGNORE { skip = true; break }
                        db_set_err(mut db, SQLITE_CONSTRAINT, "NOT NULL constraint failed: " + db.col_names.get(cs + col))
                        return sqlite_rows_empty()
                    }
                }
                if !skip && db.tbl_checks[tid] >= 0 {
                    let candidate_id = if pkc >= 0 { rvals[pkc] } else { db.tbl_next_rowid[tid] }
                    let outcome = db_check_insert(mut db, tid, candidate_id, rtags, rvals, plan.conflict_mode)
                    if outcome == -2 { skip = true }
                    else if outcome != 0 { return sqlite_rows_empty() }
                }
                if skip || action.count == 0 { ri += 1; continue }
                let bid = clash_loc >> BLK_SHIFT
                let slot = clash_loc & BLK_MASK
                ctx.row_bids[0] = bid; ctx.row_slots[0] = slot
                ctx.has_excl = true; ctx.excl_tags = (__mem.ptr_of(rtags) as Vec); ctx.excl_vals = (__mem.ptr_of(rvals) as Vec)
                // All RHS expressions see the original row and changes are
                // validated together, just as in a multi-column UPDATE.
                if action.predicate >= 0 {
                    ctx.tmp_slab.clear()
                    ev_eval(mut ctx, action.predicate)
                    if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
                    if !ev_is_truthy(ctx, ctx.out_tag, ctx.out_val, ctx.out_src) {
                        ctx.has_excl = false
                        ri += 1
                        continue
                    }
                }
                let nset = action.count
                var cols = Vec.with_capacity(nset)
                var tags = Vec.with_capacity(nset)
                var vals = Vec.with_capacity(nset)
                var si: i64 = 0
                while si < nset {
                    let sc = db_find_col(db, tid, plan.upsert_set_cols.get(action.start + si))
                    if sc < 0 {
                        db_set_err(mut db, SQLITE_ERROR, "no such column: " + plan.upsert_set_cols.get(action.start + si))
                        return sqlite_rows_empty()
                    }
                    if (db.col_flags[cs + sc] & CF_GENERATED) != 0 {
                        db_set_err(mut db, SQLITE_ERROR, "cannot UPDATE generated column \"" + db.col_names.get(cs + sc) + "\"")
                        return sqlite_rows_empty()
                    }
                    ctx.tmp_slab.clear()
                    ev_eval(mut ctx, plan.upsert_set_exprs[action.start + si])
                    if hint.unlikely(db.last_code == SQLITE_TOOBIG) { return sqlite_rows_empty() }
                    let mv = ev_materialize_for_db(mut db, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
                    let av = db_column_value(mut db, cs + sc, ctx.out_tag, mv, mut out_t)
                    if hint.unlikely(db.last_code != SQLITE_OK) { return sqlite_rows_empty() }
                    cols.push(sc)
                    tags.push(out_t[0])
                    vals.push(av)
                    si += 1
                }
                if has_gen {
                    var eff_cols = Vec.with_capacity(nset + 4)
                    var eff_tags = Vec.with_capacity(nset + 4)
                    var eff_vals = Vec.with_capacity(nset + 4)
                    if !db_expand_generated_update(mut db, tid, clash_loc, cols, tags, vals, mut eff_cols, mut eff_tags, mut eff_vals) {
                        return sqlite_rows_empty()
                    }
                    cols = eff_cols; tags = eff_tags; vals = eff_vals
                }
                let eff_n = cols.len()
                si = 0
                while si < eff_n {
                    let sc = cols[si]
                    let ut = tags[si]
                    let av = vals[si]
                    if sc == pkc && (ut != SQLITE_INT || (db_pk_lookup(db, tid, av) >= 0 && db_pk_lookup(db, tid, av) != clash_loc)) {
                        db_set_err(mut db, SQLITE_CONSTRAINT, "UPSERT conflicts with INTEGER PRIMARY KEY")
                        return sqlite_rows_empty()
                    }
                    if ((db.col_flags[cs + sc] & CF_NOT_NULL) != 0 && ut == SQLITE_NULL) ||
                       db_check_col_unique_conflict(db, tid, sc, ut, av, clash_loc) >= 0 {
                        db_set_err(mut db, SQLITE_CONSTRAINT, "UPSERT violates column constraint")
                        return sqlite_rows_empty()
                    }
                    si += 1
                }
                if db.triggers.len() > 0 {
                    fired = db_trigger_update_n(db, tid, clash_loc, cols, tags, vals, nset)
                    if !db_trigger_fire(mut db, fired, TR_BEFORE) || db.row_alive[db.blk_row_base[bid] + slot] == 0 {
                        if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
                        ctx.has_excl = false
                        ri += 1
                        continue
                    }
                }
                var unused = 0 as Vec[i64]
                if db_multi_update_conflicts(db, tid, clash_loc, cols, tags, vals, CONF_ABORT, mut unused) {
                    db_set_err(mut db, SQLITE_CONSTRAINT, "UPSERT violates a composite UNIQUE constraint")
                    return sqlite_rows_empty()
                }
                if db.tbl_checks[tid] >= 0 && db_check_update(mut db, tid, clash_loc, cols, tags, vals, CONF_ABORT) != 0 {
                    return sqlite_rows_empty()
                }
                let row_mark = db.undo_op.len()
                si = 0
                while si < eff_n {
                    db_write_cell(mut db, tid, clash_loc, cols[si], tags[si], vals[si])
                    si += 1
                }
                if db.foreign_keys && db.fk_actions.len() > 0 && db.fk_heads[tid] >= 0 {
                    db_fk_fire(mut db, tid, clash_loc, row_mark)
                    if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
                }
                ctx.has_excl = false
                db.dirty = true
                upserted_loc = clash_loc
                changed += 1
            }
        }

        var final_loc = upserted_loc
        if final_loc < 0 {
            let loc = db_insert_row_raw(mut db, tid, false, 0, rtags, rvals, plan.conflict_mode)
            if loc == -1 { break }
            if loc >= 0 { final_loc = loc; changed += 1 }
        }
        if has_ret && final_loc >= 0 {
            ctx.row_bids[0] = final_loc >> BLK_SHIFT
            ctx.row_slots[0] = final_loc & BLK_MASK
            db_returning_row(mut ret_rows, mut ctx, plan)
        }
        if final_loc >= 0 && fired != 0 && db.last_code == SQLITE_OK {
            if fired.event == SK_INSERT {
                let fbid = final_loc >> BLK_SHIFT
                let fslot = final_loc & BLK_MASK
                let rid = db.row_ids[db.blk_row_base[fbid] + fslot]
                fired.new_vals[nc] = rid
                if pkc >= 0 { fired.new_vals[pkc] = rid }
                if has_gen {
                    let fbase = db.blk_cell_base[fbid] + fslot
                    for gc in 0..nc {
                        fired.new_tags[gc] = db.cell_tags[fbase + gc * BLK_SIZE]
                        fired.new_vals[gc] = db.cell_vals[fbase + gc * BLK_SIZE]
                    }
                }
            }
            let _ = db_trigger_fire(mut db, fired, TR_AFTER)
            if db.last_code != SQLITE_OK { break }
        }
        ri += 1
    }
    db.last_changes = changed
    db.total_changes += changed
    ret_rows
}

fn db_exec_update_general(mut db: Sqlite, plan: SqlPlan, params: SqlParams) -> SqlRows {
    let tid = db_find_table(db, plan.table_name)
    if tid < 0 {
        db_set_err(mut db, SQLITE_ERROR, str.concat("no such table: ", plan.table_name))
        return sqlite_rows_empty()
    }
    let cs = db.tbl_col_start[tid]
    let pkc = db.tbl_pk_col[tid]

    // Ultra-fast PK point UPDATE (enforcing NOT NULL & UNIQUE constraints!)
    if plan.fast_path == FP_PK_UPDATE {
        let loc = fp_pk_loc(db, plan, params)
        if loc < 0 { db.last_changes = 0; return sqlite_rows_empty() }
        let ucol = plan.fp_upd_col
        var ut_v = Vec.zeroed(1); var us_v = Vec.zeroed(1)
        var uv = fp_eval_rhs(plan.ep, params, plan.fp_upd_expr, mut ut_v, mut us_v)
        let ut = ut_v[0]; let us = us_v[0]
        if ut == SQLITE_TEXT || ut == SQLITE_BLOB {
            if us == 2 { uv = db_intern_str(mut db, plan.ep.s.get(uv)) }
            else if us == 1 { uv = db_intern_bytes(mut db, params.slab, slab_ref_off(uv), value_len(params.slab, uv)) }
        }
        var out_t = Vec.zeroed(1)
        uv = db_column_value(mut db, cs + ucol, ut, uv, mut out_t)
        if hint.unlikely(db.last_code != SQLITE_OK) { return sqlite_rows_empty() }
        let ntag = out_t[0]

        // Enforce NOT NULL constraint
        if (db.col_flags[cs + ucol] & CF_NOT_NULL) != 0 && ntag == SQLITE_NULL {
            if plan.conflict_mode == CONF_IGNORE {
                db.last_changes = 0
                return sqlite_rows_empty()
            }
            db_set_err(mut db, SQLITE_CONSTRAINT, str.concat("NOT NULL constraint failed: ", db.col_names.get(cs + ucol)))
            db.last_changes = 0
            return sqlite_rows_empty()
        }

        if hint.unlikely(db.tbl_checks[tid] >= 0) {
            var row = db_check_stored(db, tid, loc)
            row.tags[ucol] = ntag
            row.vals[ucol] = uv
            if db_check_candidate(mut db, tid, plan.conflict_mode) != 0 {
                db.last_changes = 0
                return sqlite_rows_empty()
            }
        }
        // Enforce UNIQUE / non-integer PRIMARY KEY constraints (skipping self `loc`)
        let clash = db_check_col_unique_conflict(db, tid, ucol, ntag, uv, loc)
        if hint.unlikely(clash >= 0) {
            if plan.conflict_mode == CONF_IGNORE {
                db.last_changes = 0
                return sqlite_rows_empty()
            }
            if plan.conflict_mode == CONF_REPLACE {
                let _ = db_trigger_delete(mut db, tid, clash, db.recursive_triggers)
                if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
                // A self-referencing cascade can delete the UPDATE target too.
                if db.row_alive[db.blk_row_base[loc >> BLK_SHIFT] + (loc & BLK_MASK)] == 0 {
                    db.last_changes = 0
                    return sqlite_rows_empty()
                }
            } else {
                db_set_err(mut db, SQLITE_CONSTRAINT, str.concat("UNIQUE constraint failed: ", db.col_names.get(cs + ucol)))
                db.last_changes = 0
                return sqlite_rows_empty()
            }
        }

        let row_mark = db.undo_op.len()
        db_write_cell(mut db, tid, loc, ucol, ntag, uv)
        if db.foreign_keys && db.fk_actions.len() > 0 && db.fk_heads[tid] >= 0 {
            db_fk_fire(mut db, tid, loc, row_mark)
            if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
        }
        db.dirty = true; db.last_changes = 1; db.total_changes += 1
        return sqlite_rows_empty()
    }

    let nset = plan.set_cols.len()
    var scols = Vec.with_capacity(nset)
    var i: i64 = 0
    while i < nset {
        let ci = db_find_col(db, tid, plan.set_cols.get(i))
        if ci < 0 { db_set_err(mut db, SQLITE_ERROR, str.concat("no such column: ", plan.set_cols.get(i))); return sqlite_rows_empty() }
        if (db.col_flags[cs + ci] & CF_GENERATED) != 0 {
            db_set_err(mut db, SQLITE_ERROR, "cannot UPDATE generated column \"" + db.col_names.get(cs + ci) + "\"")
            return sqlite_rows_empty()
        }
        scols.push(ci)
        i += 1
    }
    let has_gen = db_has_generated(db, tid)

    // Statement-level atomicity: record undo log during UPDATE so multi-row constraint failures roll back cleanly!
    let saved_tx_depth = db.tx_depth
    let stmt_undo_mark = db.undo_op.len()
    if saved_tx_depth == 0 { db.tx_depth = 1 }

    let has_ret = plan.ret_exprs.len() > 0
    var ret_rows = if has_ret { sqlite_rows_with_cols(db_returning_names(db, plan, tid), 16) } else { sqlite_rows_empty() }
    var ctx = eval_ctx_new(db, plan.ep, params)
    defer { sql_drop_ctx(mut ctx) }
    let nj = plan.join_tables.len()
    ctx.tids.push(tid); ctx.aliases.push(plan.table_alias); ctx.row_bids.push(-1); ctx.row_slots.push(0); ctx.ntables = 1
    if nj > 0 {
        for ji in 0..nj {
            if !ev_bind_source(mut ctx, plan, ji + 1, plan.join_tables.get(ji), plan.join_aliases.get(ji)) {
                db_rewind_undo(mut db, stmt_undo_mark)
                db.tx_depth = saved_tx_depth
                return sqlite_rows_empty()
            }
        }
        if !ev_bind_columns(mut ctx, plan) {
            db_rewind_undo(mut db, stmt_undo_mark)
            db.tx_depth = saved_tx_depth
            return sqlite_rows_empty()
        }
    } else if !db_validate_subqueries(mut ctx, plan) { return sqlite_rows_empty() }
    let nt = ctx.ntables
    var out_t = Vec.zeroed(1)
    var new_tags = Vec.zeroed(nset)
    var new_vals = Vec.zeroed(nset)
    var replace_locs = Vec.new()
    var changed: i64 = 0

    // Freeze the target set before a trigger can insert new rows or
    // change the predicate for another row in the same UPDATE.
    let triggered = db.triggers.len() > 0 && db_has_trigger(db, plan.table_name, SK_UPDATE)
    let last_bid = db.tbl_last_blk[tid]
    let last_count = if last_bid >= 0 { db.blk_count[last_bid] } else { 0 }
    var targets = 0 as Bytes
    let use_tuples = nj > 0
    var upd_tuples = if use_tuples { Vec.new() } else { 0 as Vec[i64] }
    if use_tuples {
        var raw_tuples = Vec.with_capacity((db.tbl_row_count[tid] + 1) * nt)
        var b0 = db.tbl_first_blk[tid]
        while b0 >= 0 {
            let rbase0 = db.blk_row_base[b0]
            for s0 in 0..db.blk_count[b0] {
                if db.row_alive[rbase0 + s0] == 0 { continue }
                raw_tuples.push((b0 << BLK_SHIFT) | s0)
                for _p in 1..nt { raw_tuples.push(-1) }
            }
            b0 = db.blk_next[b0]
        }
        for ji in 0..nj {
            raw_tuples = ev_execute_join(mut ctx, ctx.joins.steps[ji], raw_tuples, -1)
            if db.last_code != SQLITE_OK {
                db_rewind_undo(mut db, stmt_undo_mark)
                db.tx_depth = saved_tx_depth
                return sqlite_rows_empty()
            }
        }
        var seen_locs = HashMap.new()
        let cur_n = raw_tuples.len() / nt
        for ri in 0..cur_n {
            let loc0 = raw_tuples[ri * nt]
            if loc0 < 0 || seen_locs.contains(loc0) { continue }
            for ti in 0..nt {
                let lt = raw_tuples[ri * nt + ti]
                ctx.row_bids[ti] = if lt >= 0 { lt >> BLK_SHIFT } else { -1 }
                ctx.row_slots[ti] = if lt >= 0 { lt & BLK_MASK } else { 0 }
            }
            if ev_join_filter(mut ctx, plan) {
                seen_locs.insert(loc0, 1)
                for ti in 0..nt { upd_tuples.push(raw_tuples[ri * nt + ti]) }
            }
            if db.last_code != SQLITE_OK {
                db_rewind_undo(mut db, stmt_undo_mark)
                db.tx_depth = saved_tx_depth
                return sqlite_rows_empty()
            }
        }
    } else if triggered && plan.where_expr >= 0 {
        targets = Bytes.zeroed(db.row_alive.len())
        var block = db.tbl_first_blk[tid]
        while block >= 0 {
            let base = db.blk_row_base[block]
            for slot in 0..db.blk_count[block] {
                if db.row_alive[base + slot] == 0 { continue }
                ctx.row_bids[0] = block; ctx.row_slots[0] = slot
                ctx.tmp_slab.clear()
                ev_eval(mut ctx, plan.where_expr)
                if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
                if ev_is_truthy(ctx, ctx.out_tag, ctx.out_val, ctx.out_src) { targets[base + slot] = 1 }
            }
            block = db.blk_next[block]
        }
    }
    var ui: i64 = 0
    let upd_total = if use_tuples { upd_tuples.len() / nt } else { 0 }
    var iter_bid = if use_tuples { -1 } else { db.tbl_first_blk[tid] }
    var iter_s: i64 = 0
    while (use_tuples && ui < upd_total) || (!use_tuples && iter_bid >= 0) {
        var bid: i64 = iter_bid
        var s: i64 = iter_s
        if use_tuples {
            let loc0 = upd_tuples[ui * nt]
            bid = loc0 >> BLK_SHIFT
            s = loc0 & BLK_MASK
            for ti in 0..nt {
                let lt = upd_tuples[ui * nt + ti]
                ctx.row_bids[ti] = if lt >= 0 { lt >> BLK_SHIFT } else { -1 }
                ctx.row_slots[ti] = if lt >= 0 { lt & BLK_MASK } else { 0 }
            }
            ui += 1
        } else {
            let cnt = if iter_bid == last_bid { last_count } else { db.blk_count[iter_bid] }
            if iter_s >= cnt {
                if iter_bid == last_bid { iter_bid = -1 } else { iter_bid = db.blk_next[iter_bid] }
                iter_s = 0
                continue
            }
            iter_s += 1
            ctx.row_bids[0] = bid; ctx.row_slots[0] = s
        }
        let rbase = db.blk_row_base[bid]
        if db.row_alive[rbase + s] != 0 {
            var matched = use_tuples || targets == 0 || targets[rbase + s] != 0
            if !use_tuples && !triggered && plan.where_expr >= 0 {
                ctx.tmp_slab.clear()
                ev_eval(mut ctx, plan.where_expr)
                matched = ev_is_truthy(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
            }
            if matched {
                // Evaluate all SET RHS expressions before mutating row
                var si: i64 = 0
                while si < nset {
                    ctx.tmp_slab.clear()
                    ev_eval(mut ctx, plan.set_exprs[si])
                    if hint.unlikely(db.last_code == SQLITE_TOOBIG) { return sqlite_rows_empty() }
                    let mv = ev_materialize_for_db(mut db, ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
                    let av = db_column_value(mut db, cs + scols[si], ctx.out_tag, mv, mut out_t)
                    if hint.unlikely(db.last_code != SQLITE_OK) { return sqlite_rows_empty() }
                    new_tags[si] = out_t[0]; new_vals[si] = av
                    si += 1
                }
                let loc = (bid << BLK_SHIFT) | s
                let old_rid = db.row_ids[rbase + s]
                var eff_cols = scols
                var eff_tags = new_tags
                var eff_vals = new_vals
                var eff_n = nset
                if has_gen {
                    eff_cols = Vec.with_capacity(nset + 4)
                    eff_tags = Vec.with_capacity(nset + 4)
                    eff_vals = Vec.with_capacity(nset + 4)
                    if !db_expand_generated_update(mut db, tid, loc, scols, new_tags, new_vals, mut eff_cols, mut eff_tags, mut eff_vals) {
                        if plan.conflict_mode == CONF_IGNORE {
                            db_clear_err(mut db)
                            continue
                        }
                        db_rewind_undo(mut db, stmt_undo_mark)
                        db.tx_depth = saved_tx_depth
                        db.last_changes = 0
                        return sqlite_rows_empty()
                    }
                    eff_n = eff_cols.len()
                }
                var fired = 0 as SqlTriggerRow
                if db.triggers.len() > 0 {
                    fired = db_trigger_update_n(db, tid, loc, eff_cols, eff_tags, eff_vals, nset)
                    if !db_trigger_fire(mut db, fired, TR_BEFORE) || db.row_alive[rbase + s] == 0 {
                        if db.last_code != SQLITE_OK {
                            if db.trigger_raise == TR_FAIL { db.last_changes = changed; db.total_changes += changed }
                            return sqlite_rows_empty()
                        }
                        continue
                    }
                }

                // Validate ALL NOT NULL, PRIMARY KEY, and UNIQUE constraints BEFORE mutating this row!
                var skip_row = false
                var err_msg = ""
                replace_locs.clear()
                si = 0
                while si < eff_n {
                    let sc = eff_cols[si]
                    let nt = eff_tags[si]
                    let nv = eff_vals[si]
                    if sc == pkc {
                        if nt == SQLITE_NULL {
                            if plan.conflict_mode == CONF_IGNORE { skip_row = true; break }
                            err_msg = str.concat("NOT NULL constraint failed: ", db.col_names.get(cs + sc))
                            break
                        }
                        if nt != SQLITE_INT {
                            if plan.conflict_mode == CONF_IGNORE { skip_row = true; break }
                            err_msg = str.concat("datatype mismatch: ", db.col_names.get(cs + sc))
                            break
                        }
                        if nv != old_rid {
                            let pk_clash = db_pk_lookup(db, tid, nv)
                            if pk_clash >= 0 && pk_clash != loc {
                                if plan.conflict_mode == CONF_IGNORE { skip_row = true; break }
                                if plan.conflict_mode == CONF_REPLACE {
                                    replace_locs.push(pk_clash)
                                } else {
                                    err_msg = "UNIQUE constraint failed: PRIMARY KEY"
                                    break
                                }
                            }
                        }
                    } else {
                        if (db.col_flags[cs + sc] & CF_NOT_NULL) != 0 && nt == SQLITE_NULL {
                            if plan.conflict_mode == CONF_IGNORE { skip_row = true; break }
                            err_msg = str.concat("NOT NULL constraint failed: ", db.col_names.get(cs + sc))
                            break
                        }
                        let clash = db_check_col_unique_conflict(db, tid, sc, nt, nv, loc)
                        if clash >= 0 {
                            if plan.conflict_mode == CONF_IGNORE { skip_row = true; break }
                            if plan.conflict_mode == CONF_REPLACE {
                                replace_locs.push(clash)
                            } else {
                                err_msg = str.concat("UNIQUE constraint failed: ", db.col_names.get(cs + sc))
                                break
                            }
                        }
                    }
                    si += 1
                }

                if !skip_row && err_msg == "" && db_multi_update_conflicts(db, tid, loc, eff_cols, eff_tags, eff_vals, plan.conflict_mode, mut replace_locs) {
                    if plan.conflict_mode == CONF_IGNORE { skip_row = true }
                    else { err_msg = "UNIQUE constraint failed on composite key" }
                }
                if str.len(err_msg) > 0 {
                    db_rewind_undo(mut db, stmt_undo_mark)
                    db.tx_depth = saved_tx_depth
                    db_set_err(mut db, SQLITE_CONSTRAINT, err_msg)
                    db.last_changes = 0
                    return sqlite_rows_empty()
                }
                if !skip_row && db.tbl_checks[tid] >= 0 {
                    let result = db_check_update(mut db, tid, loc, eff_cols, eff_tags, eff_vals, plan.conflict_mode)
                    if result == -1 { return sqlite_rows_empty() }
                    if result == -2 { skip_row = true }
                }
                if skip_row { continue }

                var rli: i64 = 0
                while rli < replace_locs.len() {
                    let _ = db_trigger_delete(mut db, tid, replace_locs[rli], db.recursive_triggers)
                    if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
                    rli += 1
                }
                if rli > 0 && db.row_alive[rbase + s] == 0 { continue }

                let row_mark = db.undo_op.len()
                si = 0
                while si < eff_n {
                    db_write_cell(mut db, tid, loc, eff_cols[si], eff_tags[si], eff_vals[si])
                    si += 1
                }
                if db.foreign_keys && db.fk_actions.len() > 0 && db.fk_heads[tid] >= 0 {
                    db_fk_fire(mut db, tid, loc, row_mark)
                    if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
                }
                changed += 1
                db.dirty = true
                if has_ret {
                    db_returning_row(mut ret_rows, mut ctx, plan)
                }
                if fired != 0 && db.last_code == SQLITE_OK {
                    let _ = db_trigger_fire(mut db, fired, TR_AFTER)
                    if db.last_code != SQLITE_OK {
                        if db.trigger_raise == TR_FAIL { db.last_changes = changed; db.total_changes += changed }
                        return sqlite_rows_empty()
                    }
                }
            }
        }
    }
    if saved_tx_depth == 0 {
        db.undo_op.set_len(stmt_undo_mark)
        db.undo_a.set_len(stmt_undo_mark)
        db.undo_b.set_len(stmt_undo_mark)
        db.undo_c.set_len(stmt_undo_mark)
        db.undo_d.set_len(stmt_undo_mark)
        db.tx_depth = 0
    }
    db.last_changes = changed
    db.total_changes += changed
    ret_rows
}

fn db_exec_delete_general(mut db: Sqlite, plan: SqlPlan, params: SqlParams) -> SqlRows {
    let tid = db_find_table(db, plan.table_name)
    if tid < 0 {
        db_set_err(mut db, SQLITE_ERROR, str.concat("no such table: ", plan.table_name))
        return sqlite_rows_empty()
    }
    if plan.fast_path == FP_PK_DELETE {
        let loc = fp_pk_loc(db, plan, params)
        if loc < 0 { db.last_changes = 0; return sqlite_rows_empty() }
        db_delete_row_loc(mut db, tid, loc)
        if db.last_code != SQLITE_OK { return sqlite_rows_empty() }
        db.last_changes = 1; db.total_changes += 1
        return sqlite_rows_empty()
    }

    let has_ret = plan.ret_exprs.len() > 0
    var ret_rows = if has_ret { sqlite_rows_with_cols(db_returning_names(db, plan, tid), 16) } else { sqlite_rows_empty() }
    var ctx = eval_ctx_new(db, plan.ep, params)
    defer { sql_drop_ctx(mut ctx) }
    ctx.tids.push(tid); ctx.aliases.push(plan.table_alias); ctx.row_bids.push(-1); ctx.row_slots.push(0); ctx.ntables = 1
    if !db_validate_subqueries(mut ctx, plan) { return sqlite_rows_empty() }
    var to_del = Vec.with_capacity(16)

    var bid = db.tbl_first_blk[tid]
    while bid >= 0 {
        let cnt = db.blk_count[bid]
        let rbase = db.blk_row_base[bid]
        var s: i64 = 0
        while s < cnt {
            if db.row_alive[rbase + s] != 0 {
                var matched = true
                if plan.where_expr >= 0 {
                    ctx.row_bids[0] = bid; ctx.row_slots[0] = s
                    ctx.tmp_slab.clear()
                    ev_eval(mut ctx, plan.where_expr)
                    matched = ev_is_truthy(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
                }
                if matched {
                    let loc = (bid << BLK_SHIFT) | s
                    to_del.push(loc)
                }
            }
            s += 1
        }
        bid = db.blk_next[bid]
    }
    var i: i64 = 0
    var changed: i64 = 0
    while i < to_del.len() {
        let loc = to_del[i]
        let block = loc >> BLK_SHIFT
        let slot = loc & BLK_MASK
        // A preceding self-cascade may already have removed this row.
        if db.row_alive[db.blk_row_base[block] + slot] != 0 {
            let deleted = db_trigger_delete(mut db, tid, loc, true)
            if db.last_code != SQLITE_OK {
                if db.trigger_raise == TR_FAIL {
                    db.last_changes = changed + (if deleted { 1 } else { 0 })
                    db.total_changes += db.last_changes
                }
                return sqlite_rows_empty()
            }
            if !deleted { i += 1; continue }
            if has_ret {
                ctx.row_bids[0] = block; ctx.row_slots[0] = slot
                db_returning_row(mut ret_rows, mut ctx, plan)
            }
            changed += 1
        }
        i += 1
    }
    db.last_changes = changed
    db.total_changes += changed
    ret_rows
}

// Real structural integrity checker across all live tables, PAX blocks, row counts,
// PK map consistency, NOT NULL & slab invariants, and secondary index validity.
fn db_run_integrity_check(db: Sqlite, check_indexes: bool) -> StrVec {
    var errs = StrVec.with_capacity(8)
    let max_errs: i64 = 100
    let nblks = db.blk_tid.len()

    // 1. Validate index chain pool structural integrity
    if db.idx_chain_loc.len() != db.idx_chain_next.len() {
        errs.push("index chain pool length mismatch between idx_chain_loc and idx_chain_next")
    } else if check_indexes {
        var ni: i64 = 0
        let clen = db.idx_chain_loc.len()
        while ni < clen && errs.len() < max_errs {
            let loc = db.idx_chain_loc[ni]
            let bid = loc >> BLK_SHIFT
            let slot = loc & BLK_MASK
            let nxt = db.idx_chain_next[ni]
            if bid < 0 || bid >= nblks || slot < 0 || slot >= BLK_SIZE {
                errs.push(str.concat("corrupt index chain loc at node ", str.from_i64(ni)))
            } else if nxt < -1 || nxt >= ni {
                errs.push(str.concat("corrupt index chain next pointer at node ", str.from_i64(ni)))
            }
            ni += 1
        }
    }

    // 2. Validate every live table: schema bounds, PAX block chain, row_count vs alive slots, PK map & cell invariants
    let ntbls = db.tbl_names.len()
    var tid: i64 = 0
    while tid < ntbls && errs.len() < max_errs {
        if db.tbl_dropped[tid] == 0 {
            let tname = db.tbl_names.get(tid)
            let cs = db.tbl_col_start[tid]
            let nc = db.tbl_col_count[tid]
            let pkc = db.tbl_pk_col[tid]
            if cs < 0 || nc < 0 || cs + nc > db.col_names.len() || pkc >= nc {
                errs.push(str.concat("table ", str.concat(tname, ": invalid column schema metadata")))
                tid += 1
                continue
            }

            var blk_ord: i64 = 0
            var last_seen_bid: i64 = -1
            var alive_count: i64 = 0
            var slot_sum: i64 = 0
            var bid = db.tbl_first_blk[tid]
            var chain_ok = true

            while bid >= 0 && errs.len() < max_errs {
                if blk_ord > nblks {
                    errs.push(str.concat("table ", str.concat(tname, ": cycle detected in PAX block chain")))
                    chain_ok = false
                    break
                }
                if bid >= nblks {
                    errs.push(str.concat("table ", str.concat(tname, str.concat(": out-of-range PAX block id ", str.from_i64(bid)))))
                    chain_ok = false
                    break
                }
                if db.blk_tid[bid] != tid {
                    errs.push(str.concat("table ", str.concat(tname, str.concat(": PAX block owner mismatch on block ", str.from_i64(bid)))))
                }
                let mapped_bid = db.tbl_blk_map.get_or((tid << 24) | blk_ord, -1)
                if mapped_bid != bid {
                    errs.push(str.concat("table ", str.concat(tname, str.concat(": tbl_blk_map mismatch at ordinal ", str.from_i64(blk_ord)))))
                }
                let cnt = db.blk_count[bid]
                let rbase = db.blk_row_base[bid]
                let cbase = db.blk_cell_base[bid]
                if cnt < 0 || cnt > BLK_SIZE {
                    errs.push(str.concat("table ", str.concat(tname, str.concat(": invalid blk_count on block ", str.from_i64(bid)))))
                    chain_ok = false
                    break
                }
                if rbase < 0 || rbase + cnt > db.row_ids.len() || rbase + cnt > db.row_alive.len() {
                    errs.push(str.concat("table ", str.concat(tname, str.concat(": PAX row arena out-of-bounds on block ", str.from_i64(bid)))))
                    chain_ok = false
                    break
                }
                if cbase < 0 || cbase + nc * BLK_SIZE > db.cell_vals.len() || cbase + nc * BLK_SIZE > db.cell_tags.len() {
                    errs.push(str.concat("table ", str.concat(tname, str.concat(": PAX cell arena out-of-bounds on block ", str.from_i64(bid)))))
                    chain_ok = false
                    break
                }

                slot_sum += cnt
                var s: i64 = 0
                while s < cnt && errs.len() < max_errs {
                    if db.row_alive[rbase + s] != 0 {
                        alive_count += 1
                        let rid = db.row_ids[rbase + s]
                        let loc = (bid << BLK_SHIFT) | s
                        let found_loc = db_pk_lookup(db, tid, rid)
                        if found_loc != loc {
                            errs.push(str.concat("table ", str.concat(tname, str.concat(": PK map mismatch for rowid ", str.from_i64(rid)))))
                        }
                        if db.tbl_seq_pk[tid] != 0 {
                            let expected_rid = blk_ord * BLK_SIZE + s + 1
                            if rid != expected_rid {
                                errs.push(str.concat("table ", str.concat(tname, str.concat(": seq_pk invariant broken at rowid ", str.from_i64(rid)))))
                            }
                        }
                        if pkc >= 0 {
                            let pk_cidx = cbase + pkc * BLK_SIZE + s
                            if db.cell_tags[pk_cidx] != SQLITE_INT || db.cell_vals[pk_cidx] != rid {
                                errs.push(str.concat("table ", str.concat(tname, str.concat(": PK cell does not match rowid ", str.from_i64(rid)))))
                            }
                        }
                        var c: i64 = 0
                        while c < nc && errs.len() < max_errs {
                            let cidx = cbase + c * BLK_SIZE + s
                            let ct = db.cell_tags[cidx]
                            let cv = db.cell_vals[cidx]
                            if c != pkc && (db.col_flags[cs + c] & CF_NOT_NULL) != 0 && ct == SQLITE_NULL {
                                errs.push(str.concat("table ", str.concat(tname, str.concat(": NOT NULL violation on column ", db.col_names.get(cs + c)))))
                            }
                            if ct == SQLITE_TEXT || ct == SQLITE_BLOB {
                                if slab_ref_is_big(cv) {
                                    let bi = cv & SLAB_BIG_MASK
                                    if bi < 0 || bi >= db.big_blob_off.len() || (db.big_blob_off[bi] >= 0 && db.big_blob_off[bi] + db.big_blob_len[bi] > db.big_blobs.len()) {
                                        errs.push(str.concat("table ", str.concat(tname, str.concat(": corrupt big-blob ref at rowid ", str.from_i64(rid)))))
                                    }
                                } else {
                                    let so = slab_ref_off(cv)
                                    let sl = slab_ref_len(cv)
                                    if so < 0 || sl < 0 || so + sl > db.blob_arena.len() {
                                        errs.push(str.concat("table ", str.concat(tname, str.concat(": corrupt blob_arena ref at rowid ", str.from_i64(rid)))))
                                    }
                                }
                            }
                            c += 1
                        }
                    } else if db.tbl_seq_pk[tid] != 0 {
                        errs.push(str.concat("table ", str.concat(tname, ": dead slot present while tbl_seq_pk is enabled")))
                    }
                    s += 1
                }
                last_seen_bid = bid
                blk_ord += 1
                bid = db.blk_next[bid]
            }

            if chain_ok && errs.len() < max_errs {
                if blk_ord != db.tbl_blk_count[tid] {
                    errs.push(str.concat("table ", str.concat(tname, str.concat(": blk_count mismatch (metadata=", str.concat(str.from_i64(db.tbl_blk_count[tid]), str.concat(", actual=", str.concat(str.from_i64(blk_ord), ")")))))))
                }
                if last_seen_bid != db.tbl_last_blk[tid] {
                    errs.push(str.concat("table ", str.concat(tname, ": tbl_last_blk pointer mismatch")))
                }
                if slot_sum != db.tbl_total_slots[tid] {
                    errs.push(str.concat("table ", str.concat(tname, str.concat(": total_slots mismatch (metadata=", str.concat(str.from_i64(db.tbl_total_slots[tid]), str.concat(", actual=", str.concat(str.from_i64(slot_sum), ")")))))))
                }
                if alive_count != db.tbl_row_count[tid] {
                    errs.push(str.concat("table ", str.concat(tname, str.concat(": row_count mismatch (metadata=", str.concat(str.from_i64(db.tbl_row_count[tid]), str.concat(", alive=", str.concat(str.from_i64(alive_count), ")")))))))
                }
            }
        }
        tid += 1
    }

    // Every live row was checked above. An extra index entry would make
    // a deleted key reachable even if all live lookups are correct.
    for table in 0..ntbls {
        if errs.len() >= max_errs { break }
        if db.tbl_dropped[table] == 0 && db.tbl_seq_pk[table] == 0 &&
           db.row_indexes[table].entries.len() != db.tbl_row_count[table] {
            errs.push("primary key index count mismatch for " + db.tbl_names.get(table))
        }
    }

    // 4. Validate all active secondary indexes (reachability & UNIQUE invariant for every live row)
    if check_indexes {
        let nidx = db.idx_tid.len()
        let clen = db.idx_chain_loc.len()
        var ii: i64 = 0
        while ii < nidx && errs.len() < max_errs {
            if db.idx_dropped[ii] == 0 {
                let iname = db.idx_names.get(ii)
                let itid = db.idx_tid[ii]
                let icol = db.idx_col[ii]
                if itid < 0 || itid >= ntbls || db.tbl_dropped[itid] != 0 {
                    errs.push(str.concat("index ", str.concat(iname, ": references dropped or invalid table")))
                    ii += 1
                    continue
                }
                if (!db.idx_keys[ii].has_expr && icol < 0) || icol >= db.tbl_col_count[itid] {
                    errs.push(str.concat("index ", str.concat(iname, ": column index out of range")))
                    ii += 1
                    continue
                }
                var ibid = db.tbl_first_blk[itid]
                var bsteps: i64 = 0
                while ibid >= 0 && ibid < nblks && bsteps <= nblks && errs.len() < max_errs {
                    let cnt = db.blk_count[ibid]
                    let rbase = db.blk_row_base[ibid]
                    let key = db.idx_keys[ii]
                    let special = sql_idx_is_special(key)
                    let cbase = db.blk_cell_base[ibid] + (if icol >= 0 { icol * BLK_SIZE } else { 0 })
                    var s: i64 = 0
                    while s < cnt && errs.len() < max_errs {
                        if db.row_alive[rbase + s] != 0 {
                            let loc = (ibid << BLK_SHIFT) | s
                            let none = 0 as Vec[i64]
                            if special {
                                let base = db_loc_base(db, loc)
                                if db_idx_row_matches(db, key, itid, base, none, none) {
                                    let h = db_multi_hash(db, ii, base, none, none)
                                    if h != 0 {
                                        var entry = db.multi_heads[ii].entries.get_or(h, -1)
                                        var found_self = false
                                        var dup_found = false
                                        var checked = 0
                                        while entry >= 0 && entry < clen && checked <= clen {
                                            let other = db.idx_chain_loc[entry]
                                            if other == loc { found_self = true }
                                            else if db.idx_unique[ii] != 0 && db_multi_equal(db, ii, base, none, none, other) { dup_found = true }
                                            entry = db.idx_chain_next[entry]
                                            checked += 1
                                        }
                                        if !found_self {
                                            errs.push(str.concat("index ", str.concat(iname, str.concat(": missing entry for rowid ", str.from_i64(db.row_ids[rbase + s])))))
                                        }
                                        if dup_found {
                                            errs.push(str.concat("UNIQUE index ", str.concat(iname, str.concat(": duplicate key at rowid ", str.from_i64(db.row_ids[rbase + s])))))
                                        }
                                    }
                                }
                                s += 1
                                continue
                            }
                            let ct = db.cell_tags[cbase + s]
                            let cv = db.cell_vals[cbase + s]
                            if ct != SQLITE_NULL {
                                var node: i64 = -1
                                if ct == SQLITE_INT || ct == SQLITE_REAL {
                                    node = db.idx_int_head.get_or(db_idx_int_key(ii, ct, cv), 0) - 1
                                } else {
                                    node = db.idx_str_head.get_or(db_idx_str_key_val(db, ii, ct, cv), 0) - 1
                                }
                                let icoll = if db.idx_keys[ii].coll.len() > 0 { db.idx_keys[ii].coll[0] } else { COLL_BINARY }
                                var found_self = false
                                var dup_found = false
                                var steps: i64 = 0
                                while node >= 0 && node < clen && steps <= clen {
                                    let nloc = db.idx_chain_loc[node]
                                    if nloc == loc {
                                        found_self = true
                                    } else if db.idx_unique[ii] != 0 && !dup_found {
                                        let nb = nloc >> BLK_SHIFT
                                        let ns = nloc & BLK_MASK
                                        if nb >= 0 && nb < nblks && db.blk_tid[nb] == itid && ns < db.blk_count[nb] && db.row_alive[db.blk_row_base[nb] + ns] != 0 {
                                            let ncidx = db.blk_cell_base[nb] + icol * BLK_SIZE + ns
                                            if db.idx_keys[ii].cols.len() == 1 {
                                                dup_found = sqlite_val_cmp_coll(db, ct, cv, db.cell_tags[ncidx], db.cell_vals[ncidx], icoll) == 0
                                            }
                                        }
                                    }
                                    node = db.idx_chain_next[node]
                                    steps += 1
                                }
                                if db.idx_keys[ii].cols.len() > 1 {
                                    let none = 0 as Vec[i64]
                                    let base = db_loc_base(db,loc)
                                    let h = db_multi_hash(db,ii,base,none,none)
                                    if h != 0 {
                                        var entry = db.multi_heads[ii].entries.get_or(h,-1)
                                        var seen = false
                                        var checked = 0
                                        while entry >= 0 && entry < clen && checked <= clen {
                                            let other = db.idx_chain_loc[entry]
                                            if other == loc { seen = true }
                                            else if db.idx_unique[ii] != 0 && db_multi_equal(db,ii,base,none,none,other) { dup_found = true }
                                            entry = db.idx_chain_next[entry]
                                            checked += 1
                                        }
                                        found_self = found_self && seen
                                    }
                                }
                                if !found_self {
                                    errs.push(str.concat("index ", str.concat(iname, str.concat(": missing entry for rowid ", str.from_i64(db.row_ids[rbase + s])))))
                                }
                                if dup_found {
                                    errs.push(str.concat("UNIQUE index ", str.concat(iname, str.concat(": duplicate key at rowid ", str.from_i64(db.row_ids[rbase + s])))))
                                }
                            }
                        }
                        s += 1
                    }
                    ibid = db.blk_next[ibid]
                    bsteps += 1
                }
            }
            ii += 1
        }
    }
    errs
}

fn meta_int(mut rows: SqlRows, v: i64) {
    rows.tags.push(SQLITE_INT)
    rows.vals.push(v)
}

fn meta_text(mut rows: SqlRows, text: str) {
    rows.tags.push(SQLITE_TEXT)
    rows.vals.push(slab_append_str(mut rows.slab, text))
}

fn sqlite_index_metadata(db: Sqlite, name: str, arg: str) -> SqlRows {
    var cols = StrVec.new()
    let key = str.to_lower(arg)
    if name == "index_list" {
        cols.push("seq"); cols.push("name"); cols.push("unique"); cols.push("origin"); cols.push("partial")
        var rows = sqlite_rows_with_cols(cols, 4)
        let tid = db_find_table(db, key)
        if tid < 0 { return rows }
        var i = db.idx_names.len()
        while i > 0 {
            i -= 1
            if db.idx_dropped[i] != 0 || db.idx_tid[i] != tid { continue }
            var origin = "c"
            if db.idx_sql.get(i) == "" {
                origin = if db.idx_keys[i].primary { "pk" } else { "u" }
            }
            meta_int(mut rows, rows.nrows)
            meta_text(mut rows, db.idx_names.get(i))
            meta_int(mut rows, db.idx_unique[i])
            meta_text(mut rows, origin)
            meta_int(mut rows, if db.idx_keys[i].where_expr >= 0 { 1 } else { 0 })
            rows.nrows += 1
        }
        return rows
    }
    let extended = name == "index_xinfo"
    cols.push("seqno"); cols.push("cid"); cols.push("name")
    if extended { cols.push("desc"); cols.push("coll"); cols.push("key") }
    var rows = sqlite_rows_with_cols(cols, 2)
    let i = db.idx_name_map.get_or(key, -1)
    if i < 0 || db.idx_dropped[i] != 0 || db.tbl_dropped[db.idx_tid[i]] != 0 { return rows }
    let definition = db.idx_keys[i]
    let cs = db.tbl_col_start[db.idx_tid[i]]
    for k in 0..definition.cols.len() {
        let col = definition.cols[k]
        meta_int(mut rows, k)
        meta_int(mut rows, col)
        if col < 0 { rows.tags.push(SQLITE_NULL); rows.vals.push(0) }
        else { meta_text(mut rows, db.col_names.get(cs + col)) }
        if extended {
            meta_int(mut rows, definition.desc[k])
            let kc = if k < definition.coll.len() { definition.coll[k] } else { COLL_BINARY }
            meta_text(mut rows, sql_coll_name(kc))
            meta_int(mut rows, 1)
        }
        rows.nrows += 1
    }
    if extended {
        let itid = db.idx_tid[i]
        if db.tbl_without_rowid[itid] != 0 {
            let extra = db_without_rowid_extra_cols(db, itid, definition)
            let pk_iid = db_without_rowid_pk(db, itid)
            for ek in 0..extra.len() {
                let ecol = extra[ek]
                var edesc: i64 = 0
                var ecoll = COLL_BINARY
                if !definition.primary && pk_iid >= 0 {
                    let pk_key = db.idx_keys[pk_iid]
                    for pk_i in 0..pk_key.cols.len() {
                        if pk_key.cols[pk_i] == ecol {
                            edesc = pk_key.desc[pk_i]
                            if pk_i < pk_key.coll.len() { ecoll = pk_key.coll[pk_i] }
                            break
                        }
                    }
                }
                meta_int(mut rows, definition.cols.len() + ek)
                meta_int(mut rows, ecol)
                meta_text(mut rows, db.col_names.get(cs + ecol))
                meta_int(mut rows, edesc)
                meta_text(mut rows, sql_coll_name(ecoll))
                meta_int(mut rows, 0)
                rows.nrows += 1
            }
        } else {
            // Rowid tables always append the ascending rowid, even when an
            // INTEGER PRIMARY KEY alias was explicitly named in the index.
            meta_int(mut rows, definition.cols.len()); meta_int(mut rows, -1)
            rows.tags.push(SQLITE_NULL); rows.vals.push(0)
            meta_int(mut rows, 0); meta_text(mut rows, "BINARY"); meta_int(mut rows, 0)
            rows.nrows += 1
        }
    }
    rows
}

fn fk_row_text(mut rows: SqlRows, value: str) {
    rows.tags.push(SQLITE_TEXT)
    rows.vals.push(slab_append_str(mut rows.slab, value))
}

fn fk_row_int(mut rows: SqlRows, value: i64) {
    rows.tags.push(SQLITE_INT)
    rows.vals.push(value)
}

fn db_fk_list(db: Sqlite, table: str) -> SqlRows {
    var cols = StrVec.with_capacity(8)
    cols.push("id"); cols.push("seq"); cols.push("table"); cols.push("from")
    cols.push("to"); cols.push("on_update"); cols.push("on_delete"); cols.push("match")
    var rows = sqlite_rows_with_cols(cols, 2)
    let tid = db_find_table(db, str.to_lower(table))
    if tid < 0 { return rows }
    // SQLite assigns foreign key ids in reverse declaration order.
    var i = db.tbl_fk_count[tid] - 1
    while i >= 0 {
        let fk = db.fks[db.tbl_fk_start[tid] + i]
        for k in 0..fk.child_cols.len() {
            fk_row_int(mut rows, db.tbl_fk_count[tid] - 1 - i)
            fk_row_int(mut rows, k)
            fk_row_text(mut rows, fk.parent)
            fk_row_text(mut rows, db.col_names.get(db.tbl_col_start[tid] + fk.child_cols[k]))
            if fk.keys.len() == 0 { rows.tags.push(SQLITE_NULL); rows.vals.push(0) }
            else { fk_row_text(mut rows, fk.keys.get(k)) }
            fk_row_text(mut rows, fk_action_name(fk.on_update))
            fk_row_text(mut rows, fk_action_name(fk.on_delete))
            fk_row_text(mut rows, "NONE")
            rows.nrows += 1
        }
        i -= 1
    }
    rows
}

fn db_fk_check(mut db: Sqlite, table: str) -> SqlRows {
    var cols = StrVec.with_capacity(4)
    cols.push("table"); cols.push("rowid"); cols.push("parent"); cols.push("fkid")
    var rows = sqlite_rows_with_cols(cols, 4)
    let only = db_find_table(db, str.to_lower(table))
    if table != "" && only < 0 {
        db_set_err(mut db, SQLITE_ERROR, "no such table: " + table)
        return rows
    }
    var child: i64 = 0
    while child < db.tbl_names.len() {
        if db.tbl_dropped[child] == 0 && db.tbl_fk_count[child] > 0 && (only < 0 || child == only) {
            let n = db.tbl_fk_count[child]
            let first = db.tbl_fk_start[child]
            var parents = Vec.with_capacity(n)
            var targets = Vec.with_capacity(n)
            var i: i64 = 0
            while i < n {
                let fk = db.fks[first + n - 1 - i]
                let parent = db_find_table(db, fk.parent_lower)
                let target = db_fk_target(db, parent, fk)
                if parent >= 0 && target == -1 { db_fk_mismatch(mut db, parent, fk); return sqlite_rows_empty() }
                parents.push(parent)
                targets.push(target)
                i += 1
            }
            var bid = db.tbl_first_blk[child]
            while bid >= 0 {
                let base = db.blk_row_base[bid]
                var slot: i64 = 0
                while slot < db.blk_count[bid] {
                    if db.row_alive[base + slot] != 0 {
                        i = 0
                        while i < n {
                            let fk = db.fks[first + n - 1 - i]
                            if db_fk_invalid(mut db, parents[i], targets[i], fk, (bid << BLK_SHIFT) | slot) {
                                fk_row_text(mut rows, db.tbl_names.get(child))
                                fk_row_int(mut rows, db.row_ids[base + slot])
                                fk_row_text(mut rows, fk.parent)
                                fk_row_int(mut rows, i)
                                rows.nrows += 1
                            }
                            i += 1
                        }
                    }
                    slot += 1
                }
                bid = db.blk_next[bid]
            }
        }
        child += 1
    }
    rows
}

fn db_exec_pragma(mut db: Sqlite, plan: SqlPlan, params: SqlParams) -> SqlRows {
    let pn = plan.pragma_name
    var ctx = eval_ctx_new(db, plan.ep, params)
    defer { sql_drop_ctx(mut ctx) }
    var has_arg = plan.pragma_arg_expr >= 0 || str.len(plan.aux_name) > 0
    var arg_s = plan.aux_name
    var arg_i: i64 = 0
    if plan.pragma_arg_expr >= 0 {
        ev_eval(mut ctx, plan.pragma_arg_expr)
        arg_i = ev_to_i64(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
        arg_s = ev_to_str(ctx, ctx.out_tag, ctx.out_val, ctx.out_src)
    } else if str.len(arg_s) > 0 {
        let low = str.to_lower(arg_s)
        if str.eq(low, "on") || str.eq(low, "true") || str.eq(low, "yes") { arg_i = 1 }
        else if str.eq(low, "off") || str.eq(low, "false") || str.eq(low, "no") { arg_i = 0 }
        else { arg_i = str.parse_i64_or(arg_s, 0) }
    }

    var cols = StrVec.with_capacity(1)
    cols.push(pn)
    var rows = sqlite_rows_with_cols(cols, 1)

    if pn == "database_list" {
        var names = StrVec.new()
        names.push("seq"); names.push("name"); names.push("file")
        var list = sqlite_rows_with_cols(names, 1)
        meta_int(mut list, 0); meta_text(mut list, "main")
        meta_text(mut list, if db.is_memory { "" } else { db.path })
        list.nrows = 1
        return list
    }
    if pn == "index_list" || pn == "index_info" || pn == "index_xinfo" {
        return sqlite_index_metadata(db, pn, arg_s)
    }
    if pn == "encoding" {
        if has_arg {
            if sqlite_db_is_empty(db) {
                let v = str.to_lower(str.trim(arg_s))
                if v == "utf-8" || v == "utf8" { db.encoding = 1 }
                else if v == "utf-16" || v == "utf16" || v == "utf-16le" || v == "utf16le" { db.encoding = 2 }
                else if v == "utf-16be" || v == "utf16be" { db.encoding = 3 }
                else { db_set_err(mut db, SQLITE_ERROR, "unsupported encoding: " + arg_s) }
            }
            return rows
        }
        let enc_name = if db.encoding == 2 { "UTF-16le" } else if db.encoding == 3 { "UTF-16be" } else { "UTF-8" }
        meta_text(mut rows, enc_name)
        rows.nrows = 1
        return rows
    }
    if !has_arg && (pn == "page_count" || pn == "freelist_count" || pn == "schema_version") {
        if pn == "page_count" {
            let pages = if db.dirty { sqlite_encode_to_bytes(db).len() / db.page_size } else { db.loaded_pages }
            meta_int(mut rows, pages)
        } else if pn == "freelist_count" {
            meta_int(mut rows, if db.dirty { 0 } else { db.free_pages })
        } else {
            meta_int(mut rows, sqlite_signed_header(db.schema_cookie))
        }
        rows.nrows = 1
        return rows
    }
    if str.eq(pn, "integrity_check") || str.eq(pn, "quick_check") {
        if has_arg {
            db_set_err(mut db, SQLITE_ERROR, "unsupported integrity check argument")
            return rows
        }
        let check_idx = str.eq(pn, "integrity_check")
        let errs = db_run_integrity_check(db, check_idx)
        if errs.len() == 0 {
            rows.tags.push(SQLITE_TEXT); rows.vals.push(slab_append_str(mut rows.slab, "ok")); rows.nrows = 1
            return rows
        }
        var ei: i64 = 0
        while ei < errs.len() {
            let msg = errs.get(ei)
            rows.tags.push(SQLITE_TEXT)
            rows.vals.push(slab_append_str(mut rows.slab, msg))
            rows.nrows += 1
            ei += 1
        }
        return rows
    }
    if pn == "journal_mode" {
        if !has_arg && !db.is_memory && db.tx_depth == 0 && !db.dirty {
            let jm = pager_journal_mode_byte(db.path, db.busy_timeout_ms)
            if jm == 1 || jm == 2 {
                db.journal_mode = if jm == 2 { "wal" } else { "delete" }
                rows.tags.push(SQLITE_TEXT); rows.vals.push(slab_append_str(mut rows.slab, db.journal_mode)); rows.nrows = 1
                return rows
            }
            if jm == 0 {
                rows.tags.push(SQLITE_TEXT); rows.vals.push(slab_append_str(mut rows.slab, db.journal_mode)); rows.nrows = 1
                return rows
            }
            if jm < -1 { let _ = pager_error(mut db, -jm); return rows }
        }
        if !db_refresh(mut db) { return rows }
        let mode = str.to_lower(arg_s)
        if has_arg && mode != db.journal_mode {
            if db.is_memory {
                if mode != "memory" && mode != "wal" && mode != "delete" {
                    db_set_err(mut db, SQLITE_ERROR, "cannot change journal mode")
                    return rows
                }
                rows.tags.push(SQLITE_TEXT); rows.vals.push(slab_append_str(mut rows.slab, db.journal_mode)); rows.nrows = 1
                return rows
            }
            if (mode != "delete" && mode != "wal") || db.tx_depth != 0 || db.readonly {
                db_set_err(mut db, SQLITE_ERROR, "cannot change journal mode")
                return rows
            }
            // Serialize journal_mode transitions under the pager writer reservation lock
            // so concurrent processes enabling WAL refresh cleanly instead of failing with SQLITE_BUSY.
            let fd = pager_reserve(db.path, db.busy_timeout_ms)
            if fd < 0 {
                let _ = pager_error(mut db, -fd)
                return rows
            }
            db.writer_fd = fd
            if !db_refresh(mut db) {
                db_release_writer(mut db)
                return rows
            }
            if mode != db.journal_mode {
                let prev = db.journal_mode
                let dirty = db.dirty
                db.journal_mode = mode
                db.dirty = true
                let ok = db_flush_internal(mut db)
                db_release_writer(mut db)
                if !ok {
                    db.journal_mode = prev
                    db.dirty = dirty
                    return rows
                }
            } else {
                db_release_writer(mut db)
            }
        }
        rows.tags.push(SQLITE_TEXT); rows.vals.push(slab_append_str(mut rows.slab, db.journal_mode)); rows.nrows = 1
        return rows
    }
    if pn == "data_version" {
        meta_int(mut rows, db.data_version)
        rows.nrows = 1
        return rows
    }
    if pn == "wal_autocheckpoint" {
        if has_arg { db.wal_threshold = if arg_i > 0 { arg_i } else { 0 } }
        meta_int(mut rows, db.wal_threshold)
        rows.nrows = 1
        return rows
    }
    if pn == "wal_checkpoint" {
        let mode = if has_arg { str.to_lower(arg_s) } else { "passive" }
        if mode != "passive" && mode != "full" && mode != "restart" && mode != "truncate" && mode != "noop" {
            db_set_err(mut db, SQLITE_ERROR, "unknown WAL checkpoint mode")
            return rows
        }
        var names = StrVec.new()
        names.push("busy"); names.push("log"); names.push("checkpointed")
        var result = sqlite_rows_with_cols(names, 1)
        var counts = Vec.zeroed(2)
        var busy = 0
        let wait = if mode == "passive" || mode == "noop" { 0 } else { db.busy_timeout_ms }
        let refreshed = db_refresh_timeout(mut db, wait)
        if !refreshed && db.last_code != SQLITE_BUSY { return result }
        if !refreshed {
            db_clear_err(mut db)
            busy = 1
            counts[0] = -1; counts[1] = -1
        } else if db.journal_mode != "wal" {
            counts[0] = -1; counts[1] = -1
        } else {
            if db.tx_depth != 0 {
                db_set_err(mut db, SQLITE_BUSY, "cannot checkpoint an open transaction")
                return result
            }
            var rc = SQLITE_OK
            if mode == "noop" {
                rc = pager_wal_status(db.path, mut counts)
            } else {
                if db.readonly { db_set_err(mut db, SQLITE_READONLY, "database is read-only"); return result }
                if !db.flush() { return result }
                rc = db_checkpoint(mut db, wait, mut counts)
            }
            if rc == SQLITE_BUSY {
                busy = if mode == "passive" { 0 } else { 1 }
                if pager_wal_status(db.path, mut counts) != SQLITE_OK {
                    busy = 1
                    counts[0] = -1; counts[1] = -1
                }
            } else if rc != SQLITE_OK {
                let _ = pager_error(mut db, rc)
                return result
            } else if mode == "truncate" {
                counts[0] = 0; counts[1] = 0
            }
        }
        meta_int(mut result, busy)
        meta_int(mut result, counts[0])
        meta_int(mut result, counts[1])
        result.nrows = 1
        return result
    }
    if pn == "busy_timeout" || pn == "synchronous" {
        if pn == "busy_timeout" {
            if has_arg { db.busy_timeout_ms = if arg_i > 0 { arg_i } else { 0 } }
            rows.vals.push(db.busy_timeout_ms)
        } else {
            if has_arg {
                let level = str.to_lower(arg_s)
                if db.tx_depth != 0 { db_set_err(mut db, SQLITE_ERROR, "cannot change synchronous during a transaction"); return rows }
                if level == "normal" || level == "1" { db.synchronous = "normal" }
                else if level == "full" || level == "2" { db.synchronous = "full" }
                else if level == "extra" || level == "3" { db.synchronous = "extra" }
                else { db_set_err(mut db, SQLITE_ERROR, "expected synchronous NORMAL, FULL or EXTRA"); return rows }
            }
            rows.vals.push(if db.synchronous == "normal" { 1 } else if db.synchronous == "extra" { 3 } else { 2 })
        }
        rows.tags.push(SQLITE_INT); rows.nrows = 1
        return rows
    }
    if pn == "recursive_triggers" {
        if has_arg {
            let v = str.to_lower(arg_s)
            db.recursive_triggers = v == "on" || v == "true" || v == "yes" || arg_i != 0
            db.schema_gen += 1
        }
        fk_row_int(mut rows, if db.recursive_triggers { 1 } else { 0 })
        rows.nrows = 1
        return rows
    }
    if pn == "foreign_keys" || pn == "defer_foreign_keys" {
        if has_arg {
            let v = str.to_lower(arg_s)
            let enabled = v == "on" || v == "true" || v == "yes" || arg_i != 0
            if pn == "defer_foreign_keys" { db.defer_foreign_keys = enabled }
            else if db.tx_depth == 0 { db.foreign_keys = enabled }
        }
        let enabled = if pn == "foreign_keys" { db.foreign_keys } else { db.defer_foreign_keys }
        fk_row_int(mut rows, if enabled { 1 } else { 0 })
        rows.nrows = 1
        return rows
    }
    if pn == "foreign_key_list" || pn == "foreign_key_check" {
        if !db.is_memory && !db_refresh(mut db) { return sqlite_rows_empty() }
        if pn == "foreign_key_list" { return db_fk_list(db, arg_s) }
        return db_fk_check(mut db, arg_s)
    }
    if pn == "user_version" || pn == "application_id" {
        if has_arg {
            if arg_i < -2147483648 || arg_i > 2147483647 || plan.pragma_arg_expr < 0 || ctx.out_tag != SQLITE_INT {
                db_set_err(mut db, SQLITE_ERROR, "PRAGMA requires a signed 32-bit integer")
                return rows
            }
            db_log_undo(mut db, UNDO_PRAGMA, db.user_version, db.application_id, 0, 0)
            if pn == "user_version" { db.user_version = arg_i } else { db.application_id = arg_i }
            db.dirty = true
        }
        rows.tags.push(SQLITE_INT)
        rows.vals.push(if pn == "user_version" { db.user_version } else { db.application_id })
        rows.nrows = 1
        return rows
    }
    if pn == "page_size" {
        if has_arg {
            if !sqlite_valid_page_size(arg_i) {
                db_set_err(mut db, SQLITE_ERROR, "invalid SQLite page size")
                return rows
            }
            let reserved = if db.file_image.len() >= 100 { db.file_image[20] } else { 0 }
            if arg_i - reserved < 480 {
                db_set_err(mut db, SQLITE_ERROR, "invalid page size for reserved page space")
                return rows
            }
            if db.tx_depth == 0 {
                if sqlite_db_is_empty(db) {
                    db.page_size = arg_i
                    db.pending_size = 0
                } else {
                    db.pending_size = arg_i
                }
            }
        }
        let shown = if db.pending_size > 0 { db.pending_size } else { db.page_size }
        rows.tags.push(SQLITE_INT); rows.vals.push(shown); rows.nrows = 1
        return rows
    }
    if pn == "auto_vacuum" {
        if has_arg {
            let v = str.to_lower(arg_s)
            var mode: i64 = -1
            if v == "none" || v == "0" { mode = 0 }
            else if v == "full" || v == "1" { mode = 1 }
            else if v == "incremental" || v == "2" { mode = 2 }
            if mode < 0 {
                db_set_err(mut db, SQLITE_ERROR, "expected auto_vacuum NONE, FULL or INCREMENTAL")
                return rows
            }
            if db.tx_depth == 0 {
                if sqlite_db_is_empty(db) {
                    db.auto_vacuum = mode
                    db.pending_vacuum = -1
                } else {
                    db.pending_vacuum = mode
                }
            }
        }
        rows.tags.push(SQLITE_INT); rows.vals.push(db.auto_vacuum); rows.nrows = 1
        return rows
    }
    if pn == "incremental_vacuum" {
        if !db.is_memory && db.auto_vacuum == 2 && db.free_pages > 0 && db.tx_depth == 0 && !db.readonly {
            db.dirty = true
            let _ = db_flush_internal(mut db)
        }
        return sqlite_rows_empty()
    }
    if (pn == "table_info" || pn == "table_xinfo") && has_arg {
        let tid = db_find_table(db, str.to_lower(arg_s))
        var tcols = StrVec.with_capacity(6)
        tcols.push("cid"); tcols.push("name"); tcols.push("type"); tcols.push("notnull"); tcols.push("dflt_value"); tcols.push("pk")
        if pn == "table_xinfo" { tcols.push("hidden") }
        var trows = sqlite_rows_with_cols(tcols, 8)
        if tid < 0 {
            let v = db_find_view(db, str.to_lower(arg_s))
            if v < 0 { return trows }
            let shape = db_source_shape(db, str.to_lower(arg_s), 0 as SqlScope, 0)
            if shape.err != "" { db_set_err(mut db, SQLITE_ERROR, shape.err); return sqlite_rows_empty() }
            for i in 0..shape.rows.ncols {
                meta_int(mut trows, i); meta_text(mut trows, shape.rows.col_names.get(i))
                meta_text(mut trows, shape.types.get(i)); meta_int(mut trows, 0)
                trows.tags.push(SQLITE_NULL); trows.vals.push(0)
                meta_int(mut trows, 0)
                if pn == "table_xinfo" { meta_int(mut trows, 0) }
                trows.nrows += 1
            }
            return trows
        }
        if tid >= 0 {
            let cs = db.tbl_col_start[tid]; let cc = db.tbl_col_count[tid]
            var i: i64 = 0
            var cid: i64 = 0
            while i < cc {
                let fl = db.col_flags[cs + i]
                if pn == "table_info" && (fl & CF_GENERATED) != 0 { i += 1; continue }
                trows.tags.push(SQLITE_INT); trows.vals.push(if pn == "table_xinfo" { i } else { cid })
                cid += 1
                let cn = db.col_names.get(cs + i)
                trows.tags.push(SQLITE_TEXT); trows.vals.push(slab_append_str(mut trows.slab, cn))
                let tn = db.col_types.get(cs + i)
                trows.tags.push(SQLITE_TEXT); trows.vals.push(slab_append_str(mut trows.slab, tn))
                trows.tags.push(SQLITE_INT); trows.vals.push(if (fl & CF_NOT_NULL) != 0 { 1 } else { 0 })
                let def = db.col_defaults.get(cs + i)
                if str.len(def) == 0 {
                    trows.tags.push(SQLITE_NULL); trows.vals.push(0)
                } else {
                    trows.tags.push(SQLITE_TEXT); trows.vals.push(slab_append_str(mut trows.slab, def))
                }
                var ordinal = if db.tbl_pk_col[tid] == i { 1 } else { 0 }
                if ordinal == 0 && (fl & CF_PK) != 0 {
                    for j in 0..db.idx_tid.len() {
                        if db.idx_tid[j] == tid && db.idx_keys[j].primary && db.idx_dropped[j] == 0 {
                            let key = db.idx_keys[j]
                            for k in 0..key.cols.len() { if key.cols[k] == i { ordinal = k + 1; break } }
                        }
                    }
                }
                trows.tags.push(SQLITE_INT); trows.vals.push(ordinal)
                if pn == "table_xinfo" {
                    let hidden = if (fl & CF_VIRTUAL) != 0 { 2 } else if (fl & CF_STORED) != 0 { 3 } else { 0 }
                    meta_int(mut trows, hidden)
                }
                trows.nrows += 1
                i += 1
            }
        }
        return trows
    }
    if pn == "temp_store" {
        if has_arg {
            let v = str.to_lower(arg_s)
            if v == "default" || v == "0" { db.temp_store = 0 }
            else if v == "file" || v == "1" { db.temp_store = 1 }
            else if v == "memory" || v == "2" { db.temp_store = 2 }
            else {
                db_set_err(mut db, SQLITE_ERROR, "expected temp_store DEFAULT, FILE or MEMORY")
                return rows
            }
        }
        rows.tags.push(SQLITE_INT); rows.vals.push(db.temp_store); rows.nrows = 1
        return rows
    }
    if pn == "cache_size" {
        if has_arg { db.cache_size = arg_i }
        rows.tags.push(SQLITE_INT); rows.vals.push(db.cache_size); rows.nrows = 1
        return rows
    }
    if pn == "journal_size_limit" {
        if has_arg { db.journal_size_limit = arg_i }
        rows.tags.push(SQLITE_INT); rows.vals.push(db.journal_size_limit); rows.nrows = 1
        return rows
    }
    db_set_err(mut db, SQLITE_ERROR, "unsupported PRAGMA: " + pn)
    rows
}

// ===========================================================================
// 10. Prepared Statement & Zero-Alloc Streaming Cursor (`SqliteStmt`)
// ===========================================================================

/// Compiled SQLite prepared statement with fluent chainable parameter binding,
/// O(1) direct PK/index streaming cursor, flat-arena materialization, and vectorized fetch.
pub struct SqliteStmt {
    pub db: Sqlite,
    pub plan: SqlPlan,
    pub params: SqlParams,
    pub next_bind: i64,
    range_error: bool,
    // Streaming cursor state (zero allocation for PK point lookup & simple scans!)
    pub cursor_active: bool,
    pub cursor_mode: i64,     // 0=none, 1=direct_loc (1 row), 2=pax_scan, 3=materialized SqliteRows
    pub cursor_loc: i64,      // current `(bid << BLK_SHIFT) | slot` for modes 1 & 2
    pub cursor_bid: i64,
    pub cursor_slot: i64,
    pub cursor_done: bool,
    cursor_key: SqlProbe,
    pub cursor_lim: i64,
    pub cursor_off: i64,
    pub cursor_emitted: i64,
    pub cursor_skipped: i64,
    cursor_rows: SqlRows,
    pub cursor_row_idx: i64,
}

impl SqliteStmt {
    // The database and the plan belong to the connection
    pub fn __drop(mut self) {
        if self.params == 0 { return }
        sql_drop_params(mut self.params)
        self.params = 0 as SqlParams
        if self.cursor_rows != 0 { sql_drop_rows(mut self.cursor_rows) }
        self.cursor_rows = 0 as SqlRows
    }

    /// Returns `true` if the statement compiled without syntax errors.
    @inline
    pub fn is_valid(self) -> bool { self.plan.valid && self.db.is_valid() }

    /// Returns `true` if the statement and last execution succeeded.
    @inline
    pub fn ok(self) -> bool { self.is_valid() && !self.range_error && !self.params.too_big && self.db.last_code == SQLITE_OK }

    /// Returns the last error message (from parse or execution).
    pub fn last_error(self) -> ref str of(self) {
        if !self.plan.valid { return self.plan.err }
        if self.params.too_big { return "string or blob too big" }
        if self.range_error { return "SQLite parameter index or name out of range" }
        self.db.last_err
    }

    /// Returns the number of bind parameters in this statement.
    @inline
    pub fn param_count(self) -> i64 { self.plan.param_count }

    /// Returns the output width, including wildcard and compound projections.
    pub fn col_count(self) -> i64 {
        if self.cursor_mode == 3 { return self.cursor_rows.col_names.len() }
        if self.plan.is_explain { return 2 }
        if self.plan.ret_exprs.len() > 0 {
            let tid = db_find_table(self.db, self.plan.table_name)
            if tid >= 0 { return db_returning_names(self.db, self.plan, tid).len() }
        }
        if self.plan.schema_gen == self.db.schema_gen && self.plan.fp_out_names.len() > 0 {
            return self.plan.fp_out_names.len()
        }
        if self.plan.kind == SK_SELECT && self.plan.valid {
            let shape = db_select_shape(self.db, self.plan, 0 as SqlScope, 0)
            return shape.rows.col_names.len()
        }
        self.plan.proj_aliases.len()
    }

    /// Returns the name of output column `idx`.
    pub fn col_name(self, idx: i64) -> str {
        if idx < 0 { return "" }
        if self.cursor_mode == 3 {
            return if idx < self.cursor_rows.col_names.len() { self.cursor_rows.col_names.get(idx) } else { "" }
        }
        if self.plan.is_explain {
            if idx == 0 { return "id" }
            if idx == 1 { return "detail" }
            return ""
        }
        if self.plan.ret_exprs.len() > 0 {
            let tid = db_find_table(self.db, self.plan.table_name)
            if tid >= 0 {
                let names = db_returning_names(self.db, self.plan, tid)
                return if idx < names.len() { names.get(idx) } else { "" }
            }
        }
        if self.plan.schema_gen == self.db.schema_gen && self.plan.fp_out_names.len() > 0 {
            return if idx < self.plan.fp_out_names.len() { self.plan.fp_out_names.get(idx) } else { "" }
        }
        if self.plan.kind == SK_SELECT && self.plan.valid {
            let shape = db_select_shape(self.db, self.plan, 0 as SqlScope, 0)
            return if idx < shape.rows.col_names.len() { shape.rows.col_names.get(idx) } else { "" }
        }
        if idx < self.plan.proj_aliases.len() { self.plan.proj_aliases.get(idx) } else { "" }
    }

    /// Resets the cursor and all parameters to NULL, retaining buffer capacity.
    /// The next positional argument fills parameter 1.
    @inline
    pub fn reset(mut self) -> ref mut SqliteStmt of(self) {
        self.next_bind = 1
        if hint.unlikely(self.range_error) {
            self.range_error = false
            if self.db.last_code == SQLITE_RANGE { db_clear_err(mut self.db) }
        }
        self.params.tags.clear()
        self.params.vals.clear()
        self.params.slab.clear()
        if hint.unlikely(self.params.too_big) {
            self.params.too_big = false
            if self.db.last_code == SQLITE_TOOBIG { db_clear_err(mut self.db) }
        }
        self.cursor_active = false
        self.cursor_done = false
        self.cursor_mode = 0
        self.cursor_row_idx = -1
        self
    }

    /// Clears the bindings and cursor, retaining parameter buffers for reuse.
    @inline
    pub fn clear_bindings(mut self) -> ref mut SqliteStmt of(self) { self.reset() }

    // All readers treat slots past tags.len() as NULL. Append straight
    // through for positional binds and fill only the gaps of sparse binds.
    @inline
    fn bind_value(mut self, idx: i64, tag: i64, value: i64) -> ref mut SqliteStmt of(self) {
        if hint.unlikely(idx <= 0 || idx > self.plan.param_count) { return self.bind_range_error() }
        let slot = idx - 1
        if hint.unlikely(slot < self.params.tags.len()) {
            self.params.tags[slot] = tag
            self.params.vals[slot] = value
            return self
        }
        while self.params.tags.len() < slot {
            self.params.tags.push(SQLITE_NULL)
            self.params.vals.push(0)
        }
        self.params.tags.push(tag)
        self.params.vals.push(value)
        self
    }

    fn bind_range_error(mut self) -> ref mut SqliteStmt of(self) {
        if self.plan.valid {
            self.range_error = true
            db_set_err(mut self.db, SQLITE_RANGE, "SQLite parameter index or name out of range")
        }
        self
    }

    fn bind_too_big(mut self) -> ref mut SqliteStmt of(self) {
        self.params.too_big = true
        db_too_big(mut self.db)
        self
    }

    @inline
    fn bindings_ok(mut self) -> bool {
        if hint.unlikely(self.range_error) { let _ = self.bind_range_error(); return false }
        if !db_check_open(mut self.db) { return false }
        if !self.db.is_memory && self.plan.kind == SK_SELECT && !db_refresh(mut self.db) { return false }
        if self.plan.valid && self.db.last_code != SQLITE_OK { db_clear_err(mut self.db) }
        if hint.likely(!self.params.too_big) { return true }
        db_too_big(mut self.db)
        false
    }

    /// Binds an `i64` to 1-based parameter `idx`. Returns `self` for fluent chaining.
    @inline
    pub fn bind_i64(mut self, idx: i64, v: i64) -> ref mut SqliteStmt of(self) {
        self.bind_value(idx, SQLITE_INT, v)
    }

    /// Binds an `f64` to 1-based parameter `idx`. Returns `self`.
    @inline
    pub fn bind_f64(mut self, idx: i64, v: f64) -> ref mut SqliteStmt of(self) {
        self.bind_value(idx, SQLITE_REAL, math.f64_to_bits(v))
    }

    /// Binds a `bool` (`1` / `0`) to 1-based parameter `idx`. Returns `self`.
    @inline
    pub fn bind_bool(mut self, idx: i64, v: bool) -> ref mut SqliteStmt of(self) {
        self.bind_i64(idx, if v { 1 } else { 0 })
    }

    /// Copies text into the statement buffer. An oversized binding fails
    /// execution with SQLITE_TOOBIG until reset() or clear_bindings().
    @inline
    pub fn bind_str(mut self, idx: i64, s: str) -> ref mut SqliteStmt of(self) {
        if hint.unlikely(idx <= 0 || idx > self.plan.param_count) { return self.bind_range_error() }
        let n = str.len(s)
        if hint.unlikely(n > SQLITE_MAX_LENGTH) { return self.bind_too_big() }
        let v = slab_start(mut self.params.slab, n)
        if n > 0 { self.params.slab.push_str(s) }
        self.bind_value(idx, SQLITE_TEXT, v)
    }

    /// Binds raw `Bytes` as a BLOB to 1-based parameter `idx`. Returns `self`.
    @inline
    pub fn bind_bytes(mut self, idx: i64, b: Bytes) -> ref mut SqliteStmt of(self) {
        if hint.unlikely(idx <= 0 || idx > self.plan.param_count) { return self.bind_range_error() }
        if hint.unlikely(b.len() > SQLITE_MAX_LENGTH) { return self.bind_too_big() }
        let v = slab_append(mut self.params.slab, b, 0, b.len())
        self.bind_value(idx, SQLITE_BLOB, v)
    }

    /// Binds `NULL` to 1-based parameter `idx`. Returns `self`.
    @inline
    pub fn bind_null(mut self, idx: i64) -> ref mut SqliteStmt of(self) {
        self.bind_value(idx, SQLITE_NULL, 0)
    }

    // Auto-positional fluent binding (`stmt.reset().arg_i64(1).arg_str("alice").exec()`)!

    /// Binds the next positional parameter (`1, 2, 3, ...`) as `i64`. Returns `self`.
    @inline
    pub fn arg_i64(mut self, v: i64) -> ref mut SqliteStmt of(self) {
        let idx = self.next_bind; self.next_bind = idx + 1
        self.bind_i64(idx, v)
    }

    /// Binds the next positional parameter as `f64`. Returns `self`.
    @inline
    pub fn arg_f64(mut self, v: f64) -> ref mut SqliteStmt of(self) {
        let idx = self.next_bind; self.next_bind = idx + 1
        self.bind_f64(idx, v)
    }

    /// Binds the next positional parameter as `bool`. Returns `self`.
    @inline
    pub fn arg_bool(mut self, v: bool) -> ref mut SqliteStmt of(self) {
        let idx = self.next_bind; self.next_bind = idx + 1
        self.bind_bool(idx, v)
    }

    /// Binds the next positional parameter as UTF-8 `str`. Returns `self`.
    @inline
    pub fn arg_str(mut self, s: str) -> ref mut SqliteStmt of(self) {
        let idx = self.next_bind; self.next_bind = idx + 1
        self.bind_str(idx, s)
    }

    /// Binds the next positional parameter as `Bytes` BLOB. Returns `self`.
    @inline
    pub fn arg_bytes(mut self, b: Bytes) -> ref mut SqliteStmt of(self) {
        let idx = self.next_bind; self.next_bind = idx + 1
        self.bind_bytes(idx, b)
    }

    /// Binds the next positional parameter as `NULL`. Returns `self`.
    @inline
    pub fn arg_null(mut self) -> ref mut SqliteStmt of(self) {
        let idx = self.next_bind; self.next_bind = idx + 1
        self.bind_null(idx)
    }

    /// Returns the one-based slot or zero if the name is missing or ambiguous.
    pub fn parameter_index(self, name: str) -> i64 {
        self.plan.param_names.get_or(name, 0)
    }

    /// Binds named parameter (`":name"`, `"$name"`, `"@name"`, or `"name"`) as `i64`.
    pub fn bind_named_i64(mut self, name: str, v: i64) -> ref mut SqliteStmt of(self) {
        self.bind_i64(self.parameter_index(name), v)
    }

    /// Binds named parameter as `f64`.
    pub fn bind_named_f64(mut self, name: str, v: f64) -> ref mut SqliteStmt of(self) {
        self.bind_f64(self.parameter_index(name), v)
    }

    /// Binds named parameter as `bool`.
    pub fn bind_named_bool(mut self, name: str, v: bool) -> ref mut SqliteStmt of(self) {
        self.bind_bool(self.parameter_index(name), v)
    }

    /// Binds named parameter as `str`.
    pub fn bind_named_str(mut self, name: str, s: str) -> ref mut SqliteStmt of(self) {
        self.bind_str(self.parameter_index(name), s)
    }

    /// Binds named parameter as `Bytes`.
    pub fn bind_named_bytes(mut self, name: str, b: Bytes) -> ref mut SqliteStmt of(self) {
        self.bind_bytes(self.parameter_index(name), b)
    }

    /// Binds named parameter as `NULL`.
    pub fn bind_named_null(mut self, name: str) -> ref mut SqliteStmt of(self) {
        self.bind_null(self.parameter_index(name))
    }

    /// Executes a non-query statement (INSERT/UPDATE/DELETE/DDL) and returns affected rows (or `-1` on error).
    @hot
    pub fn exec(mut self) -> i64 {
        if !self.bindings_ok() { return -1 }
        if !db_check_open(mut self.db) { return -1 }
        if hint.unlikely(!self.plan.valid) {
            db_set_err(mut self.db, SQLITE_ERROR, self.plan.err)
            return -1
        }
        if hint.unlikely(self.plan.schema_gen != self.db.schema_gen) {
            plan_compile_fast_paths(self.db, mut self.plan)
        }
        if hint.likely(self.plan.fast_path == FP_INSERT_FAST && (self.db.tx_depth > 0 || !self.db.auto_flush) &&
            (!self.db.foreign_keys || self.db.fks.len() == 0 ||
             (self.db.tbl_fk_count[self.plan.fp_tid] == 0 && self.plan.conflict_mode != CONF_REPLACE))) {
            db_clear_err(mut self.db)
            if hint.unlikely(self.db.readonly) {
                db_set_err(mut self.db, SQLITE_READONLY, "database is read-only")
                return -1
            }
            return fp_exec_insert_fast(mut self.db, self.plan, self.params)
        }
        var rows = db_exec_plan_rows(mut self.db, mut self.plan, self.params)
        sql_drop_rows(mut rows)
        if self.db.last_code != SQLITE_OK { return -1 }
        self.db.last_changes
    }

    /// Executes the statement and returns `true` iff it succeeded.
    @inline
    pub fn run(mut self) -> bool { self.exec() >= 0 }

    /// Advances the zero-allocation streaming cursor to the next row. Returns `true` if a row is ready.
    @hot
    pub fn step(mut self) -> bool {
        if hint.unlikely(!self.is_valid() || self.cursor_done) { return false }
        if !self.cursor_active {
            if !self.bindings_ok() { return false }
            self.cursor_active = true
            if hint.unlikely(self.plan.schema_gen != self.db.schema_gen) {
                plan_compile_fast_paths(self.db, mut self.plan)
            }
            // The values of a streamed row may be on disk, where others can replace them
            let keep = self.db.pages.size != 0 && self.db.tx_depth == 0
            // Mode 1: Zero-allocation O(1) PK point lookup (~15 ns, ZERO heap allocations!)
            if !keep && (self.plan.fast_path == FP_PK_SELECT || self.plan.fast_path == FP_COMPOSITE) {
                self.cursor_mode = 1
                let loc = fp_pk_loc(self.db, self.plan, self.params)
                if loc >= 0 {
                    self.cursor_loc = loc
                    return true
                }
                self.cursor_done = true
                return false
            }
            // Mode 2: Zero-allocation streaming PAX block scan!
            if !keep && self.plan.fast_path == FP_SIMPLE_SCAN {
                self.cursor_mode = 2
                let tid = self.plan.fp_tid
                self.cursor_bid = self.db.tbl_first_blk[tid]
                self.cursor_slot = 0
                self.cursor_emitted = 0
                self.cursor_skipped = 0
                self.cursor_lim = -1
                self.cursor_off = 0
                if self.plan.limit_expr >= 0 {
                    var lt_v = Vec.zeroed(1); var ls_v = Vec.zeroed(1)
                    self.cursor_lim = fp_eval_rhs(self.plan.ep, self.params, self.plan.limit_expr, mut lt_v, mut ls_v)
                }
                if self.plan.offset_expr >= 0 {
                    var ot_v = Vec.zeroed(1); var os_v = Vec.zeroed(1)
                    self.cursor_off = fp_eval_rhs(self.plan.ep, self.params, self.plan.offset_expr, mut ot_v, mut os_v)
                }
                if self.plan.fp_key_col >= 0 {
                    self.cursor_key = fp_probe(self.db, self.plan, self.params)
                }
            } else {
                // Mode 3: Materialize general/index/agg query into flat-arena `SqliteRows`
                self.cursor_mode = 3
                if self.cursor_rows != 0 { sql_drop_rows(mut self.cursor_rows) }
                self.cursor_rows = db_exec_plan_rows(mut self.db, mut self.plan, self.params)
                self.cursor_row_idx = -1
            }
        } else if self.cursor_mode == 1 {
            self.cursor_done = true
            return false
        }

        if self.cursor_mode == 2 {
            let tid = self.plan.fp_tid
            let wcol = self.plan.fp_key_col
            let wop = self.plan.fp_key_op
            let no_del = self.db.tbl_has_deletes[tid] == 0
            if self.cursor_lim >= 0 && self.cursor_emitted >= self.cursor_lim {
                self.cursor_done = true; return false
            }
            var bid = self.cursor_bid
            var s = self.cursor_slot
            while bid >= 0 {
                let n = self.db.blk_count[bid]
                let rbase = self.db.blk_row_base[bid]
                let wbase = if wcol >= 0 { self.db.blk_cell_base[bid] + wcol * BLK_SIZE } else { 0 }
                while s < n {
                    if !no_del && self.db.row_alive[rbase + s] == 0 { s += 1; continue }
                    if wcol >= 0 {
                        if !fp_match_cell(self.db, self.params, wop, self.db.cell_tags[wbase + s], self.db.cell_vals[wbase + s], self.cursor_key) {
                            s += 1; continue
                        }
                    }
                    if self.cursor_skipped < self.cursor_off { self.cursor_skipped += 1; s += 1; continue }
                    self.cursor_loc = (bid << BLK_SHIFT) | s
                    self.cursor_bid = bid
                    self.cursor_slot = s + 1
                    self.cursor_emitted += 1
                    return true
                }
                bid = self.db.blk_next[bid]
                s = 0
            }
            self.cursor_done = true
            return false
        }

        // Mode 3: iterate materialized rows
        self.cursor_row_idx += 1
        if self.cursor_row_idx < self.cursor_rows.nrows { return true }
        self.cursor_done = true
        false
    }

    /// Reads current row's column `col` as `i64` (zero-allocation direct PAX load!).
    @hot
    @inline
    pub fn col_i64(self, col: i64) -> i64 {
        if hint.likely(self.cursor_mode == 1 || self.cursor_mode == 2) {
            let ci = self.plan.fp_col_map[col]
            let bid = self.cursor_loc >> BLK_SHIFT
            let slot = self.cursor_loc & BLK_MASK
            if ci == -2 { return self.db.row_ids[self.db.blk_row_base[bid] + slot] }
            let idx = self.db.blk_cell_base[bid] + ci * BLK_SIZE + slot
            let t = self.db.cell_tags[idx]
            if hint.likely(t == SQLITE_INT) { return self.db.cell_vals[idx] }
            if t == SQLITE_REAL { return math.f64_from_bits(self.db.cell_vals[idx]) as i64 }
            if t == SQLITE_TEXT { return str.parse_i64_or(db_read_slab_str(self.db, self.db.cell_vals[idx]), 0) }
            return 0
        }
        self.cursor_rows.i64(self.cursor_row_idx, col)
    }

    /// Reads current row's column `col` as `f64` (zero-allocation direct PAX load!).
    @hot
    @inline
    pub fn col_f64(self, col: i64) -> f64 {
        if hint.likely(self.cursor_mode == 1 || self.cursor_mode == 2) {
            let ci = self.plan.fp_col_map[col]
            let bid = self.cursor_loc >> BLK_SHIFT
            let slot = self.cursor_loc & BLK_MASK
            if ci == -2 { return self.db.row_ids[self.db.blk_row_base[bid] + slot] as f64 }
            let idx = self.db.blk_cell_base[bid] + ci * BLK_SIZE + slot
            let t = self.db.cell_tags[idx]
            if hint.likely(t == SQLITE_REAL) { return math.f64_from_bits(self.db.cell_vals[idx]) }
            if t == SQLITE_INT { return self.db.cell_vals[idx] as f64 }
            if t == SQLITE_TEXT { return str.parse_f64_or(db_read_slab_str(self.db, self.db.cell_vals[idx]), 0.0) }
            return 0.0
        }
        self.cursor_rows.f64(self.cursor_row_idx, col)
    }

    /// Reads current row's column `col` as `bool`.
    @inline
    pub fn col_bool(self, col: i64) -> bool {
        if self.cursor_mode == 1 || self.cursor_mode == 2 { return self.col_i64(col) != 0 }
        self.cursor_rows.bool(self.cursor_row_idx, col)
    }

    /// Reads current row's column `col` as UTF-8 `str`.
    pub fn col_str(self, col: i64) -> str {
        if self.cursor_mode == 1 || self.cursor_mode == 2 {
            let ci = self.plan.fp_col_map[col]
            let bid = self.cursor_loc >> BLK_SHIFT
            let slot = self.cursor_loc & BLK_MASK
            if ci == -2 { return str.from_i64(self.db.row_ids[self.db.blk_row_base[bid] + slot]) }
            let idx = self.db.blk_cell_base[bid] + ci * BLK_SIZE + slot
            let t = self.db.cell_tags[idx]
            if t == SQLITE_TEXT || t == SQLITE_BLOB { return db_read_slab_str(self.db, self.db.cell_vals[idx]) }
            if t == SQLITE_INT { return str.from_i64(self.db.cell_vals[idx]) }
            if t == SQLITE_REAL { return str.from_f64(math.f64_from_bits(self.db.cell_vals[idx]), -1) }
            return ""
        }
        self.cursor_rows.str(self.cursor_row_idx, col)
    }

    /// Zero-allocation check whether current row's text column `col` equals `expected`.
    @inline
    pub fn col_eq_str(self, col: i64, expected: str) -> bool {
        if self.cursor_mode == 1 || self.cursor_mode == 2 {
            let ci = self.plan.fp_col_map[col]
            if ci < 0 { return false }
            let bid = self.cursor_loc >> BLK_SHIFT
            let slot = self.cursor_loc & BLK_MASK
            let idx = self.db.blk_cell_base[bid] + ci * BLK_SIZE + slot
            let t = self.db.cell_tags[idx]
            if t != SQLITE_TEXT && t != SQLITE_BLOB { return false }
            return db_slab_eq_str(self.db, self.db.cell_vals[idx], expected)
        }
        self.cursor_rows.str_eq(self.cursor_row_idx, col, expected)
    }

    /// Zero-allocation copy of current row's text/blob column `col` onto `out`.
    pub fn col_into_bytes(self, col: i64, mut out: Bytes) {
        if self.cursor_mode == 1 || self.cursor_mode == 2 {
            let ci = self.plan.fp_col_map[col]
            if ci < 0 { return }
            let bid = self.cursor_loc >> BLK_SHIFT
            let slot = self.cursor_loc & BLK_MASK
            let idx = self.db.blk_cell_base[bid] + ci * BLK_SIZE + slot
            let t = self.db.cell_tags[idx]
            if t == SQLITE_TEXT || t == SQLITE_BLOB {
                let v = self.db.cell_vals[idx]
                if slab_ref_is_big(v) {
                    let bidx = v & SLAB_BIG_MASK
                    out.push_bytes_slice(self.db.big_blobs, db_big_at(self.db, bidx), self.db.big_blob_len[bidx])
                } else {
                    out.push_bytes_slice(self.db.blob_arena, slab_ref_off(v), slab_ref_len(v))
                }
            }
            return
        }
        out.push_bytes(self.cursor_rows.bytes(self.cursor_row_idx, col))
    }

    /// Reads current row's column `col` as owned `Bytes`.
    pub fn col_bytes(self, col: i64) -> Bytes {
        if self.cursor_mode == 1 || self.cursor_mode == 2 {
            let ci = self.plan.fp_col_map[col]
            if ci < 0 { return Bytes.new() }
            let bid = self.cursor_loc >> BLK_SHIFT
            let slot = self.cursor_loc & BLK_MASK
            let idx = self.db.blk_cell_base[bid] + ci * BLK_SIZE + slot
            let t = self.db.cell_tags[idx]
            if t == SQLITE_BLOB || t == SQLITE_TEXT { return db_read_slab_bytes(self.db, self.db.cell_vals[idx]) }
            return Bytes.new()
        }
        self.cursor_rows.bytes(self.cursor_row_idx, col)
    }

    /// Returns storage class (`SQLITE_NULL..SQLITE_BLOB`) of current row's column `col`.
    @inline
    pub fn col_type(self, col: i64) -> i64 {
        if self.cursor_mode == 1 || self.cursor_mode == 2 {
            let ci = self.plan.fp_col_map[col]
            if ci == -2 { return SQLITE_INT }
            let bid = self.cursor_loc >> BLK_SHIFT
            let slot = self.cursor_loc & BLK_MASK
            return self.db.cell_tags[self.db.blk_cell_base[bid] + ci * BLK_SIZE + slot]
        }
        self.cursor_rows.col_type(self.cursor_row_idx, col)
    }

    /// Returns `true` if current row's column `col` is `NULL`.
    @inline
    pub fn col_is_null(self, col: i64) -> bool { self.col_type(col) == SQLITE_NULL }

    fn cursor_col_by_name(self, name: str) -> i64 {
        if self.cursor_mode == 3 { return self.cursor_rows.col_index(name) }
        self.plan.fp_out_name_map.get_or(str.to_lower(name), -1)
    }

    /// Reads current row's named column as `i64`.
    pub fn get_i64(self, name: str) -> i64 {
        let c = self.cursor_col_by_name(name)
        if c < 0 { return 0 }
        self.col_i64(c)
    }

    /// Reads current row's named column as `f64`.
    pub fn get_f64(self, name: str) -> f64 {
        let c = self.cursor_col_by_name(name)
        if c < 0 { return 0.0 }
        self.col_f64(c)
    }

    /// Reads current row's named column as `bool`.
    pub fn get_bool(self, name: str) -> bool {
        let c = self.cursor_col_by_name(name)
        if c < 0 { return false }
        self.col_bool(c)
    }

    /// Reads current row's named column as `str`.
    pub fn get_str(self, name: str) -> str {
        let c = self.cursor_col_by_name(name)
        if c < 0 { return "" }
        self.col_str(c)
    }

    /// Reads current row's named column as `Bytes`.
    pub fn get_bytes(self, name: str) -> Bytes {
        let c = self.cursor_col_by_name(name)
        if c < 0 { return Bytes.new() }
        self.col_bytes(c)
    }

    /// Returns `true` if current row's named column is `NULL`.
    pub fn get_is_null(self, name: str) -> bool {
        let c = self.cursor_col_by_name(name)
        if c < 0 { return true }
        self.col_is_null(c)
    }

    /// Executes the statement and returns all rows in a 3-allocation flat-arena `SqliteRows`.
    pub fn all(mut self) -> SqliteRows {
        if !self.bindings_ok() { return sql_no_rows() }
        var rows = db_exec_plan_rows(mut self.db, mut self.plan, self.params)
        sql_give_rows(mut rows)
    }

    /// Alias for `stmt.all()`.
    pub fn query(mut self) -> SqliteRows { self.all() }

    /// Executes the statement and returns the first row's first column as `i64` (zero `SqliteRows` allocation on PK fast path!).
    @hot
    pub fn query_i64(mut self) -> i64 {
        if !self.bindings_ok() { return 0 }
        if self.plan.schema_gen != self.db.schema_gen { plan_compile_fast_paths(self.db, mut self.plan) }
        if self.plan.fast_path == FP_PK_SELECT || self.plan.fast_path == FP_COMPOSITE {
            let loc = fp_pk_loc(self.db, self.plan, self.params)
            if loc >= 0 && self.plan.fp_col_map.len() > 0 {
                let ci = self.plan.fp_col_map[0]
                let bid = loc >> BLK_SHIFT; let slot = loc & BLK_MASK
                if ci == -2 { return self.db.row_ids[self.db.blk_row_base[bid] + slot] }
                let idx = self.db.blk_cell_base[bid] + ci * BLK_SIZE + slot
                let tag = self.db.cell_tags[idx]
                let val = self.db.cell_vals[idx]
                if tag == SQLITE_INT { return val }
                if tag == SQLITE_REAL { return math.f64_from_bits(val) as i64 }
                if tag == SQLITE_TEXT && !slab_ref_is_big(val) { return str.parse_i64_or(db_read_slab_str(self.db, val), 0) }
                if tag != SQLITE_TEXT { return 0 }
            } else { return 0 }
        }
        var rows = self.all()
        if rows.nrows == 0 || rows.ncols == 0 { return 0 }
        rows.i64(0, 0)
    }

    /// Executes the statement and returns the first row's first column as `f64`.
    pub fn query_f64(mut self) -> f64 {
        var rows = self.all()
        if rows.nrows == 0 || rows.ncols == 0 { return 0.0 }
        rows.f64(0, 0)
    }

    /// Executes the statement and returns the first row's first column as `str`.
    pub fn query_str(mut self) -> str {
        if !self.bindings_ok() { return "" }
        if self.plan.schema_gen != self.db.schema_gen { plan_compile_fast_paths(self.db, mut self.plan) }
        if self.plan.fast_path == FP_PK_SELECT || self.plan.fast_path == FP_COMPOSITE {
            let loc = fp_pk_loc(self.db, self.plan, self.params)
            if loc >= 0 && self.plan.fp_col_map.len() > 0 {
                let ci = self.plan.fp_col_map[0]
                let bid = loc >> BLK_SHIFT; let slot = loc & BLK_MASK
                if ci == -2 { return str.from_i64(self.db.row_ids[self.db.blk_row_base[bid] + slot]) }
                let idx = self.db.blk_cell_base[bid] + ci * BLK_SIZE + slot
                let t = self.db.cell_tags[idx]
                if t == SQLITE_INT { return str.from_i64(self.db.cell_vals[idx]) }
                if t == SQLITE_REAL { return str.from_f64(math.f64_from_bits(self.db.cell_vals[idx]), -1) }
                if t != SQLITE_TEXT && t != SQLITE_BLOB { return "" }
                if !slab_ref_is_big(self.db.cell_vals[idx]) { return db_read_slab_str(self.db, self.db.cell_vals[idx]) }
            } else { return "" }
        }
        var rows = self.all()
        if rows.nrows == 0 || rows.ncols == 0 { return "" }
        rows.str(0, 0)
    }

    /// Executes the statement and returns the first row's first column as `bool`.
    pub fn query_bool(mut self) -> bool {
        var rows = self.all()
        if rows.nrows == 0 || rows.ncols == 0 { return false }
        rows.bool(0, 0)
    }

    /// Directly streams all matching rows into compact RFC 8259 JSON (`[{...},...]`).
    pub fn to_json(mut self) -> str {
        if !self.bindings_ok() { return "[]" }
        if self.plan.schema_gen != self.db.schema_gen { plan_compile_fast_paths(self.db, mut self.plan) }
        if self.db.pages.size == 0 && self.plan.fast_path == FP_SIMPLE_SCAN && self.plan.terms.len() == 0 && !self.plan.is_explain {
            return fp_exec_simple_scan_to_json(self.db, self.plan, self.params)
        }
        self.all().to_json()
    }

    /// Vectorized single-loop extraction of `i64` column `col` across all matching rows into `Vec[i64]`.
    @hot
    pub fn fetch_all_i64(mut self, col: i64) -> Vec[i64] {
        if !self.bindings_ok() { return Vec.new() }
        if self.plan.schema_gen != self.db.schema_gen { plan_compile_fast_paths(self.db, mut self.plan) }
        if self.plan.fast_path == FP_SIMPLE_SCAN && self.plan.fp_key_col < 0 &&
           self.plan.limit_expr < 0 && self.plan.offset_expr < 0 &&
           col >= 0 && col < self.plan.fp_col_map.len()
        {
            let tid = self.plan.fp_tid
            let ci = self.plan.fp_col_map[col]
            let no_del = self.db.tbl_has_deletes[tid] == 0
            var out = Vec.with_capacity(self.db.tbl_row_count[tid])
            var bid = self.db.tbl_first_blk[tid]
            while bid >= 0 {
                let n = self.db.blk_count[bid]
                let rbase = self.db.blk_row_base[bid]
                if ci == -2 {
                    var s: i64 = 0
                    while s < n {
                        if no_del || self.db.row_alive[rbase + s] != 0 { out.push(self.db.row_ids[rbase + s]) }
                        s += 1
                    }
                } else {
                    let cbase = self.db.blk_cell_base[bid] + ci * BLK_SIZE
                    var s: i64 = 0
                    while s < n {
                        if no_del || self.db.row_alive[rbase + s] != 0 { out.push(self.db.cell_vals[cbase + s]) }
                        s += 1
                    }
                }
                bid = self.db.blk_next[bid]
            }
            return out
        }
        self.all().col_i64_vec(col)
    }

    /// Vectorized single-loop extraction of `str` column `col` across all matching rows into `StrVec`.
    pub fn fetch_all_str(mut self, col: i64) -> StrVec {
        self.all().col_str_vec(col)
    }

    /// Returns number of rows affected by the last DML execution.
    pub fn changes(self) -> i64 { self.db.last_changes }

    /// Returns the rowid of the most recently inserted row.
    pub fn last_insert_rowid(self) -> i64 { self.db.last_rowid }
}

// ===========================================================================
// 11. Public `Sqlite` Methods & Module-Level Constructors
// ===========================================================================

impl Sqlite {
    /// Opens an in-memory SQLite database (zero disk I/O, zero `fs` capability needed).
    pub fn open_memory() -> Sqlite {
        db_new_empty(":memory:", true, false, false)
    }

    /// Loads a SQLite 3 database directly from an in-memory binary `.db` `Bytes` buffer.
    pub fn from_bytes(data: Bytes) -> Sqlite {
        var db = db_new_empty(":memory:", true, false, false)
        let _ = sqlite_load_from_bytes(mut db, data)
        db
    }

    /// Opens (or creates) a SQLite 3 database file at `path` with atomic auto-flush on commit.
    pub fn open(path: str) -> Sqlite with fs.Read + fs.Write {
        if str.eq(path, ":memory:") || str.len(path) == 0 {
            return Sqlite.open_memory()
        }
        sqlite_open_file(path, false, true)
    }

    /// Opens a database with writes buffered until flush, save or close.
    pub fn open_fast(path: str) -> Sqlite with fs.Read + fs.Write {
        if str.eq(path, ":memory:") || str.len(path) == 0 { return Sqlite.open_memory() }
        sqlite_open_file(path, false, false)
    }

    /// Opens an existing SQLite file for reading.
    pub fn open_readonly(path: str) -> Sqlite with fs.Read {
        sqlite_open_file(path, true, false)
    }

    /// Opens an immutable point-in-time read-only snapshot of an existing SQLite file
    /// (acquires SQLite read locks once, replays any WAL, then serves all queries from
    /// memory without re-reading the file on disk).
    pub fn open_snapshot(path: str) -> Sqlite with fs.Read {
        sqlite_open_snapshot(path)
    }

    /// Returns `true` if the database handle is open and valid.
    @inline
    pub fn is_valid(self) -> bool { self.valid && !self.closed }

    /// Returns `true` if the last operation succeeded (`last_code == SQLITE_OK`).
    @inline
    pub fn ok(self) -> bool { self.is_valid() && self.last_code == SQLITE_OK }

    /// Returns the last error message (or `""` if ok).
    pub fn last_error(self) -> ref str of(self) { self.last_err }

    /// Returns the last SQLite status/error code (`0` = `SQLITE_OK`).
    @inline
    pub fn last_code(self) -> i64 { self.last_code }

    /// Returns the number of rows modified by the most recent INSERT/UPDATE/DELETE.
    @inline
    pub fn changes(self) -> i64 { self.last_changes }

    /// Returns total rows modified across this connection.
    @inline
    pub fn total_changes(self) -> i64 { self.total_changes }

    /// Returns the rowid of the most recently inserted row.
    @inline
    pub fn last_insert_rowid(self) -> i64 { self.last_rowid }

    /// Returns `true` if currently inside an open transaction.
    @inline
    pub fn in_transaction(self) -> bool { self.tx_depth > 0 }

    /// Returns all live user table names as a `StrVec`.
    pub fn table_names(self) -> StrVec {
        if !self.is_valid() { return StrVec.new() }
        var out = StrVec.with_capacity(self.tbl_names.len())
        var i: i64 = 0
        while i < self.tbl_names.len() {
            if self.tbl_dropped[i] == 0 { out.push(self.tbl_names.get(i)) }
            i += 1
        }
        out
    }

    /// Returns `true` if table `name` exists.
    pub fn has_table(self, name: str) -> bool {
        if !self.is_valid() { return false }
        db_find_table(self, str.to_lower(name)) >= 0
    }

    /// Returns exact live row count of table `name` in O(1) time.
    pub fn row_count(self, name: str) -> i64 {
        if !self.is_valid() { return 0 }
        let tid = db_find_table(self, str.to_lower(name))
        if tid < 0 { return 0 }
        self.tbl_row_count[tid]
    }

    /// Compiles `sql` into a reusable prepared statement (`SqliteStmt`) using the O(1) connection plan cache.
    pub fn prepare(mut self, sql: str) -> SqliteStmt {
        let plan = if db_check_open(mut self) { db_get_or_parse_plan(mut self, sql) } else { sql_plan_empty(sql) }
        SqliteStmt {
            // Both live as long as the connection, which the statement must not outlive
            db: (__mem.ptr_of(self) as Sqlite),
            plan: (__mem.ptr_of(plan) as SqlPlan),
            params: sql_params_new(plan.param_count),
            next_bind: 1, range_error: false,
            cursor_active: false,
            cursor_mode: 0,
            cursor_loc: -1,
            cursor_bid: -1,
            cursor_slot: 0,
            cursor_done: false,
            cursor_key: 0 as SqlProbe,
            cursor_lim: -1,
            cursor_off: 0,
            cursor_emitted: 0,
            cursor_skipped: 0,
            cursor_rows: 0 as SqlRows,
            cursor_row_idx: -1,
        }
    }

    /// Executes one or more semicolon-separated SQL statements. Returns `true` iff all succeeded.
    pub fn exec(mut self, sql: str) -> bool {
        if !db_check_open(mut self) { return false }
        db_clear_err(mut self)
        let stmts = sql_split_statements(sql)
        var empty_p = sql_params_new(0)
        defer { sql_drop_params(mut empty_p) }
        var i: i64 = 0
        while i < stmts.len() {
            var plan = db_get_or_parse_plan(mut self, stmts.get(i))
            if !plan.valid {
                db_set_err(mut self, SQLITE_ERROR, plan.err)
                return false
            }
            var rows = db_exec_plan_rows(mut self, mut plan, empty_p)
            sql_drop_rows(mut rows)
            if self.last_code != SQLITE_OK { return false }
            i += 1
        }
        true
    }

    /// Executes `sql` using the O(1) connection plan cache and returns all rows in a flat-arena `SqliteRows`.
    pub fn query(mut self, sql: str) -> SqliteRows {
        if !db_check_open(mut self) { return sql_no_rows() }
        var plan = db_get_or_parse_plan(mut self, sql)
        var none = sql_params_new(0)
        defer { sql_drop_params(mut none) }
        var rows = db_exec_plan_rows(mut self, mut plan, none)
        sql_give_rows(mut rows)
    }

    /// Alias for `db.query(sql)`.
    pub fn query_all(mut self, sql: str) -> SqliteRows { self.query(sql) }

    /// Executes `sql` and returns the first row's first column as `i64` (or `0`).
    pub fn query_i64(mut self, sql: str) -> i64 {
        var rows = self.query(sql)
        if rows.nrows == 0 || rows.ncols == 0 { return 0 }
        rows.i64(0, 0)
    }

    /// Executes `sql` and returns the first row's first column as `i64`, or `default_val` if no rows.
    pub fn query_i64_or(mut self, sql: str, default_val: i64) -> i64 {
        var rows = self.query(sql)
        if rows.nrows == 0 || rows.ncols == 0 || rows.is_null(0, 0) { return default_val }
        rows.i64(0, 0)
    }

    /// Executes `sql` and returns the first row's first column as `f64` (or `0.0`).
    pub fn query_f64(mut self, sql: str) -> f64 {
        var rows = self.query(sql)
        if rows.nrows == 0 || rows.ncols == 0 { return 0.0 }
        rows.f64(0, 0)
    }

    /// Executes `sql` and returns the first row's first column as `str` (or `""`).
    pub fn query_str(mut self, sql: str) -> str {
        var rows = self.query(sql)
        if rows.nrows == 0 || rows.ncols == 0 { return "" }
        rows.str(0, 0)
    }

    /// Executes `sql` and returns the first row's first column as `bool`.
    pub fn query_bool(mut self, sql: str) -> bool {
        var rows = self.query(sql)
        if rows.nrows == 0 || rows.ncols == 0 { return false }
        rows.bool(0, 0)
    }

    /// Executes `sql` and returns the result set directly as compact RFC 8259 JSON (`[{...},...]`).
    pub fn query_json(mut self, sql: str) -> str {
        self.query(sql).to_json()
    }

    // ---- Transactions & Savepoints ----

    /// Pins a snapshot. A conflicting commit returns SQLITE_BUSY until rollback.
    pub fn begin(mut self) -> bool {
        if !db_check_open(mut self) { return false }
        db_clear_err(mut self)
        if self.tx_depth > 0 {
            db_set_err(mut self, SQLITE_ERROR, "cannot start a transaction within a transaction")
            return false
        }
        if !db_refresh(mut self) { return false }
        // Others may write until this transaction does, and its snapshot must last.
        if self.writer_fd < 0 && !self.is_memory {
            self.big_pinned = true
            if !db_big_load_all(mut self) { return pager_error(mut self, self.cold_failed) }
        }
        self.tx_dirty = self.dirty
        self.tx_depth = 1
        self.undo_op.clear(); self.undo_a.clear(); self.undo_b.clear(); self.undo_c.clear(); self.undo_d.clear()
        self.sp_names.clear(); self.sp_marks.clear(); self.sp_dirty.clear()
        true
    }

    /// Reserve the writer slot before reading the latest committed snapshot.
    pub fn begin_immediate(mut self) -> bool {
        if self.is_memory || self.tx_depth > 0 { return self.begin() }
        if !db_check_open(mut self) { return false }
        if self.readonly { return pager_error(mut self, SQLITE_READONLY) }
        let fd = pager_reserve(self.path, self.busy_timeout_ms)
        if fd < 0 { return pager_error(mut self, -fd) }
        self.writer_fd = fd
        if !self.begin() {
            db_release_writer(mut self)
            return false
        }
        if self.readonly {
            let _ = self.rollback()
            return pager_error(mut self, SQLITE_READONLY)
        }
        true
    }

    /// Commits the active transaction (and atomically persists file-backed DBs when `auto_flush` is enabled).
    pub fn commit(mut self) -> bool {
        if self.tx_depth == 0 {
            db_set_err(mut self, SQLITE_ERROR, "cannot commit - no transaction is active")
            return false
        }
        db_clear_err(mut self)
        if self.fk_pending > 0 && !db_fk_commit(mut self) { return false }
        if self.auto_flush && !db_flush_internal(mut self) { return false }
        self.fk_pending = 0
        self.defer_foreign_keys = false
        self.tx_depth = 0
        db_release_writer(mut self)
        self.undo_op.clear(); self.undo_a.clear(); self.undo_b.clear(); self.undo_c.clear(); self.undo_d.clear()
        self.sp_names.clear(); self.sp_marks.clear(); self.sp_dirty.clear()
        true
    }

    /// Rolls back all changes since `begin()`.
    pub fn rollback(mut self) -> bool {
        if self.tx_depth == 0 {
            db_set_err(mut self, SQLITE_ERROR, "cannot rollback - no transaction is active")
            return false
        }
        db_rewind_undo(mut self, 0)
        self.defer_foreign_keys = false
        self.dirty = self.tx_dirty
        self.tx_depth = 0
        db_release_writer(mut self)
        self.sp_names.clear(); self.sp_marks.clear(); self.sp_dirty.clear()
        true
    }

    /// Creates a named savepoint (automatically starts a transaction if none is active).
    pub fn savepoint(mut self, name: str) -> bool {
        let low = str.to_lower(name)
        if self.tx_depth == 0 {
            if !self.begin() { return false }
            self.tx_depth = 2 // implicit savepoint-owned transaction
        }
        self.sp_dirty.push(if self.dirty { 1 } else { 0 })
        self.sp_names.push(low)
        self.sp_marks.push(self.undo_op.len())
        true
    }

    /// Releases named savepoint `name` (commits outer transaction only if started implicitly by `savepoint`).
    pub fn release(mut self, name: str) -> bool {
        let low = str.to_lower(name)
        var idx = self.sp_names.len() - 1
        while idx >= 0 {
            if str.eq(self.sp_names.get(idx), low) { break }
            idx -= 1
        }
        if idx < 0 {
            db_set_err(mut self, SQLITE_ERROR, str.concat("no such savepoint: ", name))
            return false
        }
        if idx == 0 && self.tx_depth == 2 { return self.commit() }
        while self.sp_names.len() > idx {
            let _ = self.sp_names.pop()
            let _ = self.sp_marks.pop()
            let _ = self.sp_dirty.pop()
        }
        true
    }

    /// Rolls back all changes made since savepoint `name` (keeping the savepoint open per SQLite spec).
    pub fn rollback_to(mut self, name: str) -> bool {
        let low = str.to_lower(name)
        var idx = self.sp_names.len() - 1
        while idx >= 0 {
            if str.eq(self.sp_names.get(idx), low) { break }
            idx -= 1
        }
        if idx < 0 {
            db_set_err(mut self, SQLITE_ERROR, str.concat("no such savepoint: ", name))
            return false
        }
        let mark = self.sp_marks[idx]
        db_rewind_undo(mut self, mark)
        self.dirty = self.sp_dirty[idx] != 0
        while self.sp_names.len() > idx + 1 {
            let _ = self.sp_names.pop()
            let _ = self.sp_marks.pop()
            let _ = self.sp_dirty.pop()
        }
        true
    }

    /// Runs `body` inside a transaction: commits if `body()` returns `true`,
    /// otherwise rolls back all changes automatically.
    pub fn transaction(mut self, body: fn() -> bool) -> bool {
        if !self.begin() { return false }
        let ok = body()
        if ok && self.last_code == SQLITE_OK && self.commit() { return true }
        let _ = self.rollback()
        false
    }

    // ---- Persistence, Pragmas & Lifecycle ----

    /// Encodes committed data, or returns empty bytes for an unavailable snapshot.
    pub fn to_bytes(self) -> Bytes {
        if !self.is_valid() || self.tx_depth != 0 { return Bytes.new() }
        sqlite_encode_to_bytes(self)
    }

    /// Forces a rewrite of the opened file.
    pub fn save(mut self) -> bool with fs.Write {
        if !db_check_open(mut self) { return false }
        if self.readonly {
            db_set_err(mut self, SQLITE_READONLY, "database is read-only")
            return false
        }
        if self.tx_depth == 0 { self.dirty = true }
        self.flush()
    }

    /// Flushes committed changes to disk.
    pub fn flush(mut self) -> bool with fs.Write {
        if !db_check_open(mut self) { return false }
        if self.tx_depth > 0 {
            db_set_err(mut self, SQLITE_BUSY, "cannot flush an open transaction")
            return false
        }
        db_clear_err(mut self)
        db_flush_internal(mut self)
    }

    /// Writes a committed snapshot under a destination lock and rollback journal.
    pub fn backup_to(self, dest_path: str) -> bool with fs.Write {
        if !self.is_valid() || self.tx_depth != 0 || dest_path == self.path { return false }
        pager_backup(self.path, dest_path, sqlite_encode_to_bytes(self))
    }

    /// Alias for `backup_to(dest_path)`.
    pub fn save_to(self, dest_path: str) -> bool with fs.Write {
        self.backup_to(dest_path)
    }

    /// Toggles automatic disk flushing on autocommit/commit for file-backed databases.
    pub fn set_auto_flush(mut self, enabled: bool) { self.auto_flush = enabled }

    /// Copy committed WAL pages to the main file and retire the sidecars.
    pub fn checkpoint(mut self) -> bool {
        if !db_check_open(mut self) { return false }
        if self.tx_depth != 0 { return pager_error(mut self, SQLITE_BUSY) }
        if self.readonly { return pager_error(mut self, SQLITE_READONLY) }
        if self.is_memory { return true }
        if !self.flush() || !db_refresh(mut self) { return false }
        var counts = Vec.zeroed(2)
        let rc = db_checkpoint(mut self, self.busy_timeout_ms, mut counts)
        if rc != 0 { return pager_error(mut self, rc) }
        true
    }

    /// Enable durable WAL commits for this file.
    pub fn wal_mode(mut self) -> bool { self.exec("PRAGMA journal_mode = WAL") }

    /// Enables or disables per-connection foreign key checks outside a transaction.
    pub fn foreign_keys(mut self, on: bool) { self.pragma_i64("foreign_keys", if on { 1 } else { 0 }) }

    /// Maximum milliseconds to wait for another writer or checkpoint.
    pub fn busy_timeout(mut self, ms: i64) { self.pragma_i64("busy_timeout", ms) }

    /// Sets a numeric PRAGMA (`PRAGMA <name> = <val>`).
    pub fn pragma_i64(mut self, name: str, val: i64) {
        let _ = self.exec(str.concat("PRAGMA ", str.concat(name, str.concat(" = ", str.from_i64(val)))))
    }

    /// Sets a string PRAGMA (`PRAGMA <name> = <val>`).
    pub fn pragma_str(mut self, name: str, val: str) {
        let _ = self.exec(str.concat("PRAGMA ", str.concat(name, str.concat(" = ", val))))
    }

    /// Flushes pending committed changes on file-backed databases.
    pub fn optimize(mut self) {
        if self.is_valid() && self.tx_depth == 0 && !self.is_memory && !self.readonly && self.dirty {
            let _ = db_flush_internal(mut self)
        }
    }

    /// Rolls back an active transaction before flushing earlier committed changes.
    /// A failed flush leaves the handle open for a retry.
    pub fn close(mut self) {
        if self.closed { return }
        if self.valid {
            if self.tx_depth > 0 { let _ = self.rollback() }
            if !db_flush_internal(mut self) { return }
        }
        self.closed = true
    }
}

// ===========================================================================
// 12. Module-Level Convenience Constructors
// ===========================================================================

/// Opens an in-memory SQLite database (`:memory:`).
pub fn open_memory() -> Sqlite { Sqlite.open_memory() }

/// Opens (or creates) a SQLite 3 database file at `path`.
pub fn open(path: str) -> Sqlite with fs.Read + fs.Write { Sqlite.open(path) }

/// Opens (or creates) a performance-tuned SQLite 3 database file at `path`.
pub fn open_fast(path: str) -> Sqlite with fs.Read + fs.Write { Sqlite.open_fast(path) }

/// Opens an existing SQLite 3 database file in read-only mode.
pub fn open_readonly(path: str) -> Sqlite with fs.Read { Sqlite.open_readonly(path) }

/// Opens an immutable point-in-time read-only snapshot of an existing SQLite 3 database file.
pub fn open_snapshot(path: str) -> Sqlite with fs.Read { Sqlite.open_snapshot(path) }

/// Loads a SQLite 3 database from an in-memory binary `.db` buffer.
pub fn from_bytes(data: Bytes) -> Sqlite { Sqlite.from_bytes(data) }
