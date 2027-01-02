//! Native containers, formatting, synchronization and deterministic fibers.
//! Memory management, I/O and operating system threads use the target
//! selected by the compiler for std.rt_os.

use std.rt_common.*
use std.rt_os.{OS_PAGE_SIZE, os_write_all, os_futex_wait, os_futex_wait_ns, os_futex_wake,
    os_thread_spawn, os_thread_join, os_monotonic_ns, os_sleep_ns,
    os_map, os_unmap, os_guard_page, os_fiber_init}
use std.rt_alloc.*
use std.rt_str.{rt_fmt_i64_buf, rt_fmt_u64_buf, rt_fmt_f64_buf, rt_utf8_lossy_n}

// ===========================================================================
// 1. Pure-Grace Integer & IEEE-754 `f64` Formatting + unbuffered output
// ===========================================================================

fn rt_write_i64(fd: i64, v: i64, newline: bool) {
    let buf = __mem.stack_alloc(64)
    var n: i64 = rt_fmt_i64_buf(v, buf)
    if newline {
        __mem.store_u8(buf, n, 10)
        n += 1
    }
    let _ = os_write_all(fd, buf, n)
}

fn rt_write_u64(fd: i64, v: i64, newline: bool) {
    let buf = __mem.stack_alloc(64)
    var n: i64 = rt_fmt_u64_buf(v, buf)
    if newline {
        __mem.store_u8(buf, n, 10)
        n += 1
    }
    let _ = os_write_all(fd, buf, n)
}

fn rt_write_f64(fd: i64, bits: i64, newline: bool) {
    let buf = __mem.stack_alloc(64)
    var n: i64 = rt_fmt_f64_buf(bits, -1, buf)
    if newline {
        __mem.store_u8(buf, n, 10)
        n += 1
    }
    let _ = os_write_all(fd, buf, n)
}

pub fn grace_println_i64(v: i64) { rt_write_i64(1, v, true) }
pub fn grace_print_i64(v: i64)   { rt_write_i64(1, v, false) }
pub fn grace_eprintln_i64(v: i64) { rt_write_i64(2, v, true) }
pub fn grace_eprint_i64(v: i64)   { rt_write_i64(2, v, false) }

pub fn grace_println_u64(v: i64) { rt_write_u64(1, v, true) }
pub fn grace_print_u64(v: i64)   { rt_write_u64(1, v, false) }
pub fn grace_eprintln_u64(v: i64) { rt_write_u64(2, v, true) }
pub fn grace_eprint_u64(v: i64)   { rt_write_u64(2, v, false) }

pub fn grace_println_f64(bits: i64)  { rt_write_f64(1, bits, true) }
pub fn grace_print_f64(bits: i64)    { rt_write_f64(1, bits, false) }
pub fn grace_eprintln_f64(bits: i64) { rt_write_f64(2, bits, true) }
pub fn grace_eprint_f64(bits: i64)   { rt_write_f64(2, bits, false) }

pub fn grace_print_str(s: i64) {
    if s == 0 { return }
    let n = rt_cstr_len(s)
    if n > 0 {
        let _ = os_write_all(1, s, n)
    }
}

pub fn grace_println_str(s: i64) {
    if s != 0 {
        let n = rt_cstr_len(s)
        if n > 0 {
            let _ = os_write_all(1, s, n)
        }
    }
    let _ = os_write_all(1, __mem.ptr_of("\n"), 1)
}

pub fn grace_io_print(s: i64) { grace_print_str(s) }
pub fn grace_io_println(s: i64) { grace_println_str(s) }

pub fn grace_io_eprint(s: i64) {
    if s == 0 { return }
    let n = rt_cstr_len(s)
    if n > 0 {
        let _ = os_write_all(2, s, n)
    }
}

pub fn grace_io_eprintln(s: i64) {
    if s != 0 {
        let n = rt_cstr_len(s)
        if n > 0 {
            let _ = os_write_all(2, s, n)
        }
    }
    let _ = os_write_all(2, __mem.ptr_of("\n"), 1)
}

pub fn grace_io_flush() {
    // Every output call writes synchronously.
}

// ===========================================================================
// 2. Growable `GraceVec` (24B Header: `[0]=data, [8]=len, [16]=cap`)
// ===========================================================================

const GRACE_VEC_SZ:    i64 = 24
const VEC_REC_MIN_CAP: i64 = 16384   // 128 KiB
const VEC_REC_MAX_CAP: i64 = 4194304 // 32 MiB

// Lock-free single-slot big-buffer recycler
static mut g_vec_rec_lock: i64 = 0
static mut g_vec_rec_ptr:  i64 = 0
static mut g_vec_rec_cap:  i64 = 0

pub fn grace_vec_init(v: i64) {
    __mem.store_i64(v, 0, 0)
    __mem.store_i64(v, 8, 0)
    __mem.store_i64(v, 16, 0)
}

pub fn grace_vec_init_cap(v: i64, cap: i64) {
    if cap > 0 {
        if cap >= VEC_REC_MIN_CAP && cap <= VEC_REC_MAX_CAP &&
            __atomic.xchg(__mem.addr_of(g_vec_rec_lock), 1) == 0
        {
            let p = g_vec_rec_ptr
            let rc = g_vec_rec_cap
            if p != 0 && rc >= cap && rc <= cap * 2 {
                g_vec_rec_ptr = 0
                g_vec_rec_cap = 0
                __atomic.store(__mem.addr_of(g_vec_rec_lock), 0)
                __mem.store_i64(v, 0, p)
                __mem.store_i64(v, 8, 0)
                __mem.store_i64(v, 16, rc)
                return
            }
            __atomic.store(__mem.addr_of(g_vec_rec_lock), 0)
        }
        let bytes = rt_size_mul(cap, 8)
        let data = grace_alloc(bytes)

        __mem.store_i64(v, 0, data)
        __mem.store_i64(v, 16, cap)
    } else {
        __mem.store_i64(v, 0, 0)
        __mem.store_i64(v, 16, 0)
    }
    __mem.store_i64(v, 8, 0)
}

pub fn grace_vec_init_zeroed(v: i64, n: i64) {
    if n > 0 {
        let data = grace_calloc(n, 8)

        __mem.store_i64(v, 0, data)
        __mem.store_i64(v, 8, n)
        __mem.store_i64(v, 16, n)
    } else {
        __mem.store_i64(v, 0, 0)
        __mem.store_i64(v, 8, 0)
        __mem.store_i64(v, 16, 0)
    }
}

fn rt_vec_release_data(data: i64, cap: i64) {
    if data == 0 { return }
    if cap >= VEC_REC_MIN_CAP && cap <= VEC_REC_MAX_CAP &&
        __atomic.xchg(__mem.addr_of(g_vec_rec_lock), 1) == 0
    {
        let old = g_vec_rec_ptr
        g_vec_rec_ptr = data
        g_vec_rec_cap = cap
        __atomic.store(__mem.addr_of(g_vec_rec_lock), 0)
        if old != 0 { grace_free(old) }
        return
    }
    grace_free(data)
}

pub fn grace_vec_drop_buf(v: i64) {
    if v == 0 { return }
    rt_vec_release_data(__mem.load_i64(v, 0), __mem.load_i64(v, 16))
    __mem.store_i64(v, 0, 0)
    __mem.store_i64(v, 8, 0)
    __mem.store_i64(v, 16, 0)
}

pub fn grace_vec_new() -> i64 {
    grace_calloc(1, GRACE_VEC_SZ)
}

pub fn grace_vec_with_capacity(cap: i64) -> i64 {
    let v = grace_alloc(GRACE_VEC_SZ)
    grace_vec_init_cap(v, cap)
    v
}

pub fn grace_vec_zeroed(n: i64) -> i64 {
    let v = grace_alloc(GRACE_VEC_SZ)
    grace_vec_init_zeroed(v, n)
    v
}

pub fn grace_vec_grow(v: i64, x: i64) {
    let cap = __mem.load_i64(v, 16)
    let new_cap = if cap == 0 { 8 } else { cap * 2 }
    let nd = grace_realloc(__mem.load_i64(v, 0), rt_size_mul(new_cap, 8))
    __mem.store_i64(v, 0, nd)
    __mem.store_i64(v, 16, new_cap)
    let len = __mem.load_i64(v, 8)
    __mem.store_i64(nd, len * 8, x)
    __mem.store_i64(v, 8, len + 1)
}

pub fn grace_vec_push(v: i64, x: i64) {
    let len = __mem.load_i64(v, 8)
    let cap = __mem.load_i64(v, 16)
    if len >= cap {
        grace_vec_grow(v, x)
        return
    }
    let data = __mem.load_i64(v, 0)
    __mem.store_i64(data, len * 8, x)
    __mem.store_i64(v, 8, len + 1)
}

pub fn grace_vec_pop(v: i64) -> i64 {
    if v == 0 { return 0 }
    let len = __mem.load_i64(v, 8)
    if len <= 0 { return 0 }
    let nlen = len - 1
    __mem.store_i64(v, 8, nlen)
    __mem.load_i64(__mem.load_i64(v, 0), nlen * 8)
}

pub fn grace_vec_clear(v: i64) {
    if v != 0 { __mem.store_i64(v, 8, 0) }
}

pub fn grace_vec_len(v: i64) -> i64 {
    if v == 0 { return 0 }
    __mem.load_i64(v, 8)
}

pub fn grace_vec_get_checked(v: i64, idx: i64) -> i64 {
    if v == 0 {
        grace_trap(__mem.ptr_of("bounds_check"), __mem.ptr_of("Vec index out of bounds"))
    }
    let len = __mem.load_i64(v, 8)
    if idx < 0 || idx >= len {
        grace_trap(__mem.ptr_of("bounds_check"), __mem.ptr_of("Vec index out of bounds"))
    }
    __mem.load_i64(__mem.load_i64(v, 0), idx * 8)
}

pub fn grace_vec_get_unchecked(v: i64, idx: i64) -> i64 {
    __mem.load_i64(__mem.load_i64(v, 0), idx * 8)
}

pub fn grace_vec_free(v: i64) {
    if v == 0 { return }
    rt_vec_release_data(__mem.load_i64(v, 0), __mem.load_i64(v, 16))
    grace_free(v)
}

// ===========================================================================
// 3. Stride-Typed Unboxed Contiguous Buffer (`Vec[T]`, 24B `[data, len, cap]`)
// ===========================================================================

pub fn grace_buf_init_cap(v: i64, cap: i64, elem_sz: i64) {
    if cap > 0 && elem_sz > 0 {
        let bytes = rt_size_mul(cap, elem_sz)
        let data = grace_alloc(bytes)

        __mem.store_i64(v, 0, data)
        __mem.store_i64(v, 16, cap)
    } else {
        __mem.store_i64(v, 0, 0)
        __mem.store_i64(v, 16, 0)
    }
    __mem.store_i64(v, 8, 0)
}

pub fn grace_buf_init_zeroed(v: i64, n: i64, elem_sz: i64) {
    if n > 0 && elem_sz > 0 {
        let data = grace_calloc(n, elem_sz)

        __mem.store_i64(v, 0, data)
        __mem.store_i64(v, 8, n)
        __mem.store_i64(v, 16, n)
    } else {
        __mem.store_i64(v, 0, 0)
        __mem.store_i64(v, 8, 0)
        __mem.store_i64(v, 16, 0)
    }
}

pub fn grace_buf_with_capacity(cap: i64, elem_sz: i64) -> i64 {
    let v = grace_alloc(GRACE_VEC_SZ)
    grace_buf_init_cap(v, cap, elem_sz)
    v
}

pub fn grace_buf_zeroed(n: i64, elem_sz: i64) -> i64 {
    let v = grace_alloc(GRACE_VEC_SZ)
    grace_buf_init_zeroed(v, n, elem_sz)
    v
}

pub fn grace_buf_grow(v: i64, elem_sz: i64) {
    var esz: i64 = elem_sz
    if esz <= 0 { esz = 1 }
    let cap = __mem.load_i64(v, 16)
    let new_cap = if cap == 0 { 16 } else { cap * 2 }
    let bytes = rt_size_mul(new_cap, esz)
    let nd = grace_realloc(__mem.load_i64(v, 0), bytes)

    __mem.store_i64(v, 0, nd)
    __mem.store_i64(v, 16, new_cap)
}

pub fn grace_buf_reserve(v: i64, extra: i64, elem_sz: i64) {
    if v == 0 || extra <= 0 { return }
    var esz: i64 = elem_sz
    if esz <= 0 { esz = 1 }
    let len = __mem.load_i64(v, 8)
    let cap = __mem.load_i64(v, 16)
    let need = rt_size_add(len, extra)
    if need <= cap { return }
    let new_cap = rt_grow_capacity(cap, need, 16)
    let bytes = rt_size_mul(new_cap, esz)
    let old_ptr = __mem.load_i64(v, 0)
    var nd: i64 = 0
    if len == 0 && old_ptr != 0 {
        grace_free(old_ptr)
        nd = grace_alloc(bytes)
    } else {
        nd = grace_realloc(old_ptr, bytes)
    }

    __mem.store_i64(v, 0, nd)
    __mem.store_i64(v, 16, new_cap)
}

/// A copy of the vector, whose buffer is exactly as large as it has to be. Owned elements are still shared with
/// `v`: the caller clones them.
pub fn grace_buf_clone(v: i64, elem_sz: i64) -> i64 {
    let out = grace_alloc(GRACE_VEC_SZ)
    let len = if v == 0 { 0 } else { __mem.load_i64(v, 8) }
    if elem_sz == 8 { grace_vec_init_cap(out, len) } else { grace_buf_init_cap(out, len, elem_sz) }
    if len > 0 {
        __mem.memcpy(__mem.load_i64(out, 0), __mem.load_i64(v, 0), len * elem_sz)
        __mem.store_i64(out, 8, len)
    }
    out
}

/// Takes element `i` out of the buffer. The elements after it move down by one.
pub fn grace_buf_close(v: i64, i: i64, elem_sz: i64) {
    let last = __mem.load_i64(v, 8) - 1
    let p = __mem.load_i64(v, 0) + i * elem_sz
    if i < last { __mem.memmove(p, p + elem_sz, (last - i) * elem_sz) }
    __mem.store_i64(v, 8, last)
}

/// Takes element `i` out of the buffer. The last element takes its place.
pub fn grace_buf_swap_close(v: i64, i: i64, elem_sz: i64) {
    let last = __mem.load_i64(v, 8) - 1
    let data = __mem.load_i64(v, 0)
    if i < last { __mem.memcpy(data + i * elem_sz, data + last * elem_sz, elem_sz) }
    __mem.store_i64(v, 8, last)
}

pub fn grace_buf_resize_zeroed(v: i64, new_len: i64, elem_sz: i64) {
    if v == 0 || new_len < 0 { return }
    var esz: i64 = elem_sz
    if esz <= 0 { esz = 1 }
    let cur_len = __mem.load_i64(v, 8)
    let cap = __mem.load_i64(v, 16)
    if new_len > cap {
        grace_buf_reserve(v, new_len - cur_len, esz)
    }
    if new_len > cur_len {
        let data = __mem.load_i64(v, 0)
        __mem.memset(data + cur_len * esz, 0, (new_len - cur_len) * esz)
    }
    __mem.store_i64(v, 8, new_len)
}

// ===========================================================================
// 4. Compact 1-Byte Buffer (`GraceBytes`: 24B `[0]=data, [8]=len, [16]=cap`)
// ===========================================================================

const GRACE_BYTES_SZ: i64 = 24

pub fn grace_bytes_init(b: i64) {
    __mem.store_i64(b, 0, 0)
    __mem.store_i64(b, 8, 0)
    __mem.store_i64(b, 16, 0)
}

pub fn grace_bytes_init_cap(b: i64, cap: i64) {
    if cap > 0 {
        let data = grace_alloc(cap)

        __mem.store_i64(b, 0, data)
        __mem.store_i64(b, 16, cap)
    } else {
        __mem.store_i64(b, 0, 0)
        __mem.store_i64(b, 16, 0)
    }
    __mem.store_i64(b, 8, 0)
}

pub fn grace_bytes_init_zeroed(b: i64, n: i64) {
    if n > 0 {
        let data = grace_calloc(n, 1)

        __mem.store_i64(b, 0, data)
        __mem.store_i64(b, 8, n)
        __mem.store_i64(b, 16, n)
    } else {
        __mem.store_i64(b, 0, 0)
        __mem.store_i64(b, 8, 0)
        __mem.store_i64(b, 16, 0)
    }
}

pub fn grace_bytes_drop_buf(b: i64) {
    if b == 0 { return }
    grace_free(__mem.load_i64(b, 0))
    __mem.store_i64(b, 0, 0)
    __mem.store_i64(b, 8, 0)
    __mem.store_i64(b, 16, 0)
}

pub fn grace_bytes_new() -> i64 {
    grace_calloc(1, GRACE_BYTES_SZ)
}

pub fn grace_bytes_with_capacity(cap: i64) -> i64 {
    let b = grace_alloc(GRACE_BYTES_SZ)
    grace_bytes_init_cap(b, cap)
    b
}

pub fn grace_bytes_zeroed(n: i64) -> i64 {
    let b = grace_alloc(GRACE_BYTES_SZ)
    grace_bytes_init_zeroed(b, n)
    b
}

pub fn grace_bytes_reserve(b: i64, extra: i64) {
    if b == 0 || extra <= 0 { return }
    let len = __mem.load_i64(b, 8)
    let cap = __mem.load_i64(b, 16)
    let need = rt_size_add(len, extra)
    if need <= cap { return }
    let ncap = rt_grow_capacity(cap, need, 32)
    let old_ptr = __mem.load_i64(b, 0)
    var nd: i64 = 0
    if len == 0 && old_ptr != 0 {
        grace_free(old_ptr)
        nd = grace_alloc(ncap)
    } else {
        nd = grace_realloc(old_ptr, ncap)
    }

    __mem.store_i64(b, 0, nd)
    __mem.store_i64(b, 16, ncap)
}

pub fn grace_bytes_grow(b: i64, byte: i64) {
    grace_bytes_reserve(b, 1)
    let data = __mem.load_i64(b, 0)
    let len = __mem.load_i64(b, 8)
    __mem.store_u8(data, len, byte & 0xFF)
    __mem.store_i64(b, 8, len + 1)
}

pub fn grace_bytes_from_str(s: i64) -> i64 {
    if s == 0 { return grace_bytes_new() }
    let n = rt_str_len(s)
    let b = grace_bytes_with_capacity(n)
    if n > 0 {
        __mem.memcpy(__mem.load_i64(b, 0), s, n)
        __mem.store_i64(b, 8, n)
    }
    b
}

pub fn grace_bytes_set_len(b: i64, new_len: i64) {
    if b == 0 || new_len < 0 || new_len > __mem.load_i64(b, 16) {
        grace_trap(__mem.ptr_of("bounds_check"), __mem.ptr_of("Bytes.set_len exceeds capacity"))
    }
    __mem.store_i64(b, 8, new_len)
}

pub fn grace_bytes_copy_from(dst: i64, dst_off: i64, src: i64, src_off: i64, len: i64) {
    if len <= 0 { return }
    if dst == 0 || src == 0 || dst_off < 0 || src_off < 0 ||
        dst_off > __mem.load_i64(dst, 8) - len || src_off > __mem.load_i64(src, 8) - len
    {
        grace_trap(__mem.ptr_of("bounds_check"), __mem.ptr_of("Bytes.copy_from out of bounds"))
    }
    __mem.memmove(__mem.load_i64(dst, 0) + dst_off, __mem.load_i64(src, 0) + src_off, len)
}

pub fn grace_bytes_slice_eq(a: i64, a_off: i64, len: i64, b: i64, b_off: i64) -> i64 {
    if len < 0 || a == 0 || b == 0 || a_off < 0 || b_off < 0 ||
        a_off > __mem.load_i64(a, 8) - len || b_off > __mem.load_i64(b, 8) - len
    {
        return 0
    }
    if len == 0 { return 1 }
    if rt_memcmp(__mem.load_i64(a, 0) + a_off, __mem.load_i64(b, 0) + b_off, len) == 0 {
        return 1
    }
    0
}

pub fn grace_bytes_slice_eq_str(b: i64, off: i64, len: i64, s: i64) -> i64 {
    if b == 0 || s == 0 || off < 0 || len < 0 || off > __mem.load_i64(b, 8) - len {
        return 0
    }
    let slen = rt_cstr_len(s)
    if slen != len { return 0 }
    if len == 0 { return 1 }
    if rt_memcmp(__mem.load_i64(b, 0) + off, s, len) == 0 { return 1 }
    0
}

pub fn grace_bytes_slice_str(b: i64, off: i64, len: i64) -> i64 {
    if b == 0 || off < 0 || len <= 0 || off >= __mem.load_i64(b, 8) {
        let e = grace_alloc(1)
        __mem.store_u8(e, 0, 0)
        return e
    }
    let blen = __mem.load_i64(b, 8)
    var n: i64 = len
    if n > blen - off { n = blen - off }
    let out = grace_alloc(n + 1)
    __mem.memcpy(out, __mem.load_i64(b, 0) + off, n)
    __mem.store_u8(out, n, 0)
    if n > 32 { rt_str_cache_put_checked(out, n) }
    out
}

pub fn grace_bytes_slice_hash(b: i64, off: i64, len: i64) -> i64 {
    if b == 0 || off < 0 || len <= 0 || off > __mem.load_i64(b, 8) - len {
        return 0
    }
    let p = __mem.load_i64(b, 0) + off
    var h: i64 = 0x9E3779B97F4A7C15 ^ len
    var i: i64 = 0
    while i + 8 <= len {
        let w = __mem.load_i64(p, i)
        h = (h ^ w) * 0xBF58476D1CE4E5B9
        i += 8
    }
    while i < len {
        h = (h ^ __mem.load_u8(p, i)) * 0x100000001B3
        i += 1
    }
    h = h ^ rt_u64_shr(h, 30)
    h = h * 0xBF58476D1CE4E5B9
    h = h ^ rt_u64_shr(h, 27)
    h
}

pub fn grace_bytes_slice_parse_i64(b: i64, off: i64, len: i64) -> i64 {
    if b == 0 || off < 0 || len <= 0 || off > __mem.load_i64(b, 8) - len {
        return 0
    }
    let p = __mem.load_i64(b, 0) + off
    var i: i64 = 0
    var neg: i64 = 0
    let c0 = __mem.load_u8(p, 0)
    if c0 == 45 {
        neg = 1
        i = 1
    } else if c0 == 43 {
        i = 1
    }
    var acc: i64 = 0
    while i < len {
        let c = __mem.load_u8(p, i)
        if c == 95 {
            i += 1
            continue
        }
        if c < 48 || c > 57 { break }
        acc = acc * 10 + (c - 48)
        i += 1
    }
    if neg != 0 { return 0 - acc }
    acc
}

pub fn grace_bytes_push(b: i64, byte: i64) {
    let len = __mem.load_i64(b, 8)
    let cap = __mem.load_i64(b, 16)
    if len >= cap {
        grace_bytes_reserve(b, 1)
    }
    __mem.store_u8(__mem.load_i64(b, 0), len, byte & 0xFF)
    __mem.store_i64(b, 8, len + 1)
}

pub fn grace_bytes_pop(b: i64) -> i64 {
    if b == 0 { return 0 }
    let len = __mem.load_i64(b, 8)
    if len <= 0 { return 0 }
    let nlen = len - 1
    __mem.store_i64(b, 8, nlen)
    __mem.load_u8(__mem.load_i64(b, 0), nlen)
}

pub fn grace_bytes_push_str(b: i64, s: i64) {
    if b == 0 || s == 0 { return }
    let n = rt_cstr_len(s)
    if n == 0 { return }
    let len = __mem.load_i64(b, 8)
    if __mem.load_i64(b, 16) - len < n { grace_bytes_reserve(b, n) }
    __mem.memcpy(__mem.load_i64(b, 0) + len, s, n)
    __mem.store_i64(b, 8, len + n)
}

@inline
pub fn grace_bytes_push_u16_le(b: i64, v: i64) {
    let len = __mem.load_i64(b, 8)
    if __mem.load_i64(b, 16) - len < 2 { grace_bytes_reserve(b, 2) }
    let data = __mem.load_i64(b, 0)
    __mem.store_u16(data, len, v & 0xFFFF)
    __mem.store_i64(b, 8, len + 2)
}

@inline
pub fn grace_bytes_push_u16_be(b: i64, v: i64) {
    let len = __mem.load_i64(b, 8)
    if __mem.load_i64(b, 16) - len < 2 { grace_bytes_reserve(b, 2) }
    let data = __mem.load_i64(b, 0)
    __mem.store_u8(data, len, (v >> 8) & 0xFF)
    __mem.store_u8(data, len + 1, v & 0xFF)
    __mem.store_i64(b, 8, len + 2)
}

@inline
pub fn grace_bytes_push_u24_be(b: i64, v: i64) {
    let len = __mem.load_i64(b, 8)
    if __mem.load_i64(b, 16) - len < 3 { grace_bytes_reserve(b, 3) }
    let data = __mem.load_i64(b, 0)
    __mem.store_u8(data, len, (v >> 16) & 0xFF)
    __mem.store_u8(data, len + 1, (v >> 8) & 0xFF)
    __mem.store_u8(data, len + 2, v & 0xFF)
    __mem.store_i64(b, 8, len + 3)
}

pub fn grace_bytes_push_bytes(dst: i64, src: i64) {
    if dst == 0 || src == 0 { return }
    let slen = __mem.load_i64(src, 8)
    if slen <= 0 { return }
    if dst == src {
        grace_bytes_reserve(dst, slen)
        let data = __mem.load_i64(dst, 0)
        __mem.memcpy(data + slen, data, slen)
        __mem.store_i64(dst, 8, slen + slen)
        return
    }
    grace_bytes_reserve(dst, slen)
    let dlen = __mem.load_i64(dst, 8)
    __mem.memcpy(__mem.load_i64(dst, 0) + dlen, __mem.load_i64(src, 0), slen)
    __mem.store_i64(dst, 8, dlen + slen)
}

pub fn grace_bytes_push_bytes_slice(dst: i64, src: i64, off: i64, len: i64) {
    if dst == 0 || src == 0 || len <= 0 { return }
    if off < 0 || off > __mem.load_i64(src, 8) - len {
        grace_trap(__mem.ptr_of("bounds_check"), __mem.ptr_of("Bytes.push_bytes_slice out of bounds"))
    }
    let dlen = __mem.load_i64(dst, 8)
    if __mem.load_i64(dst, 16) - dlen < len { grace_bytes_reserve(dst, len) }
    __mem.memmove(__mem.load_i64(dst, 0) + dlen, __mem.load_i64(src, 0) + off, len)
    __mem.store_i64(dst, 8, dlen + len)
}

pub fn grace_bytes_shift_front(b: i64, n: i64) {
    if b == 0 || n <= 0 { return }
    let len = __mem.load_i64(b, 8)
    if n >= len {
        __mem.store_i64(b, 8, 0)
        return
    }
    let rem = len - n
    let data = __mem.load_i64(b, 0)
    __mem.memmove(data, data + n, rem)
    __mem.store_i64(b, 8, rem)
}

pub fn grace_bytes_truncate(b: i64, new_len: i64) {
    if b == 0 { return }
    var nl: i64 = new_len
    if nl < 0 { nl = 0 }
    if nl < __mem.load_i64(b, 8) {
        __mem.store_i64(b, 8, nl)
    }
}

pub fn grace_bytes_slice_copy(src: i64, off: i64, len: i64) -> i64 {
    if src == 0 || len <= 0 || off < 0 || off >= __mem.load_i64(src, 8) {
        return grace_bytes_new()
    }
    let slen = __mem.load_i64(src, 8)
    var n: i64 = len
    if n > slen - off { n = slen - off }
    let out = grace_bytes_with_capacity(n)
    __mem.memcpy(__mem.load_i64(out, 0), __mem.load_i64(src, 0) + off, n)
    __mem.store_i64(out, 8, n)
    out
}

@inline
pub fn grace_bytes_push_u32_le(b: i64, v: i64) {
    let len = __mem.load_i64(b, 8)
    if __mem.load_i64(b, 16) - len < 4 { grace_bytes_reserve(b, 4) }
    let data = __mem.load_i64(b, 0)
    __mem.store_u32(data, len, v & 0xFFFFFFFF)
    __mem.store_i64(b, 8, len + 4)
}

@inline
pub fn grace_bytes_push_u32_be(b: i64, v: i64) {
    let len = __mem.load_i64(b, 8)
    if __mem.load_i64(b, 16) - len < 4 { grace_bytes_reserve(b, 4) }
    let data = __mem.load_i64(b, 0)
    __mem.store_u32(data, len, __cpu.bswap32(v & 0xFFFFFFFF))
    __mem.store_i64(b, 8, len + 4)
}

@inline
pub fn grace_bytes_push_u64_le(b: i64, v: i64) {
    let len = __mem.load_i64(b, 8)
    if __mem.load_i64(b, 16) - len < 8 { grace_bytes_reserve(b, 8) }
    let data = __mem.load_i64(b, 0)
    __mem.store_i64(data, len, v)
    __mem.store_i64(b, 8, len + 8)
}

@inline
pub fn grace_bytes_push_u64_be(b: i64, v: i64) {
    let len = __mem.load_i64(b, 8)
    if __mem.load_i64(b, 16) - len < 8 { grace_bytes_reserve(b, 8) }
    let data = __mem.load_i64(b, 0)
    __mem.store_i64(data, len, __cpu.bswap64(v))
    __mem.store_i64(b, 8, len + 8)
}

pub fn grace_bytes_read_u32_le(b: i64, off: i64) -> i64 {
    if b == 0 || off < 0 || off > __mem.load_i64(b, 8) - 4 {
        grace_trap(__mem.ptr_of("bounds_check"), __mem.ptr_of("Bytes.read_u32_le out of bounds"))
    }
    __mem.load_u32(__mem.load_i64(b, 0), off)
}

pub fn grace_bytes_read_u32_be(b: i64, off: i64) -> i64 {
    if b == 0 || off < 0 || off > __mem.load_i64(b, 8) - 4 {
        grace_trap(__mem.ptr_of("bounds_check"), __mem.ptr_of("Bytes.read_u32_be out of bounds"))
    }
    __cpu.bswap32(__mem.load_u32(__mem.load_i64(b, 0), off)) & 0xFFFFFFFF
}

pub fn grace_bytes_read_u64_le(b: i64, off: i64) -> i64 {
    if b == 0 || off < 0 || off > __mem.load_i64(b, 8) - 8 {
        grace_trap(__mem.ptr_of("bounds_check"), __mem.ptr_of("Bytes.read_u64_le out of bounds"))
    }
    __mem.load_i64(__mem.load_i64(b, 0), off)
}

pub fn grace_bytes_read_u64_be(b: i64, off: i64) -> i64 {
    if b == 0 || off < 0 || off > __mem.load_i64(b, 8) - 8 {
        grace_trap(__mem.ptr_of("bounds_check"), __mem.ptr_of("Bytes.read_u64_be out of bounds"))
    }
    __cpu.bswap64(__mem.load_i64(__mem.load_i64(b, 0), off))
}

pub fn grace_bytes_find_byte(b: i64, needle: i64, from: i64) -> i64 {
    if b == 0 || from < 0 { return -1 }
    let len = __mem.load_i64(b, 8)
    if from >= len { return -1 }
    let data = __mem.load_i64(b, 0)
    let hit = rt_memchr(data + from, needle & 0xFF, len - from)
    if hit == 0 { return -1 }
    hit - data
}

pub fn grace_bytes_count_byte(b: i64, needle: i64) -> i64 {
    if b == 0 { return 0 }
    rt_count_byte(__mem.load_i64(b), __mem.load_i64(b, 8), needle)
}

pub fn grace_bytes_eq(a: i64, b: i64) -> i64 {
    if a == b { return 1 }
    if a == 0 || b == 0 { return 0 }
    let alen = __mem.load_i64(a, 8)
    let blen = __mem.load_i64(b, 8)
    if alen != blen { return 0 }
    if alen == 0 { return 1 }
    if rt_memcmp(__mem.load_i64(a, 0), __mem.load_i64(b, 0), alen) == 0 {
        return 1
    }
    0
}

pub fn grace_bytes_fill(b: i64, val: i64) {
    if b == 0 { return }
    let len = __mem.load_i64(b, 8)
    if len <= 0 { return }
    __mem.memset(__mem.load_i64(b, 0), val & 0xFF, len)
}

pub fn grace_bytes_to_str(b: i64) -> i64 {
    let n = if b != 0 { __mem.load_i64(b, 8) } else { 0 }
    let s = grace_alloc(n + 1)
    if n > 0 {
        __mem.memcpy(s, __mem.load_i64(b, 0), n)
    }
    __mem.store_u8(s, n, 0)
    if n > 32 { rt_str_cache_put_checked(s, n) }
    s
}

pub fn grace_bytes_to_str_lossy(b: i64) -> i64 {
    let n = if b != 0 { __mem.load_i64(b, 8) } else { 0 }
    let src = if n > 0 { __mem.load_i64(b, 0) } else { 0 }
    let out = rt_utf8_lossy_n(src, n, 0, false)
    let s = grace_alloc(out + 1)
    let _ = rt_utf8_lossy_n(src, n, s, false)
    __mem.store_u8(s, out, 0)
    if out > 32 { rt_str_cache_put_checked(s, out) }
    s
}

pub fn grace_bytes_clear(b: i64) {
    if b != 0 { __mem.store_i64(b, 8, 0) }
}

pub fn grace_bytes_len(b: i64) -> i64 {
    if b == 0 { return 0 }
    __mem.load_i64(b, 8)
}

pub fn grace_bytes_free(b: i64) {
    if b == 0 { return }
    grace_free(__mem.load_i64(b, 0))
    grace_free(b)
}

// ===========================================================================
// 5. Dense 64-Bit Word BitSet (`GraceBitSet`: 24B `[0]=words, [8]=nbits, [16]=nwords`)
// ===========================================================================

const GRACE_BITSET_SZ: i64 = 24

pub fn grace_bitset_new(nbits: i64) -> i64 {
    var nb: i64 = nbits
    if nb < 0 { nb = 0 }
    let nw = (nb >> 6) + (if (nb & 63) == 0 { 0 } else { 1 })
    let bs = grace_alloc(GRACE_BITSET_SZ)
    __mem.store_i64(bs, 8, nb)
    __mem.store_i64(bs, 16, nw)
    if nw > 0 {
        __mem.store_i64(bs, 0, grace_calloc(nw, 8))
    } else {
        __mem.store_i64(bs, 0, 0)
    }
    bs
}

pub fn grace_bitset_set(bs: i64, i: i64) {
    if bs == 0 || i < 0 || i >= __mem.load_i64(bs, 8) {
        grace_trap(__mem.ptr_of("bounds_check"), __mem.ptr_of("BitSet.set out of bounds"))
    }
    let words = __mem.load_i64(bs, 0)
    let woff = (i >> 6) * 8
    __mem.store_i64(words, woff, __mem.load_i64(words, woff) | (1 << (i & 63)))
}

pub fn grace_bitset_clear(bs: i64, i: i64) {
    if bs == 0 || i < 0 || i >= __mem.load_i64(bs, 8) {
        grace_trap(__mem.ptr_of("bounds_check"), __mem.ptr_of("BitSet.clear out of bounds"))
    }
    let words = __mem.load_i64(bs, 0)
    let woff = (i >> 6) * 8
    __mem.store_i64(words, woff, __mem.load_i64(words, woff) & (~(1 << (i & 63))))
}

pub fn grace_bitset_test(bs: i64, i: i64) -> i64 {
    if bs == 0 || i < 0 || i >= __mem.load_i64(bs, 8) {
        grace_trap(__mem.ptr_of("bounds_check"), __mem.ptr_of("BitSet.test out of bounds"))
    }
    let words = __mem.load_i64(bs, 0)
    let w = __mem.load_i64(words, (i >> 6) * 8)
    rt_u64_shr(w, i & 63) & 1
}

pub fn grace_bitset_toggle(bs: i64, i: i64) {
    if bs == 0 || i < 0 || i >= __mem.load_i64(bs, 8) {
        grace_trap(__mem.ptr_of("bounds_check"), __mem.ptr_of("BitSet.toggle out of bounds"))
    }
    let words = __mem.load_i64(bs, 0)
    let woff = (i >> 6) * 8
    __mem.store_i64(words, woff, __mem.load_i64(words, woff) ^ (1 << (i & 63)))
}

pub fn grace_bitset_count(bs: i64) -> i64 {
    if bs == 0 { return 0 }
    let words = __mem.load_i64(bs, 0)
    let nw = __mem.load_i64(bs, 16)
    var c: i64 = 0
    var w: i64 = 0
    while w < nw {
        c += __cpu.popcnt(__mem.load_i64(words, w * 8))
        w += 1
    }
    c
}

pub fn grace_bitset_next_set(bs: i64, from: i64) -> i64 {
    if bs == 0 { return -1 }
    var f: i64 = from
    if f < 0 { f = 0 }
    let nbits = __mem.load_i64(bs, 8)
    if f >= nbits { return -1 }
    let words = __mem.load_i64(bs, 0)
    let nw = __mem.load_i64(bs, 16)
    var w: i64 = f >> 6
    var word: i64 = __mem.load_i64(words, w * 8) & ((-1) << (f & 63))
    while true {
        if word != 0 {
            let idx = (w << 6) + __cpu.ctz(word)
            if idx < nbits { return idx }
            return -1
        }
        w += 1
        if w >= nw { return -1 }
        word = __mem.load_i64(words, w * 8)
    }
    -1
}

pub fn grace_bitset_clear_all(bs: i64) {
    if bs == 0 { return }
    let words = __mem.load_i64(bs, 0)
    let nw = __mem.load_i64(bs, 16)
    if words != 0 && nw > 0 {
        __mem.memset(words, 0, nw * 8)
    }
}

pub fn grace_bitset_union_with(dst: i64, src: i64) {
    if dst == 0 || src == 0 { return }
    let dnw = __mem.load_i64(dst, 16)
    let snw = __mem.load_i64(src, 16)
    let nw = if dnw < snw { dnw } else { snw }
    let dw = __mem.load_i64(dst, 0)
    let sw = __mem.load_i64(src, 0)
    var w: i64 = 0
    while w < nw {
        let off = w * 8
        __mem.store_i64(dw, off, __mem.load_i64(dw, off) | __mem.load_i64(sw, off))
        w += 1
    }
}

pub fn grace_bitset_intersect_with(dst: i64, src: i64) {
    if dst == 0 || src == 0 { return }
    let dnw = __mem.load_i64(dst, 16)
    let snw = __mem.load_i64(src, 16)
    let nw = if dnw < snw { dnw } else { snw }
    let dw = __mem.load_i64(dst, 0)
    let sw = __mem.load_i64(src, 0)
    var w: i64 = 0
    while w < nw {
        let off = w * 8
        __mem.store_i64(dw, off, __mem.load_i64(dw, off) & __mem.load_i64(sw, off))
        w += 1
    }
    while w < dnw {
        __mem.store_i64(dw, w * 8, 0)
        w += 1
    }
}

pub fn grace_bitset_clone(bs: i64) -> i64 {
    if bs == 0 { return grace_bitset_new(0) }
    let out = rt_clone_mem(bs, GRACE_BITSET_SZ)
    __mem.store_i64(out, 0, rt_clone_mem(__mem.load_i64(bs, 0), __mem.load_i64(bs, 16) * 8))
    out
}

pub fn grace_bitset_free(bs: i64) {
    if bs == 0 { return }
    grace_free(__mem.load_i64(bs, 0))
    grace_free(bs)
}

// ===========================================================================
// 6. Power-of-2 Ring Buffer Deque (`GraceDeque`: 32B `[0]=data, [8]=head, [16]=len, [24]=mask`)
// ===========================================================================

const GRACE_DEQUE_SZ: i64 = 32

fn rt_next_pow2_i64(n: i64) -> i64 {
    if n <= 8 { return 8 }
    var v: i64 = n - 1
    v = v | rt_u64_shr(v, 1)
    v = v | rt_u64_shr(v, 2)
    v = v | rt_u64_shr(v, 4)
    v = v | rt_u64_shr(v, 8)
    v = v | rt_u64_shr(v, 16)
    v = v | rt_u64_shr(v, 32)
    v + 1
}

pub fn grace_deque_with_capacity(cap: i64) -> i64 {
    let d = grace_calloc(1, GRACE_DEQUE_SZ)
    if cap > 0 {
        let p = rt_next_pow2_i64(cap)
        __mem.store_i64(d, 0, grace_alloc(rt_size_mul(p, 8)))
        __mem.store_i64(d, 24, p - 1)
    } else {
        __mem.store_i64(d, 24, -1)
    }
    d
}

pub fn grace_deque_new() -> i64 {
    grace_deque_with_capacity(0)
}

fn rt_deque_grow(d: i64) {
    let old_mask = __mem.load_i64(d, 24)
    let old_cap = old_mask + 1
    let new_cap = if old_cap == 0 { 16 } else { old_cap * 2 }
    let nd = grace_alloc(rt_size_mul(new_cap, 8))
    let old_data = __mem.load_i64(d, 0)
    let head = __mem.load_i64(d, 8)
    let len = __mem.load_i64(d, 16)
    var i: i64 = 0
    while i < len {
        let src_idx = (head + i) & old_mask
        __mem.store_i64(nd, i * 8, __mem.load_i64(old_data, src_idx * 8))
        i += 1
    }
    if old_data != 0 { grace_free(old_data) }
    __mem.store_i64(d, 0, nd)
    __mem.store_i64(d, 8, 0)
    __mem.store_i64(d, 24, new_cap - 1)
}

pub fn grace_deque_push_back(d: i64, x: i64) {
    if __mem.load_i64(d, 16) > __mem.load_i64(d, 24) {
        rt_deque_grow(d)
    }
    let data = __mem.load_i64(d, 0)
    let head = __mem.load_i64(d, 8)
    let len = __mem.load_i64(d, 16)
    let mask = __mem.load_i64(d, 24)
    __mem.store_i64(data, ((head + len) & mask) * 8, x)
    __mem.store_i64(d, 16, len + 1)
}

pub fn grace_deque_push_front(d: i64, x: i64) {
    if __mem.load_i64(d, 16) > __mem.load_i64(d, 24) {
        rt_deque_grow(d)
    }
    let data = __mem.load_i64(d, 0)
    let mask = __mem.load_i64(d, 24)
    let nhead = (__mem.load_i64(d, 8) - 1) & mask
    __mem.store_i64(d, 8, nhead)
    __mem.store_i64(data, nhead * 8, x)
    __mem.store_i64(d, 16, __mem.load_i64(d, 16) + 1)
}

pub fn grace_deque_pop_back(d: i64) -> i64 {
    if d == 0 { return 0 }
    let len = __mem.load_i64(d, 16)
    if len <= 0 { return 0 }
    let nlen = len - 1
    __mem.store_i64(d, 16, nlen)
    let head = __mem.load_i64(d, 8)
    let mask = __mem.load_i64(d, 24)
    __mem.load_i64(__mem.load_i64(d, 0), ((head + nlen) & mask) * 8)
}

pub fn grace_deque_pop_front(d: i64) -> i64 {
    if d == 0 { return 0 }
    let len = __mem.load_i64(d, 16)
    if len <= 0 { return 0 }
    let head = __mem.load_i64(d, 8)
    let mask = __mem.load_i64(d, 24)
    let v = __mem.load_i64(__mem.load_i64(d, 0), head * 8)
    __mem.store_i64(d, 8, (head + 1) & mask)
    __mem.store_i64(d, 16, len - 1)
    v
}

pub fn grace_deque_peek_front(d: i64) -> i64 {
    if d == 0 || __mem.load_i64(d, 16) <= 0 { return 0 }
    __mem.load_i64(__mem.load_i64(d, 0), __mem.load_i64(d, 8) * 8)
}

pub fn grace_deque_peek_back(d: i64) -> i64 {
    if d == 0 { return 0 }
    let len = __mem.load_i64(d, 16)
    if len <= 0 { return 0 }
    let head = __mem.load_i64(d, 8)
    let mask = __mem.load_i64(d, 24)
    __mem.load_i64(__mem.load_i64(d, 0), ((head + len - 1) & mask) * 8)
}

pub fn grace_deque_len(d: i64) -> i64 {
    if d == 0 { return 0 }
    __mem.load_i64(d, 16)
}

pub fn grace_deque_clear(d: i64) {
    if d != 0 {
        __mem.store_i64(d, 8, 0)
        __mem.store_i64(d, 16, 0)
    }
}

pub fn grace_deque_clone(d: i64) -> i64 {
    if d == 0 { return grace_deque_new() }
    let out = rt_clone_mem(d, GRACE_DEQUE_SZ)
    __mem.store_i64(out, 0, rt_clone_mem(__mem.load_i64(d, 0), (__mem.load_i64(d, 24) + 1) * 8))
    out
}

pub fn grace_deque_free(d: i64) {
    if d == 0 { return }
    grace_free(__mem.load_i64(d, 0))
    grace_free(d)
}

// ===========================================================================
// 7. Cache-Aware In-Place Sequence Heap (`GraceHeap`: 64B header)
//    - Small heaps (<= 1024 elems): zero-overhead 4-ary bottom-up Floyd heap.
//    - Large heaps: Sanders Sequence Heap with in-place adaptive MSB radix
//      descending runs (32K elems = 256 KB, 0 extra heap bytes) + L1-resident
//      loser tree (sequential hardware-prefetched streaming, zero random L3 misses!)
//    Layout: [0]=data, [8]=total_len, [16]=cap, [24]=runs_end,
//            [32]=h_len, [40]=h_heapified, [48]=meta, [56]=reserved
//    RunsMeta (2688B, lazy): [0]=n_runs, [8]=lt_ready, [16]=lt_k, [24]=lt_win,
//            [32]=lt_wval, [40]=has_i64_min, [48]=out_pos, [56]=out_end,
//            [64..576]=run_pos[64], [576..1088]=run_end[64],
//            [1088..1600]=lt_tree[64], [1600..2120]=lt_vals[65] (slot 64 = dummy RT_I64_MIN),
//            [2176..2688]=out_buf[64] (512B L1 burst-pop buffer!)
// ===========================================================================

const GRACE_HEAP_SZ: i64    = 64
const HEAP_RUN_CHUNK: i64   = 32768
const HEAP_MAX_RUNS: i64    = 64
const HEAP_META_SZ: i64     = 19072
const HEAP_POS_OFF: i64     = 64
const HEAP_END_OFF: i64     = 576
const HEAP_TREE_OFF: i64    = 1088
const HEAP_VALS_OFF: i64    = 1600
const HEAP_OUT_OFF: i64     = 2176
const HEAP_HIST0_OFF: i64   = 2688   // 2048 * 4 = 8192B (11-bit low pass histogram)
const HEAP_HIST1_OFF: i64   = 10880  // 2048 * 4 = 8192B (11-bit high pass histogram)
const HEAP_DUMMY_SLOT: i64  = 64
const HEAP_SIGN_BIT: i64    = -9223372036854775808

@hot
fn rt_heap_isort_desc(d: i64, lo: i64, hi: i64) {
    var i = lo + 1
    while i < hi {
        let v = __mem.load_i64(d, i * 8)
        var j = i - 1
        while j >= lo {
            let w = __mem.load_i64(d, j * 8)
            if w >= v { break }
            __mem.store_i64(d, (j + 1) * 8, w)
            j -= 1
        }
        __mem.store_i64(d, (j + 1) * 8, v)
        i += 1
    }
}

/// Fast L1-resident median-of-3 Hoare descending quicksort for small buckets (`<= 512`).
@hot
fn rt_heap_qsort_desc(d: i64, lo0: i64, hi0: i64) {
    var lo = lo0
    var hi = hi0
    while hi - lo > 24 {
        let mid = lo + ((hi - lo) >> 1)
        let a = __mem.load_i64(d, lo * 8)
        let b = __mem.load_i64(d, mid * 8)
        let c = __mem.load_i64(d, (hi - 1) * 8)
        var piv = b
        if (a >= b && a <= c) || (a <= b && a >= c) { piv = a }
        else if (c >= a && c <= b) || (c <= a && c >= b) { piv = c }
        var i = lo - 1
        var j = hi
        while true {
            i += 1
            while __mem.load_i64(d, i * 8) > piv { i += 1 }
            j -= 1
            while __mem.load_i64(d, j * 8) < piv { j -= 1 }
            if i >= j { break }
            let vi = __mem.load_i64(d, i * 8)
            let vj = __mem.load_i64(d, j * 8)
            __mem.store_i64(d, i * 8, vj)
            __mem.store_i64(d, j * 8, vi)
        }
        let split = j + 1
        if split - lo < hi - split {
            rt_heap_qsort_desc(d, lo, split)
            lo = split
        } else {
            rt_heap_qsort_desc(d, split, hi)
            hi = split
        }
    }
    if hi - lo > 1 { rt_heap_isort_desc(d, lo, hi) }
}

/// In-place adaptive 8-bit MSB American-Flag descending sort over `d[lo..hi)`.
/// Uses zero heap memory (stack-only 4KB counts), skips constant high bytes,
/// delegates `<= 512`-elem L1 buckets to median-of-3 quicksort, and handles all `i64`.
@hot
fn rt_heap_msb_sort_desc(d: i64, lo: i64, hi: i64, max_shift: i64) {
    let n = hi - lo
    if n <= 512 {
        rt_heap_qsort_desc(d, lo, hi)
        return
    }
    // Find highest differing bit in unsigned-mapped keys so constant bytes are skipped
    let k0 = __mem.load_i64(d, lo * 8) ^ HEAP_SIGN_BIT
    var diff: i64 = 0
    var p = lo + 1
    while p + 4 <= hi {
        diff = diff |
            ((__mem.load_i64(d, p * 8) ^ HEAP_SIGN_BIT) ^ k0) |
            ((__mem.load_i64(d, (p + 1) * 8) ^ HEAP_SIGN_BIT) ^ k0) |
            ((__mem.load_i64(d, (p + 2) * 8) ^ HEAP_SIGN_BIT) ^ k0) |
            ((__mem.load_i64(d, (p + 3) * 8) ^ HEAP_SIGN_BIT) ^ k0)
        p += 4
    }
    while p < hi {
        diff = diff | ((__mem.load_i64(d, p * 8) ^ HEAP_SIGN_BIT) ^ k0)
        p += 1
    }
    if diff == 0 { return }
    let top_bit = 63 - __cpu.clz(diff)
    var shift = top_bit & (~7)
    if shift > max_shift { shift = max_shift }

    // 256-bucket histogram on stack (descending: bucket = 255 - byte)
    let cnts = __mem.stack_alloc(2048)
    let ends = __mem.stack_alloc(2048)
    __mem.memset(cnts, 0, 2048)
    p = lo
    while p < hi {
        let b = 255 - (((__mem.load_i64(d, p * 8) ^ HEAP_SIGN_BIT) >> shift) & 255)
        let bo = b * 8
        __mem.store_i64(cnts, bo, __mem.load_i64(cnts, bo) + 1)
        p += 1
    }

    // Prefix sums: `cnts[b]` becomes current write cursor, `ends[b]` becomes bucket end
    var acc = lo
    var b: i64 = 0
    while b < 256 {
        let bo = b * 8
        let c = __mem.load_i64(cnts, bo)
        __mem.store_i64(cnts, bo, acc)
        acc += c
        __mem.store_i64(ends, bo, acc)
        b += 1
    }

    // In-place cycle permutation (American Flag Sort)
    b = 0
    while b < 256 {
        let bo = b * 8
        var cur = __mem.load_i64(cnts, bo)
        let bend = __mem.load_i64(ends, bo)
        while cur < bend {
            var val = __mem.load_i64(d, cur * 8)
            var dst_b = 255 - (((val ^ HEAP_SIGN_BIT) >> shift) & 255)
            if dst_b == b {
                cur += 1
            } else {
                while dst_b != b {
                    let dbo = dst_b * 8
                    let dst_idx = __mem.load_i64(cnts, dbo)
                    __mem.store_i64(cnts, dbo, dst_idx + 1)
                    let tmp = __mem.load_i64(d, dst_idx * 8)
                    __mem.store_i64(d, dst_idx * 8, val)
                    val = tmp
                    dst_b = 255 - (((val ^ HEAP_SIGN_BIT) >> shift) & 255)
                }
                __mem.store_i64(d, cur * 8, val)
                cur += 1
            }
        }
        __mem.store_i64(cnts, bo, bend)
        b += 1
    }

    if shift == 0 { return }
    let next_shift = shift - 8
    var start = lo
    b = 0
    while b < 256 {
        let bend = __mem.load_i64(ends, b * 8)
        let bsz = bend - start
        if bsz > 512 {
            rt_heap_msb_sort_desc(d, start, bend, next_shift)
        } else if bsz > 24 {
            rt_heap_qsort_desc(d, start, bend)
        } else if bsz > 1 {
            rt_heap_isort_desc(d, start, bend)
        }
        start = bend
        b += 1
    }
}

@inline
fn rt_heap_ensure_meta(h: i64) -> i64 {
    var m = __mem.load_i64(h, 48)
    if m == 0 {
        m = grace_calloc(1, HEAP_META_SZ)
        __mem.store_i64(h, 48, m)
    }
    m
}

@hot
fn rt_heap_4ary_sift_down(base: i64, n: i64, start_i: i64) {
    let x = __mem.load_i64(base, start_i * 8)
    var i = start_i
    let limit = (n - 1) >> 2
    while i < limit {
        let c0 = (i << 2) + 1
        let cp = base + c0 * 8
        let v0 = __mem.load_i64(cp, 0)
        let v1 = __mem.load_i64(cp, 8)
        let v2 = __mem.load_i64(cp, 16)
        let v3 = __mem.load_i64(cp, 24)
        let c01 = v1 > v0
        let b01 = if c01 { c0 + 1 } else { c0 }
        let m01 = if c01 { v1 } else { v0 }
        let c23 = v3 > v2
        let b23 = if c23 { c0 + 3 } else { c0 + 2 }
        let m23 = if c23 { v3 } else { v2 }
        let cbest = m23 > m01
        let best = if cbest { b23 } else { b01 }
        let mv = if cbest { m23 } else { m01 }
        __mem.store_i64(base, i * 8, mv)
        i = best
    }
    let c0 = (i << 2) + 1
    if c0 < n {
        var best = c0
        var best_v = __mem.load_i64(base, c0 * 8)
        var c = c0 + 1
        while c < n {
            let vc = __mem.load_i64(base, c * 8)
            if vc > best_v { best_v = vc; best = c }
            c += 1
        }
        __mem.store_i64(base, i * 8, best_v)
        i = best
    }
    while i > start_i {
        let p = (i - 1) >> 2
        let pv = __mem.load_i64(base, p * 8)
        if pv >= x { break }
        __mem.store_i64(base, i * 8, pv)
        i = p
    }
    __mem.store_i64(base, i * 8, x)
}

@hot
fn rt_heap_ensure_h_heapified(h: i64) {
    if __mem.load_i64(h, 40) != 0 { return }
    let hl = __mem.load_i64(h, 32)
    if hl > 1 {
        let base = __mem.load_i64(h, 0) + __mem.load_i64(h, 24) * 8
        var i = (hl - 2) >> 2
        while i >= 0 {
            rt_heap_4ary_sift_down(base, hl, i)
            i -= 1
        }
    }
    __mem.store_i64(h, 40, 1)
}

@hot
fn rt_heap_4ary_pop_h(h: i64) -> i64 {
    let base = __mem.load_i64(h, 0) + __mem.load_i64(h, 24) * 8
    let hl = __mem.load_i64(h, 32)
    let top = __mem.load_i64(base, 0)
    let n = hl - 1
    __mem.store_i64(h, 32, n)
    if n == 0 { return top }
    let x = __mem.load_i64(base, n * 8)
    var i: i64 = 0
    let limit = (n - 1) >> 2
    while i < limit {
        let c0 = (i << 2) + 1
        let cp = base + c0 * 8
        let v0 = __mem.load_i64(cp, 0)
        let v1 = __mem.load_i64(cp, 8)
        let v2 = __mem.load_i64(cp, 16)
        let v3 = __mem.load_i64(cp, 24)
        let c01 = v1 > v0
        let b01 = if c01 { c0 + 1 } else { c0 }
        let m01 = if c01 { v1 } else { v0 }
        let c23 = v3 > v2
        let b23 = if c23 { c0 + 3 } else { c0 + 2 }
        let m23 = if c23 { v3 } else { v2 }
        let cbest = m23 > m01
        let best = if cbest { b23 } else { b01 }
        let mv = if cbest { m23 } else { m01 }
        __mem.store_i64(base, i * 8, mv)
        i = best
    }
    let c0 = (i << 2) + 1
    if c0 < n {
        var best = c0
        var best_v = __mem.load_i64(base, c0 * 8)
        var c = c0 + 1
        while c < n {
            let vc = __mem.load_i64(base, c * 8)
            if vc > best_v { best_v = vc; best = c }
            c += 1
        }
        __mem.store_i64(base, i * 8, best_v)
        i = best
    }
    while i > 0 {
        let p = (i - 1) >> 2
        let pv = __mem.load_i64(base, p * 8)
        if pv >= x { break }
        __mem.store_i64(base, i * 8, pv)
        i = p
    }
    __mem.store_i64(base, i * 8, x)
    top
}

@hot
fn rt_heap_lt_rebuild(h: i64, m: i64) {
    let nr = __mem.load_i64(m, 0)
    __mem.store_i64(m, HEAP_VALS_OFF + HEAP_DUMMY_SLOT * 8, RT_I64_MIN)
    if nr <= 0 {
        __mem.store_i64(m, 8, 1)
        __mem.store_i64(m, 16, 0)
        __mem.store_i64(m, 24, -1)
        __mem.store_i64(m, 32, RT_I64_MIN)
        return
    }
    let d = __mem.load_i64(h, 0)
    var k: i64 = 1
    while k < nr { k = k << 1 }
    __mem.store_i64(m, 16, k)
    // Load active run heads; dummy slots [nr..k) map to HEAP_DUMMY_SLOT (value RT_I64_MIN)
    var r: i64 = 0
    while r < nr {
        let pos = __mem.load_i64(m, HEAP_POS_OFF + r * 8)
        __mem.store_i64(m, HEAP_VALS_OFF + r * 8, __mem.load_i64(d, pos * 8))
        r += 1
    }
    if nr == 1 {
        __mem.store_i64(m, 24, 0)
        __mem.store_i64(m, 32, __mem.load_i64(m, HEAP_VALS_OFF))
        __mem.store_i64(m, 8, 1)
        return
    }
    // Build bottom-up tournament storing losers in `lt_tree[1..k-1]`
    let wins = __mem.stack_alloc(512)
    var i: i64 = 0
    while i < k {
        __mem.store_i64(wins, i * 8, if i < nr { i } else { HEAP_DUMMY_SLOT })
        i += 1
    }
    var level_sz = k >> 1
    var base_node = level_sz
    while level_sz > 0 {
        i = 0
        while i < level_sz {
            let a = __mem.load_i64(wins, (i * 2) * 8)
            let b = __mem.load_i64(wins, (i * 2 + 1) * 8)
            var w = a
            var l = b
            if a == HEAP_DUMMY_SLOT {
                w = b; l = a
            } else if b != HEAP_DUMMY_SLOT {
                let va = __mem.load_i64(m, HEAP_VALS_OFF + a * 8)
                let vb = __mem.load_i64(m, HEAP_VALS_OFF + b * 8)
                if vb > va { w = b; l = a }
            }
            __mem.store_i64(m, HEAP_TREE_OFF + (base_node + i) * 8, l)
            __mem.store_i64(wins, i * 8, w)
            i += 1
        }
        level_sz = level_sz >> 1
        base_node = level_sz
    }
    let w0 = __mem.load_i64(wins, 0)
    __mem.store_i64(m, 24, w0)
    __mem.store_i64(m, 32, if w0 != HEAP_DUMMY_SLOT { __mem.load_i64(m, HEAP_VALS_OFF + w0 * 8) } else { RT_I64_MIN })
    __mem.store_i64(m, 8, 1)
}

@cold
fn rt_heap_drain_out_to_h(h: i64, m: i64) {
    let op = __mem.load_i64(m, 48)
    let oe = __mem.load_i64(m, 56)
    let k = oe - op
    if k <= 0 { return }
    let rend = __mem.load_i64(h, 24)
    let hl = __mem.load_i64(h, 32)
    let cap = __mem.load_i64(h, 16)
    if rend + hl + k > cap {
        var ncap = if cap == 0 { 64 } else { cap * 2 }
        while ncap < rend + hl + k { ncap = ncap * 2 }
        let nd = grace_realloc(__mem.load_i64(h, 0), rt_size_mul(ncap, 8))
        __mem.store_i64(h, 0, nd)
        __mem.store_i64(h, 16, ncap)
    }
    let d = __mem.load_i64(h, 0)
    __mem.memcpy(d + (rend + hl) * 8, m + HEAP_OUT_OFF + op * 8, k * 8)
    __mem.store_i64(h, 32, hl + k)
    __mem.store_i64(h, 40, 0)
    __mem.store_i64(m, 48, 0)
    __mem.store_i64(m, 56, 0)
}

@cold
fn rt_heap_compact_runs(h: i64, m: i64) {
    rt_heap_drain_out_to_h(h, m)
    let d = __mem.load_i64(h, 0)
    let nr = __mem.load_i64(m, 0)
    let old_rend = __mem.load_i64(h, 24)
    let hl = __mem.load_i64(h, 32)
    // Compact live runs to front of `data` (preserving relative order; runs are non-overlapping & ordered by pos?
    // Runs can be swapped on removal, so sort run descriptors by `pos` first via insertion sort!)
    var i: i64 = 1
    while i < nr {
        let kp = __mem.load_i64(m, HEAP_POS_OFF + i * 8)
        let ke = __mem.load_i64(m, HEAP_END_OFF + i * 8)
        var j = i - 1
        while j >= 0 && __mem.load_i64(m, HEAP_POS_OFF + j * 8) > kp {
            __mem.store_i64(m, HEAP_POS_OFF + (j + 1) * 8, __mem.load_i64(m, HEAP_POS_OFF + j * 8))
            __mem.store_i64(m, HEAP_END_OFF + (j + 1) * 8, __mem.load_i64(m, HEAP_END_OFF + j * 8))
            j -= 1
        }
        __mem.store_i64(m, HEAP_POS_OFF + (j + 1) * 8, kp)
        __mem.store_i64(m, HEAP_END_OFF + (j + 1) * 8, ke)
        i += 1
    }
    var dst: i64 = 0
    i = 0
    while i < nr {
        let p = __mem.load_i64(m, HEAP_POS_OFF + i * 8)
        let e = __mem.load_i64(m, HEAP_END_OFF + i * 8)
        let ln = e - p
        if dst != p && ln > 0 {
            __mem.memmove(d + dst * 8, d + p * 8, ln * 8)
        }
        __mem.store_i64(m, HEAP_POS_OFF + i * 8, dst)
        __mem.store_i64(m, HEAP_END_OFF + i * 8, dst + ln)
        dst += ln
        i += 1
    }
    if hl > 0 && dst != old_rend {
        __mem.memmove(d + dst * 8, d + old_rend * 8, hl * 8)
    }
    __mem.store_i64(h, 24, dst)
    __mem.store_i64(m, 8, 0)
}

@cold
fn rt_heap_merge_all_runs(h: i64, m: i64) {
    // Compact all live runs + H into a single sorted descending run at `data[0..live]`
    rt_heap_compact_runs(h, m)
    let d = __mem.load_i64(h, 0)
    let total = __mem.load_i64(h, 24) + __mem.load_i64(h, 32)
    if total > 1 {
        rt_heap_msb_sort_desc(d, 0, total, 56)
    }
    if total > 0 {
        __mem.store_i64(m, 0, 1)
        __mem.store_i64(m, HEAP_POS_OFF, 0)
        __mem.store_i64(m, HEAP_END_OFF, total)
        __mem.store_i64(h, 24, total)
    } else {
        __mem.store_i64(m, 0, 0)
        __mem.store_i64(h, 24, 0)
    }
    __mem.store_i64(h, 32, 0)
    __mem.store_i64(h, 40, 0)
    __mem.store_i64(m, 8, 0)
}

/// Ultra-fast 2-pass fused-histogram 11+11-bit LSD descending radix sort using
/// `tmp` (borrowed from free tail of `data` = ZERO extra RSS!).
/// Sorts by top 22 differing bits (`2^22 = 4.19M` buckets for 32K items -> 0.008 avg
/// bucket size!), then repairs any lower-bit ties via O(N) insertion / qsort fallback.
@hot
fn rt_heap_lsd22_sort_desc(d: i64, lo: i64, hi: i64, tmp: i64, m: i64) {
    let n = hi - lo
    if n <= 512 {
        rt_heap_qsort_desc(d, lo, hi)
        return
    }
    let src = d + lo * 8
    let k0 = __mem.load_i64(src, 0) ^ HEAP_SIGN_BIT
    var diff: i64 = 0
    var i: i64 = 1
    while i + 4 <= n {
        diff = diff |
            ((__mem.load_i64(src, i * 8) ^ HEAP_SIGN_BIT) ^ k0) |
            ((__mem.load_i64(src, (i + 1) * 8) ^ HEAP_SIGN_BIT) ^ k0) |
            ((__mem.load_i64(src, (i + 2) * 8) ^ HEAP_SIGN_BIT) ^ k0) |
            ((__mem.load_i64(src, (i + 3) * 8) ^ HEAP_SIGN_BIT) ^ k0)
        i += 4
    }
    while i < n {
        diff = diff | ((__mem.load_i64(src, i * 8) ^ HEAP_SIGN_BIT) ^ k0)
        i += 1
    }
    if diff == 0 { return }
    let top_bit = 63 - __cpu.clz(diff)
    let sh1 = if top_bit >= 10 { top_bit - 10 } else { 0 }
    let sh0 = if sh1 >= 11 { sh1 - 11 } else { 0 }

    let h0 = m + HEAP_HIST0_OFF
    let h1 = m + HEAP_HIST1_OFF
    __mem.memset(h0, 0, 16384)

    // Single fused histogram pass for both 11-bit digits (descending: 2047 - digit)
    i = 0
    while i < n {
        let u = __mem.load_i64(src, i * 8) ^ HEAP_SIGN_BIT
        let b0 = 2047 - ((u >> sh0) & 2047)
        let b1 = 2047 - ((u >> sh1) & 2047)
        __mem.store_u32(h0, b0 * 4, __mem.load_u32(h0, b0 * 4) + 1)
        __mem.store_u32(h1, b1 * 4, __mem.load_u32(h1, b1 * 4) + 1)
        i += 1
    }

    // Exclusive prefix sums
    var s0: i64 = 0
    var s1: i64 = 0
    var b: i64 = 0
    while b < 2048 {
        let bo = b * 4
        let c0 = __mem.load_u32(h0, bo)
        __mem.store_u32(h0, bo, s0)
        s0 += c0
        let c1 = __mem.load_u32(h1, bo)
        __mem.store_u32(h1, bo, s1)
        s1 += c1
        b += 1
    }

    // Pass 1: src -> tmp (low 11 bits)
    i = 0
    while i < n {
        let v = __mem.load_i64(src, i * 8)
        let bo = (2047 - (((v ^ HEAP_SIGN_BIT) >> sh0) & 2047)) * 4
        let dst_i = __mem.load_u32(h0, bo)
        __mem.store_u32(h0, bo, dst_i + 1)
        __mem.store_i64(tmp, dst_i * 8, v)
        i += 1
    }

    // Pass 2: tmp -> src (high 11 bits)
    i = 0
    while i < n {
        let v = __mem.load_i64(tmp, i * 8)
        let bo = (2047 - (((v ^ HEAP_SIGN_BIT) >> sh1) & 2047)) * 4
        let dst_i = __mem.load_u32(h1, bo)
        __mem.store_u32(h1, bo, dst_i + 1)
        __mem.store_i64(src, dst_i * 8, v)
        i += 1
    }

    // If low bits below `sh0` remain, resolve any same-22-bit-prefix collisions
    if sh0 > 0 {
        let mask22 = (~((1 << sh0) - 1))
        var run_st: i64 = 0
        var prev_hi = (__mem.load_i64(src, 0) ^ HEAP_SIGN_BIT) & mask22
        i = 1
        while i < n {
            let cur_hi = (__mem.load_i64(src, i * 8) ^ HEAP_SIGN_BIT) & mask22
            if cur_hi != prev_hi {
                let rlen = i - run_st
                if rlen > 1 {
                    if rlen <= 24 { rt_heap_isort_desc(d, lo + run_st, lo + i) }
                    else { rt_heap_qsort_desc(d, lo + run_st, lo + i) }
                }
                run_st = i
                prev_hi = cur_hi
            }
            i += 1
        }
        let rlen = n - run_st
        if rlen > 1 {
            if rlen <= 24 { rt_heap_isort_desc(d, lo + run_st, lo + n) }
            else { rt_heap_qsort_desc(d, lo + run_st, lo + n) }
        }
    }
}

@cold
fn rt_heap_flush_h_to_run(h: i64) {
    let m = rt_heap_ensure_meta(h)
    rt_heap_drain_out_to_h(h, m)
    let hl = __mem.load_i64(h, 32)
    if hl <= 0 { return }
    var nr = __mem.load_i64(m, 0)
    if nr >= HEAP_MAX_RUNS {
        rt_heap_merge_all_runs(h, m)
        return
    }
    let d = __mem.load_i64(h, 0)
    let rend = __mem.load_i64(h, 24)
    let cap = __mem.load_i64(h, 16)
    // Borrow unused tail of `data` as zero-RSS LSD scratch whenever available!
    if rend + hl + hl <= cap {
        rt_heap_lsd22_sort_desc(d, rend, rend + hl, d + (rend + hl) * 8, m)
    } else {
        rt_heap_msb_sort_desc(d, rend, rend + hl, 56)
    }
    __mem.store_i64(m, HEAP_POS_OFF + nr * 8, rend)
    __mem.store_i64(m, HEAP_END_OFF + nr * 8, rend + hl)
    __mem.store_i64(m, 0, nr + 1)
    __mem.store_i64(m, 8, 0)
    __mem.store_i64(h, 24, rend + hl)
    __mem.store_i64(h, 32, 0)
    __mem.store_i64(h, 40, 0)
}

@cold
fn rt_heap_grow_or_compact(h: i64) {
    let cap = __mem.load_i64(h, 16)
    let rend = __mem.load_i64(h, 24)
    let hl = __mem.load_i64(h, 32)
    let tlen = __mem.load_i64(h, 8)
    let m = __mem.load_i64(h, 48)
    // Reclaim dead prefix if >= 50% of runs_end was already popped
    if m != 0 && rend > 0 && (rend + hl - tlen) * 2 >= cap {
        rt_heap_compact_runs(h, m)
        if __mem.load_i64(h, 24) + __mem.load_i64(h, 32) < cap {
            return
        }
    }
    let ncap = if cap == 0 { 16 } else { cap * 2 }
    let nd = grace_realloc(__mem.load_i64(h, 0), rt_size_mul(ncap, 8))
    __mem.store_i64(h, 0, nd)
    __mem.store_i64(h, 16, ncap)
}

@cold
fn rt_heap_remove_empty_run(h: i64, m: i64, win: i64) {
    let nr = __mem.load_i64(m, 0) - 1
    if win < nr {
        __mem.store_i64(m, HEAP_POS_OFF + win * 8, __mem.load_i64(m, HEAP_POS_OFF + nr * 8))
        __mem.store_i64(m, HEAP_END_OFF + win * 8, __mem.load_i64(m, HEAP_END_OFF + nr * 8))
    }
    __mem.store_i64(m, 0, nr)
    if nr == 0 {
        let hl = __mem.load_i64(h, 32)
        let old_rend = __mem.load_i64(h, 24)
        if hl > 0 && old_rend > 0 {
            let d = __mem.load_i64(h, 0)
            __mem.memmove(d, d + old_rend * 8, hl * 8)
        }
        __mem.store_i64(h, 24, 0)
    }
    rt_heap_lt_rebuild(h, m)
}

/// Refills up to 64 elements into the L1 `out_buf` via branchless loser-tree streaming!
/// Zero per-element call overhead, zero branch mispredictions, 100% L1 + sequential DRAM!
@hot
fn rt_heap_lt_refill(h: i64, m: i64) {
    if __mem.load_i64(m, 8) == 0 { rt_heap_lt_rebuild(h, m) }
    var nr = __mem.load_i64(m, 0)
    if nr <= 0 {
        __mem.store_i64(m, 48, 0)
        __mem.store_i64(m, 56, 0)
        return
    }
    let d = __mem.load_i64(h, 0)
    let out_base = m + HEAP_OUT_OFF
    let pos_base = m + HEAP_POS_OFF
    let end_base = m + HEAP_END_OFF
    let tree_base = m + HEAP_TREE_OFF
    let vals_base = m + HEAP_VALS_OFF
    var out_cnt: i64 = 0

    // Single-run ultra-fast path: direct 64-element memcpy!
    if nr == 1 {
        let p = __mem.load_i64(pos_base, 0)
        let e = __mem.load_i64(end_base, 0)
        var cnt = e - p
        if cnt > 64 { cnt = 64 }
        __mem.memcpy(out_base, d + p * 8, cnt * 8)
        let np = p + cnt
        __mem.store_i64(pos_base, 0, np)
        if np >= e {
            rt_heap_remove_empty_run(h, m, 0)
        } else {
            let nv = __mem.load_i64(d, np * 8)
            __mem.store_i64(vals_base, 0, nv)
            __mem.store_i64(m, 32, nv)
        }
        __mem.store_i64(m, 48, 0)
        __mem.store_i64(m, 56, cnt)
        return
    }

    var win = __mem.load_i64(m, 24)
    var wval = __mem.load_i64(m, 32)
    let k = __mem.load_i64(m, 16)
    let safe_min = __mem.load_i64(m, 40) != 0
    while out_cnt < 64 {
        __mem.store_i64(out_base, out_cnt * 8, wval)
        out_cnt += 1
        let npos = __mem.load_i64(pos_base, win * 8) + 1
        __mem.store_i64(pos_base, win * 8, npos)
        if npos >= __mem.load_i64(end_base, win * 8) {
            rt_heap_remove_empty_run(h, m, win)
            __mem.store_i64(m, 48, 0)
            __mem.store_i64(m, 56, out_cnt)
            return
        }
        wval = __mem.load_i64(d, npos * 8)
        __mem.store_i64(vals_base, win * 8, wval)
        var node = (win + k) >> 1
        if !safe_min {
            while node > 0 {
                let loser = __mem.load_i64(tree_base, node * 8)
                let lval = __mem.load_i64(vals_base, loser * 8)
                let sw = lval > wval
                let nt = if sw { win } else { loser }
                let nw = if sw { loser } else { win }
                let nv = if sw { lval } else { wval }
                __mem.store_i64(tree_base, node * 8, nt)
                win = nw
                wval = nv
                node = node >> 1
            }
        } else {
            while node > 0 {
                let loser = __mem.load_i64(tree_base, node * 8)
                if loser != HEAP_DUMMY_SLOT {
                    let lval = __mem.load_i64(vals_base, loser * 8)
                    let sw = lval > wval
                    let nt = if sw { win } else { loser }
                    let nw = if sw { loser } else { win }
                    let nv = if sw { lval } else { wval }
                    __mem.store_i64(tree_base, node * 8, nt)
                    win = nw
                    wval = nv
                }
                node = node >> 1
            }
        }
    }
    __mem.store_i64(m, 24, win)
    __mem.store_i64(m, 32, wval)
    __mem.store_i64(m, 48, 0)
    __mem.store_i64(m, 56, out_cnt)
}

pub fn grace_heap_with_capacity(cap: i64) -> i64 {
    let h = grace_calloc(1, GRACE_HEAP_SZ)
    if cap > 0 {
        let data = grace_alloc(rt_size_mul(cap, 8))
        __mem.store_i64(h, 0, data)
        __mem.store_i64(h, 16, cap)
    }
    h
}

pub fn grace_heap_new() -> i64 {
    grace_heap_with_capacity(0)
}

@hot
pub fn grace_heap_push(h: i64, x: i64) {
    let rend = __mem.load_i64(h, 24)
    var hl = __mem.load_i64(h, 32)
    let cap = __mem.load_i64(h, 16)
    if rend + hl >= cap {
        rt_heap_grow_or_compact(h)
    }
    if x == RT_I64_MIN {
        let mm = rt_heap_ensure_meta(h)
        __mem.store_i64(mm, 40, 1)
    }
    let cur_rend = __mem.load_i64(h, 24)
    let d = __mem.load_i64(h, 0)
    __mem.store_i64(h, 8, __mem.load_i64(h, 8) + 1)
    if __mem.load_i64(h, 40) == 0 {
        // O(1) append to unsorted H buffer (flushes to sorted run at 32K!)
        __mem.store_i64(d, (cur_rend + hl) * 8, x)
        hl += 1
        __mem.store_i64(h, 32, hl)
        if hl >= HEAP_RUN_CHUNK {
            rt_heap_flush_h_to_run(h)
        }
        return
    }
    // H is an active L1 4-ary heap (interleaved push/pop): sift-up in L1!
    let base = d + cur_rend * 8
    var i = hl
    __mem.store_i64(h, 32, hl + 1)
    while i > 0 {
        let p = (i - 1) >> 2
        let pv = __mem.load_i64(base, p * 8)
        if pv >= x { break }
        __mem.store_i64(base, i * 8, pv)
        i = p
    }
    __mem.store_i64(base, i * 8, x)
    if hl + 1 >= HEAP_RUN_CHUNK {
        rt_heap_flush_h_to_run(h)
    }
}

@hot
pub fn grace_heap_pop(h: i64) -> i64 {
    if h == 0 { return 0 }
    let tlen = __mem.load_i64(h, 8)
    if tlen <= 0 { return 0 }
    __mem.store_i64(h, 8, tlen - 1)

    let m = __mem.load_i64(h, 48)
    let hl = __mem.load_i64(h, 32)
    // Ultra-fast path 1: O(1) pop from L1 burst buffer `out_buf` (H empty!)
    if hl == 0 && m != 0 {
        let op = __mem.load_i64(m, 48)
        let oe = __mem.load_i64(m, 56)
        if op < oe {
            __mem.store_i64(m, 48, op + 1)
            return __mem.load_i64(m, HEAP_OUT_OFF + op * 8)
        }
        rt_heap_lt_refill(h, m)
        __mem.store_i64(m, 48, 1)
        return __mem.load_i64(m, HEAP_OUT_OFF)
    }
    // Fast path 2: small pure 4-ary heap (no runs and no buffered outputs)
    let nr = if m != 0 { __mem.load_i64(m, 0) } else { 0 }
    let has_out = m != 0 && __mem.load_i64(m, 48) < __mem.load_i64(m, 56)
    if nr == 0 && !has_out && hl <= 1024 {
        rt_heap_ensure_h_heapified(h)
        return rt_heap_4ary_pop_h(h)
    }
    // Flush large H (>= 256 elems) into a sorted run (ONLY if out_buf is empty so ordering stays exact!)
    if hl >= 256 && !has_out {
        rt_heap_flush_h_to_run(h)
        let m2 = __mem.load_i64(h, 48)
        rt_heap_lt_refill(h, m2)
        __mem.store_i64(m2, 48, 1)
        return __mem.load_i64(m2, HEAP_OUT_OFF)
    }
    // Interleaved mode: ensure out_buf has the max run element if any run exists
    var op = __mem.load_i64(m, 48)
    var oe = __mem.load_i64(m, 56)
    if op >= oe && nr > 0 {
        rt_heap_lt_refill(h, m)
        op = 0
        oe = __mem.load_i64(m, 56)
    }
    if op >= oe {
        rt_heap_ensure_h_heapified(h)
        return rt_heap_4ary_pop_h(h)
    }
    rt_heap_ensure_h_heapified(h)
    let h_top = __mem.load_i64(__mem.load_i64(h, 0), __mem.load_i64(h, 24) * 8)
    let r_top = __mem.load_i64(m, HEAP_OUT_OFF + op * 8)
    if h_top >= r_top {
        return rt_heap_4ary_pop_h(h)
    }
    __mem.store_i64(m, 48, op + 1)
    r_top
}

pub fn grace_heap_peek(h: i64) -> i64 {
    if h == 0 || __mem.load_i64(h, 8) <= 0 { return 0 }
    let m = __mem.load_i64(h, 48)
    let hl = __mem.load_i64(h, 32)
    let nr = if m != 0 { __mem.load_i64(m, 0) } else { 0 }
    let has_out = m != 0 && __mem.load_i64(m, 48) < __mem.load_i64(m, 56)
    if nr == 0 && !has_out {
        rt_heap_ensure_h_heapified(h)
        return __mem.load_i64(__mem.load_i64(h, 0), __mem.load_i64(h, 24) * 8)
    }
    var r_top = RT_I64_MIN
    if has_out {
        r_top = __mem.load_i64(m, HEAP_OUT_OFF + __mem.load_i64(m, 48) * 8)
    } else {
        if __mem.load_i64(m, 8) == 0 { rt_heap_lt_rebuild(h, m) }
        r_top = __mem.load_i64(m, 32)
    }
    if hl == 0 { return r_top }
    rt_heap_ensure_h_heapified(h)
    let h_top = __mem.load_i64(__mem.load_i64(h, 0), __mem.load_i64(h, 24) * 8)
    if h_top >= r_top { h_top } else { r_top }
}

pub fn grace_heap_len(h: i64) -> i64 {
    if h == 0 { return 0 }
    __mem.load_i64(h, 8)
}

pub fn grace_heap_clear(h: i64) {
    if h == 0 { return }
    __mem.store_i64(h, 8, 0)
    __mem.store_i64(h, 24, 0)
    __mem.store_i64(h, 32, 0)
    __mem.store_i64(h, 40, 0)
    let m = __mem.load_i64(h, 48)
    if m != 0 {
        __mem.store_i64(m, 0, 0)
        __mem.store_i64(m, 8, 0)
        __mem.store_i64(m, 40, 0)
        __mem.store_i64(m, 48, 0)
        __mem.store_i64(m, 56, 0)
    }
}

pub fn grace_heap_clone(h: i64) -> i64 {
    if h == 0 { return grace_heap_new() }
    let out = rt_clone_mem(h, GRACE_HEAP_SZ)
    __mem.store_i64(out, 0, rt_clone_mem(__mem.load_i64(h, 0), __mem.load_i64(h, 16) * 8))
    __mem.store_i64(out, 48, rt_clone_mem(__mem.load_i64(h, 48), HEAP_META_SZ))
    out
}

pub fn grace_heap_free(h: i64) {
    if h == 0 { return }
    let d = __mem.load_i64(h, 0)
    if d != 0 { grace_free(d) }
    let m = __mem.load_i64(h, 48)
    if m != 0 { grace_free(m) }
    grace_free(h)
}

// ===========================================================================
// 8. Math, Bits, Affine Recurrence Optimizer & Xoshiro256++ PRNG
// ===========================================================================

pub fn grace_math_popcnt(x: i64) -> i64 { __cpu.popcnt(x) }

pub fn grace_math_clz(x: i64) -> i64 {
    if x == 0 { return 64 }
    __cpu.clz(x)
}

pub fn grace_math_ctz(x: i64) -> i64 {
    if x == 0 { return 64 }
    __cpu.ctz(x)
}

pub fn grace_math_rotl(x: i64, k: i64) -> i64 {
    __cpu.rotl(x, k & 63)
}

pub fn grace_math_rotr(x: i64, k: i64) -> i64 {
    __cpu.rotr(x, k & 63)
}

pub fn grace_math_saturating_add(a: i64, b: i64) -> i64 {
    let sum = a + b
    if (a ^ b) >= 0 && (a ^ sum) < 0 {
        if a >= 0 { return RT_I64_MAX }
        return RT_I64_MIN
    }
    sum
}

pub fn grace_math_saturating_sub(a: i64, b: i64) -> i64 {
    let diff = a - b
    if (a ^ b) < 0 && (a ^ diff) < 0 {
        if a >= 0 { return RT_I64_MAX }
        return RT_I64_MIN
    }
    diff
}

pub fn grace_bits_zigzag_decode(z: i64) -> i64 {
    rt_u64_shr(z, 1) ^ (0 - (z & 1))
}

pub fn grace_bits_varint_len(v: i64) -> i64 {
    var u: i64 = v
    var n: i64 = 1
    while rt_u64_ge(u, 0x80) {
        u = rt_u64_shr(u, 7)
        n += 1
    }
    n
}

pub fn grace_bits_bswap64(x: i64) -> i64 { __cpu.bswap64(x) }
pub fn grace_bits_bswap32(x: i64) -> i64 { __cpu.bswap32(x) & 0xFFFFFFFF }

/// General O(log N) affine recurrence evaluator for `(s * a + c) & mask`.
pub fn grace_opt_affine_pow(n: i64, state: i64, a_s: i64, c_s: i64, mask_s: i64) -> i64 {
    if n <= 0 { return state }
    var cur_a: i64 = a_s & mask_s
    var cur_c: i64 = c_s & mask_s
    var res_a: i64 = 1
    var res_c: i64 = 0
    var rem: i64 = n
    while rem != 0 {
        if (rem & 1) != 0 {
            res_c = (res_c * cur_a + cur_c) & mask_s
            res_a = (res_a * cur_a) & mask_s
        }
        cur_c = (cur_c * cur_a + cur_c) & mask_s
        cur_a = (cur_a * cur_a) & mask_s
        rem = rt_u64_shr(rem, 1)
    }
    (state * res_a + res_c) & mask_s
}

pub fn grace_rand_splitmix64(x: i64) -> i64 {
    var z: i64 = x + 0x9E3779B97F4A7C15
    z = (z ^ rt_u64_shr(z, 30)) * 0xBF58476D1CE4E5B9
    z = (z ^ rt_u64_shr(z, 27)) * 0x94D049BB133111EB
    z ^ rt_u64_shr(z, 31)
}

// GraceRng: 32B `[0]=s0, [8]=s1, [16]=s2, [24]=s3` (Xoshiro256++)
const GRACE_RNG_SZ: i64 = 32

pub fn grace_rng_seeded(seed: i64) -> i64 {
    let r = grace_alloc(GRACE_RNG_SZ)
    var st: i64 = seed
    var i: i64 = 0
    while i < 4 {
        st += 0x9E3779B97F4A7C15
        var z: i64 = st
        z = (z ^ rt_u64_shr(z, 30)) * 0xBF58476D1CE4E5B9
        z = (z ^ rt_u64_shr(z, 27)) * 0x94D049BB133111EB
        __mem.store_i64(r, i * 8, z ^ rt_u64_shr(z, 31))
        i += 1
    }
    r
}

fn rt_rng_next_u64(r: i64) -> i64 {
    let s0 = __mem.load_i64(r, 0)
    let s1 = __mem.load_i64(r, 8)
    let s2 = __mem.load_i64(r, 16)
    let s3 = __mem.load_i64(r, 24)
    let res = __cpu.rotl(s0 + s3, 23) + s0
    let t = s1 << 17
    let n2 = s2 ^ s0
    let n3 = s3 ^ s1
    let n1 = s1 ^ n2
    let n0 = s0 ^ n3
    __mem.store_i64(r, 0, n0)
    __mem.store_i64(r, 8, n1)
    __mem.store_i64(r, 16, n2 ^ t)
    __mem.store_i64(r, 24, __cpu.rotl(n3, 45))
    res
}

pub fn grace_rng_next_i64(r: i64) -> i64 {
    rt_rng_next_u64(r)
}

pub fn grace_rng_range(r: i64, lo: i64, hi: i64) -> i64 {
    if r == 0 || hi <= lo { return lo }
    let span = hi - lo
    // Lemire's fast unbiased range reduction via hardware 128-bit high multiply
    var rnd: i64 = rt_rng_next_u64(r)
    var hi_part: i64 = __cpu.mul_u128_hi(rnd, span)
    var lo_part: i64 = rnd * span
    if rt_u64_lt(lo_part, span) {
        let thresh = rt_u64_rem(0 - span, span)
        while rt_u64_lt(lo_part, thresh) {
            rnd = rt_rng_next_u64(r)
            hi_part = __cpu.mul_u128_hi(rnd, span)
            lo_part = rnd * span
        }
    }
    lo + hi_part
}

pub fn grace_rng_fill_bytes(r: i64, b: i64) {
    if r == 0 || b == 0 { return }
    let len = __mem.load_i64(b, 8)
    if len <= 0 { return }
    let data = __mem.load_i64(b, 0)
    var i: i64 = 0
    while i + 8 <= len {
        __mem.store_i64(data, i, rt_rng_next_u64(r))
        i += 8
    }
    if i < len {
        var v: i64 = rt_rng_next_u64(r)
        while i < len {
            __mem.store_u8(data, i, v & 0xFF)
            v = rt_u64_shr(v, 8)
            i += 1
        }
    }
}

pub fn grace_rng_free(r: i64) {
    grace_free(r)
}

// ===========================================================================
// 9. Synchronization Primitives & OS Threads
// ===========================================================================

// --- 9a. AtomicI64 (8B: `[0]=val`) ---

pub fn grace_atomic_new(v: i64) -> i64 {
    let a = grace_alloc(8)
    __atomic.store(a, v)
    a
}

pub fn grace_atomic_load(a: i64) -> i64 {
    if a == 0 { return 0 }
    __atomic.load(a)
}

pub fn grace_atomic_load_relaxed(a: i64) -> i64 {
    if a == 0 { return 0 }
    __atomic.load(a, 1)
}

pub fn grace_atomic_load_acquire(a: i64) -> i64 {
    if a == 0 { return 0 }
    __atomic.load(a, 2)
}

pub fn grace_atomic_store(a: i64, v: i64) {
    if a == 0 { return }
    __atomic.store(a, v)
}

pub fn grace_atomic_store_relaxed(a: i64, v: i64) {
    if a == 0 { return }
    __atomic.store(a, v, 1)
}

pub fn grace_atomic_store_release(a: i64, v: i64) {
    if a == 0 { return }
    __atomic.store(a, v, 3)
}

pub fn grace_atomic_fetch_add(a: i64, d: i64) -> i64 {
    if a == 0 { return 0 }
    __atomic.xadd(a, d)
}

pub fn grace_atomic_fetch_sub(a: i64, d: i64) -> i64 {
    if a == 0 { return 0 }
    __atomic.xadd(a, 0 - d)
}

pub fn grace_atomic_cas(a: i64, exp: i64, desired: i64) -> i64 {
    if a == 0 { return 0 }
    __atomic.cas(a, exp, desired)
}

pub fn grace_atomic_and(a: i64, v: i64) -> i64 {
    if a == 0 { return 0 }
    __atomic.and(a, v)
}

pub fn grace_atomic_fetch_and(a: i64, v: i64) -> i64 {
    if a == 0 { return 0 }
    __atomic.and(a, v)
}

pub fn grace_atomic_or(a: i64, v: i64) -> i64 {
    if a == 0 { return 0 }
    __atomic.or(a, v)
}

pub fn grace_atomic_fetch_or(a: i64, v: i64) -> i64 {
    if a == 0 { return 0 }
    __atomic.or(a, v)
}

pub fn grace_atomic_xor(a: i64, v: i64) -> i64 {
    if a == 0 { return 0 }
    __atomic.xor(a, v)
}

pub fn grace_atomic_fetch_xor(a: i64, v: i64) -> i64 {
    if a == 0 { return 0 }
    __atomic.xor(a, v)
}

pub fn grace_atomic_swap(a: i64, v: i64) -> i64 {
    if a == 0 { return 0 }
    __atomic.xchg(a, v)
}

pub fn grace_atomic_free(a: i64) {
    grace_free(a)
}

// --- 9a2. Fiber-aware wait/wake routing (zero fast-path cost on OS threads) ---

@inline
fn rt_sync_now_ns() -> i64 {
    let tls = __cpu.thread_ptr()
    if __mem.load_i64(tls, RT_SIM_ACTIVE) != 0 {
        return __mem.load_i64(tls, RT_SIM_NOW)
    }
    os_monotonic_ns()
}

@inline
fn rt_sync_deadline(timeout_ns: i64) -> i64 {
    let now = rt_sync_now_ns()
    if timeout_ns > RT_I64_MAX - now { RT_I64_MAX } else { now + timeout_ns }
}

fn rt_sync_wait(addr: i64, expected: i64) {
    let f = __mem.load_i64(__cpu.thread_ptr(), RT_CUR_FIBER)
    if f != 0 {
        if __mem.load_u32(addr) != (expected & 0xFFFFFFFF) { return }
        __mem.store_i64(f, 104, addr)
        __mem.store_i64(f, 56, 2)
        let sched_sp_ptr = __mem.load_i64(f, 8)
        __cpu.fiber_swap(f, __mem.load_i64(sched_sp_ptr, 0))
        return
    }
    let _ = os_futex_wait(addr, expected)
}

fn rt_sync_wait_ns(addr: i64, expected: i64, timeout_ns: i64) -> i64 {
    if timeout_ns <= 0 { return 1 }
    let f = __mem.load_i64(__cpu.thread_ptr(), RT_CUR_FIBER)
    if f != 0 {
        if __mem.load_u32(addr) != (expected & 0xFFFFFFFF) { return 0 }
        let tls = __cpu.thread_ptr()
        let now = __mem.load_i64(tls, RT_SIM_NOW)
        let wake = if timeout_ns > RT_I64_MAX - now { RT_I64_MAX } else { now + timeout_ns }
        __mem.store_i64(f, 32, wake)
        __mem.store_i64(f, 104, addr)
        __mem.store_i64(f, 56, 3)
        let sched_sp_ptr = __mem.load_i64(f, 8)
        __cpu.fiber_swap(f, __mem.load_i64(sched_sp_ptr, 0))
        if __mem.load_i64(f, 104) != 0 {
            __mem.store_i64(f, 104, 0)
            return 1
        }
        return 0
    }
    os_futex_wait_ns(addr, expected, timeout_ns)
}

fn rt_sync_wake(addr: i64, count: i64) {
    let f = __mem.load_i64(__cpu.thread_ptr(), RT_CUR_FIBER)
    if f != 0 {
        let base = __mem.load_i64(f, 112)
        let n = __mem.load_i64(f, 120)
        var woke: i64 = 0
        var i: i64 = 0
        while i < n && woke < count {
            let fi = base + i * FIBER_STRUCT_SZ
            let sl = __mem.load_i64(fi, 56)
            if (sl == 2 || sl == 3) && __mem.load_i64(fi, 104) == addr {
                __mem.store_i64(fi, 104, 0)
                __mem.store_i64(fi, 56, 0)
                woke += 1
            }
            i += 1
        }
        return
    }
    let _ = os_futex_wake(addr, count)
}

// --- 9b. 3-State Futex Mutex (8B: `[0]=state`, 0=free, 1=locked, 2=contended) ---

pub fn grace_mutex_new() -> i64 {
    grace_calloc(1, 8)
}

pub fn grace_mutex_lock(m: i64) {
    if m == 0 { return }
    // Fast 1-CAS uncontended acquire
    if __atomic.cas(m, 0, 1) != 0 { return }
    if __mem.load_i64(__cpu.thread_ptr(), RT_CUR_FIBER) == 0 {
        var spin: i64 = 0
        while spin < 32 {
            __atomic.pause()
            if __atomic.load(m, 1) == 0 && __atomic.cas(m, 0, 1) != 0 {
                return
            }
            spin += 1
        }
    }
    // Slow contended path: mark state=2 and sleep
    while __atomic.xchg(m, 2) != 0 {
        rt_sync_wait(m, 2)
    }
}

pub fn grace_mutex_try_lock(m: i64) -> i64 {
    if m == 0 { return 0 }
    __atomic.cas(m, 0, 1)
}

pub fn grace_mutex_try_lock_ns(m: i64, timeout_ns: i64) -> i64 {
    if m == 0 { return 0 }
    if __atomic.cas(m, 0, 1) != 0 { return 1 }
    if timeout_ns <= 0 { return 0 }
    let deadline = rt_sync_deadline(timeout_ns)
    if __mem.load_i64(__cpu.thread_ptr(), RT_CUR_FIBER) == 0 {
        var spin: i64 = 0
        while spin < 32 {
            __atomic.pause()
            if __atomic.load(m, 1) == 0 && __atomic.cas(m, 0, 1) != 0 {
                return 1
            }
            spin += 1
        }
    }
    while __atomic.xchg(m, 2) != 0 {
        let rem = deadline - rt_sync_now_ns()
        if rem <= 0 { return 0 }
        let _ = rt_sync_wait_ns(m, 2, rem)
    }
    1
}

pub fn grace_mutex_unlock(m: i64) {
    if m == 0 { return }
    let old = __atomic.xchg(m, 0)
    if old == 2 {
        rt_sync_wake(m, 1)
    }
}

pub fn grace_mutex_free(m: i64) {
    grace_free(m)
}

// --- 9c. Writer-Fair Zero-Syscall-Fast-Path Futex RwLock ---
// Inline 24B layout: `[0]=state, [8]=writer_seq, [16]=writer_waiters`
// State bits (all within low 32 bits for 32-bit OS wait primitives):
//   bits 0..28 (`0x1FFFFFFF`): active reader count (up to 536,870,911 readers)
//   bit 29     (`0x20000000`): reader waiting (sleeping on `state`)
//   bit 30     (`0x40000000`): active exclusive writer
//   bit 31     (`0x80000000`): writer waiting (blocks new readers for writer fairness)

const RW_READER_MASK:     i64 = 0x1FFFFFFF
const RW_READER_WAIT_BIT: i64 = 0x20000000
const RW_WRITER_BIT:      i64 = 0x40000000
const RW_WRITER_WAIT_BIT: i64 = 0x80000000

pub fn grace_rwlock_new() -> i64 {
    grace_calloc(1, 24)
}

pub fn grace_rwlock_try_read_lock(rw: i64) -> i64 {
    if rw == 0 { return 0 }
    while true {
        let s = __atomic.load(rw, 1)
        if (s & (RW_WRITER_BIT | RW_WRITER_WAIT_BIT)) != 0 || (s & RW_READER_MASK) >= RW_READER_MASK {
            return 0
        }
        if __atomic.cas(rw, s, s + 1) != 0 { return 1 }
    }
    0
}

pub fn grace_rwlock_read_lock(rw: i64) {
    if rw == 0 { return }
    var spin: i64 = 0
    let can_spin = __mem.load_i64(__cpu.thread_ptr(), RT_CUR_FIBER) == 0
    while true {
        let s = __atomic.load(rw, 1)
        if (s & (RW_WRITER_BIT | RW_WRITER_WAIT_BIT)) == 0 && (s & RW_READER_MASK) < RW_READER_MASK {
            if __atomic.cas(rw, s, s + 1) != 0 { return }
        } else if can_spin && spin < 32 {
            __atomic.pause()
            spin += 1
        } else {
            if (s & RW_READER_WAIT_BIT) == 0 {
                if __atomic.cas(rw, s, s | RW_READER_WAIT_BIT) == 0 {
                    continue
                }
            }
            let s2 = __atomic.load(rw, 2)
            if (s2 & (RW_WRITER_BIT | RW_WRITER_WAIT_BIT)) == 0 && (s2 & RW_READER_MASK) < RW_READER_MASK {
                continue
            }
            rt_sync_wait(rw, s2)
            spin = 0
        }
    }
}

pub fn grace_rwlock_try_read_lock_ns(rw: i64, timeout_ns: i64) -> i64 {
    if rw == 0 { return 0 }
    if grace_rwlock_try_read_lock(rw) != 0 { return 1 }
    if timeout_ns <= 0 { return 0 }
    let deadline = rt_sync_deadline(timeout_ns)
    while true {
        let s = __atomic.load(rw, 1)
        if (s & (RW_WRITER_BIT | RW_WRITER_WAIT_BIT)) == 0 && (s & RW_READER_MASK) < RW_READER_MASK {
            if __atomic.cas(rw, s, s + 1) != 0 { return 1 }
        } else {
            let rem = deadline - rt_sync_now_ns()
            if rem <= 0 { return 0 }
            if (s & RW_READER_WAIT_BIT) == 0 {
                if __atomic.cas(rw, s, s | RW_READER_WAIT_BIT) == 0 {
                    continue
                }
            }
            let s2 = __atomic.load(rw, 2)
            if (s2 & (RW_WRITER_BIT | RW_WRITER_WAIT_BIT)) == 0 && (s2 & RW_READER_MASK) < RW_READER_MASK {
                continue
            }
            let _ = rt_sync_wait_ns(rw, s2, rem)
        }
    }
    0
}

pub fn grace_rwlock_read_unlock(rw: i64) {
    if rw == 0 { return }
    let old = __atomic.xadd(rw, -1)
    if (old & RW_READER_MASK) == 1 && (old & RW_WRITER_WAIT_BIT) != 0 {
        let _ = __atomic.xadd(rw + 8, 1)
        rt_sync_wake(rw + 8, 1)
    }
}

pub fn grace_rwlock_try_write_lock(rw: i64) -> i64 {
    if rw == 0 { return 0 }
    __atomic.cas(rw, 0, RW_WRITER_BIT)
}

pub fn grace_rwlock_write_lock(rw: i64) {
    if rw == 0 { return }
    if __atomic.cas(rw, 0, RW_WRITER_BIT) != 0 { return }
    if __mem.load_i64(__cpu.thread_ptr(), RT_CUR_FIBER) == 0 {
        var spin: i64 = 0
        while spin < 32 {
            __atomic.pause()
            if __atomic.load(rw, 1) == 0 && __atomic.cas(rw, 0, RW_WRITER_BIT) != 0 {
                return
            }
            spin += 1
        }
    }
    let _ = __atomic.xadd(rw + 16, 1)
    while true {
        let seq = __atomic.load(rw + 8, 2)
        let s = __atomic.load(rw, 2)
        if (s & (RW_WRITER_BIT | RW_READER_MASK)) == 0 {
            let want = RW_WRITER_BIT | (s & (RW_READER_WAIT_BIT | RW_WRITER_WAIT_BIT))
            if __atomic.cas(rw, s, want) != 0 {
                let _ = __atomic.xadd(rw + 16, -1)
                return
            }
        } else {
            if (s & RW_WRITER_WAIT_BIT) == 0 {
                if __atomic.cas(rw, s, s | RW_WRITER_WAIT_BIT) == 0 {
                    continue
                }
            }
            let s2 = __atomic.load(rw, 2)
            if (s2 & (RW_WRITER_BIT | RW_READER_MASK)) == 0 {
                continue
            }
            rt_sync_wait(rw + 8, seq)
        }
    }
}

pub fn grace_rwlock_try_write_lock_ns(rw: i64, timeout_ns: i64) -> i64 {
    if rw == 0 { return 0 }
    if __atomic.cas(rw, 0, RW_WRITER_BIT) != 0 { return 1 }
    if timeout_ns <= 0 { return 0 }
    let deadline = rt_sync_deadline(timeout_ns)
    let _ = __atomic.xadd(rw + 16, 1)
    while true {
        let seq = __atomic.load(rw + 8, 2)
        let s = __atomic.load(rw, 2)
        if (s & (RW_WRITER_BIT | RW_READER_MASK)) == 0 {
            let want = RW_WRITER_BIT | (s & (RW_READER_WAIT_BIT | RW_WRITER_WAIT_BIT))
            if __atomic.cas(rw, s, want) != 0 {
                let _ = __atomic.xadd(rw + 16, -1)
                return 1
            }
        } else {
            let rem = deadline - rt_sync_now_ns()
            if rem <= 0 {
                if __atomic.xadd(rw + 16, -1) == 1 {
                    while true {
                        let st = __atomic.load(rw, 2)
                        if (st & RW_WRITER_WAIT_BIT) == 0 || __atomic.load(rw + 16, 2) > 0 { break }
                        let clear_mask = if (st & RW_WRITER_BIT) == 0 { RW_WRITER_WAIT_BIT | RW_READER_WAIT_BIT } else { RW_WRITER_WAIT_BIT }
                        let next = st & (0xFFFFFFFF ^ clear_mask)
                        if __atomic.cas(rw, st, next) != 0 {
                            if (st & RW_WRITER_BIT) == 0 && (st & RW_READER_WAIT_BIT) != 0 {
                                rt_sync_wake(rw, 0x7FFFFFFF)
                            }
                            break
                        }
                    }
                }
                return 0
            }
            if (s & RW_WRITER_WAIT_BIT) == 0 {
                if __atomic.cas(rw, s, s | RW_WRITER_WAIT_BIT) == 0 {
                    continue
                }
            }
            let s2 = __atomic.load(rw, 2)
            if (s2 & (RW_WRITER_BIT | RW_READER_MASK)) == 0 {
                continue
            }
            let _ = rt_sync_wait_ns(rw + 8, seq, rem)
        }
    }
    0
}

pub fn grace_rwlock_write_unlock(rw: i64) {
    if rw == 0 { return }
    // Fast uncontended release: 1 CAS, zero syscalls!
    if __atomic.cas(rw, RW_WRITER_BIT, 0) != 0 { return }
    if __atomic.load(rw + 16, 2) > 0 {
        while true {
            let s = __atomic.load(rw, 1)
            let next = (s & RW_READER_WAIT_BIT) | RW_WRITER_WAIT_BIT
            if __atomic.cas(rw, s, next) != 0 { break }
        }
        let _ = __atomic.xadd(rw + 8, 1)
        rt_sync_wake(rw + 8, 1)
        return
    }
    let old = __atomic.xchg(rw, 0)
    if (old & RW_WRITER_WAIT_BIT) != 0 {
        let _ = __atomic.xadd(rw + 8, 1)
        rt_sync_wake(rw + 8, 1)
    }
    if (old & RW_READER_WAIT_BIT) != 0 {
        rt_sync_wake(rw, 0x7FFFFFFF)
    }
}

/// Atomically downgrades an active exclusive write lock into a shared read lock.
pub fn grace_rwlock_downgrade(rw: i64) {
    if rw == 0 { return }
    if __atomic.cas(rw, RW_WRITER_BIT, 1) != 0 { return }
    if __atomic.load(rw + 16, 2) > 0 {
        while true {
            let s = __atomic.load(rw, 1)
            let next = (s & (RW_READER_WAIT_BIT | RW_WRITER_WAIT_BIT)) | 1
            if __atomic.cas(rw, s, next) != 0 { break }
        }
        return
    }
    let old = __atomic.xchg(rw, 1)
    if (old & RW_READER_WAIT_BIT) != 0 {
        rt_sync_wake(rw, 0x7FFFFFFF)
    }
}

pub fn grace_rwlock_free(rw: i64) {
    grace_free(rw)
}

// --- 9d. Waiter-Tracked Futex Condvar (16B: `[0]=seq, [8]=waiters`) ---

pub fn grace_condvar_new() -> i64 {
    grace_calloc(1, 16)
}

pub fn grace_condvar_wait(cv: i64, mu: i64) {
    if cv == 0 || mu == 0 { return }
    let _ = __atomic.xadd(cv + 8, 1)
    let seq = __atomic.load(cv, 2)
    grace_mutex_unlock(mu)
    rt_sync_wait(cv, seq)
    let _ = __atomic.xadd(cv + 8, -1)
    grace_mutex_lock(mu)
}

/// Waits up to `timeout_ns` nanoseconds, releasing `mu` while sleeping and
/// reacquiring it before returning. Returns `1` on timeout, `0` otherwise.
pub fn grace_condvar_wait_ns(cv: i64, mu: i64, timeout_ns: i64) -> i64 {
    if cv == 0 || mu == 0 { return 1 }
    if timeout_ns <= 0 { return 1 }
    let _ = __atomic.xadd(cv + 8, 1)
    let seq = __atomic.load(cv, 2)
    grace_mutex_unlock(mu)
    let timed_out = rt_sync_wait_ns(cv, seq, timeout_ns)
    let _ = __atomic.xadd(cv + 8, -1)
    grace_mutex_lock(mu)
    timed_out
}

pub fn grace_condvar_notify_one(cv: i64) {
    if cv == 0 { return }
    let _ = __atomic.xadd(cv, 1)
    if __atomic.load(cv + 8, 2) > 0 {
        rt_sync_wake(cv, 1)
    }
}

pub fn grace_condvar_notify_all(cv: i64) {
    if cv == 0 { return }
    let _ = __atomic.xadd(cv, 1)
    if __atomic.load(cv + 8, 2) > 0 {
        rt_sync_wake(cv, 0x7FFFFFFF)
    }
}

pub fn grace_condvar_free(cv: i64) {
    grace_free(cv)
}

// --- 9e. Reusable Generational Futex Barrier (24B: `[0]=count, [8]=arrived, [16]=gen`) ---

pub fn grace_barrier_new(count: i64) -> i64 {
    let b = grace_calloc(1, 24)
    var cnt: i64 = count
    if cnt <= 0 { cnt = 1 }
    __mem.store_i64(b, 0, cnt)
    b
}

/// Blocks until `count` threads arrive. Returns `1` to the single leader thread, `0` to others.
pub fn grace_barrier_wait(bar: i64) -> i64 {
    if bar == 0 { return 0 }
    let g = __atomic.load(bar + 16, 2)
    let cnt = __mem.load_i64(bar, 0)
    let prev = __atomic.xadd(bar + 8, 1)
    if prev + 1 == cnt {
        __atomic.store(bar + 8, 0, 3)
        let _ = __atomic.xadd(bar + 16, 1)
        rt_sync_wake(bar + 16, 0x7FFFFFFF)
        return 1
    }
    while __atomic.load(bar + 16, 2) == g {
        rt_sync_wait(bar + 16, g)
    }
    0
}

pub fn grace_barrier_free(bar: i64) {
    grace_free(bar)
}

// --- 9f. Futex Once (8B: `[0]=state`, 0=uninit, 1=running, 2=done) ---

pub fn grace_once_new() -> i64 {
    grace_calloc(1, 8)
}

pub fn grace_once_is_completed(once: i64) -> i64 {
    if once == 0 { return 0 }
    if __atomic.load(once, 2) == 2 { 1 } else { 0 }
}

pub fn grace_once_call_once(once: i64, closure_ptr: i64) {
    if once == 0 { return }
    if __atomic.load(once, 2) == 2 { return }
    if __atomic.cas(once, 0, 1) != 0 {
        if closure_ptr != 0 {
            let _ = __mem.call_closure0(closure_ptr)
        }
        __atomic.store(once, 2, 3)
        rt_sync_wake(once, 0x7FFFFFFF)
        return
    }
    while __atomic.load(once, 2) != 2 {
        rt_sync_wait(once, 1)
    }
}

pub fn grace_once_free(once: i64) {
    grace_free(once)
}

// --- 9g. Futex Counting Semaphore (16B: `[0]=count, [8]=waiters`) ---

pub fn grace_semaphore_new(initial: i64) -> i64 {
    let s = grace_calloc(1, 16)
    var init: i64 = initial
    if init < 0 { init = 0 }
    __atomic.store(s, init, 3)
    s
}

pub fn grace_semaphore_try_acquire(sem: i64) -> i64 {
    if sem == 0 { return 0 }
    while true {
        let c = __atomic.load(sem, 2)
        if c <= 0 { return 0 }
        if __atomic.cas(sem, c, c - 1) != 0 { return 1 }
    }
    0
}

pub fn grace_semaphore_acquire(sem: i64) {
    if sem == 0 { return }
    while true {
        let c = __atomic.load(sem, 2)
        if c > 0 {
            if __atomic.cas(sem, c, c - 1) != 0 { return }
        } else {
            let _ = __atomic.xadd(sem + 8, 1)
            if __atomic.load(sem, 2) == 0 {
                rt_sync_wait(sem, 0)
            }
            let _ = __atomic.xadd(sem + 8, -1)
        }
    }
}

pub fn grace_semaphore_try_acquire_ns(sem: i64, timeout_ns: i64) -> i64 {
    if sem == 0 { return 0 }
    if grace_semaphore_try_acquire(sem) != 0 { return 1 }
    if timeout_ns <= 0 { return 0 }
    let deadline = rt_sync_deadline(timeout_ns)
    while true {
        let c = __atomic.load(sem, 2)
        if c > 0 {
            if __atomic.cas(sem, c, c - 1) != 0 { return 1 }
        } else {
            let rem = deadline - rt_sync_now_ns()
            if rem <= 0 { return 0 }
            let _ = __atomic.xadd(sem + 8, 1)
            if __atomic.load(sem, 2) == 0 {
                let _ = rt_sync_wait_ns(sem, 0, rem)
            }
            let _ = __atomic.xadd(sem + 8, -1)
        }
    }
    0
}

pub fn grace_semaphore_release(sem: i64) {
    if sem == 0 { return }
    let _ = __atomic.xadd(sem, 1)
    if __atomic.load(sem + 8, 2) > 0 {
        rt_sync_wake(sem, 1)
    }
}

pub fn grace_semaphore_free(sem: i64) {
    grace_free(sem)
}

// --- 9h. Bounded Futex-Notified MPMC Ring Channel ---
// GraceChannel (88B):
//   [0]  buf           (i64* ring buffer)
//   [8]  cap           (capacity >= 1)
//   [16] head          (consumer index)
//   [24] tail          (producer index)
//   [32] len           (atomic item count)
//   [40] closed        (0=open, 1=closed)
//   [48] mu            (inline 8B 3-state futex mutex)
//   [56] not_empty_cv  (inline 16B waiter-tracked futex condvar)
//   [72] not_full_cv   (inline 16B waiter-tracked futex condvar)

const GRACE_CHANNEL_SZ: i64 = 88

pub fn grace_channel_new(cap: i64) -> i64 {
    var c: i64 = cap
    if c <= 0 { c = 1 }
    let ch = grace_calloc(1, GRACE_CHANNEL_SZ)
    __mem.store_i64(ch, 0, grace_alloc(rt_size_mul(c, 8)))
    __mem.store_i64(ch, 8, c)
    ch
}

/// Sends `val` into bounded channel `ch`, blocking if full. Returns `1` on success, `0` if closed.
pub fn grace_channel_send(ch: i64, val: i64) -> i64 {
    if ch == 0 { return 0 }
    let mu = ch + 48
    let not_empty = ch + 56
    let not_full = ch + 72
    grace_mutex_lock(mu)
    let cap = __mem.load_i64(ch, 8)
    while __mem.load_i64(ch, 32) >= cap && __mem.load_i64(ch, 40) == 0 {
        grace_condvar_wait(not_full, mu)
    }
    if __mem.load_i64(ch, 40) != 0 {
        grace_mutex_unlock(mu)
        return 0
    }
    let buf = __mem.load_i64(ch, 0)
    let tail = __mem.load_i64(ch, 24)
    __mem.store_i64(buf, tail * 8, val)
    var ntail: i64 = tail + 1
    if ntail >= cap { ntail = 0 }
    __mem.store_i64(ch, 24, ntail)
    __atomic.store(ch + 32, __mem.load_i64(ch, 32) + 1, 3)
    grace_mutex_unlock(mu)
    grace_condvar_notify_one(not_empty)
    1
}

/// Sends `val` waiting up to `timeout_ns`. Returns `1` on success, `0` if closed or timed out.
pub fn grace_channel_send_timeout_ns(ch: i64, val: i64, timeout_ns: i64) -> i64 {
    if ch == 0 { return 0 }
    if grace_channel_try_send(ch, val) != 0 { return 1 }
    if timeout_ns <= 0 { return 0 }
    let deadline = rt_sync_deadline(timeout_ns)
    let mu = ch + 48
    let not_empty = ch + 56
    let not_full = ch + 72
    grace_mutex_lock(mu)
    let cap = __mem.load_i64(ch, 8)
    while __mem.load_i64(ch, 32) >= cap && __mem.load_i64(ch, 40) == 0 {
        let rem = deadline - rt_sync_now_ns()
        if rem <= 0 {
            grace_mutex_unlock(mu)
            return 0
        }
        let _ = grace_condvar_wait_ns(not_full, mu, rem)
    }
    if __mem.load_i64(ch, 40) != 0 {
        grace_mutex_unlock(mu)
        return 0
    }
    let buf = __mem.load_i64(ch, 0)
    let tail = __mem.load_i64(ch, 24)
    __mem.store_i64(buf, tail * 8, val)
    var ntail: i64 = tail + 1
    if ntail >= cap { ntail = 0 }
    __mem.store_i64(ch, 24, ntail)
    __atomic.store(ch + 32, __mem.load_i64(ch, 32) + 1, 3)
    grace_mutex_unlock(mu)
    grace_condvar_notify_one(not_empty)
    1
}

/// Non-blocking send. Returns `1` if enqueued, `0` if full or closed.
pub fn grace_channel_try_send(ch: i64, val: i64) -> i64 {
    if ch == 0 { return 0 }
    let mu = ch + 48
    let not_empty = ch + 56
    grace_mutex_lock(mu)
    let cap = __mem.load_i64(ch, 8)
    if __mem.load_i64(ch, 40) != 0 || __mem.load_i64(ch, 32) >= cap {
        grace_mutex_unlock(mu)
        return 0
    }
    let buf = __mem.load_i64(ch, 0)
    let tail = __mem.load_i64(ch, 24)
    __mem.store_i64(buf, tail * 8, val)
    var ntail: i64 = tail + 1
    if ntail >= cap { ntail = 0 }
    __mem.store_i64(ch, 24, ntail)
    __atomic.store(ch + 32, __mem.load_i64(ch, 32) + 1, 3)
    grace_mutex_unlock(mu)
    grace_condvar_notify_one(not_empty)
    1
}

/// Blocking receive from `ch`. Returns popped value, or `0` if closed and drained.
pub fn grace_channel_recv(ch: i64) -> i64 {
    var value: i64 = 0
    let _ = grace_channel_recv_into(ch, __mem.addr_of(value))
    value
}

/// Waits for a message or channel closure. Returns 1 on success, including
/// when the message is zero, and 0 only if the channel is closed and drained.
pub fn grace_channel_recv_into(ch: i64, out_val_ptr: i64) -> i64 {
    rt_channel_receive(ch, out_val_ptr, true)
}

/// Returns 1 if a message was dequeued, or 0 if none was available.
pub fn grace_channel_try_recv(ch: i64, out_val_ptr: i64) -> i64 {
    rt_channel_receive(ch, out_val_ptr, false)
}

/// Waits up to `timeout_ns` for a message. Returns 1 on success, 0 if closed/drained or timed out.
pub fn grace_channel_recv_timeout_into(ch: i64, out_val_ptr: i64, timeout_ns: i64) -> i64 {
    if ch == 0 { return 0 }
    if rt_channel_receive(ch, out_val_ptr, false) != 0 { return 1 }
    if timeout_ns <= 0 { return 0 }
    let deadline = rt_sync_deadline(timeout_ns)
    let mu = ch + 48
    let not_empty = ch + 56
    let not_full = ch + 72
    grace_mutex_lock(mu)
    while __mem.load_i64(ch, 32) == 0 && __mem.load_i64(ch, 40) == 0 {
        let rem = deadline - rt_sync_now_ns()
        if rem <= 0 {
            grace_mutex_unlock(mu)
            return 0
        }
        let _ = grace_condvar_wait_ns(not_empty, mu, rem)
    }
    let len = __mem.load_i64(ch, 32)
    if len == 0 {
        grace_mutex_unlock(mu)
        return 0
    }
    let buf = __mem.load_i64(ch, 0)
    let cap = __mem.load_i64(ch, 8)
    let head = __mem.load_i64(ch, 16)
    let val = __mem.load_i64(buf, head * 8)
    var nhead: i64 = head + 1
    if nhead >= cap { nhead = 0 }
    __mem.store_i64(ch, 16, nhead)
    __atomic.store(ch + 32, len - 1, 3)
    grace_mutex_unlock(mu)
    grace_condvar_notify_one(not_full)
    if out_val_ptr != 0 {
        __mem.store_i64(out_val_ptr, 0, val)
    }
    1
}

fn rt_channel_receive(ch: i64, out_val_ptr: i64, wait: bool) -> i64 {
    if ch == 0 { return 0 }
    let mu = ch + 48
    let not_empty = ch + 56
    let not_full = ch + 72
    grace_mutex_lock(mu)
    while wait && __mem.load_i64(ch, 32) == 0 && __mem.load_i64(ch, 40) == 0 {
        grace_condvar_wait(not_empty, mu)
    }
    let len = __mem.load_i64(ch, 32)
    if len == 0 {
        grace_mutex_unlock(mu)
        return 0
    }
    let buf = __mem.load_i64(ch, 0)
    let cap = __mem.load_i64(ch, 8)
    let head = __mem.load_i64(ch, 16)
    let val = __mem.load_i64(buf, head * 8)
    var nhead: i64 = head + 1
    if nhead >= cap { nhead = 0 }
    __mem.store_i64(ch, 16, nhead)
    __atomic.store(ch + 32, len - 1, 3)
    grace_mutex_unlock(mu)
    grace_condvar_notify_one(not_full)
    if out_val_ptr != 0 {
        __mem.store_i64(out_val_ptr, 0, val)
    }
    1
}

pub fn grace_channel_close(ch: i64) {
    if ch == 0 { return }
    let mu = ch + 48
    grace_mutex_lock(mu)
    __atomic.store(ch + 40, 1, 3)
    grace_mutex_unlock(mu)
    grace_condvar_notify_all(ch + 56)
    grace_condvar_notify_all(ch + 72)
}

pub fn grace_channel_len(ch: i64) -> i64 {
    if ch == 0 { return 0 }
    __atomic.load(ch + 32, 2)
}

pub fn grace_channel_cap(ch: i64) -> i64 {
    if ch == 0 { return 0 }
    __mem.load_i64(ch, 8)
}

pub fn grace_channel_is_closed(ch: i64) -> i64 {
    if ch == 0 { return 1 }
    __atomic.load(ch + 40, 2)
}

pub fn grace_channel_free(ch: i64) {
    if ch == 0 { return }
    grace_free(__mem.load_i64(ch, 0))
    grace_free(ch)
}

// Four words follow the TLS block of a thread record.
const RT_THREAD_DONE: i64 = RT_THREAD_TLS + RT_TLS_SIZE // the body has returned
const RT_THREAD_NEXT: i64 = RT_THREAD_DONE + 8          // next detached thread
const RT_THREAD_FREE: i64 = RT_THREAD_DONE + 16         // callback copy to free, or 0
const RT_THREAD_CAPS: i64 = RT_THREAD_DONE + 24         // inherited capability snapshot, or 0
static mut g_detached_lock: i64 = 0
static mut g_detached: i64 = 0

// Both the main and worker threads use the same TLS initializer.
fn rt_thread_trampoline(h: i64) -> i64 {
    rt_tls_init(h + RT_THREAD_TLS)
    rt_cap_adopt(__mem.load_i64(h, RT_THREAD_CAPS))
    __mem.store_i64(h, RT_THREAD_CAPS, 0)
    let cl = __mem.load_i64(h, RT_THREAD_CLOSURE)
    if cl != 0 { __mem.store_i64(h, RT_THREAD_RESULT, __mem.call_closure0(cl)) }
    rt_cap_release_current()
    rt_alloc_thread_exit(h + RT_THREAD_TLS)
    __atomic.store(h + RT_THREAD_DONE, 1, 3)
    0
}

/// Creates a joinable OS thread. Returns 0 if the platform cannot start it.
pub fn grace_thread_spawn(closure_ptr: i64) -> i64 {
    rt_thread_reap()
    let snap = rt_cap_snapshot_current()
    let h = grace_calloc(1, RT_THREAD_CAPS + 8)
    __mem.store_i64(h, RT_THREAD_CLOSURE, closure_ptr)
    __mem.store_i64(h, RT_THREAD_CAPS, snap)
    if os_thread_spawn(h, __mem.addr_of(rt_thread_trampoline)) == 0 {
        rt_cap_free_state(snap)
        grace_free(h)
        return 0
    }
    h
}

/// Waits for thread termination before reading the result and freeing TLS.
pub fn grace_thread_join(thread: i64) -> i64 {
    if thread == 0 { return 0 }
    os_thread_join(thread)
    let result = __mem.load_i64(thread, RT_THREAD_RESULT)
    grace_free(thread)
    result
}

/// Lets `thread` run on by itself. A later spawn or detach frees its record, its stack and
/// `callback` (0 for none) once it has finished.
pub fn grace_thread_detach(thread: i64, callback: i64) {
    if thread == 0 { return }
    __mem.store_i64(thread, RT_THREAD_FREE, callback)
    rt_detached_push(thread)
    rt_thread_reap()
}

fn rt_detached_push(thread: i64) {
    let lock = __mem.addr_of(g_detached_lock)
    grace_mutex_lock(lock)
    __mem.store_i64(thread, RT_THREAD_NEXT, g_detached)
    g_detached = thread
    grace_mutex_unlock(lock)
}

fn rt_thread_reap() {
    if __atomic.load(__mem.addr_of(g_detached), 2) == 0 { return }
    // Take the whole list, so that joining happens without the lock
    let lock = __mem.addr_of(g_detached_lock)
    grace_mutex_lock(lock)
    var h = g_detached
    g_detached = 0
    grace_mutex_unlock(lock)
    while h != 0 {
        let next = __mem.load_i64(h, RT_THREAD_NEXT)
        if __atomic.load(h + RT_THREAD_DONE, 2) != 0 {
            let callback = __mem.load_i64(h, RT_THREAD_FREE)
            let _ = grace_thread_join(h)
            if callback != 0 { grace_free(callback) }
        } else {
            rt_detached_push(h)
        }
        h = next
    }
}

// ===========================================================================
// 10. Deterministic fibers with a guarded 64 KiB stack
// ===========================================================================
//
// GraceFiber (144B):
//   [0]   sp           (saved stack pointer for `__cpu.fiber_swap`)
//   [8]   sched_sp_ptr (pointer to scheduler's saved stack pointer)
//   [16]  fn_ptr       (zero-argument closure entry point)
//   [24]  env_ptr      (captured environment)
//   [32]  wake_ns      (virtual wakeup timestamp)
//   [40]  result       (i64 return value)
//   [48]  done         (0 or 1)
//   [56]  sleeping     (0=runnable, 1=timer sleep, 2=sync wait, 3=timed sync wait)
//   [64]  stack        (64 KiB mapping plus guard page)
//   [72]  saved cursors, error flag, and arena top (four words from TLS + 8)
//   [104] wait_addr    (address of parked synchronization primitive, or 0)
//   [112] sched_fibers (base pointer of active scheduler fiber array)
//   [120] sched_count  (number of fibers in active scheduler array)
//   [128] cap_state    (saved RT_CAP_STATE pointer owned by this fiber, or 0)
//   [136] reserved

const FIBER_CAP_STATE:   i64 = 128
const FIBER_STRUCT_SZ:   i64 = 144
const FIBER_STACK_BYTES: i64 = 65536 // 64 KiB
const FIBER_INIT_ZERO:   i64 = 160   // Covers x64 (64B) and ARM64 (160B) os_fiber_init frames

// Thread-safe 4-slot guarded fiber-stack recycling pool.
// Guard pages remain intact across reuses; deeper nesting spills to os_map/os_unmap.
static mut g_fiber_pool_lock: i64 = 0
static mut g_fiber_pool_len:  i64 = 0
static mut g_fiber_pool_0:    i64 = 0
static mut g_fiber_pool_1:    i64 = 0
static mut g_fiber_pool_2:    i64 = 0
static mut g_fiber_pool_3:    i64 = 0

@inline
fn rt_fiber_pool_lock() {
    let p = __mem.addr_of(g_fiber_pool_lock)
    while __atomic.xchg(p, 1) != 0 {
        __atomic.pause()
    }
}

@inline
fn rt_fiber_pool_unlock() {
    __atomic.store(__mem.addr_of(g_fiber_pool_lock), 0, 3)
}

fn rt_fiber_take_stack() -> i64 {
    rt_fiber_pool_lock()
    let n = g_fiber_pool_len
    var stack: i64 = 0
    if n > 0 {
        let idx = n - 1
        g_fiber_pool_len = idx
        if idx == 3 {
            stack = g_fiber_pool_3
            g_fiber_pool_3 = 0
        } else if idx == 2 {
            stack = g_fiber_pool_2
            g_fiber_pool_2 = 0
        } else if idx == 1 {
            stack = g_fiber_pool_1
            g_fiber_pool_1 = 0
        } else {
            stack = g_fiber_pool_0
            g_fiber_pool_0 = 0
        }
    }
    rt_fiber_pool_unlock()
    if stack != 0 { return stack }
    let fresh = os_map(FIBER_STACK_BYTES + OS_PAGE_SIZE)
    if fresh == 0 || os_guard_page(fresh) != 0 {
        if fresh != 0 { let _ = os_unmap(fresh, FIBER_STACK_BYTES + OS_PAGE_SIZE) }
        grace_trap(__mem.ptr_of("oom"), __mem.ptr_of("failed to map fiber stack"))
    }
    fresh
}

fn rt_fiber_put_stack(stack: i64) {
    if stack == 0 { return }
    rt_fiber_pool_lock()
    let n = g_fiber_pool_len
    if n < 4 {
        if n == 0 { g_fiber_pool_0 = stack }
        else if n == 1 { g_fiber_pool_1 = stack }
        else if n == 2 { g_fiber_pool_2 = stack }
        else { g_fiber_pool_3 = stack }
        g_fiber_pool_len = n + 1
        rt_fiber_pool_unlock()
        return
    }
    rt_fiber_pool_unlock()
    let _ = os_unmap(stack, FIBER_STACK_BYTES + OS_PAGE_SIZE)
}

@inline
fn rt_copy32(dst: i64, src: i64) {
    __mem.store_i64(dst, 0, __mem.load_i64(src, 0))
    __mem.store_i64(dst, 8, __mem.load_i64(src, 8))
    __mem.store_i64(dst, 16, __mem.load_i64(src, 16))
    __mem.store_i64(dst, 24, __mem.load_i64(src, 24))
}

pub fn grace_sim_enter(seed: i64) {
    let _ = seed
    let tls = __cpu.thread_ptr()
    __mem.store_i64(tls, RT_SIM_NOW, 0)
    __mem.store_i64(tls, RT_SIM_ACTIVE, 1)
}

pub fn grace_sim_leave() {
    __mem.store_i64(__cpu.thread_ptr(), RT_SIM_ACTIVE, 0)
}

pub fn grace_clock_now_ns() -> i64 {
    let tls = __cpu.thread_ptr()
    if __mem.load_i64(tls, RT_SIM_ACTIVE) != 0 {
        return __mem.load_i64(tls, RT_SIM_NOW)
    }
    os_monotonic_ns()
}

pub fn grace_task_sleep_ns(dur_ns: i64) {
    let tls = __cpu.thread_ptr()
    let f = __mem.load_i64(tls, RT_CUR_FIBER)
    let now = __mem.load_i64(tls, RT_SIM_NOW)
    let delay = if dur_ns < 0 { 0 } else { dur_ns }
    let wake = if delay > RT_I64_MAX - now { RT_I64_MAX } else { now + delay }
    if f != 0 {
        __mem.store_i64(f, 32, wake)
        __mem.store_i64(f, 56, 1)
        let sched_sp_ptr = __mem.load_i64(f, 8)
        __cpu.fiber_swap(f, __mem.load_i64(sched_sp_ptr, 0))
        return
    }
    if __mem.load_i64(tls, RT_SIM_ACTIVE) != 0 {
        __mem.store_i64(tls, RT_SIM_NOW, wake)
    } else if delay > 0 {
        let _ = os_sleep_ns(delay)
    }
}

fn rt_fiber_trampoline() {
    let f = __mem.load_i64(__cpu.thread_ptr(), RT_CUR_FIBER)
    var res: i64 = 0
    if __mem.load_i64(f, 16) != 0 {
        res = __mem.call_closure0(f + 16)
    }
    __mem.store_i64(f, 40, res)
    __mem.store_i64(f, 48, 1)
    let sched_sp_ptr = __mem.load_i64(f, 8)
    let sched_sp = __mem.load_i64(sched_sp_ptr, 0)
    __cpu.fiber_swap(f, sched_sp)
}

fn rt_fiber_init(f: i64, sched_sp_ptr: i64, closure: i64, now_ns: i64, sched_fibers: i64, sched_count: i64) {
    let stack = rt_fiber_take_stack()
    let top = stack + OS_PAGE_SIZE + FIBER_STACK_BYTES
    __mem.memset(top - FIBER_INIT_ZERO, 0, FIBER_INIT_ZERO)
    let sp_init = os_fiber_init(top, __mem.addr_of(rt_fiber_trampoline))

    __mem.store_i64(f, 0, sp_init)
    __mem.store_i64(f, 8, sched_sp_ptr)
    if closure != 0 {
        __mem.store_i64(f, 16, __mem.load_i64(closure, 0))
        __mem.store_i64(f, 24, __mem.load_i64(closure, 8))
    } else {
        __mem.store_i64(f, 16, 0)
        __mem.store_i64(f, 24, 0)
    }
    __mem.store_i64(f, 32, now_ns)
    __mem.store_i64(f, 40, 0)
    __mem.store_i64(f, 48, 0)
    __mem.store_i64(f, 56, 0)
    __mem.store_i64(f, 64, stack)
    __mem.store_i64(f, 72, 0)
    __mem.store_i64(f, 80, 0)
    __mem.store_i64(f, 88, 0)
    __mem.store_i64(f, 96, 0)
    __mem.store_i64(f, 104, 0)
    __mem.store_i64(f, 112, sched_fibers)
    __mem.store_i64(f, 120, sched_count)
    __mem.store_i64(f, FIBER_CAP_STATE, rt_cap_snapshot_current())
    __mem.store_i64(f, 136, 0)
}

/// Deterministically races two closures `fn0` and `fn1` in virtual time,
/// returning the result of whichever fiber completes first.
pub fn grace_sim_race2(fn0: i64, fn1: i64) -> i64 {
    var sched_sp: i64 = 0
    let sched_sp_ptr = __mem.addr_of(sched_sp)
    let tls = __cpu.thread_ptr()
    let fibers = __mem.stack_alloc(2 * FIBER_STRUCT_SZ + 32)
    let caller = fibers + 2 * FIBER_STRUCT_SZ
    rt_copy32(caller, tls + RT_ARENA_CUR)
    let caller_cap = __mem.load_i64(tls, RT_CAP_STATE)
    let now_ns = __mem.load_i64(tls, RT_SIM_NOW)
    let f0 = fibers
    let f1 = fibers + FIBER_STRUCT_SZ
    rt_fiber_init(f0, sched_sp_ptr, fn0, now_ns, fibers, 2)
    rt_fiber_init(f1, sched_sp_ptr, fn1, now_ns, fibers, 2)

    let prev_fiber = __mem.load_i64(tls, RT_CUR_FIBER)
    var winner_val: i64 = 0
    var finished: i64 = 0

    while finished == 0 {
        var stepped: i64 = 0
        var i: i64 = 0
        while i < 2 {
            let fi = fibers + i * FIBER_STRUCT_SZ
            if __mem.load_i64(fi, 48) == 0 && __mem.load_i64(fi, 56) == 0 {
                __mem.store_i64(tls, RT_CUR_FIBER, fi)
                rt_copy32(tls + RT_ARENA_CUR, fi + 72)
                let fi_cap = __mem.load_i64(fi, FIBER_CAP_STATE)
                __mem.store_i64(fi, FIBER_CAP_STATE, 0)
                __mem.store_i64(tls, RT_CAP_STATE, fi_cap)
                __cpu.fiber_swap(sched_sp_ptr, __mem.load_i64(fi, 0))
                __mem.store_i64(fi, FIBER_CAP_STATE, __mem.load_i64(tls, RT_CAP_STATE))
                __mem.store_i64(tls, RT_CAP_STATE, caller_cap)
                rt_copy32(fi + 72, tls + RT_ARENA_CUR)
                stepped = 1
                if __mem.load_i64(fi, 48) != 0 {
                    winner_val = __mem.load_i64(fi, 40)
                    finished = 1
                    break
                }
            }
            i += 1
        }
        if finished != 0 { break }
        if stepped == 0 {
            var best: i64 = 0
            var best_w: i64 = 0
            var j: i64 = 0
            while j < 2 {
                let fj = fibers + j * FIBER_STRUCT_SZ
                let sl = __mem.load_i64(fj, 56)
                if __mem.load_i64(fj, 48) == 0 && (sl == 1 || sl == 3) {
                    let wj = __mem.load_i64(fj, 32)
                    if best == 0 || wj < best_w {
                        best = fj
                        best_w = wj
                    }
                }
                j += 1
            }
            if best == 0 {
                __mem.store_i64(tls, RT_CUR_FIBER, prev_fiber)
                __mem.store_i64(tls, RT_CAP_STATE, caller_cap)
                rt_copy32(tls + RT_ARENA_CUR, caller)
                rt_fiber_drop(f0)
                rt_fiber_drop(f1)
                grace_trap(__mem.ptr_of("deadlock"), __mem.ptr_of("all simulated fibers blocked on synchronization"))
            }
            if best_w > __mem.load_i64(tls, RT_SIM_NOW) {
                __mem.store_i64(tls, RT_SIM_NOW, best_w)
            }
            __mem.store_i64(best, 56, 0)
        }
    }

    __mem.store_i64(tls, RT_CUR_FIBER, prev_fiber)
    __mem.store_i64(tls, RT_CAP_STATE, caller_cap)
    rt_copy32(tls + RT_ARENA_CUR, caller)
    rt_fiber_drop(f0)
    rt_fiber_drop(f1)
    winner_val
}

/// Fast 64-bit FNV-1a + SplitMix64 string hash for generic `Map[str, V]` / `Set[str]`.
pub fn grace_str_hash(s: i64) -> i64 {
    if s == 0 { return 0 }
    var h: u64 = 14695981039346656037u64
    var p: i64 = s
    while true {
        let b = __mem.load_u8(p, 0)
        if b == 0 { break }
        h = (h ^ (b as u64)) * 1099511628211u64
        p += 1
    }
    h = (h ^ (h >> 30u64)) * 13787848793156543929u64
    h = (h ^ (h >> 27u64)) * 10723151780598845931u64
    (h ^ (h >> 31u64)) as i64
}

/// Cooperatively runs two closures `fn0` and `fn1` to completion (in virtual time
/// under `with task.deterministic(seed)` or real time otherwise), storing their
/// results at `out_pair[0]` and `out_pair[1]`.
pub fn grace_sim_all2(fn0: i64, fn1: i64, out_pair: i64) {
    var sched_sp: i64 = 0
    let sched_sp_ptr = __mem.addr_of(sched_sp)
    let tls = __cpu.thread_ptr()
    let fibers = __mem.stack_alloc(2 * FIBER_STRUCT_SZ + 32)
    let caller = fibers + 2 * FIBER_STRUCT_SZ
    rt_copy32(caller, tls + RT_ARENA_CUR)
    let caller_cap = __mem.load_i64(tls, RT_CAP_STATE)
    let sim_active = __mem.load_i64(tls, RT_SIM_ACTIVE)
    let now_ns = if sim_active != 0 { __mem.load_i64(tls, RT_SIM_NOW) } else { os_monotonic_ns() }
    if sim_active == 0 { __mem.store_i64(tls, RT_SIM_NOW, now_ns) }
    let f0 = fibers
    let f1 = fibers + FIBER_STRUCT_SZ
    rt_fiber_init(f0, sched_sp_ptr, fn0, now_ns, fibers, 2)
    rt_fiber_init(f1, sched_sp_ptr, fn1, now_ns, fibers, 2)

    let prev_fiber = __mem.load_i64(tls, RT_CUR_FIBER)
    var done_cnt: i64 = 0

    while done_cnt < 2 {
        var stepped: i64 = 0
        var i: i64 = 0
        while i < 2 {
            let fi = fibers + i * FIBER_STRUCT_SZ
            if __mem.load_i64(fi, 48) == 0 && __mem.load_i64(fi, 56) == 0 {
                __mem.store_i64(tls, RT_CUR_FIBER, fi)
                rt_copy32(tls + RT_ARENA_CUR, fi + 72)
                let fi_cap = __mem.load_i64(fi, FIBER_CAP_STATE)
                __mem.store_i64(fi, FIBER_CAP_STATE, 0)
                __mem.store_i64(tls, RT_CAP_STATE, fi_cap)
                __cpu.fiber_swap(sched_sp_ptr, __mem.load_i64(fi, 0))
                __mem.store_i64(fi, FIBER_CAP_STATE, __mem.load_i64(tls, RT_CAP_STATE))
                __mem.store_i64(tls, RT_CAP_STATE, caller_cap)
                rt_copy32(fi + 72, tls + RT_ARENA_CUR)
                stepped = 1
                if __mem.load_i64(fi, 48) != 0 {
                    done_cnt += 1
                }
            }
            i += 1
        }
        if done_cnt >= 2 { break }
        if stepped == 0 {
            var best: i64 = 0
            var best_w: i64 = 0
            var j: i64 = 0
            while j < 2 {
                let fj = fibers + j * FIBER_STRUCT_SZ
                let sl = __mem.load_i64(fj, 56)
                if __mem.load_i64(fj, 48) == 0 && (sl == 1 || sl == 3) {
                    let wj = __mem.load_i64(fj, 32)
                    if best == 0 || wj < best_w {
                        best = fj
                        best_w = wj
                    }
                }
                j += 1
            }
            if best == 0 {
                __mem.store_i64(tls, RT_CUR_FIBER, prev_fiber)
                __mem.store_i64(tls, RT_CAP_STATE, caller_cap)
                rt_copy32(tls + RT_ARENA_CUR, caller)
                rt_fiber_drop(f0)
                rt_fiber_drop(f1)
                grace_trap(__mem.ptr_of("deadlock"), __mem.ptr_of("all fibers blocked in task.all"))
            }
            let cur_now = __mem.load_i64(tls, RT_SIM_NOW)
            if best_w > cur_now {
                if sim_active == 0 { let _ = os_sleep_ns(best_w - cur_now) }
                __mem.store_i64(tls, RT_SIM_NOW, best_w)
            }
            __mem.store_i64(best, 56, 0)
        }
    }

    __mem.store_i64(out_pair, 0, __mem.load_i64(f0, 40))
    __mem.store_i64(out_pair, 8, __mem.load_i64(f1, 40))
    __mem.store_i64(tls, RT_CUR_FIBER, prev_fiber)
    __mem.store_i64(tls, RT_CAP_STATE, caller_cap)
    rt_copy32(tls + RT_ARENA_CUR, caller)
    rt_fiber_drop(f0)
    rt_fiber_drop(f1)
}

/// Runs `fn0` with a deadline of `dur_ns` nanoseconds (virtual time under
/// `with task.deterministic(seed)` or real time otherwise). Stores `(ok, result)`
/// into `out_pair`: `(1, val)` if completed in time, `(0, 0)` on timeout.
pub fn grace_sim_timeout(dur_ns: i64, fn0: i64, out_pair: i64) {
    var sched_sp: i64 = 0
    let sched_sp_ptr = __mem.addr_of(sched_sp)
    let tls = __cpu.thread_ptr()
    let fibers = __mem.stack_alloc(FIBER_STRUCT_SZ + 32)
    let caller = fibers + FIBER_STRUCT_SZ
    rt_copy32(caller, tls + RT_ARENA_CUR)
    let caller_cap = __mem.load_i64(tls, RT_CAP_STATE)
    let sim_active = __mem.load_i64(tls, RT_SIM_ACTIVE)
    let start_ns = if sim_active != 0 { __mem.load_i64(tls, RT_SIM_NOW) } else { os_monotonic_ns() }
    if sim_active == 0 { __mem.store_i64(tls, RT_SIM_NOW, start_ns) }
    let delay = if dur_ns < 0 { 0 } else { dur_ns }
    let deadline = if delay > RT_I64_MAX - start_ns { RT_I64_MAX } else { start_ns + delay }
    let f0 = fibers
    rt_fiber_init(f0, sched_sp_ptr, fn0, start_ns, fibers, 1)

    let prev_fiber = __mem.load_i64(tls, RT_CUR_FIBER)
    var ok: i64 = 0
    var res_val: i64 = 0

    while true {
        if __mem.load_i64(f0, 48) == 0 && __mem.load_i64(f0, 56) == 0 {
            __mem.store_i64(tls, RT_CUR_FIBER, f0)
            rt_copy32(tls + RT_ARENA_CUR, f0 + 72)
            let f0_cap = __mem.load_i64(f0, FIBER_CAP_STATE)
            __mem.store_i64(f0, FIBER_CAP_STATE, 0)
            __mem.store_i64(tls, RT_CAP_STATE, f0_cap)
            __cpu.fiber_swap(sched_sp_ptr, __mem.load_i64(f0, 0))
            __mem.store_i64(f0, FIBER_CAP_STATE, __mem.load_i64(tls, RT_CAP_STATE))
            __mem.store_i64(tls, RT_CAP_STATE, caller_cap)
            rt_copy32(f0 + 72, tls + RT_ARENA_CUR)
        }
        if __mem.load_i64(f0, 48) != 0 {
            ok = 1
            res_val = __mem.load_i64(f0, 40)
            break
        }
        let sl = __mem.load_i64(f0, 56)
        let cur_now = __mem.load_i64(tls, RT_SIM_NOW)
        if sl == 1 || sl == 3 {
            let wake = __mem.load_i64(f0, 32)
            if wake > deadline {
                if deadline > cur_now {
                    if sim_active == 0 { let _ = os_sleep_ns(deadline - cur_now) }
                    __mem.store_i64(tls, RT_SIM_NOW, deadline)
                }
                ok = 0
                res_val = 0
                break
            }
            if wake > cur_now {
                if sim_active == 0 { let _ = os_sleep_ns(wake - cur_now) }
                __mem.store_i64(tls, RT_SIM_NOW, wake)
            }
            __mem.store_i64(f0, 56, 0)
        } else {
            // Blocked without a wake deadline -> times out at `deadline`
            if deadline > cur_now {
                if sim_active == 0 { let _ = os_sleep_ns(deadline - cur_now) }
                __mem.store_i64(tls, RT_SIM_NOW, deadline)
            }
            ok = 0
            res_val = 0
            break
        }
    }

    __mem.store_i64(out_pair, 0, ok)
    __mem.store_i64(out_pair, 8, res_val)
    __mem.store_i64(tls, RT_CUR_FIBER, prev_fiber)
    __mem.store_i64(tls, RT_CAP_STATE, caller_cap)
    rt_copy32(tls + RT_ARENA_CUR, caller)
    rt_fiber_drop(f0)
}

fn rt_fiber_drop(f: i64) {
    let cap_st = __mem.load_i64(f, FIBER_CAP_STATE)
    if cap_st != 0 {
        __mem.store_i64(f, FIBER_CAP_STATE, 0)
        rt_cap_free_state(cap_st)
    }
    // The losing branch can be suspended in a nested `with Arena.new()`.
    var a = __mem.load_i64(f, 72 + RT_ARENA_TOP - RT_ARENA_CUR)
    while a != 0 {
        let next = __mem.load_i64(a)
        grace_arena_free(a)
        a = next
    }
    rt_fiber_put_stack(__mem.load_i64(f, 64))
}

// ===========================================================================
// 11. One-Shot Delimited Continuation Fibers (`ctl` / `resume`) & Multi-Thread Scope
// ===========================================================================
//
// CtlFrame layout (144 bytes):
//   [0]   fiber_sp
//   [8]   handler_sp
//   [16]  stack_base
//   [24]  body_fn_ptr
//   [32]  body_env_ptr
//   [40]  state        (0=running, 1=suspended_op, 2=done, 3=cancelled)
//   [48]  op_tag
//   [56]  arg0
//   [64]  arg1
//   [72]  arg2
//   [80]  arg3
//   [88]  val          (return value when done, or resume payload when resuming)
//   [96]  resumed_flag (0=fresh, 1=already_resumed)
//   [104] prev_ctl     (enclosing CtlFrame* on this thread)
//   [112] eff_id
//   [120] owner_tls
//   [128] prev_fiber   (saved RT_CUR_FIBER)
//   [136] cap_state    (saved RT_CAP_STATE pointer owned by this ctl fiber, or 0)

const CTL_CAP_STATE: i64 = 136
const CTL_FRAME_SZ: i64 = 144

// Per-thread active CtlFrame head table (lock-free fast path for thread 0)
static mut g_ctl_lock: i64    = 0
static mut g_ctl_t0_tls: i64  = 0
static mut g_ctl_t0_head: i64 = 0
static mut g_ctl_t0_mt: i64   = 0
static mut g_ctl_tbl: i64     = 0
static mut g_ctl_cap: i64     = 0
static mut g_ctl_cnt: i64     = 0

fn rt_ctl_lock_acq() {
    while __atomic.xchg(__mem.addr_of(g_ctl_lock), 1) != 0 {
        __atomic.pause()
    }
}

fn rt_ctl_lock_rel() {
    __atomic.store(__mem.addr_of(g_ctl_lock), 0, 3)
}

fn rt_ctl_slot_for(tls: i64) -> i64 {
    rt_ctl_lock_acq()
    if g_ctl_t0_tls == 0 {
        g_ctl_t0_tls = tls
        rt_ctl_lock_rel()
        return 0
    }
    if g_ctl_t0_tls == tls {
        rt_ctl_lock_rel()
        return 0
    }
    var i: i64 = 0
    while i < g_ctl_cnt {
        let p = g_ctl_tbl + i * 24
        if __mem.load_i64(p, 0) == tls {
            rt_ctl_lock_rel()
            return p
        }
        i += 1
    }
    if g_ctl_cnt >= g_ctl_cap {
        let ncap = if g_ctl_cap == 0 { 16 } else { g_ctl_cap * 2 }
        let ntbl = grace_calloc(ncap, 24)
        if g_ctl_tbl != 0 {
            __mem.memcpy(ntbl, g_ctl_tbl, g_ctl_cnt * 24)
            grace_free(g_ctl_tbl)
        }
        g_ctl_tbl = ntbl
        g_ctl_cap = ncap
    }
    let p = g_ctl_tbl + g_ctl_cnt * 24
    __mem.store_i64(p, 0, tls)
    __mem.store_i64(p, 8, 0)
    __mem.store_i64(p, 16, 0)
    g_ctl_cnt += 1
    rt_ctl_lock_rel()
    p
}

fn rt_ctl_head_get(tls: i64) -> i64 {
    if g_ctl_t0_tls != 0 && tls == g_ctl_t0_tls { return g_ctl_t0_head }
    let p = rt_ctl_slot_for(tls)
    if p == 0 { return g_ctl_t0_head }
    __mem.load_i64(p, 8)
}

fn rt_ctl_head_set(tls: i64, head: i64) {
    if g_ctl_t0_tls == 0 || tls == g_ctl_t0_tls {
        if g_ctl_t0_tls == 0 { let _ = rt_ctl_slot_for(tls) }
        if tls == g_ctl_t0_tls { g_ctl_t0_head = head; return }
    }
    let p = rt_ctl_slot_for(tls)
    if p == 0 { g_ctl_t0_head = head } else { __mem.store_i64(p, 8, head) }
}

pub fn grace_mt_enter() {
    let tls = __cpu.thread_ptr()
    let p = rt_ctl_slot_for(tls)
    if p == 0 { g_ctl_t0_mt += 1 }
    else { __mem.store_i64(p, 16, __mem.load_i64(p, 16) + 1) }
}

pub fn grace_mt_leave() {
    let tls = __cpu.thread_ptr()
    let p = rt_ctl_slot_for(tls)
    if p == 0 {
        if g_ctl_t0_mt > 0 { g_ctl_t0_mt -= 1 }
    } else {
        let cur = __mem.load_i64(p, 16)
        if cur > 0 { __mem.store_i64(p, 16, cur - 1) }
    }
}

pub fn grace_mt_is_active() -> i64 {
    let tls = __cpu.thread_ptr()
    if g_ctl_t0_tls != 0 && tls == g_ctl_t0_tls { return if g_ctl_t0_mt > 0 { 1 } else { 0 } }
    let p = rt_ctl_slot_for(tls)
    if p == 0 { return if g_ctl_t0_mt > 0 { 1 } else { 0 } }
    if __mem.load_i64(p, 16) > 0 { 1 } else { 0 }
}

pub fn grace_sim_is_active() -> i64 {
    let tls = __cpu.thread_ptr()
    if __mem.load_i64(tls, RT_SIM_ACTIVE) != 0 { 1 } else { 0 }
}

fn rt_ctl_trampoline() {
    let tls = __cpu.thread_ptr()
    let fr = rt_ctl_head_get(tls)
    var res: i64 = 0
    if __mem.load_i64(fr, 24) != 0 {
        res = __mem.call_closure0(fr + 24)
    }
    __mem.store_i64(fr, 88, res)
    __mem.store_i64(fr, 40, 2) // done
    __cpu.fiber_swap(fr, __mem.load_i64(fr, 8))
}

/// Starts a `ctl`-handled body closure on a pooled fiber stack and runs until
/// either normal completion (`state == 2`) or the first `ctl` operation (`state == 1`).
pub fn grace_ctl_start(eff_id: i64, body_closure: i64) -> i64 {
    let tls = __cpu.thread_ptr()
    let fr = grace_calloc(1, CTL_FRAME_SZ)
    let stack = rt_fiber_take_stack()
    let top = stack + OS_PAGE_SIZE + FIBER_STACK_BYTES
    __mem.memset(top - FIBER_INIT_ZERO, 0, FIBER_INIT_ZERO)
    let sp_init = os_fiber_init(top, __mem.addr_of(rt_ctl_trampoline))

    __mem.store_i64(fr, 0, sp_init)
    __mem.store_i64(fr, 16, stack)
    if body_closure != 0 {
        __mem.store_i64(fr, 24, __mem.load_i64(body_closure, 0))
        __mem.store_i64(fr, 32, __mem.load_i64(body_closure, 8))
    }
    __mem.store_i64(fr, 40, 0)
    __mem.store_i64(fr, 96, 0)
    let prev = rt_ctl_head_get(tls)
    __mem.store_i64(fr, 104, prev)
    __mem.store_i64(fr, 112, eff_id)
    __mem.store_i64(fr, 120, tls)
    rt_ctl_head_set(tls, fr)

    let host_cap = __mem.load_i64(tls, RT_CAP_STATE)
    let body_cap = rt_cap_snapshot_current()
    __mem.store_i64(fr, CTL_CAP_STATE, 0)
    __mem.store_i64(tls, RT_CAP_STATE, body_cap)
    __cpu.fiber_swap(fr + 8, __mem.load_i64(fr, 0))
    __mem.store_i64(fr, CTL_CAP_STATE, __mem.load_i64(tls, RT_CAP_STATE))
    __mem.store_i64(tls, RT_CAP_STATE, host_cap)
    fr
}

/// Suspends the current fiber at a `ctl` effect operation, transferring control to
/// the nearest enclosing handler for `eff_id`. Returns the value passed to `resume(v)`.
pub fn grace_ctl_perform(eff_id: i64, op_tag: i64, a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {
    let tls = __cpu.thread_ptr()
    var fr = rt_ctl_head_get(tls)
    while fr != 0 && __mem.load_i64(fr, 112) != eff_id {
        fr = __mem.load_i64(fr, 104)
    }
    if fr == 0 {
        grace_trap(__mem.ptr_of("unhandled_effect"), __mem.ptr_of("unhandled `ctl` algebraic effect operation"))
    }
    __mem.store_i64(fr, 48, op_tag)
    __mem.store_i64(fr, 56, a0)
    __mem.store_i64(fr, 64, a1)
    __mem.store_i64(fr, 72, a2)
    __mem.store_i64(fr, 80, a3)
    __mem.store_i64(fr, 96, 0)
    __mem.store_i64(fr, 40, 1) // suspended_op
    __cpu.fiber_swap(fr, __mem.load_i64(fr, 8))
    __mem.load_i64(fr, 88)
}

/// Resumes a suspended one-shot continuation with `val`. Traps if resumed twice!
pub fn grace_ctl_resume(fr: i64, val: i64) -> i64 {
    if fr == 0 {
        grace_trap(__mem.ptr_of("continuation_already_resumed"), __mem.ptr_of("attempted to resume null continuation"))
    }
    if __mem.load_i64(fr, 96) != 0 || __mem.load_i64(fr, 40) != 1 {
        grace_trap(__mem.ptr_of("continuation_already_resumed"), __mem.ptr_of("one-shot continuation was already resumed"))
    }
    __mem.store_i64(fr, 96, 1)
    __mem.store_i64(fr, 88, val)
    __mem.store_i64(fr, 40, 0)
    let tls = __cpu.thread_ptr()
    let host_cap = __mem.load_i64(tls, RT_CAP_STATE)
    let body_cap = __mem.load_i64(fr, CTL_CAP_STATE)
    __mem.store_i64(fr, CTL_CAP_STATE, 0)
    __mem.store_i64(tls, RT_CAP_STATE, body_cap)
    __cpu.fiber_swap(fr + 8, __mem.load_i64(fr, 0))
    __mem.store_i64(fr, CTL_CAP_STATE, __mem.load_i64(tls, RT_CAP_STATE))
    __mem.store_i64(tls, RT_CAP_STATE, host_cap)
    __mem.load_i64(fr, 40)
}

/// Cleans up a completed or cancelled `ctl` frame, popping it from the thread stack
/// and returning its fiber stack to the global pool.
pub fn grace_ctl_finish(fr: i64) {
    if fr == 0 { return }
    let cap_st = __mem.load_i64(fr, CTL_CAP_STATE)
    if cap_st != 0 {
        __mem.store_i64(fr, CTL_CAP_STATE, 0)
        rt_cap_free_state(cap_st)
    }
    let tls = __mem.load_i64(fr, 120)
    let prev = __mem.load_i64(fr, 104)
    let head = rt_ctl_head_get(tls)
    if head == fr {
        rt_ctl_head_set(tls, prev)
    } else {
        var cur = head
        while cur != 0 {
            let nxt = __mem.load_i64(cur, 104)
            if nxt == fr {
                __mem.store_i64(cur, 104, prev)
                break
            }
            cur = nxt
        }
    }
    let stack = __mem.load_i64(fr, 16)
    if stack != 0 { rt_fiber_put_stack(stack) }
    grace_free(fr)
}

pub fn grace_ctl_state(fr: i64) -> i64 { __mem.load_i64(fr, 40) }
pub fn grace_ctl_op(fr: i64) -> i64 { __mem.load_i64(fr, 48) }
pub fn grace_ctl_arg(fr: i64, idx: i64) -> i64 { __mem.load_i64(fr, 56 + idx * 8) }
pub fn grace_ctl_val(fr: i64) -> i64 { __mem.load_i64(fr, 88) }
pub fn grace_ctl_resumed(fr: i64) -> i64 { __mem.load_i64(fr, 96) }

/// Races two closures returning `(ok: 0|1, val: i64)` (where `ok == 1` means Ok and `ok == 0` means Err).
/// Returns the FIRST `Ok` value (`out_pair = (1, val)`), waiting for the second if the first fails!
/// If both return `Err`, stores `(0, last_err)`.
pub fn grace_sim_race_ok2(fn0: i64, fn1: i64, out_pair: i64) {
    var sched_sp: i64 = 0
    let sched_sp_ptr = __mem.addr_of(sched_sp)
    let tls = __cpu.thread_ptr()
    let fibers = __mem.stack_alloc(2 * FIBER_STRUCT_SZ + 32)
    let caller = fibers + 2 * FIBER_STRUCT_SZ
    rt_copy32(caller, tls + RT_ARENA_CUR)
    let caller_cap = __mem.load_i64(tls, RT_CAP_STATE)
    let sim_active = __mem.load_i64(tls, RT_SIM_ACTIVE)
    let now_ns = if sim_active != 0 { __mem.load_i64(tls, RT_SIM_NOW) } else { os_monotonic_ns() }
    if sim_active == 0 { __mem.store_i64(tls, RT_SIM_NOW, now_ns) }
    let f0 = fibers
    let f1 = fibers + FIBER_STRUCT_SZ
    rt_fiber_init(f0, sched_sp_ptr, fn0, now_ns, fibers, 2)
    rt_fiber_init(f1, sched_sp_ptr, fn1, now_ns, fibers, 2)

    let prev_fiber = __mem.load_i64(tls, RT_CUR_FIBER)
    var done_cnt: i64 = 0
    var got_ok: i64 = 0
    var res_val: i64 = 0

    while done_cnt < 2 && got_ok == 0 {
        var stepped: i64 = 0
        var i: i64 = 0
        while i < 2 {
            let fi = fibers + i * FIBER_STRUCT_SZ
            if __mem.load_i64(fi, 48) == 0 && __mem.load_i64(fi, 56) == 0 {
                __mem.store_i64(tls, RT_CUR_FIBER, fi)
                rt_copy32(tls + RT_ARENA_CUR, fi + 72)
                let fi_cap = __mem.load_i64(fi, FIBER_CAP_STATE)
                __mem.store_i64(fi, FIBER_CAP_STATE, 0)
                __mem.store_i64(tls, RT_CAP_STATE, fi_cap)
                __cpu.fiber_swap(sched_sp_ptr, __mem.load_i64(fi, 0))
                __mem.store_i64(fi, FIBER_CAP_STATE, __mem.load_i64(tls, RT_CAP_STATE))
                __mem.store_i64(tls, RT_CAP_STATE, caller_cap)
                rt_copy32(fi + 72, tls + RT_ARENA_CUR)
                stepped = 1
                if __mem.load_i64(fi, 48) != 0 {
                    done_cnt += 1
                    let rpair = __mem.load_i64(fi, 40)
                    if rpair != 0 && __mem.load_i64(rpair, 0) != 0 {
                        got_ok = 1
                        res_val = __mem.load_i64(rpair, 8)
                        break
                    } else if rpair != 0 {
                        res_val = __mem.load_i64(rpair, 8)
                    }
                }
            }
            i += 1
        }
        if got_ok != 0 || done_cnt >= 2 { break }
        if stepped == 0 {
            var best: i64 = 0
            var best_w: i64 = 0
            var j: i64 = 0
            while j < 2 {
                let fj = fibers + j * FIBER_STRUCT_SZ
                let sl = __mem.load_i64(fj, 56)
                if __mem.load_i64(fj, 48) == 0 && (sl == 1 || sl == 3) {
                    let wj = __mem.load_i64(fj, 32)
                    if best == 0 || wj < best_w { best = fj; best_w = wj }
                }
                j += 1
            }
            if best == 0 { break }
            let cur_now = __mem.load_i64(tls, RT_SIM_NOW)
            if best_w > cur_now {
                if sim_active == 0 { let _ = os_sleep_ns(best_w - cur_now) }
                __mem.store_i64(tls, RT_SIM_NOW, best_w)
            }
            __mem.store_i64(best, 56, 0)
        }
    }

    __mem.store_i64(out_pair, 0, got_ok)
    __mem.store_i64(out_pair, 8, res_val)
    __mem.store_i64(tls, RT_CUR_FIBER, prev_fiber)
    __mem.store_i64(tls, RT_CAP_STATE, caller_cap)
    rt_copy32(tls + RT_ARENA_CUR, caller)
    rt_fiber_drop(f0)
    rt_fiber_drop(f1)
}

// ===========================================================================
// 19. Zero-Allocation `.rodata` Precompiled Regex Bytecode Matcher (`re"..."`)
// ===========================================================================
// Header (4B): [flags (bit0=^, bit1=$), n_ops_lo, n_ops_hi, 0]
// Ops (4B each): [op, a, b, 0]
//   1=CHAR(a)  2=ANY  3=RANGE(a..b)  4=SPLIT(pc+1, (a<<8)|b)  5=JMP((a<<8)|b)
//   6=MATCH    7=BUILTIN_CLASS(a: 1=\d 2=\w 3=\s 4=\D 5=\W 6=\S)
//   8=CCLASS(neg=a, nranges=b) followed by b slots of [9, lo, hi, 0]

fn rt_re_match_builtin(cls: i64, ch: i64) -> i64 {
    if cls == 1 { return if ch >= 48 && ch <= 57 { 1 } else { 0 } }
    if cls == 2 { return if (ch >= 48 && ch <= 57) || (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || ch == 95 { 1 } else { 0 } }
    if cls == 3 { return if ch == 32 || ch == 9 || ch == 10 || ch == 13 { 1 } else { 0 } }
    if cls == 4 { return if ch >= 48 && ch <= 57 { 0 } else { 1 } }
    if cls == 5 { return if (ch >= 48 && ch <= 57) || (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || ch == 95 { 0 } else { 1 } }
    if cls == 6 { return if ch == 32 || ch == 9 || ch == 10 || ch == 13 { 0 } else { 1 } }
    0
}

fn rt_re_set_has(b0: i64, b1: i64, b2: i64, b3: i64, pc: i64) -> i64 {
    if pc < 0 || pc >= 256 { return 0 }
    if pc < 64 { return if (b0 & (1 << pc)) != 0 { 1 } else { 0 } }
    if pc < 128 { return if (b1 & (1 << (pc - 64))) != 0 { 1 } else { 0 } }
    if pc < 192 { return if (b2 & (1 << (pc - 128))) != 0 { 1 } else { 0 } }
    if (b3 & (1 << (pc - 192))) != 0 { 1 } else { 0 }
}

pub fn grace_regex_ro_is_match(bc_ptr: i64, bc_len: i64, s: i64) -> i64 {
    if bc_ptr == 0 || bc_len < 4 || s == 0 { return 0 }
    let flags = __mem.load_u8(bc_ptr, 0)
    let n_ops = __mem.load_u8(bc_ptr, 1) | (__mem.load_u8(bc_ptr, 2) << 8)
    if n_ops <= 0 || n_ops > 256 { return 0 }
    let anch_start = (flags & 1) != 0
    let anch_end = (flags & 2) != 0
    let slen = rt_cstr_len(s)

    var start: i64 = 0
    let max_start = if anch_start { 0 } else { slen }
    while start <= max_start {
        var c0: i64 = 1
        var c1: i64 = 0
        var c2: i64 = 0
        var c3: i64 = 0
        // Epsilon closure on initial state 0
        var changed: i64 = 1
        while changed != 0 {
            changed = 0
            var pc: i64 = 0
            while pc < n_ops {
                if rt_re_set_has(c0, c1, c2, c3, pc) != 0 {
                    let off = 4 + pc * 4
                    let op = __mem.load_u8(bc_ptr, off)
                    if op == 4 || op == 5 {
                        let a = __mem.load_u8(bc_ptr, off + 1)
                        let b = __mem.load_u8(bc_ptr, off + 2)
                        let tgt = (a << 8) | b
                        if tgt >= 0 && tgt < n_ops && rt_re_set_has(c0, c1, c2, c3, tgt) == 0 {
                            if tgt < 64 { c0 = c0 | (1 << tgt) }
                            else if tgt < 128 { c1 = c1 | (1 << (tgt - 64)) }
                            else if tgt < 192 { c2 = c2 | (1 << (tgt - 128)) }
                            else { c3 = c3 | (1 << (tgt - 192)) }
                            changed = 1
                        }
                        if op == 4 && pc + 1 < n_ops && rt_re_set_has(c0, c1, c2, c3, pc + 1) == 0 {
                            let np = pc + 1
                            if np < 64 { c0 = c0 | (1 << np) }
                            else if np < 128 { c1 = c1 | (1 << (np - 64)) }
                            else if np < 192 { c2 = c2 | (1 << (np - 128)) }
                            else { c3 = c3 | (1 << (np - 192)) }
                            changed = 1
                        }
                    }
                }
                pc += 1
            }
        }
        var pos = start
        while true {
            // Check accept state
            var pc_chk: i64 = 0
            while pc_chk < n_ops {
                if rt_re_set_has(c0, c1, c2, c3, pc_chk) != 0 && __mem.load_u8(bc_ptr, 4 + pc_chk * 4) == 6 {
                    if !anch_end || pos == slen { return 1 }
                }
                pc_chk += 1
            }
            if pos >= slen { break }
            let ch = __mem.load_u8(s, pos)
            var n0: i64 = 0
            var n1: i64 = 0
            var n2: i64 = 0
            var n3: i64 = 0
            var pc: i64 = 0
            while pc < n_ops {
                if rt_re_set_has(c0, c1, c2, c3, pc) != 0 {
                    let off = 4 + pc * 4
                    let op = __mem.load_u8(bc_ptr, off)
                    var hit: i64 = 0
                    var next_pc = pc + 1
                    if op == 1 {
                        if ch == __mem.load_u8(bc_ptr, off + 1) { hit = 1 }
                    } else if op == 2 {
                        if ch != 10 { hit = 1 }
                    } else if op == 3 {
                        if ch >= __mem.load_u8(bc_ptr, off + 1) && ch <= __mem.load_u8(bc_ptr, off + 2) { hit = 1 }
                    } else if op == 7 {
                        hit = rt_re_match_builtin(__mem.load_u8(bc_ptr, off + 1), ch)
                    } else if op == 8 {
                        let neg = __mem.load_u8(bc_ptr, off + 1)
                        let nr = __mem.load_u8(bc_ptr, off + 2)
                        var matched_r: i64 = 0
                        var ri: i64 = 0
                        while ri < nr {
                            let roff = 4 + (pc + 1 + ri) * 4
                            if ch >= __mem.load_u8(bc_ptr, roff + 1) && ch <= __mem.load_u8(bc_ptr, roff + 2) {
                                matched_r = 1
                                break
                            }
                            ri += 1
                        }
                        hit = if neg != 0 { 1 - matched_r } else { matched_r }
                        next_pc = pc + 1 + nr
                    }
                    if hit != 0 && next_pc < n_ops {
                        if next_pc < 64 { n0 = n0 | (1 << next_pc) }
                        else if next_pc < 128 { n1 = n1 | (1 << (next_pc - 64)) }
                        else if next_pc < 192 { n2 = n2 | (1 << (next_pc - 128)) }
                        else { n3 = n3 | (1 << (next_pc - 192)) }
                    }
                }
                pc += 1
            }
            if n0 == 0 && n1 == 0 && n2 == 0 && n3 == 0 { break }
            c0 = n0; c1 = n1; c2 = n2; c3 = n3
            // Epsilon closure on next state set
            changed = 1
            while changed != 0 {
                changed = 0
                pc = 0
                while pc < n_ops {
                    if rt_re_set_has(c0, c1, c2, c3, pc) != 0 {
                        let off = 4 + pc * 4
                        let op = __mem.load_u8(bc_ptr, off)
                        if op == 4 || op == 5 {
                            let a = __mem.load_u8(bc_ptr, off + 1)
                            let b = __mem.load_u8(bc_ptr, off + 2)
                            let tgt = (a << 8) | b
                            if tgt >= 0 && tgt < n_ops && rt_re_set_has(c0, c1, c2, c3, tgt) == 0 {
                                if tgt < 64 { c0 = c0 | (1 << tgt) }
                                else if tgt < 128 { c1 = c1 | (1 << (tgt - 64)) }
                                else if tgt < 192 { c2 = c2 | (1 << (tgt - 128)) }
                                else { c3 = c3 | (1 << (tgt - 192)) }
                                changed = 1
                            }
                            if op == 4 && pc + 1 < n_ops && rt_re_set_has(c0, c1, c2, c3, pc + 1) == 0 {
                                let np = pc + 1
                                if np < 64 { c0 = c0 | (1 << np) }
                                else if np < 128 { c1 = c1 | (1 << (np - 64)) }
                                else if np < 192 { c2 = c2 | (1 << (np - 128)) }
                                else { c3 = c3 | (1 << (np - 192)) }
                                changed = 1
                            }
                        }
                    }
                    pc += 1
                }
            }
            pos += 1
        }
        start += 1
    }
    0
}

// ===========================================================================
// 20. Attenuated Capability Allowlist Stacks (`env.allow_keys`, `proc.allow_bins`, `net.allow_hosts`)
// ===========================================================================
// Non-escalatable intersection stack: a key/bin/host is permitted ONLY if it
// appears in EVERY active enclosing frame (child scopes can only narrow!).
// The optional state pointer lives in this thread's TLS record. Depth is the
// vector length. An inactive check is one load of that pointer. There is no
// shared registry, so a trap during allocation cannot re-enter a lock.
// `grace_thread_spawn` copies the parent's active frames; the copy is released
// when the thread returns.

const CAP_ENV_STK: i64    = 0
const CAP_PROC_STK: i64   = 8
const CAP_NET_STK: i64    = 16
const CAP_STATE_SIZE: i64 = 24

fn rt_cap_csv_contains(csv_ptr: i64, item_ptr: i64) -> i64 {
    if csv_ptr == 0 || item_ptr == 0 { return 0 }
    let clen = rt_cstr_len(csv_ptr)
    let ilen = rt_cstr_len(item_ptr)
    if clen == 0 || ilen == 0 { return 0 }
    var pos: i64 = 0
    while pos <= clen {
        var end = pos
        while end < clen && __mem.load_u8(csv_ptr, end) != 44 { end += 1 }
        // Trim leading/trailing spaces
        var s = pos
        var e = end
        while s < e && __mem.load_u8(csv_ptr, s) == 32 { s += 1 }
        while e > s && __mem.load_u8(csv_ptr, e - 1) == 32 { e -= 1 }
        let tlen = e - s
        if tlen == 1 && __mem.load_u8(csv_ptr, s) == 42 { return 1 } // "*" wildcard
        if tlen == ilen {
            var eq: i64 = 1
            var k: i64 = 0
            while k < ilen {
                if __mem.load_u8(csv_ptr, s + k) != __mem.load_u8(item_ptr, k) { eq = 0; break }
                k += 1
            }
            if eq != 0 { return 1 }
        }
        pos = end + 1
    }
    0
}

fn rt_cap_dup_cstr(p: i64) -> i64 {
    if p == 0 { return 0 }
    let n = rt_cstr_len(p)
    let dst = grace_alloc(n + 1)
    var i: i64 = 0
    while i < n {
        __mem.store_u8(dst, i, __mem.load_u8(p, i))
        i += 1
    }
    __mem.store_u8(dst, n, 0)
    dst
}

fn rt_cap_slot() -> i64 {
    let tls = __cpu.thread_ptr()
    if tls == 0 { return 0 }
    tls + RT_CAP_STATE
}

fn rt_cap_current() -> i64 {
    let slot = rt_cap_slot()
    if slot == 0 { return 0 }
    __mem.load_i64(slot, 0)
}

fn rt_cap_store(st: i64) {
    let slot = rt_cap_slot()
    if slot == 0 { return }
    __mem.store_i64(slot, 0, st)
}

fn rt_cap_new_state() -> i64 {
    let st = grace_calloc(1, CAP_STATE_SIZE)
    __mem.store_i64(st, CAP_ENV_STK, grace_vec_new())
    __mem.store_i64(st, CAP_PROC_STK, grace_vec_new())
    __mem.store_i64(st, CAP_NET_STK, grace_vec_new())
    st
}

fn rt_cap_ensure() -> i64 {
    let slot = rt_cap_slot()
    if slot == 0 {
        grace_trap(__mem.ptr_of("capability_denied"), __mem.ptr_of("capability stack requires initialized thread-local storage"))
    }
    let have = __mem.load_i64(slot, 0)
    if have != 0 { return have }
    let st = rt_cap_new_state()
    __mem.store_i64(slot, 0, st)
    st
}

fn rt_cap_free_frames(stk: i64) {
    if stk == 0 { return }
    let n = grace_vec_len(stk)
    var i: i64 = 0
    while i < n {
        let s = grace_vec_get_unchecked(stk, i)
        if s != 0 { grace_free(s) }
        i += 1
    }
    grace_vec_free(stk)
}

fn rt_cap_free_state(st: i64) {
    if st == 0 { return }
    rt_cap_free_frames(__mem.load_i64(st, CAP_ENV_STK))
    rt_cap_free_frames(__mem.load_i64(st, CAP_PROC_STK))
    rt_cap_free_frames(__mem.load_i64(st, CAP_NET_STK))
    grace_free(st)
}

fn rt_cap_copy_stack(src: i64) -> i64 {
    let dst = grace_vec_new()
    if src == 0 { return dst }
    let n = grace_vec_len(src)
    var i: i64 = 0
    while i < n {
        grace_vec_push(dst, rt_cap_dup_cstr(grace_vec_get_unchecked(src, i)))
        i += 1
    }
    dst
}

fn rt_cap_stack_len(st: i64, off: i64) -> i64 {
    if st == 0 { return 0 }
    grace_vec_len(__mem.load_i64(st, off))
}

fn rt_cap_snapshot_current() -> i64 {
    let src = rt_cap_current()
    if src == 0 { return 0 }
    if rt_cap_stack_len(src, CAP_ENV_STK) == 0 && rt_cap_stack_len(src, CAP_PROC_STK) == 0 && rt_cap_stack_len(src, CAP_NET_STK) == 0 {
        return 0
    }
    let dst = grace_calloc(1, CAP_STATE_SIZE)
    __mem.store_i64(dst, CAP_ENV_STK, rt_cap_copy_stack(__mem.load_i64(src, CAP_ENV_STK)))
    __mem.store_i64(dst, CAP_PROC_STK, rt_cap_copy_stack(__mem.load_i64(src, CAP_PROC_STK)))
    __mem.store_i64(dst, CAP_NET_STK, rt_cap_copy_stack(__mem.load_i64(src, CAP_NET_STK)))
    dst
}

fn rt_cap_adopt(snap: i64) {
    if snap == 0 { return }
    let slot = rt_cap_slot()
    if slot == 0 {
        rt_cap_free_state(snap)
        grace_trap(__mem.ptr_of("capability_denied"), __mem.ptr_of("capability stack requires initialized thread-local storage"))
    }
    let old = __mem.load_i64(slot, 0)
    __mem.store_i64(slot, 0, snap)
    if old != 0 && old != snap { rt_cap_free_state(old) }
}

fn rt_cap_release_current() {
    let st = rt_cap_current()
    rt_cap_store(0)
    rt_cap_free_state(st)
}

fn rt_cap_drop_if_idle(st: i64) {
    if st == 0 { return }
    if rt_cap_stack_len(st, CAP_ENV_STK) != 0 || rt_cap_stack_len(st, CAP_PROC_STK) != 0 || rt_cap_stack_len(st, CAP_NET_STK) != 0 {
        return
    }
    rt_cap_store(0)
    rt_cap_free_state(st)
}

fn rt_cap_push(stk_off: i64, csv: i64) {
    let st = rt_cap_ensure()
    let stk = __mem.load_i64(st, stk_off)
    grace_vec_push(stk, rt_cap_dup_cstr(csv))
}

fn rt_cap_pop(stk_off: i64) {
    let st = rt_cap_current()
    if st == 0 { return }
    let stk = __mem.load_i64(st, stk_off)
    if grace_vec_len(stk) <= 0 { return }
    let s = grace_vec_pop(stk)
    if s != 0 { grace_free(s) }
    rt_cap_drop_if_idle(st)
}

fn rt_cap_check(stk_off: i64, item: i64) -> i64 {
    let st = rt_cap_current()
    if st == 0 { return 1 }
    let stk = __mem.load_i64(st, stk_off)
    let depth = grace_vec_len(stk)
    if depth == 0 { return 1 }
    var i: i64 = 0
    while i < depth {
        if rt_cap_csv_contains(grace_vec_get_unchecked(stk, i), item) == 0 { return 0 }
        i += 1
    }
    1
}

pub fn grace_cap_env_push(keys_csv: i64) { rt_cap_push(CAP_ENV_STK, keys_csv) }
pub fn grace_cap_env_pop() { rt_cap_pop(CAP_ENV_STK) }
pub fn grace_cap_env_check(key_ptr: i64) -> i64 { rt_cap_check(CAP_ENV_STK, key_ptr) }

pub fn grace_cap_proc_push(bins_csv: i64) { rt_cap_push(CAP_PROC_STK, bins_csv) }
pub fn grace_cap_proc_pop() { rt_cap_pop(CAP_PROC_STK) }
pub fn grace_cap_proc_check(bin_ptr: i64) -> i64 { rt_cap_check(CAP_PROC_STK, bin_ptr) }

pub fn grace_cap_net_push(hosts_csv: i64) { rt_cap_push(CAP_NET_STK, hosts_csv) }
pub fn grace_cap_net_pop() { rt_cap_pop(CAP_NET_STK) }
pub fn grace_cap_net_check(host_ptr: i64) -> i64 { rt_cap_check(CAP_NET_STK, host_ptr) }

pub fn grace_cap_snapshot() -> i64 { rt_cap_snapshot_current() }
pub fn grace_cap_free(st: i64) { rt_cap_free_state(st) }

pub fn grace_cap_swap(next: i64) -> i64 {
    let slot = rt_cap_slot()
    if slot == 0 {
        if next != 0 {
            rt_cap_free_state(next)
            grace_trap(__mem.ptr_of("capability_denied"), __mem.ptr_of("capability stack requires initialized thread-local storage"))
        }
        return 0
    }
    let prev = __mem.load_i64(slot, 0)
    __mem.store_i64(slot, 0, next)
    prev
}
