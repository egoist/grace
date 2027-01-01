//! Native runtime primitives for macOS. All OS calls go through
//! fixed-arity libSystem entry points. The Mach-O linker adds the C symbol prefix.

use std.rt_alloc.{grace_rt_set_args, grace_trap}
use std.rt_arch.{ARCH_ARM64}

extern "C" {
    fn mmap(addr: i64, len: i64, prot: i64, flags: i64, fd: i64, offset: i64) -> i64
    fn munmap(addr: i64, len: i64) -> i64
    fn madvise(addr: i64, len: i64, advice: i64) -> i64
    fn mprotect(addr: i64, len: i64, prot: i64) -> i64
    fn write(fd: i64, buf: i64, len: i64) -> i64
    fn __error() -> i64
    fn arc4random_buf(buf: i64, len: i64)
    fn _exit(code: i64)
    fn clock_gettime_nsec_np(clock_id: i64) -> i64
    fn nanosleep(req: i64, rem: i64) -> i64
    fn sched_yield() -> i64
    fn __ulock_wait(op: i64, addr: i64, value: i64, timeout: i64) -> i64
    fn __ulock_wake(op: i64, addr: i64, value: i64) -> i64
    fn pthread_threadid_np(thread: i64, tid: i64) -> i64
    fn pthread_attr_init(attr: i64) -> i64
    fn pthread_attr_setstacksize(attr: i64, size: i64) -> i64
    fn pthread_attr_destroy(attr: i64) -> i64
    fn pthread_create(thread: i64, attr: i64, start: i64, arg: i64) -> i64
    fn pthread_join(thread: i64, result: i64) -> i64
    fn pthread_key_create(key: i64, dtor: i64) -> i64
    fn pthread_setspecific(key: i64, val: i64) -> i64
    fn pthread_getspecific(key: i64) -> i64
}

// Intel macOS uses 4 KiB pages and Apple Silicon uses 16 KiB pages.
pub const OS_PAGE_SIZE: i64 = 4096 + 12288 * ARCH_ARM64
const PROT_NONE: i64 = 0
const PROT_READ: i64 = 1
const PROT_WRITE: i64 = 2
const MAP_PRIVATE: i64 = 0x0002
const MAP_ANON: i64 = 0x1000
const EINTR: i64 = 4
const ETIMEDOUT: i64 = 60
const CLOCK_MONOTONIC: i64 = 6

// Only the low 32 bits hold the result of a C int function.
fn darwin_int(x: i64) -> i64 { (x << 32) >> 32 }

static mut g_darwin_tls_key: i64 = 0
static mut g_darwin_tls_ready: i64 = 0
static mut g_darwin_main_tls: i64 = 0

// Restores the current thread's Grace TLS pointer when C code calls back into a
// Grace `extern "C" fn` or `@export` function after clobbering callee-saved x28 / R15.
// Must never allocate or read `__cpu.thread_ptr()`.
@noinline
pub fn grace_darwin_tls_get() -> i64 {
    if g_darwin_tls_ready != 0 {
        let p = pthread_getspecific(g_darwin_tls_key)
        if p != 0 { return p }
    }
    g_darwin_main_tls
}

pub fn os_init_args(argc: i64, argv: i64, envp: i64) {
    let tls = __cpu.thread_ptr()
    g_darwin_main_tls = tls
    if g_darwin_tls_ready == 0 {
        let key_slot = __mem.stack_alloc(8)
        __mem.store_i64(key_slot, 0, 0)
        if darwin_int(pthread_key_create(key_slot, 0)) == 0 {
            let key = __mem.load_i64(key_slot, 0)
            g_darwin_tls_key = key
            g_darwin_tls_ready = 1
            let _ = pthread_setspecific(key, tls)
        }
    }
    let _ = grace_darwin_tls_get()
    grace_rt_set_args(argc, argv, envp)
}

pub fn os_set_thread_ptr(base: i64) -> i64 {
    __cpu.set_thread_ptr(base)
    if g_darwin_tls_ready != 0 {
        let _ = pthread_setspecific(g_darwin_tls_key, base)
    }
    0
}

pub fn os_map(bytes: i64) -> i64 {
    if bytes <= 0 { return 0 }
    let base = mmap(0, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0)
    if base == -1 { return 0 }
    base
}

pub fn os_map_sparse(bytes: i64) -> i64 { os_map(bytes) }

// The pages stay mapped. Their contents may be lost and they no longer count as used.
pub fn os_sparse(base: i64, bytes: i64) { os_discard(base, bytes) }

pub fn os_discard(base: i64, bytes: i64) {
    // Apple silicon has 16 KiB pages
    let from = (base + 16383) & ~16383
    let end = (base + bytes) & ~16383
    if end > from { let _ = madvise(from, end - from, 7) } // MADV_FREE_REUSABLE
}

pub fn os_unmap(base: i64, bytes: i64) -> i64 {
    if base == 0 || bytes <= 0 { return 0 }
    darwin_int(munmap(base, bytes))
}

pub fn os_remap(base: i64, old_bytes: i64, new_bytes: i64) -> i64 {
    // Darwin has no mremap. Leave the original mapping for grace_realloc to copy.
    0
}

pub fn os_guard_page(base: i64) -> i64 {
    darwin_int(mprotect(base, OS_PAGE_SIZE, PROT_NONE))
}

pub fn os_write_all(fd: i64, ptr: i64, len: i64) -> i64 {
    if ptr == 0 || len <= 0 { return 0 }
    var off: i64 = 0
    while off < len {
        // Darwin rejects individual writes larger than INT_MAX.
        var size = len - off
        if size > 0x7FFFFFFF { size = 0x7FFFFFFF }
        let n = write(fd, ptr + off, size)
        if n < 0 {
            let err = __mem.load_i32(__error(), 0)
            if err == EINTR { continue }
            return 0 - err
        }
        if n == 0 { break }
        off += n
    }
    off
}

pub fn os_getrandom(ptr: i64, len: i64) -> i64 {
    if ptr == 0 || len <= 0 { return 0 }
    arc4random_buf(ptr, len)
    len
}

pub fn os_exit(code: i64) { while true { _exit(code) } }
pub fn os_has_arm64_sha2() -> bool { ARCH_ARM64 != 0 }

pub fn os_monotonic_ns() -> i64 { clock_gettime_nsec_np(CLOCK_MONOTONIC) }

pub fn os_sleep_ns(ns: i64) -> i64 {
    if ns <= 0 { return 0 }
    let ts = __mem.stack_alloc(16)
    __mem.store_i64(ts, 0, ns / 1000000000)
    __mem.store_i64(ts, 8, ns % 1000000000)
    // nanosleep permits the remainder to overwrite the requested interval.
    while darwin_int(nanosleep(ts, ts)) != 0 {
        let err = __mem.load_i32(__error(), 0)
        if err != EINTR { return 0 - err }
    }
    0
}

// The shared locks compare only the low 32 bits of an aligned word. Use the
// process-private operation with no timeout and return errors directly.
const UL_COMPARE_AND_WAIT: i64 = 1
const ULF_WAKE_ALL: i64 = 0x100
const ULF_NO_ERRNO: i64 = 0x01000000

pub fn os_futex_wait(ptr: i64, expected: i64) -> i64 {
    let op = UL_COMPARE_AND_WAIT | ULF_NO_ERRNO
    darwin_int(__ulock_wait(op, ptr, expected & 0xFFFFFFFF, 0))
}

/// Sleeps up to `timeout_ns` nanoseconds if `*(u32 *)ptr == expected`.
/// Returns `1` if the wait timed out, `0` if woken/changed/interrupted.
pub fn os_futex_wait_ns(ptr: i64, expected: i64, timeout_ns: i64) -> i64 {
    if timeout_ns <= 0 { return 1 }
    var us = (timeout_ns - 1) / 1000 + 1
    if us > 0xFFFFFFFF { us = 0xFFFFFFFF }
    let op = UL_COMPARE_AND_WAIT | ULF_NO_ERRNO
    let rc = darwin_int(__ulock_wait(op, ptr, expected & 0xFFFFFFFF, us))
    if rc == 0 - ETIMEDOUT { return 1 }
    0
}

pub fn os_futex_wake(ptr: i64, count: i64) -> i64 {
    var op = UL_COMPARE_AND_WAIT | ULF_NO_ERRNO
    if count > 1 { op = op | ULF_WAKE_ALL }
    darwin_int(__ulock_wake(op, ptr, 0))
}

pub fn os_thread_id() -> i64 {
    let tid = __mem.stack_alloc(8)
    if darwin_int(pthread_threadid_np(0, tid)) != 0 { return 0 }
    __mem.load_i64(tid, 0)
}

pub fn os_yield() { let _ = sched_yield() }

// Preserve libSystem's x28 (ARM64) or R15 (x64) across the Grace entry.
// The shared entry initializes the TLS record and stores the closure result.
fn darwin_thread_start(h: i64) -> i64 {
    let saved = __cpu.thread_ptr()
    let _ = os_set_thread_ptr(h + 40)
    let _ = pthread_threadid_np(0, h)
    let result = __mem.call_fn_ptr1(__mem.load_i64(h, 32), h)
    if g_darwin_tls_ready != 0 { let _ = pthread_setspecific(g_darwin_tls_key, 0) }
    __cpu.set_thread_ptr(saved)
    result
}

pub fn os_thread_spawn(h: i64, entry: i64) -> i64 {
    // Darwin LP64 pthread_attr_t is an 8-byte signature and 56 opaque bytes.
    // Keep the default guard and request the same 2 MiB stack as on Linux.
    let attr = __mem.stack_alloc(64)
    if darwin_int(pthread_attr_init(attr)) != 0 { return 0 }
    var rc = darwin_int(pthread_attr_setstacksize(attr, 2097152))
    if rc == 0 {
        __mem.store_i64(h, 32, entry)
        rc = darwin_int(pthread_create(h + 24, attr, __mem.addr_of(darwin_thread_start), h))
    }
    let _ = pthread_attr_destroy(attr)
    if rc != 0 { return 0 }
    1
}

pub fn os_thread_join(h: i64) {
    // Returning lets rt_core free the record, including the child's TLS.
    if darwin_int(pthread_join(__mem.load_i64(h, 24), 0)) != 0 {
        grace_trap(__mem.ptr_of("thread"), __mem.ptr_of("pthread_join failed"))
    }
}

pub fn os_fiber_init(top: i64, entry: i64) -> i64 {
    if ARCH_ARM64 == 0 {
        // Pop R15 (TLS), R14, R13, R12, RBP, RBX, then RET to entry.
        // Leave a dummy return slot so entry sees RSP % 16 == 8.
        let sp = top - 64
        __mem.store_i64(sp, 0, __cpu.thread_ptr())
        __mem.store_i64(sp, 48, entry)
        return sp
    }
    // __cpu.fiber_swap restores x19..x30 and d8..d15 from the zeroed stack.
    // A new fiber inherits its scheduler thread's TLS in x28 and returns to x30.
    let sp = top - 160
    __mem.store_i64(sp, 72, __cpu.thread_ptr())
    __mem.store_i64(sp, 88, entry)
    sp
}
