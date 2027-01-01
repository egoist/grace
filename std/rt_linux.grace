//! Linux system calls and the native runtime OS interface.
//!
//! Invokes the Linux kernel directly via
//! the compiler's `__sys.call0`..`__sys.call6`, `__mem.*`, `__atomic.*`, and
//! `__cpu.*` intrinsics.
//!
//! Intrinsic ABI conventions relied upon across `std.rt_linux`, `std.rt_alloc`,
//! and `std.rt_core`:
//! - `__sys.callN(nr, ...)` returns the raw Linux result
//!   (`>= 0` on success, `-errno` in `[-4095 .. -1]` on error).
//! - `__atomic.cas(ptr, expected, desired)` returns `1` on swap success, `0` on failure.
//! - `__atomic.xadd/xchg/and/or/xor` return the previous value at `*ptr`.
//! - `__mem.ptr_of(x)` converts a reference or string to its raw pointer bits.
//! - `__mem.addr_of(x)` takes the address of a static, local, or function.

use std.rt_common
use std.rt_alloc.{grace_rt_set_args, grace_trap}
use std.rt_linux_abi.*

// Architecture-independent Linux UAPI constants
// ===========================================================================

// Memory protection & mapping
pub const PROT_NONE:          i64 = 0x0
pub const PROT_READ:          i64 = 0x1
pub const PROT_WRITE:         i64 = 0x2
pub const PROT_EXEC:          i64 = 0x4
pub const MAP_SHARED:         i64 = 0x01
pub const MAP_PRIVATE:        i64 = 0x02
pub const MAP_FIXED:          i64 = 0x10
pub const MAP_ANONYMOUS:      i64 = 0x20
pub const MREMAP_MAYMOVE:     i64 = 1
pub const MREMAP_FIXED:       i64 = 2
pub const MADV_NORMAL:        i64 = 0
pub const MADV_DONTNEED:      i64 = 4
pub const MADV_HUGEPAGE:      i64 = 14
pub const LINUX_PAGE_SIZE:    i64 = 4096
pub const LINUX_HUGEPAGE_SZ:  i64 = 2097152 // 2 MiB
pub const ARCH_SET_GS:        i64 = 0x1001

// Open / fcntl / seek flags
pub const O_RDONLY:           i64 = 0x0
pub const O_WRONLY:           i64 = 0x1
pub const O_RDWR:             i64 = 0x2
pub const O_CREAT:            i64 = 0x40
pub const O_EXCL:             i64 = 0x80
pub const O_TRUNC:            i64 = 0x200
pub const O_APPEND:           i64 = 0x400
pub const O_NONBLOCK:         i64 = 0x800
pub const O_CLOEXEC:          i64 = 0x80000
pub const AT_FDCWD:           i64 = -100
pub const SEEK_SET:           i64 = 0
pub const SEEK_CUR:           i64 = 1
pub const SEEK_END:           i64 = 2
pub const F_DUPFD:            i64 = 0
pub const F_GETFD:            i64 = 1
pub const F_SETFD:            i64 = 2
pub const F_GETFL:            i64 = 3
pub const F_SETFL:            i64 = 4
pub const FD_CLOEXEC:         i64 = 1

// Futex operations
pub const FUTEX_WAIT:         i64 = 0
pub const FUTEX_WAKE:         i64 = 1
pub const FUTEX_PRIVATE_FLAG: i64 = 128
pub const FUTEX_WAIT_PRIVATE: i64 = 128 // FUTEX_WAIT | FUTEX_PRIVATE_FLAG
pub const FUTEX_WAKE_PRIVATE: i64 = 129 // FUTEX_WAKE | FUTEX_PRIVATE_FLAG

// Thread / process clone flags (linux/sched.h)
pub const CLONE_VM:             i64 = 0x00000100
pub const CLONE_FS:             i64 = 0x00000200
pub const CLONE_FILES:          i64 = 0x00000400
pub const CLONE_SIGHAND:        i64 = 0x00000800
pub const CLONE_THREAD:         i64 = 0x00010000
pub const CLONE_SYSVSEM:        i64 = 0x00040000
pub const CLONE_SETTLS:         i64 = 0x00080000
pub const CLONE_PARENT_SETTID:  i64 = 0x00100000
pub const CLONE_CHILD_CLEARTID: i64 = 0x00200000
pub const CLONE_CHILD_SETTID:   i64 = 0x01000000

// Socket domains, types, levels, and options
pub const AF_UNIX:            i64 = 1
pub const AF_INET:            i64 = 2
pub const AF_INET6:           i64 = 10
pub const SOCK_STREAM:        i64 = 1
pub const SOCK_DGRAM:         i64 = 2
pub const SOCK_NONBLOCK:      i64 = 0x800
pub const SOCK_CLOEXEC:       i64 = 0x80000
pub const SHUT_RD:            i64 = 0
pub const SHUT_WR:            i64 = 1
pub const SHUT_RDWR:          i64 = 2
pub const SOL_SOCKET:         i64 = 1
pub const SO_REUSEADDR:       i64 = 2
pub const SO_ERROR:           i64 = 4
pub const SO_KEEPALIVE:       i64 = 9
pub const SO_REUSEPORT:       i64 = 15
pub const SO_RCVTIMEO:        i64 = 20
pub const SO_SNDTIMEO:        i64 = 21
pub const IPPROTO_TCP:        i64 = 6
pub const TCP_NODELAY:        i64 = 1

// Clock IDs
pub const CLOCK_REALTIME:      i64 = 0
pub const CLOCK_MONOTONIC:     i64 = 1
pub const CLOCK_MONOTONIC_RAW: i64 = 4

// Errno values (positive; Linux syscalls return -errno)
pub const EPERM:        i64 = 1
pub const ENOENT:       i64 = 2
pub const EINTR:        i64 = 4
pub const EIO:          i64 = 5
pub const EBADF:        i64 = 9
pub const EAGAIN:       i64 = 11
pub const EWOULDBLOCK:  i64 = 11
pub const ENOMEM:       i64 = 12
pub const EACCES:       i64 = 13
pub const EFAULT:       i64 = 14
pub const EEXIST:       i64 = 17
pub const ENOTDIR:      i64 = 20
pub const EISDIR:       i64 = 21
pub const EINVAL:       i64 = 22
pub const EMFILE:       i64 = 24
pub const ENOSPC:       i64 = 28
pub const EPIPE:        i64 = 32
pub const ERANGE:       i64 = 34
pub const ETIMEDOUT:    i64 = 110
pub const ECONNREFUSED: i64 = 111
pub const EINPROGRESS:  i64 = 115

// Keep the existing Linux runtime API for filesystem and networking clients.
pub const RT_I64_MAX: i64 = rt_common.RT_I64_MAX
pub const RT_I64_MIN: i64 = rt_common.RT_I64_MIN

// ===========================================================================
// Lock-free 64-byte scratch buffers
// ===========================================================================

static mut g_linux_scratch_page: i64 = 0
static mut g_linux_scratch_mask: i64 = 0

/// Acquires a thread-safe 64-byte scratch buffer without touching `grace_alloc`.
/// Fast path uses a single lock-free 64-bit CAS over a lazily mmapped 4 KiB page
/// (64 slots x 64 bytes); falls back to a temporary 4 KiB `mmap` if all 64 slots
/// are simultaneously occupied.
pub fn linux_scratch_get() -> i64 {
    var page: i64 = __atomic.load(__mem.addr_of(g_linux_scratch_page))
    if page == 0 {
        let p = linux_mmap_anon(LINUX_PAGE_SIZE)
        if p == 0 { return 0 }
        if __atomic.cas(__mem.addr_of(g_linux_scratch_page), 0, p) != 0 {
            page = p
        } else {
            linux_munmap(p, LINUX_PAGE_SIZE)
            page = __atomic.load(__mem.addr_of(g_linux_scratch_page))
        }
    }
    if page != 0 {
        var tries: i64 = 0
        while tries < 64 {
            let m = __atomic.load(__mem.addr_of(g_linux_scratch_mask))
            if m == -1 { break }
            let free_bits = ~m
            let bit = __cpu.ctz(free_bits)
            let nm = m | (1 << bit)
            if __atomic.cas(__mem.addr_of(g_linux_scratch_mask), m, nm) != 0 {
                return page + (bit << 6)
            }
            tries += 1
        }
    }
    linux_mmap_anon(LINUX_PAGE_SIZE)
}

/// Releases a scratch buffer previously returned by `linux_scratch_get`.
pub fn linux_scratch_put(ptr: i64) {
    if ptr == 0 { return }
    let page = __atomic.load(__mem.addr_of(g_linux_scratch_page))
    if page != 0 && ptr >= page && ptr < page + LINUX_PAGE_SIZE {
        let bit = (ptr - page) >> 6
        let _ = __atomic.and(__mem.addr_of(g_linux_scratch_mask), ~(1 << bit))
        return
    }
    let _ = linux_munmap(ptr, LINUX_PAGE_SIZE)
}

// ===========================================================================
// Linux syscall wrappers
// ===========================================================================

/// Writes all `len` bytes from `buf` to `fd`, retrying on `EINTR` and short writes.
/// Returns `len` on complete write, or negative `-errno` on error.
pub fn linux_write_all(fd: i64, buf: i64, len: i64) -> i64 {
    if buf == 0 || len <= 0 { return 0 }
    var off: i64 = 0
    while off < len {
        let n = __sys.call3(SYS_WRITE, fd, buf + off, len - off)
        if n > 0 {
            off += n
        } else if n == 0 - EINTR {
            continue
        } else if n == 0 {
            return off
        } else {
            return n
        }
    }
    off
}

/// Reads up to `len` bytes from `fd` into `buf`, retrying on `EINTR`.
pub fn linux_read_retry(fd: i64, buf: i64, len: i64) -> i64 {
    if buf == 0 || len <= 0 { return 0 }
    while true {
        let n = __sys.call3(SYS_READ, fd, buf, len)
        if n == 0 - EINTR { continue }
        return n
    }
    0
}

/// Maps `size` bytes of anonymous read/write private memory.
/// Returns the mapped address (`> 0`) on success, or `0` on failure.
pub fn linux_mmap_anon(size: i64) -> i64 {
    if size <= 0 { return 0 }
    let r = __sys.call6(
        SYS_MMAP,
        0,
        size,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0
    )
    if r < 0 && r >= -4095 { return 0 }
    r
}

/// Unmaps `[addr .. addr + size)`. Returns `0` on success or `-errno`.
pub fn linux_munmap(addr: i64, size: i64) -> i64 {
    if addr == 0 || size <= 0 { return 0 }
    __sys.call2(SYS_MUNMAP, addr, size)
}

/// Remaps `[old_addr .. old_addr + old_size)` to `new_size` bytes.
/// Returns the new mapped address (`> 0`) on success, or `0` on failure.
pub fn linux_mremap(old_addr: i64, old_size: i64, new_size: i64, flags: i64) -> i64 {
    if old_addr == 0 || old_size <= 0 || new_size <= 0 { return 0 }
    let r = __sys.call4(SYS_MREMAP, old_addr, old_size, new_size, flags)
    if r < 0 && r >= -4095 { return 0 }
    r
}

/// Advises Transparent Huge Pages on `[ptr .. ptr + size)` so Linux maps every
/// aligned 2 MiB PMD inside the VMA with 2 MiB hardware huge pages.
pub fn linux_madvise_hugepage(ptr: i64, size: i64) {
    if ptr == 0 || size < LINUX_HUGEPAGE_SZ { return }
    let _ = __sys.call3(SYS_MADVISE, ptr, size, MADV_HUGEPAGE)
}

/// Atomically sleeps on 32-bit futex word at `uaddr` if `*(u32 *)uaddr == expected`.
/// `timeout_ptr` is `0` for infinite wait, or a pointer to `struct timespec`.
pub fn linux_futex_wait(uaddr: i64, expected: i64, timeout_ptr: i64) -> i64 {
    __sys.call6(SYS_FUTEX, uaddr, FUTEX_WAIT_PRIVATE, expected & 0xFFFFFFFF, timeout_ptr, 0, 0)
}

/// Wakes up to `count` threads sleeping on futex word at `uaddr`.
pub fn linux_futex_wake(uaddr: i64, count: i64) -> i64 {
    __sys.call6(SYS_FUTEX, uaddr, FUTEX_WAKE_PRIVATE, count, 0, 0, 0)
}

/// Fills `len` bytes at `buf` with cryptographically secure random bytes from the kernel.
/// Returns `len` on success, or negative `-errno` on error.
pub fn linux_getrandom(buf: i64, len: i64) -> i64 {
    if buf == 0 || len <= 0 { return 0 }
    var off: i64 = 0
    while off < len {
        let n = __sys.call3(SYS_GETRANDOM, buf + off, len - off, 0)
        if n > 0 {
            off += n
        } else if n == 0 - EINTR {
            continue
        } else {
            return n
        }
    }
    off
}

/// Reads Linux clock `clock_id` (`CLOCK_MONOTONIC` / `CLOCK_REALTIME`) in nanoseconds.
pub fn linux_clock_ns(clock_id: i64) -> i64 {
    let ts = __mem.stack_alloc(16)
    __mem.store_i64(ts, 0, 0)
    __mem.store_i64(ts, 8, 0)
    let r = __sys.call2(SYS_CLOCK_GETTIME, clock_id, ts)
    var ns: i64 = 0
    if r == 0 {
        let sec = __mem.load_i64(ts, 0)
        let nsec = __mem.load_i64(ts, 8)
        ns = sec * 1000000000 + nsec
    }
    ns
}

/// Sleeps the calling thread for `ns` nanoseconds via `SYS_nanosleep`, retrying on `EINTR`.
pub fn linux_sleep_ns(ns: i64) -> i64 {
    if ns <= 0 { return 0 }
    let ts = __mem.stack_alloc(32)
    __mem.store_i64(ts, 0, ns / 1000000000)
    __mem.store_i64(ts, 8, ns % 1000000000)
    __mem.store_i64(ts, 16, 0)
    __mem.store_i64(ts, 24, 0)
    var res: i64 = 0
    while true {
        let r = __sys.call2(SYS_NANOSLEEP, ts, ts + 16)
        if r == 0 - EINTR {
            __mem.store_i64(ts, 0, __mem.load_i64(ts, 16))
            __mem.store_i64(ts, 8, __mem.load_i64(ts, 24))
            continue
        }
        res = r
        break
    }
    res
}

/// Terminates all threads in the process immediately with exit status `code`.
pub fn linux_exit_group(code: i64) {
    let _ = __sys.call1(SYS_EXIT_GROUP, code)
    while true {
        let _ = __sys.call1(SYS_EXIT, code)
    }
}

// ===========================================================================
// Linux aliases for shared memory primitives
// ===========================================================================

pub fn linux_cstr_len(s: i64) -> i64 { rt_common.rt_cstr_len(s) }
pub fn linux_memcmp(a: i64, b: i64, len: i64) -> i64 { rt_common.rt_memcmp(a, b, len) }
pub fn linux_memchr(buf: i64, needle: i64, len: i64) -> i64 { rt_common.rt_memchr(buf, needle, len) }

// std.rt_os on Linux. Keep raw Linux calls behind the portable operations
// so that allocation, synchronization and formatting use the same contract
// as the other native targets.

// ARM64 Linux kernels can use 4, 16 or 64 KiB pages. Read the kernel's
// auxiliary vector before any stack or allocator mapping is requested.
pub static mut OS_PAGE_SIZE: i64 = 4096
pub static mut OS_ARM64_HWCAP: i64 = 0
const AT_PAGESZ: i64 = 6
const AT_HWCAP: i64 = 16

pub fn os_init_args(argc: i64, argv: i64, envp: i64) {
    if LINUX_ARM64 != 0 && envp != 0 {
        var aux = envp
        while __mem.load_i64(aux) != 0 { aux += 8 }
        aux += 8
        while __mem.load_i64(aux) != 0 {
            let tag = __mem.load_i64(aux)
            if tag == AT_PAGESZ {
                OS_PAGE_SIZE = __mem.load_i64(aux, 8)
            } else if tag == AT_HWCAP {
                OS_ARM64_HWCAP = __mem.load_i64(aux, 8)
            }
            aux += 16
        }
    }
    grace_rt_set_args(argc, argv, envp)
}

pub fn os_has_arm64_sha2() -> bool {
    LINUX_ARM64 != 0 && ((OS_ARM64_HWCAP & 64) != 0)
}

pub fn os_set_thread_ptr(base: i64) -> i64 { linux_set_thread_ptr(base) }

pub fn linux_unlink(path: i64) -> i64 {
    __sys.call3(SYS_UNLINKAT, AT_FDCWD, path, 0)
}

pub fn linux_poll(fds: i64, n: i64, timeout_ms: i64) -> i64 {
    let ts = __mem.stack_alloc(16)
    var arg = 0
    if timeout_ms >= 0 {
        __mem.store_i64(ts, 0, timeout_ms / 1000)
        __mem.store_i64(ts, 8, (timeout_ms % 1000) * 1000000)
        arg = ts
    }
    __sys.call5(SYS_PPOLL, fds, n, arg, 0, 8)
}

pub fn os_map(bytes: i64) -> i64 {
    if bytes >= (LINUX_HUGEPAGE_SZ << 1) {
        let extra = bytes + LINUX_HUGEPAGE_SZ
        let raw = linux_mmap_anon(extra)
        if raw != 0 {
            let mask = LINUX_HUGEPAGE_SZ - 1
            let aligned = (raw + mask) & ~mask
            let head = aligned - raw
            if head > 0 { let _ = linux_munmap(raw, head) }
            let tail = LINUX_HUGEPAGE_SZ - head
            if tail > 0 { let _ = linux_munmap(aligned + bytes, tail) }
            linux_madvise_hugepage(aligned, bytes)
            return aligned
        }
    }
    let ptr = linux_mmap_anon(bytes)
    if ptr != 0 && bytes >= LINUX_HUGEPAGE_SZ { linux_madvise_hugepage(ptr, bytes) }
    ptr
}

pub fn os_map_sparse(bytes: i64) -> i64 {
    let ptr = linux_mmap_anon(bytes)
    if ptr != 0 {
        let _ = __sys.call3(SYS_MADVISE, ptr, bytes, 15) // MADV_NOHUGEPAGE before first touch
    }
    ptr
}

// The pages stay mapped. Their contents are lost and they take no memory until the next use.
/// Fresh memory that will be used here and there: no huge pages, which make 2 MB
/// resident at the first touch.
pub fn os_sparse(base: i64, bytes: i64) {
    let _ = __sys.call3(SYS_MADVISE, base, bytes, 15) // MADV_NOHUGEPAGE
    os_discard(base, bytes)
}

pub fn os_discard(base: i64, bytes: i64) {
    let _ = __sys.call3(SYS_MADVISE, base, bytes, 4) // MADV_DONTNEED
}

pub fn os_unmap(base: i64, bytes: i64) -> i64 {
    linux_munmap(base, bytes)
}

// Return 0 with the old mapping intact if resizing is unavailable.
pub fn os_remap(base: i64, old_bytes: i64, new_bytes: i64) -> i64 {
    let ptr = linux_mremap(base, old_bytes, new_bytes, MREMAP_MAYMOVE)
    if ptr != 0 && new_bytes >= LINUX_HUGEPAGE_SZ { linux_madvise_hugepage(ptr, new_bytes) }
    ptr
}

pub fn os_guard_page(base: i64) -> i64 {
    __sys.call3(SYS_MPROTECT, base, OS_PAGE_SIZE, PROT_NONE)
}

pub fn os_write_all(fd: i64, ptr: i64, len: i64) -> i64 {
    linux_write_all(fd, ptr, len)
}

pub fn os_getrandom(ptr: i64, len: i64) -> i64 {
    linux_getrandom(ptr, len)
}

pub fn os_exit(code: i64) { linux_exit_group(code) }
pub fn os_monotonic_ns() -> i64 { linux_clock_ns(CLOCK_MONOTONIC) }
pub fn os_sleep_ns(ns: i64) -> i64 { linux_sleep_ns(ns) }
pub fn os_thread_id() -> i64 { __sys.call0(SYS_GETTID) }
pub fn os_yield() { let _ = __sys.call0(SYS_SCHED_YIELD) }

pub fn os_futex_wait(ptr: i64, expected: i64) -> i64 {
    linux_futex_wait(ptr, expected, 0)
}

/// Sleeps up to `timeout_ns` nanoseconds if `*(u32 *)ptr == expected`.
/// Returns `1` if the wait timed out, `0` if woken/changed/interrupted.
pub fn os_futex_wait_ns(ptr: i64, expected: i64, timeout_ns: i64) -> i64 {
    if timeout_ns <= 0 { return 1 }
    let ts = __mem.stack_alloc(16)
    __mem.store_i64(ts, 0, timeout_ns / 1000000000)
    __mem.store_i64(ts, 8, timeout_ns % 1000000000)
    let rc = linux_futex_wait(ptr, expected, ts)
    if rc == 0 - ETIMEDOUT { return 1 }
    0
}

pub fn os_futex_wake(ptr: i64, count: i64) -> i64 {
    linux_futex_wake(ptr, count)
}

// The dynamic ELF linker can initialize these to callable PLT addresses.
// libc must create its own per-thread state before a worker enters Grace.
// Static executables leave both zero and use clone and futex directly.
static mut g_linux_pthread_create: i64 = 0
static mut g_linux_pthread_join: i64 = 0

// On Android, dynamic PIEs keep Grace TLS in x28 so Bionic's tpidr_el0 is untouched.
// Preserve Bionic's callee-saved x28 across the thread entry.
fn android_pthread_start(h: i64) -> i64 {
    let saved = __cpu.thread_ptr()
    let result = __mem.call_fn_ptr1(__mem.load_i64(h, rt_common.RT_THREAD_OS_1), h)
    let _ = linux_set_thread_ptr(saved)
    result
}

// Thread records belong to rt_core. Linux uses words +24/+32 for the
// stack mapping or +24 for pthread_t when libc manages the stack.
pub fn os_thread_spawn(h: i64, entry: i64) -> i64 {
    if g_linux_pthread_create != 0 {
        if LINUX_ANDROID != 0 {
            __mem.store_i64(h, rt_common.RT_THREAD_OS_1, entry)
            let rc = __mem.call_fn_ptr4(
                g_linux_pthread_create,
                h + rt_common.RT_THREAD_OS_0,
                0,
                __mem.addr_of(android_pthread_start),
                h
            )
            return if (rc & 0xFFFFFFFF) == 0 { 1 } else { 0 }
        }
        let rc = __mem.call_fn_ptr4(g_linux_pthread_create, h + rt_common.RT_THREAD_OS_0, 0, entry, h)
        return if (rc & 0xFFFFFFFF) == 0 { 1 } else { 0 }
    }
    let size = 2097152 + OS_PAGE_SIZE
    let stack = linux_mmap_anon(size)
    if stack == 0 { return 0 }
    if os_guard_page(stack) != 0 {
        let _ = linux_munmap(stack, size)
        return 0
    }
    __mem.store_i64(h, rt_common.RT_THREAD_OS_0, stack)
    __mem.store_i64(h, rt_common.RT_THREAD_OS_1, size)
    let flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
        CLONE_THREAD | CLONE_SYSVSEM | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID
    if __sys.clone(flags, stack + size, h, entry, h) < 0 {
        let _ = linux_munmap(stack, size)
        return 0
    }
    1
}

pub fn os_thread_join(h: i64) {
    if g_linux_pthread_join != 0 {
        let thread = __mem.load_i64(h, rt_common.RT_THREAD_OS_0)
        if (__mem.call_fn_ptr2(g_linux_pthread_join, thread, 0) & 0xFFFFFFFF) != 0 {
            grace_trap(__mem.ptr_of("thread"), __mem.ptr_of("pthread_join failed"))
        }
        return
    }
    while true {
        let tid = __atomic.load(h) & 0xFFFFFFFF
        if tid == 0 { break }
        // CLONE_CHILD_CLEARTID uses the shared futex key, even within one process.
        let _ = __sys.call6(SYS_FUTEX, h, FUTEX_WAIT, tid, 0, 0, 0)
    }
    let stack = __mem.load_i64(h, rt_common.RT_THREAD_OS_0)
    let size = __mem.load_i64(h, rt_common.RT_THREAD_OS_1)
    let _ = linux_munmap(stack, size)
}

// Build the first saved context expected by __cpu.fiber_swap. Fresh stacks
// are zero-filled, and each entry is a non-returning scheduler trampoline.
pub fn os_fiber_init(top: i64, entry: i64) -> i64 {
    if LINUX_ARM64 != 0 {
        // x19..x30, then d8..d15. x30 is the first return PC.
        // On Android, x28 holds Grace's TLS pointer (saved at slot offset 72).
        let sp = top - 160
        if LINUX_ANDROID != 0 { __mem.store_i64(sp, 72, __cpu.thread_ptr()) }
        __mem.store_i64(sp, 88, entry)
        return sp
    }
    // Six preserved GPRs, return PC, then the dummy SysV return slot.
    __mem.store_i64(top, -16, entry)
    top - 64
}
