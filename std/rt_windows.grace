//! Win64 platform primitives for the native runtime. The PE linker supplies
//! import thunks and the reverse trampoline used by CreateThread.

use std.rt_alloc.{grace_alloc, grace_calloc, grace_free, grace_rt_set_args, grace_trap}
use std.rt_arch.{ARCH_ARM64}

extern "C" {
    fn VirtualAlloc(base: i64, size: i64, flags: i64, protection: i64) -> i64
    fn VirtualFree(base: i64, size: i64, flags: i64) -> i64
    fn DiscardVirtualMemory(base: i64, size: i64) -> i64
    fn VirtualProtect(base: i64, size: i64, protection: i64, old: i64) -> i64
    fn GetStdHandle(which: i64) -> i64
    fn WriteFile(file_h: i64, buf: i64, size: i64, written: i64, overlapped: i64) -> i64
    fn GetLastError() -> i64
    fn GetConsoleMode(h: i64, mode: i64) -> i64
    fn SetConsoleMode(h: i64, mode: i64) -> i64
    fn GetConsoleOutputCP() -> i64
    fn SetConsoleOutputCP(cp: i64) -> i64
    fn BCryptGenRandom(algorithm: i64, buf: i64, size: i64, flags: i64) -> i64
    fn ExitProcess(code: i64)
    fn QueryPerformanceCounter(counter: i64) -> i64
    fn QueryPerformanceFrequency(freq: i64) -> i64
    fn Sleep(ms: i64)
    fn WaitOnAddress(addr: i64, expected: i64, size: i64, timeout: i64) -> i64
    fn WakeByAddressSingle(addr: i64)
    fn WakeByAddressAll(addr: i64)
    fn GetCurrentThreadId() -> i64
    fn SwitchToThread() -> i64
    fn CreateThread(attrs: i64, stack: i64, start: i64, arg: i64, flags: i64, tid: i64) -> i64
    fn WaitForSingleObject(obj: i64, timeout: i64) -> i64
    fn CloseHandle(obj: i64) -> i64
    fn grace_win_thread_start() -> i64

    fn MultiByteToWideChar(cp: i64, flags: i64, src: i64, bytes: i64, dst: i64, units: i64) -> i64
    fn WideCharToMultiByte(cp: i64, flags: i64, src: i64, units: i64, dst: i64, bytes: i64, fallback: i64, used: i64) -> i64
    fn GetCommandLineW() -> i64
    fn CommandLineToArgvW(cmd: i64, argc: i64) -> i64
    fn LocalFree(ptr: i64) -> i64
    fn GetEnvironmentStringsW() -> i64
    fn FreeEnvironmentStringsW(block: i64) -> i64
}

// Imports return raw RAX or X0. Only the low DWORD is defined for BOOL, DWORD,
// int and NTSTATUS results. Handles and pointers use all 64 bits.
@inline
pub fn win_u32(x: i64) -> i64 { x & 0xFFFFFFFF }

@inline
pub fn win_i32(x: i64) -> i64 { (win_u32(x) ^ 0x80000000) - 0x80000000 }

pub const OS_PAGE_SIZE: i64 = 4096
const WIN_MEM_COMMIT: i64 = 0x1000
const WIN_MEM_RESERVE: i64 = 0x2000
const WIN_MEM_RELEASE: i64 = 0x8000
const WIN_PAGE_READWRITE: i64 = 4
const WIN_PAGE_NOACCESS: i64 = 1
const WIN_INFINITE: i64 = 0xFFFFFFFF
const WIN_ERROR_TIMEOUT: i64 = 1460
const WIN_SYSTEM_PREFERRED_RNG: i64 = 2
const WIN_CP_UTF8: i64 = 65001
const WIN_MB_ERR_INVALID_CHARS: i64 = 8

pub fn os_map(bytes: i64) -> i64 {
    if bytes <= 0 { return 0 }
    VirtualAlloc(0, bytes, WIN_MEM_RESERVE | WIN_MEM_COMMIT, WIN_PAGE_READWRITE)
}

pub fn os_map_sparse(bytes: i64) -> i64 { os_map(bytes) }

// The pages stay committed. Their contents are lost and they leave the working set.
pub fn os_sparse(base: i64, bytes: i64) { os_discard(base, bytes) }

pub fn os_discard(base: i64, bytes: i64) { let _ = DiscardVirtualMemory(base, bytes) }

pub fn os_unmap(base: i64, bytes: i64) -> i64 {
    if base == 0 || bytes <= 0 { return 0 }
    // MEM_RELEASE requires the original reservation base and a zero size.
    if win_u32(VirtualFree(base, 0, WIN_MEM_RELEASE)) == 0 { return -1 }
    0
}

pub fn os_remap(base: i64, old_bytes: i64, new_bytes: i64) -> i64 {
    // A VirtualAlloc reservation has a fixed extent. Leave the old mapping
    // live for the allocator's allocate-copy-free fallback.
    if old_bytes == new_bytes { return base }
    0
}

pub fn os_guard_page(base: i64) -> i64 {
    var old: i64 = 0
    if win_u32(VirtualProtect(base, OS_PAGE_SIZE, WIN_PAGE_NOACCESS, __mem.addr_of(old))) == 0 { return -1 }
    0
}

pub fn os_set_thread_ptr(base: i64) -> i64 {
    // The PE entry stubs install GS:[0x28] or X28 before calling Grace code.
    if __cpu.thread_ptr() == base { return 0 }
    -1
}

// The code page to put back on exit, -1 when there is none, 0 before the first console write
static mut g_console_cp: i64 = 0

/// Makes a console take UTF-8 and escape sequences, which Grace text is. Returns whether `h` is one.
pub fn os_console_utf8(h: i64) -> bool {
    var mode: i64 = 0
    if win_u32(GetConsoleMode(h, __mem.addr_of(mode))) == 0 { return false }
    // ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING
    let _ = SetConsoleMode(h, win_u32(mode) | 5)
    if g_console_cp == 0 {
        let cp = win_u32(GetConsoleOutputCP())
        g_console_cp = if cp != 0 && cp != WIN_CP_UTF8 && win_u32(SetConsoleOutputCP(WIN_CP_UTF8)) != 0 { cp } else { -1 }
    }
    true
}

/// The trap and assertion paths call this before the allocator is available.
/// Descriptors 0..2 name the standard streams. Other values are native HANDLEs.
pub fn os_write_all(fd: i64, ptr: i64, len: i64) -> i64 {
    if ptr == 0 || len <= 0 { return 0 }
    var file_h = fd
    if fd >= 0 && fd <= 2 { file_h = GetStdHandle(-10 - fd) }
    if file_h == 0 || file_h == -1 { return -1 }
    if g_console_cp == 0 && (fd == 1 || fd == 2) { let _ = os_console_utf8(file_h) }
    var off: i64 = 0
    while off < len {
        var n = len - off
        if n > 0x7FFFF000 { n = 0x7FFFF000 }
        var written: i64 = 0
        if win_u32(WriteFile(file_h, ptr + off, n, __mem.addr_of(written), 0)) == 0 {
            return 0 - win_u32(GetLastError())
        }
        let count = win_u32(written)
        if count == 0 { break }
        off += count
    }
    off
}

pub fn os_getrandom(ptr: i64, len: i64) -> i64 {
    if ptr == 0 || len <= 0 { return 0 }
    var off: i64 = 0
    while off < len {
        var n = len - off
        if n > 0xFFFFFFFF { n = 0xFFFFFFFF }
        let status = win_i32(BCryptGenRandom(0, ptr + off, n, WIN_SYSTEM_PREFERRED_RNG))
        if status < 0 { return status }
        off += n
    }
    off
}

pub fn os_has_arm64_sha2() -> bool { false }

pub fn os_exit(code: i64) {
    if g_console_cp > 0 { let _ = SetConsoleOutputCP(g_console_cp) }
    while true { ExitProcess(win_u32(code)) }
}

/// The startup stub leaves through here when `main` returns.
@export
pub fn grace_rt_exit(code: i64) { os_exit(code) }

pub fn os_monotonic_ns() -> i64 {
    var freq: i64 = 0
    var ticks: i64 = 0
    if win_u32(QueryPerformanceFrequency(__mem.addr_of(freq))) == 0 || freq <= 0 { return 0 }
    if win_u32(QueryPerformanceCounter(__mem.addr_of(ticks))) == 0 { return 0 }
    // Scale only the remainder so a long uptime cannot overflow ticks * 1e9.
    (ticks / freq) * 1_000_000_000 + ((ticks % freq) * 1_000_000_000) / freq
}

pub fn os_sleep_ns(ns: i64) -> i64 {
    if ns <= 0 { return 0 }
    // Round up without overflowing, and never pass INFINITE to Sleep.
    var ms = (ns - 1) / 1_000_000 + 1
    while ms >= WIN_INFINITE {
        Sleep(WIN_INFINITE - 1)
        ms -= WIN_INFINITE - 1
    }
    Sleep(ms)
    0
}

pub fn os_futex_wait(ptr: i64, expected: i64) -> i64 {
    let word = win_u32(expected)
    if win_u32(WaitOnAddress(ptr, __mem.addr_of(word), 4, WIN_INFINITE)) == 0 { return -1 }
    0
}

/// Sleeps up to `timeout_ns` nanoseconds if `*(u32 *)ptr == expected`.
/// Returns `1` if the wait timed out, `0` if woken/changed/interrupted.
pub fn os_futex_wait_ns(ptr: i64, expected: i64, timeout_ns: i64) -> i64 {
    if timeout_ns <= 0 { return 1 }
    var ms = (timeout_ns - 1) / 1_000_000 + 1
    if ms >= WIN_INFINITE { ms = WIN_INFINITE - 1 }
    let word = win_u32(expected)
    if win_u32(WaitOnAddress(ptr, __mem.addr_of(word), 4, ms)) == 0 {
        if win_u32(GetLastError()) == WIN_ERROR_TIMEOUT { return 1 }
    }
    0
}

pub fn os_futex_wake(ptr: i64, count: i64) -> i64 {
    if count == 1 { WakeByAddressSingle(ptr) }
    else if count > 1 { WakeByAddressAll(ptr) }
    0
}

pub fn os_thread_id() -> i64 { win_u32(GetCurrentThreadId()) }

pub fn os_yield() {
    let _ = SwitchToThread()
}

pub fn os_thread_spawn(h: i64, entry: i64) -> i64 {
    // CreateThread can start the child before it returns. Publish the Grace
    // entry first. The Win64 trampoline installs TLS at h + 40 and calls it.
    __mem.store_i64(h, 32, entry)
    let thread_h = CreateThread(0, 0, grace_win_thread_start(), h, 0, h)
    if thread_h == 0 { return 0 }
    __mem.store_i64(h, 24, thread_h)
    1
}

pub fn os_thread_join(h: i64) {
    let thread_h = __mem.load_i64(h, 24)
    if win_u32(WaitForSingleObject(thread_h, WIN_INFINITE)) != 0 {
        // Returning would allow the caller to free a possibly live TLS record.
        grace_trap(__mem.ptr_of("thread"), __mem.ptr_of("failed to join thread"))
    }
    let _ = CloseHandle(thread_h)
}

pub fn os_fiber_init(top: i64, entry: i64) -> i64 {
    if ARCH_ARM64 != 0 {
        // Freshly mapped stack. fiber_swap restores x19..x30, then d8..d15.
        // Inherit the scheduler's TLS in x28 and resume at x30.
        let sp = top - 160
        __mem.store_i64(sp, 72, __cpu.thread_ptr())
        __mem.store_i64(sp, 88, entry)
        return sp
    }
    // fiber_swap pops six saved registers and a return PC. The final dummy
    // return address keeps RSP % 16 == 8 on entry to the Grace trampoline.
    let sp = top - 64
    __mem.memset(sp, 0, 64)
    __mem.store_i64(sp, 48, entry)
    sp
}

// UTF-8 / UTF-16 conversions include the NUL terminator in both passes.
// Callers own the returned buffer (grace_free). A zero result means failure.
pub fn win_utf8_to_utf16(ptr: i64) -> i64 {
    if ptr == 0 { return 0 }
    let n = win_i32(MultiByteToWideChar(WIN_CP_UTF8, WIN_MB_ERR_INVALID_CHARS, ptr, -1, 0, 0))
    if n <= 0 { return 0 }
    let out = grace_alloc(n * 2)
    if win_i32(MultiByteToWideChar(WIN_CP_UTF8, WIN_MB_ERR_INVALID_CHARS, ptr, -1, out, n)) != n {
        grace_free(out)
        return 0
    }
    out
}

pub fn win_utf16_to_utf8(ptr: i64) -> i64 {
    if ptr == 0 { return 0 }
    let n = win_i32(WideCharToMultiByte(WIN_CP_UTF8, 0, ptr, -1, 0, 0, 0, 0))
    if n <= 0 { return 0 }
    let out = grace_alloc(n)
    if win_i32(WideCharToMultiByte(WIN_CP_UTF8, 0, ptr, -1, out, n, 0, 0)) != n {
        grace_free(out)
        return 0
    }
    out
}

/// Number of UTF-16 code units before the NUL terminator.
pub fn win_wcslen(ptr: i64) -> i64 {
    if ptr == 0 { return 0 }
    var n: i64 = 0
    while __mem.load_u16(ptr + n * 2) != 0 { n += 1 }
    n
}

fn win_startup_string(wide: i64) -> i64 {
    let p = win_utf16_to_utf8(wide)
    if p == 0 {
        grace_trap(__mem.ptr_of("startup"), __mem.ptr_of("failed to convert Windows startup string"))
    }
    p
}

fn win_environment() -> i64 {
    let block = GetEnvironmentStringsW()
    if block == 0 {
        grace_trap(__mem.ptr_of("startup"), __mem.ptr_of("failed to read Windows environment"))
    }
    // The environment block is a sequence of NUL-terminated strings ending
    // with an extra NUL. Keep drive-specific entries (e.g. =C:=C:\) intact.
    var p = block
    var count: i64 = 0
    while __mem.load_u16(p) != 0 {
        count += 1
        p += (win_wcslen(p) + 1) * 2
    }
    let envp = grace_calloc(count + 1, 8)
    p = block
    var i: i64 = 0
    while i < count {
        __mem.store_i64(envp + i * 8, win_startup_string(p))
        p += (win_wcslen(p) + 1) * 2
        i += 1
    }
    let _ = FreeEnvironmentStringsW(block)
    envp
}

/// Called once by grace_rt_init after TLS setup. The PE entry passes three
/// zeros. Both UTF-8 pointer tables have a null sentinel and process lifetime.
pub fn os_init_args(argc: i64, argv: i64, envp: i64) {
    if argv != 0 {
        grace_rt_set_args(argc, argv, envp)
        return
    }
    var count: i64 = 0
    let wide = CommandLineToArgvW(GetCommandLineW(), __mem.addr_of(count))
    if wide == 0 {
        grace_trap(__mem.ptr_of("startup"), __mem.ptr_of("failed to parse Windows command line"))
    }
    let n = win_i32(count)
    let args = grace_calloc(n + 1, 8)
    var i: i64 = 0
    while i < n {
        __mem.store_i64(args + i * 8, win_startup_string(__mem.load_i64(wide + i * 8)))
        i += 1
    }
    let _ = LocalFree(wide)
    grace_rt_set_args(n, args, win_environment())
}
