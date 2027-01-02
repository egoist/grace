//! Linux filesystem, process, and clock runtime.
//!
//! Provides the native entry points for `std.fs`, `std.sys`, and `std.time`,
//! plus file handles, buffered I/O, memory maps, inotify, and child processes.
//! Startup arguments and the initial environment belong to `std.rt_alloc`.

use std.str
use std.rt_alloc.*
use std.rt_core.{grace_bytes_free, grace_cap_env_check, grace_cap_proc_check}
use std.rt_linux.*
use std.rt_linux_abi.*
use std.rt_posix_paths.*
use std.rt_calendar.*

// ===========================================================================
// 1. Filesystem and process ABI constants not shared by std.rt_linux
// ===========================================================================

// Directory-relative operations
pub const AT_SYMLINK_NOFOLLOW: i64 = 256
pub const AT_REMOVEDIR: i64        = 512

// Shared Linux stat offsets. The remaining offsets depend on the target ABI.
const STAT_OFF_DEV: i64 = 0
const STAT_OFF_INO: i64 = 8

// `st_mode` file type bits
pub const S_IFMT: i64  = 0xF000
pub const S_IFREG: i64 = 0x8000
pub const S_IFDIR: i64 = 0x4000
pub const S_IFLNK: i64 = 0xA000

// `linux_dirent64` `d_type` values
pub const DT_UNKNOWN: i64 = 0
pub const DT_DIR: i64     = 4
pub const DT_REG: i64     = 8
pub const DT_LNK: i64     = 10

// `mmap` / `madvise` flags
pub const MADV_SEQUENTIAL: i64 = 2
pub const MADV_WILLNEED: i64   = 3

// `flock` operations
pub const LOCK_SH: i64 = 1
pub const LOCK_EX: i64 = 2
pub const LOCK_NB: i64 = 4
pub const LOCK_UN: i64 = 8

// `inotify` flags & event masks
pub const IN_MODIFY: i64      = 2
pub const IN_ATTRIB: i64      = 4
pub const IN_CLOSE_WRITE: i64 = 8
pub const IN_MOVED_FROM: i64  = 64
pub const IN_MOVED_TO: i64    = 128
pub const IN_CREATE: i64      = 256
pub const IN_DELETE: i64      = 512
pub const IN_DELETE_SELF: i64 = 1024
pub const IN_MOVE_SELF: i64   = 2048
pub const IN_ALL_EVENTS: i64  = 0xFFF
pub const IN_NONBLOCK: i64    = 2048
pub const IN_CLOEXEC: i64     = 524288

// `poll` event masks
pub const POLLIN: i64  = 1
pub const POLLOUT: i64 = 4
pub const POLLERR: i64 = 8
pub const POLLHUP: i64 = 16

// Process / signal / wait4 constants
pub const WNOHANG: i64 = 1
pub const SIGKILL: i64 = 9
pub const SIGPIPE: i64 = 13
pub const SIGTERM: i64 = 15
pub const SIG_IGN: i64 = 1

// Linux `struct rlimit64` resource ids (asm-generic/resource.h) and the
// 16-byte `{ rlim_cur: u64, rlim_max: u64 }` layout used by `prlimit64`.
const RLIMIT_CPU: i64 = 0
const RLIMIT_NOFILE: i64 = 7
const RLIMIT_AS: i64 = 9
const RLIMIT_STRUCT_SIZE: i64 = 16

// `access` mode bits
pub const F_OK: i64 = 0
pub const X_OK: i64 = 1
pub const W_OK: i64 = 2
pub const R_OK: i64 = 4

// Linux `errno` values (syscalls return `-errno`)
pub const ENOSYS: i64  = 38

// Default permissions & buffer sizes
const MODE_FILE_DEFAULT: i64 = 0o644
const MODE_DIR_DEFAULT: i64  = 0o755
const MODE_DIR_PRIVATE: i64  = 0o700
const BUF_IO_DEFAULT: i64    = 8192
const MAX_SENDFILE_CHUNK: i64 = 0x7FFFF000
const MAX_SYMLINK_DEPTH: i64 = 40
const MAX_WALK_DEPTH: i64    = 64

// ===========================================================================
// 2. Internal Runtime State
// ===========================================================================

// Mutable environment overlay (`set_env` / `unset_env` without libc)
static mut g_env_inited: i64   = 0
static mut g_env_keys: StrVec  = 0
static mut g_env_vals: StrVec  = 0
static mut g_env_state: Vec    = 0 // 1 = active override, 0 = unset tombstone

// Last captured process outputs (`grace_sys_exec_capture*` / `grace_sys_exec_parallel`)
static mut g_last_stdout: str  = ""
static mut g_last_stderr: str  = ""

// Buffered raw stdin state (`SYS_read(0)`)
static mut g_stdin_inited: i64 = 0
static mut g_stdin_buf: Bytes  = 0
static mut g_stdin_pos: i64    = 0
static mut g_stdin_len: i64    = 0
static mut g_stdin_eof: i64    = 0

// One-time SIGPIPE ignore flag & unique temp-dir counter
static mut g_sigpipe_ignored: i64 = 0

// ===========================================================================
// 3. Low-Level Syscall & Raw Memory Helpers
// ===========================================================================

@inline
fn is_sys_err(ret: i64) -> bool {
    ret < 0 && ret >= -4095
}

@inline
fn dup_str(s: str) -> str {
    str.slice(s, 0, str.len(s))
}

// A Grace string is already a NUL-terminated pointer. Bytes points at a
// [data, len, cap] header in std.rt_core. Reacquire data after any growth.
@inline
fn bytes_data(buf: Bytes) -> i64 {
    __mem.load_i64(__mem.ptr_of(buf), 0)
}

@inline
fn sys_close(fd: i64) -> i64 {
    if fd < 0 { return 0 }
    __sys.call1(SYS_CLOSE, fd)
}

@inline
fn sys_openat_str(path: str, flags: i64, mode: i64) -> i64 {
    if str.len(path) == 0 { return -ENOENT }
    let p = __mem.ptr_of(path)
    var r = __sys.call4(SYS_OPENAT, AT_FDCWD, p, flags, mode)
    while r == -EINTR {
        r = __sys.call4(SYS_OPENAT, AT_FDCWD, p, flags, mode)
    }
    r
}

@inline
fn sys_write_retry(fd: i64, ptr: i64, count: i64) -> i64 {
    if fd < 0 || count <= 0 { return 0 }
    var r = __sys.call3(SYS_WRITE, fd, ptr, count)
    while r == -EINTR {
        r = __sys.call3(SYS_WRITE, fd, ptr, count)
    }
    r
}

fn sys_write_all_ptr(fd: i64, ptr: i64, len: i64) -> bool {
    if fd < 0 { return false }
    if len <= 0 { return true }
    linux_write_all(fd, ptr, len) == len
}

fn sys_stat_path(path: str, flags: i64, mut st_buf: Bytes) -> i64 {
    if str.len(path) == 0 { return -ENOENT }
    let p = __mem.ptr_of(path)
    let sp = bytes_data(st_buf)
    __sys.call4(SYS_NEWFSTATAT, AT_FDCWD, p, sp, flags)
}

fn sys_fstat_fd(fd: i64, mut st_buf: Bytes) -> i64 {
    if fd < 0 { return -EINVAL }
    let sp = bytes_data(st_buf)
    __sys.call2(SYS_FSTAT, fd, sp)
}

// Keep pipe endpoints out of the stdio range even if the parent started
// with a closed standard descriptor. dup2(fd, fd) leaves CLOEXEC set.
const F_DUPFD_CLOEXEC: i64 = 1030

fn sys_pipe(mut pair: Bytes) -> bool {
    let p = bytes_data(pair)
    if __sys.call2(SYS_PIPE2, p, O_CLOEXEC) != 0 { return false }
    var off: i64 = 0
    while off < 8 {
        let fd = __mem.load_i32(p, off)
        if fd < 3 {
            let moved = __sys.call3(SYS_FCNTL, fd, F_DUPFD_CLOEXEC, 3)
            if moved < 0 {
                let _ = sys_close(__mem.load_i32(p, 0))
                let _ = sys_close(__mem.load_i32(p, 4))
                return false
            }
            let _ = sys_close(fd)
            __mem.store_i32(p, off, moved)
        }
        off += 4
    }
    true
}

fn sys_set_nonblock(fd: i64, enable: bool) -> bool {
    if fd < 0 { return false }
    let cur = __sys.call3(SYS_FCNTL, fd, F_GETFL, 0)
    if cur < 0 { return false }
    var next = cur
    if enable {
        next = cur | O_NONBLOCK
    } else {
        next = cur & (O_NONBLOCK ^ -1)
    }
    __sys.call3(SYS_FCNTL, fd, F_SETFL, next) == 0
}

// Linux pollfd is [i32 fd, i16 events, i16 revents].
@inline
fn pollfd_set(mut buf: Bytes, index: i64, fd: i64, events: i64) {
    let ptr = bytes_data(buf) + index * 8
    __mem.store_i32(ptr, 0, fd)
    __mem.store_u16(ptr, 4, events)
    __mem.store_u16(ptr, 6, 0)
}

@inline
fn pollfd_events(buf: Bytes, index: i64) -> i64 {
    __mem.load_u16(bytes_data(buf), index * 8 + 6)
}

fn sys_ignore_sigpipe() {
    if g_sigpipe_ignored != 0 { return }
    // Linux x86_64 `struct kernel_sigaction` (32 bytes):
    //   +0: sa_handler (SIG_IGN = 1), +8: sa_flags, +16: sa_restorer, +24: sa_mask
    var act = Bytes.zeroed(32)
    __mem.store_i64(bytes_data(act), 0, SIG_IGN)
    let _ = __sys.call4(SYS_RT_SIGACTION, SIGPIPE, bytes_data(act), 0, 8)
    g_sigpipe_ignored = 1
}

/// Reads a NUL-terminated UTF-8 C string from raw memory address `addr`.
fn read_cstr_from_addr(addr: i64) -> str {
    if addr == 0 { return dup_str("") }
    dup_str(__mem.str_from_ptr(addr))
}

/// Reads a NUL-terminated string from `buf` starting at `off` up to `limit`.
fn read_cstr_in_bytes(buf: Bytes, off: i64, limit: i64) -> str {
    var end = off
    while end < limit && buf[end] != 0 {
        end += 1
    }
    if end <= off { return "" }
    buf.slice_str(off, end - off)
}

/// Decodes a Linux `wait4` raw status word into POSIX exit code (`0..255`, or `128 + sig`).
@inline
fn decode_wait_status(status: i64) -> i64 {
    let termsig = status & 127
    if termsig == 0 {
        return (status >> 8) & 255
    }
    128 + termsig
}

/// Counts set bits in a 64-bit word (handles bit 63 cleanly via two's complement).
@inline
fn popcnt_u64(val: i64) -> i64 {
    var x = val
    var c: i64 = 0
    while x != 0 {
        x = x & (x - 1)
        c += 1
    }
    c
}

/// Splits `s` into lines (handling `\n` and `\r\n`, omitting trailing empty segment after final `\n`).
fn split_lines_pure(s: str) -> StrVec {
    var out = StrVec.new()
    let n = str.len(s)
    if n == 0 { return out }
    var start: i64 = 0
    while start < n {
        var end = start
        while end < n && str.byte_at(s, end) != 10 {
            end += 1
        }
        var line_end = end
        if line_end > start && str.byte_at(s, line_end - 1) == 13 {
            line_end -= 1
        }
        out.push(str.slice(s, start, line_end))
        if end >= n { break }
        start = end + 1
    }
    out
}

/// Reads an open file descriptor to EOF using `fstat` fast path + streaming fallback.
fn read_fd_all_bytes(fd: i64) -> Bytes {
    if fd < 0 { return Bytes.new() }
    var st = Bytes.zeroed(STAT_SIZE)
    if sys_fstat_fd(fd, mut st) == 0 {
        let mode = __mem.load_u32(bytes_data(st), STAT_OFF_MODE)
        let sz = __mem.load_i64(bytes_data(st), STAT_OFF_SIZE)
        if (mode & S_IFMT) == S_IFREG && sz > 0 {
            var buf = Bytes.with_capacity(sz)
            let ptr = bytes_data(buf)
            var off: i64 = 0
            while off < sz {
                let n = linux_read_retry(fd, ptr + off, sz - off)
                if n <= 0 { break }
                off += n
            }
            buf.set_len(off)
            return buf
        }
    }
    // Streaming fallback (handles empty regular files, `/proc/*`, pipes, and FIFOs)
    var out = Bytes.with_capacity(BUF_IO_DEFAULT)
    var chunk = Bytes.zeroed(BUF_IO_DEFAULT)
    let cptr = bytes_data(chunk)
    while true {
        let n = linux_read_retry(fd, cptr, BUF_IO_DEFAULT)
        if n <= 0 { break }
        out.push_bytes_slice(chunk, 0, n)
    }
    out
}

// 5. Filesystem runtime entry points
// ===========================================================================

// Check permissions and read from the same open file description. O_NONBLOCK
// prevents a FIFO supplied as a configuration path from stalling the process.
pub fn fs_read_regular_text(path: str, limit: i64, private_file: bool) -> str {
    let fd = sys_openat_str(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK, 0)
    if fd < 0 { return "" }
    defer { let _ = sys_close(fd) }
    let st = __mem.stack_alloc(STAT_SIZE)
    var r = __sys.call2(SYS_FSTAT, fd, st)
    while r == -EINTR { r = __sys.call2(SYS_FSTAT, fd, st) }
    if r != 0 { return "" }
    let mode = __mem.load_u32(st, STAT_OFF_MODE)
    let n = __mem.load_i64(st, STAT_OFF_SIZE)
    if (mode & S_IFMT) != S_IFREG || n <= 0 || n > limit { return "" }
    if private_file {
        let uid = __mem.load_u32(st, STAT_OFF_UID)
        // root may give a group read-only access to a managed key.
        if uid == 0 {
            if (mode & 0o037) != 0 { return "" }
        } else if uid != __sys.call0(SYS_GETEUID) || (mode & 0o077) != 0 { return "" }
    }
    var out = Bytes.with_capacity(n)
    var pos = 0
    while pos < n {
        let got = linux_read_retry(fd, bytes_data(out) + pos, n - pos)
        if got <= 0 { return "" }
        pos += got
    }
    out.set_len(n)
    out.to_str()
}

/// Reads entire UTF-8 file at `path` into an owned `str` (returns `""` on error).
/// Fast path reads regular files directly into a single NUL-terminated buffer (zero extra copy!).
pub fn grace_fs_read_text(path: str) -> str {
    let fd = sys_openat_str(path, O_RDONLY | O_CLOEXEC, 0)
    if fd < 0 { return dup_str("") }
    let st = __mem.stack_alloc(STAT_SIZE)
    var r = __sys.call2(SYS_FSTAT, fd, st)
    while r == -EINTR { r = __sys.call2(SYS_FSTAT, fd, st) }
    if r == 0 {
        let mode = __mem.load_u32(st, STAT_OFF_MODE)
        let sz = __mem.load_i64(st, STAT_OFF_SIZE)
        if (mode & S_IFMT) == S_IFREG && sz > 0 {
            let ptr = grace_alloc(sz + 1)
            var off: i64 = 0
            while off < sz {
                let n = linux_read_retry(fd, ptr + off, sz - off)
                if n <= 0 { break }
                off += n
            }
            let _ = sys_close(fd)
            __mem.store_u8(ptr, off, 0)
            return __mem.str_from_ptr(ptr)
        }
    }
    let data = read_fd_all_bytes(fd)
    let _ = sys_close(fd)
    data.to_str()
}

/// Reads entire binary file at `path` into an owned `Bytes` (empty on error).
pub fn grace_fs_read_bytes(path: str) -> Bytes {
    let fd = sys_openat_str(path, O_RDONLY | O_CLOEXEC, 0)
    if fd < 0 { return Bytes.new() }
    let data = read_fd_all_bytes(fd)
    let _ = sys_close(fd)
    data
}

/// Reads up to `max_bytes` from the beginning of `path` into owned `Bytes` (empty on error).
pub fn grace_fs_read_head(path: str, max_bytes: i64) -> Bytes {
    if max_bytes <= 0 { return Bytes.new() }
    let fd = sys_openat_str(path, O_RDONLY | O_CLOEXEC, 0)
    if fd < 0 { return Bytes.new() }
    let st = __mem.stack_alloc(STAT_SIZE)
    var r = __sys.call2(SYS_FSTAT, fd, st)
    while r == -EINTR { r = __sys.call2(SYS_FSTAT, fd, st) }
    if r == 0 {
        let mode = __mem.load_u32(st, STAT_OFF_MODE)
        let sz = __mem.load_i64(st, STAT_OFF_SIZE)
        if (mode & S_IFMT) == S_IFREG && sz > 0 {
            let want = if sz < max_bytes { sz } else { max_bytes }
            var out = Bytes.with_capacity(want)
            while out.len() < want {
                let off = out.len()
                let n = linux_read_retry(fd, bytes_data(out) + off, want - off)
                if n <= 0 { break }
                out.set_len(off + n)
            }
            let _ = sys_close(fd)
            return out
        }
    }
    let init_cap = if max_bytes < 65536 { max_bytes } else { 65536 }
    var out = Bytes.with_capacity(init_cap)
    while out.len() < max_bytes {
        let off = out.len()
        let rem = max_bytes - off
        let chunk = if rem < 65536 { rem } else { 65536 }
        out.reserve(chunk)
        let n = linux_read_retry(fd, bytes_data(out) + off, chunk)
        if n <= 0 { break }
        out.set_len(off + n)
    }
    let _ = sys_close(fd)
    out
}

/// Reads UTF-8 file at `path` and splits into lines (`StrVec`).
pub fn grace_fs_read_lines(path: str) -> StrVec {
    let txt = grace_fs_read_text(path)
    split_lines_pure(txt)
}

/// Writes UTF-8 `content` to `path` (creating or truncating). Returns `1` on success.
pub fn grace_fs_write_text(path: str, content: str) -> i64 {
    let fd = sys_openat_str(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, MODE_FILE_DEFAULT)
    if fd < 0 { return 0 }
    let n = str.len(content)
    var ok = true
    if n > 0 {
        ok = sys_write_all_ptr(fd, __mem.ptr_of(content), n)
    }
    let _ = sys_close(fd)
    if ok { return 1 }
    0
}

/// Writes raw `Bytes` buffer `content` to `path`. Returns `1` on success.
pub fn grace_fs_write_bytes(path: str, content: Bytes) -> i64 {
    let fd = sys_openat_str(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, MODE_FILE_DEFAULT)
    if fd < 0 { return 0 }
    let n = content.len()
    var ok = true
    if n > 0 {
        ok = sys_write_all_ptr(fd, bytes_data(content), n)
    }
    let _ = sys_close(fd)
    if ok { return 1 }
    0
}

/// Appends UTF-8 `content` to `path` (creating if missing). Returns `1` on success.
pub fn grace_fs_append_text(path: str, content: str) -> i64 {
    let fd = sys_openat_str(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, MODE_FILE_DEFAULT)
    if fd < 0 { return 0 }
    let n = str.len(content)
    var ok = true
    if n > 0 {
        ok = sys_write_all_ptr(fd, __mem.ptr_of(content), n)
    }
    let _ = sys_close(fd)
    if ok { return 1 }
    0
}

/// Returns `1` if `path` exists, `0` otherwise (`SYS_newfstatat`).
pub fn grace_fs_exists(path: str) -> i64 {
    var st = Bytes.zeroed(STAT_SIZE)
    if sys_stat_path(path, 0, mut st) == 0 { return 1 }
    0
}

/// Returns byte size of file at `path`, or `-1` if missing (`SYS_newfstatat`).
pub fn grace_fs_file_size(path: str) -> i64 {
    var st = Bytes.zeroed(STAT_SIZE)
    if sys_stat_path(path, 0, mut st) != 0 { return -1 }
    __mem.load_i64(bytes_data(st), STAT_OFF_SIZE)
}

/// Returns `1` if `path` is a regular file, `0` otherwise (`SYS_newfstatat`).
pub fn grace_fs_is_file(path: str) -> i64 {
    var st = Bytes.zeroed(STAT_SIZE)
    if sys_stat_path(path, 0, mut st) != 0 { return 0 }
    let mode = __mem.load_u32(bytes_data(st), STAT_OFF_MODE)
    if (mode & S_IFMT) == S_IFREG { return 1 }
    0
}

/// Returns `1` if `path` is a directory, `0` otherwise (`SYS_newfstatat`).
pub fn grace_fs_is_dir(path: str) -> i64 {
    var st = Bytes.zeroed(STAT_SIZE)
    if sys_stat_path(path, 0, mut st) != 0 { return 0 }
    let mode = __mem.load_u32(bytes_data(st), STAT_OFF_MODE)
    if (mode & S_IFMT) == S_IFDIR { return 1 }
    0
}

/// Returns last modification time in Unix seconds, or `0` if missing (`SYS_newfstatat`).
pub fn grace_fs_mtime_sec(path: str) -> i64 {
    var st = Bytes.zeroed(STAT_SIZE)
    if sys_stat_path(path, 0, mut st) != 0 { return 0 }
    __mem.load_i64(bytes_data(st), STAT_OFF_MTIME)
}

/// Removes file or empty directory at `path` via `SYS_unlink` / `SYS_rmdir`.
pub fn grace_fs_remove(path: str) -> i64 {
    if str.len(path) == 0 { return 0 }
    let p = __mem.ptr_of(path)
    let r = linux_unlink(p)
    if r == 0 { return 1 }
    if r == -EISDIR {
        if __sys.call3(SYS_UNLINKAT, AT_FDCWD, p, AT_REMOVEDIR) == 0 { return 1 }
    }
    0
}

/// Helper: reads direct directory entries (`names` + parallel `d_type` in `types`) via `SYS_getdents64`.
fn read_dir_entries_raw(path: str, mut names: StrVec, mut types: Vec) -> bool {
    let fd = sys_openat_str(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0)
    if fd < 0 { return false }
    let ok = read_dir_entries_fd(fd, mut names, mut types)
    let _ = sys_close(fd)
    ok
}

fn read_dir_entries_fd(fd: i64, mut names: StrVec, mut types: Vec) -> bool {
    var buf = Bytes.zeroed(BUF_IO_DEFAULT)
    let bptr = bytes_data(buf)
    while true {
        let nread = __sys.call3(SYS_GETDENTS64, fd, bptr, BUF_IO_DEFAULT)
        if nread == -EINTR { continue }
        if nread < 0 { return false }
        if nread == 0 { break }
        var pos: i64 = 0
        while pos + 19 <= nread {
            let reclen = __mem.load_u16(bptr, pos + 16)
            if reclen < 20 || pos + reclen > nread { return false }
            let dtype = buf[pos + 18]
            let noff = pos + 19
            let nlim = pos + reclen
            var nend = noff
            while nend < nlim && __mem.load_u8(bptr, nend) != 0 {
                nend += 1
            }
            let nlen = nend - noff
            if nend < nlim && nlen > 0 {
                let is_dot = (nlen == 1 && __mem.load_u8(bptr, noff) == 46) ||
                             (nlen == 2 && __mem.load_u8(bptr, noff) == 46 && __mem.load_u8(bptr, noff + 1) == 46)
                if !is_dot {
                    names.push(__mem.str_from_ptr(bptr + noff))
                    types.push(dtype)
                }
            }
            pos += reclen
        }
    }
    true
}

// Resolve each child relative to its open parent. A symlink replacing a
// directory between unlinkat and openat must never redirect the traversal.
fn remove_entry_at(parent: i64, name: str) -> bool {
    let p = __mem.ptr_of(name)
    let result = __sys.call3(SYS_UNLINKAT, parent, p, 0)
    if result == 0 { return true }
    if result != -EISDIR { return false }

    let fd = __sys.call4(SYS_OPENAT, parent, p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0)
    if fd < 0 { return false }
    var names = StrVec.new()
    var types = Vec.new()
    var ok = read_dir_entries_fd(fd, mut names, mut types)
    var i: i64 = 0
    while ok && i < names.len() {
        ok = remove_entry_at(fd, names.get(i))
        i += 1
    }
    let _ = sys_close(fd)
    ok && __sys.call3(SYS_UNLINKAT, parent, p, AT_REMOVEDIR) == 0
}

/// Recursively removes a file, symlink, or directory tree without following links.
pub fn grace_fs_remove_all(path: str) -> i64 {
    var end = str.len(path)
    while end > 0 && str.byte_at(path, end - 1) == 47 { end -= 1 }
    if end == 0 { return 0 }
    var start = end
    while start > 0 && str.byte_at(path, start - 1) != 47 { start -= 1 }
    let name = str.slice(path, start, end)
    if str.eq(name, ".") || str.eq(name, "..") { return 0 }
    if remove_entry_at(AT_FDCWD, str.slice(path, 0, end)) { return 1 }
    0
}

/// Recursively creates directory tree at `path` via `SYS_mkdir`. Returns `1` on success.
pub fn grace_fs_mkdir_all(path: str) -> i64 {
    var len = str.len(path)
    if len == 0 { return 0 }
    while len > 1 && str.byte_at(path, len - 1) == 47 {
        len -= 1
    }
    var i: i64 = 1
    while i < len {
        if str.byte_at(path, i) == 47 {
            let pref = str.slice(path, 0, i)
            let r = __sys.call3(SYS_MKDIRAT, AT_FDCWD, __mem.ptr_of(pref), MODE_DIR_DEFAULT)
            if r != 0 && r != -EEXIST { return 0 }
        }
        i += 1
    }
    let final_dir = str.slice(path, 0, len)
    let r = __sys.call3(SYS_MKDIRAT, AT_FDCWD, __mem.ptr_of(final_dir), MODE_DIR_DEFAULT)
    if r == 0 { return 1 }
    if r == -EEXIST { return grace_fs_is_dir(final_dir) }
    0
}

/// Copies a file from `src` to `dst` using `SYS_sendfile` zero-copy fast path
/// with automatic read/write fallback. Returns `1` on success.
pub fn grace_fs_copy_file(src: str, dst: str) -> i64 {
    let in_fd = sys_openat_str(src, O_RDONLY | O_CLOEXEC, 0)
    if in_fd < 0 { return 0 }
    var st = Bytes.zeroed(STAT_SIZE)
    if sys_fstat_fd(in_fd, mut st) != 0 || (__mem.load_u32(bytes_data(st), STAT_OFF_MODE) & S_IFMT) == S_IFDIR {
        let _ = sys_close(in_fd)
        return 0
    }
    // Compare the opened files before truncation, including hard-link aliases.
    let out_fd = sys_openat_str(dst, O_WRONLY | O_CREAT | O_CLOEXEC, MODE_FILE_DEFAULT)
    if out_fd < 0 {
        let _ = sys_close(in_fd)
        return 0
    }
    var dest = Bytes.zeroed(STAT_SIZE)
    var ok = sys_fstat_fd(out_fd, mut dest) == 0
    if ok && __mem.load_i64(bytes_data(st), STAT_OFF_DEV) == __mem.load_i64(bytes_data(dest), STAT_OFF_DEV) &&
        __mem.load_i64(bytes_data(st), STAT_OFF_INO) == __mem.load_i64(bytes_data(dest), STAT_OFF_INO)
    {
        ok = false
    }
    if ok && (__mem.load_u32(bytes_data(dest), STAT_OFF_MODE) & S_IFMT) == S_IFREG {
        ok = __sys.call2(SYS_FTRUNCATE, out_fd, 0) == 0
    }

    var use_fallback = true
    let mode = __mem.load_u32(bytes_data(st), STAT_OFF_MODE)
    var remaining = __mem.load_i64(bytes_data(st), STAT_OFF_SIZE)
    if ok && (mode & S_IFMT) == S_IFREG && remaining > 0 {
        use_fallback = false
        while remaining > 0 {
            var chunk = remaining
            if chunk > MAX_SENDFILE_CHUNK { chunk = MAX_SENDFILE_CHUNK }
            let sent = __sys.call4(SYS_SENDFILE, out_fd, in_fd, 0, chunk)
            if sent > 0 {
                remaining -= sent
            } else if sent == -EINTR {
                continue
            } else if sent == -EINVAL || sent == -ENOSYS {
                use_fallback = true
                break
            } else {
                ok = false
                break
            }
        }
    }

    if ok && use_fallback {
        var buf = Bytes.zeroed(65536)
        while true {
            let n = linux_read_retry(in_fd, bytes_data(buf), 65536)
            if n == 0 { break }
            if n < 0 {
                ok = false
                break
            }
            if !sys_write_all_ptr(out_fd, bytes_data(buf), n) {
                ok = false
                break
            }
        }
    }

    let _ = sys_close(in_fd)
    if sys_close(out_fd) != 0 { return 0 }
    if ok { return 1 }
    0
}

/// Atomically renames `from` to `to` (`SYS_rename`). Returns `1` on success.
pub fn grace_fs_rename(from: str, to: str) -> i64 {
    if str.len(from) == 0 || str.len(to) == 0 { return 0 }
    if __sys.call4(SYS_RENAMEAT, AT_FDCWD, __mem.ptr_of(from), AT_FDCWD, __mem.ptr_of(to)) == 0 { return 1 }
    0
}

/// Creates hard link `dst` pointing to `src` (`SYS_link`). Returns `1` on success.
pub fn grace_fs_hard_link(src: str, dst: str) -> i64 {
    if str.len(src) == 0 || str.len(dst) == 0 { return 0 }
    if __sys.call5(SYS_LINKAT, AT_FDCWD, __mem.ptr_of(src), AT_FDCWD, __mem.ptr_of(dst), 0) == 0 { return 1 }
    0
}

/// Marks `path` executable (`0755`, `SYS_chmod`). Returns `1` on success.
pub fn grace_fs_chmod_exec(path: str) -> i64 {
    if str.len(path) == 0 { return 0 }
    if __sys.call3(SYS_FCHMODAT, AT_FDCWD, __mem.ptr_of(path), MODE_DIR_DEFAULT) == 0 { return 1 }
    0
}

/// Returns sorted entry names inside directory `path` via `SYS_getdents64`.
pub fn grace_fs_list_dir(path: str) -> StrVec {
    var names = StrVec.new()
    if str.len(path) == 0 { return names }
    var types = Vec.new()
    let _ = read_dir_entries_raw(path, mut names, mut types)
    names.sort()
    names
}

fn walk_dir_rec(dir: str, mut out: StrVec, depth: i64) {
    if depth > MAX_WALK_DEPTH { return }
    var names = StrVec.new()
    var types = Vec.new()
    if !read_dir_entries_raw(dir, mut names, mut types) { return }
    var st = Bytes.zeroed(STAT_SIZE)
    let n = names.len()
    var i: i64 = 0
    while i < n {
        let sub = grace_fs_path_join(dir, names.get(i))
        let dt = types[i]
        if dt == DT_DIR {
            walk_dir_rec(sub, mut out, depth + 1)
        } else if dt == DT_REG {
            out.push(sub)
        } else if dt == DT_UNKNOWN {
            if sys_stat_path(sub, AT_SYMLINK_NOFOLLOW, mut st) == 0 {
                let mt = __mem.load_u32(bytes_data(st), STAT_OFF_MODE) & S_IFMT
                if mt == S_IFDIR {
                    walk_dir_rec(sub, mut out, depth + 1)
                } else if mt == S_IFREG {
                    out.push(sub)
                }
            }
        }
        i += 1
    }
}

/// Recursively walks `root` via `SYS_getdents64` and returns sorted file paths.
pub fn grace_fs_walk_dir(root: str) -> StrVec {
    var out = StrVec.new()
    if str.len(root) == 0 { return out }
    if grace_fs_is_file(root) != 0 {
        out.push(root)
        return out
    }
    walk_dir_rec(root, mut out, 0)
    out.sort()
    out
}

/// Appends `/`-separated components of `p` onto `dst` in reverse order (for stack-based queue).
fn push_path_parts_rev(p: str, mut dst: StrVec) {
    let n = str.len(p)
    var end = n
    while end > 0 {
        while end > 0 && str.byte_at(p, end - 1) == 47 {
            end -= 1
        }
        if end == 0 { break }
        var start = end
        while start > 0 && str.byte_at(p, start - 1) != 47 {
            start -= 1
        }
        dst.push(str.slice(p, start, end))
        end = start
    }
}

/// Builds an absolute POSIX path string from resolved path components.
fn build_abs_from_parts(parts: StrVec) -> str {
    let n = parts.len()
    if n == 0 { return dup_str("/") }
    var sb = StringBuilder.with_capacity(n * 16)
    var i: i64 = 0
    while i < n {
        sb.push_byte(47)
        sb.push_str(parts.get(i))
        i += 1
    }
    sb.finish()
}

/// Resolves `path` to a normalized absolute filesystem path, expanding symlinks
/// via `SYS_readlink` (pure Grace `realpath` + lexical fallback for non-existent paths).
/// Returns `""` when the path needs more than `MAX_SYMLINK_DEPTH` (40) symlinks, as the kernel does.
pub fn grace_fs_abs_path(path: str) -> str {
    if str.len(path) == 0 { return grace_sys_cwd() }
    var initial: str = ""
    if str.byte_at(path, 0) == 47 {
        initial = dup_str(path)
    } else {
        let cwd = grace_sys_cwd()
        initial = grace_fs_path_join(cwd, path)
    }

    var resolved = StrVec.with_capacity(16)
    var pending = StrVec.with_capacity(16)
    push_path_parts_rev(initial, mut pending)

    var link_buf = Bytes.zeroed(4096)
    let lbptr = bytes_data(link_buf)
    var symlinks_followed: i64 = 0

    while pending.len() > 0 {
        let seg = pending.pop()
        if str.len(seg) == 0 || str.eq(seg, ".") {
            continue
        }
        if str.eq(seg, "..") {
            if resolved.len() > 0 {
                let _ = resolved.pop()
            }
            continue
        }
        resolved.push(seg)
        let cand = build_abs_from_parts(resolved)
        let nr = __sys.call4(SYS_READLINKAT, AT_FDCWD, __mem.ptr_of(cand), lbptr, 4096)
        if nr > 0 {
            // Refuse targets that filled the readlink buffer (possible truncation) or exceed ELOOP depth.
            if nr >= 4096 || symlinks_followed >= MAX_SYMLINK_DEPTH { return dup_str("") }
            symlinks_followed += 1
            let _ = resolved.pop()
            let target = link_buf.slice_str(0, nr)
            if str.len(target) > 0 && str.byte_at(target, 0) == 47 {
                resolved.clear()
            }
            push_path_parts_rev(target, mut pending)
        }
    }

    build_abs_from_parts(resolved)
}

// ===========================================================================
// 6. File handles, streaming I/O, memory maps, watchers, and paths
// ===========================================================================

// SQLite needs independent opens of the same inode to contend, even within
// one process. Linux OFD locks also conflict with ordinary SQLite POSIX locks.
const F_OFD_SETLK: i64 = 37
const F_RDLCK: i64 = 0
const F_WRLCK: i64 = 1
const F_UNLCK: i64 = 2

fn sql_stat(fd: i64, st: i64) -> bool {
    var r = __sys.call2(SYS_FSTAT, fd, st)
    while r == -EINTR { r = __sys.call2(SYS_FSTAT, fd, st) }
    r == 0 && (__mem.load_u32(st, STAT_OFF_MODE) & S_IFMT) == S_IFREG
}

/// Opens a regular SQLite database or journal without truncating it.
/// Modes 0/3 require an existing file, 1 allows creation and 2 requires it.
pub fn sql_open(path: str, mode: i64) -> i64 {
    var flags = O_CLOEXEC | O_NONBLOCK
    if mode == 0 { flags = flags | O_RDONLY }
    else if mode == 1 { flags = flags | O_RDWR | O_CREAT }
    else if mode == 2 { flags = flags | O_RDWR | O_CREAT | O_EXCL }
    else if mode == 3 { flags = flags | O_RDWR }
    else { return -1 }
    // O_NONBLOCK avoids hanging on a FIFO before fstat rejects it.
    let fd = sys_openat_str(path, flags, 0o600)
    if fd < 0 { return -1 }
    if !sql_stat(fd, __mem.stack_alloc(STAT_SIZE)) {
        let _ = sys_close(fd)
        return -1
    }
    fd
}

pub fn sql_close(fd: i64) {
    // close releases the descriptor even on EINTR. Retrying could close a
    // descriptor reused by another thread.
    let _ = sys_close(fd)
}

/// Nonblocking byte-range lock. Kinds 0, 1 and 2 unlock, share and exclude.
pub fn sql_lock(fd: i64, offset: i64, n: i64, kind: i64) -> bool {
    if fd < 0 || offset < 0 || n <= 0 || offset > RT_I64_MAX - n { return false }
    if kind < 0 || kind > 2 { return false }
    let op = if kind == 0 { F_UNLCK } else if kind == 1 { F_RDLCK } else { F_WRLCK }
    // Linux x86-64 and AArch64 use the same 32-byte flock. The OFD ABI
    // requires a zero l_pid. Both padding fields are initialized as well.
    let lock = __mem.stack_alloc(32)
    __mem.store_i64(lock, 0, 0)
    __mem.store_u16(lock, 0, op)
    __mem.store_u16(lock, 2, SEEK_SET)
    __mem.store_i64(lock, 8, offset)
    __mem.store_i64(lock, 16, n)
    __mem.store_i64(lock, 24, 0)
    var r = __sys.call3(SYS_FCNTL, fd, F_OFD_SETLK, lock)
    while r == -EINTR { r = __sys.call3(SYS_FCNTL, fd, F_OFD_SETLK, lock) }
    r == 0
}

pub fn sql_size(fd: i64) -> i64 {
    if fd < 0 { return -1 }
    let st = __mem.stack_alloc(STAT_SIZE)
    if !sql_stat(fd, st) { return -1 }
    __mem.load_i64(st, STAT_OFF_SIZE)
}

/// Populates `out[0..4]` with `[ino, size, mtime_sec, mtime_nsec]` via one `fstat(fd)`.
pub fn sql_file_stamp(fd: i64, mut out: Vec[i64]) -> bool {
    if fd < 0 || out.len() < 4 { return false }
    let st = __mem.stack_alloc(STAT_SIZE)
    if !sql_stat(fd, st) { return false }
    out[0] = __mem.load_i64(st, STAT_OFF_INO)
    out[1] = __mem.load_i64(st, STAT_OFF_SIZE)
    out[2] = __mem.load_i64(st, STAT_OFF_MTIME)
    out[3] = __mem.load_i64(st, STAT_OFF_MTIME + 8)
    true
}

// pread64 and pwrite64 both take the complete 64-bit offset in argument 4.
// Retry interrupted and short transfers without moving the shared file cursor.
fn sql_transfer(nr: i64, fd: i64, off: i64, data: i64, n: i64) -> bool {
    var done = 0
    while done < n {
        let r = __sys.call4(nr, fd, data + done, n - done, off + done)
        if r == -EINTR { continue }
        if r <= 0 { return false }
        done += r
    }
    true
}

/// Returns exactly n bytes or an empty buffer on error or premature EOF.
pub fn sql_read(fd: i64, off: i64, n: i64) -> Bytes {
    if fd < 0 || off < 0 || n <= 0 || off > RT_I64_MAX - n { return Bytes.new() }
    // Avoid reserving a corrupt length from a file header on a short file.
    if n > BUF_IO_DEFAULT && off + n > sql_size(fd) { return Bytes.new() }
    let pread64 = if LINUX_ARM64 == 1 { 67 } else { 17 }
    var out = Bytes.with_capacity(n)
    if sql_transfer(pread64, fd, off, bytes_data(out), n) { out.set_len(n) }
    out
}

/// Reads exactly n bytes directly into `out` (replacing its contents) with zero extra copy.
pub fn sql_read_into(fd: i64, off: i64, n: i64, mut out: Bytes) -> bool {
    out.clear()
    if n == 0 { return true }
    if fd < 0 || off < 0 || n < 0 || off > RT_I64_MAX - n { return false }
    if n > BUF_IO_DEFAULT && off + n > sql_size(fd) { return false }
    let pread64 = if LINUX_ARM64 == 1 { 67 } else { 17 }
    out.reserve(n)
    if !sql_transfer(pread64, fd, off, bytes_data(out), n) { return false }
    out.set_len(n)
    true
}

/// Reads exactly n bytes directly into caller-provided memory `dst` with zero allocation.
pub fn sql_read_at(fd: i64, off: i64, dst: i64, n: i64) -> bool {
    if n == 0 { return true }
    if fd < 0 || off < 0 || n < 0 || dst == 0 || off > RT_I64_MAX - n { return false }
    let pread64 = if LINUX_ARM64 == 1 { 67 } else { 17 }
    sql_transfer(pread64, fd, off, dst, n)
}

pub fn sql_write(fd: i64, off: i64, data: Bytes) -> bool {
    let n = data.len()
    if fd < 0 || off < 0 || off > RT_I64_MAX - n { return false }
    let pwrite64 = if LINUX_ARM64 == 1 { 68 } else { 18 }
    sql_transfer(pwrite64, fd, off, bytes_data(data), n)
}

pub fn sql_write_slice(fd: i64, off: i64, data: Bytes, data_off: i64, n: i64) -> bool {
    if fd < 0 || off < 0 || data_off < 0 || n < 0 || data_off > data.len() - n || off > RT_I64_MAX - n { return false }
    if n == 0 { return true }
    let pwrite64 = if LINUX_ARM64 == 1 { 68 } else { 18 }
    sql_transfer(pwrite64, fd, off, bytes_data(data) + data_off, n)
}

pub fn sql_sync(fd: i64) -> bool {
    if fd < 0 { return false }
    var r = __sys.call1(SYS_FSYNC, fd)
    while r == -EINTR { r = __sys.call1(SYS_FSYNC, fd) }
    r == 0
}

pub fn sql_truncate(fd: i64, n: i64) -> bool {
    if fd < 0 || n < 0 { return false }
    var r = __sys.call2(SYS_FTRUNCATE, fd, n)
    while r == -EINTR { r = __sys.call2(SYS_FTRUNCATE, fd, n) }
    r == 0
}

// Flush data and the metadata needed to retrieve it, including file size.
// Directory operations and new journal publication use full synchronization.
pub fn sql_data_sync(fd: i64) -> bool {
    if fd < 0 { return false }
    var r = __sys.call1(SYS_FDATASYNC, fd)
    while r == -EINTR { r = __sys.call1(SYS_FDATASYNC, fd) }
    r == 0
}

/// Persist a database or journal directory entry after creation or removal.
pub fn sql_sync_parent(path: str) -> bool {
    if str.is_empty(path) { return false }
    let parent = grace_fs_path_parent(path)
    let dir = if str.is_empty(parent) { "." } else { parent }
    let fd = sys_openat_str(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0)
    grace_free(__mem.ptr_of(parent))
    if fd < 0 { return false }
    let synced = sql_sync(fd)
    let closed = sys_close(fd)
    synced && closed == 0
}

/// Direct Linux file descriptor handle with zero-copy `Bytes` I/O and advisory locking.
pub struct File {
    pub fd: i64,
}

impl File {
    /// Opens an existing file read-only (`O_RDONLY | O_CLOEXEC`).
    pub fn open(path: str) -> File {
        File { fd: sys_openat_str(path, O_RDONLY | O_CLOEXEC, 0) }
    }

    /// Creates or truncates a file write-only (`O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC`).
    pub fn create(path: str) -> File {
        File { fd: sys_openat_str(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, MODE_FILE_DEFAULT) }
    }

    /// Opens or creates a file for reading and writing (`O_RDWR | O_CREAT | O_CLOEXEC`).
    pub fn open_rw(path: str) -> File {
        File { fd: sys_openat_str(path, O_RDWR | O_CREAT | O_CLOEXEC, MODE_FILE_DEFAULT) }
    }

    /// Opens or creates a file in append mode (`O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC`).
    pub fn open_append(path: str) -> File {
        File { fd: sys_openat_str(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, MODE_FILE_DEFAULT) }
    }

    /// Wraps a raw file descriptor.
    pub fn from_fd(fd: i64) -> File {
        File { fd: fd }
    }

    /// Returns `true` if the underlying file descriptor is valid (`>= 0`).
    pub fn is_valid(self) -> bool {
        self.fd >= 0
    }

    /// Zero-copy reads up to `max` bytes onto the end of `buf`.
    /// Returns bytes read (`> 0`), `0` on EOF, or `-1` on error.
    pub fn read_into(self, mut buf: Bytes, max: i64) -> i64 {
        if self.fd < 0 { return -1 }
        if max <= 0 { return 0 }
        let old_len = buf.len()
        buf.reserve(max)
        let ptr = bytes_data(buf)
        let n = linux_read_retry(self.fd, ptr + old_len, max)
        if n > 0 {
            buf.set_len(old_len + n)
            return n
        }
        if n == 0 { return 0 }
        -1
    }

    /// Writes up to `len` bytes from `buf[off..off+len]` to the file.
    /// Returns bytes written (`>= 0`), or `-1` on error.
    pub fn write_slice(self, buf: Bytes, off: i64, len: i64) -> i64 {
        if self.fd < 0 { return -1 }
        let blen = buf.len()
        if off < 0 || len <= 0 || off >= blen { return 0 }
        var actual = len
        if actual > blen - off { actual = blen - off }
        let ptr = bytes_data(buf)
        let n = sys_write_retry(self.fd, ptr + off, actual)
        if n < 0 { return -1 }
        n
    }

    /// Writes all bytes in `buf` to the file, handling short writes and `EINTR`.
    pub fn write_all(self, buf: Bytes) -> bool {
        if self.fd < 0 { return false }
        let n = buf.len()
        if n == 0 { return true }
        sys_write_all_ptr(self.fd, bytes_data(buf), n)
    }

    /// Repositions the file offset via `SYS_lseek` (`SEEK_SET`/`SEEK_CUR`/`SEEK_END`).
    /// Returns the new absolute offset, or `-1` on error.
    pub fn seek(self, off: i64, whence: i64) -> i64 {
        if self.fd < 0 { return -1 }
        let r = __sys.call3(SYS_LSEEK, self.fd, off, whence)
        if r < 0 { return -1 }
        r
    }

    /// Flushes kernel dirty pages & metadata to storage via `SYS_fsync`.
    pub fn fsync(self) -> bool {
        if self.fd < 0 { return false }
        var r = __sys.call1(SYS_FSYNC, self.fd)
        while r == -EINTR {
            r = __sys.call1(SYS_FSYNC, self.fd)
        }
        r == 0
    }

    /// Truncates or extends the file to `size` bytes via `SYS_ftruncate`.
    pub fn truncate(self, size: i64) -> bool {
        if self.fd < 0 || size < 0 { return false }
        var r = __sys.call2(SYS_FTRUNCATE, self.fd, size)
        while r == -EINTR {
            r = __sys.call2(SYS_FTRUNCATE, self.fd, size)
        }
        r == 0
    }

    /// Acquires an advisory `flock` lock (`exclusive`: `LOCK_EX` vs `LOCK_SH`, `nonblock`: `LOCK_NB`).
    pub fn flock(self, exclusive: bool, nonblock: bool) -> bool {
        if self.fd < 0 { return false }
        var op = LOCK_SH
        if exclusive { op = LOCK_EX }
        if nonblock { op = op | LOCK_NB }
        var r = __sys.call2(SYS_FLOCK, self.fd, op)
        while r == -EINTR {
            r = __sys.call2(SYS_FLOCK, self.fd, op)
        }
        r == 0
    }

    /// Releases an advisory `flock` lock (`LOCK_UN`).
    pub fn funlock(self) -> bool {
        if self.fd < 0 { return false }
        __sys.call2(SYS_FLOCK, self.fd, LOCK_UN) == 0
    }

    /// Returns the file's current byte size via `SYS_fstat`, or `-1` on error.
    pub fn size(self) -> i64 {
        if self.fd < 0 { return -1 }
        var st = Bytes.zeroed(STAT_SIZE)
        if sys_fstat_fd(self.fd, mut st) != 0 { return -1 }
        __mem.load_i64(bytes_data(st), STAT_OFF_SIZE)
    }

    /// Closes the file descriptor and marks it invalid (`-1`).
    pub fn close(mut self) {
        if self.fd >= 0 {
            let _ = sys_close(self.fd)
            self.fd = -1
        }
    }
}

/// 8 KiB buffered streaming line/chunk reader over `File`.
pub struct BufReader {
    pub file: File,
    pub buf: Bytes,
    pub pos: i64,
    pub filled: i64,
    pub cap: i64,
    pub eof: bool,
}

impl BufReader {
    /// Creates an 8 KiB `BufReader` wrapping `file`.
    pub fn new(take file: File) -> BufReader {
        BufReader {
            file: file,
            buf: Bytes.zeroed(BUF_IO_DEFAULT),
            pos: 0,
            filled: 0,
            cap: BUF_IO_DEFAULT,
            eof: false,
        }
    }

    /// Creates a `BufReader` with explicit buffer capacity `cap` (minimum 64 bytes).
    pub fn with_capacity(take file: File, cap: i64) -> BufReader {
        var c = cap
        if c < 64 { c = 64 }
        BufReader {
            file: file,
            buf: Bytes.zeroed(c),
            pos: 0,
            filled: 0,
            cap: c,
            eof: false,
        }
    }

    /// Returns `true` if the underlying file is open.
    pub fn is_valid(self) -> bool {
        self.file.is_valid()
    }

    /// Returns `true` if EOF has been reached and no buffered bytes remain.
    pub fn is_eof(self) -> bool {
        self.eof && self.pos >= self.filled
    }

    /// Refills the internal buffer when empty. Returns buffered bytes available (`0` on EOF, `-1` on error).
    pub fn fill_buf(mut self) -> i64 {
        if self.pos < self.filled {
            return self.filled - self.pos
        }
        if !self.file.is_valid() {
            self.eof = true
            return -1
        }
        self.pos = 0
        self.filled = 0
        let n = linux_read_retry(self.file.fd, bytes_data(self.buf), self.cap)
        if n > 0 {
            self.filled = n
            return n
        }
        if n == 0 {
            self.eof = true
            return 0
        }
        -1
    }

    /// Reads a single byte (`0..255`), or `-1` on EOF/error.
    pub fn read_byte(mut self) -> i64 {
        if self.pos >= self.filled {
            if self.fill_buf() <= 0 { return -1 }
        }
        let b = self.buf[self.pos]
        self.pos += 1
        b
    }

    /// Reads the next line (stripping trailing `\n` and optional `\r`).
    pub fn read_line(mut self) -> str {
        var sb = StringBuilder.with_capacity(128)
        while true {
            if self.pos >= self.filled {
                if self.fill_buf() <= 0 { break }
            }
            var scan = self.pos
            var found_nl = false
            while scan < self.filled {
                if self.buf[scan] == 10 {
                    found_nl = true
                    break
                }
                scan += 1
            }
            if scan > self.pos {
                sb.push_str(self.buf.slice_str(self.pos, scan - self.pos))
            }
            if found_nl {
                self.pos = scan + 1
                break
            }
            self.pos = scan
        }
        let line = sb.finish()
        let ln = str.len(line)
        if ln > 0 && str.byte_at(line, ln - 1) == 13 {
            return str.slice(line, 0, ln - 1)
        }
        line
    }

    /// Reads up to `max` bytes into the end of `out`. Returns bytes read (`0` on EOF, `-1` on error).
    pub fn read_chunk(mut self, mut out: Bytes, max: i64) -> i64 {
        if max <= 0 { return 0 }
        let avail = self.filled - self.pos
        if avail > 0 {
            var chunk_n = avail
            if chunk_n > max { chunk_n = max }
            out.push_bytes_slice(self.buf, self.pos, chunk_n)
            self.pos += chunk_n
            return chunk_n
        }
        // Bypass internal buffer for large direct reads when buffer is empty
        if max >= self.cap {
            let n = self.file.read_into(mut out, max)
            if n == 0 { self.eof = true }
            return n
        }
        let got = self.fill_buf()
        if got <= 0 { return got }
        var chunk_n = got
        if chunk_n > max { chunk_n = max }
        out.push_bytes_slice(self.buf, self.pos, chunk_n)
        self.pos += chunk_n
        chunk_n
    }

    /// Reads all remaining bytes until EOF into an owned `Bytes`.
    pub fn read_all(mut self) -> Bytes {
        var out = Bytes.with_capacity(BUF_IO_DEFAULT)
        while true {
            let avail = self.filled - self.pos
            if avail > 0 {
                out.push_bytes_slice(self.buf, self.pos, avail)
                self.pos = self.filled
            }
            if self.fill_buf() <= 0 { break }
        }
        out
    }

    /// Reads all remaining bytes until EOF as a UTF-8 `str`.
    pub fn read_to_string(mut self) -> str {
        let b = self.read_all()
        b.to_str()
    }

    /// Closes the underlying `File`.
    pub fn close(mut self) {
        self.file.close()
    }
}

/// 8 KiB buffered streaming writer over `File` with explicit `flush()`.
pub struct BufWriter {
    pub file: File,
    pub buf: Bytes,
    pub cap: i64,
}

impl BufWriter {
    /// Creates an 8 KiB `BufWriter` wrapping `file`.
    pub fn new(take file: File) -> BufWriter {
        BufWriter {
            file: file,
            buf: Bytes.with_capacity(BUF_IO_DEFAULT),
            cap: BUF_IO_DEFAULT,
        }
    }

    /// Creates a `BufWriter` with explicit buffer capacity `cap` (minimum 64 bytes).
    pub fn with_capacity(take file: File, cap: i64) -> BufWriter {
        var c = cap
        if c < 64 { c = 64 }
        BufWriter {
            file: file,
            buf: Bytes.with_capacity(c),
            cap: c,
        }
    }

    /// Returns `true` if the underlying file is open.
    pub fn is_valid(self) -> bool {
        self.file.is_valid()
    }

    /// Returns the number of unflushed bytes currently buffered.
    pub fn buffered(self) -> i64 {
        self.buf.len()
    }

    /// Flushes all buffered bytes to the underlying `File`.
    pub fn flush(mut self) -> bool {
        if self.buf.len() == 0 { return self.file.is_valid() }
        let ok = self.file.write_all(self.buf)
        self.buf.clear()
        ok
    }

    /// Buffers a single byte, flushing automatically when full.
    pub fn write_byte(mut self, b: i64) -> bool {
        if self.buf.len() >= self.cap {
            if !self.flush() { return false }
        }
        self.buf.push(b)
        true
    }

    /// Writes UTF-8 string `s` through the buffer (bypasses buffer for large writes).
    pub fn write_str(mut self, s: str) -> bool {
        let n = str.len(s)
        if n == 0 { return true }
        if self.buf.len() + n > self.cap {
            if !self.flush() { return false }
            if n >= self.cap {
                return sys_write_all_ptr(self.file.fd, __mem.ptr_of(s), n)
            }
        }
        self.buf.push_str(s)
        true
    }

    /// Writes UTF-8 string `s` followed by `\n`.
    pub fn write_line(mut self, s: str) -> bool {
        if !self.write_str(s) { return false }
        self.write_byte(10)
    }

    /// Writes `data[off..off+len]` through the buffer.
    pub fn write_slice(mut self, data: Bytes, off: i64, len: i64) -> bool {
        let dlen = data.len()
        if off < 0 || len <= 0 || off >= dlen { return true }
        var actual = len
        if actual > dlen - off { actual = dlen - off }
        if self.buf.len() + actual > self.cap {
            if !self.flush() { return false }
            if actual >= self.cap {
                return sys_write_all_ptr(self.file.fd, bytes_data(data) + off, actual)
            }
        }
        self.buf.push_bytes_slice(data, off, actual)
        true
    }

    /// Writes all bytes of `data` through the buffer.
    pub fn write_bytes(mut self, data: Bytes) -> bool {
        self.write_slice(data, 0, data.len())
    }

    /// Flushes remaining buffered bytes and closes the underlying `File`.
    pub fn close(mut self) -> bool {
        let ok = self.flush()
        self.file.close()
        ok
    }
}

/// Zero-copy memory-mapped file (`SYS_mmap` / `SYS_munmap`) for GGUF weights,
/// SQLite pages, and large read-only or shared read-write datasets.
pub struct MemoryMap {
    pub base: i64,
    pub size: i64,
    pub writable: bool,
}

impl MemoryMap {
    /// Maps `path` read-only (`PROT_READ`, `MAP_PRIVATE`) and closes the fd immediately.
    pub fn mmap_readonly(path: str) -> MemoryMap {
        let fd = sys_openat_str(path, O_RDONLY | O_CLOEXEC, 0)
        if fd < 0 {
            return MemoryMap { base: 0, size: 0, writable: false }
        }
        var st = Bytes.zeroed(STAT_SIZE)
        if sys_fstat_fd(fd, mut st) != 0 {
            let _ = sys_close(fd)
            return MemoryMap { base: 0, size: 0, writable: false }
        }
        let sz = __mem.load_i64(bytes_data(st), STAT_OFF_SIZE)
        if sz <= 0 {
            let _ = sys_close(fd)
            return MemoryMap { base: 0, size: 0, writable: false }
        }
        let addr = __sys.call6(SYS_MMAP, 0, sz, PROT_READ, MAP_PRIVATE, fd, 0)
        let _ = sys_close(fd)
        if is_sys_err(addr) || addr == 0 {
            return MemoryMap { base: 0, size: 0, writable: false }
        }
        MemoryMap { base: addr, size: sz, writable: false }
    }

    /// Maps `path` read-write (`PROT_READ | PROT_WRITE`, `MAP_SHARED`) and closes the fd.
    pub fn mmap_readwrite(path: str) -> MemoryMap {
        let fd = sys_openat_str(path, O_RDWR | O_CLOEXEC, 0)
        if fd < 0 {
            return MemoryMap { base: 0, size: 0, writable: true }
        }
        var st = Bytes.zeroed(STAT_SIZE)
        if sys_fstat_fd(fd, mut st) != 0 {
            let _ = sys_close(fd)
            return MemoryMap { base: 0, size: 0, writable: true }
        }
        let sz = __mem.load_i64(bytes_data(st), STAT_OFF_SIZE)
        if sz <= 0 {
            let _ = sys_close(fd)
            return MemoryMap { base: 0, size: 0, writable: true }
        }
        let addr = __sys.call6(SYS_MMAP, 0, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0)
        let _ = sys_close(fd)
        if is_sys_err(addr) || addr == 0 {
            return MemoryMap { base: 0, size: 0, writable: true }
        }
        MemoryMap { base: addr, size: sz, writable: true }
    }

    /// Returns `true` if the mapping is active and non-empty.
    pub fn is_valid(self) -> bool {
        self.base != 0 && self.size > 0
    }

    /// Returns mapped length in bytes.
    pub fn len(self) -> i64 {
        self.size
    }

    /// Returns raw virtual base address (`0` if unmapped).
    pub fn addr(self) -> i64 {
        self.base
    }

    /// Bounds-checked unsigned byte load at index `i` (`0..255`, or `-1` if out of bounds).
    pub fn byte_at(self, i: i64) -> i64 {
        if self.base == 0 || i < 0 || i >= self.size { return -1 }
        __mem.load_u8(self.base + i)
    }

    /// Bounds-checked little-endian `u16` load at byte offset `off`.
    pub fn read_u16_le(self, off: i64) -> i64 {
        if self.base == 0 || off < 0 || off > self.size - 2 { return 0 }
        __mem.load_u16(self.base + off)
    }

    /// Bounds-checked little-endian `u32` load at byte offset `off`.
    pub fn read_u32_le(self, off: i64) -> i64 {
        if self.base == 0 || off < 0 || off > self.size - 4 { return 0 }
        __mem.load_u32(self.base + off)
    }

    /// Bounds-checked little-endian `i64` load at byte offset `off`.
    pub fn read_i64_le(self, off: i64) -> i64 {
        if self.base == 0 || off < 0 || off > self.size - 8 { return 0 }
        __mem.load_i64(self.base + off)
    }

    /// Bounds-checked byte write (only succeeds on `mmap_readwrite` mappings).
    pub fn write_u8(self, off: i64, val: i64) -> bool {
        if !self.writable || self.base == 0 || off < 0 || off >= self.size { return false }
        __mem.store_u8(self.base + off, val & 255)
        true
    }

    /// Bounds-checked little-endian `u32` write (only succeeds on `mmap_readwrite` mappings).
    pub fn write_u32_le(self, off: i64, val: i64) -> bool {
        if !self.writable || self.base == 0 || off < 0 || off > self.size - 4 { return false }
        __mem.store_u32(self.base + off, val)
        true
    }

    /// Bounds-checked little-endian `i64` write (only succeeds on `mmap_readwrite` mappings).
    pub fn write_i64_le(self, off: i64, val: i64) -> bool {
        if !self.writable || self.base == 0 || off < 0 || off > self.size - 8 { return false }
        __mem.store_i64(self.base + off, val)
        true
    }

    /// Copies `[off..off+len]` from the mapped region into an owned `Bytes`.
    pub fn slice_copy(self, off: i64, len: i64) -> Bytes {
        if self.base == 0 || off < 0 || len <= 0 || off >= self.size {
            return Bytes.new()
        }
        var actual = len
        if actual > self.size - off { actual = self.size - off }
        var out = Bytes.with_capacity(actual)
        var i: i64 = 0
        let src = self.base + off
        while i + 8 <= actual {
            out.push_u64_le(__mem.load_i64(src + i))
            i += 8
        }
        while i < actual {
            out.push(__mem.load_u8(src + i))
            i += 1
        }
        out
    }

    /// Advises kernel for sequential access (`MADV_SEQUENTIAL`).
    pub fn advise_sequential(self) -> bool {
        if !self.is_valid() { return false }
        __sys.call3(SYS_MADVISE, self.base, self.size, MADV_SEQUENTIAL) == 0
    }

    /// Advises kernel to back large mappings with Transparent Huge Pages (`MADV_HUGEPAGE`).
    pub fn advise_hugepage(self) -> bool {
        if !self.is_valid() { return false }
        __sys.call3(SYS_MADVISE, self.base, self.size, MADV_HUGEPAGE) == 0
    }

    /// Releases the virtual mapping via `SYS_munmap`.
    pub fn unmap(mut self) {
        if self.base != 0 && self.size > 0 {
            let _ = __sys.call2(SYS_MUNMAP, self.base, self.size)
        }
        self.base = 0
        self.size = 0
    }
}

/// Decoded Linux `inotify` filesystem event.
pub struct FsEvent {
    pub valid: bool,
    pub wd: i64,
    pub mask: i64,
    pub cookie: i64,
    pub name: str,
}

/// Real-time Linux `inotify` directory/file watcher (`SYS_inotify_init1` + `SYS_poll`).
pub struct FsWatcher {
    pub fd: i64,
    pub buf: Bytes,
    pub pos: i64,
    pub filled: i64,
}

impl FsWatcher {
    /// Creates a non-blocking `inotify` watcher (`IN_NONBLOCK | IN_CLOEXEC`).
    pub fn new() -> FsWatcher {
        let fd = __sys.call1(SYS_INOTIFY_INIT1, IN_NONBLOCK | IN_CLOEXEC)
        FsWatcher {
            fd: fd,
            buf: Bytes.zeroed(4096),
            pos: 0,
            filled: 0,
        }
    }

    /// Returns `true` if the `inotify` descriptor is open.
    pub fn is_valid(self) -> bool {
        self.fd >= 0
    }

    /// Registers a watch on `path` for `mask` events (`0` defaults to `IN_ALL_EVENTS`).
    /// Returns watch descriptor `wd >= 0`, or `-1` on error.
    pub fn watch(self, path: str, mask: i64) -> i64 {
        if self.fd < 0 || str.len(path) == 0 { return -1 }
        var m = mask
        if m == 0 { m = IN_ALL_EVENTS }
        let wd = __sys.call3(SYS_INOTIFY_ADD_WATCH, self.fd, __mem.ptr_of(path), m)
        if wd < 0 { return -1 }
        wd
    }

    /// Removes watch descriptor `wd` via `SYS_inotify_rm_watch`.
    pub fn unwatch(self, wd: i64) -> bool {
        if self.fd < 0 || wd < 0 { return false }
        __sys.call2(SYS_INOTIFY_RM_WATCH, self.fd, wd) == 0
    }

    /// Waits up to `timeout_ms` milliseconds for the next filesystem event
    /// (`0` = non-blocking poll, `< 0` = block indefinitely).
    pub fn poll_event(mut self, timeout_ms: i64) -> FsEvent {
        if self.fd < 0 {
            return FsEvent { valid: false, wd: -1, mask: 0, cookie: 0, name: "" }
        }
        // Drain any already-buffered events from previous `SYS_read` first
        if self.pos + 16 > self.filled {
            self.pos = 0
            self.filled = 0
            var pfd = Bytes.zeroed(8)
            pollfd_set(mut pfd, 0, self.fd, POLLIN)
            var pr = linux_poll(bytes_data(pfd), 1, timeout_ms)
            while pr == -EINTR {
                pr = linux_poll(bytes_data(pfd), 1, timeout_ms)
            }
            if pr <= 0 {
                return FsEvent { valid: false, wd: -1, mask: 0, cookie: 0, name: "" }
            }
            let nr = linux_read_retry(self.fd, bytes_data(self.buf), 4096)
            if nr < 16 {
                return FsEvent { valid: false, wd: -1, mask: 0, cookie: 0, name: "" }
            }
            self.filled = nr
        }
        let wd = __mem.load_i32(bytes_data(self.buf), self.pos)
        let mask = __mem.load_u32(bytes_data(self.buf), self.pos + 4)
        let cookie = __mem.load_u32(bytes_data(self.buf), self.pos + 8)
        let name_len = __mem.load_u32(bytes_data(self.buf), self.pos + 12)
        var ev_name: str = ""
        if name_len > 0 && self.pos + 16 + name_len <= self.filled {
            ev_name = read_cstr_in_bytes(self.buf, self.pos + 16, self.pos + 16 + name_len)
        }
        self.pos += 16 + name_len
        FsEvent { valid: true, wd: wd, mask: mask, cookie: cookie, name: ev_name }
    }

    /// Closes the `inotify` descriptor.
    pub fn close(mut self) {
        if self.fd >= 0 {
            let _ = sys_close(self.fd)
            self.fd = -1
        }
    }
}

/// Clean POSIX path builder (`PathBuf`).
pub struct PathBuf {
    pub raw: str,
}

impl PathBuf {
    /// Creates an empty `PathBuf`.
    pub fn new() -> PathBuf {
        PathBuf { raw: "" }
    }

    /// Creates a `PathBuf` initialized from `s`.
    pub fn from_str(s: str) -> PathBuf {
        PathBuf { raw: dup_str(s) }
    }

    /// Appends `segment` to `self` using POSIX path join rules.
    pub fn push(mut self, segment: str) {
        self.raw = grace_fs_path_join(self.raw, segment)
    }

    /// Truncates `self` to its parent component. Returns `false` if empty or `"/"`.
    pub fn pop(mut self) -> bool {
        var len = str.len(self.raw)
        if len == 0 { return false }
        while len > 1 && str.byte_at(self.raw, len - 1) == 47 {
            len -= 1
        }
        if len == 1 && str.byte_at(self.raw, 0) == 47 {
            return false
        }
        self.raw = grace_fs_path_parent(str.slice(self.raw, 0, len))
        true
    }

    /// Returns the final path component, or `""` for empty or `"/"`.
    pub fn file_name(self) -> str {
        var len = str.len(self.raw)
        if len == 0 { return "" }
        while len > 1 && str.byte_at(self.raw, len - 1) == 47 {
            len -= 1
        }
        if len == 1 && str.byte_at(self.raw, 0) == 47 { return "" }
        var i = len
        while i > 0 {
            if str.byte_at(self.raw, i - 1) == 47 {
                return str.slice(self.raw, i, len)
            }
            i -= 1
        }
        str.slice(self.raw, 0, len)
    }

    /// Returns the file extension without leading dot, or `""`.
    pub fn extension(self) -> str {
        grace_fs_path_ext(self.raw)
    }

    /// Returns a new `PathBuf` with its extension replaced by `ext` (or stripped if `ext == ""`).
    pub fn with_extension(self, ext: str) -> PathBuf {
        var len = str.len(self.raw)
        if len == 0 { return PathBuf { raw: "" } }
        while len > 1 && str.byte_at(self.raw, len - 1) == 47 {
            len -= 1
        }
        if len == 1 && str.byte_at(self.raw, 0) == 47 {
            return PathBuf { raw: "/" }
        }
        var start: i64 = 0
        var i = len
        while i > 0 {
            if str.byte_at(self.raw, i - 1) == 47 {
                start = i
                break
            }
            i -= 1
        }
        var dot = len
        i = len
        while i > start + 1 {
            if str.byte_at(self.raw, i - 1) == 46 {
                dot = i - 1
                break
            }
            i -= 1
        }
        let base = str.slice(self.raw, 0, dot)
        var clean_ext = ext
        if str.len(clean_ext) > 0 && str.byte_at(clean_ext, 0) == 46 {
            clean_ext = str.slice(clean_ext, 1, str.len(clean_ext))
        }
        if str.len(clean_ext) == 0 {
            return PathBuf { raw: base }
        }
        var sb = StringBuilder.with_capacity(str.len(base) + 1 + str.len(clean_ext))
        sb.push_str(base)
        sb.push_byte(46)
        sb.push_str(clean_ext)
        PathBuf { raw: sb.finish() }
    }

    /// Returns the parent directory as a new `PathBuf`.
    pub fn parent(self) -> PathBuf {
        PathBuf { raw: grace_fs_path_parent(self.raw) }
    }

    /// Returns a lexically normalized `PathBuf` (collapses `.`, `..`, and duplicate `/`).
    pub fn normalize(self) -> PathBuf {
        let n = str.len(self.raw)
        if n == 0 { return PathBuf { raw: "" } }
        let abs = str.byte_at(self.raw, 0) == 47
        var stack = StrVec.with_capacity(8)
        var i: i64 = 0
        while i < n {
            while i < n && str.byte_at(self.raw, i) == 47 { i += 1 }
            if i >= n { break }
            let st = i
            while i < n && str.byte_at(self.raw, i) != 47 { i += 1 }
            let seg = str.slice(self.raw, st, i)
            if str.eq(seg, ".") {
                continue
            } else if str.eq(seg, "..") {
                if stack.len() > 0 && !str.eq(stack.get(stack.len() - 1), "..") {
                    let _ = stack.pop()
                } else if !abs {
                    stack.push("..")
                }
            } else {
                stack.push(seg)
            }
        }
        let m = stack.len()
        if m == 0 {
            if abs { return PathBuf { raw: "/" } }
            return PathBuf { raw: "." }
        }
        var sb = StringBuilder.with_capacity(n + 1)
        if abs { sb.push_byte(47) }
        var k: i64 = 0
        while k < m {
            if k > 0 { sb.push_byte(47) }
            sb.push_str(stack.get(k))
            k += 1
        }
        PathBuf { raw: sb.finish() }
    }

    /// Returns `true` if the path starts with `'/'`.
    pub fn is_absolute(self) -> bool {
        str.len(self.raw) > 0 && str.byte_at(self.raw, 0) == 47
    }

    /// Returns an owned `str` representation of this path.
    pub fn to_str(self) -> str {
        dup_str(self.raw)
    }
}

/// Creates a symbolic link `linkpath` pointing to `target` (`SYS_symlink`).
pub fn fs_symlink(target: str, linkpath: str) -> bool {
    if str.len(target) == 0 || str.len(linkpath) == 0 { return false }
    __sys.call3(SYS_SYMLINKAT, __mem.ptr_of(target), AT_FDCWD, __mem.ptr_of(linkpath)) == 0
}

/// Reads the target of symbolic link `path` (`SYS_readlink`), or `""` on error.
pub fn fs_read_link(path: str) -> str {
    if str.len(path) == 0 { return "" }
    var buf = Bytes.zeroed(4096)
    let n = __sys.call4(SYS_READLINKAT, AT_FDCWD, __mem.ptr_of(path), bytes_data(buf), 4096)
    if n <= 0 { return "" }
    buf.slice_str(0, n)
}

/// Changes file mode bits of `path` to `mode` (`SYS_chmod`).
pub fn fs_chmod(path: str, mode: i64) -> bool {
    if str.len(path) == 0 { return false }
    __sys.call3(SYS_FCHMODAT, AT_FDCWD, __mem.ptr_of(path), mode) == 0
}

/// Walks `dir` and returns all file paths whose relative (or full) path matches `pattern`.
pub fn fs_glob(dir: str, pattern: str) -> StrVec {
    var out = StrVec.new()
    if str.len(dir) == 0 || str.len(pattern) == 0 { return out }
    let all = grace_fs_walk_dir(dir)
    var dlen = str.len(dir)
    while dlen > 1 && str.byte_at(dir, dlen - 1) == 47 {
        dlen -= 1
    }
    let n = all.len()
    var i: i64 = 0
    while i < n {
        let full = all.get(i)
        var rel = full
        if str.len(full) > dlen + 1 && str.byte_at(full, dlen) == 47 {
            rel = str.slice(full, dlen + 1, str.len(full))
        }
        if grace_fs_glob_match(pattern, rel) != 0 || grace_fs_glob_match(pattern, full) != 0 {
            out.push(full)
        }
        i += 1
    }
    out
}

/// Atomically creates a unique temporary directory under `temp_dir()` with `prefix`.
/// Returns the created directory path, or `""` on failure.
pub fn fs_temp_dir_create(prefix: str) -> str { grace_fs_make_temp_dir(prefix) }

pub fn grace_fs_make_temp_dir(prefix: str) -> str {
    let base = grace_sys_temp_dir()
    if str.len(base) == 0 || str.contains(prefix, "/") { return dup_str("") }
    let name = if str.len(prefix) > 0 { prefix } else { "grace_tmp_" }
    var attempt: i64 = 0
    while attempt < 128 {
        var random: i64 = 0
        if os_getrandom(__mem.addr_of(random), 8) != 8 { break }
        let cand = grace_fs_path_join(base, name + str.from_i64(random & RT_I64_MAX))
        let r = __sys.call3(SYS_MKDIRAT, AT_FDCWD, __mem.ptr_of(cand), MODE_DIR_PRIVATE)
        if r == 0 { return cand }
        if r != -EEXIST { break }
        attempt += 1
    }
    dup_str("")
}

// ===========================================================================
// 7. Process arguments, environment, and execution
// ===========================================================================

/// Compatibility entry point for callers passing the Linux startup argv table.
pub fn grace_sys_init_args(argc: i64, argv: i64) {
    var envp = g_rt_envp
    if envp == 0 && argv != 0 && argc >= 0 {
        envp = argv + (argc + 1) * 8
    }
    grace_rt_set_args(argc, argv, envp)
}

/// Returns total command-line argument count (including program name at index 0).
pub fn grace_sys_argc() -> i64 {
    g_rt_argc
}

/// Returns command-line argument at 0-based `idx`, or `""` if out of range.
pub fn grace_sys_arg(idx: i64) -> str {
    if idx < 0 || idx >= g_rt_argc || g_rt_argv == 0 { return dup_str("") }
    let ptr = __mem.load_i64(g_rt_argv + idx * 8)
    read_cstr_from_addr(ptr)
}

fn env_ensure_init() {
    if g_env_inited != 0 { return }
    g_env_keys = StrVec.with_capacity(16)
    g_env_vals = StrVec.with_capacity(16)
    g_env_state = Vec.with_capacity(16)
    g_env_inited = 1
}

fn env_find_overlay(name: str) -> i64 {
    if g_env_inited == 0 { return -1 }
    let n = g_env_keys.len()
    var i: i64 = 0
    while i < n {
        if str.eq(g_env_keys.get(i), name) { return i }
        i += 1
    }
    -1
}

/// Searches raw Linux `_start` `g_rt_envp` for `name=VALUE`.
/// Returns value byte address (`> 0`) if found, or `0` if absent.
fn env_find_raw_val_addr(name: str) -> i64 {
    if g_rt_envp == 0 { return 0 }
    let nlen = str.len(name)
    if nlen == 0 { return 0 }
    var idx: i64 = 0
    while true {
        let entry = __mem.load_i64(g_rt_envp + idx * 8)
        if entry == 0 { break }
        var k: i64 = 0
        var matched = true
        while k < nlen {
            let b = __mem.load_u8(entry + k)
            if b == 0 || b != str.byte_at(name, k) {
                matched = false
                break
            }
            k += 1
        }
        if matched && __mem.load_u8(entry + nlen) == 61 {
            return entry + nlen + 1
        }
        idx += 1
    }
    0
}

/// Returns value of environment variable `name`, or `""` if unset (zero libc).
pub fn grace_sys_env(name: str) -> str {
    if str.len(name) == 0 || str.find(name, "=") >= 0 { return dup_str("") }
    if grace_cap_env_check(name as i64) == 0 {
        grace_trap("capability_denied" as i64, "environment variable key blocked by env.allow_keys" as i64)
    }
    let oi = env_find_overlay(name)
    if oi >= 0 {
        if g_env_state[oi] == 0 { return dup_str("") }
        return g_env_vals.get(oi)
    }
    let vaddr = env_find_raw_val_addr(name)
    if vaddr == 0 { return dup_str("") }
    read_cstr_from_addr(vaddr)
}

/// Returns `1` if environment variable `name` is set, `0` otherwise.
pub fn grace_sys_has_env(name: str) -> i64 {
    if str.len(name) == 0 || str.find(name, "=") >= 0 { return 0 }
    if grace_cap_env_check(name as i64) == 0 {
        grace_trap("capability_denied" as i64, "environment variable key blocked by env.allow_keys" as i64)
    }
    let oi = env_find_overlay(name)
    if oi >= 0 {
        return g_env_state[oi]
    }
    if env_find_raw_val_addr(name) != 0 { return 1 }
    0
}

/// Sets environment variable `name` to `value` in the process env overlay. Returns `1` on success.
pub fn grace_sys_set_env(name: str, value: str) -> i64 {
    let nlen = str.len(name)
    if nlen == 0 || str.find(name, "=") >= 0 { return 0 }
    env_ensure_init()
    let oi = env_find_overlay(name)
    if oi >= 0 {
        g_env_vals.set(oi, value)
        g_env_state[oi] = 1
        return 1
    }
    g_env_keys.push(name)
    g_env_vals.push(value)
    g_env_state.push(1)
    1
}

/// Unsets environment variable `name` in the process env overlay. Returns `1` on success.
pub fn grace_sys_unset_env(name: str) -> i64 {
    let nlen = str.len(name)
    if nlen == 0 || str.find(name, "=") >= 0 { return 0 }
    env_ensure_init()
    let oi = env_find_overlay(name)
    if oi >= 0 {
        g_env_vals.set(oi, "")
        g_env_state[oi] = 0
        return 1
    }
    g_env_keys.push(name)
    g_env_vals.push("")
    g_env_state.push(0)
    1
}

/// Returns the current Linux process ID (`SYS_getpid`).
pub fn grace_sys_pid() -> i64 {
    __sys.call0(SYS_GETPID)
}

/// Returns host CPU architecture (`"x86_64"`).
pub fn grace_sys_arch() -> str {
    if LINUX_ARM64 != 0 { return dup_str("aarch64") }
    dup_str("x86_64")
}

/// Returns host operating system (`"linux"` or `"android"`).
pub fn grace_sys_os() -> str {
    if LINUX_ANDROID != 0 { return dup_str("android") }
    dup_str("linux")
}

/// Returns current working directory path via `SYS_getcwd`.
pub fn grace_sys_cwd() -> str {
    var buf = Bytes.zeroed(4096)
    let r = __sys.call2(SYS_GETCWD, bytes_data(buf), 4096)
    if r <= 0 { return dup_str(".") }
    read_cstr_in_bytes(buf, 0, 4096)
}

/// Changes current working directory to `dir` via `SYS_chdir`. Returns `1` on success.
pub fn grace_sys_chdir(dir: str) -> i64 {
    if str.len(dir) == 0 { return 0 }
    if __sys.call1(SYS_CHDIR, __mem.ptr_of(dir)) == 0 { return 1 }
    0
}

/// Returns temporary directory (`$TMPDIR`, `"/data/local/tmp"` on Android, or `"/tmp"`).
pub fn grace_sys_temp_dir() -> str {
    let t = grace_sys_env("TMPDIR")
    if str.len(t) > 0 { return t }
    if LINUX_ANDROID != 0 { return dup_str("/data/local/tmp") }
    dup_str("/tmp")
}

/// Returns user home directory (`$HOME`, or `""` if unset).
pub fn grace_sys_home_dir() -> str {
    grace_sys_env("HOME")
}

/// Searches `PATH` for executable `bin` using `SYS_newfstatat` + `SYS_access(X_OK)`.
pub fn grace_sys_find_in_path(bin: str) -> str {
    let blen = str.len(bin)
    if blen == 0 { return dup_str("") }
    if str.find(bin, "/") >= 0 {
        if grace_fs_is_file(bin) != 0 && __sys.call3(SYS_FACCESSAT, AT_FDCWD, __mem.ptr_of(bin), X_OK) == 0 {
            return dup_str(bin)
        }
        return dup_str("")
    }
    let path_env = grace_sys_env("PATH")
    let plen = str.len(path_env)
    if plen == 0 { return dup_str("") }
    var st = Bytes.zeroed(STAT_SIZE)
    var pos: i64 = 0
    while pos <= plen {
        var end = pos
        while end < plen && str.byte_at(path_env, end) != 58 {
            end += 1
        }
        if end > pos {
            let dir = str.slice(path_env, pos, end)
            let cand = grace_fs_path_join(dir, bin)
            if sys_stat_path(cand, 0, mut st) == 0 {
                let mode = __mem.load_u32(bytes_data(st), STAT_OFF_MODE)
                if (mode & S_IFMT) == S_IFREG &&
                    __sys.call3(SYS_FACCESSAT, AT_FDCWD, __mem.ptr_of(cand), X_OK) == 0
                {
                    return cand
                }
            }
        }
        if end >= plen { break }
        pos = end + 1
    }
    dup_str("")
}

/// Returns the number of online CPU cores via `SYS_sched_getaffinity` bitmask popcount.
pub fn grace_sys_cpu_count() -> i64 {
    // 128-byte affinity mask supports up to 1024 logical CPUs
    var mask = Bytes.zeroed(128)
    let r = __sys.call3(SYS_SCHED_GETAFFINITY, 0, 128, bytes_data(mask))
    if r <= 0 { return 1 }
    var count: i64 = 0
    var off: i64 = 0
    while off + 8 <= r {
        count += popcnt_u64(__mem.load_i64(bytes_data(mask), off))
        off += 8
    }
    while off < r {
        count += popcnt_u64(mask[off])
        off += 1
    }
    if count <= 0 { return 1 }
    count
}

/// Terminates the process immediately with exit status `code & 0xFF` (`SYS_exit_group`).
pub fn grace_sys_exit(code: i64) {
    linux_exit_group(code & 255)
}

// ---------------------------------------------------------------------------
// Fork-Safe `argv` & `envp` Packing Helpers (Single Contiguous Arena)
// ---------------------------------------------------------------------------

// Keep the pointer table and its NUL-terminated strings in a single owner.
// Record offsets while appending, since the buffer can move when it grows.
fn pack_cstr_array(items: StrVec) -> Bytes {
    let n = items.len()
    var packed = Bytes.zeroed((n + 1) * 8)
    var i: i64 = 0
    while i < n {
        let offset = packed.len()
        __mem.store_i64(bytes_data(packed), i * 8, offset)
        packed.push_str(items.get(i))
        packed.push(0)
        i += 1
    }
    let base = bytes_data(packed)
    i = 0
    while i < n {
        let offset = __mem.load_i64(base, i * 8)
        __mem.store_i64(base, i * 8, base + offset)
        i += 1
    }
    packed
}

// Borrow all storage through execve. Extracting pointers earlier would let
// the compiler drop their owners before the fork. Never return in the child.
fn exec_child(exe: str, argv: Bytes, envp: Bytes) {
    let _ = __sys.call3(SYS_EXECVE, __mem.ptr_of(exe), bytes_data(argv), bytes_data(envp))
    linux_exit_group(127)
}

fn strvec_contains_key(keys: StrVec, key: str) -> bool {
    let n = keys.len()
    var i: i64 = 0
    while i < n {
        if str.eq(keys.get(i), key) { return true }
        i += 1
    }
    false
}

/// Builds the merged child environment list (`g_rt_envp` + overlay + extra per-command overrides).
fn build_merged_env(extra_keys: StrVec, extra_vals: StrVec) -> StrVec {
    var env_list = StrVec.with_capacity(64)
    // 1. Original `_start` envp entries not overridden/unset
    if g_rt_envp != 0 {
        var idx: i64 = 0
        while true {
            let entry = __mem.load_i64(g_rt_envp + idx * 8)
            if entry == 0 { break }
            let full = read_cstr_from_addr(entry)
            let eq = str.find(full, "=")
            if eq > 0 {
                let key = str.slice(full, 0, eq)
                if env_find_overlay(key) < 0 && !strvec_contains_key(extra_keys, key) {
                    env_list.push(full)
                }
            }
            idx += 1
        }
    }
    // 2. Active entries from mutable process overlay not overridden by `extra_keys`
    if g_env_inited != 0 {
        let on = g_env_keys.len()
        var oi: i64 = 0
        while oi < on {
            if g_env_state[oi] != 0 {
                let k = g_env_keys.get(oi)
                if !strvec_contains_key(extra_keys, k) {
                    var sb = StringBuilder.with_capacity(str.len(k) + 1 + str.len(g_env_vals.get(oi)))
                    sb.push_str(k)
                    sb.push_byte(61)
                    sb.push_str(g_env_vals.get(oi))
                    env_list.push(sb.finish())
                }
            }
            oi += 1
        }
    }
    // 3. Per-command overrides
    let en = extra_keys.len()
    var ei: i64 = 0
    while ei < en {
        let k = extra_keys.get(ei)
        let v = extra_vals.get(ei)
        var sb = StringBuilder.with_capacity(str.len(k) + 1 + str.len(v))
        sb.push_str(k)
        sb.push_byte(61)
        sb.push_str(v)
        env_list.push(sb.finish())
        ei += 1
    }
    env_list
}

/// Resolves executable path from `argv[0]` via `PATH` before `SYS_fork`.
fn resolve_exec_path(prog: str) -> str {
    if str.len(prog) == 0 { return "" }
    if str.find(prog, "/") >= 0 { return dup_str(prog) }
    grace_sys_find_in_path(prog)
}

/// Parses a newline-delimited command specification into an argv `StrVec`.
fn parse_parallel_cmd_spec(spec: str) -> StrVec {
    var out = StrVec.with_capacity(8)
    let n = str.len(spec)
    var pos: i64 = 0
    while pos < n {
        var end = pos
        while end < n && str.byte_at(spec, end) != 10 {
            end += 1
        }
        out.push(str.slice(spec, pos, end))
        if end >= n { break }
        pos = end + 1
    }
    out
}

// ---------------------------------------------------------------------------
// Thread-Safe `ProcessOutput`, `Command` & `Child` Primitives
// ---------------------------------------------------------------------------

/// Captured output of a completed child process.
pub struct ProcessOutput {
    pub status: i64,
    pub stdout: str,
    pub stderr: str,
}

/// Live spawned child process with pipe handles and non-blocking/blocking reaping.
pub struct Child {
    pub pid: i64,
    pub stdin_fd: i64,
    pub stdout_fd: i64,
    pub stderr_fd: i64,
    pub exited: bool,
    pub exit_code: i64,
}

impl Child {
    /// Returns `true` if the child was spawned successfully (`pid > 0`).
    pub fn is_valid(self) -> bool {
        self.pid > 0
    }

    /// Writes `data` to the child's stdin pipe. Returns bytes written or `-1` on error.
    pub fn write_stdin(self, data: Bytes) -> i64 {
        if self.stdin_fd < 0 { return -1 }
        let n = data.len()
        if n == 0 { return 0 }
        sys_ignore_sigpipe()
        let w = sys_write_retry(self.stdin_fd, bytes_data(data), n)
        if w < 0 { return -1 }
        w
    }

    /// Writes UTF-8 `data` to the child's stdin pipe. Returns bytes written or `-1` on error.
    pub fn write_stdin_str(self, data: str) -> i64 {
        if self.stdin_fd < 0 { return -1 }
        let n = str.len(data)
        if n == 0 { return 0 }
        sys_ignore_sigpipe()
        let w = sys_write_retry(self.stdin_fd, __mem.ptr_of(data), n)
        if w < 0 { return -1 }
        w
    }

    /// Closes the child's stdin pipe (signals EOF to child).
    pub fn close_stdin(mut self) {
        if self.stdin_fd >= 0 {
            let _ = sys_close(self.stdin_fd)
            self.stdin_fd = -1
        }
    }

    /// Reads up to `max` bytes from child stdout onto `buf` (`0` = EOF, `-1` = error).
    pub fn read_stdout(self, mut buf: Bytes, max: i64) -> i64 {
        if self.stdout_fd < 0 { return -1 }
        if max <= 0 { return 0 }
        let old_len = buf.len()
        buf.reserve(max)
        let n = linux_read_retry(self.stdout_fd, bytes_data(buf) + old_len, max)
        if n > 0 {
            buf.set_len(old_len + n)
            return n
        }
        if n == 0 { return 0 }
        -1
    }

    /// Reads up to `max` bytes from child stderr onto `buf` (`0` = EOF, `-1` = error).
    pub fn read_stderr(self, mut buf: Bytes, max: i64) -> i64 {
        if self.stderr_fd < 0 { return -1 }
        if max <= 0 { return 0 }
        let old_len = buf.len()
        buf.reserve(max)
        let n = linux_read_retry(self.stderr_fd, bytes_data(buf) + old_len, max)
        if n > 0 {
            buf.set_len(old_len + n)
            return n
        }
        if n == 0 { return 0 }
        -1
    }

    /// Blocks until the child process exits via `SYS_wait4` and returns its exit code.
    pub fn wait(mut self) -> i64 {
        if self.exited { return self.exit_code }
        if self.pid <= 0 { return -1 }
        var st_buf = Bytes.zeroed(8)
        var r = __sys.call4(SYS_WAIT4, self.pid, bytes_data(st_buf), 0, 0)
        while r == -EINTR {
            r = __sys.call4(SYS_WAIT4, self.pid, bytes_data(st_buf), 0, 0)
        }
        if r <= 0 { return -1 }
        self.exited = true
        self.exit_code = decode_wait_status(__mem.load_i32(bytes_data(st_buf), 0))
        self.exit_code
    }

    /// Non-blocking check (`SYS_wait4` with `WNOHANG`).
    /// Returns exit code (`>= 0`) if exited, or `-1` if still running.
    pub fn try_wait(mut self) -> i64 {
        if self.exited { return self.exit_code }
        if self.pid <= 0 { return -1 }
        var st_buf = Bytes.zeroed(8)
        let r = __sys.call4(SYS_WAIT4, self.pid, bytes_data(st_buf), WNOHANG, 0)
        if r == self.pid {
            self.exited = true
            self.exit_code = decode_wait_status(__mem.load_i32(bytes_data(st_buf), 0))
            return self.exit_code
        }
        -1
    }

    /// Sends signal `sig` (e.g. `SIGTERM` = 15, `SIGKILL` = 9) to the child (`SYS_kill`).
    pub fn kill(self, sig: i64) -> bool {
        if self.pid <= 0 || self.exited { return false }
        __sys.call2(SYS_KILL, self.pid, sig) == 0
    }

    /// Closes all open stdio pipe descriptors on this handle.
    pub fn close(mut self) {
        self.close_stdin()
        if self.stdout_fd >= 0 {
            let _ = sys_close(self.stdout_fd)
            self.stdout_fd = -1
        }
        if self.stderr_fd >= 0 {
            let _ = sys_close(self.stderr_fd)
            self.stderr_fd = -1
        }
    }
}

/// Core deadlock-free process runner using `SYS_pipe2`, `SYS_fork`, `SYS_dup2`,
/// `SYS_execve`, `SYS_poll`, and `SYS_wait4`.
fn exec_capture_core(
    argv: StrVec,
    extra_env_keys: StrVec,
    extra_env_vals: StrVec,
    work_dir: str,
    has_in: bool,
    in_buf: Bytes,
) -> ProcessOutput {
    if argv.len() <= 0 {
        return ProcessOutput { status: -1, stdout: "", stderr: "" }
    }
    if grace_cap_proc_check(argv.get(0) as i64) == 0 {
        grace_trap("capability_denied" as i64, "process binary blocked by proc.allow_bins" as i64)
    }
    let exe = resolve_exec_path(argv.get(0))
    if str.len(exe) == 0 {
        return ProcessOutput { status: 127, stdout: "", stderr: "" }
    }

    var in_fds = Bytes.zeroed(8)
    var out_fds = Bytes.zeroed(8)
    var err_fds = Bytes.zeroed(8)
    var in_r: i64 = -1
    var in_w: i64 = -1
    if has_in {
        if !sys_pipe(mut in_fds) {
            return ProcessOutput { status: -1, stdout: "", stderr: "" }
        }
        in_r = __mem.load_i32(bytes_data(in_fds), 0)
        in_w = __mem.load_i32(bytes_data(in_fds), 4)
    }
    if !sys_pipe(mut out_fds) {
        if has_in { let _ = sys_close(in_r); let _ = sys_close(in_w) }
        return ProcessOutput { status: -1, stdout: "", stderr: "" }
    }
    let out_r = __mem.load_i32(bytes_data(out_fds), 0)
    let out_w = __mem.load_i32(bytes_data(out_fds), 4)
    if !sys_pipe(mut err_fds) {
        if has_in { let _ = sys_close(in_r); let _ = sys_close(in_w) }
        let _ = sys_close(out_r)
        let _ = sys_close(out_w)
        return ProcessOutput { status: -1, stdout: "", stderr: "" }
    }
    let err_r = __mem.load_i32(bytes_data(err_fds), 0)
    let err_w = __mem.load_i32(bytes_data(err_fds), 4)

    // Prepare all fork-safe C string arrays BEFORE `SYS_fork`
    let argv_ptrs = pack_cstr_array(argv)

    let env_list = build_merged_env(extra_env_keys, extra_env_vals)
    let envp_ptrs = pack_cstr_array(env_list)

    let has_wd = str.len(work_dir) > 0
    let wd_ptr = if has_wd { __mem.ptr_of(work_dir) } else { 0 }

    let pid = __sys.call5(SYS_CLONE, 17, 0, 0, 0, 0)
    if pid < 0 {
        if has_in { let _ = sys_close(in_r); let _ = sys_close(in_w) }
        let _ = sys_close(out_r); let _ = sys_close(out_w)
        let _ = sys_close(err_r); let _ = sys_close(err_w)
        return ProcessOutput { status: -1, stdout: "", stderr: "" }
    }
    if pid == 0 {
        if has_wd {
            if __sys.call1(SYS_CHDIR, wd_ptr) != 0 {
                linux_exit_group(127)
            }
        }
        if has_in {
            let _ = __sys.call3(SYS_DUP3, in_r, 0, 0)
            let _ = sys_close(in_r)
            let _ = sys_close(in_w)
        }
        let _ = __sys.call3(SYS_DUP3, out_w, 1, 0)
        let _ = __sys.call3(SYS_DUP3, err_w, 2, 0)
        let _ = sys_close(out_r); let _ = sys_close(out_w)
        let _ = sys_close(err_r); let _ = sys_close(err_w)
        exec_child(exe, argv_ptrs, envp_ptrs)
    }

    // Parent: close child ends & set non-blocking mode for multiplexed poll
    if has_in { let _ = sys_close(in_r) }
    let _ = sys_close(out_w)
    let _ = sys_close(err_w)

    if has_in { let _ = sys_set_nonblock(in_w, true) }
    let _ = sys_set_nonblock(out_r, true)
    let _ = sys_set_nonblock(err_r, true)
    sys_ignore_sigpipe()

    let in_len = if has_in { in_buf.len() } else { 0 }
    let in_ptr = if in_len > 0 { bytes_data(in_buf) } else { 0 }
    var in_off: i64 = 0
    var in_open = has_in
    if in_open && in_len == 0 {
        let _ = sys_close(in_w)
        in_open = false
    }
    var out_open = true
    var err_open = true

    var out_acc = Bytes.with_capacity(256)
    var err_acc = Bytes.with_capacity(256)
    var rbuf = Bytes.zeroed(4096)
    let rptr = bytes_data(rbuf)
    var pfds = Bytes.zeroed(24) // 3 * sizeof(struct pollfd)
    let pptr = bytes_data(pfds)

    while in_open || out_open || err_open {
        var nfds: i64 = 0
        var idx_in: i64 = -1
        var idx_out: i64 = -1
        var idx_err: i64 = -1
        if in_open {
            idx_in = nfds
            pollfd_set(mut pfds, nfds, in_w, POLLOUT)
            nfds += 1
        }
        if out_open {
            idx_out = nfds
            pollfd_set(mut pfds, nfds, out_r, POLLIN)
            nfds += 1
        }
        if err_open {
            idx_err = nfds
            pollfd_set(mut pfds, nfds, err_r, POLLIN)
            nfds += 1
        }
        let pr = linux_poll(pptr, nfds, -1)
        if pr < 0 {
            if pr == -EINTR { continue }
            break
        }
        if idx_in >= 0 {
            let rev = pollfd_events(pfds, idx_in)
            if (rev & (POLLOUT | POLLERR | POLLHUP)) != 0 {
                let w = __sys.call3(SYS_WRITE, in_w, in_ptr + in_off, in_len - in_off)
                if w > 0 {
                    in_off += w
                    if in_off >= in_len {
                        let _ = sys_close(in_w)
                        in_open = false
                    }
                } else if w != -EAGAIN && w != -EINTR {
                    let _ = sys_close(in_w)
                    in_open = false
                }
            }
        }
        if idx_out >= 0 {
            let rev = pollfd_events(pfds, idx_out)
            if (rev & (POLLIN | POLLHUP | POLLERR)) != 0 {
                while true {
                    let r = __sys.call3(SYS_READ, out_r, rptr, 4096)
                    if r > 0 {
                        out_acc.push_bytes_slice(rbuf, 0, r)
                    } else if r == 0 {
                        let _ = sys_close(out_r)
                        out_open = false
                        break
                    } else if r == -EAGAIN {
                        break
                    } else if r == -EINTR {
                        continue
                    } else {
                        let _ = sys_close(out_r)
                        out_open = false
                        break
                    }
                }
            }
        }
        if idx_err >= 0 {
            let rev = pollfd_events(pfds, idx_err)
            if (rev & (POLLIN | POLLHUP | POLLERR)) != 0 {
                while true {
                    let r = __sys.call3(SYS_READ, err_r, rptr, 4096)
                    if r > 0 {
                        err_acc.push_bytes_slice(rbuf, 0, r)
                    } else if r == 0 {
                        let _ = sys_close(err_r)
                        err_open = false
                        break
                    } else if r == -EAGAIN {
                        break
                    } else if r == -EINTR {
                        continue
                    } else {
                        let _ = sys_close(err_r)
                        err_open = false
                        break
                    }
                }
            }
        }
    }

    if in_open { let _ = sys_close(in_w) }
    if out_open { let _ = sys_close(out_r) }
    if err_open { let _ = sys_close(err_r) }

    var st_buf = Bytes.zeroed(8)
    var wr = __sys.call4(SYS_WAIT4, pid, bytes_data(st_buf), 0, 0)
    while wr == -EINTR {
        wr = __sys.call4(SYS_WAIT4, pid, bytes_data(st_buf), 0, 0)
    }
    let code = if wr > 0 { decode_wait_status(__mem.load_i32(bytes_data(st_buf), 0)) } else { -1 }
    ProcessOutput {
        status: code,
        stdout: out_acc.to_str(),
        stderr: err_acc.to_str(),
    }
}

/// Process builder with environment, working directory, and stdin overrides.
pub struct Command {
    pub program: str,
    pub argv: StrVec,
    pub env_keys: StrVec,
    pub env_vals: StrVec,
    pub work_dir: str,
    pub has_stdin: bool,
    pub stdin_buf: Bytes,
}

impl Command {
    /// Creates a new `Command` for executable `program`.
    pub fn new(program: str) -> Command {
        Command {
            program: dup_str(program),
            argv: StrVec.with_capacity(8),
            env_keys: StrVec.new(),
            env_vals: StrVec.new(),
            work_dir: "",
            has_stdin: false,
            stdin_buf: Bytes.new(),
        }
    }

    /// Appends a single argument `a`.
    pub fn arg(mut self, a: str) {
        self.argv.push(a)
    }

    /// Appends all arguments from `extra`.
    pub fn args(mut self, extra: StrVec) {
        let n = extra.len()
        var i: i64 = 0
        while i < n {
            self.argv.push(extra.get(i))
            i += 1
        }
    }

    /// Sets an environment variable override `key=val` for the child process.
    pub fn env(mut self, key: str, val: str) {
        let n = self.env_keys.len()
        var i: i64 = 0
        while i < n {
            if str.eq(self.env_keys.get(i), key) {
                self.env_vals.set(i, val)
                return
            }
            i += 1
        }
        self.env_keys.push(key)
        self.env_vals.push(val)
    }

    /// Sets the working directory for the child process.
    pub fn cwd(mut self, dir: str) {
        self.work_dir = dup_str(dir)
    }

    /// Sets raw binary data to be written to the child's stdin when running `output()`.
    pub fn stdin_bytes(mut self, data: Bytes) {
        self.has_stdin = true
        self.stdin_buf.clear()
        self.stdin_buf.push_bytes(data)
    }

    /// Sets UTF-8 text to be written to the child's stdin when running `output()`.
    pub fn stdin_str(mut self, data: str) {
        self.has_stdin = true
        self.stdin_buf.clear()
        self.stdin_buf.push_str(data)
    }

    /// Runs the command to completion, capturing stdout & stderr in a thread-safe `ProcessOutput`.
    pub fn output(self) -> ProcessOutput {
        var full_argv = StrVec.with_capacity(self.argv.len() + 1)
        full_argv.push(self.program)
        var i: i64 = 0
        let n = self.argv.len()
        while i < n {
            full_argv.push(self.argv.get(i))
            i += 1
        }
        exec_capture_core(
            full_argv,
            self.env_keys,
            self.env_vals,
            self.work_dir,
            self.has_stdin,
            self.stdin_buf,
        )
    }

    /// Spawns the command with piped stdin/stdout/stderr and returns a live `Child` handle.
    pub fn spawn(self) -> Child {
        var full_argv = StrVec.with_capacity(self.argv.len() + 1)
        full_argv.push(self.program)
        var i: i64 = 0
        let n = self.argv.len()
        while i < n {
            full_argv.push(self.argv.get(i))
            i += 1
        }
        if grace_cap_proc_check(self.program as i64) == 0 {
            grace_trap("capability_denied" as i64, "process binary blocked by proc.allow_bins" as i64)
        }
        let exe = resolve_exec_path(self.program)
        if str.len(exe) == 0 {
            return Child { pid: -1, stdin_fd: -1, stdout_fd: -1, stderr_fd: -1, exited: true, exit_code: 127 }
        }
        var in_fds = Bytes.zeroed(8)
        var out_fds = Bytes.zeroed(8)
        var err_fds = Bytes.zeroed(8)
        if !sys_pipe(mut in_fds) {
            return Child { pid: -1, stdin_fd: -1, stdout_fd: -1, stderr_fd: -1, exited: true, exit_code: -1 }
        }
        let in_r = __mem.load_i32(bytes_data(in_fds), 0)
        let in_w = __mem.load_i32(bytes_data(in_fds), 4)
        if !sys_pipe(mut out_fds) {
            let _ = sys_close(in_r); let _ = sys_close(in_w)
            return Child { pid: -1, stdin_fd: -1, stdout_fd: -1, stderr_fd: -1, exited: true, exit_code: -1 }
        }
        let out_r = __mem.load_i32(bytes_data(out_fds), 0)
        let out_w = __mem.load_i32(bytes_data(out_fds), 4)
        if !sys_pipe(mut err_fds) {
            let _ = sys_close(in_r); let _ = sys_close(in_w)
            let _ = sys_close(out_r); let _ = sys_close(out_w)
            return Child { pid: -1, stdin_fd: -1, stdout_fd: -1, stderr_fd: -1, exited: true, exit_code: -1 }
        }
        let err_r = __mem.load_i32(bytes_data(err_fds), 0)
        let err_w = __mem.load_i32(bytes_data(err_fds), 4)

        let argv_ptrs = pack_cstr_array(full_argv)

        let env_list = build_merged_env(self.env_keys, self.env_vals)
        let envp_ptrs = pack_cstr_array(env_list)

        let has_wd = str.len(self.work_dir) > 0
        let wd_ptr = if has_wd { __mem.ptr_of(self.work_dir) } else { 0 }

        let pid = __sys.call5(SYS_CLONE, 17, 0, 0, 0, 0)
        if pid < 0 {
            let _ = sys_close(in_r); let _ = sys_close(in_w)
            let _ = sys_close(out_r); let _ = sys_close(out_w)
            let _ = sys_close(err_r); let _ = sys_close(err_w)
            return Child { pid: -1, stdin_fd: -1, stdout_fd: -1, stderr_fd: -1, exited: true, exit_code: -1 }
        }
        if pid == 0 {
            if has_wd {
                if __sys.call1(SYS_CHDIR, wd_ptr) != 0 {
                    linux_exit_group(127)
                }
            }
            let _ = __sys.call3(SYS_DUP3, in_r, 0, 0)
            let _ = __sys.call3(SYS_DUP3, out_w, 1, 0)
            let _ = __sys.call3(SYS_DUP3, err_w, 2, 0)
            let _ = sys_close(in_r); let _ = sys_close(in_w)
            let _ = sys_close(out_r); let _ = sys_close(out_w)
            let _ = sys_close(err_r); let _ = sys_close(err_w)
            exec_child(exe, argv_ptrs, envp_ptrs)
        }
        let _ = sys_close(in_r)
        let _ = sys_close(out_w)
        let _ = sys_close(err_w)
        Child {
            pid: pid,
            stdin_fd: in_w,
            stdout_fd: out_r,
            stderr_fd: err_r,
            exited: false,
            exit_code: -1,
        }
    }
}

// ---------------------------------------------------------------------------
// Legacy-Compatible Process Execution Runtime Functions
// ---------------------------------------------------------------------------

/// Executes child process `argv` inheriting stdio and returns its exit code.
pub fn grace_sys_exec_argv(argv: StrVec) -> i64 {
    if argv.len() <= 0 { return -1 }
    if grace_cap_proc_check(argv.get(0) as i64) == 0 {
        grace_trap("capability_denied" as i64, "process binary blocked by proc.allow_bins" as i64)
    }
    let exe = resolve_exec_path(argv.get(0))
    if str.len(exe) == 0 { return 127 }

    let argv_ptrs = pack_cstr_array(argv)

    let empty_k = StrVec.new()
    let empty_v = StrVec.new()
    let env_list = build_merged_env(empty_k, empty_v)
    let envp_ptrs = pack_cstr_array(env_list)


    let pid = __sys.call5(SYS_CLONE, 17, 0, 0, 0, 0)
    if pid < 0 { return -1 }
    if pid == 0 {
        exec_child(exe, argv_ptrs, envp_ptrs)
    }

    var st_buf = Bytes.zeroed(8)
    var wr = __sys.call4(SYS_WAIT4, pid, bytes_data(st_buf), 0, 0)
    while wr == -EINTR {
        wr = __sys.call4(SYS_WAIT4, pid, bytes_data(st_buf), 0, 0)
    }
    if wr <= 0 { return -1 }
    decode_wait_status(__mem.load_i32(bytes_data(st_buf), 0))
}

/// Executes `argv` feeding `stdin_data` to its stdin, capturing stdout/stderr.
pub fn grace_sys_exec_capture_stdin(argv: StrVec, stdin_data: str) -> i64 {
    g_last_stdout = ""
    g_last_stderr = ""
    if argv.len() <= 0 { return -1 }
    var in_buf = Bytes.with_capacity(str.len(stdin_data))
    in_buf.push_str(stdin_data)
    let empty_k = StrVec.new()
    let empty_v = StrVec.new()
    let res = exec_capture_core(argv, empty_k, empty_v, "", true, in_buf)
    g_last_stdout = res.stdout
    g_last_stderr = res.stderr
    res.status
}

/// Executes `argv`, capturing stdout/stderr without replacing stdin.
pub fn grace_sys_exec_capture(argv: StrVec) -> i64 {
    g_last_stdout = ""
    g_last_stderr = ""
    if argv.len() <= 0 { return -1 }
    let empty_in = Bytes.new()
    let empty_k = StrVec.new()
    let empty_v = StrVec.new()
    let res = exec_capture_core(argv, empty_k, empty_v, "", false, empty_in)
    g_last_stdout = res.stdout
    g_last_stderr = res.stderr
    res.status
}

/// Returns captured stdout from the most recent `exec_capture` / `exec_capture_stdin`.
pub fn grace_sys_last_stdout() -> str {
    dup_str(g_last_stdout)
}

/// Returns captured stderr from the most recent `exec_capture` / `exec_parallel`.
pub fn grace_sys_last_stderr() -> str {
    dup_str(g_last_stderr)
}

/// Runs up to `max_jobs_in` commands in parallel, collecting failed jobs’ stderr.
pub fn grace_sys_exec_parallel(cmds: StrVec, max_jobs_in: i64) -> i64 {
    g_last_stdout = ""
    g_last_stderr = ""
    let total = cmds.len()
    if total <= 0 { return 0 }

    // Validate every command against proc.allow_bins before spawning any child.
    var ci: i64 = 0
    while ci < total {
        let cargv = parse_parallel_cmd_spec(cmds.get(ci))
        if cargv.len() > 0 && grace_cap_proc_check(cargv.get(0) as i64) == 0 {
            grace_trap("capability_denied" as i64, "process binary blocked by proc.allow_bins" as i64)
        }
        ci += 1
    }

    var max_jobs = max_jobs_in
    if max_jobs <= 0 { max_jobs = grace_sys_cpu_count() }
    if max_jobs > total { max_jobs = total }
    if max_jobs < 1 { max_jobs = 1 }

    // Pre-build shared process envp once for all parallel workers
    let empty_k = StrVec.new()
    let empty_v = StrVec.new()
    let env_list = build_merged_env(empty_k, empty_v)
    let envp_ptrs = pack_cstr_array(env_list)

    let devnull_path = "/dev/null"
    let devnull_ptr = __mem.ptr_of(devnull_path)

    // Allocate one slot per worker.
    var slot_pid = Vec.zeroed(max_jobs)
    var slot_efd = Vec.with_capacity(max_jobs)
    var slot_err = StrVec.with_capacity(max_jobs)
    var si: i64 = 0
    while si < max_jobs {
        slot_efd.push(-1)
        slot_err.push("")
        si += 1
    }

    var err_sb = StringBuilder.with_capacity(256)
    var first_rc: i64 = 0
    var next_idx: i64 = 0
    var active: i64 = 0

    var pfd_pair = Bytes.zeroed(8)
    var rbuf = Bytes.zeroed(4096)
    let rptr = bytes_data(rbuf)
    var st_buf = Bytes.zeroed(8)
    let st_ptr = bytes_data(st_buf)
    var poll_buf = Bytes.zeroed(max_jobs * 8)
    let poll_ptr = bytes_data(poll_buf)
    var poll_slot = Vec.zeroed(max_jobs)

    while next_idx < total || active > 0 {
        // 1. Fill available worker slots
        while active < max_jobs && next_idx < total {
            var free_s: i64 = -1
            var s: i64 = 0
            while s < max_jobs {
                if slot_pid[s] == 0 && slot_efd[s] < 0 {
                    free_s = s
                    break
                }
                s += 1
            }
            if free_s < 0 { break }

            let spec = cmds.get(next_idx)
            next_idx += 1
            let cargv = parse_parallel_cmd_spec(spec)
            if cargv.len() <= 0 {
                if first_rc == 0 { first_rc = -1 }
                continue
            }
            if grace_cap_proc_check(cargv.get(0) as i64) == 0 {
                grace_trap("capability_denied" as i64, "process binary blocked by proc.allow_bins" as i64)
            }
            let exe = resolve_exec_path(cargv.get(0))
            if str.len(exe) == 0 {
                if first_rc == 0 { first_rc = 127 }
                continue
            }
            if !sys_pipe(mut pfd_pair) {
                if first_rc == 0 { first_rc = -1 }
                continue
            }
            let err_r = __mem.load_i32(bytes_data(pfd_pair), 0)
            let err_w = __mem.load_i32(bytes_data(pfd_pair), 4)

            let argv_ptrs = pack_cstr_array(cargv)

            let pid = __sys.call5(SYS_CLONE, 17, 0, 0, 0, 0)
            if pid == 0 {
                let _ = __sys.call3(SYS_DUP3, err_w, 2, 0)
                let _ = sys_close(err_r)
                let _ = sys_close(err_w)
                let dn = __sys.call4(SYS_OPENAT, AT_FDCWD, devnull_ptr, O_WRONLY, 0)
                if dn >= 0 {
                    let _ = __sys.call3(SYS_DUP3, dn, 1, 0)
                    let _ = sys_close(dn)
                }
                exec_child(exe, argv_ptrs, envp_ptrs)
            }
            let _ = sys_close(err_w)
            if pid > 0 {
                let _ = sys_set_nonblock(err_r, true)
                slot_pid[free_s] = pid
                slot_efd[free_s] = err_r
                slot_err.set(free_s, "")
                active += 1
            } else {
                let _ = sys_close(err_r)
                if first_rc == 0 { first_rc = -1 }
            }
        }

        if active == 0 { break }

        // 2. Multiplex all active stderr pipes via `SYS_poll`
        var nfds: i64 = 0
        var s: i64 = 0
        while s < max_jobs {
            let efd = slot_efd[s]
            if efd >= 0 {
                pollfd_set(mut poll_buf, nfds, efd, POLLIN)
                poll_slot[nfds] = s
                nfds += 1
            }
            s += 1
        }
        if nfds > 0 {
            let pr = linux_poll(poll_ptr, nfds, 50)
            if pr > 0 {
                var k: i64 = 0
                while k < nfds {
                    let rev = pollfd_events(poll_buf, k)
                    if (rev & (POLLIN | POLLHUP | POLLERR)) != 0 {
                        let sl = poll_slot[k]
                        let efd = slot_efd[sl]
                        while true {
                            let r = __sys.call3(SYS_READ, efd, rptr, 4096)
                            if r > 0 {
                                let chunk = rbuf.slice_str(0, r)
                                slot_err.set(sl, str.concat(slot_err.get(sl), chunk))
                            } else if r == 0 {
                                let _ = sys_close(efd)
                                slot_efd[sl] = -1
                                break
                            } else if r == -EAGAIN {
                                break
                            } else if r == -EINTR {
                                continue
                            } else {
                                let _ = sys_close(efd)
                                slot_efd[sl] = -1
                                break
                            }
                        }
                    }
                    k += 1
                }
            }
        }

        // Wait only for our own workers. wait4(-1) can steal a status from
        // Command.spawn(), or another pool running in the same process.
        var wait_opts = if nfds == 0 { 0 } else { WNOHANG }
        var ms: i64 = 0
        while ms < max_jobs {
            let worker = slot_pid[ms]
            if worker > 0 {
                var done = __sys.call4(SYS_WAIT4, worker, st_ptr, wait_opts, 0)
                while done == -EINTR {
                    done = __sys.call4(SYS_WAIT4, worker, st_ptr, wait_opts, 0)
                }
                if done != 0 {
                    wait_opts = WNOHANG
                    let efd = slot_efd[ms]
                    if efd >= 0 {
                        while true {
                            let r = linux_read_retry(efd, rptr, 4096)
                            if r <= 0 { break }
                            let chunk = rbuf.slice_str(0, r)
                            slot_err.set(ms, str.concat(slot_err.get(ms), chunk))
                        }
                        let _ = sys_close(efd)
                        slot_efd[ms] = -1
                    }
                    let rc = if done > 0 { decode_wait_status(__mem.load_i32(bytes_data(st_buf), 0)) } else { -1 }
                    if rc != 0 {
                        if first_rc == 0 { first_rc = rc }
                        err_sb.push_str(slot_err.get(ms))
                    }
                    slot_pid[ms] = 0
                    slot_err.set(ms, "")
                    active -= 1
                }
            }
            ms += 1
        }
    }

    if err_sb.len() > 0 {
        g_last_stderr = err_sb.finish()
    }
    first_rc
}

// ---------------------------------------------------------------------------
// Buffered Raw Stdin (`SYS_read(0)`)
// ---------------------------------------------------------------------------

fn stdin_ensure_init() {
    if g_stdin_inited != 0 { return }
    g_stdin_buf = Bytes.zeroed(4096)
    g_stdin_pos = 0
    g_stdin_len = 0
    g_stdin_eof = 0
    g_stdin_inited = 1
}

fn stdin_refill() -> i64 {
    stdin_ensure_init()
    if g_stdin_pos < g_stdin_len {
        return g_stdin_len - g_stdin_pos
    }
    g_stdin_pos = 0
    g_stdin_len = 0
    let n = linux_read_retry(0, bytes_data(g_stdin_buf), 4096)
    if n > 0 {
        g_stdin_len = n
        return n
    }
    g_stdin_eof = 1
    0
}

/// Reads a single line from stdin via `SYS_read(0)` (stripping `\r` and `\n`).
pub fn grace_sys_read_stdin_line() -> str {
    stdin_ensure_init()
    var sb = StringBuilder.with_capacity(128)
    while true {
        if g_stdin_pos >= g_stdin_len {
            if stdin_refill() <= 0 { break }
        }
        var scan = g_stdin_pos
        var found_nl = false
        while scan < g_stdin_len {
            if g_stdin_buf[scan] == 10 {
                found_nl = true
                break
            }
            scan += 1
        }
        if scan > g_stdin_pos {
            sb.push_str(g_stdin_buf.slice_str(g_stdin_pos, scan - g_stdin_pos))
        }
        if found_nl {
            g_stdin_pos = scan + 1
            break
        }
        g_stdin_pos = scan
    }
    let line = sb.finish()
    let ln = str.len(line)
    if ln > 0 && str.byte_at(line, ln - 1) == 13 {
        return str.slice(line, 0, ln - 1)
    }
    line
}

/// Returns `1` if stdin has reached EOF, `0` otherwise.
pub fn grace_sys_stdin_eof() -> i64 {
    if g_stdin_eof != 0 && g_stdin_pos >= g_stdin_len { return 1 }
    0
}

/// Reads up to `n` raw bytes from stdin via `SYS_read(0)` as a `str`.
pub fn grace_sys_read_stdin_bytes(n: i64) -> str {
    if n <= 0 { return dup_str("") }
    stdin_ensure_init()
    var out = Bytes.with_capacity(n)
    var rem = n
    while rem > 0 {
        if g_stdin_pos >= g_stdin_len {
            if stdin_refill() <= 0 { break }
        }
        var chunk_n = g_stdin_len - g_stdin_pos
        if chunk_n > rem { chunk_n = rem }
        out.push_bytes_slice(g_stdin_buf, g_stdin_pos, chunk_n)
        g_stdin_pos += chunk_n
        rem -= chunk_n
    }
    out.to_str()
}

/// Reads all remaining bytes from stdin until EOF via `SYS_read(0)` as a `str`.
pub fn grace_sys_read_stdin_all() -> str {
    stdin_ensure_init()
    var out = Bytes.with_capacity(4096)
    while true {
        if g_stdin_pos < g_stdin_len {
            out.push_bytes_slice(g_stdin_buf, g_stdin_pos, g_stdin_len - g_stdin_pos)
            g_stdin_pos = g_stdin_len
        }
        if stdin_refill() <= 0 { break }
    }
    g_stdin_eof = 1
    out.to_str()
}

// ===========================================================================
// 8. Clocks and calendar formatting
// ===========================================================================

/// Returns current monotonic clock timestamp in nanoseconds (`CLOCK_MONOTONIC`).
pub fn grace_time_now_ns() -> i64 {
    linux_clock_ns(CLOCK_MONOTONIC)
}

/// Returns the wall-clock time in whole Unix seconds.
pub fn grace_time_unix_sec() -> i64 {
    linux_clock_ns(CLOCK_REALTIME) / 1_000_000_000
}

/// Returns the wall-clock time in Unix milliseconds.
pub fn grace_time_unix_ms() -> i64 {
    linux_clock_ns(CLOCK_REALTIME) / 1_000_000
}

/// Sleeps the current thread, splitting long durations to avoid overflow.
pub fn grace_time_sleep_ms(ms: i64) {
    if ms <= 0 { return }
    let limit = RT_I64_MAX / 1_000_000
    var left = ms
    while left > limit {
        if linux_sleep_ns(limit * 1_000_000) != 0 { return }
        left -= limit
    }
    let _ = linux_sleep_ns(left * 1_000_000)
}

pub fn grace_time_sleep_ns(ns: i64) {
    let _ = linux_sleep_ns(ns)
}

pub fn grace_fs_open_lock(path: str, exclusive: bool) -> i64 {
    let fd = sys_openat_str(path, O_RDWR | O_CREAT | O_CLOEXEC, MODE_FILE_DEFAULT)
    if fd < 0 { return -1 }
    var op = if exclusive { LOCK_EX } else { LOCK_SH }
    op = op | LOCK_NB
    var r = __sys.call2(SYS_FLOCK, fd, op)
    while r == -EINTR { r = __sys.call2(SYS_FLOCK, fd, op) }
    if r != 0 {
        let _ = sys_close(fd)
        return -1
    }
    fd
}

pub fn grace_fs_unlock_lock(fd: i64) {
    if fd < 0 { return }
    let _ = __sys.call2(SYS_FLOCK, fd, LOCK_UN)
    let _ = sys_close(fd)
}

pub fn grace_sys_kill(pid: i64, sig: i64) -> bool {
    pid > 0 && __sys.call2(SYS_KILL, pid, sig) == 0
}

// ===========================================================================
// DirCap: kernel-enforced directory fd isolation (openat + O_NOFOLLOW)
// ===========================================================================

fn dir_rel_open(base: i64, rel: str, final_flags: i64, mode: i64) -> i64 {
    if base < 0 || str.len(rel) == 0 { return -1 }
    if str.starts_with(rel, "/") || str.starts_with(rel, "\\") { return -1 }
    if str.len(rel) >= 2 && str.byte_at(rel, 1) == 58 { return -1 }
    let parts = str.split(rel, "/")
    let n = parts.len()
    if n == 0 { return -1 }
    var cur = base
    var i = 0
    while i < n {
        let seg = parts.get(i)
        if str.len(seg) == 0 || str.eq(seg, ".") || str.eq(seg, "..") {
            if cur != base { let _ = sys_close(cur) }
            return -1
        }
        let last = i == n - 1
        let flags = if last { final_flags | O_NOFOLLOW | O_CLOEXEC }
                    else { O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC }
        let next = __sys.call4(SYS_OPENAT, cur, __mem.ptr_of(seg), flags, if last { mode } else { 0 })
        if cur != base { let _ = sys_close(cur) }
        if next < 0 { return -1 }
        cur = next
        i += 1
    }
    cur
}

fn dir_rel_parent(base: i64, rel: str) -> i64 {
    if base < 0 || str.len(rel) == 0 { return -1 }
    if str.starts_with(rel, "/") || str.starts_with(rel, "\\") { return -1 }
    if str.len(rel) >= 2 && str.byte_at(rel, 1) == 58 { return -1 }
    let parts = str.split(rel, "/")
    let n = parts.len()
    if n <= 1 { return if str.eq(rel, ".") || str.eq(rel, "..") { -1 } else { base } }
    var dirfd = base
    var i = 0
    while i < n - 1 {
        let seg = parts.get(i)
        if str.len(seg) == 0 || str.eq(seg, ".") || str.eq(seg, "..") {
            if dirfd != base { let _ = sys_close(dirfd) }
            return -1
        }
        let next = __sys.call4(SYS_OPENAT, dirfd, __mem.ptr_of(seg),
                               O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0)
        if dirfd != base { let _ = sys_close(dirfd) }
        if next < 0 { return -1 }
        dirfd = next
        i += 1
    }
    dirfd
}

pub fn grace_fs_dir_open(root: str) -> i64 {
    sys_openat_str(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0)
}

pub fn grace_fs_dir_close(fd: i64) {
    if fd >= 0 { let _ = sys_close(fd) }
}

pub fn grace_fs_dir_read_text(fd: i64, rel: str) -> str {
    let f = dir_rel_open(fd, rel, O_RDONLY, 0)
    if f < 0 { return dup_str("") }
    let data = read_fd_all_bytes(f)
    let _ = sys_close(f)
    data.to_str()
}

pub fn grace_fs_dir_write_text(fd: i64, rel: str, content: str) -> i64 {
    let f = dir_rel_open(fd, rel, O_WRONLY | O_CREAT | O_TRUNC, MODE_FILE_DEFAULT)
    if f < 0 { return 0 }
    let n = str.len(content)
    var ok = true
    if n > 0 { ok = sys_write_all_ptr(f, __mem.ptr_of(content), n) }
    let _ = sys_close(f)
    if ok { 1 } else { 0 }
}

pub fn grace_fs_dir_exists(fd: i64, rel: str) -> i64 {
    let f = dir_rel_open(fd, rel, O_RDONLY, 0)
    if f < 0 { return 0 }
    let _ = sys_close(f)
    1
}

pub fn grace_fs_dir_remove(fd: i64, rel: str) -> i64 {
    let parts = str.split(rel, "/")
    if parts.len() == 0 { return 0 }
    let parent = dir_rel_parent(fd, rel)
    if parent < 0 { return 0 }
    let name = parts.get(parts.len() - 1)
    if str.len(name) == 0 || str.eq(name, ".") || str.eq(name, "..") {
        if parent != fd { let _ = sys_close(parent) }
        return 0
    }
    let r = __sys.call3(SYS_UNLINKAT, parent, __mem.ptr_of(name), 0)
    if parent != fd { let _ = sys_close(parent) }
    if r == 0 { 1 } else { 0 }
}

pub fn grace_fs_dir_mkdir(fd: i64, rel: str) -> i64 {
    if fd < 0 || str.len(rel) == 0 { return 0 }
    if str.starts_with(rel, "/") || str.starts_with(rel, "\\") { return 0 }
    if str.len(rel) >= 2 && str.byte_at(rel, 1) == 58 { return 0 }
    let parts = str.split(rel, "/")
    let n = parts.len()
    if n == 0 { return 0 }
    var cur = fd
    var i = 0
    while i < n {
        let seg = parts.get(i)
        if str.len(seg) == 0 || str.eq(seg, ".") || str.eq(seg, "..") {
            if cur != fd { let _ = sys_close(cur) }
            return 0
        }
        let last = i == n - 1
        let next = __sys.call4(SYS_OPENAT, cur, __mem.ptr_of(seg),
                               O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0)
        if next >= 0 {
            if cur != fd { let _ = sys_close(cur) }
            if last { let _ = sys_close(next); return 1 }
            cur = next
        } else {
            let r = __sys.call3(SYS_MKDIRAT, cur, __mem.ptr_of(seg), MODE_DIR_DEFAULT)
            if last {
                if cur != fd { let _ = sys_close(cur) }
                return if r == 0 { 1 } else { 0 }
            }
            if r != 0 {
                if cur != fd { let _ = sys_close(cur) }
                return 0
            }
            let made = __sys.call4(SYS_OPENAT, cur, __mem.ptr_of(seg),
                                   O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0)
            if cur != fd { let _ = sys_close(cur) }
            if made < 0 { return 0 }
            cur = made
        }
        i += 1
    }
    if cur != fd { let _ = sys_close(cur) }
    1
}

pub fn grace_fs_dir_list(fd: i64, rel: str) -> StrVec {
    var names = StrVec.new()
    let d = dir_rel_open(fd, rel, O_RDONLY | O_DIRECTORY, 0)
    if d < 0 { return names }
    var kinds = Vec.new()
    let _ = read_dir_entries_fd(d, mut names, mut kinds)
    let _ = sys_close(d)
    names.sort()
    names
}

pub fn grace_fs_dir_read_bytes(fd: i64, rel: str) -> Bytes {
    let f = dir_rel_open(fd, rel, O_RDONLY, 0)
    if f < 0 { return Bytes.new() }
    let data = read_fd_all_bytes(f)
    let _ = sys_close(f)
    data
}

// ===========================================================================
// Extended POSIX Filesystem, Process, Terminal & Landlock Sandbox Primitives
// ===========================================================================

static mut g_sigint_fd: i64 = -1

pub fn grace_fs_chmod(path: str, mode: i64) -> i64 {
    if fs_chmod(path, mode) { 1 } else { 0 }
}

pub fn grace_fs_write_text_mode(path: str, content: str, mode: i64) -> i64 {
    if str.len(path) == 0 { return 0 }
    let fd = sys_openat_str(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode)
    if fd < 0 { return 0 }
    let n = str.len(content)
    var ok = true
    if n > 0 { ok = sys_write_all_ptr(fd, __mem.ptr_of(content), n) }
    let _ = sys_close(fd)
    if !ok { return 0 }
    let _ = __sys.call3(SYS_FCHMODAT, AT_FDCWD, __mem.ptr_of(path), mode)
    1
}

pub fn grace_fs_write_bytes_mode(path: str, content: Bytes, mode: i64) -> i64 {
    if str.len(path) == 0 { return 0 }
    let fd = sys_openat_str(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode)
    if fd < 0 { return 0 }
    let n = content.len()
    var ok = true
    if n > 0 { ok = sys_write_all_ptr(fd, bytes_data(content), n) }
    let _ = sys_close(fd)
    if !ok { return 0 }
    let _ = __sys.call3(SYS_FCHMODAT, AT_FDCWD, __mem.ptr_of(path), mode)
    1
}

pub fn grace_fs_symlink(target: str, link_path: str) -> i64 {
    if fs_symlink(target, link_path) { 1 } else { 0 }
}

pub fn grace_fs_readlink(path: str) -> str {
    fs_read_link(path)
}

pub fn grace_fs_is_symlink(path: str) -> i64 {
    if str.len(path) == 0 { return 0 }
    var st = Bytes.zeroed(STAT_SIZE)
    if sys_stat_path(path, AT_SYMLINK_NOFOLLOW, mut st) != 0 { return 0 }
    let mt = __mem.load_u32(bytes_data(st), STAT_OFF_MODE) & S_IFMT
    if mt == S_IFLNK { 1 } else { 0 }
}

pub fn grace_fs_is_executable(path: str) -> i64 {
    if grace_fs_is_file(path) == 0 { return 0 }
    if __sys.call3(SYS_FACCESSAT, AT_FDCWD, __mem.ptr_of(path), X_OK) == 0 { 1 } else { 0 }
}

/// `[device, inode, hard links]` of what `path` leads to
pub fn grace_fs_identity(path: str, mut out: Vec[i64]) -> bool {
    if str.len(path) == 0 || out.len() < 3 { return false }
    var st = Bytes.zeroed(STAT_SIZE)
    if sys_stat_path(path, 0, mut st) != 0 { return false }
    let p = bytes_data(st)
    out[0] = __mem.load_i64(p, STAT_OFF_DEV)
    out[1] = __mem.load_i64(p, STAT_OFF_INO)
    // st_nlink: a 64-bit field before st_mode on x86-64, 32 bits after it elsewhere
    out[2] = if STAT_OFF_MODE == 24 { __mem.load_i64(p, 16) } else { __mem.load_u32(p, STAT_OFF_MODE + 4) & 0xFFFFFFFF }
    true
}

pub fn grace_fs_mtime_ns(path: str) -> i64 {
    if str.len(path) == 0 { return 0 }
    var st = Bytes.zeroed(STAT_SIZE)
    if sys_stat_path(path, 0, mut st) != 0 { return 0 }
    let sec = __mem.load_i64(bytes_data(st), STAT_OFF_MTIME)
    let nsec = __mem.load_i64(bytes_data(st), STAT_OFF_MTIME_NSEC)
    sec * 1000000000 + nsec
}

pub fn grace_fs_read_dir_typed(path: str, mut names: StrVec, mut kinds: Bytes) -> i64 {
    names.clear()
    kinds.clear()
    if str.len(path) == 0 { return 0 }
    var raw_types = Vec[i64].with_capacity(32)
    if !read_dir_entries_raw(path, mut names, mut raw_types) { return 0 }
    let n = names.len()
    kinds.reserve(n)
    var st = Bytes.zeroed(STAT_SIZE)
    var i: i64 = 0
    while i < n {
        let dt = raw_types[i]
        var k: i64 = 0
        if dt == DT_REG { k = 1 }
        else if dt == DT_DIR { k = 2 }
        else if dt == DT_LNK { k = 3 }
        else if dt == DT_UNKNOWN {
            let sub = grace_fs_path_join(path, names.get(i))
            if sys_stat_path(sub, AT_SYMLINK_NOFOLLOW, mut st) == 0 {
                let mt = __mem.load_u32(bytes_data(st), STAT_OFF_MODE) & S_IFMT
                if mt == S_IFREG { k = 1 }
                else if mt == S_IFDIR { k = 2 }
                else if mt == S_IFLNK { k = 3 }
            }
        }
        kinds.push(k)
        i += 1
    }
    1
}

pub fn grace_sys_self_exe() -> str {
    fs_read_link("/proc/self/exe")
}

pub fn grace_sys_env_entries() -> StrVec {
    let raw = build_merged_env(StrVec.new(), StrVec.new())
    var out = StrVec.with_capacity(raw.len())
    var i: i64 = 0
    while i < raw.len() {
        let entry = raw.get(i)
        let eq = str.find(entry, "=")
        if eq > 0 {
            let k = str.slice(entry, 0, eq)
            if grace_cap_env_check(k as i64) != 0 {
                out.push(entry)
            }
        }
        i += 1
    }
    out
}

pub fn grace_sys_setsid() -> i64 {
    __sys.call0(SYS_SETSID)
}

// Reads the current `{ rlim_cur, rlim_max }` pair for `resource` into `rl` via
// `prlimit64(0, resource, NULL, rl)` (works across Linux x64/arm64 and Android
// arm64 seccomp filters). Returns `1` on success, `0` on syscall failure.
fn linux_get_rlimit(resource: i64, rl: i64) -> i64 {
    __mem.store_i64(rl, 0, 0)
    __mem.store_i64(rl, 8, 0)
    if __sys.call4(SYS_PRLIMIT64, 0, resource, 0, rl) != 0 { return 0 }
    1
}

// Returns `1` if `value` (positive i64) does not exceed the current hard limit
// of `resource`, `0` otherwise. Unsigned `rlim_max >= 2^63` (including Linux
// `RLIM_INFINITY = ~0u64`, which reads back as `-1` in signed i64) has
// `hard < 0`, so any positive finite `value` is strictly below it.
fn linux_rlimit_allows(resource: i64, value: i64) -> i64 {
    let rl = __mem.stack_alloc(RLIMIT_STRUCT_SIZE)
    if linux_get_rlimit(resource, rl) == 0 { return 0 }
    let hard = __mem.load_i64(rl, 8)
    if hard >= 0 && value > hard { return 0 }
    1
}

// Lowers both soft and hard limits of `resource` to `value` (positive i64) via
// `prlimit64(0, resource, rl, NULL)`. Returns `1` on success, `0` on error.
fn linux_lower_rlimit(resource: i64, value: i64) -> i64 {
    let rl = __mem.stack_alloc(RLIMIT_STRUCT_SIZE)
    if linux_get_rlimit(resource, rl) == 0 { return 0 }
    let hard = __mem.load_i64(rl, 8)
    if hard >= 0 && value > hard { return 0 }
    __mem.store_i64(rl, 0, value)
    __mem.store_i64(rl, 8, value)
    if __sys.call4(SYS_PRLIMIT64, 0, resource, rl, 0) != 0 { return 0 }
    1
}

/// Applies explicit process-level resource quotas on Linux/Android via
/// `prlimit64`. Every requested limit is pre-checked against the current hard
/// limit before any is lowered; returns `1` only if all requested limits
/// succeeded, and `0` on any unsupported or failing limit (fail-closed).
pub fn grace_sys_set_resource_limits(
    max_rss_bytes: i64,
    max_cpu_seconds: i64,
    max_open_files: i64,
) -> i64 {
    if max_rss_bytes < 0 || max_cpu_seconds < 0 || max_open_files < 0 { return 0 }
    if max_rss_bytes == 0 && max_cpu_seconds == 0 && max_open_files == 0 { return 1 }
    if max_rss_bytes > 0 && linux_rlimit_allows(RLIMIT_AS, max_rss_bytes) == 0 { return 0 }
    if max_cpu_seconds > 0 && linux_rlimit_allows(RLIMIT_CPU, max_cpu_seconds) == 0 { return 0 }
    if max_open_files > 0 && linux_rlimit_allows(RLIMIT_NOFILE, max_open_files) == 0 { return 0 }
    if max_rss_bytes > 0 && linux_lower_rlimit(RLIMIT_AS, max_rss_bytes) == 0 { return 0 }
    if max_cpu_seconds > 0 && linux_lower_rlimit(RLIMIT_CPU, max_cpu_seconds) == 0 { return 0 }
    if max_open_files > 0 && linux_lower_rlimit(RLIMIT_NOFILE, max_open_files) == 0 { return 0 }
    1
}

pub fn grace_sys_ignore_sigpipe() {
    sys_ignore_sigpipe()
}

pub fn grace_sys_kill_group(pid: i64, sig: i64) -> bool {
    if pid <= 0 { return false }
    let r1 = __sys.call2(SYS_KILL, 0 - pid, sig)
    let r2 = __sys.call2(SYS_KILL, pid, sig)
    r1 == 0 || r2 == 0
}

pub fn grace_sys_suspend_self() {
    let _ = __sys.call2(SYS_KILL, grace_sys_pid(), 20) // SIGTSTP = 20
}

fn unblock_sigint_raw() {
    var mask = Bytes.zeroed(8)
    __mem.store_i64(bytes_data(mask), 0, 2) // bit (SIGINT=2 - 1) = 1 << 1
    let _ = __sys.call4(SYS_RT_SIGPROCMASK, 1, bytes_data(mask), 0, 8) // SIG_UNBLOCK = 1
}

pub fn grace_sys_sigint_enable() -> i64 {
    if g_sigint_fd >= 0 { return 1 }
    var mask = Bytes.zeroed(8)
    __mem.store_i64(bytes_data(mask), 0, 2)
    if __sys.call4(SYS_RT_SIGPROCMASK, 0, bytes_data(mask), 0, 8) != 0 { return 0 } // SIG_BLOCK = 0
    // SFD_NONBLOCK (0x800) | SFD_CLOEXEC (0x80000)
    let fd = __sys.call4(SYS_SIGNALFD4, -1, bytes_data(mask), 8, 0x80800)
    if fd < 0 {
        unblock_sigint_raw()
        return 0
    }
    g_sigint_fd = fd
    1
}

pub fn grace_sys_sigint_poll() -> i64 {
    if g_sigint_fd < 0 { return 0 }
    var siginfo = Bytes.zeroed(128)
    let p = bytes_data(siginfo)
    var got: i64 = 0
    while true {
        let n = __sys.call3(SYS_READ, g_sigint_fd, p, 128)
        if n > 0 { got = 1 } else { break }
    }
    got
}

pub fn grace_sys_sigint_disable() {
    if g_sigint_fd >= 0 {
        let _ = sys_close(g_sigint_fd)
        g_sigint_fd = -1
    }
    unblock_sigint_raw()
}

pub fn grace_sys_exec_replace(argv: StrVec) -> i64 {
    if argv.len() <= 0 { return -EINVAL }
    if grace_cap_proc_check(argv.get(0) as i64) == 0 {
        grace_trap("capability_denied" as i64, "process binary blocked by proc.allow_bins" as i64)
    }
    let exe = resolve_exec_path(argv.get(0))
    if str.len(exe) == 0 { return -ENOENT }
    let argv_ptrs = pack_cstr_array(argv)
    let env_list = build_merged_env(StrVec.new(), StrVec.new())
    let envp_ptrs = pack_cstr_array(env_list)
    if g_sigint_fd >= 0 { unblock_sigint_raw() }
    __sys.call3(SYS_EXECVE, __mem.ptr_of(exe), bytes_data(argv_ptrs), bytes_data(envp_ptrs))
}

fn find_in_path_str(path_val: str, bin: str) -> str {
    if str.len(bin) == 0 { return dup_str("") }
    if str.contains(bin, "/") {
        if grace_fs_is_executable(bin) != 0 { return dup_str(bin) }
        return dup_str("")
    }
    let n = str.len(path_val)
    var pos: i64 = 0
    while pos <= n {
        var end = pos
        while end < n && str.byte_at(path_val, end) != 58 { end += 1 }
        if end > pos {
            let dir = str.slice(path_val, pos, end)
            let cand = grace_fs_path_join(dir, bin)
            if grace_fs_is_executable(cand) != 0 { return cand }
        }
        if end >= n { break }
        pos = end + 1
    }
    dup_str("")
}

pub fn grace_sys_spawn_ex(
    argv: StrVec,
    cwd: str,
    env_entries: StrVec,
    use_custom_env: i64,
    stdin_mode: i64,
    stdout_mode: i64,
    stderr_mode: i64,
    new_session: i64,
    mut out_fds: Vec[i64],
) -> i64 {
    out_fds.clear()
    out_fds.push(-1); out_fds.push(-1); out_fds.push(-1)
    if argv.len() <= 0 { return -1 }
    if grace_cap_proc_check(argv.get(0) as i64) == 0 {
        grace_trap("capability_denied" as i64, "process binary blocked by proc.allow_bins" as i64)
    }
    var exe = ""
    if use_custom_env != 0 {
        var custom_path = ""
        var ei: i64 = 0
        while ei < env_entries.len() {
            let e = env_entries.get(ei)
            if str.starts_with(e, "PATH=") {
                custom_path = str.slice(e, 5, str.len(e))
                break
            }
            ei += 1
        }
        exe = find_in_path_str(custom_path, argv.get(0))
        if str.len(custom_path) > 0 { grace_free(__mem.ptr_of(custom_path)) }
        if str.len(exe) == 0 {
            grace_free(__mem.ptr_of(exe))
            exe = resolve_exec_path(argv.get(0))
        }
    } else {
        exe = resolve_exec_path(argv.get(0))
    }
    if str.len(exe) == 0 { return -1 }

    var in_r: i64 = -1; var in_w: i64 = -1
    var out_r: i64 = -1; var out_w: i64 = -1
    var err_r: i64 = -1; var err_w: i64 = -1
    var pbuf = Bytes.zeroed(8)

    if stdin_mode == 2 {
        if !sys_pipe(mut pbuf) { return -1 }
        in_r = __mem.load_i32(bytes_data(pbuf), 0)
        in_w = __mem.load_i32(bytes_data(pbuf), 4)
    }
    if stdout_mode == 2 {
        if !sys_pipe(mut pbuf) {
            if in_r >= 0 { let _ = sys_close(in_r); let _ = sys_close(in_w) }
            return -1
        }
        out_r = __mem.load_i32(bytes_data(pbuf), 0)
        out_w = __mem.load_i32(bytes_data(pbuf), 4)
    }
    if stderr_mode == 2 {
        if !sys_pipe(mut pbuf) {
            if in_r >= 0 { let _ = sys_close(in_r); let _ = sys_close(in_w) }
            if out_r >= 0 { let _ = sys_close(out_r); let _ = sys_close(out_w) }
            return -1
        }
        err_r = __mem.load_i32(bytes_data(pbuf), 0)
        err_w = __mem.load_i32(bytes_data(pbuf), 4)
    }

    let argv_ptrs = pack_cstr_array(argv)
    let env_list = if use_custom_env != 0 { env_entries } else { build_merged_env(StrVec.new(), StrVec.new()) }
    let envp_ptrs = pack_cstr_array(env_list)
    let has_wd = str.len(cwd) > 0
    let wd_ptr = if has_wd { __mem.ptr_of(cwd) } else { 0 }
    let devnull_ptr = __mem.ptr_of("/dev/null")
    let had_sigint = g_sigint_fd >= 0

    let pid = __sys.call5(SYS_CLONE, 17, 0, 0, 0, 0)
    if pid < 0 {
        if in_r >= 0 { let _ = sys_close(in_r); let _ = sys_close(in_w) }
        if out_r >= 0 { let _ = sys_close(out_r); let _ = sys_close(out_w) }
        if err_r >= 0 { let _ = sys_close(err_r); let _ = sys_close(err_w) }
        return -1
    }
    if pid == 0 {
        if had_sigint { unblock_sigint_raw() }
        if new_session != 0 { let _ = __sys.call0(SYS_SETSID) }
        if has_wd {
            if __sys.call1(SYS_CHDIR, wd_ptr) != 0 { linux_exit_group(127) }
        }
        if stdin_mode == 2 {
            if in_r != 0 { let _ = __sys.call3(SYS_DUP3, in_r, 0, 0) }
        } else if stdin_mode == 1 {
            let dn = __sys.call4(SYS_OPENAT, AT_FDCWD, devnull_ptr, O_RDONLY, 0)
            if dn >= 0 {
                if dn != 0 { let _ = __sys.call3(SYS_DUP3, dn, 0, 0); let _ = sys_close(dn) }
            }
        }
        if stdout_mode == 2 {
            if out_w != 1 { let _ = __sys.call3(SYS_DUP3, out_w, 1, 0) }
        } else if stdout_mode == 1 {
            let dn = __sys.call4(SYS_OPENAT, AT_FDCWD, devnull_ptr, O_WRONLY, 0)
            if dn >= 0 {
                if dn != 1 { let _ = __sys.call3(SYS_DUP3, dn, 1, 0); let _ = sys_close(dn) }
            }
        }
        if stderr_mode == 3 {
            let _ = __sys.call3(SYS_DUP3, 1, 2, 0)
        } else if stderr_mode == 2 {
            if err_w != 2 { let _ = __sys.call3(SYS_DUP3, err_w, 2, 0) }
        } else if stderr_mode == 1 {
            let dn = __sys.call4(SYS_OPENAT, AT_FDCWD, devnull_ptr, O_WRONLY, 0)
            if dn >= 0 {
                if dn != 2 { let _ = __sys.call3(SYS_DUP3, dn, 2, 0); let _ = sys_close(dn) }
            }
        }
        if in_r >= 0 { let _ = sys_close(in_r); let _ = sys_close(in_w) }
        if out_r >= 0 { let _ = sys_close(out_r); let _ = sys_close(out_w) }
        if err_r >= 0 { let _ = sys_close(err_r); let _ = sys_close(err_w) }
        exec_child(exe, argv_ptrs, envp_ptrs)
    }

    if in_r >= 0 { let _ = sys_close(in_r) }
    if out_w >= 0 { let _ = sys_close(out_w) }
    if err_w >= 0 { let _ = sys_close(err_w) }
    out_fds[0] = in_w
    out_fds[1] = out_r
    out_fds[2] = err_r
    grace_free(__mem.ptr_of(exe))
    pid
}

pub fn grace_sys_fd_write(fd: i64, data: Bytes) -> i64 {
    if fd < 0 { return -1 }
    let n = data.len()
    if n == 0 { return 0 }
    sys_ignore_sigpipe()
    let w = sys_write_retry(fd, bytes_data(data), n)
    if w < 0 { -1 } else { w }
}

pub fn grace_sys_fd_read(fd: i64, max_bytes: i64) -> Bytes {
    if fd < 0 || max_bytes <= 0 { return Bytes.new() }
    var buf = Bytes.with_capacity(max_bytes)
    let n = linux_read_retry(fd, bytes_data(buf), max_bytes)
    if n <= 0 {
        grace_bytes_free(__mem.ptr_of(buf))
        return Bytes.new()
    }
    buf.set_len(n)
    buf
}

pub fn grace_sys_fd_poll_read(fd: i64, timeout_ms: i64) -> i64 {
    if fd < 0 { return -1 }
    var pfd = Bytes.zeroed(8)
    pollfd_set(mut pfd, 0, fd, POLLIN)
    let r = linux_poll(bytes_data(pfd), 1, timeout_ms)
    if r > 0 { return 1 }
    if r == 0 { return 0 }
    -1
}

pub fn grace_sys_fd_close(fd: i64) {
    if fd >= 0 { let _ = sys_close(fd) }
}

pub fn grace_sys_wait_pid(pid: i64, nohang: i64) -> i64 {
    if pid <= 0 { return -1 }
    var st_buf = Bytes.zeroed(8)
    let opts = if nohang != 0 { WNOHANG } else { 0 }
    var r = __sys.call4(SYS_WAIT4, pid, bytes_data(st_buf), opts, 0)
    while r == -EINTR {
        r = __sys.call4(SYS_WAIT4, pid, bytes_data(st_buf), opts, 0)
    }
    if nohang != 0 && r == 0 { return -2 }
    if r != pid { return -1 }
    decode_wait_status(__mem.load_i32(bytes_data(st_buf), 0))
}

// ---------------------------------------------------------------------------
// Terminal Raw Mode, Size, /dev/tty & Stdio Pipe Capture (`std.term`)
// ---------------------------------------------------------------------------

const TCGETS_IOCTL: i64     = 0x5401
const TCSETSW_IOCTL: i64    = 0x5403
const TIOCGWINSZ_IOCTL: i64 = 0x5413

pub fn grace_term_is_tty(fd: i64) -> i64 {
    if fd < 0 || fd > 2147483647 { return 0 }
    let buf = __mem.stack_alloc(64)
    var r = __sys.call3(SYS_IOCTL, fd, TCGETS_IOCTL, buf)
    while r == -EINTR { r = __sys.call3(SYS_IOCTL, fd, TCGETS_IOCTL, buf) }
    if r == 0 { 1 } else { 0 }
}

fn term_env_if_allowed(name: str) -> str {
    if grace_cap_env_check(name as i64) == 0 { return "" }
    grace_sys_env(name)
}

pub fn grace_term_color_enabled(fd: i64) -> i64 {
    if str.len(term_env_if_allowed("NO_COLOR")) > 0 { return 0 }
    let fc = term_env_if_allowed("FORCE_COLOR")
    if str.len(fc) > 0 && !str.eq(fc, "0") { return 1 }
    let cf = term_env_if_allowed("CLICOLOR_FORCE")
    if str.len(cf) > 0 && !str.eq(cf, "0") { return 1 }
    if str.eq(term_env_if_allowed("CLICOLOR"), "0") { return 0 }
    grace_term_is_tty(fd)
}

pub fn grace_term_size(fd: i64) -> i64 {
    let target = if fd >= 0 { fd } else { 2 }
    var ws = Bytes.zeroed(16)
    if __sys.call3(SYS_IOCTL, target, TIOCGWINSZ_IOCTL, bytes_data(ws)) == 0 {
        let rows = __mem.load_u16(bytes_data(ws), 0)
        let cols = __mem.load_u16(bytes_data(ws), 2)
        if cols > 0 && rows > 0 {
            return (cols << 32) | rows
        }
    }
    (80 << 32) | 24
}

pub fn grace_term_open_tty() -> i64 {
    var fd: i64 = 0
    while fd <= 2 {
        if grace_term_is_tty(fd) != 0 {
            let link = fs_read_link(str.concat("/proc/self/fd/", str.from_i64(fd)))
            if str.len(link) > 0 && str.byte_at(link, 0) == 47 {
                let opened = sys_openat_str(link, O_RDWR | O_CLOEXEC | O_NOCTTY, 0)
                if opened >= 0 { return opened }
            }
        }
        fd += 1
    }
    sys_openat_str("/dev/tty", O_RDWR | O_CLOEXEC, 0)
}

pub fn grace_term_enter_raw(fd: i64, mut saved: Bytes) -> i64 {
    if fd < 0 { return 0 }
    saved.clear()
    saved.reserve(64)
    var zi: i64 = 0
    while zi < 64 { saved.push(0); zi += 1 }
    if __sys.call3(SYS_IOCTL, fd, TCGETS_IOCTL, bytes_data(saved)) != 0 { return 0 }
    var raw = saved.slice_copy(0, 64)
    let p = bytes_data(raw)
    // Clear BRKINT | ICRNL | INPCK | ISTRIP | IXON (0x532)
    let iflag = __mem.load_u32(p, 0) & (0x532 ^ 0xFFFFFFFF)
    __mem.store_u32(p, 0, iflag)
    // Clear ECHO | ICANON | IEXTEN | ISIG (0x800B)
    let lflag = __mem.load_u32(p, 12) & (0x800B ^ 0xFFFFFFFF)
    __mem.store_u32(p, 12, lflag)
    // c_cc starts at offset 17: VTIME = 5 (+22), VMIN = 6 (+23)
    raw[22] = 0
    raw[23] = 1
    if __sys.call3(SYS_IOCTL, fd, TCSETSW_IOCTL, p) == 0 { 1 } else { 0 }
}

pub fn grace_term_restore(fd: i64, saved: Bytes) -> i64 {
    if fd < 0 || saved.len() < 36 { return 0 }
    if __sys.call3(SYS_IOCTL, fd, TCSETSW_IOCTL, bytes_data(saved)) == 0 { 1 } else { 0 }
}

pub fn grace_term_capture_start(mut fds: Vec[i64]) -> i64 {
    fds.clear()
    var pbuf = Bytes.zeroed(8)
    if !sys_pipe(mut pbuf) { return 0 }
    let r = __mem.load_i32(bytes_data(pbuf), 0)
    let w = __mem.load_i32(bytes_data(pbuf), 4)
    let saved1 = __sys.call3(SYS_FCNTL, 1, F_DUPFD_CLOEXEC, 3)
    let saved2 = __sys.call3(SYS_FCNTL, 2, F_DUPFD_CLOEXEC, 3)
    if saved1 < 0 || saved2 < 0 {
        let _ = sys_close(r); let _ = sys_close(w)
        if saved1 >= 0 { let _ = sys_close(saved1) }
        if saved2 >= 0 { let _ = sys_close(saved2) }
        return 0
    }
    let _ = __sys.call3(SYS_DUP3, w, 1, 0)
    let _ = __sys.call3(SYS_DUP3, w, 2, 0)
    let _ = sys_close(w)
    fds.push(r)
    fds.push(saved1)
    fds.push(saved2)
    1
}

pub fn grace_term_capture_stop(read_fd: i64, saved_out: i64, saved_err: i64) {
    if saved_out >= 0 {
        let _ = __sys.call3(SYS_DUP3, saved_out, 1, 0)
        let _ = sys_close(saved_out)
    }
    if saved_err >= 0 {
        let _ = __sys.call3(SYS_DUP3, saved_err, 2, 0)
        let _ = sys_close(saved_err)
    }
    if read_fd >= 0 { let _ = sys_close(read_fd) }
}

// ---------------------------------------------------------------------------
// Linux Landlock Sandbox (`std.sandbox`)
// ---------------------------------------------------------------------------

pub fn grace_sandbox_landlock_abi() -> i64 {
    let r = __sys.call3(SYS_LANDLOCK_CREATE_RULESET, 0, 0, 1)
    if r > 0 { r } else { 0 }
}

fn landlock_add_path_rule(rfd: i64, path: str, rights: i64) {
    if str.len(path) == 0 { return }
    let fd = __sys.call4(SYS_OPENAT, AT_FDCWD, __mem.ptr_of(path), O_PATH | O_CLOEXEC, 0)
    if fd < 0 { return }
    var attr = Bytes.zeroed(16)
    let p = bytes_data(attr)
    __mem.store_i64(p, 0, rights)
    __mem.store_i32(p, 8, fd)
    let _ = __sys.call4(SYS_LANDLOCK_ADD_RULE, rfd, 1, p, 0)
    let _ = sys_close(fd)
}

pub fn grace_sandbox_landlock_apply(write_roots: StrVec, allow_net: i64) -> str {
    let v = grace_sandbox_landlock_abi()
    if v <= 0 { return dup_str("Landlock is unavailable on this kernel") }
    // FS write-class rights (ABI 1..3)
    var write_rights: i64 = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) |
                            (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12)
    if v >= 2 { write_rights |= (1 << 13) } // REFER
    if v >= 3 { write_rights |= (1 << 14) } // TRUNCATE

    var attr = Bytes.zeroed(16)
    let ap = bytes_data(attr)
    __mem.store_i64(ap, 0, write_rights)
    var attr_sz: i64 = 8
    if v >= 4 {
        attr_sz = 16
        if allow_net == 0 {
            __mem.store_i64(ap, 8, 3) // NET_BIND_TCP (1<<0) | NET_CONNECT_TCP (1<<1)
        }
    }
    let rfd = __sys.call3(SYS_LANDLOCK_CREATE_RULESET, ap, attr_sz, 0)
    if rfd < 0 {
        return str.concat("landlock_create_ruleset failed: errno ", str.from_i64(0 - rfd))
    }
    var i: i64 = 0
    while i < write_roots.len() {
        landlock_add_path_rule(rfd, write_roots.get(i), write_rights)
        i += 1
    }
    let dev_rights: i64 = (1 << 1) | (if v >= 3 { 1 << 14 } else { 0 })
    landlock_add_path_rule(rfd, "/dev", dev_rights)
    landlock_add_path_rule(rfd, "/dev/shm", write_rights)

    if __sys.call5(SYS_PRCTL, 38, 1, 0, 0, 0) != 0 {
        let _ = sys_close(rfd)
        return dup_str("prctl(PR_SET_NO_NEW_PRIVS) failed")
    }
    let res = __sys.call2(SYS_LANDLOCK_RESTRICT_SELF, rfd, 0)
    let _ = sys_close(rfd)
    if res < 0 {
        return str.concat("landlock_restrict_self failed: errno ", str.from_i64(0 - res))
    }
    dup_str("")
}
