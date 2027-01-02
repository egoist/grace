//! macOS runtime for std.fs, std.sys and std.time.
//! Grace strings and Darwin paths are both NUL-terminated UTF-8. Copy strings
//! returned by libSystem before the next call can invalidate their storage.

use std.str
use std.rt_core
use std.rt_arch.{ARCH_ARM64}
use std.rt_darwin_abi.{DARWIN_IS_IOS}
use std.rt_alloc.{g_rt_argc, g_rt_argv, g_rt_envp, grace_rt_set_args, grace_alloc, grace_free, grace_trap}
use std.rt_os.{os_write_all, os_exit, os_monotonic_ns, os_sleep_ns}
use std.rt_common.{RT_I64_MAX}
use std.rt_posix_paths.*
use std.rt_calendar.*

extern "C" {
    fn __error() -> i64
    fn read(fd: i64, buf: i64, len: i64) -> i64
    fn write(fd: i64, buf: i64, len: i64) -> i64
    fn pread(fd: i64, buf: i64, len: i64, offset: i64) -> i64
    fn pwrite(fd: i64, buf: i64, len: i64, offset: i64) -> i64
    fn fsync(fd: i64) -> i64
    fn close(fd: i64) -> i64

    // libSystem's fixed-arity entry points take mode and arg in registers.
    // On ARM64 the public openat/fcntl wrappers take these on the varargs stack.
    fn __openat(parent: i64, path: i64, flags: i64, mode: i64) -> i64
    fn __fcntl(fd: i64, cmd: i64, arg: i64) -> i64

    fn fstat(fd: i64, buf: i64) -> i64
    fn fstatat(dir: i64, path: i64, buf: i64, flags: i64) -> i64
    fn ftruncate(fd: i64, size: i64) -> i64
    fn access(path: i64, mode: i64) -> i64
    fn rename(src: i64, dst: i64) -> i64
    fn link(src: i64, dst: i64) -> i64
    fn symlink(src: i64, dst: i64) -> i64
    fn readlink(path: i64, buf: i64, len: i64) -> i64
    fn chmod(path: i64, mode: i64) -> i64
    fn unlinkat(dir: i64, path: i64, flags: i64) -> i64
    fn mkdirat(dir: i64, path: i64, mode: i64) -> i64
    fn mkdir(path: i64, mode: i64) -> i64
    fn mkdtemp(template: i64) -> i64
    fn fdopendir(fd: i64) -> i64
    fn readdir(stream: i64) -> i64
    fn closedir(stream: i64) -> i64
    fn realpath(path: i64, buf: i64) -> i64
    fn getcwd(buf: i64, len: i64) -> i64
    fn chdir(path: i64) -> i64
    fn getpid() -> i64
    fn geteuid() -> i64
    fn sysconf(name: i64) -> i64
    fn getenv(name: i64) -> i64
    fn setenv(name: i64, value: i64, replace: i64) -> i64
    fn unsetenv(name: i64) -> i64
    fn _NSGetEnviron() -> i64
    fn clock_gettime_nsec_np(clock_id: i64) -> i64

    fn pipe(pair: i64) -> i64
    fn poll(fds: i64, count: i64, timeout: i64) -> i64
    fn posix_spawn_file_actions_init(actions: i64) -> i64
    fn posix_spawn_file_actions_destroy(actions: i64) -> i64
    fn posix_spawn_file_actions_adddup2(actions: i64, fd: i64, dst: i64) -> i64
    fn posix_spawn_file_actions_addopen(actions: i64, fd: i64, path: i64, flags: i64, mode: i64) -> i64
    fn posix_spawn_file_actions_addchdir_np(actions: i64, dir: i64) -> i64
    fn posix_spawn(pid: i64, path: i64, actions: i64, attrs: i64, argv: i64, envp: i64) -> i64
    fn waitpid(pid: i64, status: i64, options: i64) -> i64
    fn kill(pid: i64, sig: i64) -> i64
    fn setsid() -> i64
    fn execve(path: i64, argv: i64, envp: i64) -> i64
    fn _NSGetExecutablePath(buf: i64, bufsize: i64) -> i64
    fn dup(fd: i64) -> i64
    fn dup2(oldfd: i64, newfd: i64) -> i64
    fn isatty(fd: i64) -> i64
    fn ttyname_r(fd: i64, buf: i64, len: i64) -> i64
    fn tcgetattr(fd: i64, termios_p: i64) -> i64
    fn tcsetattr(fd: i64, actions: i64, termios_p: i64) -> i64
    fn ioctl(fd: i64, req: i64, ...) -> i64
    fn signal(sig: i64, handler: i64) -> i64
    fn posix_spawnattr_init(attr: i64) -> i64
    fn posix_spawnattr_destroy(attr: i64) -> i64
    fn posix_spawnattr_setflags(attr: i64, flags: i64) -> i64
    fn getrlimit(resource: i64, rlim: i64) -> i64
    fn setrlimit(resource: i64, rlim: i64) -> i64
}

const AT_FDCWD: i64 = -2
const AT_SYMLINK_NOFOLLOW: i64 = 0x20
const MAX_SYMLINKS: i64 = 32 // MAXSYMLINKS
const AT_REMOVEDIR: i64 = 0x80
const O_RDONLY: i64 = 0
const O_WRONLY: i64 = 1
const O_RDWR: i64 = 2
const O_NONBLOCK: i64 = 4
const O_APPEND: i64 = 8
const O_NOFOLLOW: i64 = 0x100
const O_CREAT: i64 = 0x200
const O_TRUNC: i64 = 0x400
const O_EXCL: i64 = 0x800
const O_DIRECTORY: i64 = 0x100000
const O_CLOEXEC: i64 = 0x1000000
const F_SETFD: i64 = 2
const F_SETFL: i64 = 4
const F_FULLFSYNC: i64 = 51
const F_DUPFD_CLOEXEC: i64 = 67
const F_SETNOSIGPIPE: i64 = 73
const F_OFD_SETLK: i64 = 90
const F_RDLCK: i64 = 1
const F_UNLCK: i64 = 2
const F_WRLCK: i64 = 3
const FD_CLOEXEC: i64 = 1
const EINTR: i64 = 4
const EEXIST: i64 = 17
const EINVAL: i64 = 22
const ENOTTY: i64 = 25
const EAGAIN: i64 = 35
const ENOTSUP: i64 = 45
const EOPNOTSUPP: i64 = 102
const X_OK: i64 = 1
const POLLIN: i64 = 1
const POLLOUT: i64 = 4
const WNOHANG: i64 = 1
const SC_NPROCESSORS_ONLN: i64 = 58
const CLOCK_REALTIME: i64 = 0

// Darwin `struct rlimit`: `{ rlim_cur: u64, rlim_max: u64 }` (16 bytes).
// RLIMIT_AS (5) is an RSS alias that modern macOS rejects when lowering from
// RLIM_INFINITY, so memory quotas use RLIMIT_DATA and fail closed if refused.
const RLIMIT_CPU: i64 = 0
const RLIMIT_DATA: i64 = 2
const RLIMIT_NOFILE: i64 = 8
const RLIMIT_STRUCT_SIZE: i64 = 16

// The Mach-O linker selects the $INODE64 entry points on Intel.
// struct stat (144 bytes) has dev_t i32, mode_t u16 and ino_t u64.
const ST_DEV: i64 = 0
const ST_MODE: i64 = 4
const ST_INO: i64 = 8
const ST_UID: i64 = 16
const ST_MTIME: i64 = 48
const ST_SIZE: i64 = 96
const S_IFMT: i64 = 0xF000
const S_IFREG: i64 = 0x8000
const S_IFDIR: i64 = 0x4000
const ELOOP: i64 = 62
const DT_UNKNOWN: i64 = 0
const DT_DIR: i64 = 4
const DT_REG: i64 = 8

// C int results occupy the low 32 bits. ssize_t and pointers use all 64 bits.
@inline
fn c_int(value: i64) -> i64 { (value << 32) >> 32 }

@inline
fn last_error() -> i64 { __mem.load_i32(__error(), 0) }

@inline
fn bytes_data(buf: Bytes) -> i64 { __mem.load_i64(__mem.ptr_of(buf), 0) }

fn dup_str(s: str) -> str { str.slice(s, 0, str.len(s)) }

fn copy_cstr(addr: i64) -> str {
    if addr == 0 { return dup_str("") }
    dup_str(__mem.str_from_ptr(addr))
}

fn open_file_mode(dir: i64, path: str, flags: i64, mode: i64) -> i64 {
    var fd = c_int(__openat(dir, __mem.ptr_of(path), flags | O_CLOEXEC, mode))
    while fd < 0 && last_error() == EINTR {
        fd = c_int(__openat(dir, __mem.ptr_of(path), flags | O_CLOEXEC, mode))
    }
    fd
}

fn open_file_at(dir: i64, path: str, flags: i64) -> i64 {
    open_file_mode(dir, path, flags, 0o644)
}

fn close_fd(fd: i64) {
    if fd >= 0 { let _ = close(fd) }
}

fn read_retry(fd: i64, ptr: i64, count: i64) -> i64 {
    let size = if count > 0x7FFFFFFF { 0x7FFFFFFF } else { count }
    var n = read(fd, ptr, size)
    while n < 0 && last_error() == EINTR { n = read(fd, ptr, size) }
    n
}

fn write_retry(fd: i64, ptr: i64, count: i64) -> i64 {
    let size = if count > 0x7FFFFFFF { 0x7FFFFFFF } else { count }
    var n = write(fd, ptr, size)
    while n < 0 && last_error() == EINTR { n = write(fd, ptr, size) }
    n
}

fn file_type(st: i64) -> i64 { __mem.load_u16(st, ST_MODE) & S_IFMT }

fn stat_path(path: str, st: i64) -> bool {
    c_int(fstatat(AT_FDCWD, __mem.ptr_of(path), st, 0)) == 0
}

/// Modes 0/3 open an existing file read-only/read-write. Modes 1/2 allow
/// creation or require exclusive creation. No mode truncates a live database.
pub fn sql_open(path: str, mode: i64) -> i64 {
    var flags = O_NONBLOCK
    if mode == 0 { flags = flags | O_RDONLY }
    else if mode == 1 { flags = flags | O_RDWR | O_CREAT }
    else if mode == 2 { flags = flags | O_RDWR | O_CREAT | O_EXCL }
    else if mode == 3 { flags = flags | O_RDWR }
    else { return -1 }
    let fd = open_file_mode(AT_FDCWD, path, flags, 0o600)
    if fd < 0 { return -1 }
    if sql_size(fd) < 0 {
        close_fd(fd)
        return -1
    }
    fd
}

pub fn sql_close(fd: i64) { close_fd(fd) }

/// Nonblocking byte-range locks tied to this open file description. Closing
/// another descriptor for the same inode must leave these locks intact.
pub fn sql_lock(fd: i64, offset: i64, n: i64, kind: i64) -> bool {
    if fd < 0 || offset < 0 || n <= 0 || offset > RT_I64_MAX - n { return false }
    if kind < 0 || kind > 2 { return false }
    let op = if kind == 0 { F_UNLCK } else if kind == 1 { F_RDLCK } else { F_WRLCK }
    // Darwin flock has two off_t fields, pid_t, type and whence (SEEK_SET).
    let lock = __mem.stack_alloc(24)
    __mem.store_i64(lock, 0, offset)
    __mem.store_i64(lock, 8, n)
    __mem.store_i64(lock, 16, 0)
    __mem.store_u16(lock, 20, op)
    var r = c_int(__fcntl(fd, F_OFD_SETLK, lock))
    while r < 0 && last_error() == EINTR { r = c_int(__fcntl(fd, F_OFD_SETLK, lock)) }
    r == 0
}

pub fn sql_size(fd: i64) -> i64 {
    if fd < 0 { return -1 }
    let st = __mem.stack_alloc(144)
    var r = c_int(fstat(fd, st))
    while r < 0 && last_error() == EINTR { r = c_int(fstat(fd, st)) }
    if r != 0 || file_type(st) != S_IFREG { return -1 }
    __mem.load_i64(st, ST_SIZE)
}

pub fn sql_file_stamp(fd: i64, mut out: Vec[i64]) -> bool {
    if fd < 0 || out.len() < 4 { return false }
    let st = __mem.stack_alloc(144)
    var r = c_int(fstat(fd, st))
    while r < 0 && last_error() == EINTR { r = c_int(fstat(fd, st)) }
    if r != 0 || file_type(st) != S_IFREG { return false }
    out[0] = __mem.load_i64(st, ST_INO)
    out[1] = __mem.load_i64(st, ST_SIZE)
    out[2] = __mem.load_i64(st, ST_MTIME)
    out[3] = __mem.load_i64(st, ST_MTIME + 8)
    true
}

fn sql_transfer(fd: i64, off: i64, data: i64, n: i64, writing: bool) -> bool {
    var done = 0
    while done < n {
        var chunk = n - done
        if chunk > 0x7FFFFFFF { chunk = 0x7FFFFFFF }
        let r = if writing { pwrite(fd, data + done, chunk, off + done) }
            else { pread(fd, data + done, chunk, off + done) }
        if r < 0 && last_error() == EINTR { continue }
        if r <= 0 { return false }
        done += r
    }
    true
}

pub fn sql_read(fd: i64, off: i64, n: i64) -> Bytes {
    if fd < 0 || off < 0 || n <= 0 || off > RT_I64_MAX - n { return Bytes.new() }
    if n > 8192 && off + n > sql_size(fd) { return Bytes.new() }
    var out = Bytes.with_capacity(n)
    if sql_transfer(fd, off, bytes_data(out), n, false) { out.set_len(n) }
    out
}

pub fn sql_read_into(fd: i64, off: i64, n: i64, mut out: Bytes) -> bool {
    out.clear()
    if n == 0 { return true }
    if fd < 0 || off < 0 || n < 0 || off > RT_I64_MAX - n { return false }
    if n > 8192 && off + n > sql_size(fd) { return false }
    out.reserve(n)
    if !sql_transfer(fd, off, bytes_data(out), n, false) { return false }
    out.set_len(n)
    true
}

pub fn sql_read_at(fd: i64, off: i64, dst: i64, n: i64) -> bool {
    if n == 0 { return true }
    if fd < 0 || off < 0 || n < 0 || dst == 0 || off > RT_I64_MAX - n { return false }
    sql_transfer(fd, off, dst, n, false)
}

pub fn sql_write(fd: i64, off: i64, data: Bytes) -> bool {
    let n = data.len()
    if fd < 0 || off < 0 || off > RT_I64_MAX - n { return false }
    sql_transfer(fd, off, bytes_data(data), n, true)
}

pub fn sql_write_slice(fd: i64, off: i64, data: Bytes, data_off: i64, n: i64) -> bool {
    if fd < 0 || off < 0 || data_off < 0 || n < 0 || data_off > data.len() - n || off > RT_I64_MAX - n { return false }
    if n == 0 { return true }
    sql_transfer(fd, off, bytes_data(data) + data_off, n, true)
}

fn sql_fsync(fd: i64) -> bool {
    var r = c_int(fsync(fd))
    while r < 0 && last_error() == EINTR { r = c_int(fsync(fd)) }
    r == 0
}

pub fn sql_sync(fd: i64) -> bool {
    if fd < 0 { return false }
    // Request a drive cache flush. Only fall back for unsupported filesystems.
    var r = c_int(__fcntl(fd, F_FULLFSYNC, 0))
    while r < 0 && last_error() == EINTR { r = c_int(__fcntl(fd, F_FULLFSYNC, 0)) }
    if r == 0 { return true }
    let err = last_error()
    if err == EINVAL || err == ENOTSUP || err == ENOTTY || err == EOPNOTSUPP {
        return sql_fsync(fd)
    }
    false
}

pub fn sql_truncate(fd: i64, n: i64) -> bool {
    if fd < 0 || n < 0 { return false }
    var r = c_int(ftruncate(fd, n))
    while r < 0 && last_error() == EINTR { r = c_int(ftruncate(fd, n)) }
    r == 0
}

pub fn sql_data_sync(fd: i64) -> bool { sql_sync(fd) }

pub fn sql_sync_parent(path: str) -> bool {
    if str.is_empty(path) { return false }
    let parent = grace_fs_path_parent(path)
    let dir = if str.is_empty(parent) { "." } else { parent }
    let fd = open_file_at(AT_FDCWD, dir, O_RDONLY | O_DIRECTORY)
    grace_free(__mem.ptr_of(parent))
    if fd < 0 { return false }
    let synced = sql_fsync(fd)
    let closed = c_int(close(fd))
    synced && closed == 0
}

pub fn grace_fs_exists(path: str) -> i64 {
    if stat_path(path, __mem.stack_alloc(144)) { return 1 }
    0
}

pub fn grace_fs_file_size(path: str) -> i64 {
    let st = __mem.stack_alloc(144)
    if !stat_path(path, st) { return -1 }
    __mem.load_i64(st, ST_SIZE)
}

pub fn grace_fs_mtime_sec(path: str) -> i64 {
    let st = __mem.stack_alloc(144)
    if !stat_path(path, st) { return 0 }
    __mem.load_i64(st, ST_MTIME)
}

pub fn grace_fs_is_file(path: str) -> i64 {
    let st = __mem.stack_alloc(144)
    if stat_path(path, st) && file_type(st) == S_IFREG { return 1 }
    0
}

pub fn grace_fs_is_dir(path: str) -> i64 {
    let st = __mem.stack_alloc(144)
    if stat_path(path, st) && file_type(st) == S_IFDIR { return 1 }
    0
}

pub fn fs_read_regular_text(path: str, limit: i64, private_file: bool) -> str {
    let fd = open_file_at(AT_FDCWD, path, O_RDONLY | O_NONBLOCK)
    if fd < 0 { return "" }
    defer { close_fd(fd) }
    let st = __mem.stack_alloc(144)
    var r = c_int(fstat(fd, st))
    while r < 0 && last_error() == EINTR { r = c_int(fstat(fd, st)) }
    if r != 0 || file_type(st) != S_IFREG { return "" }
    let n = __mem.load_i64(st, ST_SIZE)
    if n <= 0 || n > limit { return "" }
    if private_file {
        let mode = __mem.load_u16(st, ST_MODE)
        let uid = __mem.load_u32(st, ST_UID)
        if uid == 0 {
            if (mode & 0o037) != 0 { return "" }
        } else if uid != (geteuid() & 0xffffffff) || (mode & 0o077) != 0 { return "" }
    }
    var out = Bytes.with_capacity(n)
    var pos = 0
    while pos < n {
        let got = read_retry(fd, bytes_data(out) + pos, n - pos)
        if got <= 0 { return "" }
        pos += got
    }
    out.set_len(n)
    out.to_str()
}

pub fn grace_fs_read_bytes(path: str) -> Bytes {
    let fd = open_file_at(AT_FDCWD, path, O_RDONLY)
    if fd < 0 { return Bytes.new() }
    let st = __mem.stack_alloc(144)
    var size: i64 = 0
    if c_int(fstat(fd, st)) == 0 && file_type(st) == S_IFREG {
        size = __mem.load_i64(st, ST_SIZE)
    }
    // Pipes and virtual files can have a zero st_size. Read directly into
    // reserved capacity, refreshing the data pointer after every growth.
    var data = Bytes.with_capacity(size)
    while size <= 0 || data.len() < size {
        let off = data.len()
        let chunk = if size > 0 { size - off } else { 8192 }
        data.reserve(chunk)
        let n = read_retry(fd, bytes_data(data) + off, chunk)
        if n <= 0 { break }
        data.set_len(off + n)
    }
    close_fd(fd)
    data
}

pub fn grace_fs_read_head(path: str, max_bytes: i64) -> Bytes {
    if max_bytes <= 0 { return Bytes.new() }
    let fd = open_file_at(AT_FDCWD, path, O_RDONLY)
    if fd < 0 { return Bytes.new() }
    let st = __mem.stack_alloc(144)
    if c_int(fstat(fd, st)) == 0 && file_type(st) == S_IFREG {
        let sz = __mem.load_i64(st, ST_SIZE)
        if sz > 0 {
            let want = if sz < max_bytes { sz } else { max_bytes }
            var out = Bytes.with_capacity(want)
            while out.len() < want {
                let off = out.len()
                let n = read_retry(fd, bytes_data(out) + off, want - off)
                if n <= 0 { break }
                out.set_len(off + n)
            }
            close_fd(fd)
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
        let n = read_retry(fd, bytes_data(out) + off, chunk)
        if n <= 0 { break }
        out.set_len(off + n)
    }
    close_fd(fd)
    out
}

pub fn grace_fs_read_text(path: str) -> str {
    let fd = open_file_at(AT_FDCWD, path, O_RDONLY)
    if fd < 0 {
        let ptr = grace_alloc(1)
        __mem.store_u8(ptr, 0, 0)
        return __mem.str_from_ptr(ptr)
    }
    let st = __mem.stack_alloc(144)
    var r = c_int(fstat(fd, st))
    while r < 0 && last_error() == EINTR { r = c_int(fstat(fd, st)) }
    if r == 0 && file_type(st) == S_IFREG {
        let size = __mem.load_i64(st, ST_SIZE)
        if size > 0 {
            let ptr = grace_alloc(size + 1)
            var off: i64 = 0
            while off < size {
                let n = read_retry(fd, ptr + off, size - off)
                if n <= 0 { break }
                off += n
            }
            close_fd(fd)
            __mem.store_u8(ptr, off, 0)
            return __mem.str_from_ptr(ptr)
        }
        if size == 0 {
            close_fd(fd)
            let ptr = grace_alloc(1)
            __mem.store_u8(ptr, 0, 0)
            return __mem.str_from_ptr(ptr)
        }
    }
    var data = Bytes.new()
    while true {
        let off = data.len()
        data.reserve(8192)
        let n = read_retry(fd, bytes_data(data) + off, 8192)
        if n <= 0 { break }
        data.set_len(off + n)
    }
    close_fd(fd)
    data.to_str()
}

pub fn grace_fs_read_lines(path: str) -> StrVec {
    str.lines(grace_fs_read_text(path))
}

fn write_file(path: str, ptr: i64, len: i64, op: i64) -> i64 {
    let fd = open_file_at(AT_FDCWD, path, O_WRONLY | O_CREAT | op)
    if fd < 0 { return 0 }
    let n = os_write_all(fd, ptr, len)
    if c_int(close(fd)) == 0 && n == len { return 1 }
    0
}

pub fn grace_fs_write_text(path: str, content: str) -> i64 {
    write_file(path, __mem.ptr_of(content), str.len(content), O_TRUNC)
}

pub fn grace_fs_append_text(path: str, content: str) -> i64 {
    write_file(path, __mem.ptr_of(content), str.len(content), O_APPEND)
}

pub fn grace_fs_write_bytes(path: str, content: Bytes) -> i64 {
    write_file(path, bytes_data(content), content.len(), O_TRUNC)
}

pub fn grace_fs_copy_file(src: str, dst: str) -> i64 {
    let input = open_file_at(AT_FDCWD, src, O_RDONLY)
    if input < 0 { return 0 }
    let a = __mem.stack_alloc(144)
    if c_int(fstat(input, a)) != 0 || file_type(a) == S_IFDIR {
        close_fd(input)
        return 0
    }
    // Compare the opened files before truncation so a hard link or symlink
    // back to the input cannot destroy the source.
    let output = open_file_at(AT_FDCWD, dst, O_WRONLY | O_CREAT)
    if output < 0 {
        close_fd(input)
        return 0
    }
    let b = __mem.stack_alloc(144)
    var ok = c_int(fstat(output, b)) == 0
    if ok && __mem.load_i32(a, ST_DEV) == __mem.load_i32(b, ST_DEV) &&
        __mem.load_i64(a, ST_INO) == __mem.load_i64(b, ST_INO) {
        ok = false
    }
    if ok && file_type(b) == S_IFREG { ok = c_int(ftruncate(output, 0)) == 0 }
    var buf = Bytes.zeroed(65536)
    while ok {
        let n = read_retry(input, bytes_data(buf), 65536)
        if n == 0 { break }
        ok = n > 0 && os_write_all(output, bytes_data(buf), n) == n
    }
    close_fd(input)
    if c_int(close(output)) == 0 && ok { return 1 }
    0
}

pub fn grace_fs_rename(from: str, to: str) -> i64 {
    if c_int(rename(__mem.ptr_of(from), __mem.ptr_of(to))) == 0 { return 1 }
    0
}

pub fn grace_fs_hard_link(src: str, dst: str) -> i64 {
    if c_int(link(__mem.ptr_of(src), __mem.ptr_of(dst))) == 0 { return 1 }
    0
}

pub fn fs_symlink(target: str, linkpath: str) -> bool {
    c_int(symlink(__mem.ptr_of(target), __mem.ptr_of(linkpath))) == 0
}

pub fn fs_read_link(path: str) -> str {
    var buf = Bytes.zeroed(4096)
    let n = readlink(__mem.ptr_of(path), bytes_data(buf), 4096)
    if n <= 0 || n >= 4096 { return dup_str("") }
    buf.slice_str(0, n)
}

pub fn fs_chmod(path: str, mode: i64) -> bool {
    c_int(chmod(__mem.ptr_of(path), mode & 0xFFFF)) == 0
}

pub fn grace_fs_chmod_exec(path: str) -> i64 {
    if fs_chmod(path, 0o755) { return 1 }
    0
}

pub fn grace_fs_remove(path: str) -> i64 {
    if c_int(unlinkat(AT_FDCWD, __mem.ptr_of(path), 0)) == 0 { return 1 }
    if c_int(unlinkat(AT_FDCWD, __mem.ptr_of(path), AT_REMOVEDIR)) == 0 { return 1 }
    0
}

pub fn grace_fs_mkdir_all(path: str) -> i64 {
    let len = str.len(path)
    if len == 0 { return 0 }
    if c_int(mkdir(__mem.ptr_of(path), 0o755)) == 0 { return 1 }
    if last_error() == EEXIST { return grace_fs_is_dir(path) }
    var i: i64 = 1
    while i < len {
        if str.byte_at(path, i) == 47 && str.byte_at(path, i - 1) != 47 {
            let dir = str.slice(path, 0, i)
            if c_int(mkdir(__mem.ptr_of(dir), 0o755)) != 0 && last_error() != EEXIST { return 0 }
        }
        i += 1
    }
    if c_int(mkdir(__mem.ptr_of(path), 0o755)) == 0 { return 1 }
    if last_error() == EEXIST { return grace_fs_is_dir(path) }
    0
}

pub fn fs_temp_dir_create(prefix: str) -> str { grace_fs_make_temp_dir(prefix) }

pub fn grace_fs_make_temp_dir(prefix: str) -> str {
    if str.contains(prefix, "/") { return dup_str("") }
    let name = if str.len(prefix) > 0 { prefix } else { "grace_tmp_" }
    let path = grace_fs_path_join(grace_sys_temp_dir(), str.concat(name, "XXXXXX"))
    var buf = Bytes.from_str(path)
    buf.push(0)
    if mkdtemp(bytes_data(buf)) == 0 { return dup_str("") }
    buf.slice_str(0, buf.len() - 1)
}

// fdopendir takes ownership on success. closedir also releases the fd.
fn directory_stream(fd: i64) -> i64 {
    if fd < 0 { return 0 }
    let stream = fdopendir(fd)
    if stream == 0 { close_fd(fd) }
    stream
}

fn read_entries(stream: i64, mut names: StrVec, mut kinds: Vec) -> bool {
    let err = __error()
    while true {
        __mem.store_i32(err, 0, 0)
        let entry = readdir(stream)
        if entry == 0 { return __mem.load_i32(err, 0) == 0 }
        // Darwin struct dirent has d_namlen at +18, d_type at +20,
        // then a NUL-terminated d_name. StrVec.push copies that name.
        let name = __mem.str_from_ptr(entry + 21)
        if str.eq(name, ".") || str.eq(name, "..") { continue }
        names.push(name)
        kinds.push(__mem.load_u8(entry, 20))
    }
    false
}

fn list_entries(path: str, mut names: StrVec, mut kinds: Vec) -> bool {
    let fd = open_file_at(AT_FDCWD, path, O_RDONLY | O_DIRECTORY)
    let stream = directory_stream(fd)
    if stream == 0 { return false }
    let ok = read_entries(stream, mut names, mut kinds)
    let _ = closedir(stream)
    ok
}

pub fn grace_fs_list_dir(path: str) -> StrVec {
    var names = StrVec.new()
    var kinds = Vec.new()
    let _ = list_entries(path, mut names, mut kinds)
    names.sort()
    names
}

fn walk_files(dir: str, mut out: StrVec, depth: i64) {
    if depth > 64 { return }
    var names = StrVec.new()
    var kinds = Vec.new()
    if !list_entries(dir, mut names, mut kinds) { return }
    let st = __mem.stack_alloc(144)
    var i: i64 = 0
    while i < names.len() {
        let path = grace_fs_path_join(dir, names.get(i))
        var kind = kinds[i]
        if kind == DT_UNKNOWN &&
            c_int(fstatat(AT_FDCWD, __mem.ptr_of(path), st, AT_SYMLINK_NOFOLLOW)) == 0 {
            if file_type(st) == S_IFDIR { kind = DT_DIR }
            if file_type(st) == S_IFREG { kind = DT_REG }
        }
        if kind == DT_DIR { walk_files(path, mut out, depth + 1) }
        if kind == DT_REG { out.push(path) }
        i += 1
    }
}

pub fn grace_fs_walk_dir(root: str) -> StrVec {
    var out = StrVec.new()
    if grace_fs_is_file(root) != 0 {
        out.push(root)
    } else {
        walk_files(root, mut out, 0)
        out.sort()
    }
    out
}

// A child may change between unlinkat and openat. Resolve each relative
// to the still-open parent and refuse to follow a replacement symlink.
fn remove_entry_at(parent: i64, path: str) -> bool {
    if c_int(unlinkat(parent, __mem.ptr_of(path), 0)) == 0 { return true }
    let fd = open_file_at(parent, path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
    let stream = directory_stream(fd)
    if stream == 0 { return false }
    var names = StrVec.new()
    var kinds = Vec.new()
    var ok = read_entries(stream, mut names, mut kinds)
    var i: i64 = 0
    while ok && i < names.len() {
        ok = remove_entry_at(fd, names.get(i))
        i += 1
    }
    let _ = closedir(stream)
    ok && c_int(unlinkat(parent, __mem.ptr_of(path), AT_REMOVEDIR)) == 0
}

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

fn push_parts_reversed(path: str, mut out: StrVec) {
    let parts = str.split(path, "/")
    var i = parts.len()
    while i > 0 {
        i -= 1
        out.push(parts.get(i))
    }
}

/// Resolves links for as much of `path` as exists, following dangling links to their missing
/// target. Returns `""` when the system gives up on them (`ELOOP`) or when expanding dangling
/// links exceeds `MAX_SYMLINKS` (32) or fails to read a link target: a path that still names a
/// link is not where it leads.
pub fn grace_fs_abs_path(path: str) -> str {
    if str.len(path) == 0 { return grace_sys_cwd() }
    let buf = __mem.stack_alloc(4096)
    if realpath(__mem.ptr_of(path), buf) != 0 { return copy_cstr(buf) }
    if last_error() == ELOOP { return dup_str("") }
    // Output paths often have missing parents. Resolve existing components
    // (including /tmp -> /private/tmp) and normalize the remainder lexically.
    // realpath also fails on a dangling link, but a write through it creates
    // its target: follow it, or answer "" when it leads nowhere.
    var base = if str.starts_with(path, "/") { dup_str("/") } else { grace_sys_cwd() }
    var pending = StrVec.new()
    push_parts_reversed(path, mut pending)
    var followed: i64 = 0
    while pending.len() > 0 {
        let part = pending.pop()
        if str.len(part) == 0 || str.eq(part, ".") { continue }
        if str.eq(part, "..") {
            base = grace_fs_path_parent(base)
            continue
        }
        let next = grace_fs_path_join(base, part)
        if realpath(__mem.ptr_of(next), buf) != 0 {
            base = copy_cstr(buf)
        } else if last_error() == ELOOP {
            return dup_str("")
        } else if grace_fs_is_symlink(next) != 0 {
            let target = fs_read_link(next)
            followed += 1
            if str.len(target) == 0 || followed > MAX_SYMLINKS { return dup_str("") }
            if str.starts_with(target, "/") { base = dup_str("/") }
            push_parts_reversed(target, mut pending)
        } else {
            base = next
        }
    }
    base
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

// Startup and process environment

// The environ vector can move on mutation. Protect both the vector and
// the short interval between creating a pipe and setting FD_CLOEXEC from
// concurrent spawns. Never hold this lock while waiting for child I/O.
static mut g_spawn_lock: i64 = 0

fn lock_spawn() { rt_core.grace_mutex_lock(__mem.addr_of(g_spawn_lock)) }
fn unlock_spawn() { rt_core.grace_mutex_unlock(__mem.addr_of(g_spawn_lock)) }

pub fn grace_sys_init_args(argc: i64, argv: i64) {
    grace_rt_set_args(argc, argv, __mem.load_i64(_NSGetEnviron(), 0))
}

pub fn grace_sys_argc() -> i64 { g_rt_argc }

pub fn grace_sys_arg(idx: i64) -> str {
    if idx < 0 || idx >= g_rt_argc || g_rt_argv == 0 { return dup_str("") }
    copy_cstr(__mem.load_i64(g_rt_argv, idx * 8))
}

fn valid_env_key(name: str) -> bool {
    str.len(name) > 0 && !str.contains(name, "=")
}

pub fn grace_sys_env(name: str) -> str {
    if !valid_env_key(name) { return dup_str("") }
    if rt_core.grace_cap_env_check(__mem.ptr_of(name)) == 0 {
        grace_trap(__mem.ptr_of("capability_denied"), __mem.ptr_of("environment variable key blocked by env.allow_keys"))
    }
    lock_spawn()
    defer { unlock_spawn() }
    copy_cstr(getenv(__mem.ptr_of(name)))
}

pub fn grace_sys_has_env(name: str) -> i64 {
    if !valid_env_key(name) { return 0 }
    if rt_core.grace_cap_env_check(__mem.ptr_of(name)) == 0 {
        grace_trap(__mem.ptr_of("capability_denied"), __mem.ptr_of("environment variable key blocked by env.allow_keys"))
    }
    lock_spawn()
    defer { unlock_spawn() }
    if getenv(__mem.ptr_of(name)) != 0 { return 1 }
    0
}

pub fn grace_sys_set_env(name: str, value: str) -> i64 {
    if !valid_env_key(name) { return 0 }
    lock_spawn()
    defer { unlock_spawn() }
    if c_int(setenv(__mem.ptr_of(name), __mem.ptr_of(value), 1)) != 0 { return 0 }
    // libSystem can move the environment pointer table on mutation.
    g_rt_envp = __mem.load_i64(_NSGetEnviron(), 0)
    1
}

pub fn grace_sys_unset_env(name: str) -> i64 {
    if !valid_env_key(name) { return 0 }
    lock_spawn()
    defer { unlock_spawn() }
    if c_int(unsetenv(__mem.ptr_of(name))) != 0 { return 0 }
    g_rt_envp = __mem.load_i64(_NSGetEnviron(), 0)
    1
}

pub fn grace_sys_pid() -> i64 { c_int(getpid()) }
pub fn grace_sys_arch() -> str {
    if ARCH_ARM64 == 0 { return dup_str("x86_64") }
    dup_str("aarch64")
}
pub fn grace_sys_os() -> str {
    if DARWIN_IS_IOS != 0 { return dup_str("ios") }
    dup_str("macos")
}

pub fn grace_sys_cpu_count() -> i64 {
    let count = sysconf(SC_NPROCESSORS_ONLN)
    if count > 0 { return count }
    1
}

pub fn grace_sys_cwd() -> str {
    let buf = __mem.stack_alloc(4096)
    if getcwd(buf, 4096) == 0 { return dup_str(".") }
    copy_cstr(buf)
}

pub fn grace_sys_chdir(dir: str) -> i64 {
    if c_int(chdir(__mem.ptr_of(dir))) == 0 { return 1 }
    0
}

pub fn grace_sys_temp_dir() -> str {
    let tmp = grace_sys_env("TMPDIR")
    if str.len(tmp) > 0 { return tmp }
    dup_str("/tmp")
}

pub fn grace_sys_home_dir() -> str { grace_sys_env("HOME") }

fn is_executable(path: str) -> bool {
    grace_fs_is_file(path) != 0 && c_int(access(__mem.ptr_of(path), X_OK)) == 0
}

pub fn grace_sys_find_in_path(bin: str) -> str {
    if str.len(bin) == 0 { return dup_str("") }
    if str.contains(bin, "/") {
        if is_executable(bin) { return dup_str(bin) }
        return dup_str("")
    }
    let path = grace_sys_env("PATH")
    if str.len(path) == 0 { return dup_str("") }
    let dirs = str.split(path, ":")
    var i: i64 = 0
    while i < dirs.len() {
        let dir = dirs.get(i)
        let candidate = grace_fs_path_join(if str.len(dir) > 0 { dir } else { "." }, bin)
        if is_executable(candidate) { return candidate }
        i += 1
    }
    dup_str("")
}

pub fn grace_sys_exit(code: i64) { os_exit(code & 255) }

// Clocks and sleep. Calendar conversion is independent of the local timezone.
pub fn grace_time_now_ns() -> i64 { os_monotonic_ns() }
pub fn grace_time_unix_sec() -> i64 { clock_gettime_nsec_np(CLOCK_REALTIME) / 1_000_000_000 }
pub fn grace_time_unix_ms() -> i64 { clock_gettime_nsec_np(CLOCK_REALTIME) / 1_000_000 }
pub fn grace_time_sleep_ns(ns: i64) { let _ = os_sleep_ns(ns) }

pub fn grace_time_sleep_ms(ms: i64) {
    if ms <= 0 { return }
    let limit = RT_I64_MAX / 1_000_000
    var left = ms
    while left > limit {
        if os_sleep_ns(limit * 1_000_000) != 0 { return }
        left -= limit
    }
    let _ = os_sleep_ns(left * 1_000_000)
}

// Buffered raw stdin state (descriptor 0)
static mut g_stdin_inited: i64 = 0
static mut g_stdin_buf: Bytes  = 0
static mut g_stdin_pos: i64    = 0
static mut g_stdin_len: i64    = 0
static mut g_stdin_eof: i64    = 0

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
    let n = read_retry(0, bytes_data(g_stdin_buf), 4096)
    if n > 0 {
        g_stdin_len = n
        return n
    }
    g_stdin_eof = 1
    0
}

/// Reads a single line from stdin via descriptor 0 (stripping `\r` and `\n`).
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

/// Reads up to `n` raw bytes from stdin via descriptor 0 as a `str`.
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

/// Reads all remaining bytes from stdin until EOF via descriptor 0 as a `str`.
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

// Child processes. Only parent-side capture descriptors use nonblocking I/O.
// Keep every pipe end above stderr, even when the caller started with a
// closed stdio descriptor. POSIX spawn actions dup2 the child ends onto
// 0/1/2, clearing CLOEXEC on those copies only.
fn make_pipe(pair: i64, parent_writes: bool, nonblock: bool) -> bool {
    lock_spawn()
    defer { unlock_spawn() }
    if c_int(pipe(pair)) != 0 { return false }
    var ok = true
    var off: i64 = 0
    while ok && off < 8 {
        let fd = __mem.load_i32(pair, off)
        if fd < 3 {
            let moved = c_int(__fcntl(fd, F_DUPFD_CLOEXEC, 3))
            if moved < 0 {
                ok = false
            } else {
                close_fd(fd)
                __mem.store_i32(pair, off, moved)
            }
        } else {
            ok = c_int(__fcntl(fd, F_SETFD, FD_CLOEXEC)) == 0
        }
        off += 4
    }
    let reader = __mem.load_i32(pair, 0)
    let writer = __mem.load_i32(pair, 4)
    if ok && parent_writes {
        // A child that closes stdin early must not terminate its parent.
        ok = c_int(__fcntl(writer, F_SETNOSIGPIPE, 1)) == 0
    }
    if ok && nonblock {
        let fd = if parent_writes { writer } else { reader }
        ok = c_int(__fcntl(fd, F_SETFL, O_NONBLOCK)) == 0
    }
    if !ok {
        close_fd(reader)
        close_fd(writer)
    }
    ok
}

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

// Command.env only affects the child. With no overrides, borrow the current
// libSystem environment directly, including any changes made by setenv.
fn pack_env(keys: StrVec, vals: StrVec) -> Bytes {
    if keys.len() == 0 { return Bytes.new() }
    lock_spawn()
    defer { unlock_spawn() }
    var items = StrVec.new()
    var envp = __mem.load_i64(_NSGetEnviron(), 0)
    while envp != 0 && __mem.load_i64(envp, 0) != 0 {
        let entry = copy_cstr(__mem.load_i64(envp, 0))
        let sep = str.find(entry, "=")
        var replaced = false
        if sep > 0 {
            let key = str.slice(entry, 0, sep)
            var k: i64 = 0
            while k < keys.len() {
                if str.eq(key, keys.get(k)) { replaced = true; break }
                k += 1
            }
        }
        if !replaced { items.push(entry) }
        envp += 8
    }
    var i: i64 = 0
    while i < keys.len() {
        let key = keys.get(i)
        if valid_env_key(key) { items.push(str.concat(key, str.concat("=", vals.get(i)))) }
        i += 1
    }
    pack_cstr_array(items)
}

const REDIRECT_NULL: i64 = -2

fn spawn_process(argv: StrVec, env: Bytes, dir: str, input: i64, output: i64, err: i64) -> i64 {
    if argv.len() == 0 { return -1 }
    let program = argv.get(0)
    if rt_core.grace_cap_proc_check(__mem.ptr_of(program)) == 0 {
        grace_trap(__mem.ptr_of("capability_denied"), __mem.ptr_of("process binary blocked by proc.allow_bins"))
    }
    let exe = if str.contains(program, "/") { program } else { grace_sys_find_in_path(program) }
    if str.len(exe) == 0 { return -127 }
    let args = pack_cstr_array(argv)
    let actions = __mem.stack_alloc(8)
    if c_int(posix_spawn_file_actions_init(actions)) != 0 { return -1 }
    var ok = true
    if str.len(dir) > 0 {
        ok = c_int(posix_spawn_file_actions_addchdir_np(actions, __mem.ptr_of(dir))) == 0
    }
    if ok && input >= 0 { ok = c_int(posix_spawn_file_actions_adddup2(actions, input, 0)) == 0 }
    if ok && output >= 0 { ok = c_int(posix_spawn_file_actions_adddup2(actions, output, 1)) == 0 }
    if ok && output == REDIRECT_NULL {
        ok = c_int(posix_spawn_file_actions_addopen(actions, 1, __mem.ptr_of("/dev/null"), O_WRONLY, 0)) == 0
    }
    if ok && err >= 0 { ok = c_int(posix_spawn_file_actions_adddup2(actions, err, 2)) == 0 }
    var pid: i64 = -1
    if ok {
        let slot = __mem.stack_alloc(4)
        lock_spawn()
        let envp = if env.len() > 0 { bytes_data(env) } else { __mem.load_i64(_NSGetEnviron(), 0) }
        let rc = c_int(posix_spawn(slot, __mem.ptr_of(exe), actions, 0, bytes_data(args), envp))
        unlock_spawn()
        if rc == 0 {
            pid = __mem.load_i32(slot, 0)
        } else if rc == 2 || rc == 8 || rc == 13 || rc == 20 {
            // ENOENT, ENOEXEC, EACCES and ENOTDIR correspond to exec failure.
            pid = -127
        }
    }
    let _ = posix_spawn_file_actions_destroy(actions)
    pid
}

fn wait_child(pid: i64, options: i64) -> i64 {
    let status = __mem.stack_alloc(4)
    var r = c_int(waitpid(pid, status, options))
    while r < 0 && last_error() == EINTR { r = c_int(waitpid(pid, status, options)) }
    if r < 0 { return -1 }
    if r == 0 { return -2 }
    let word = __mem.load_i32(status, 0)
    let sig = word & 127
    if sig == 0 { return (word >> 8) & 255 }
    128 + sig
}

pub fn grace_sys_exec_argv(argv: StrVec) -> i64 {
    let pid = spawn_process(argv, Bytes.new(), "", -1, -1, -1)
    if pid == -127 { return 127 }
    if pid < 0 { return -1 }
    wait_child(pid, 0)
}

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
        let w = write_retry(self.stdin_fd, bytes_data(data), n)
        if w < 0 { return -1 }
        w
    }

    /// Writes UTF-8 `data` to the child's stdin pipe. Returns bytes written or `-1` on error.
    pub fn write_stdin_str(self, data: str) -> i64 {
        if self.stdin_fd < 0 { return -1 }
        let n = str.len(data)
        if n == 0 { return 0 }
        let w = write_retry(self.stdin_fd, __mem.ptr_of(data), n)
        if w < 0 { return -1 }
        w
    }

    /// Closes the child's stdin pipe (signals EOF to child).
    pub fn close_stdin(mut self) {
        if self.stdin_fd >= 0 {
            close_fd(self.stdin_fd)
            self.stdin_fd = -1
        }
    }

    /// Reads up to `max` bytes from child stdout onto `buf` (`0` = EOF, `-1` = error).
    pub fn read_stdout(self, mut buf: Bytes, max: i64) -> i64 {
        if self.stdout_fd < 0 { return -1 }
        if max <= 0 { return 0 }
        let old_len = buf.len()
        buf.reserve(max)
        let n = read_retry(self.stdout_fd, bytes_data(buf) + old_len, max)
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
        let n = read_retry(self.stderr_fd, bytes_data(buf) + old_len, max)
        if n > 0 {
            buf.set_len(old_len + n)
            return n
        }
        if n == 0 { return 0 }
        -1
    }

    fn reap(mut self, flags: i64) -> i64 {
        if self.exited { return self.exit_code }
        if self.pid <= 0 { return -1 }
        let code = wait_child(self.pid, flags)
        if code < 0 { return -1 }
        self.exited = true
        self.exit_code = code
        code
    }

    pub fn wait(mut self) -> i64 { self.reap(0) }
    pub fn try_wait(mut self) -> i64 { self.reap(WNOHANG) }

    pub fn kill(self, sig: i64) -> bool {
        self.pid > 0 && !self.exited && c_int(kill(self.pid, sig)) == 0
    }

    pub fn close(mut self) {
        self.close_stdin()
        close_fd(self.stdout_fd)
        close_fd(self.stderr_fd)
        self.stdout_fd = -1
        self.stderr_fd = -1
    }
}

fn failed_child(status: i64) -> Child {
    Child { pid: -1, stdin_fd: -1, stdout_fd: -1, stderr_fd: -1, exited: true, exit_code: status }
}

fn spawn_piped(argv: StrVec, env: Bytes, cwd: str, has_input: bool, nonblock: bool) -> Child {
    let input = __mem.stack_alloc(8)
    let output = __mem.stack_alloc(8)
    let errors = __mem.stack_alloc(8)
    __mem.store_i64(input, 0, -1)
    if has_input && !make_pipe(input, true, nonblock) { return failed_child(-1) }
    let in_r = __mem.load_i32(input, 0)
    let in_w = __mem.load_i32(input, 4)
    if !make_pipe(output, false, nonblock) {
        close_fd(in_r)
        close_fd(in_w)
        return failed_child(-1)
    }
    let out_r = __mem.load_i32(output, 0)
    let out_w = __mem.load_i32(output, 4)
    if !make_pipe(errors, false, nonblock) {
        close_fd(in_r)
        close_fd(in_w)
        close_fd(out_r)
        close_fd(out_w)
        return failed_child(-1)
    }
    let err_r = __mem.load_i32(errors, 0)
    let err_w = __mem.load_i32(errors, 4)
    let pid = spawn_process(argv, env, cwd, in_r, out_w, err_w)
    close_fd(in_r)
    close_fd(out_w)
    close_fd(err_w)
    if pid < 0 {
        close_fd(in_w)
        close_fd(out_r)
        close_fd(err_r)
        if pid == -127 { return failed_child(127) }
        return failed_child(-1)
    }
    Child { pid: pid, stdin_fd: in_w, stdout_fd: out_r, stderr_fd: err_r, exited: false, exit_code: -1 }
}

// struct pollfd has a signed 32-bit fd and two 16-bit event fields. poll
// ignores negative descriptors, so each stream can keep a stable slot.
fn watch_fd(fds: i64, slot: i64, fd: i64, events: i64) {
    let p = fds + slot * 8
    __mem.store_i32(p, 0, fd)
    __mem.store_u16(p, 4, events)
    __mem.store_u16(p, 6, 0)
}

fn ready(fds: i64, slot: i64) -> bool { __mem.load_u16(fds, slot * 8 + 6) != 0 }

fn poll_retry(fds: i64, count: i64, timeout: i64) -> i64 {
    var n = c_int(poll(fds, count, timeout))
    while n < 0 && last_error() == EINTR { n = c_int(poll(fds, count, timeout)) }
    n
}

// Read into a Grace Bytes header owned by the caller. A hangup can still
// carry buffered bytes. Close only when read confirms EOF or a fatal error.
fn drain(fd: i64, buf: i64, final_read: bool) -> i64 {
    let start = rt_core.grace_bytes_len(buf)
    while true {
        let off = rt_core.grace_bytes_len(buf)
        // A continuously writable stream must not starve the other pipes.
        if !final_read && off - start >= 65536 { return fd }
        rt_core.grace_bytes_reserve(buf, 8192)
        let n = read_retry(fd, __mem.load_i64(buf, 0) + off, 8192)
        if n > 0 {
            rt_core.grace_bytes_set_len(buf, off + n)
        } else {
            if n < 0 && last_error() == EAGAIN { return fd }
            close_fd(fd)
            return -1
        }
    }
    -1
}

fn exec_capture_core(
    argv: StrVec, env: Bytes, work_dir: str, has_input: bool, input: Bytes,
    mut out_buf: Bytes, mut err_buf: Bytes,
) -> i64 {
    var child = spawn_piped(argv, env, work_dir, has_input, true)
    if !child.is_valid() { return child.exit_code }
    var pos: i64 = 0
    if input.len() == 0 { child.close_stdin() }
    let fds = __mem.stack_alloc(24)
    var ok = true
    while child.stdin_fd >= 0 || child.stdout_fd >= 0 || child.stderr_fd >= 0 {
        watch_fd(fds, 0, child.stdin_fd, POLLOUT)
        watch_fd(fds, 1, child.stdout_fd, POLLIN)
        watch_fd(fds, 2, child.stderr_fd, POLLIN)
        if poll_retry(fds, 3, -1) < 0 { ok = false; break }
        if child.stdin_fd >= 0 && ready(fds, 0) {
            let n = write_retry(child.stdin_fd, bytes_data(input) + pos, input.len() - pos)
            if n > 0 {
                pos += n
                if pos == input.len() { child.close_stdin() }
            } else if n == 0 || last_error() != EAGAIN {
                child.close_stdin()
            }
        }
        if child.stdout_fd >= 0 && ready(fds, 1) {
            child.stdout_fd = drain(child.stdout_fd, __mem.ptr_of(out_buf), false)
        }
        if child.stderr_fd >= 0 && ready(fds, 2) {
            child.stderr_fd = drain(child.stderr_fd, __mem.ptr_of(err_buf), false)
        }
    }
    child.close()
    let code = child.wait()
    if ok { code } else { -1 }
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

    fn full_args(self) -> StrVec {
        var full_argv = StrVec.with_capacity(self.argv.len() + 1)
        full_argv.push(self.program)
        var i: i64 = 0
        let n = self.argv.len()
        while i < n {
            full_argv.push(self.argv.get(i))
            i += 1
        }
        full_argv
    }

    pub fn output(self) -> ProcessOutput {
        let env = pack_env(self.env_keys, self.env_vals)
        var out = Bytes.new()
        var err = Bytes.new()
        let code = exec_capture_core(
            self.full_args(), env, self.work_dir, self.has_stdin, self.stdin_buf, mut out, mut err,
        )
        ProcessOutput { status: code, stdout: out.to_str(), stderr: err.to_str() }
    }

    pub fn spawn(self) -> Child {
        let env = pack_env(self.env_keys, self.env_vals)
        spawn_piped(self.full_args(), env, self.work_dir, true, false)
    }
}

// Keep the last completed capture alive until the next one replaces it.
// Readers copy under the same lock, so they never borrow a freed buffer.
static mut g_capture_lock: i64 = 0
static mut g_last_stdout: i64 = 0
static mut g_last_stderr: i64 = 0

fn save_capture(out: i64, err: i64) {
    rt_core.grace_mutex_lock(__mem.addr_of(g_capture_lock))
    grace_free(g_last_stdout)
    grace_free(g_last_stderr)
    g_last_stdout = out
    g_last_stderr = err
    rt_core.grace_mutex_unlock(__mem.addr_of(g_capture_lock))
}

fn capture(argv: StrVec, has_input: bool, input: Bytes) -> i64 {
    var out = Bytes.new()
    var err = Bytes.new()
    let code = exec_capture_core(argv, Bytes.new(), "", has_input, input, mut out, mut err)
    save_capture(rt_core.grace_bytes_to_str(__mem.ptr_of(out)), rt_core.grace_bytes_to_str(__mem.ptr_of(err)))
    code
}

pub fn grace_sys_exec_capture_stdin(argv: StrVec, stdin_data: str) -> i64 {
    capture(argv, true, Bytes.from_str(stdin_data))
}

pub fn grace_sys_exec_capture(argv: StrVec) -> i64 {
    capture(argv, false, Bytes.new())
}

pub fn grace_sys_last_stdout() -> str {
    rt_core.grace_mutex_lock(__mem.addr_of(g_capture_lock))
    let text = copy_cstr(g_last_stdout)
    rt_core.grace_mutex_unlock(__mem.addr_of(g_capture_lock))
    text
}

pub fn grace_sys_last_stderr() -> str {
    rt_core.grace_mutex_lock(__mem.addr_of(g_capture_lock))
    let text = copy_cstr(g_last_stderr)
    rt_core.grace_mutex_unlock(__mem.addr_of(g_capture_lock))
    text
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

// Each worker has a private stderr buffer. Poll all active workers, and
// reap only their exact PIDs so Command.spawn handles remain waitable.
pub fn grace_sys_exec_parallel(cmds: StrVec, max_jobs_in: i64) -> i64 {
    let total = cmds.len()
    if total == 0 { save_capture(0, 0); return 0 }
    // Validate every command against proc.allow_bins before spawning any child.
    var ci: i64 = 0
    while ci < total {
        let cargv = parse_parallel_cmd_spec(cmds.get(ci))
        if cargv.len() > 0 && rt_core.grace_cap_proc_check(__mem.ptr_of(cargv.get(0))) == 0 {
            grace_trap(__mem.ptr_of("capability_denied"), __mem.ptr_of("process binary blocked by proc.allow_bins"))
        }
        ci += 1
    }
    var limit = max_jobs_in
    if limit <= 0 { limit = grace_sys_cpu_count() }
    if limit > total { limit = total }
    var pids = Vec.zeroed(limit)
    var readers = Vec.zeroed(limit)
    var buffers = Vec.zeroed(limit)
    var poll_buf = Bytes.zeroed(limit * 8)
    let fds = bytes_data(poll_buf)
    let pair = __mem.stack_alloc(8)
    let env = Bytes.new()
    var failures = Bytes.new()
    var next: i64 = 0
    var active: i64 = 0
    var result: i64 = 0
    while next < total || active > 0 {
        var i: i64 = 0
        while i < limit && next < total {
            if pids[i] != 0 { i += 1; continue }
            let argv = parse_parallel_cmd_spec(cmds.get(next))
            next += 1
            if !make_pipe(pair, false, true) {
                if result == 0 { result = -1 }
                continue
            }
            let reader = __mem.load_i32(pair, 0)
            let writer = __mem.load_i32(pair, 4)
            let pid = spawn_process(argv, env, "", -1, REDIRECT_NULL, writer)
            close_fd(writer)
            if pid < 0 {
                close_fd(reader)
                if result == 0 { result = if pid == -127 { 127 } else { -1 } }
                continue
            }
            pids[i] = pid
            readers[i] = reader
            buffers[i] = rt_core.grace_bytes_new()
            active += 1
            i += 1
        }
        if active == 0 { break }

        var pending = false
        i = 0
        while i < limit {
            let fd = if pids[i] > 0 { readers[i] } else { -1 }
            watch_fd(fds, i, fd, POLLIN)
            if fd >= 0 { pending = true }
            i += 1
        }
        // A child can close stderr long before exit. Avoid blocking another
        // worker's pipe while waiting for that process to finish.
        if pending && poll_retry(fds, limit, 50) < 0 {
            if result == 0 { result = -1 }
            i = 0
            while i < limit {
                if pids[i] > 0 { close_fd(readers[i]); readers[i] = -1 }
                i += 1
            }
            pending = false
        }
        // With no pipes left, avoid waiting on a long-running worker when
        // a different one might exit first and free a slot for the next job.
        let options = if !pending && active == 1 { 0 } else { WNOHANG }
        let previous = active
        i = 0
        while i < limit {
            let pid = pids[i]
            if pid > 0 {
                if readers[i] >= 0 && ready(fds, i) {
                    readers[i] = drain(readers[i], buffers[i], false)
                }
                let code = wait_child(pid, options)
                if code != -2 {
                    if readers[i] >= 0 { close_fd(drain(readers[i], buffers[i], true)) }
                    if code != 0 {
                        if result == 0 { result = code }
                        rt_core.grace_bytes_push_bytes(__mem.ptr_of(failures), buffers[i])
                    }
                    rt_core.grace_bytes_free(buffers[i])
                    pids[i] = 0
                    active -= 1
                }
            }
            i += 1
        }
        if !pending && active == previous { let _ = os_sleep_ns(1_000_000) }
    }
    save_capture(0, rt_core.grace_bytes_to_str(__mem.ptr_of(failures)))
    result
}

pub fn grace_fs_open_lock(path: str, exclusive: bool) -> i64 {
    let fd = open_file_at(AT_FDCWD, path, O_RDWR | O_CREAT)
    if fd < 0 { return -1 }
    let kind = if exclusive { 2 } else { 1 }
    if !sql_lock(fd, 0, 1 << 40, kind) {
        close_fd(fd)
        return -1
    }
    fd
}

pub fn grace_fs_unlock_lock(fd: i64) {
    if fd < 0 { return }
    let _ = sql_lock(fd, 0, 1 << 40, 0)
    close_fd(fd)
}

pub fn grace_sys_kill(pid: i64, sig: i64) -> bool {
    pid > 0 && c_int(kill(pid, sig)) == 0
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
            if cur != base { close_fd(cur) }
            return -1
        }
        let last = i == n - 1
        let flags = if last { final_flags | O_NOFOLLOW }
                    else { O_RDONLY | O_DIRECTORY | O_NOFOLLOW }
        let next = open_file_mode(cur, seg, flags, if last { mode } else { 0 })
        if cur != base { close_fd(cur) }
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
            if dirfd != base { close_fd(dirfd) }
            return -1
        }
        let next = open_file_mode(dirfd, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW, 0)
        if dirfd != base { close_fd(dirfd) }
        if next < 0 { return -1 }
        dirfd = next
        i += 1
    }
    dirfd
}

pub fn grace_fs_dir_open(root: str) -> i64 {
    open_file_mode(AT_FDCWD, root, O_RDONLY | O_DIRECTORY, 0)
}

pub fn grace_fs_dir_close(fd: i64) { close_fd(fd) }

fn dir_empty_str() -> str {
    let ptr = grace_alloc(1)
    __mem.store_u8(ptr, 0, 0)
    __mem.str_from_ptr(ptr)
}

pub fn grace_fs_dir_read_text(fd: i64, rel: str) -> str {
    let f = dir_rel_open(fd, rel, O_RDONLY, 0)
    if f < 0 { return dir_empty_str() }
    let st = __mem.stack_alloc(144)
    var size: i64 = 0
    if c_int(fstat(f, st)) == 0 && file_type(st) == S_IFREG {
        size = __mem.load_i64(st, ST_SIZE)
    }
    var data = Bytes.with_capacity(size)
    while size <= 0 || data.len() < size {
        let off = data.len()
        let chunk = if size > 0 { size - off } else { 8192 }
        data.reserve(chunk)
        let n = read_retry(f, bytes_data(data) + off, chunk)
        if n <= 0 { break }
        data.set_len(off + n)
    }
    close_fd(f)
    data.to_str()
}

pub fn grace_fs_dir_write_text(fd: i64, rel: str, content: str) -> i64 {
    let f = dir_rel_open(fd, rel, O_WRONLY | O_CREAT | O_TRUNC, 0o644)
    if f < 0 { return 0 }
    let n = str.len(content)
    var off: i64 = 0
    var ok = true
    while off < n {
        let w = write_retry(f, __mem.ptr_of(content) + off, n - off)
        if w <= 0 { ok = false; break }
        off += w
    }
    close_fd(f)
    if ok { 1 } else { 0 }
}

pub fn grace_fs_dir_exists(fd: i64, rel: str) -> i64 {
    let f = dir_rel_open(fd, rel, O_RDONLY, 0)
    if f < 0 { return 0 }
    close_fd(f)
    1
}

pub fn grace_fs_dir_remove(fd: i64, rel: str) -> i64 {
    let parts = str.split(rel, "/")
    if parts.len() == 0 { return 0 }
    let parent = dir_rel_parent(fd, rel)
    if parent < 0 { return 0 }
    let name = parts.get(parts.len() - 1)
    if str.len(name) == 0 || str.eq(name, ".") || str.eq(name, "..") {
        if parent != fd { close_fd(parent) }
        return 0
    }
    let r = c_int(unlinkat(parent, __mem.ptr_of(name), 0))
    if parent != fd { close_fd(parent) }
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
            if cur != fd { close_fd(cur) }
            return 0
        }
        let last = i == n - 1
        let next = open_file_mode(cur, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW, 0)
        if next >= 0 {
            if cur != fd { close_fd(cur) }
            if last { close_fd(next); return 1 }
            cur = next
        } else {
            let r = c_int(mkdirat(cur, __mem.ptr_of(seg), 0o755))
            if last {
                if cur != fd { close_fd(cur) }
                return if r == 0 { 1 } else { 0 }
            }
            if r != 0 {
                if cur != fd { close_fd(cur) }
                return 0
            }
            let made = open_file_mode(cur, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW, 0)
            if cur != fd { close_fd(cur) }
            if made < 0 { return 0 }
            cur = made
        }
        i += 1
    }
    if cur != fd { close_fd(cur) }
    1
}

pub fn grace_fs_dir_list(fd: i64, rel: str) -> StrVec {
    var names = StrVec.new()
    var kinds = Vec.new()
    let d = dir_rel_open(fd, rel, O_RDONLY | O_DIRECTORY, 0)
    if d < 0 { return names }
    let stream = directory_stream(d)
    if stream != 0 {
        let _ = read_entries(stream, mut names, mut kinds)
        let _ = closedir(stream)
    } else { close_fd(d) }
    names.sort()
    names
}

pub fn grace_fs_dir_read_bytes(fd: i64, rel: str) -> Bytes {
    let f = dir_rel_open(fd, rel, O_RDONLY, 0)
    if f < 0 { return Bytes.new() }
    let st = __mem.stack_alloc(144)
    var size: i64 = 0
    if c_int(fstat(f, st)) == 0 && file_type(st) == S_IFREG {
        size = __mem.load_i64(st, ST_SIZE)
    }
    var data = Bytes.with_capacity(size)
    while size <= 0 || data.len() < size {
        let off = data.len()
        let chunk = if size > 0 { size - off } else { 8192 }
        data.reserve(chunk)
        let n = read_retry(f, bytes_data(data) + off, chunk)
        if n <= 0 { break }
        data.set_len(off + n)
    }
    close_fd(f)
    data
}

// ===========================================================================
// Extended POSIX Filesystem, Process, Terminal & Sandbox Primitives (Darwin)
// ===========================================================================

const S_IFLNK_DARWIN: i64 = 0xA000
const DT_LNK_DARWIN: i64  = 10
const ST_MTIME_NSEC: i64  = 56
const O_NOCTTY_DARWIN: i64 = 0x20000
const TIOCGWINSZ_DARWIN: i64 = 0x40087468
const POSIX_SPAWN_SETSID: i64 = 0x0400

static mut g_darwin_sigint_flag: i64 = 0

fn darwin_sigint_handler(sig: i64) {
    let _ = sig
    __atomic.store(__mem.addr_of(g_darwin_sigint_flag), 1)
}

pub fn grace_fs_chmod(path: str, mode: i64) -> i64 {
    if fs_chmod(path, mode) { 1 } else { 0 }
}

pub fn grace_fs_write_text_mode(path: str, content: str, mode: i64) -> i64 {
    if str.len(path) == 0 { return 0 }
    let fd = open_file_mode(AT_FDCWD, path, O_WRONLY | O_CREAT | O_TRUNC, mode)
    if fd < 0 { return 0 }
    let n = str.len(content)
    let written = if n > 0 { os_write_all(fd, __mem.ptr_of(content), n) } else { 0 }
    let closed = c_int(close(fd)) == 0
    if !closed || written != n { return 0 }
    let _ = chmod(__mem.ptr_of(path), mode)
    1
}

pub fn grace_fs_write_bytes_mode(path: str, content: Bytes, mode: i64) -> i64 {
    if str.len(path) == 0 { return 0 }
    let fd = open_file_mode(AT_FDCWD, path, O_WRONLY | O_CREAT | O_TRUNC, mode)
    if fd < 0 { return 0 }
    let n = content.len()
    let written = if n > 0 { os_write_all(fd, bytes_data(content), n) } else { 0 }
    let closed = c_int(close(fd)) == 0
    if !closed || written != n { return 0 }
    let _ = chmod(__mem.ptr_of(path), mode)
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
    let st = __mem.stack_alloc(144)
    if c_int(fstatat(AT_FDCWD, __mem.ptr_of(path), st, AT_SYMLINK_NOFOLLOW)) != 0 { return 0 }
    if file_type(st) == S_IFLNK_DARWIN { 1 } else { 0 }
}

pub fn grace_fs_is_executable(path: str) -> i64 {
    if grace_fs_is_file(path) == 0 { return 0 }
    if c_int(access(__mem.ptr_of(path), X_OK)) == 0 { 1 } else { 0 }
}

/// `[device, inode, hard links]` of what `path` leads to
pub fn grace_fs_identity(path: str, mut out: Vec[i64]) -> bool {
    if str.len(path) == 0 || out.len() < 3 { return false }
    let st = __mem.stack_alloc(144)
    if c_int(fstatat(AT_FDCWD, __mem.ptr_of(path), st, 0)) != 0 { return false }
    out[0] = __mem.load_u32(st, ST_DEV) & 0xFFFFFFFF
    out[1] = __mem.load_i64(st, ST_INO)
    out[2] = __mem.load_u16(st, ST_MODE + 2) & 0xFFFF
    true
}

pub fn grace_fs_mtime_ns(path: str) -> i64 {
    if str.len(path) == 0 { return 0 }
    let st = __mem.stack_alloc(144)
    if c_int(fstatat(AT_FDCWD, __mem.ptr_of(path), st, 0)) != 0 { return 0 }
    let sec = __mem.load_i64(st, ST_MTIME)
    let nsec = __mem.load_i64(st, ST_MTIME_NSEC)
    sec * 1000000000 + nsec
}

pub fn grace_fs_read_dir_typed(path: str, mut names: StrVec, mut kinds: Bytes) -> i64 {
    names.clear()
    kinds.clear()
    if str.len(path) == 0 { return 0 }
    var raw_types = Vec[i64].with_capacity(32)
    if !list_entries(path, mut names, mut raw_types) { return 0 }
    let n = names.len()
    kinds.reserve(n)
    let st = __mem.stack_alloc(144)
    var i: i64 = 0
    while i < n {
        let dt = raw_types[i]
        var k: i64 = 0
        if dt == DT_REG { k = 1 }
        else if dt == DT_DIR { k = 2 }
        else if dt == DT_LNK_DARWIN { k = 3 }
        else if dt == DT_UNKNOWN {
            let sub = grace_fs_path_join(path, names.get(i))
            if c_int(fstatat(AT_FDCWD, __mem.ptr_of(sub), st, AT_SYMLINK_NOFOLLOW)) == 0 {
                let ft = file_type(st)
                if ft == S_IFREG { k = 1 }
                else if ft == S_IFDIR { k = 2 }
                else if ft == S_IFLNK_DARWIN { k = 3 }
            }
        }
        kinds.push(k)
        i += 1
    }
    1
}

pub fn grace_sys_self_exe() -> str {
    var sz = Bytes.zeroed(8)
    __mem.store_u32(bytes_data(sz), 0, 4096)
    var buf = Bytes.zeroed(4096)
    if c_int(_NSGetExecutablePath(bytes_data(buf), bytes_data(sz))) != 0 { return dup_str("") }
    let raw = copy_cstr(bytes_data(buf))
    let resolved = grace_fs_abs_path(raw)
    if str.len(resolved) > 0 { resolved } else { raw }
}

pub fn grace_sys_env_entries() -> StrVec {
    var out = StrVec.with_capacity(32)
    lock_spawn()
    var envp = __mem.load_i64(_NSGetEnviron(), 0)
    while envp != 0 && __mem.load_i64(envp, 0) != 0 {
        let entry = copy_cstr(__mem.load_i64(envp, 0))
        let eq = str.find(entry, "=")
        if eq > 0 {
            let k = str.slice(entry, 0, eq)
            if rt_core.grace_cap_env_check(__mem.ptr_of(k)) != 0 {
                out.push(entry)
            }
        }
        envp += 8
    }
    unlock_spawn()
    out
}

pub fn grace_sys_setsid() -> i64 { c_int(setsid()) }

// Reads the current `{ rlim_cur, rlim_max }` pair for `resource` into `rlim`.
fn darwin_get_rlimit(resource: i64, rlim: i64) -> bool {
    __mem.store_i64(rlim, 0, 0)
    __mem.store_i64(rlim, 8, 0)
    c_int(getrlimit(resource, rlim)) == 0
}

// Returns `true` if `value` (positive i64) does not exceed the current hard
// limit of `resource`. macOS/iOS `RLIM_INFINITY` is `0x7FFFFFFFFFFFFFFF`
// (`i64::MAX`), and guarding `hard >= 0` also handles any unsigned limit with
// bit 63 set safely.
fn darwin_rlimit_allows(resource: i64, value: i64) -> bool {
    let rlim = __mem.stack_alloc(RLIMIT_STRUCT_SIZE)
    if !darwin_get_rlimit(resource, rlim) { return false }
    let hard = __mem.load_i64(rlim, 8)
    if hard >= 0 && value > hard { return false }
    true
}

// Lowers both soft and hard limits of `resource` to `value` (positive i64).
// macOS/iOS `RLIM_INFINITY` is `0x7FFFFFFFFFFFFFFF` (`i64::MAX`).
fn darwin_lower_rlimit(resource: i64, value: i64) -> bool {
    let rlim = __mem.stack_alloc(RLIMIT_STRUCT_SIZE)
    if !darwin_get_rlimit(resource, rlim) { return false }
    let hard = __mem.load_i64(rlim, 8)
    if hard >= 0 && value > hard { return false }
    __mem.store_i64(rlim, 0, value)
    __mem.store_i64(rlim, 8, value)
    c_int(setrlimit(resource, rlim)) == 0
}

/// Applies explicit process-level resource quotas on macOS/iOS via libSystem
/// `getrlimit` + `setrlimit`. Every requested limit is pre-checked against the
/// current hard limit before any is lowered; returns `1` only if all requested
/// limits succeeded, and `0` on any unsupported or failing limit (fail-closed).
/// Modern macOS rejects lowering `RLIMIT_DATA` from `RLIM_INFINITY` with
/// `EINVAL`, so `max_rss_bytes` fails closed there rather than being ignored.
pub fn grace_sys_set_resource_limits(
    max_rss_bytes: i64,
    max_cpu_seconds: i64,
    max_open_files: i64,
) -> i64 {
    if max_rss_bytes < 0 || max_cpu_seconds < 0 || max_open_files < 0 { return 0 }
    if max_rss_bytes == 0 && max_cpu_seconds == 0 && max_open_files == 0 { return 1 }
    if max_rss_bytes > 0 && !darwin_rlimit_allows(RLIMIT_DATA, max_rss_bytes) { return 0 }
    if max_cpu_seconds > 0 && !darwin_rlimit_allows(RLIMIT_CPU, max_cpu_seconds) { return 0 }
    if max_open_files > 0 && !darwin_rlimit_allows(RLIMIT_NOFILE, max_open_files) { return 0 }
    if max_rss_bytes > 0 && !darwin_lower_rlimit(RLIMIT_DATA, max_rss_bytes) { return 0 }
    if max_cpu_seconds > 0 && !darwin_lower_rlimit(RLIMIT_CPU, max_cpu_seconds) { return 0 }
    if max_open_files > 0 && !darwin_lower_rlimit(RLIMIT_NOFILE, max_open_files) { return 0 }
    1
}

pub fn grace_sys_ignore_sigpipe() {
    let _ = signal(13, 1) // SIGPIPE = 13, SIG_IGN = 1
}

pub fn grace_sys_kill_group(pid: i64, sig: i64) -> bool {
    if pid <= 0 { return false }
    let r1 = c_int(kill(0 - pid, sig))
    let r2 = c_int(kill(pid, sig))
    r1 == 0 || r2 == 0
}

pub fn grace_sys_suspend_self() {
    let _ = kill(c_int(getpid()), 18) // SIGTSTP = 18 on Darwin
}

pub fn grace_sys_sigint_enable() -> i64 {
    __atomic.store(__mem.addr_of(g_darwin_sigint_flag), 0)
    let fp: extern "C" fn(i64) = darwin_sigint_handler
    let _ = signal(2, fp as i64)
    1
}

pub fn grace_sys_sigint_poll() -> i64 {
    if __atomic.xchg(__mem.addr_of(g_darwin_sigint_flag), 0) != 0 { 1 } else { 0 }
}

pub fn grace_sys_sigint_disable() {
    let _ = signal(2, 0) // SIG_DFL = 0
    __atomic.store(__mem.addr_of(g_darwin_sigint_flag), 0)
}

pub fn grace_sys_exec_replace(argv: StrVec) -> i64 {
    if argv.len() <= 0 { return -EINVAL }
    let program = argv.get(0)
    if rt_core.grace_cap_proc_check(__mem.ptr_of(program)) == 0 {
        grace_trap(__mem.ptr_of("capability_denied"), __mem.ptr_of("process binary blocked by proc.allow_bins"))
    }
    let exe = if str.contains(program, "/") { program } else { grace_sys_find_in_path(program) }
    if str.len(exe) == 0 { return -2 }
    let args = pack_cstr_array(argv)
    let envp = __mem.load_i64(_NSGetEnviron(), 0)
    c_int(execve(__mem.ptr_of(exe), bytes_data(args), envp))
}

fn darwin_make_pipe(mut pair: Bytes) -> bool {
    let p = bytes_data(pair)
    if c_int(pipe(p)) != 0 { return false }
    let r = __mem.load_i32(p, 0)
    let w = __mem.load_i32(p, 4)
    let _ = __fcntl(r, F_SETFD, FD_CLOEXEC)
    let _ = __fcntl(w, F_SETFD, FD_CLOEXEC)
    let _ = __fcntl(w, F_SETNOSIGPIPE, 1)
    true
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
    let program = argv.get(0)
    if rt_core.grace_cap_proc_check(__mem.ptr_of(program)) == 0 {
        grace_trap(__mem.ptr_of("capability_denied"), __mem.ptr_of("process binary blocked by proc.allow_bins"))
    }
    let exe = if str.contains(program, "/") { program } else { grace_sys_find_in_path(program) }
    if str.len(exe) == 0 { return -1 }

    var in_r: i64 = -1; var in_w: i64 = -1
    var out_r: i64 = -1; var out_w: i64 = -1
    var err_r: i64 = -1; var err_w: i64 = -1
    var pbuf = Bytes.zeroed(8)

    if stdin_mode == 2 {
        if !darwin_make_pipe(mut pbuf) { return -1 }
        in_r = __mem.load_i32(bytes_data(pbuf), 0)
        in_w = __mem.load_i32(bytes_data(pbuf), 4)
    }
    if stdout_mode == 2 {
        if !darwin_make_pipe(mut pbuf) { close_fd(in_r); close_fd(in_w); return -1 }
        out_r = __mem.load_i32(bytes_data(pbuf), 0)
        out_w = __mem.load_i32(bytes_data(pbuf), 4)
    }
    if stderr_mode == 2 {
        if !darwin_make_pipe(mut pbuf) { close_fd(in_r); close_fd(in_w); close_fd(out_r); close_fd(out_w); return -1 }
        err_r = __mem.load_i32(bytes_data(pbuf), 0)
        err_w = __mem.load_i32(bytes_data(pbuf), 4)
    }

    let actions = __mem.stack_alloc(8)
    let attr = __mem.stack_alloc(8)
    if c_int(posix_spawn_file_actions_init(actions)) != 0 {
        close_fd(in_r); close_fd(in_w); close_fd(out_r); close_fd(out_w); close_fd(err_r); close_fd(err_w)
        return -1
    }
    var has_attr = false
    if new_session != 0 {
        if c_int(posix_spawnattr_init(attr)) == 0 {
            has_attr = true
            let _ = posix_spawnattr_setflags(attr, POSIX_SPAWN_SETSID)
        }
    }
    var ok = true
    if str.len(cwd) > 0 { ok = c_int(posix_spawn_file_actions_addchdir_np(actions, __mem.ptr_of(cwd))) == 0 }
    if ok && stdin_mode == 2 { ok = c_int(posix_spawn_file_actions_adddup2(actions, in_r, 0)) == 0 }
    if ok && stdin_mode == 1 { ok = c_int(posix_spawn_file_actions_addopen(actions, 0, __mem.ptr_of("/dev/null"), O_RDONLY, 0)) == 0 }
    if ok && stdout_mode == 2 { ok = c_int(posix_spawn_file_actions_adddup2(actions, out_w, 1)) == 0 }
    if ok && stdout_mode == 1 { ok = c_int(posix_spawn_file_actions_addopen(actions, 1, __mem.ptr_of("/dev/null"), O_WRONLY, 0)) == 0 }
    if ok && stderr_mode == 3 { ok = c_int(posix_spawn_file_actions_adddup2(actions, 1, 2)) == 0 }
    if ok && stderr_mode == 2 { ok = c_int(posix_spawn_file_actions_adddup2(actions, err_w, 2)) == 0 }
    if ok && stderr_mode == 1 { ok = c_int(posix_spawn_file_actions_addopen(actions, 2, __mem.ptr_of("/dev/null"), O_WRONLY, 0)) == 0 }

    var pid: i64 = -1
    if ok {
        let args_buf = pack_cstr_array(argv)
        let custom_env_buf = if use_custom_env != 0 { pack_cstr_array(env_entries) } else { Bytes.new() }
        let slot = __mem.stack_alloc(4)
        lock_spawn()
        let envp = if use_custom_env != 0 { bytes_data(custom_env_buf) } else { __mem.load_i64(_NSGetEnviron(), 0) }
        let rc = c_int(posix_spawn(slot, __mem.ptr_of(exe), actions, if has_attr { attr } else { 0 }, bytes_data(args_buf), envp))
        unlock_spawn()
        if rc == 0 { pid = __mem.load_i32(slot, 0) }
    }
    if has_attr { let _ = posix_spawnattr_destroy(attr) }
    let _ = posix_spawn_file_actions_destroy(actions)
    close_fd(in_r)
    close_fd(out_w)
    close_fd(err_w)
    if pid < 0 {
        close_fd(in_w); close_fd(out_r); close_fd(err_r)
        return -1
    }
    out_fds[0] = in_w
    out_fds[1] = out_r
    out_fds[2] = err_r
    pid
}

pub fn grace_sys_fd_write(fd: i64, data: Bytes) -> i64 {
    if fd < 0 { return -1 }
    let n = data.len()
    if n == 0 { return 0 }
    let w = write_retry(fd, bytes_data(data), n)
    if w < 0 { -1 } else { w }
}

pub fn grace_sys_fd_read(fd: i64, max_bytes: i64) -> Bytes {
    if fd < 0 || max_bytes <= 0 { return Bytes.new() }
    var buf = Bytes.with_capacity(max_bytes)
    let n = read_retry(fd, bytes_data(buf), max_bytes)
    if n <= 0 {
        rt_core.grace_bytes_free(__mem.ptr_of(buf))
        return Bytes.new()
    }
    buf.set_len(n)
    buf
}

pub fn grace_sys_fd_poll_read(fd: i64, timeout_ms: i64) -> i64 {
    if fd < 0 { return -1 }
    let pfd = __mem.stack_alloc(8)
    __mem.store_i32(pfd, 0, fd)
    __mem.store_u16(pfd, 4, POLLIN)
    __mem.store_u16(pfd, 6, 0)
    let r = c_int(poll(pfd, 1, timeout_ms))
    if r > 0 { return 1 }
    if r == 0 { return 0 }
    -1
}

pub fn grace_sys_fd_close(fd: i64) { close_fd(fd) }

pub fn grace_sys_wait_pid(pid: i64, nohang: i64) -> i64 {
    if pid <= 0 { return -1 }
    wait_child(pid, if nohang != 0 { WNOHANG } else { 0 })
}

pub fn grace_term_is_tty(fd: i64) -> i64 {
    if fd < 0 || fd > 2147483647 { return 0 }
    if c_int(isatty(fd)) != 0 { 1 } else { 0 }
}

fn term_env_if_allowed(name: str) -> str {
    if rt_core.grace_cap_env_check(__mem.ptr_of(name)) == 0 { return "" }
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
    if c_int(ioctl(target, TIOCGWINSZ_DARWIN, bytes_data(ws))) == 0 {
        let rows = __mem.load_u16(bytes_data(ws), 0)
        let cols = __mem.load_u16(bytes_data(ws), 2)
        if cols > 0 && rows > 0 { return (cols << 32) | rows }
    }
    (80 << 32) | 24
}

pub fn grace_term_open_tty() -> i64 {
    var name_buf = Bytes.zeroed(256)
    var fd: i64 = 0
    while fd <= 2 {
        if c_int(isatty(fd)) != 0 && c_int(ttyname_r(fd, bytes_data(name_buf), 256)) == 0 {
            let p = copy_cstr(bytes_data(name_buf))
            let opened = open_file_mode(AT_FDCWD, p, O_RDWR | O_NOCTTY_DARWIN, 0)
            if opened >= 0 { return opened }
        }
        fd += 1
    }
    open_file_mode(AT_FDCWD, "/dev/tty", O_RDWR, 0)
}

pub fn grace_term_enter_raw(fd: i64, mut saved: Bytes) -> i64 {
    if fd < 0 { return 0 }
    saved.clear()
    saved.reserve(80)
    var zi: i64 = 0
    while zi < 80 { saved.push(0); zi += 1 }
    if c_int(tcgetattr(fd, bytes_data(saved))) != 0 { return 0 }
    var raw = saved.slice_copy(0, 80)
    let p = bytes_data(raw)
    // Darwin struct termios: c_iflag u64 @0, c_lflag u64 @24, c_cc @32 (VMIN=16 -> 48, VTIME=17 -> 49)
    let iflag = __mem.load_i64(p, 0) & (0x332 ^ -1)
    __mem.store_i64(p, 0, iflag)
    let lflag = __mem.load_i64(p, 24) & (0x588 ^ -1)
    __mem.store_i64(p, 24, lflag)
    raw[48] = 1
    raw[49] = 0
    if c_int(tcsetattr(fd, 1, p)) == 0 { 1 } else { 0 } // TCSADRAIN = 1
}

pub fn grace_term_restore(fd: i64, saved: Bytes) -> i64 {
    if fd < 0 || saved.len() < 72 { return 0 }
    if c_int(tcsetattr(fd, 1, bytes_data(saved))) == 0 { 1 } else { 0 }
}

pub fn grace_term_capture_start(mut fds: Vec[i64]) -> i64 {
    fds.clear()
    var pbuf = Bytes.zeroed(8)
    if !darwin_make_pipe(mut pbuf) { return 0 }
    let r = __mem.load_i32(bytes_data(pbuf), 0)
    let w = __mem.load_i32(bytes_data(pbuf), 4)
    let saved1 = c_int(dup(1))
    let saved2 = c_int(dup(2))
    if saved1 < 0 || saved2 < 0 {
        close_fd(r); close_fd(w); close_fd(saved1); close_fd(saved2)
        return 0
    }
    let _ = __fcntl(saved1, F_SETFD, FD_CLOEXEC)
    let _ = __fcntl(saved2, F_SETFD, FD_CLOEXEC)
    let _ = dup2(w, 1)
    let _ = dup2(w, 2)
    close_fd(w)
    fds.push(r); fds.push(saved1); fds.push(saved2)
    1
}

pub fn grace_term_capture_stop(read_fd: i64, saved_out: i64, saved_err: i64) {
    if saved_out >= 0 { let _ = dup2(saved_out, 1); close_fd(saved_out) }
    if saved_err >= 0 { let _ = dup2(saved_err, 2); close_fd(saved_err) }
    close_fd(read_fd)
}

pub fn grace_sandbox_landlock_abi() -> i64 { 0 }
pub fn grace_sandbox_landlock_apply(write_roots: StrVec, allow_net: i64) -> str {
    let _ = write_roots; let _ = allow_net
    dup_str("Landlock is Linux-only")
}
