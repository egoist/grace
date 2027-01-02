//! Win64 filesystem, process, standard input and clock runtime.
//! Strings cross the Win32 boundary as UTF-16. File contents and redirected
//! standard streams stay byte-for-byte intact, including CRLF and binary data.

use std.str
use std.rt_arch.{ARCH_ARM64}
use std.rt_alloc.*
use std.rt_common.*
use std.rt_os.*
use std.rt_calendar.*
use std.rt_core
// Explicit Win32 ABI helpers in addition to the `std.rt_os` platform alias so
// this file also type-checks when linted on a non-Windows host.
use std.rt_windows.{win_u32, win_wcslen, win_utf8_to_utf16, win_utf16_to_utf8, os_console_utf8}

extern "C" {
    fn CreateFileW(path: i64, access: i64, sharing: i64, security: i64, creation: i64, flags: i64, template: i64) -> i64
    fn ReadFile(h: i64, data: i64, size: i64, count: i64, overlapped: i64) -> i64
    fn WriteFile(h: i64, data: i64, size: i64, count: i64, overlapped: i64) -> i64
    fn LockFileEx(h: i64, flags: i64, reserved: i64, low: i64, high: i64, overlapped: i64) -> i64
    fn UnlockFileEx(h: i64, reserved: i64, low: i64, high: i64, overlapped: i64) -> i64
    fn FlushFileBuffers(h: i64) -> i64
    fn SetFileInformationByHandle(h: i64, info_class: i64, info: i64, size: i64) -> i64
    fn GetFileType(h: i64) -> i64
    fn GetFileSizeEx(h: i64, size: i64) -> i64
    fn CloseHandle(h: i64) -> i64
    fn GetFileAttributesW(path: i64) -> i64
    fn GetFileAttributesExW(path: i64, level: i64, info: i64) -> i64
    fn GetFileInformationByHandle(h: i64, info: i64) -> i64
    fn GetFullPathNameW(path: i64, size: i64, buf: i64, part: i64) -> i64
    fn GetFinalPathNameByHandleW(h: i64, buf: i64, size: i64, flags: i64) -> i64
    fn DeleteFileW(path: i64) -> i64
    fn RemoveDirectoryW(path: i64) -> i64
    fn CreateDirectoryW(path: i64, security: i64) -> i64
    fn CopyFileW(src: i64, dst: i64, exclusive: i64) -> i64
    fn MoveFileExW(src: i64, dst: i64, flags: i64) -> i64
    fn CreateHardLinkW(dst: i64, src: i64, security: i64) -> i64
    fn FindFirstFileW(pattern: i64, entry: i64) -> i64
    fn FindNextFileW(h: i64, entry: i64) -> i64
    fn FindClose(h: i64) -> i64
    fn GetLastError() -> i64
    fn GetEnvironmentVariableW(name: i64, buf: i64, size: i64) -> i64
    fn SetEnvironmentVariableW(name: i64, value: i64) -> i64
    fn GetEnvironmentStringsW() -> i64
    fn FreeEnvironmentStringsW(block: i64) -> i64
    fn GetModuleFileNameW(module: i64, buf: i64, size: i64) -> i64
    fn GetCurrentProcessId() -> i64
    fn GetActiveProcessorCount(group: i64) -> i64
    fn GetCurrentDirectoryW(size: i64, buf: i64) -> i64
    fn SetCurrentDirectoryW(dir: i64) -> i64
    fn GetTempPathW(size: i64, buf: i64) -> i64
    fn GetStdHandle(id: i64) -> i64
    fn GetConsoleMode(h: i64, mode: i64) -> i64
    fn SetConsoleMode(h: i64, mode: i64) -> i64
    fn GetConsoleOutputCP() -> i64
    fn SetConsoleOutputCP(cp: i64) -> i64
    fn SetStdHandle(id: i64, h: i64) -> i64
    fn ReadConsoleInputW(h: i64, records: i64, size: i64, count: i64) -> i64
    fn GetNumberOfConsoleInputEvents(h: i64, count: i64) -> i64
    fn SetConsoleCtrlHandler(handler: i64, add: i64) -> i64
    fn GetConsoleScreenBufferInfo(h: i64, info: i64) -> i64
    fn ReadConsoleW(h: i64, data: i64, size: i64, count: i64, control: i64) -> i64
    fn CreatePipe(reader: i64, writer: i64, security: i64, size: i64) -> i64
    fn PeekNamedPipe(h: i64, buf: i64, size: i64, read: i64, avail: i64, left: i64) -> i64
    fn DuplicateHandle(src_process: i64, src: i64, dst_process: i64, dst: i64, access: i64, inherit: i64, options: i64) -> i64
    fn InitializeProcThreadAttributeList(list: i64, count: i64, flags: i64, size: i64) -> i64
    fn UpdateProcThreadAttribute(list: i64, flags: i64, key: i64, value: i64, size: i64, previous: i64, returned: i64) -> i64
    fn DeleteProcThreadAttributeList(list: i64)
    fn CreateProcessW(app: i64, cmd: i64, process_sa: i64, thread_sa: i64, inherit: i64, flags: i64, env: i64, cwd: i64, startup: i64, info: i64) -> i64
    fn OpenProcess(access: i64, inherit: i64, pid: i64) -> i64
    fn TerminateProcess(h: i64, code: i64) -> i64
    fn ResumeThread(h: i64) -> i64
    fn CreateJobObjectW(security: i64, name: i64) -> i64
    fn AssignProcessToJobObject(job: i64, process: i64) -> i64
    fn TerminateJobObject(job: i64, code: i64) -> i64
    fn WaitForSingleObject(h: i64, millis: i64) -> i64
    fn WaitForMultipleObjects(count: i64, handles: i64, all: i64, millis: i64) -> i64
    fn GetExitCodeProcess(h: i64, code: i64) -> i64
    fn GetSystemTimeAsFileTime(time: i64)
}

const GENERIC_READ: i64 = 0x80000000
const GENERIC_WRITE: i64 = 0x40000000
const FILE_APPEND_DATA: i64 = 4
const FILE_EXECUTE: i64 = 0x20
const SHARE_ALL: i64 = 7 // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
const SHARE_READ_WRITE: i64 = 3
const CREATE_NEW: i64 = 1
const CREATE_ALWAYS: i64 = 2
const OPEN_EXISTING: i64 = 3
const OPEN_ALWAYS: i64 = 4
const FILE_ATTRIBUTE_NORMAL: i64 = 128
const FILE_ATTRIBUTE_DIRECTORY: i64 = 16
const FILE_ATTRIBUTE_REPARSE_POINT: i64 = 1024
const REPARSE_TAG_NAME_SURROGATE: i64 = 0x20000000
const FILE_FLAG_BACKUP_SEMANTICS: i64 = 0x02000000
const FILE_FLAG_OPEN_REPARSE_POINT: i64 = 0x00200000
const FILE_TYPE_DISK: i64 = 1
const FILE_END_OF_FILE_INFO: i64 = 6
const LOCKFILE_FAIL_IMMEDIATELY: i64 = 1
const LOCKFILE_EXCLUSIVE_LOCK: i64 = 2
const INVALID_ATTRIBUTES: i64 = 0xFFFFFFFF
const MOVEFILE_REPLACE_EXISTING: i64 = 1
const ERROR_INVALID_FUNCTION: i64 = 1
const ERROR_FILE_NOT_FOUND: i64 = 2
const ERROR_PATH_NOT_FOUND: i64 = 3
const ERROR_ACCESS_DENIED: i64 = 5
const ERROR_INVALID_HANDLE: i64 = 6
const ERROR_NO_MORE_FILES: i64 = 18
const ERROR_NOT_SUPPORTED: i64 = 50
const ERROR_ALREADY_EXISTS: i64 = 183
const ERROR_OPERATION_ABORTED: i64 = 995
const ERROR_CANT_RESOLVE_FILENAME: i64 = 1921 // too many links, or links in a circle
const ERROR_ENVVAR_NOT_FOUND: i64 = 203
const FILETIME_UNIX_EPOCH: i64 = 116444736000000000
const IO_CHUNK: i64 = 65536

@inline
fn bytes_data(b: Bytes) -> i64 {
    __mem.load_i64(__mem.ptr_of(b))
}

@inline
fn success(raw: i64) -> i64 {
    if win_u32(raw) != 0 { 1 } else { 0 }
}

fn close_handle(h: i64) {
    if h != 0 && h != -1 { let _ = CloseHandle(h) }
}

fn dup_str(s: str) -> str {
    str.slice(s, 0, str.len(s))
}

fn utf8(wide: i64) -> str {
    let result = win_utf16_to_utf8(wide)
    if result == 0 { return dup_str("") }
    __mem.str_from_ptr(result)
}

// Windows accepts both separators outside the extended path namespace.
// Preserve drive roots and UNC server/share roots when traversing parents.
@inline
fn sep(c: i64) -> bool {
    c == 47 || c == 92
}

fn root_len(path: str) -> i64 {
    let n = str.len(path)
    if n == 0 { return 0 }
    if n >= 2 && str.byte_at(path, 1) == 58 {
        if n > 2 && sep(str.byte_at(path, 2)) { return 3 }
        return 2
    }
    if !sep(str.byte_at(path, 0)) { return 0 }
    if n == 1 || !sep(str.byte_at(path, 1)) { return 1 }
    var i = 2
    if n >= 4 && (str.byte_at(path, 2) == 63 || str.byte_at(path, 2) == 46) && sep(str.byte_at(path, 3)) {
        if n >= 8 && str.eq(str.to_lower(str.slice(path, 4, 7)), "unc") && sep(str.byte_at(path, 7)) {
            i = 8
        } else {
            i = 4
            while i < n && !sep(str.byte_at(path, i)) { i += 1 }
            if i < n { i += 1 }
            return i
        }
    }
    var parts = 0
    while parts < 2 && i < n {
        while i < n && !sep(str.byte_at(path, i)) { i += 1 }
        if i < n { i += 1 }
        parts += 1
    }
    i
}

fn trimmed_end(path: str, root: i64) -> i64 {
    var end = str.len(path)
    while end > root && sep(str.byte_at(path, end - 1)) { end -= 1 }
    end
}

fn component_start(path: str, root: i64, end: i64) -> i64 {
    var i = end
    while i > root && !sep(str.byte_at(path, i - 1)) { i -= 1 }
    i
}

pub fn grace_fs_path_parent(path: str) -> str {
    let root = root_len(path)
    var i = component_start(path, root, trimmed_end(path, root))
    while i > root && sep(str.byte_at(path, i - 1)) { i -= 1 }
    str.slice(path, 0, i)
}

fn path_part(path: str, ext: bool) -> str {
    let root = root_len(path)
    let end = trimmed_end(path, root)
    let start = component_start(path, root, end)
    var i = end
    while i > start + 1 {
        i -= 1
        if str.byte_at(path, i) == 46 {
            if ext { return str.slice(path, i + 1, end) }
            return str.slice(path, start, i)
        }
    }
    if ext { return dup_str("") }
    str.slice(path, start, end)
}

pub fn grace_fs_path_stem(path: str) -> str {
    path_part(path, false)
}

pub fn grace_fs_path_ext(path: str) -> str {
    path_part(path, true)
}

pub fn grace_fs_path_join(a: str, b: str) -> str {
    let n = str.len(a)
    if n == 0 || root_len(b) > 0 { return dup_str(b) }
    if str.len(b) == 0 { return dup_str(a) }
    if sep(str.byte_at(a, n - 1)) || (n == 2 && str.byte_at(a, 1) == 58) {
        return str.concat(a, b)
    }
    let delim = if str.contains(a, "\\") { "\\" } else { "/" }
    let tail = str.concat(delim, b)
    str.concat(a, tail)
}

// Return an owned, absolute UTF-16 path. The size probe includes the NUL,
// whereas the successful copy returns the length without it.
fn full_path(wide: i64) -> i64 {
    let cap = win_u32(GetFullPathNameW(wide, 0, 0, 0))
    if cap == 0 || cap > 32768 { return 0 }
    let buf = grace_alloc(2 * cap)
    let n = win_u32(GetFullPathNameW(wide, cap, buf, 0))
    if n > 0 && n < cap { return buf }
    grace_free(buf)
    0
}

// A handle to what `path` leads to, or the negated Windows error
fn open_target(path: str) -> i64 {
    let p = wide_path(path)
    if p == 0 { return 0 - ERROR_PATH_NOT_FOUND }
    let h = CreateFileW(p, 0, SHARE_ALL, 0, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, 0)
    let err = if h == -1 { win_u32(GetLastError()) } else { 0 }
    grace_free(p)
    if h == -1 { 0 - err } else { h }
}

// Where the open file or directory `h` really is, or "" if it has no such name. Closes `h`. Junctions,
// symbolic links, 8.3 names, `\\?\` prefixes and stream suffixes all lead to the same answer.
fn final_path(h: i64) -> str {
    let buf = grace_alloc(65538)
    let n = win_u32(GetFinalPathNameByHandleW(h, buf, 32768, 0))
    close_handle(h)
    if n == 0 || n >= 32768 { grace_free(buf); return dup_str("") }
    let found = utf8(buf)
    grace_free(buf)
    if str.starts_with(found, "\\\\?\\UNC\\") { return str.concat("\\\\", str.slice(found, 8, str.len(found))) }
    if str.starts_with(found, "\\\\?\\") { return str.slice(found, 4, str.len(found)) }
    found
}

// Whether the last component of `path` is a symbolic link or junction, also when it leads nowhere.
// Other reparse points, such as app execution aliases and cloud files, do not name another path.
fn is_link(path: str) -> bool {
    // `link:stream` goes through the link too
    let root = root_len(path)
    var end = component_start(path, root, str.len(path))
    while end < str.len(path) && str.byte_at(path, end) != 58 { end += 1 }
    if end <= root { return false }
    let p = wide_path(str.slice(path, 0, end))
    if p == 0 { return false }
    let attrs = win_u32(GetFileAttributesW(p))
    var link = false
    if attrs != INVALID_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        let data = Bytes.zeroed(592) // WIN32_FIND_DATAW
        let search = FindFirstFileW(p, bytes_data(data))
        if search == -1 {
            link = true
        } else {
            link = (__mem.load_u32(bytes_data(data), 36) & REPARSE_TAG_NAME_SURROGATE) != 0
            let _ = FindClose(search)
        }
    }
    grace_free(p)
    link
}

// As on other systems, links are resolved for as much of the path as exists.
// Returns "" when Windows gives up on the links (`ERROR_CANT_RESOLVE_FILENAME`) or when
// a link cannot be opened: a path that still names an unexpanded link is not where it leads,
// and a write through a dangling link may create its target outside a root.
pub fn grace_fs_abs_path(path: str) -> str {
    let full = lexical_abs(path)
    let root = root_len(full)
    var end = str.len(full)
    while end > 0 {
        let sub = str.slice(full, 0, end)
        let h = open_target(sub)
        if h == 0 - ERROR_CANT_RESOLVE_FILENAME { return dup_str("") }
        let found = if h > 0 { final_path(h) } else { dup_str("") }
        if str.len(found) > 0 { return if end >= str.len(full) { found } else { grace_fs_path_join(found, str.slice(full, end + 1, str.len(full))) } }
        if end <= root { break }
        if is_link(sub) { return dup_str("") }
        end -= 1
        while end > root && !sep(str.byte_at(full, end)) { end -= 1 }
    }
    full
}

/// `[volume, file index, hard links]` of what `path` leads to
pub fn grace_fs_identity(path: str, mut out: Vec[i64]) -> bool {
    let p = wide_path(path)
    if p == 0 || out.len() < 3 { return false }
    let h = CreateFileW(p, 0, SHARE_ALL, 0, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, 0)
    grace_free(p)
    if h == -1 { return false }
    let info = __mem.stack_alloc(56) // BY_HANDLE_FILE_INFORMATION
    let ok = win_u32(GetFileInformationByHandle(h, info)) != 0
    close_handle(h)
    if !ok { return false }
    out[0] = __mem.load_u32(info, 28) & 0xFFFFFFFF
    out[1] = ((__mem.load_u32(info, 44) & 0xFFFFFFFF) << 32) | (__mem.load_u32(info, 48) & 0xFFFFFFFF)
    out[2] = __mem.load_u32(info, 40) & 0xFFFFFFFF
    true
}

// An absolute path without `.` and `..`, as written
fn lexical_abs(path: str) -> str {
    if str.len(path) == 0 { return grace_sys_cwd() }
    let raw = win_utf8_to_utf16(__mem.ptr_of(path))
    if raw == 0 { return dup_str("") }
    let buf = full_path(raw)
    grace_free(raw)
    if buf == 0 { return dup_str("") }
    let result = utf8(buf)
    grace_free(buf)
    result
}

// Extended-length paths must be absolute and use backslashes. Normalize
// relative components before adding the prefix, including on UNC shares.
fn wide_path(path: str) -> i64 {
    if str.len(path) == 0 { return 0 }
    let raw = win_utf8_to_utf16(__mem.ptr_of(path))
    if raw == 0 || str.starts_with(path, "\\\\?\\") || str.starts_with(path, "\\\\.\\") { return raw }
    // MAX_PATH also applies to the resolved length of a relative name.
    // CreateDirectoryW reserves 12 code units for an 8.3 child name.
    if win_wcslen(raw) < 248 && (root_len(path) >= 3 || win_u32(GetFullPathNameW(raw, 0, 0, 0)) <= 248) {
        return raw
    }
    let abs = full_path(raw)
    grace_free(raw)
    if abs == 0 { return 0 }
    let unc = __mem.load_u16(abs, 0) == 92 && __mem.load_u16(abs, 2) == 92
    let prefix = if unc { "\\\\?\\UNC\\" } else { "\\\\?\\" }
    let skip = if unc { 2 } else { 0 }
    let len = win_wcslen(abs) + 1 - skip
    let buf = grace_alloc(2 * (str.len(prefix) + len))
    var i = 0
    while i < str.len(prefix) {
        __mem.store_u16(buf, i * 2, str.byte_at(prefix, i))
        i += 1
    }
    __mem.memcpy(buf + 2 * i, abs + 2 * skip, 2 * len)
    grace_free(abs)
    buf
}

fn glob_match_rec(pat: str, pi_in: i64, plen: i64, txt: str, ti_in: i64, tlen: i64) -> bool {
    var pi = pi_in
    var ti = ti_in
    while pi < plen {
        let pc = str.byte_at(pat, pi)
        // `**` matches across `/` boundaries (zero or more segments)
        if pc == 42 && pi + 1 < plen && str.byte_at(pat, pi + 1) == 42 {
            while pi < plen && str.byte_at(pat, pi) == 42 {
                pi += 1
            }
            if pi < plen && str.byte_at(pat, pi) == 47 {
                pi += 1
            }
            if pi >= plen { return true }
            var q = ti
            while true {
                if glob_match_rec(pat, pi, plen, txt, q, tlen) { return true }
                if q >= tlen { break }
                q += 1
            }
            return false
        }
        // `*` matches zero or more non-`/` characters
        if pc == 42 {
            pi += 1
            var q = ti
            while true {
                if glob_match_rec(pat, pi, plen, txt, q, tlen) { return true }
                if q >= tlen || str.byte_at(txt, q) == 47 { break }
                q += 1
            }
            return false
        }
        // `?` matches any single non-`/` character
        if pc == 63 {
            if ti >= tlen || str.byte_at(txt, ti) == 47 { return false }
            pi += 1
            ti += 1
            continue
        }
        // `[...]` character class with optional `!`/`^` negation and `a-z` ranges
        if pc == 91 {
            if ti >= tlen { return false }
            let tc = str.byte_at(txt, ti)
            pi += 1
            var neg = false
            if pi < plen && (str.byte_at(pat, pi) == 33 || str.byte_at(pat, pi) == 94) {
                neg = true
                pi += 1
            }
            var matched = false
            while pi < plen && str.byte_at(pat, pi) != 93 {
                let lo = str.byte_at(pat, pi)
                if pi + 2 < plen && str.byte_at(pat, pi + 1) == 45 && str.byte_at(pat, pi + 2) != 93 {
                    let hi = str.byte_at(pat, pi + 2)
                    if tc >= lo && tc <= hi { matched = true }
                    pi += 3
                } else {
                    if tc == lo { matched = true }
                    pi += 1
                }
            }
            if pi < plen && str.byte_at(pat, pi) == 93 {
                pi += 1
            }
            if neg { matched = !matched }
            if !matched { return false }
            ti += 1
            continue
        }
        // Literal byte match
        if ti >= tlen || pc != str.byte_at(txt, ti) { return false }
        pi += 1
        ti += 1
    }
    ti == tlen
}

pub fn grace_fs_glob_match(pattern: str, text: str) -> i64 {
    let pat = str.replace_all(pattern, "\\", "/")
    let txt = str.replace_all(text, "\\", "/")
    if glob_match_rec(pat, 0, str.len(pat), txt, 0, str.len(txt)) { return 1 }
    0
}

// File I/O. os_write_all accepts native HANDLEs in addition to stdio IDs.
fn open_file(path: str, access: i64, creation: i64) -> i64 {
    let p = wide_path(path)
    if p == 0 { return -1 }
    let file = CreateFileW(p, access, SHARE_ALL, 0, creation, FILE_ATTRIBUTE_NORMAL, 0)
    grace_free(p)
    file
}

/// Use synchronous handles and exclude deletes while the database is open.
/// OPEN_ALWAYS preserves the existing image and CREATE_NEW claims a journal.
pub fn sql_open(path: str, mode: i64) -> i64 {
    if mode < 0 || mode > 3 { return -1 }
    let access = if mode == 0 { GENERIC_READ } else { GENERIC_READ | GENERIC_WRITE }
    let creation = if mode == 1 { OPEN_ALWAYS } else if mode == 2 { CREATE_NEW } else { OPEN_EXISTING }
    let p = wide_path(path)
    if p == 0 { return -1 }
    let fd = CreateFileW(p, access, SHARE_READ_WRITE, 0, creation, FILE_ATTRIBUTE_NORMAL, 0)
    grace_free(p)
    if fd == -1 { return -1 }
    if win_u32(GetFileType(fd)) != FILE_TYPE_DISK {
        close_handle(fd)
        return -1
    }
    fd
}

pub fn sql_close(fd: i64) { close_handle(fd) }

// OVERLAPPED on Win64 holds two pointer-sized status fields followed by
// Offset, OffsetHigh and hEvent. All fields except the position start at zero.
@inline
fn sql_position(ov: i64, off: i64) {
    __mem.store_i64(ov, 0, 0)
    __mem.store_i64(ov, 8, 0)
    __mem.store_i64(ov, 16, off)
    __mem.store_i64(ov, 24, 0)
}

/// Windows unlocks must match an existing range exactly. The caller drops
/// its shared range under the pending lock before acquiring it exclusively.
pub fn sql_lock(fd: i64, offset: i64, n: i64, kind: i64) -> bool {
    if fd < 0 || offset < 0 || n <= 0 || offset > RT_I64_MAX - n { return false }
    if kind < 0 || kind > 2 { return false }
    let ov = __mem.stack_alloc(32)
    sql_position(ov, offset)
    let low = n & 0xFFFFFFFF
    let high = n >> 32
    if kind == 0 { return win_u32(UnlockFileEx(fd, 0, low, high, ov)) != 0 }
    var flags = LOCKFILE_FAIL_IMMEDIATELY
    if kind == 2 { flags = flags | LOCKFILE_EXCLUSIVE_LOCK }
    win_u32(LockFileEx(fd, flags, 0, low, high, ov)) != 0
}

pub fn sql_size(fd: i64) -> i64 {
    if fd < 0 { return -1 }
    var size: i64 = 0
    if win_u32(GetFileSizeEx(fd, __mem.addr_of(size))) == 0 { return -1 }
    size
}

pub fn sql_file_stamp(fd: i64, mut out: Vec[i64]) -> bool {
    if fd < 0 || out.len() < 4 { return false }
    let p = __mem.stack_alloc(56)
    if win_u32(GetFileInformationByHandle(fd, p)) == 0 { return false }
    let hi_idx = __mem.load_u32(p, 44) & 0xFFFFFFFF
    let lo_idx = __mem.load_u32(p, 48) & 0xFFFFFFFF
    let hi_sz = __mem.load_u32(p, 32) & 0xFFFFFFFF
    let lo_sz = __mem.load_u32(p, 36) & 0xFFFFFFFF
    out[0] = (hi_idx << 32) | lo_idx
    out[1] = (hi_sz << 32) | lo_sz
    out[2] = __mem.load_i64(p, 20)
    out[3] = __mem.load_u32(p, 28) & 0xFFFFFFFF
    true
}

// Supplying OVERLAPPED on a synchronous handle positions each operation
// independently, without a seek between transfers or an asynchronous buffer.
fn sql_transfer(fd: i64, off: i64, data: i64, n: i64, writing: bool) -> bool {
    let ov = __mem.stack_alloc(32)
    var done = 0
    var count: i64 = 0
    while done < n {
        var chunk = n - done
        if chunk > 0x7FFFF000 { chunk = 0x7FFFF000 }
        sql_position(ov, off + done)
        let r = if writing { WriteFile(fd, data + done, chunk, __mem.addr_of(count), ov) }
            else { ReadFile(fd, data + done, chunk, __mem.addr_of(count), ov) }
        let size = win_u32(count)
        if win_u32(r) == 0 || size == 0 || size > chunk { return false }
        done += size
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

pub fn sql_sync(fd: i64) -> bool {
    fd >= 0 && win_u32(FlushFileBuffers(fd)) != 0
}

pub fn sql_truncate(fd: i64, n: i64) -> bool {
    if fd < 0 || n < 0 { return false }
    let info = __mem.stack_alloc(8)
    __mem.store_i64(info, 0, n)
    win_u32(SetFileInformationByHandle(fd, FILE_END_OF_FILE_INFO, info, 8)) != 0
}

pub fn sql_data_sync(fd: i64) -> bool { sql_sync(fd) }

/// Windows requires the file flush at commit. Also flush the directory on
/// filesystems that permit it. Verify the parent exists even where directory
/// handles cannot be opened for writing or do not support FlushFileBuffers.
pub fn sql_sync_parent(path: str) -> bool {
    if str.is_empty(path) { return false }
    let parent = grace_fs_path_parent(path)
    let dir = if str.is_empty(parent) { "." } else { parent }
    let p = wide_path(dir)
    if p == 0 { return false }
    let attr = win_u32(GetFileAttributesW(p))
    if attr == INVALID_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        grace_free(p)
        return false
    }
    let h = CreateFileW(p, GENERIC_WRITE, SHARE_ALL, 0, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, 0)
    let open_err = win_u32(GetLastError())
    grace_free(p)
    if h == -1 { return open_err == ERROR_ACCESS_DENIED || open_err == ERROR_NOT_SUPPORTED }
    let synced = win_u32(FlushFileBuffers(h)) != 0
    let err = win_u32(GetLastError())
    let closed = win_u32(CloseHandle(h)) != 0
    closed && (synced || err == ERROR_INVALID_FUNCTION || err == ERROR_INVALID_HANDLE ||
        err == ERROR_NOT_SUPPORTED || err == ERROR_ACCESS_DENIED)
}

fn read_handle(file: i64, data: i64, size: i64) -> i64 {
    var count: i64 = 0
    if win_u32(ReadFile(file, data, size, __mem.addr_of(count), 0)) == 0 { return 0 }
    win_u32(count)
}

// Regular files get one allocation. An unknown size (e.g. a child pipe)
// uses a streaming read until EOF. Reacquire the pointer after each reserve.
fn read_all(file: i64, size: i64) -> Bytes {
    var result = Bytes.with_capacity(size)
    var pos = 0
    while size <= 0 || pos < size {
        var chunk = IO_CHUNK
        if size > 0 {
            chunk = size - pos
            if chunk > 0x7FFFF000 { chunk = 0x7FFFF000 }
        } else {
            result.reserve(chunk)
        }
        let n = read_handle(file, bytes_data(result) + pos, chunk)
        if n == 0 { break }
        pos += n
        result.set_len(pos)
    }
    result
}

// Windows relies on file ACLs for access to private keys.
pub fn fs_read_regular_text(path: str, limit: i64, private_file: bool) -> str {
    let file = open_file(path, GENERIC_READ, OPEN_EXISTING)
    if file == -1 { return "" }
    defer { close_handle(file) }
    if win_u32(GetFileType(file)) != FILE_TYPE_DISK { return "" }
    var size: i64 = 0
    if win_u32(GetFileSizeEx(file, __mem.addr_of(size))) == 0 || size <= 0 || size > limit { return "" }
    let data = read_all(file, size)
    if data.len() != size { return "" }
    data.to_str()
}

pub fn grace_fs_read_bytes(path: str) -> Bytes {
    let file = open_file(path, GENERIC_READ, OPEN_EXISTING)
    if file == -1 { return Bytes.new() }
    var size: i64 = 0
    let _ = GetFileSizeEx(file, __mem.addr_of(size))
    let result = read_all(file, size)
    close_handle(file)
    result
}

pub fn grace_fs_read_head(path: str, max_bytes: i64) -> Bytes {
    if max_bytes <= 0 { return Bytes.new() }
    let file = open_file(path, GENERIC_READ, OPEN_EXISTING)
    if file == -1 { return Bytes.new() }
    var size: i64 = 0
    if win_u32(GetFileType(file)) == FILE_TYPE_DISK && win_u32(GetFileSizeEx(file, __mem.addr_of(size))) != 0 && size > 0 {
        let want = if size < max_bytes { size } else { max_bytes }
        let out = read_all(file, want)
        close_handle(file)
        return out
    }
    let init_cap = if max_bytes < 65536 { max_bytes } else { 65536 }
    var out = Bytes.with_capacity(init_cap)
    while out.len() < max_bytes {
        let off = out.len()
        let rem = max_bytes - off
        let chunk = if rem < 65536 { rem } else { 65536 }
        out.reserve(chunk)
        let n = read_handle(file, bytes_data(out) + off, chunk)
        if n <= 0 { break }
        out.set_len(off + n)
    }
    close_handle(file)
    out
}

pub fn grace_fs_read_text(path: str) -> str {
    let data = grace_fs_read_bytes(path)
    data.to_str()
}

pub fn grace_fs_read_lines(path: str) -> StrVec {
    let text = grace_fs_read_text(path)
    str.lines(text)
}

fn write_file(path: str, data: i64, n: i64, append: bool) -> i64 {
    // FILE_APPEND_DATA without FILE_WRITE_DATA makes append atomic at EOF.
    let access = if append { FILE_APPEND_DATA } else { GENERIC_WRITE }
    let creation = if append { OPEN_ALWAYS } else { CREATE_ALWAYS }
    let file = open_file(path, access, creation)
    if file == -1 { return 0 }
    let written = os_write_all(file, data, n)
    if win_u32(CloseHandle(file)) == 0 || written != n { return 0 }
    1
}

pub fn grace_fs_write_text(path: str, content: str) -> i64 {
    write_file(path, __mem.ptr_of(content), str.len(content), false)
}

pub fn grace_fs_write_bytes(path: str, content: Bytes) -> i64 {
    write_file(path, bytes_data(content), content.len(), false)
}

pub fn grace_fs_append_text(path: str, content: str) -> i64 {
    write_file(path, __mem.ptr_of(content), str.len(content), true)
}

// GetFileAttributes* reports the link itself. For stat-style queries, open
// a reparse point normally and take the target's metadata from its handle.
// Both structures start with attributes and the three FILETIME values.
fn target_info(path: i64, info: i64) -> i64 {
    let file = CreateFileW(path, 0, SHARE_ALL, 0, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, 0)
    if file == -1 { return INVALID_ATTRIBUTES }
    let buf = Bytes.zeroed(52) // BY_HANDLE_FILE_INFORMATION
    let p = bytes_data(buf)
    let ok = win_u32(GetFileInformationByHandle(file, p))
    close_handle(file)
    if ok == 0 { return INVALID_ATTRIBUTES }
    if info != 0 {
        __mem.memcpy(info, p, 28)
        __mem.memcpy(info + 28, p + 32, 8) // skip dwVolumeSerialNumber
    }
    __mem.load_u32(p)
}

fn attributes(path: str, info: i64) -> i64 {
    let p = wide_path(path)
    if p == 0 { return INVALID_ATTRIBUTES }
    var attrs = INVALID_ATTRIBUTES
    if info == 0 {
        attrs = win_u32(GetFileAttributesW(p))
    } else if win_u32(GetFileAttributesExW(p, 0, info)) != 0 {
        attrs = __mem.load_u32(info)
    }
    if attrs != INVALID_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        attrs = target_info(p, info)
    }
    grace_free(p)
    attrs
}

pub fn grace_fs_exists(path: str) -> i64 {
    if attributes(path, 0) == INVALID_ATTRIBUTES { 0 } else { 1 }
}

pub fn grace_fs_is_file(path: str) -> i64 {
    let attrs = attributes(path, 0)
    if attrs != INVALID_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 { 1 } else { 0 }
}

pub fn grace_fs_is_dir(path: str) -> i64 {
    let attrs = attributes(path, 0)
    if attrs != INVALID_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 { 1 } else { 0 }
}

pub fn grace_fs_file_size(path: str) -> i64 {
    // WIN32_FILE_ATTRIBUTE_DATA stores nFileSizeHigh before nFileSizeLow.
    let buf = Bytes.zeroed(36)
    let info = bytes_data(buf)
    if attributes(path, info) == INVALID_ATTRIBUTES { return -1 }
    (__mem.load_u32(info, 28) << 32) | __mem.load_u32(info, 32)
}

pub fn grace_fs_mtime_sec(path: str) -> i64 {
    let buf = Bytes.zeroed(36)
    let info = bytes_data(buf)
    if attributes(path, info) == INVALID_ATTRIBUTES { return 0 }
    __mem.load_i64(info, 20) / 10_000_000 - FILETIME_UNIX_EPOCH / 10_000_000
}

pub fn grace_fs_copy_file(src: str, dst: str) -> i64 {
    let a = wide_path(src)
    let b = wide_path(dst)
    var ok = 0
    if a != 0 && b != 0 { ok = success(CopyFileW(a, b, 0)) }
    grace_free(a)
    grace_free(b)
    ok
}

pub fn grace_fs_rename(from: str, to: str) -> i64 {
    let a = wide_path(from)
    let b = wide_path(to)
    var ok = 0
    if a != 0 && b != 0 { ok = success(MoveFileExW(a, b, MOVEFILE_REPLACE_EXISTING)) }
    grace_free(a)
    grace_free(b)
    ok
}

pub fn grace_fs_hard_link(src: str, dst: str) -> i64 {
    let a = wide_path(src)
    let b = wide_path(dst)
    var ok = 0
    if a != 0 && b != 0 { ok = success(CreateHardLinkW(b, a, 0)) }
    grace_free(a)
    grace_free(b)
    ok
}

pub fn grace_fs_chmod_exec(path: str) -> i64 {
    // Windows has no POSIX mode bit. Check that the file allows FILE_EXECUTE.
    let file = open_file(path, FILE_EXECUTE, OPEN_EXISTING)
    if file == -1 { return 0 }
    success(CloseHandle(file))
}

pub fn grace_fs_mkdir_all(path: str) -> i64 {
    let root = root_len(path)
    let end = trimmed_end(path, root)
    if end == root { return grace_fs_is_dir(path) }
    var i = root
    while i < end {
        while i < end && sep(str.byte_at(path, i)) { i += 1 }
        while i < end && !sep(str.byte_at(path, i)) { i += 1 }
        let part = str.slice(path, 0, i)
        let p = wide_path(part)
        if p == 0 { return 0 }
        let created = win_u32(CreateDirectoryW(p, 0))
        grace_free(p)
        if created == 0 && grace_fs_is_dir(part) == 0 { return 0 }
    }
    1
}

// WIN32_FIND_DATAW is 592 bytes. cFileName starts at byte 44.
fn read_dir(path: str, mut names: StrVec, mut attrs: Vec) -> bool {
    if str.len(path) == 0 { return false }
    let pattern = grace_fs_path_join(path, "*")
    let p = wide_path(pattern)
    if p == 0 { return false }
    let data = Bytes.zeroed(592)
    let entry = bytes_data(data)
    let search = FindFirstFileW(p, entry)
    let err = win_u32(GetLastError())
    grace_free(p)
    if search == -1 { return err == ERROR_FILE_NOT_FOUND }
    var ok = true
    while true {
        let raw = win_utf16_to_utf8(entry + 44)
        if raw == 0 {
            ok = false
            break
        }
        let name = __mem.str_from_ptr(raw)
        if !str.eq(name, ".") && !str.eq(name, "..") {
            names.push(name)
            attrs.push(__mem.load_u32(entry))
        }
        grace_free(raw)
        if win_u32(FindNextFileW(search, entry)) == 0 {
            ok = win_u32(GetLastError()) == ERROR_NO_MORE_FILES
            break
        }
    }
    let _ = FindClose(search)
    ok
}

pub fn grace_fs_list_dir(path: str) -> StrVec {
    var names = StrVec.new()
    var attrs = Vec.new()
    let _ = read_dir(path, mut names, mut attrs)
    names.sort()
    names
}

pub fn grace_fs_walk_dir(root: str) -> StrVec {
    var files = StrVec.new()
    if grace_fs_is_file(root) != 0 {
        files.push(root)
        return files
    }
    var pending = StrVec.new()
    pending.push(root)
    while pending.len() > 0 {
        let dir = pending.pop()
        var names = StrVec.new()
        var attrs = Vec.new()
        if !read_dir(dir, mut names, mut attrs) { continue }
        var i = 0
        while i < names.len() {
            let attr = attrs[i]
            if (attr & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
                let path = grace_fs_path_join(dir, names.get(i))
                if (attr & FILE_ATTRIBUTE_DIRECTORY) != 0 { pending.push(path) }
                else { files.push(path) }
            }
            i += 1
        }
    }
    files.sort()
    files
}

pub fn grace_fs_remove(path: str) -> i64 {
    let p = wide_path(path)
    if p == 0 { return 0 }
    let attr = win_u32(GetFileAttributesW(p))
    var ok = 0
    if attr != INVALID_ATTRIBUTES {
        if (attr & FILE_ATTRIBUTE_DIRECTORY) != 0 { ok = success(RemoveDirectoryW(p)) }
        else { ok = success(DeleteFileW(p)) }
    }
    grace_free(p)
    ok
}

fn remove_tree(path: str) -> bool {
    // Pin the entry without FILE_SHARE_DELETE and open the reparse point
    // itself. Directory links and junctions are leaves, never subtrees.
    let p = wide_path(path)
    if p == 0 { return false }
    let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
    let file = CreateFileW(p, 0, 3, 0, OPEN_EXISTING, flags, 0)
    grace_free(p)
    if file == -1 { return false }
    let buf = Bytes.zeroed(52) // BY_HANDLE_FILE_INFORMATION
    var ok = win_u32(GetFileInformationByHandle(file, bytes_data(buf))) != 0
    let attr = __mem.load_u32(bytes_data(buf))
    if ok && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0 && (attr & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
        var names = StrVec.new()
        var attrs = Vec.new()
        ok = read_dir(path, mut names, mut attrs)
        var i = 0
        while ok && i < names.len() {
            ok = remove_tree(grace_fs_path_join(path, names.get(i)))
            i += 1
        }
    }
    close_handle(file)
    ok && grace_fs_remove(path) != 0
}

pub fn grace_fs_remove_all(path: str) -> i64 {
    let root = root_len(path)
    let end = trimmed_end(path, root)
    let start = component_start(path, root, end)
    // Win32 also strips trailing spaces and dots from ordinary paths.
    var i = end
    while i > start && (str.byte_at(path, i - 1) == 46 || str.byte_at(path, i - 1) == 32) { i -= 1 }
    if i == start { return 0 }
    // Keep the name of a link: it is removed itself, never what it leads to.
    let abs = lexical_abs(str.slice(path, 0, end))
    if str.len(abs) <= root_len(abs) { return 0 }
    if remove_tree(abs) { 1 } else { 0 }
}

// Arguments come from CommandLineToArgvW at startup. Use the live Windows
// environment so updates are case insensitive and children inherit them.
pub fn grace_sys_init_args(argc: i64, argv: i64) {
    grace_rt_set_args(argc, argv, g_rt_envp)
}

pub fn grace_sys_argc() -> i64 {
    g_rt_argc
}

pub fn grace_sys_arg(idx: i64) -> str {
    if idx < 0 || idx >= g_rt_argc || g_rt_argv == 0 { return dup_str("") }
    dup_str(__mem.str_from_ptr(__mem.load_i64(g_rt_argv, idx * 8)))
}

fn env_key(name: str) -> i64 {
    if str.len(name) == 0 || str.contains(name, "=") { return 0 }
    win_utf8_to_utf16(__mem.ptr_of(name))
}

pub fn grace_sys_env(name: str) -> str {
    if str.len(name) == 0 || str.contains(name, "=") { return dup_str("") }
    if rt_core.grace_cap_env_check(__mem.ptr_of(name)) == 0 {
        grace_trap(__mem.ptr_of("capability_denied"), __mem.ptr_of("environment variable key blocked by env.allow_keys"))
    }
    let key = env_key(name)
    if key == 0 { return dup_str("") }
    var cap = win_u32(GetEnvironmentVariableW(key, 0, 0))
    while cap > 0 {
        let buf = Bytes.zeroed(cap * 2)
        let n = win_u32(GetEnvironmentVariableW(key, bytes_data(buf), cap))
        if n < cap {
            grace_free(key)
            return utf8(bytes_data(buf))
        }
        cap = n // variable grew between the two calls
    }
    grace_free(key)
    dup_str("")
}

pub fn grace_sys_has_env(name: str) -> i64 {
    if str.len(name) == 0 || str.contains(name, "=") { return 0 }
    if rt_core.grace_cap_env_check(__mem.ptr_of(name)) == 0 {
        grace_trap(__mem.ptr_of("capability_denied"), __mem.ptr_of("environment variable key blocked by env.allow_keys"))
    }
    let key = env_key(name)
    if key == 0 { return 0 }
    // A zero-size query returns the required size including the terminator,
    // so a variable set to the empty string still requires one code unit.
    let n = win_u32(GetEnvironmentVariableW(key, 0, 0))
    grace_free(key)
    if n > 0 { 1 } else { 0 }
}

pub fn grace_sys_set_env(name: str, value: str) -> i64 {
    let key = env_key(name)
    if key == 0 { return 0 }
    let val = win_utf8_to_utf16(__mem.ptr_of(value))
    var ok = 0
    if val != 0 { ok = success(SetEnvironmentVariableW(key, val)) }
    grace_free(key)
    grace_free(val)
    ok
}

pub fn grace_sys_unset_env(name: str) -> i64 {
    let key = env_key(name)
    if key == 0 { return 0 }
    let ok = win_u32(SetEnvironmentVariableW(key, 0)) != 0 || win_u32(GetLastError()) == ERROR_ENVVAR_NOT_FOUND
    grace_free(key)
    if ok { 1 } else { 0 }
}

pub fn grace_sys_pid() -> i64 { win_u32(GetCurrentProcessId()) }
pub fn grace_sys_arch() -> str {
    if ARCH_ARM64 != 0 { return dup_str("aarch64") }
    dup_str("x86_64")
}
pub fn grace_sys_os() -> str { dup_str("windows") }

pub fn grace_sys_cpu_count() -> i64 {
    let n = win_u32(GetActiveProcessorCount(0xFFFF)) // ALL_PROCESSOR_GROUPS
    if n > 0 { n } else { 1 }
}

pub fn grace_sys_exit(code: i64) {
    os_exit(code)
}

pub fn grace_sys_cwd() -> str {
    let cap = win_u32(GetCurrentDirectoryW(0, 0))
    if cap == 0 { return dup_str(".") }
    let buf = Bytes.zeroed(cap * 2)
    let n = win_u32(GetCurrentDirectoryW(cap, bytes_data(buf)))
    if n == 0 || n >= cap { return dup_str(".") }
    utf8(bytes_data(buf))
}

pub fn grace_sys_chdir(dir: str) -> i64 {
    let p = wide_path(dir)
    if p == 0 { return 0 }
    let ok = success(SetCurrentDirectoryW(p))
    grace_free(p)
    ok
}

pub fn grace_sys_temp_dir() -> str {
    var cap = 261
    while cap <= 32768 {
        let buf = Bytes.zeroed(2 * cap)
        let n = win_u32(GetTempPathW(cap, bytes_data(buf)))
        if n == 0 { break }
        if n < cap {
            let raw = win_utf16_to_utf8(bytes_data(buf))
            if raw == 0 { break }
            let temp = __mem.str_from_ptr(raw)
            let path = str.slice(temp, 0, trimmed_end(temp, root_len(temp)))
            grace_free(raw)
            return path
        }
        cap = n + 1
    }
    grace_sys_env("TEMP")
}

/// Atomically create a new directory under the process's temporary directory.
pub fn fs_temp_dir_create(prefix: str) -> str { grace_fs_make_temp_dir(prefix) }

pub fn grace_fs_make_temp_dir(prefix: str) -> str {
    let base = grace_sys_temp_dir()
    if str.len(base) == 0 || str.contains(prefix, "/") || str.contains(prefix, "\\") ||
       str.contains(prefix, ":") { return dup_str("") }
    let name = if str.len(prefix) == 0 { "grace_tmp_" } else { prefix }
    var tries = 0
    while tries < 128 {
        var random: i64 = 0
        if os_getrandom(__mem.addr_of(random), 8) != 8 { break }
        let path = grace_fs_path_join(base, str.concat(name, str.from_i64(random & RT_I64_MAX)))
        let p = wide_path(path)
        if p == 0 { break }
        let ok = win_u32(CreateDirectoryW(p, 0))
        let err = win_u32(GetLastError())
        grace_free(p)
        if ok != 0 { return path }
        if err != ERROR_ALREADY_EXISTS { break }
        tries += 1
    }
    dup_str("")
}

pub fn grace_sys_home_dir() -> str {
    let home = grace_sys_env("USERPROFILE")
    if str.len(home) > 0 { return home }
    grace_sys_env("HOME")
}

fn find_executable(path: str) -> str {
    if grace_fs_is_file(path) != 0 { return dup_str(path) }
    if !str.ends_with(str.to_lower(path), ".exe") {
        let exe = str.concat(path, ".exe")
        if grace_fs_is_file(exe) != 0 { return exe }
    }
    dup_str("")
}

pub fn grace_sys_find_in_path(bin: str) -> str {
    if str.len(bin) == 0 { return dup_str("") }
    if root_len(bin) != 0 || str.contains(bin, "/") || str.contains(bin, "\\") {
        return find_executable(bin)
    }
    let dirs = str.split(grace_sys_env("PATH"), ";")
    var i = 0
    while i < dirs.len() {
        let raw = dirs.get(i)
        let dir = str.replace_all(raw, "\"", "")
        if str.len(dir) != 0 {
            let candidate = find_executable(grace_fs_path_join(dir, bin))
            if str.len(candidate) != 0 { return candidate }
        }
        i += 1
    }
    dup_str("")
}

// One byte buffer backs all stdin entry points. A console supplies UTF-16,
// while files and pipes are read as raw bytes regardless of the code page.
static mut g_stdin_buf: Bytes = 0
static mut g_stdin_pos: i64 = 0
static mut g_stdin_len: i64 = 0
static mut g_stdin_eof: i64 = 0
static mut g_stdin_surrogate: i64 = 0

fn stdin_ensure_init() {
    if g_stdin_buf == 0 { g_stdin_buf = Bytes.zeroed(4096) }
}

fn read_console(h: i64, dst: i64) -> i64 {
    // Space for 1024 new UTF-16 units, one carried high surrogate and NUL.
    // At most 3075 UTF-8 bytes can result, fitting in the 4096-byte buffer.
    let console = Bytes.zeroed(2052)
    let wide = bytes_data(console)
    let control = Bytes.zeroed(16) // CONSOLE_READCONSOLE_CONTROL: wake up on ctrl+d
    __mem.store_i32(bytes_data(control), 0, 16)
    __mem.store_i32(bytes_data(control), 8, 1 << 4)
    while true {
        var count = 0
        if g_stdin_surrogate != 0 {
            __mem.store_u16(wide, 0, g_stdin_surrogate)
            g_stdin_surrogate = 0
            count = 1
        }
        var units: i64 = 0
        let ok = win_u32(ReadConsoleW(h, wide + 2 * count, 1024, __mem.addr_of(units), bytes_data(control)))
        if win_u32(units) == 0 {
            // A handler took ctrl+c: the line is gone, the input is not over
            if win_u32(GetLastError()) == ERROR_OPERATION_ABORTED { continue }
            return 0
        }
        if ok == 0 { return 0 }
        count += win_u32(units)
        // Ctrl+D on an empty line ends the input. After other text it only sends the line.
        if __mem.load_u16(wide, 2 * (count - 1)) == 4 {
            count -= 1
            if count == 0 { return 0 }
        }
        let last = __mem.load_u16(wide, 2 * (count - 1))
        if last >= 0xD800 && last <= 0xDBFF {
            g_stdin_surrogate = last
            count -= 1
            if count == 0 { continue }
        }
        __mem.store_u16(wide, 2 * count, 0)
        let p = win_utf16_to_utf8(wide)
        if p == 0 { return 0 }
        let n = rt_cstr_len(p)
        __mem.memcpy(dst, p, n)
        grace_free(p)
        return n
    }
    0
}

fn stdin_refill() -> i64 {
    if g_stdin_pos < g_stdin_len { return g_stdin_len - g_stdin_pos }
    if g_stdin_eof != 0 { return 0 }
    g_stdin_pos = 0
    g_stdin_len = 0
    let h = GetStdHandle(-10)
    var mode: i64 = 0
    if win_u32(GetConsoleMode(h, __mem.addr_of(mode))) != 0 {
        g_stdin_len = read_console(h, bytes_data(g_stdin_buf))
    } else {
        g_stdin_len = read_handle(h, bytes_data(g_stdin_buf), 4096)
    }
    if g_stdin_len == 0 { g_stdin_eof = 1 }
    g_stdin_len
}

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

/// Reads up to `n` raw bytes from stdin as a `str`.
pub fn grace_sys_read_stdin_bytes(n: i64) -> str {
    if n <= 0 { return dup_str("") }
    stdin_ensure_init()
    var out = Bytes.with_capacity(if n > IO_CHUNK { IO_CHUNK } else { n })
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

/// Reads all remaining bytes from stdin until EOF as a `str`.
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

pub fn grace_time_now_ns() -> i64 { os_monotonic_ns() }

// FILETIME counts 100 ns intervals from 1601-01-01 UTC.
pub fn grace_time_unix_ms() -> i64 {
    var ticks: i64 = 0
    GetSystemTimeAsFileTime(__mem.addr_of(ticks))
    (ticks - FILETIME_UNIX_EPOCH) / 10_000
}

pub fn grace_time_unix_sec() -> i64 {
    grace_time_unix_ms() / 1000
}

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

pub fn grace_time_sleep_ns(ns: i64) {
    let _ = os_sleep_ns(ns)
}

// Child processes. Construct the mutable command line expected by
// CreateProcessW, without invoking a shell or interpreting metacharacters.
const STARTF_USESTDHANDLES: i64 = 0x100
const CREATE_SUSPENDED: i64 = 0x4
const CREATE_NEW_PROCESS_GROUP: i64 = 0x200
const CREATE_UNICODE_ENVIRONMENT: i64 = 0x400
const CREATE_NO_WINDOW: i64 = 0x8000000
const EXTENDED_STARTUPINFO_PRESENT: i64 = 0x80000
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: i64 = 0x20002
const DUPLICATE_SAME_ACCESS: i64 = 2
const INFINITE: i64 = 0xFFFFFFFF
const WAIT_TIMEOUT: i64 = 258
const PROCESS_TERMINATE: i64 = 0x0001
const PROCESS_QUERY_LIMITED_INFORMATION: i64 = 0x1000
const STILL_ACTIVE: i64 = 259

fn quote_argument(mut out: StringBuilder, arg: str) {
    let n = str.len(arg)
    if n > 0 && !str.contains(arg, " ") && !str.contains(arg, "\t") && !str.contains(arg, "\"") {
        out.push_str(arg)
        return
    }
    // CommandLineToArgvW treats backslashes literally except before a
    // quote. Double those runs, including the run before our final quote.
    out.push_byte(34)
    var slashes = 0
    var i = 0
    while i < n {
        let c = __mem.load_u8(__mem.ptr_of(arg), i)
        if c == 92 {
            slashes += 1
        } else {
            if c == 34 { slashes = slashes * 2 + 1 }
            while slashes > 0 {
                out.push_byte(92)
                slashes -= 1
            }
            out.push_byte(c)
        }
        i += 1
    }
    while slashes > 0 {
        out.push_byte(92)
        out.push_byte(92)
        slashes -= 1
    }
    out.push_byte(34)
}

fn command_line(argv: StrVec) -> str {
    var line = StringBuilder.with_capacity(128)
    var i = 0
    while i < argv.len() {
        if i > 0 { line.push_byte(32) }
        quote_argument(mut line, argv.get(i))
        i += 1
    }
    line.finish()
}

fn duplicate_stdio(src: i64, dst: i64, access: i64) -> bool {
    // -1 is the GetCurrentProcess pseudo-handle. A detached parent may
    // have no standard streams, but STARTF_USESTDHANDLES requires all three.
    var source = src
    if src == 0 || src == -1 { source = open_file("NUL", access, OPEN_EXISTING) }
    if source == -1 { return false }
    let ok = win_u32(DuplicateHandle(-1, source, -1, dst, 0, 1, DUPLICATE_SAME_ACCESS)) != 0
    if source != src { close_handle(source) }
    ok
}

// Use an explicit inheritance list, so concurrent spawns cannot accidentally
// keep another process's pipe open. In Win64 STARTUPINFOEXW the three stream
// handles occupy [80,104), followed by lpAttributeList at offset 104.
fn spawn_redirected(app: i64, cmd: i64, si: i64) -> i64 {
    var size: i64 = 0
    let _ = InitializeProcThreadAttributeList(0, 1, 0, __mem.addr_of(size))
    if size <= 0 { return -1 }
    let attrs = Bytes.zeroed(size)
    let list = bytes_data(attrs)
    if win_u32(InitializeProcThreadAttributeList(list, 1, 0, __mem.addr_of(size))) == 0 { return -1 }
    let info = Bytes.zeroed(24) // PROCESS_INFORMATION
    let pi = bytes_data(info)
    var proc = 0
    if win_u32(UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, si + 80, 24, 0, 0)) != 0 {
        __mem.store_i32(si, 0, 112)
        __mem.store_i32(si, 60, STARTF_USESTDHANDLES)
        __mem.store_i64(si, 104, list)
        if win_u32(CreateProcessW(app, cmd, 0, 0, 1, EXTENDED_STARTUPINFO_PRESENT, 0, 0, si, pi)) != 0 {
            proc = __mem.load_i64(pi)
            close_handle(__mem.load_i64(pi, 8))
        } else {
            let err = win_u32(GetLastError())
            if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND { proc = -127 }
        }
    }
    DeleteProcThreadAttributeList(list)
    if proc == 0 { return -1 }
    proc
}

fn spawn_process(argv: StrVec, input: i64, output: i64, errors: i64) -> i64 {
    if argv.len() == 0 { return -1 }
    let program = argv.get(0)
    if str.len(program) == 0 || str.contains(program, "\"") { return -1 }
    if rt_core.grace_cap_proc_check(__mem.ptr_of(program)) == 0 {
        grace_trap(__mem.ptr_of("capability_denied"), __mem.ptr_of("process binary blocked by proc.allow_bins"))
    }
    let line = command_line(argv)
    let cmd = win_utf8_to_utf16(__mem.ptr_of(line))
    if cmd == 0 { return -1 }
    // Supplying lpApplicationName separately avoids the MAX_PATH limit on
    // the executable token. Keep argv[0] as supplied by the caller. When
    // PATH has no match, Windows may still resolve a system executable.
    let executable = grace_sys_find_in_path(program)
    let app = wide_path(executable)
    let startup = Bytes.zeroed(112)
    let si = bytes_data(startup)
    var proc = -1
    if duplicate_stdio(input, si + 80, GENERIC_READ) &&
       duplicate_stdio(output, si + 88, GENERIC_WRITE) &&
       duplicate_stdio(errors, si + 96, GENERIC_WRITE) {
        proc = spawn_redirected(app, cmd, si)
    }
    close_handle(__mem.load_i64(si, 80))
    close_handle(__mem.load_i64(si, 88))
    close_handle(__mem.load_i64(si, 96))
    grace_free(app)
    grace_free(cmd)
    proc
}

fn finish_process(proc: i64) -> i64 {
    if proc == -127 { return 127 }
    if proc == -1 { return -1 }
    var code: i64 = 0
    let ok = win_u32(WaitForSingleObject(proc, INFINITE)) == 0 &&
             win_u32(GetExitCodeProcess(proc, __mem.addr_of(code))) != 0
    close_handle(proc)
    if ok { win_u32(code) } else { -1 }
}

pub fn grace_sys_exec_argv(argv: StrVec) -> i64 {
    let proc = spawn_process(argv, GetStdHandle(-10), GetStdHandle(-11), GetStdHandle(-12))
    finish_process(proc)
}

// A pipe reader owns its read end and returns a fresh NUL-terminated buffer.
// Run both readers while writing stdin, since any of the pipes can fill first.
fn drain_pipe(reader: i64) -> i64 {
    let data = read_all(reader, 0)
    close_handle(reader)
    rt_core.grace_bytes_to_str(__mem.ptr_of(data))
}

// The first 16 bytes are a Grace closure {entry, env = read handle}.
// Keep the record alive until the reader has joined.
const PIPE_RECORD_SIZE: i64 = 24
const PIPE_WRITER: i64 = 16
fn start_pipe(record: i64) -> i64 {
    __mem.store_i64(record, __mem.addr_of(drain_pipe))
    if win_u32(CreatePipe(record + 8, record + PIPE_WRITER, 0, 0)) == 0 { return 0 }
    let worker = rt_core.grace_thread_spawn(record)
    if worker == 0 {
        close_handle(__mem.load_i64(record, 8))
        close_handle(__mem.load_i64(record, PIPE_WRITER))
        __mem.store_i64(record, PIPE_WRITER, 0)
    }
    worker
}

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

pub fn grace_sys_last_stdout() -> str {
    rt_core.grace_mutex_lock(__mem.addr_of(g_capture_lock))
    let text = dup_str(__mem.str_from_ptr(g_last_stdout))
    rt_core.grace_mutex_unlock(__mem.addr_of(g_capture_lock))
    text
}

pub fn grace_sys_last_stderr() -> str {
    rt_core.grace_mutex_lock(__mem.addr_of(g_capture_lock))
    let text = dup_str(__mem.str_from_ptr(g_last_stderr))
    rt_core.grace_mutex_unlock(__mem.addr_of(g_capture_lock))
    text
}

fn exec_capture(argv: StrVec, redirect: bool, input: str) -> i64 {
    var stdin_r = GetStdHandle(-10)
    var stdin_w: i64 = 0
    if redirect && win_u32(CreatePipe(__mem.addr_of(stdin_r), __mem.addr_of(stdin_w), 0, 0)) == 0 {
        save_capture(0, 0)
        return -1
    }
    let records = Bytes.zeroed(2 * PIPE_RECORD_SIZE)
    let out = bytes_data(records)
    let err = out + PIPE_RECORD_SIZE
    let out_thread = start_pipe(out)
    let err_thread = start_pipe(err)
    let stdout_w = __mem.load_i64(out, PIPE_WRITER)
    let stderr_w = __mem.load_i64(err, PIPE_WRITER)
    var proc = -1
    if out_thread != 0 && err_thread != 0 {
        proc = spawn_process(argv, stdin_r, stdout_w, stderr_w)
    }
    close_handle(stdout_w)
    close_handle(stderr_w)
    if redirect {
        close_handle(stdin_r)
        if proc > 0 { let _ = os_write_all(stdin_w, __mem.ptr_of(input), str.len(input)) }
        close_handle(stdin_w)
    }
    let code = finish_process(proc)
    save_capture(rt_core.grace_thread_join(out_thread), rt_core.grace_thread_join(err_thread))
    code
}

pub fn grace_sys_exec_capture_stdin(argv: StrVec, stdin_data: str) -> i64 {
    exec_capture(argv, true, stdin_data)
}

pub fn grace_sys_exec_capture(argv: StrVec) -> i64 {
    exec_capture(argv, false, "")
}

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

// WaitForMultipleObjects accepts at most 64 handles. Keep the array dense
// and store the associated reader's slot separately, since a running thread
// may still be reading its closure at the original address.
pub fn grace_sys_exec_parallel(cmds: StrVec, max_jobs_in: i64) -> i64 {
    save_capture(0, 0)
    if cmds.len() == 0 { return 0 }
    // Validate every command against proc.allow_bins before spawning any child.
    var ci = 0
    while ci < cmds.len() {
        let cargv = parse_parallel_cmd_spec(cmds.get(ci))
        if cargv.len() > 0 && rt_core.grace_cap_proc_check(__mem.ptr_of(cargv.get(0))) == 0 {
            grace_trap(__mem.ptr_of("capability_denied"), __mem.ptr_of("process binary blocked by proc.allow_bins"))
        }
        ci += 1
    }
    var jobs = max_jobs_in
    if jobs <= 0 { jobs = grace_sys_cpu_count() }
    if jobs > 64 { jobs = 64 }
    if jobs > cmds.len() { jobs = cmds.len() }
    let sink = open_file("NUL", GENERIC_WRITE, OPEN_EXISTING)
    if sink == -1 { return -1 }
    let handles = Bytes.zeroed(jobs * 8)
    let records = Bytes.zeroed(jobs * PIPE_RECORD_SIZE)
    var readers = Vec.zeroed(jobs)
    var slots = Vec.zeroed(jobs)
    var i = 0
    while i < jobs {
        slots[i] = i
        i += 1
    }
    var next = 0
    var active = 0
    var failed = 0
    var errors = Bytes.new()
    while next < cmds.len() || active > 0 {
        while next < cmds.len() && active < jobs {
            let argv = parse_parallel_cmd_spec(cmds.get(next))
            next += 1
            let slot = slots[active]
            let record = bytes_data(records) + slot * PIPE_RECORD_SIZE
            let worker = start_pipe(record)
            if worker == 0 {
                if failed == 0 { failed = -1 }
                continue
            }
            let writer = __mem.load_i64(record, PIPE_WRITER)
            let proc = spawn_process(argv, GetStdHandle(-10), sink, writer)
            close_handle(writer)
            if proc < 0 {
                grace_free(rt_core.grace_thread_join(worker))
                if failed == 0 { failed = finish_process(proc) }
                continue
            }
            readers[slot] = worker
            __mem.store_i64(bytes_data(handles), active * 8, proc)
            active += 1
        }
        if active == 0 { break }
        var index = win_u32(WaitForMultipleObjects(active, bytes_data(handles), 0, INFINITE))
        if index >= active {
            if failed == 0 { failed = -1 }
            index = 0 // finish_process will wait on this handle individually
        }
        let slot = slots[index]
        let code = finish_process(__mem.load_i64(bytes_data(handles), index * 8))
        let err = rt_core.grace_thread_join(readers[slot])
        if code != 0 {
            if failed == 0 { failed = code }
            errors.push_str(__mem.str_from_ptr(err))
        }
        grace_free(err)
        active -= 1
        __mem.store_i64(bytes_data(handles), index * 8, __mem.load_i64(bytes_data(handles), active * 8))
        slots[index] = slots[active]
        slots[active] = slot
    }
    close_handle(sink)
    save_capture(0, rt_core.grace_bytes_to_str(__mem.ptr_of(errors)))
    failed
}

pub fn grace_fs_open_lock(path: str, exclusive: bool) -> i64 {
    let fd = sql_open(path, 1)
    if fd < 0 { return -1 }
    let kind = if exclusive { 2 } else { 1 }
    if !sql_lock(fd, 0, 1 << 40, kind) {
        sql_close(fd)
        return -1
    }
    fd
}

pub fn grace_fs_unlock_lock(fd: i64) {
    if fd < 0 { return }
    let _ = sql_lock(fd, 0, 1 << 40, 0)
    sql_close(fd)
}

// `spawn_ex` hands out process handles as pids. Remember which numbers are
// handles, so a real process with the same id is never mistaken for a child,
// and keep the job that holds everything a new session starts.
const CHILD_NEXT: i64 = 0
const CHILD_PROC: i64 = 8
const CHILD_JOB: i64 = 16
static mut g_children_lock: i64 = 0
static mut g_children: i64 = 0
static mut g_close_handler: i64 = 0

// A new session has a console of its own, so closing ours does not reach it. End it here.
// Windows runs this on a thread of its own, which has no Grace thread state.
extern "C" fn console_close_handler(event: i64) -> i64 {
    if win_u32(event) <= 1 { return 0 } // ctrl+c and ctrl+break
    // Waiting for a lock needs the thread state, so only try
    var tries: i64 = 0
    while rt_core.grace_mutex_try_lock(__mem.addr_of(g_children_lock)) == 0 {
        tries += 1
        if tries > 200 { return 0 }
        let _ = os_sleep_ns(1_000_000)
    }
    var c = g_children
    while c != 0 {
        let job = __mem.load_i64(c, CHILD_JOB)
        if job != 0 { let _ = TerminateJobObject(job, 1) }
        c = __mem.load_i64(c, CHILD_NEXT)
    }
    rt_core.grace_mutex_unlock(__mem.addr_of(g_children_lock))
    0
}

fn child_add(proc: i64, job: i64) {
    if job != 0 && __atomic.xchg(__mem.addr_of(g_close_handler), 1) == 0 {
        let fp: extern "C" fn(i64) -> i64 = console_close_handler
        let _ = SetConsoleCtrlHandler(fp as i64, 1)
    }
    let c = grace_alloc(24)
    __mem.store_i64(c, CHILD_PROC, proc)
    __mem.store_i64(c, CHILD_JOB, job)
    rt_core.grace_mutex_lock(__mem.addr_of(g_children_lock))
    __mem.store_i64(c, CHILD_NEXT, g_children)
    g_children = c
    rt_core.grace_mutex_unlock(__mem.addr_of(g_children_lock))
}

// Closes the handle under the lock, before Windows can give its number to
// another child or a concurrent kill can use it.
fn child_close(proc: i64) {
    rt_core.grace_mutex_lock(__mem.addr_of(g_children_lock))
    var prev: i64 = 0
    var c = g_children
    while c != 0 && __mem.load_i64(c, CHILD_PROC) != proc {
        prev = c
        c = __mem.load_i64(c, CHILD_NEXT)
    }
    if c != 0 {
        let next = __mem.load_i64(c, CHILD_NEXT)
        if prev == 0 { g_children = next } else { __mem.store_i64(prev, CHILD_NEXT, next) }
        close_handle(__mem.load_i64(c, CHILD_JOB))
        grace_free(c)
    }
    close_handle(proc)
    rt_core.grace_mutex_unlock(__mem.addr_of(g_children_lock))
}

fn handle_alive(h: i64) -> bool {
    var code: i64 = 0
    win_u32(GetExitCodeProcess(h, __mem.addr_of(code))) != 0 && win_u32(code) == STILL_ACTIVE
}

// 1 or 0 for a child, -1 when `pid` is not one
fn signal_child(pid: i64, sig: i64, group: bool) -> i64 {
    rt_core.grace_mutex_lock(__mem.addr_of(g_children_lock))
    var c = g_children
    while c != 0 && __mem.load_i64(c, CHILD_PROC) != pid { c = __mem.load_i64(c, CHILD_NEXT) }
    var res: i64 = -1
    if c != 0 {
        let job = __mem.load_i64(c, CHILD_JOB)
        res = if sig == 0 { if handle_alive(pid) { 1 } else { 0 } }
              else if group && job != 0 { success(TerminateJobObject(job, 1)) }
              else { success(TerminateProcess(pid, 1)) }
    }
    rt_core.grace_mutex_unlock(__mem.addr_of(g_children_lock))
    res
}

fn signal_process(pid: i64, sig: i64, group: bool) -> bool {
    if pid <= 0 { return false }
    let child = signal_child(pid, sig, group)
    if child >= 0 { return child == 1 }
    if sig == 0 && pid == win_u32(GetCurrentProcessId()) { return true }
    if pid > 0xFFFFFFFF { return false }
    let h = OpenProcess(if sig == 0 { PROCESS_QUERY_LIMITED_INFORMATION } else { PROCESS_TERMINATE }, 0, pid)
    if h == 0 || h == -1 { return false }
    let ok = if sig == 0 { handle_alive(h) } else { win_u32(TerminateProcess(h, 1)) != 0 }
    close_handle(h)
    ok
}

pub fn grace_sys_kill(pid: i64, sig: i64) -> bool { signal_process(pid, sig, false) }

// DirCap fd isolation is POSIX-only; Windows falls back to lexical path checks.
pub fn grace_fs_dir_open(root: str) -> i64 { let _ = root; -1 }
pub fn grace_fs_dir_close(fd: i64) { let _ = fd }
pub fn grace_fs_dir_read_text(fd: i64, rel: str) -> str { let _ = fd; let _ = rel; dup_str("") }
pub fn grace_fs_dir_write_text(fd: i64, rel: str, content: str) -> i64 { let _ = fd; let _ = rel; let _ = content; 0 }
pub fn grace_fs_dir_exists(fd: i64, rel: str) -> i64 { let _ = fd; let _ = rel; 0 }
pub fn grace_fs_dir_remove(fd: i64, rel: str) -> i64 { let _ = fd; let _ = rel; 0 }
pub fn grace_fs_dir_mkdir(fd: i64, rel: str) -> i64 { let _ = fd; let _ = rel; 0 }
pub fn grace_fs_dir_list(fd: i64, rel: str) -> StrVec { let _ = fd; let _ = rel; StrVec.new() }
pub fn grace_fs_dir_read_bytes(fd: i64, rel: str) -> Bytes { let _ = fd; let _ = rel; Bytes.new() }

// Extended Filesystem, Process, Terminal & Sandbox hooks on Windows
pub fn grace_fs_chmod(path: str, mode: i64) -> i64 { let _ = path; let _ = mode; 1 }
pub fn grace_fs_write_text_mode(path: str, content: str, mode: i64) -> i64 { let _ = mode; grace_fs_write_text(path, content) }
pub fn grace_fs_write_bytes_mode(path: str, content: Bytes, mode: i64) -> i64 { let _ = mode; grace_fs_write_bytes(path, content) }
pub fn grace_fs_symlink(target: str, link_path: str) -> i64 { let _ = target; let _ = link_path; 0 }
pub fn grace_fs_readlink(path: str) -> str { let _ = path; dup_str("") }
pub fn grace_fs_is_symlink(path: str) -> i64 { let _ = path; 0 }
pub fn grace_fs_is_executable(path: str) -> i64 { grace_fs_is_file(path) }
pub fn grace_fs_mtime_ns(path: str) -> i64 { grace_fs_mtime_sec(path) * 1000000000 }
pub fn grace_fs_read_dir_typed(path: str, mut names: StrVec, mut kinds: Bytes) -> i64 {
    names.clear(); kinds.clear()
    let list = grace_fs_list_dir(path)
    var i: i64 = 0
    while i < list.len() {
        let nm = list.get(i)
        let sub = grace_fs_path_join(path, nm)
        names.push(nm)
        kinds.push(if grace_fs_is_dir(sub) != 0 { 2 } else if grace_fs_is_file(sub) != 0 { 1 } else { 0 })
        i += 1
    }
    1
}

pub fn grace_sys_self_exe() -> str {
    var cap: i64 = 260
    while cap <= 32768 {
        let buf = Bytes.zeroed((cap + 1) * 2)
        let n = win_u32(GetModuleFileNameW(0, bytes_data(buf), cap))
        if n == 0 { return dup_str("") }
        if n < cap {
            __mem.store_u16(bytes_data(buf), n * 2, 0)
            return utf8(bytes_data(buf))
        }
        cap *= 2
    }
    dup_str("")
}

pub fn grace_sys_env_entries() -> StrVec {
    var out = StrVec.new()
    let block = GetEnvironmentStringsW()
    if block == 0 { return out }
    var p = block
    while __mem.load_u16(p, 0) != 0 {
        let entry = utf8(p)
        let eq = str.find(entry, "=")
        if eq > 0 {
            let k = str.slice(entry, 0, eq)
            if rt_core.grace_cap_env_check(__mem.ptr_of(k)) != 0 {
                out.push(entry)
            }
        }
        p += (win_wcslen(p) + 1) * 2
    }
    let _ = FreeEnvironmentStringsW(block)
    out
}

pub fn grace_sys_setsid() -> i64 { -1 }
pub fn grace_sys_ignore_sigpipe() {}
pub fn grace_sys_kill_group(pid: i64, sig: i64) -> bool { signal_process(pid, sig, true) }
pub fn grace_sys_suspend_self() {}
static mut g_sigint_flag: i64 = 0

// Windows runs this on a thread of its own, which has no Grace thread state
extern "C" fn console_ctrl_handler(event: i64) -> i64 {
    if win_u32(event) > 1 { return 0 } // closing the window or logging off still ends the program
    __atomic.store(__mem.addr_of(g_sigint_flag), 1)
    1
}

pub fn grace_sys_sigint_enable() -> i64 {
    __atomic.store(__mem.addr_of(g_sigint_flag), 0)
    let fp: extern "C" fn(i64) -> i64 = console_ctrl_handler
    let _ = SetConsoleCtrlHandler(fp as i64, 0) // never twice
    let _ = SetConsoleCtrlHandler(0, 0) // a parent such as Git Bash may have left ctrl+c ignored
    success(SetConsoleCtrlHandler(fp as i64, 1))
}

pub fn grace_sys_sigint_poll() -> i64 {
    if __atomic.xchg(__mem.addr_of(g_sigint_flag), 0) != 0 { 1 } else { 0 }
}

pub fn grace_sys_sigint_disable() {
    let fp: extern "C" fn(i64) -> i64 = console_ctrl_handler
    let _ = SetConsoleCtrlHandler(fp as i64, 0)
    __atomic.store(__mem.addr_of(g_sigint_flag), 0)
}
pub fn grace_sys_exec_replace(argv: StrVec) -> i64 { let _ = argv; -1 }

// Win32 has no process-level equivalent of `rlimit` for cumulative CPU seconds
// or open descriptors, and a process cannot reliably assign itself to a
// limiting Job object. Fail closed for any non-zero quota; never pretend success.
pub fn grace_sys_set_resource_limits(
    max_rss_bytes: i64,
    max_cpu_seconds: i64,
    max_open_files: i64,
) -> i64 {
    if max_rss_bytes < 0 || max_cpu_seconds < 0 || max_open_files < 0 { return 0 }
    if max_rss_bytes == 0 && max_cpu_seconds == 0 && max_open_files == 0 { return 1 }
    0
}

fn find_in_custom_path(path_val: str, bin: str) -> str {
    if str.len(bin) == 0 || str.len(path_val) == 0 { return dup_str("") }
    if root_len(bin) != 0 || str.contains(bin, "/") || str.contains(bin, "\\") {
        return find_executable(bin)
    }
    let dirs = str.split(path_val, ";")
    var i: i64 = 0
    while i < dirs.len() {
        let raw = dirs.get(i)
        let dir = str.replace_all(raw, "\"", "")
        if str.len(dir) != 0 {
            let candidate = find_executable(grace_fs_path_join(dir, bin))
            if str.len(candidate) != 0 { return candidate }
        }
        i += 1
    }
    dup_str("")
}

fn env_key_less_ci(a: str, b: str) -> bool {
    let al = str.len(a)
    let bl = str.len(b)
    var i: i64 = 0
    while i < al && i < bl {
        var ca = str.byte_at(a, i)
        var cb = str.byte_at(b, i)
        if ca == 61 && cb == 61 { return false }
        if ca == 61 { return true }
        if cb == 61 { return false }
        if ca >= 97 && ca <= 122 { ca -= 32 }
        if cb >= 97 && cb <= 122 { cb -= 32 }
        if ca != cb { return ca < cb }
        i += 1
    }
    al < bl
}

fn build_win_env_block(entries: StrVec) -> Bytes {
    var sorted = StrVec.with_capacity(entries.len())
    var i: i64 = 0
    while i < entries.len() {
        let e = entries.get(i)
        if str.len(e) > 0 && str.contains(e, "=") {
            sorted.push(e)
        }
        i += 1
    }
    // Windows CreateProcessW expects the Unicode env block sorted case-insensitively by name.
    var s: i64 = 1
    while s < sorted.len() {
        let cur = sorted.get(s)
        var j = s
        while j > 0 && env_key_less_ci(cur, sorted.get(j - 1)) {
            sorted.set(j, sorted.get(j - 1))
            j -= 1
        }
        sorted.set(j, cur)
        s += 1
    }
    var blk = Bytes.with_capacity(sorted.len() * 64 + 4)
    i = 0
    while i < sorted.len() {
        let e = sorted.get(i)
        let w = win_utf8_to_utf16(__mem.ptr_of(e))
        if w != 0 {
            let nunits = win_wcslen(w) + 1
            var k: i64 = 0
            while k < nunits {
                blk.push_u16_le(__mem.load_u16(w, k * 2))
                k += 1
            }
            grace_free(w)
        }
        i += 1
    }
    if blk.len() == 0 {
        blk.push_u16_le(0)
    }
    blk.push_u16_le(0)
    blk
}

fn spawn_redirected_ex(app: i64, cmd: i64, env_ptr: i64, cwd_ptr: i64, flags: i64, si: i64) -> i64 {
    var size: i64 = 0
    let _ = InitializeProcThreadAttributeList(0, 1, 0, __mem.addr_of(size))
    if size <= 0 { return -1 }
    let attrs = Bytes.zeroed(size)
    let list = bytes_data(attrs)
    if win_u32(InitializeProcThreadAttributeList(list, 1, 0, __mem.addr_of(size))) == 0 { return -1 }
    let info = Bytes.zeroed(24)
    let pi = bytes_data(info)
    var proc = 0
    if win_u32(UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, si + 80, 24, 0, 0)) != 0 {
        __mem.store_i32(si, 0, 112)
        __mem.store_i32(si, 60, STARTF_USESTDHANDLES)
        __mem.store_i64(si, 104, list)
        if win_u32(CreateProcessW(app, cmd, 0, 0, 1, flags | EXTENDED_STARTUPINFO_PRESENT, env_ptr, cwd_ptr, si, pi)) != 0 {
            proc = __mem.load_i64(pi, 0)
            let main_thread = __mem.load_i64(pi, 8)
            var job: i64 = 0
            if (flags & CREATE_SUSPENDED) != 0 {
                // Join the job before the first instruction, so nothing it starts is left out
                job = CreateJobObjectW(0, 0)
                if job != 0 && win_u32(AssignProcessToJobObject(job, proc)) == 0 {
                    close_handle(job)
                    job = 0
                }
                let _ = ResumeThread(main_thread)
            }
            close_handle(main_thread)
            child_add(proc, job)
        }
    }
    DeleteProcThreadAttributeList(list)
    if proc == 0 { return -1 }
    proc
}

pub fn grace_sys_spawn_ex(
    argv: StrVec, cwd: str, env_entries: StrVec, use_custom_env: i64,
    stdin_mode: i64, stdout_mode: i64, stderr_mode: i64, new_session: i64,
    mut out_fds: Vec[i64],
) -> i64 {
    out_fds.clear(); out_fds.push(-1); out_fds.push(-1); out_fds.push(-1)
    if argv.len() <= 0 { return -1 }
    let program = argv.get(0)
    if str.len(program) == 0 || str.contains(program, "\"") { return -1 }
    if rt_core.grace_cap_proc_check(__mem.ptr_of(program)) == 0 {
        grace_trap(__mem.ptr_of("capability_denied"), __mem.ptr_of("process binary blocked by proc.allow_bins"))
    }

    var executable = dup_str("")
    if use_custom_env != 0 {
        var ei: i64 = 0
        while ei < env_entries.len() {
            let e = env_entries.get(ei)
            if str.len(e) >= 5 {
                let pfx = str.to_upper(str.slice(e, 0, 5))
                if str.eq(pfx, "PATH=") {
                    executable = find_in_custom_path(str.slice(e, 5, str.len(e)), program)
                    break
                }
            }
            ei += 1
        }
    }
    if str.len(executable) == 0 {
        executable = grace_sys_find_in_path(program)
    }

    let line = command_line(argv)
    let cmd = win_utf8_to_utf16(__mem.ptr_of(line))
    if cmd == 0 { return -1 }
    let app = wide_path(executable)
    let cwd_w = if str.len(cwd) > 0 { wide_path(cwd) } else { 0 }

    var in_r: i64 = -1; var in_w: i64 = -1
    var out_r: i64 = -1; var out_w: i64 = -1
    var err_r: i64 = -1; var err_w: i64 = -1
    var ok_pipes = true

    if stdin_mode == 2 {
        var r: i64 = 0; var w: i64 = 0
        if win_u32(CreatePipe(__mem.addr_of(r), __mem.addr_of(w), 0, 0)) != 0 {
            in_r = r; in_w = w
        } else { ok_pipes = false }
    }
    if ok_pipes && stdout_mode == 2 {
        var r: i64 = 0; var w: i64 = 0
        if win_u32(CreatePipe(__mem.addr_of(r), __mem.addr_of(w), 0, 0)) != 0 {
            out_r = r; out_w = w
        } else { ok_pipes = false }
    }
    if ok_pipes && stderr_mode == 2 {
        var r: i64 = 0; var w: i64 = 0
        if win_u32(CreatePipe(__mem.addr_of(r), __mem.addr_of(w), 0, 0)) != 0 {
            err_r = r; err_w = w
        } else { ok_pipes = false }
    }

    var proc: i64 = -1
    if ok_pipes {
        let in_src = if stdin_mode == 2 { in_r } else if stdin_mode == 1 { -1 } else { GetStdHandle(-10) }
        let out_src = if stdout_mode == 2 { out_w } else if stdout_mode == 1 { -1 } else { GetStdHandle(-11) }
        let err_src = if stderr_mode == 3 { out_src } else if stderr_mode == 2 { err_w } else if stderr_mode == 1 { -1 } else { GetStdHandle(-12) }

        let startup = Bytes.zeroed(112)
        let si = bytes_data(startup)
        if duplicate_stdio(in_src, si + 80, GENERIC_READ) &&
           duplicate_stdio(out_src, si + 88, GENERIC_WRITE) &&
           duplicate_stdio(err_src, si + 96, GENERIC_WRITE) {
            // A new session has no terminal: its programs get an unseen console of their own, so
            // they cannot take our keys, change our console or draw on it
            var flags: i64 = if new_session != 0 { CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW | CREATE_SUSPENDED } else { 0 }
            var env_blk = Bytes.new()
            var env_ptr: i64 = 0
            if use_custom_env != 0 {
                env_blk = build_win_env_block(env_entries)
                env_ptr = bytes_data(env_blk)
                flags = flags | CREATE_UNICODE_ENVIRONMENT
            }
            proc = spawn_redirected_ex(app, cmd, env_ptr, cwd_w, flags, si)
        }
        close_handle(__mem.load_i64(si, 80))
        close_handle(__mem.load_i64(si, 88))
        close_handle(__mem.load_i64(si, 96))
    }

    close_handle(in_r)
    close_handle(out_w)
    close_handle(err_w)
    grace_free(cwd_w)
    grace_free(app)
    grace_free(cmd)

    if proc <= 0 {
        close_handle(in_w)
        close_handle(out_r)
        close_handle(err_r)
        return -1
    }
    out_fds[0] = in_w
    out_fds[1] = out_r
    out_fds[2] = err_r
    proc
}

pub fn grace_sys_fd_write(fd0: i64, data: Bytes) -> i64 {
    if fd0 <= 0 { return -1 }
    let tty = tty_find(fd0)
    let fd = if tty != 0 { __mem.load_i64(tty, TTY_OUT) } else { fd0 }
    let total = data.len()
    if total == 0 { return 0 }
    var written: i64 = 0
    while written < total {
        var chunk = total - written
        if chunk > IO_CHUNK { chunk = IO_CHUNK }
        var n: i64 = 0
        if win_u32(WriteFile(fd, bytes_data(data) + written, chunk, __mem.addr_of(n), 0)) == 0 {
            return if written > 0 { written } else { -1 }
        }
        let got = win_u32(n)
        if got == 0 { break }
        written += got
    }
    written
}

pub fn grace_sys_fd_read(fd: i64, max_bytes: i64) -> Bytes {
    if fd <= 0 || max_bytes <= 0 { return Bytes.new() }
    let tty = tty_find(fd)
    if tty != 0 { return tty_read(tty, max_bytes) }
    let want = if max_bytes > 1048576 { 1048576 } else { max_bytes }
    var buf = Bytes.with_capacity(want)
    var n: i64 = 0
    let ok = win_u32(ReadFile(fd, bytes_data(buf), want, __mem.addr_of(n), 0)) != 0
    let got = win_u32(n)
    if !ok || got <= 0 {
        rt_core.grace_bytes_free(__mem.ptr_of(buf))
        return Bytes.new()
    }
    buf.set_len(got)
    buf
}

pub fn grace_sys_fd_poll_read(fd: i64, timeout_ms: i64) -> i64 {
    if fd <= 0 { return -1 }
    let tty = tty_find(fd)
    if tty != 0 { return tty_poll(tty, timeout_ms) }
    let deadline = if timeout_ms > 0 { os_monotonic_ns() + timeout_ms * 1_000_000 } else { 0 }
    while true {
        var avail: i64 = 0
        if win_u32(PeekNamedPipe(fd, 0, 0, 0, __mem.addr_of(avail), 0)) == 0 {
            return 1
        }
        if win_u32(avail) > 0 { return 1 }
        if timeout_ms == 0 { return 0 }
        if timeout_ms > 0 {
            let rem = deadline - os_monotonic_ns()
            if rem <= 0 { return 0 }
            let sl = if rem < 5_000_000 { rem } else { 5_000_000 }
            let _ = os_sleep_ns(sl)
        } else {
            let _ = os_sleep_ns(5_000_000)
        }
    }
    0
}

pub fn grace_sys_fd_close(fd: i64) {
    if fd > 0 && !tty_close(fd) { close_handle(fd) }
}

pub fn grace_sys_wait_pid(pid: i64, nohang: i64) -> i64 {
    if pid <= 0 { return -1 }
    let ms = if nohang != 0 { 0 } else { INFINITE }
    let w = win_u32(WaitForSingleObject(pid, ms))
    if nohang != 0 && w == WAIT_TIMEOUT { return -2 }
    if w != 0 { return -1 }
    var code: i64 = 0
    let ok = win_u32(GetExitCodeProcess(pid, __mem.addr_of(code))) != 0
    child_close(pid)
    if ok { win_u32(code) } else { -1 }
}

fn win_term_handle(fd: i64) -> i64 {
    if fd == 0 { return GetStdHandle(-10) }
    if fd == 1 { return GetStdHandle(-11) }
    if fd == 2 { return GetStdHandle(-12) }
    fd
}

pub fn grace_term_is_tty(fd: i64) -> i64 {
    if fd < 0 { return 0 }
    let h = win_term_handle(fd)
    if h == 0 || h == -1 { return 0 }
    var mode: i64 = 0
    if win_u32(GetConsoleMode(h, __mem.addr_of(mode))) != 0 { 1 } else { 0 }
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
    let tty = tty_find(fd)
    let h = if tty != 0 { __mem.load_i64(tty, TTY_OUT) } else { win_term_handle(if fd >= 0 { fd } else { 2 }) }
    if h != 0 && h != -1 {
        let info = Bytes.zeroed(24)
        if win_u32(GetConsoleScreenBufferInfo(h, bytes_data(info))) != 0 {
            let left = __mem.load_u16(bytes_data(info), 10)
            let top = __mem.load_u16(bytes_data(info), 12)
            let right = __mem.load_u16(bytes_data(info), 14)
            let bottom = __mem.load_u16(bytes_data(info), 16)
            let cols = right - left + 1
            let rows = bottom - top + 1
            if cols > 0 && rows > 0 {
                return (cols << 32) | rows
            }
        }
    }
    (80 << 32) | 24
}

// The console has one handle for input and one for output. An open terminal is known by its
// input handle, and this record holds the rest.
const CP_UTF8: i64 = 65001
const TTY_NEXT: i64 = 0
const TTY_IN: i64 = 8
const TTY_OUT: i64 = 16
const TTY_RAW: i64 = 24 // the input mode to keep, 0 when not raw
const TTY_HIGH: i64 = 32 // first half of a surrogate pair
const TTY_LEN: i64 = 40
const TTY_OUT_RAW: i64 = 48 // the output mode to keep
const TTY_BUF: i64 = 56
const TTY_BUF_SIZE: i64 = 1024
const TTY_EVENTS: i64 = 64 // at most this many events, of 20 bytes, at once
const ENABLE_EXTENDED_FLAGS: i64 = 0x80 // without quick edit, which keeps the mouse from us
const ENABLE_VIRTUAL_TERMINAL_INPUT: i64 = 0x200
const DISABLE_NEWLINE_AUTO_RETURN: i64 = 8
static mut g_ttys_lock: i64 = 0
static mut g_ttys: i64 = 0

fn tty_find(fd: i64) -> i64 {
    if __atomic.load(__mem.addr_of(g_ttys)) == 0 { return 0 }
    rt_core.grace_mutex_lock(__mem.addr_of(g_ttys_lock))
    var t = g_ttys
    while t != 0 && __mem.load_i64(t, TTY_IN) != fd { t = __mem.load_i64(t, TTY_NEXT) }
    rt_core.grace_mutex_unlock(__mem.addr_of(g_ttys_lock))
    t
}

fn open_console(name: str) -> i64 {
    let p = win_utf8_to_utf16(__mem.ptr_of(name))
    if p == 0 { return -1 }
    let h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, SHARE_READ_WRITE, 0, OPEN_EXISTING, 0, 0)
    grace_free(p)
    h
}

pub fn grace_term_open_tty() -> i64 {
    let input = open_console("CONIN$")
    if input == -1 { return -1 }
    let output = open_console("CONOUT$")
    if output == -1 || !os_console_utf8(output) {
        close_handle(output)
        close_handle(input)
        return -1
    }
    let t = grace_calloc(1, TTY_BUF + TTY_BUF_SIZE)
    __mem.store_i64(t, TTY_IN, input)
    __mem.store_i64(t, TTY_OUT, output)
    rt_core.grace_mutex_lock(__mem.addr_of(g_ttys_lock))
    __mem.store_i64(t, TTY_NEXT, g_ttys)
    __atomic.store(__mem.addr_of(g_ttys), t)
    rt_core.grace_mutex_unlock(__mem.addr_of(g_ttys_lock))
    input
}

fn tty_close(fd: i64) -> bool {
    let tty = tty_find(fd)
    if tty == 0 { return false }
    rt_core.grace_mutex_lock(__mem.addr_of(g_ttys_lock))
    if g_ttys == tty {
        __atomic.store(__mem.addr_of(g_ttys), __mem.load_i64(tty, TTY_NEXT))
    } else {
        var t = g_ttys
        while __mem.load_i64(t, TTY_NEXT) != tty { t = __mem.load_i64(t, TTY_NEXT) }
        __mem.store_i64(t, TTY_NEXT, __mem.load_i64(tty, TTY_NEXT))
    }
    rt_core.grace_mutex_unlock(__mem.addr_of(g_ttys_lock))
    close_handle(__mem.load_i64(tty, TTY_OUT))
    close_handle(fd)
    grace_free(tty)
    true
}

pub fn grace_term_enter_raw(fd: i64, mut saved: Bytes) -> i64 {
    saved.clear()
    let tty = tty_find(fd)
    if tty == 0 { return 0 }
    let out = __mem.load_i64(tty, TTY_OUT)
    var im: i64 = 0
    var om: i64 = 0
    if win_u32(GetConsoleMode(fd, __mem.addr_of(im))) == 0 || win_u32(GetConsoleMode(out, __mem.addr_of(om))) == 0 { return 0 }
    im = win_u32(im)
    om = win_u32(om)
    // Keys and the mouse arrive as the escape sequences other systems send. Ctrl+C is a key.
    let raw = ENABLE_EXTENDED_FLAGS | ENABLE_VIRTUAL_TERMINAL_INPUT
    if win_u32(SetConsoleMode(fd, raw)) == 0 { return 0 }
    let _ = SetConsoleMode(out, om | 5 | DISABLE_NEWLINE_AUTO_RETURN)
    __mem.store_i64(tty, TTY_OUT_RAW, om | 5 | DISABLE_NEWLINE_AUTO_RETURN)
    __mem.store_i64(tty, TTY_RAW, raw)
    saved.push_u32_le(im)
    saved.push_u32_le(om)
    1
}

pub fn grace_term_restore(fd: i64, saved: Bytes) -> i64 {
    let tty = tty_find(fd)
    if tty == 0 || saved.len() != 8 { return 0 }
    __mem.store_i64(tty, TTY_RAW, 0)
    let p = bytes_data(saved)
    let _ = SetConsoleMode(__mem.load_i64(tty, TTY_OUT), win_u32(__mem.load_i32(p, 4)))
    success(SetConsoleMode(fd, win_u32(__mem.load_i32(p, 0)) | ENABLE_EXTENDED_FLAGS))
}

fn tty_push(tty: i64, b: i64) {
    let n = __mem.load_i64(tty, TTY_LEN)
    __mem.store_u8(tty, TTY_BUF + n, b)
    __mem.store_i64(tty, TTY_LEN, n + 1)
}

fn tty_push_char(tty: i64, unit: i64) {
    let high = __mem.load_i64(tty, TTY_HIGH)
    __mem.store_i64(tty, TTY_HIGH, 0)
    var c = unit
    if unit >= 0xD800 && unit <= 0xDBFF {
        __mem.store_i64(tty, TTY_HIGH, unit)
        return
    }
    if unit >= 0xDC00 && unit <= 0xDFFF {
        if high == 0 { return }
        c = 0x10000 + ((high - 0xD800) << 10) + (unit - 0xDC00)
    }
    if c < 0x80 { tty_push(tty, c); return }
    if c < 0x800 { tty_push(tty, 0xC0 | (c >> 6)) }
    else {
        if c < 0x10000 { tty_push(tty, 0xE0 | (c >> 12)) }
        else {
            tty_push(tty, 0xF0 | (c >> 18))
            tty_push(tty, 0x80 | ((c >> 12) & 63))
        }
        tty_push(tty, 0x80 | ((c >> 6) & 63))
    }
    tty_push(tty, 0x80 | (c & 63))
}

// Takes waiting events and keeps the text in them. Returns false when the console is gone.
fn tty_take_events(tty: i64) -> bool {
    let input = __mem.load_i64(tty, TTY_IN)
    let records = Bytes.zeroed(TTY_EVENTS * 20)
    let p = bytes_data(records)
    while __mem.load_i64(tty, TTY_LEN) == 0 {
        var waiting: i64 = 0
        if win_u32(GetNumberOfConsoleInputEvents(input, __mem.addr_of(waiting))) == 0 { return false }
        if win_u32(waiting) == 0 { return true }
        var got: i64 = 0
        if win_u32(ReadConsoleInputW(input, p, TTY_EVENTS, __mem.addr_of(got))) == 0 { return false }
        var i: i64 = 0
        while i < win_u32(got) {
            let e = p + i * 20
            i += 1
            if __mem.load_u16(e, 0) != 1 { continue } // KEY_EVENT
            let unit = __mem.load_u16(e, 14)
            // Alt and digits on the number pad give their character when alt is let go
            let down = __mem.load_i32(e, 4) != 0
            if unit == 0 || (!down && __mem.load_u16(e, 10) != 18) { continue }
            var times = if down { __mem.load_u16(e, 8) } else { 1 }
            // A held key repeats; 4 bytes for every event always fit
            if times > 3 { times = 3 }
            while times > 0 { tty_push_char(tty, unit); times -= 1 }
        }
    }
    true
}

fn tty_poll(tty: i64, timeout_ms: i64) -> i64 {
    let input = __mem.load_i64(tty, TTY_IN)
    let deadline = if timeout_ms > 0 { os_monotonic_ns() + timeout_ms * 1_000_000 } else { 0 }
    while true {
        // Programs started in the same console may leave it in another mode
        let raw = __mem.load_i64(tty, TTY_RAW)
        var mode: i64 = 0
        if raw != 0 && win_u32(GetConsoleMode(input, __mem.addr_of(mode))) != 0 && win_u32(mode) != raw {
            let _ = SetConsoleMode(input, raw)
        }
        let out = __mem.load_i64(tty, TTY_OUT)
        let out_raw = __mem.load_i64(tty, TTY_OUT_RAW)
        if raw != 0 && win_u32(GetConsoleMode(out, __mem.addr_of(mode))) != 0 && win_u32(mode) != out_raw {
            let _ = SetConsoleMode(out, out_raw)
        }
        if raw != 0 && win_u32(GetConsoleOutputCP()) != CP_UTF8 { let _ = SetConsoleOutputCP(CP_UTF8) }
        if raw == 0 {
            // Lines are read by ReadConsoleW, which waits by itself
            return 1
        }
        if !tty_take_events(tty) { return 1 }
        if __mem.load_i64(tty, TTY_LEN) > 0 { return 1 }
        var wait = INFINITE
        if timeout_ms >= 0 {
            let rest = if timeout_ms > 0 { deadline - os_monotonic_ns() } else { 0 }
            if rest <= 0 { return 0 }
            wait = (rest + 999_999) / 1_000_000
        }
        let w = win_u32(WaitForSingleObject(input, wait))
        if w != 0 && w != WAIT_TIMEOUT { return 1 }
    }
    0
}

fn tty_read(tty: i64, max_bytes: i64) -> Bytes {
    if __mem.load_i64(tty, TTY_RAW) == 0 {
        let line = Bytes.zeroed(4096)
        let n = read_console(__mem.load_i64(tty, TTY_IN), bytes_data(line))
        var text = Bytes.new()
        text.push_bytes_slice(line, 0, if n < max_bytes { n } else { max_bytes })
        return text
    }
    let _ = tty_poll(tty, -1)
    let have = __mem.load_i64(tty, TTY_LEN)
    let n = if have < max_bytes { have } else { max_bytes }
    var out = Bytes.with_capacity(n)
    var i: i64 = 0
    while i < n { out.push(__mem.load_u8(tty, TTY_BUF + i)); i += 1 }
    while i < have { __mem.store_u8(tty, TTY_BUF + i - n, __mem.load_u8(tty, TTY_BUF + i)); i += 1 }
    __mem.store_i64(tty, TTY_LEN, have - n)
    out
}

pub fn grace_term_capture_start(mut fds: Vec[i64]) -> i64 {
    fds.clear()
    var r: i64 = 0
    var w: i64 = 0
    if win_u32(CreatePipe(__mem.addr_of(r), __mem.addr_of(w), 0, IO_CHUNK)) == 0 { return 0 }
    fds.push(r); fds.push(GetStdHandle(-11)); fds.push(GetStdHandle(-12))
    let _ = SetStdHandle(-11, w)
    let _ = SetStdHandle(-12, w)
    1
}

pub fn grace_term_capture_stop(read_fd: i64, saved_out: i64, saved_err: i64) {
    let w = GetStdHandle(-11)
    let _ = SetStdHandle(-11, saved_out)
    let _ = SetStdHandle(-12, saved_err)
    close_handle(w)
    close_handle(read_fd)
}
pub fn grace_sandbox_landlock_abi() -> i64 { 0 }
pub fn grace_sandbox_landlock_apply(write_roots: StrVec, allow_net: i64) -> str { let _ = write_roots; let _ = allow_net; dup_str("Landlock is Linux-only") }
