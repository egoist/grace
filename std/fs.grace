//! Grace Capability-Gated Filesystem (`std.fs`).
//!
//! All host filesystem access is statically capability-gated (`with fs.Read`, `with fs.Write`)
//! and seamlessly mockable in tests with `with fs.memory(...)`.

use std.str
use std.rt_fs_sys_time.{sql_open, sql_close, sql_size, sql_read_into}

/// Atomically creates a private directory under the system temporary directory.
/// Returns the path, or an empty string if creation fails. The caller owns
/// the directory and can release it with `remove_all`.
pub fn make_temp_dir(prefix: str) -> str with fs.Write {
    __rt.fs_make_temp_dir(prefix)
}

/// Reads entire UTF-8 file at `path`.
pub fn read_text(path: str) -> str with fs.Read {
    __rt.fs_read_text(path)
}

/// Reads entire raw file at `path` into owned `Bytes`.
pub fn read_bytes(path: str) -> Bytes with fs.Read {
    __rt.fs_read_bytes(path)
}

/// Reads at most `max_bytes` from the start of `path` into owned `Bytes`.
/// Avoids reading entire multi-megabyte files when probing magic bytes or NULs.
pub fn read_head(path: str, max_bytes: i64) -> Bytes with fs.Read {
    __rt.fs_read_head(path, max_bytes)
}

/// Reads UTF-8 file at `path` and returns its lines as a `StrVec`.
pub fn read_lines(path: str) -> StrVec with fs.Read {
    __rt.fs_read_lines(path)
}

/// Writes `content` to `path` (creating or truncating).
pub fn write_text(path: str, content: str) -> bool with fs.Write {
    __rt.fs_write_text(path, content)
}

/// Writes raw `Bytes` buffer `content` to `path`.
pub fn write_bytes(path: str, content: Bytes) -> bool with fs.Write {
    __rt.fs_write_bytes(path, content)
}

/// Appends UTF-8 `content` to the end of file at `path` (creating if missing).
pub fn append_text(path: str, content: str) -> bool with fs.Write {
    __rt.fs_append_text(path, content)
}

/// Returns `true` if a file or directory exists at `path`.
pub fn exists(path: str) -> bool with fs.Read {
    __rt.fs_exists(path)
}

/// Returns byte size of file at `path`, or `-1` if missing.
pub fn file_size(path: str) -> i64 with fs.Read {
    __rt.fs_file_size(path)
}

/// Removes file at `path`; returns `true` on success.
pub fn remove(path: str) -> bool with fs.Write {
    __rt.fs_remove(path)
}

/// Recursively removes a file or directory tree.
pub fn remove_all(path: str) -> bool with fs.Write {
    __rt.fs_remove_all(path)
}

/// Recursively creates directory tree at `path`; returns `true` on success.
pub fn mkdir_all(path: str) -> bool with fs.Write {
    __rt.fs_mkdir_all(path)
}

/// Copies a binary or text file from `src` to `dst`; returns `true` on success.
pub fn copy_file(src: str, dst: str) -> bool with fs.Read + fs.Write {
    __rt.fs_copy_file(src, dst)
}

/// Returns `true` if `path` is a regular file.
pub fn is_file(path: str) -> bool with fs.Read {
    __rt.fs_is_file(path)
}

/// Returns `true` if `path` is a directory.
pub fn is_dir(path: str) -> bool with fs.Read {
    __rt.fs_is_dir(path)
}

/// Returns last modification time in Unix seconds (or 0 if missing).
pub fn mtime_sec(path: str) -> i64 with fs.Read {
    __rt.fs_mtime_sec(path)
}

/// Atomically renames `from` to `to`.
pub fn rename(from: str, to: str) -> bool with fs.Write {
    __rt.fs_rename(from, to)
}

/// Creates a hard link `dst` pointing to `src`.
pub fn hard_link(src: str, dst: str) -> bool with fs.Write {
    __rt.fs_hard_link(src, dst)
}

/// Marks `path` executable (`0755`).
pub fn chmod_exec(path: str) -> bool with fs.Write {
    __rt.fs_chmod_exec(path)
}

/// Returns sorted entry names inside directory `path`.
pub fn list_dir(path: str) -> StrVec with fs.Read {
    __rt.fs_list_dir(path)
}

/// Recursively walks `root` and returns sorted file paths as an owned `StrVec`.
pub fn walk_dir(root: str) -> StrVec with fs.Read {
    __rt.fs_walk_dir(root)
}

/// Resolves `path` to an absolute filesystem path, following links for as much of it as exists.
/// On Linux and macOS, a dangling symlink resolves to its missing target (where a write through it
/// would create the file). Returns `""` on link loops, when resolving exceeds the OS link limit
/// (`> 40` symlinks on Linux, `ELOOP` or `> 32` dangling links on macOS,
/// `ERROR_CANT_RESOLVE_FILENAME` on Windows), or on Windows when a path traverses any link or
/// junction whose target cannot be opened (including dangling links).
pub fn abs_path(path: str) -> str with fs.Read {
    __rt.fs_abs_path(path)
}

/// Matches `text` against a glob `pattern` supporting `*`, `**`, `?`, and `[a-z]`.
pub fn glob_match(pattern: str, text: str) -> bool {
    __rt.fs_glob_match(pattern, text)
}

/// Returns parent directory of `path`.
pub fn path_parent(path: str) -> str {
    __rt.fs_path_parent(path)
}

/// Returns filename stem without extension.
pub fn path_stem(path: str) -> str {
    __rt.fs_path_stem(path)
}

/// Returns file extension without leading dot.
pub fn path_ext(path: str) -> str {
    __rt.fs_path_ext(path)
}

/// Joins two path segments.
pub fn path_join(a: str, b: str) -> str {
    __rt.fs_path_join(a, b)
}

/// Acquires a non-blocking advisory file lock, creating `path` if needed.
/// Uses `flock`/`fcntl` on POSIX and `LockFileEx` on Windows.
/// Returns a descriptor `>= 0` on success or `-1` when the lock is held or
/// unsupported (Web). Release with `unlock_file(fd)`.
pub fn lock_file(path: str, exclusive: bool) -> i64 with fs.Read + fs.Write {
    __rt.fs_open_lock(path, exclusive)
}

/// Releases a file lock and closes the descriptor returned by `lock_file`.
pub fn unlock_file(fd: i64) with fs.Write {
    __rt.fs_unlock_lock(fd)
}

/// A filesystem capability attenuated to a single directory subtree.
///
/// `DirCap` rejects absolute paths, Windows drive prefixes and `..` segments
/// lexically, and on POSIX holds an open directory fd so every traversal uses
/// `openat(..., O_NOFOLLOW)`. Symlinks inside the root cannot escape it. Call
/// `close()` when done to release the descriptor. Windows/Web fall back to the
/// lexical checks only.
pub struct DirCap {
    root: str,
    dirfd: i64,
}

/// Returns a directory-scoped capability rooted at `root`.
pub fn dir(root: str) -> DirCap with fs.Read {
    var abs = abs_path(root)
    while str.len(abs) > 1 && (str.ends_with(abs, "/") || str.ends_with(abs, "\\")) {
        if str.len(abs) == 3 && str.byte_at(abs, 1) == 58 { break }
        abs = str.slice(abs, 0, str.len(abs) - 1)
    }
    DirCap { root: abs, dirfd: __rt.fs_dir_open(abs) }
}

impl DirCap {
    /// Releases the underlying directory descriptor (no-op on Windows/Web).
    pub fn close(self) with fs.Read {
        if self.dirfd >= 0 { __rt.fs_dir_close(self.dirfd) }
    }

    /// Resolves `rel` inside this capability, or returns `""` if it escapes.
    pub fn resolve(self, rel: str) -> str with fs.Read {
        if str.len(self.root) == 0 || str.len(rel) == 0 { return "" }
        if str.starts_with(rel, "/") || str.starts_with(rel, "\\") { return "" }
        if str.len(rel) >= 2 && str.byte_at(rel, 1) == 58 { return "" }
        let norm_rel = str.replace_all(rel, "\\", "/")
        let parts = str.split(norm_rel, "/")
        var i = 0
        while i < parts.len() {
            if str.eq(parts.get(i), "..") { return "" }
            i += 1
        }
        let resolved = abs_path(path_join(self.root, rel))
        let norm_root = str.replace_all(self.root, "\\", "/")
        let norm_resolved = str.replace_all(resolved, "\\", "/")
        let prefix = if str.ends_with(norm_root, "/") { norm_root } else { norm_root + "/" }
        if str.eq(norm_resolved, norm_root) || !str.starts_with(norm_resolved, prefix) { return "" }
        resolved
    }

    /// Reads a UTF-8 file relative to this capability root.
    pub fn read_text(self, rel: str) -> str with fs.Read {
        if str.len(self.resolve(rel)) == 0 { return "" }
        if self.dirfd >= 0 { return __rt.fs_dir_read_text(self.dirfd, rel) }
        read_text(self.resolve(rel))
    }

    /// Reads raw bytes relative to this capability root.
    pub fn read_bytes(self, rel: str) -> Bytes with fs.Read {
        if str.len(self.resolve(rel)) == 0 { return Bytes.new() }
        if self.dirfd >= 0 { return __rt.fs_dir_read_bytes(self.dirfd, rel) }
        read_bytes(self.resolve(rel))
    }

    /// Returns `true` if `rel` exists inside this capability root.
    pub fn exists(self, rel: str) -> bool with fs.Read {
        if str.len(self.resolve(rel)) == 0 { return false }
        if self.dirfd >= 0 { return __rt.fs_dir_exists(self.dirfd, rel) != 0 }
        exists(self.resolve(rel))
    }

    /// Writes UTF-8 `content` to `rel`; returns `false` if `rel` escapes.
    pub fn write_text(self, rel: str, content: str) -> bool with fs.Read + fs.Write {
        if str.len(self.resolve(rel)) == 0 { return false }
        if self.dirfd >= 0 { return __rt.fs_dir_write_text(self.dirfd, rel, content) != 0 }
        write_text(self.resolve(rel), content)
    }

    /// Creates a directory (and missing parents) relative to this capability root.
    pub fn mkdir(self, rel: str) -> bool with fs.Read + fs.Write {
        if str.len(self.resolve(rel)) == 0 { return false }
        if self.dirfd >= 0 { return __rt.fs_dir_mkdir(self.dirfd, rel) != 0 }
        mkdir_all(self.resolve(rel))
    }

    /// Lists a directory relative to this capability root.
    pub fn list_dir(self, rel: str) -> StrVec with fs.Read {
        if str.len(self.resolve(rel)) == 0 { return StrVec.new() }
        if self.dirfd >= 0 { return __rt.fs_dir_list(self.dirfd, rel) }
        list_dir(self.resolve(rel))
    }

    /// Removes a file relative to this capability root.
    pub fn remove(self, rel: str) -> bool with fs.Read + fs.Write {
        if str.len(self.resolve(rel)) == 0 { return false }
        if self.dirfd >= 0 { return __rt.fs_dir_remove(self.dirfd, rel) != 0 }
        remove(self.resolve(rel))
    }
}

/// Directory entry kind returned by `read_dir_entries`.
pub const ENTRY_OTHER: i64 = 0
/// Regular file entry kind.
pub const ENTRY_FILE: i64  = 1
/// Directory entry kind.
pub const ENTRY_DIR: i64   = 2
/// Symbolic link entry kind.
pub const ENTRY_LINK: i64  = 3

/// Typed directory listing backed by POSIX `d_type` (avoids per-entry `stat`).
pub struct DirEntries {
    pub names: StrVec,
    pub kinds: Bytes,
}

impl DirEntries {
    /// Returns the number of entries in this listing.
    pub fn len(self) -> i64 { self.names.len() }

    /// Returns the entry name at index `i`.
    pub fn name(self, i: i64) -> str { self.names.get(i) }

    /// Returns the `ENTRY_*` kind at index `i`.
    pub fn kind(self, i: i64) -> i64 { self.kinds[i] }

    /// Returns `true` if entry `i` is a regular file.
    pub fn is_file(self, i: i64) -> bool { self.kinds[i] == ENTRY_FILE }

    /// Returns `true` if entry `i` is a directory.
    pub fn is_dir(self, i: i64) -> bool { self.kinds[i] == ENTRY_DIR }

    /// Returns `true` if entry `i` is a symbolic link.
    pub fn is_symlink(self, i: i64) -> bool { self.kinds[i] == ENTRY_LINK }
}

/// Sets POSIX file permission bits (e.g. `0o600`, `0o755`) on `path`.
pub fn chmod(path: str, mode: i64) -> bool with fs.Write {
    __rt.fs_chmod(path, mode) != 0
}

/// Writes UTF-8 text to `path` with explicit POSIX permission bits `mode`.
pub fn write_text_mode(path: str, content: str, mode: i64) -> bool with fs.Write {
    __rt.fs_write_text_mode(path, content, mode) != 0
}

/// Writes raw bytes to `path` with explicit POSIX permission bits `mode`.
pub fn write_bytes_mode(path: str, content: Bytes, mode: i64) -> bool with fs.Write {
    __rt.fs_write_bytes_mode(path, content, mode) != 0
}

/// Creates a symbolic link at `link_path` pointing to `target`.
pub fn symlink(target: str, link_path: str) -> bool with fs.Write {
    __rt.fs_symlink(target, link_path) != 0
}

/// Reads the target of symbolic link `path`, or `""` on error.
pub fn readlink(path: str) -> str with fs.Read {
    __rt.fs_readlink(path)
}

/// Returns `true` if `path` exists as a symbolic link (does not follow links).
pub fn is_symlink(path: str) -> bool with fs.Read {
    __rt.fs_is_symlink(path) != 0
}

/// Returns `true` if `path` is an executable regular file.
pub fn is_executable(path: str) -> bool with fs.Read {
    __rt.fs_is_executable(path) != 0
}

/// Returns modification time of `path` in Unix nanoseconds, or `0` on error.
pub fn mtime_ns(path: str) -> i64 with fs.Read {
    __rt.fs_mtime_ns(path)
}

/// Names the file or directory that `path` leads to, whatever it is called there: two paths with
/// the same `file_id` are one file, also through hard links, network shares of this machine and
/// second mounts. Empty when nothing is there.
pub fn file_id(path: str) -> str with fs.Read {
    var v = Vec[i64].zeroed(3)
    if !__rt.fs_identity(path, mut v) { return "" }
    str.from_i64(v[0]) + ":" + str.from_i64(v[1])
}

/// Number of hard links to the file `path` leads to, or `0` when nothing is there.
pub fn link_count(path: str) -> i64 with fs.Read {
    var v = Vec[i64].zeroed(3)
    if __rt.fs_identity(path, mut v) { v[2] } else { 0 }
}

/// Resolves `path` to a canonical absolute path expanding symlinks (alias of `abs_path`).
/// Never returns a path that still names an unexpanded link: on Linux and macOS, dangling links
/// resolve to their missing target, and returns `""` on link loops or past the OS link limit
/// (`> 40` symlinks on Linux, `ELOOP` or `> 32` dangling links on macOS); on Windows, returns `""`
/// on link loops, past the reparse limit (`ERROR_CANT_RESOLVE_FILENAME`), or for any link or
/// junction that cannot be opened (such as one with a missing target). To confine a write, check
/// that the result is inside the root and write to the result; `""` is never inside.
pub fn realpath(path: str) -> str with fs.Read {
    abs_path(path)
}

/// Lists directory `path` with entry kinds (`ENTRY_FILE`, `ENTRY_DIR`, `ENTRY_LINK`)
/// directly from `d_type`, avoiding per-entry `stat()` syscalls.
pub fn read_dir_entries(path: str) -> DirEntries with fs.Read {
    var names = StrVec.with_capacity(32)
    var kinds = Bytes.with_capacity(32)
    let _ = __rt.fs_read_dir_typed(path, mut names, mut kinds)
    DirEntries { names: names, kinds: kinds }
}

/// Opens an existing file read-only and returns a raw handle (`< 0` on error).
/// Close it with `close_fd`.
pub fn open_readonly(path: str) -> i64 with fs.Read {
    sql_open(path, 0)
}

/// Closes a raw handle returned by `open_readonly`.
pub fn close_fd(fd: i64) {
    sql_close(fd)
}

/// Returns the byte length of the open file handle (`-1` on error).
pub fn fd_size(fd: i64) -> i64 with fs.Read {
    sql_size(fd)
}

/// Reads `n` bytes starting at byte offset `off` from `fd` directly into `out`
/// (replacing its contents and reusing its existing capacity).
pub fn read_at_into(fd: i64, off: i64, n: i64, mut out: Bytes) -> bool with fs.Read {
    sql_read_into(fd, off, n, mut out)
}
