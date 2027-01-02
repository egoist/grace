# `std.fs`

```grace
use std.fs
```

Grace Capability-Gated Filesystem (`std.fs`).

All host filesystem access is statically capability-gated (`with fs.Read`, `with fs.Write`)
and seamlessly mockable in tests with `with fs.memory(...)`.

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/fs.grace)

## Types & Structs

### `DirCap` · [L174](https://github.com/egoist/grace/blob/master/std/fs.grace#L174)

```grace
pub struct DirCap {
    root: str,
    dirfd: i64,
}
```

A filesystem capability attenuated to a single directory subtree.

`DirCap` rejects absolute paths, Windows drive prefixes and `..` segments
lexically, and on POSIX holds an open directory fd so every traversal uses
`openat(..., O_NOFOLLOW)`. Symlinks inside the root cannot escape it. Call
`close()` when done to release the descriptor. Windows/Web fall back to the
lexical checks only.

### `DirEntries` · [L275](https://github.com/egoist/grace/blob/master/std/fs.grace#L275)

```grace
pub struct DirEntries {
    pub names: StrVec,
    pub kinds: Bytes,
}
```

Typed directory listing backed by POSIX `d_type` (avoids per-entry `stat`).

## Constants

### `ENTRY_OTHER` · [L266](https://github.com/egoist/grace/blob/master/std/fs.grace#L266)

```grace
pub const ENTRY_OTHER: i64 = 0
```

Directory entry kind returned by `read_dir_entries`.

### `ENTRY_FILE` · [L268](https://github.com/egoist/grace/blob/master/std/fs.grace#L268)

```grace
pub const ENTRY_FILE: i64  = 1
```

Regular file entry kind.

### `ENTRY_DIR` · [L270](https://github.com/egoist/grace/blob/master/std/fs.grace#L270)

```grace
pub const ENTRY_DIR: i64   = 2
```

Directory entry kind.

### `ENTRY_LINK` · [L272](https://github.com/egoist/grace/blob/master/std/fs.grace#L272)

```grace
pub const ENTRY_LINK: i64  = 3
```

Symbolic link entry kind.

## Functions

### `make_temp_dir` · [L12](https://github.com/egoist/grace/blob/master/std/fs.grace#L12)

```grace
pub fn make_temp_dir(prefix: str) -> str with fs.Write
```

**Effects:** `with fs.Write`

Atomically creates a private directory under the system temporary directory.
Returns the path, or an empty string if creation fails. The caller owns
the directory and can release it with `remove_all`.

### `read_text` · [L17](https://github.com/egoist/grace/blob/master/std/fs.grace#L17)

```grace
pub fn read_text(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Reads entire UTF-8 file at `path`.

### `read_bytes` · [L22](https://github.com/egoist/grace/blob/master/std/fs.grace#L22)

```grace
pub fn read_bytes(path: str) -> Bytes with fs.Read
```

**Effects:** `with fs.Read`

Reads entire raw file at `path` into owned `Bytes`.

### `read_head` · [L28](https://github.com/egoist/grace/blob/master/std/fs.grace#L28)

```grace
pub fn read_head(path: str, max_bytes: i64) -> Bytes with fs.Read
```

**Effects:** `with fs.Read`

Reads at most `max_bytes` from the start of `path` into owned `Bytes`.
Avoids reading entire multi-megabyte files when probing magic bytes or NULs.

### `read_lines` · [L33](https://github.com/egoist/grace/blob/master/std/fs.grace#L33)

```grace
pub fn read_lines(path: str) -> StrVec with fs.Read
```

**Effects:** `with fs.Read`

Reads UTF-8 file at `path` and returns its lines as a `StrVec`.

### `write_text` · [L38](https://github.com/egoist/grace/blob/master/std/fs.grace#L38)

```grace
pub fn write_text(path: str, content: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes `content` to `path` (creating or truncating).

### `write_bytes` · [L43](https://github.com/egoist/grace/blob/master/std/fs.grace#L43)

```grace
pub fn write_bytes(path: str, content: Bytes) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes raw `Bytes` buffer `content` to `path`.

### `append_text` · [L48](https://github.com/egoist/grace/blob/master/std/fs.grace#L48)

```grace
pub fn append_text(path: str, content: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Appends UTF-8 `content` to the end of file at `path` (creating if missing).

### `exists` · [L53](https://github.com/egoist/grace/blob/master/std/fs.grace#L53)

```grace
pub fn exists(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if a file or directory exists at `path`.

### `file_size` · [L58](https://github.com/egoist/grace/blob/master/std/fs.grace#L58)

```grace
pub fn file_size(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Returns byte size of file at `path`, or `-1` if missing.

### `remove` · [L63](https://github.com/egoist/grace/blob/master/std/fs.grace#L63)

```grace
pub fn remove(path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Removes file at `path`; returns `true` on success.

### `remove_all` · [L68](https://github.com/egoist/grace/blob/master/std/fs.grace#L68)

```grace
pub fn remove_all(path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Recursively removes a file or directory tree.

### `mkdir_all` · [L73](https://github.com/egoist/grace/blob/master/std/fs.grace#L73)

```grace
pub fn mkdir_all(path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Recursively creates directory tree at `path`; returns `true` on success.

### `copy_file` · [L78](https://github.com/egoist/grace/blob/master/std/fs.grace#L78)

```grace
pub fn copy_file(src: str, dst: str) -> bool with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Copies a binary or text file from `src` to `dst`; returns `true` on success.

### `is_file` · [L83](https://github.com/egoist/grace/blob/master/std/fs.grace#L83)

```grace
pub fn is_file(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `path` is a regular file.

### `is_dir` · [L88](https://github.com/egoist/grace/blob/master/std/fs.grace#L88)

```grace
pub fn is_dir(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `path` is a directory.

### `mtime_sec` · [L93](https://github.com/egoist/grace/blob/master/std/fs.grace#L93)

```grace
pub fn mtime_sec(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Returns last modification time in Unix seconds (or 0 if missing).

### `rename` · [L98](https://github.com/egoist/grace/blob/master/std/fs.grace#L98)

```grace
pub fn rename(from: str, to: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Atomically renames `from` to `to`.

### `hard_link` · [L103](https://github.com/egoist/grace/blob/master/std/fs.grace#L103)

```grace
pub fn hard_link(src: str, dst: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Creates a hard link `dst` pointing to `src`.

### `chmod_exec` · [L108](https://github.com/egoist/grace/blob/master/std/fs.grace#L108)

```grace
pub fn chmod_exec(path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Marks `path` executable (`0755`).

### `list_dir` · [L113](https://github.com/egoist/grace/blob/master/std/fs.grace#L113)

```grace
pub fn list_dir(path: str) -> StrVec with fs.Read
```

**Effects:** `with fs.Read`

Returns sorted entry names inside directory `path`.

### `walk_dir` · [L118](https://github.com/egoist/grace/blob/master/std/fs.grace#L118)

```grace
pub fn walk_dir(root: str) -> StrVec with fs.Read
```

**Effects:** `with fs.Read`

Recursively walks `root` and returns sorted file paths as an owned `StrVec`.

### `abs_path` · [L125](https://github.com/egoist/grace/blob/master/std/fs.grace#L125)

```grace
pub fn abs_path(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Resolves `path` to an absolute filesystem path.
Returns `""` on link loops or when resolving `path` exceeds the OS link limit
(`> 40` symlinks on Linux, `ELOOP` on macOS, `ERROR_CANT_RESOLVE_FILENAME` on Windows).

### `glob_match` · [L130](https://github.com/egoist/grace/blob/master/std/fs.grace#L130)

```grace
pub fn glob_match(pattern: str, text: str) -> bool
```

Matches `text` against a glob `pattern` supporting `*`, `**`, `?`, and `[a-z]`.

### `path_parent` · [L135](https://github.com/egoist/grace/blob/master/std/fs.grace#L135)

```grace
pub fn path_parent(path: str) -> str
```

Returns parent directory of `path`.

### `path_stem` · [L140](https://github.com/egoist/grace/blob/master/std/fs.grace#L140)

```grace
pub fn path_stem(path: str) -> str
```

Returns filename stem without extension.

### `path_ext` · [L145](https://github.com/egoist/grace/blob/master/std/fs.grace#L145)

```grace
pub fn path_ext(path: str) -> str
```

Returns file extension without leading dot.

### `path_join` · [L150](https://github.com/egoist/grace/blob/master/std/fs.grace#L150)

```grace
pub fn path_join(a: str, b: str) -> str
```

Joins two path segments.

### `lock_file` · [L158](https://github.com/egoist/grace/blob/master/std/fs.grace#L158)

```grace
pub fn lock_file(path: str, exclusive: bool) -> i64 with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Acquires a non-blocking advisory file lock, creating `path` if needed.
Uses `flock`/`fcntl` on POSIX and `LockFileEx` on Windows.
Returns a descriptor `>= 0` on success or `-1` when the lock is held or
unsupported (Web). Release with `unlock_file(fd)`.

### `unlock_file` · [L163](https://github.com/egoist/grace/blob/master/std/fs.grace#L163)

```grace
pub fn unlock_file(fd: i64) with fs.Write
```

**Effects:** `with fs.Write`

Releases a file lock and closes the descriptor returned by `lock_file`.

### `dir` · [L180](https://github.com/egoist/grace/blob/master/std/fs.grace#L180)

```grace
pub fn dir(root: str) -> DirCap with fs.Read
```

**Effects:** `with fs.Read`

Returns a directory-scoped capability rooted at `root`.

### `chmod` · [L301](https://github.com/egoist/grace/blob/master/std/fs.grace#L301)

```grace
pub fn chmod(path: str, mode: i64) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Sets POSIX file permission bits (e.g. `0o600`, `0o755`) on `path`.

### `write_text_mode` · [L306](https://github.com/egoist/grace/blob/master/std/fs.grace#L306)

```grace
pub fn write_text_mode(path: str, content: str, mode: i64) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes UTF-8 text to `path` with explicit POSIX permission bits `mode`.

### `write_bytes_mode` · [L311](https://github.com/egoist/grace/blob/master/std/fs.grace#L311)

```grace
pub fn write_bytes_mode(path: str, content: Bytes, mode: i64) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes raw bytes to `path` with explicit POSIX permission bits `mode`.

### `symlink` · [L316](https://github.com/egoist/grace/blob/master/std/fs.grace#L316)

```grace
pub fn symlink(target: str, link_path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Creates a symbolic link at `link_path` pointing to `target`.

### `readlink` · [L321](https://github.com/egoist/grace/blob/master/std/fs.grace#L321)

```grace
pub fn readlink(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Reads the target of symbolic link `path`, or `""` on error.

### `is_symlink` · [L326](https://github.com/egoist/grace/blob/master/std/fs.grace#L326)

```grace
pub fn is_symlink(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `path` exists as a symbolic link (does not follow links).

### `is_executable` · [L331](https://github.com/egoist/grace/blob/master/std/fs.grace#L331)

```grace
pub fn is_executable(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `path` is an executable regular file.

### `mtime_ns` · [L336](https://github.com/egoist/grace/blob/master/std/fs.grace#L336)

```grace
pub fn mtime_ns(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Returns modification time of `path` in Unix nanoseconds, or `0` on error.

### `file_id` · [L343](https://github.com/egoist/grace/blob/master/std/fs.grace#L343)

```grace
pub fn file_id(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Names the file or directory that `path` leads to, whatever it is called there: two paths with
the same `file_id` are one file, also through hard links, network shares of this machine and
second mounts. Empty when nothing is there.

### `link_count` · [L350](https://github.com/egoist/grace/blob/master/std/fs.grace#L350)

```grace
pub fn link_count(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Number of hard links to the file `path` leads to, or `0` when nothing is there.

### `realpath` · [L359](https://github.com/egoist/grace/blob/master/std/fs.grace#L359)

```grace
pub fn realpath(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Resolves `path` to a canonical absolute path expanding symlinks (alias of `abs_path`).
Returns `""` rather than a path still naming an unexpanded link on link loops or when
resolving `path` exceeds the OS link limit (`> 40` symlinks on Linux, `ELOOP` on macOS,
`ERROR_CANT_RESOLVE_FILENAME` on Windows).

### `read_dir_entries` · [L365](https://github.com/egoist/grace/blob/master/std/fs.grace#L365)

```grace
pub fn read_dir_entries(path: str) -> DirEntries with fs.Read
```

**Effects:** `with fs.Read`

Lists directory `path` with entry kinds (`ENTRY_FILE`, `ENTRY_DIR`, `ENTRY_LINK`)
directly from `d_type`, avoiding per-entry `stat()` syscalls.

### `open_readonly` · [L374](https://github.com/egoist/grace/blob/master/std/fs.grace#L374)

```grace
pub fn open_readonly(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Opens an existing file read-only and returns a raw handle (`< 0` on error).
Close it with `close_fd`.

### `close_fd` · [L379](https://github.com/egoist/grace/blob/master/std/fs.grace#L379)

```grace
pub fn close_fd(fd: i64)
```

Closes a raw handle returned by `open_readonly`.

### `fd_size` · [L384](https://github.com/egoist/grace/blob/master/std/fs.grace#L384)

```grace
pub fn fd_size(fd: i64) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Returns the byte length of the open file handle (`-1` on error).

### `read_at_into` · [L390](https://github.com/egoist/grace/blob/master/std/fs.grace#L390)

```grace
pub fn read_at_into(fd: i64, off: i64, n: i64, mut out: Bytes) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Reads `n` bytes starting at byte offset `off` from `fd` directly into `out`
(replacing its contents and reusing its existing capacity).

## Methods

### `DirCap.close` · [L191](https://github.com/egoist/grace/blob/master/std/fs.grace#L191)

```grace
pub fn close(self) with fs.Read
```

**Effects:** `with fs.Read`

Releases the underlying directory descriptor (no-op on Windows/Web).

### `DirCap.resolve` · [L196](https://github.com/egoist/grace/blob/master/std/fs.grace#L196)

```grace
pub fn resolve(self, rel: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Resolves `rel` inside this capability, or returns `""` if it escapes.

### `DirCap.read_text` · [L216](https://github.com/egoist/grace/blob/master/std/fs.grace#L216)

```grace
pub fn read_text(self, rel: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Reads a UTF-8 file relative to this capability root.

### `DirCap.read_bytes` · [L223](https://github.com/egoist/grace/blob/master/std/fs.grace#L223)

```grace
pub fn read_bytes(self, rel: str) -> Bytes with fs.Read
```

**Effects:** `with fs.Read`

Reads raw bytes relative to this capability root.

### `DirCap.exists` · [L230](https://github.com/egoist/grace/blob/master/std/fs.grace#L230)

```grace
pub fn exists(self, rel: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `rel` exists inside this capability root.

### `DirCap.write_text` · [L237](https://github.com/egoist/grace/blob/master/std/fs.grace#L237)

```grace
pub fn write_text(self, rel: str, content: str) -> bool with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Writes UTF-8 `content` to `rel`; returns `false` if `rel` escapes.

### `DirCap.mkdir` · [L244](https://github.com/egoist/grace/blob/master/std/fs.grace#L244)

```grace
pub fn mkdir(self, rel: str) -> bool with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Creates a directory (and missing parents) relative to this capability root.

### `DirCap.list_dir` · [L251](https://github.com/egoist/grace/blob/master/std/fs.grace#L251)

```grace
pub fn list_dir(self, rel: str) -> StrVec with fs.Read
```

**Effects:** `with fs.Read`

Lists a directory relative to this capability root.

### `DirCap.remove` · [L258](https://github.com/egoist/grace/blob/master/std/fs.grace#L258)

```grace
pub fn remove(self, rel: str) -> bool with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Removes a file relative to this capability root.

### `DirEntries.len` · [L282](https://github.com/egoist/grace/blob/master/std/fs.grace#L282)

```grace
pub fn len(self) -> i64
```

Returns the number of entries in this listing.

### `DirEntries.name` · [L285](https://github.com/egoist/grace/blob/master/std/fs.grace#L285)

```grace
pub fn name(self, i: i64) -> str
```

Returns the entry name at index `i`.

### `DirEntries.kind` · [L288](https://github.com/egoist/grace/blob/master/std/fs.grace#L288)

```grace
pub fn kind(self, i: i64) -> i64
```

Returns the `ENTRY_*` kind at index `i`.

### `DirEntries.is_file` · [L291](https://github.com/egoist/grace/blob/master/std/fs.grace#L291)

```grace
pub fn is_file(self, i: i64) -> bool
```

Returns `true` if entry `i` is a regular file.

### `DirEntries.is_dir` · [L294](https://github.com/egoist/grace/blob/master/std/fs.grace#L294)

```grace
pub fn is_dir(self, i: i64) -> bool
```

Returns `true` if entry `i` is a directory.

### `DirEntries.is_symlink` · [L297](https://github.com/egoist/grace/blob/master/std/fs.grace#L297)

```grace
pub fn is_symlink(self, i: i64) -> bool
```

Returns `true` if entry `i` is a symbolic link.

