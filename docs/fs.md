# `fs`

```grace
use fs
```

Grace Capability-Gated Filesystem (`std.fs`).

All host filesystem access is statically capability-gated (`with fs.Read`, `with fs.Write`)
and seamlessly mockable in tests with `with fs.memory(...)`.

## Types & Structs

### `DirCap`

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

### `DirEntries`

```grace
pub struct DirEntries {
    pub names: StrVec,
    pub kinds: Bytes,
}
```

Typed directory listing backed by POSIX `d_type` (avoids per-entry `stat`).

## Constants

### `ENTRY_OTHER`

```grace
pub const ENTRY_OTHER: i64 = 0
```

Directory entry kind returned by `read_dir_entries`.

### `ENTRY_FILE`

```grace
pub const ENTRY_FILE: i64  = 1
```

Regular file entry kind.

### `ENTRY_DIR`

```grace
pub const ENTRY_DIR: i64   = 2
```

Directory entry kind.

### `ENTRY_LINK`

```grace
pub const ENTRY_LINK: i64  = 3
```

Symbolic link entry kind.

## Functions

### `make_temp_dir`

```grace
pub fn make_temp_dir(prefix: str) -> str with fs.Write
```

**Effects:** `with fs.Write`

Atomically creates a private directory under the system temporary directory.
Returns the path, or an empty string if creation fails. The caller owns
the directory and can release it with `remove_all`.

### `read_text`

```grace
pub fn read_text(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Reads entire UTF-8 file at `path`.

### `read_bytes`

```grace
pub fn read_bytes(path: str) -> Bytes with fs.Read
```

**Effects:** `with fs.Read`

Reads entire raw file at `path` into owned `Bytes`.

### `read_head`

```grace
pub fn read_head(path: str, max_bytes: i64) -> Bytes with fs.Read
```

**Effects:** `with fs.Read`

Reads at most `max_bytes` from the start of `path` into owned `Bytes`.
Avoids reading entire multi-megabyte files when probing magic bytes or NULs.

### `read_lines`

```grace
pub fn read_lines(path: str) -> StrVec with fs.Read
```

**Effects:** `with fs.Read`

Reads UTF-8 file at `path` and returns its lines as a `StrVec`.

### `write_text`

```grace
pub fn write_text(path: str, content: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes `content` to `path` (creating or truncating).

### `write_bytes`

```grace
pub fn write_bytes(path: str, content: Bytes) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes raw `Bytes` buffer `content` to `path`.

### `append_text`

```grace
pub fn append_text(path: str, content: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Appends UTF-8 `content` to the end of file at `path` (creating if missing).

### `exists`

```grace
pub fn exists(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if a file or directory exists at `path`.

### `file_size`

```grace
pub fn file_size(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Returns byte size of file at `path`, or `-1` if missing.

### `remove`

```grace
pub fn remove(path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Removes file at `path`; returns `true` on success.

### `remove_all`

```grace
pub fn remove_all(path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Recursively removes a file or directory tree.

### `mkdir_all`

```grace
pub fn mkdir_all(path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Recursively creates directory tree at `path`; returns `true` on success.

### `copy_file`

```grace
pub fn copy_file(src: str, dst: str) -> bool with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Copies a binary or text file from `src` to `dst`; returns `true` on success.

### `is_file`

```grace
pub fn is_file(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `path` is a regular file.

### `is_dir`

```grace
pub fn is_dir(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `path` is a directory.

### `mtime_sec`

```grace
pub fn mtime_sec(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Returns last modification time in Unix seconds (or 0 if missing).

### `rename`

```grace
pub fn rename(from: str, to: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Atomically renames `from` to `to`.

### `hard_link`

```grace
pub fn hard_link(src: str, dst: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Creates a hard link `dst` pointing to `src`.

### `chmod_exec`

```grace
pub fn chmod_exec(path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Marks `path` executable (`0755`).

### `list_dir`

```grace
pub fn list_dir(path: str) -> StrVec with fs.Read
```

**Effects:** `with fs.Read`

Returns sorted entry names inside directory `path`.

### `walk_dir`

```grace
pub fn walk_dir(root: str) -> StrVec with fs.Read
```

**Effects:** `with fs.Read`

Recursively walks `root` and returns sorted file paths as an owned `StrVec`.

### `abs_path`

```grace
pub fn abs_path(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Resolves `path` to an absolute filesystem path.
On macOS and Windows, returns `""` when the system gives up on its links: too many, or a circle.

### `glob_match`

```grace
pub fn glob_match(pattern: str, text: str) -> bool
```

Matches `text` against a glob `pattern` supporting `*`, `**`, `?`, and `[a-z]`.

### `path_parent`

```grace
pub fn path_parent(path: str) -> str
```

Returns parent directory of `path`.

### `path_stem`

```grace
pub fn path_stem(path: str) -> str
```

Returns filename stem without extension.

### `path_ext`

```grace
pub fn path_ext(path: str) -> str
```

Returns file extension without leading dot.

### `path_join`

```grace
pub fn path_join(a: str, b: str) -> str
```

Joins two path segments.

### `lock_file`

```grace
pub fn lock_file(path: str, exclusive: bool) -> i64 with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Acquires a non-blocking advisory file lock, creating `path` if needed.
Uses `flock`/`fcntl` on POSIX and `LockFileEx` on Windows.
Returns a descriptor `>= 0` on success or `-1` when the lock is held or
unsupported (Web). Release with `unlock_file(fd)`.

### `unlock_file`

```grace
pub fn unlock_file(fd: i64) with fs.Write
```

**Effects:** `with fs.Write`

Releases a file lock and closes the descriptor returned by `lock_file`.

### `dir`

```grace
pub fn dir(root: str) -> DirCap with fs.Read
```

**Effects:** `with fs.Read`

Returns a directory-scoped capability rooted at `root`.

### `chmod`

```grace
pub fn chmod(path: str, mode: i64) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Sets POSIX file permission bits (e.g. `0o600`, `0o755`) on `path`.

### `write_text_mode`

```grace
pub fn write_text_mode(path: str, content: str, mode: i64) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes UTF-8 text to `path` with explicit POSIX permission bits `mode`.

### `write_bytes_mode`

```grace
pub fn write_bytes_mode(path: str, content: Bytes, mode: i64) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes raw bytes to `path` with explicit POSIX permission bits `mode`.

### `symlink`

```grace
pub fn symlink(target: str, link_path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Creates a symbolic link at `link_path` pointing to `target`.

### `readlink`

```grace
pub fn readlink(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Reads the target of symbolic link `path`, or `""` on error.

### `is_symlink`

```grace
pub fn is_symlink(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `path` exists as a symbolic link (does not follow links).

### `is_executable`

```grace
pub fn is_executable(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `path` is an executable regular file.

### `mtime_ns`

```grace
pub fn mtime_ns(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Returns modification time of `path` in Unix nanoseconds, or `0` on error.

### `file_id`

```grace
pub fn file_id(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Names the file or directory that `path` leads to, whatever it is called there: two paths with
the same `file_id` are one file, also through hard links, network shares of this machine and
second mounts. Empty when nothing is there.

### `link_count`

```grace
pub fn link_count(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Number of hard links to the file `path` leads to, or `0` when nothing is there.

### `realpath`

```grace
pub fn realpath(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Resolves `path` to a canonical absolute path expanding symlinks (alias of `abs_path`).
On macOS and Windows, returns `""` when the system gives up on its links: too many, or a circle.

### `read_dir_entries`

```grace
pub fn read_dir_entries(path: str) -> DirEntries with fs.Read
```

**Effects:** `with fs.Read`

Lists directory `path` with entry kinds (`ENTRY_FILE`, `ENTRY_DIR`, `ENTRY_LINK`)
directly from `d_type`, avoiding per-entry `stat()` syscalls.

### `open_readonly`

```grace
pub fn open_readonly(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Opens an existing file read-only and returns a raw handle (`< 0` on error).
Close it with `close_fd`.

### `close_fd`

```grace
pub fn close_fd(fd: i64)
```

Closes a raw handle returned by `open_readonly`.

### `fd_size`

```grace
pub fn fd_size(fd: i64) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Returns the byte length of the open file handle (`-1` on error).

### `read_at_into`

```grace
pub fn read_at_into(fd: i64, off: i64, n: i64, mut out: Bytes) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Reads `n` bytes starting at byte offset `off` from `fd` directly into `out`
(replacing its contents and reusing its existing capacity).

## Methods

### `DirCap.close`

```grace
pub fn close(self) with fs.Read
```

**Effects:** `with fs.Read`

Releases the underlying directory descriptor (no-op on Windows/Web).

### `DirCap.resolve`

```grace
pub fn resolve(self, rel: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Resolves `rel` inside this capability, or returns `""` if it escapes.

### `DirCap.read_text`

```grace
pub fn read_text(self, rel: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Reads a UTF-8 file relative to this capability root.

### `DirCap.read_bytes`

```grace
pub fn read_bytes(self, rel: str) -> Bytes with fs.Read
```

**Effects:** `with fs.Read`

Reads raw bytes relative to this capability root.

### `DirCap.exists`

```grace
pub fn exists(self, rel: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `rel` exists inside this capability root.

### `DirCap.write_text`

```grace
pub fn write_text(self, rel: str, content: str) -> bool with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Writes UTF-8 `content` to `rel`; returns `false` if `rel` escapes.

### `DirCap.mkdir`

```grace
pub fn mkdir(self, rel: str) -> bool with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Creates a directory (and missing parents) relative to this capability root.

### `DirCap.list_dir`

```grace
pub fn list_dir(self, rel: str) -> StrVec with fs.Read
```

**Effects:** `with fs.Read`

Lists a directory relative to this capability root.

### `DirCap.remove`

```grace
pub fn remove(self, rel: str) -> bool with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Removes a file relative to this capability root.

### `DirEntries.len`

```grace
pub fn len(self) -> i64
```

Returns the number of entries in this listing.

### `DirEntries.name`

```grace
pub fn name(self, i: i64) -> str
```

Returns the entry name at index `i`.

### `DirEntries.kind`

```grace
pub fn kind(self, i: i64) -> i64
```

Returns the `ENTRY_*` kind at index `i`.

### `DirEntries.is_file`

```grace
pub fn is_file(self, i: i64) -> bool
```

Returns `true` if entry `i` is a regular file.

### `DirEntries.is_dir`

```grace
pub fn is_dir(self, i: i64) -> bool
```

Returns `true` if entry `i` is a directory.

### `DirEntries.is_symlink`

```grace
pub fn is_symlink(self, i: i64) -> bool
```

Returns `true` if entry `i` is a symbolic link.

