# `std.fs`

```grace
use std.fs
```

Grace Capability-Gated Filesystem (`std.fs`).

All host filesystem access is statically capability-gated (`with fs.Read`, `with fs.Write`)
and seamlessly mockable in tests with `with fs.memory(...)`.

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/fs.grace)

## Types & Structs

### `DirCap` · [L171](https://github.com/egoist/grace/blob/master/std/fs.grace#L171)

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

### `DirEntries` · [L272](https://github.com/egoist/grace/blob/master/std/fs.grace#L272)

```grace
pub struct DirEntries {
    pub names: StrVec,
    pub kinds: Bytes,
}
```

Typed directory listing backed by POSIX `d_type` (avoids per-entry `stat`).

## Constants

### `ENTRY_OTHER` · [L263](https://github.com/egoist/grace/blob/master/std/fs.grace#L263)

```grace
pub const ENTRY_OTHER: i64 = 0
```

Directory entry kind returned by `read_dir_entries`.

### `ENTRY_FILE` · [L265](https://github.com/egoist/grace/blob/master/std/fs.grace#L265)

```grace
pub const ENTRY_FILE: i64  = 1
```

Regular file entry kind.

### `ENTRY_DIR` · [L267](https://github.com/egoist/grace/blob/master/std/fs.grace#L267)

```grace
pub const ENTRY_DIR: i64   = 2
```

Directory entry kind.

### `ENTRY_LINK` · [L269](https://github.com/egoist/grace/blob/master/std/fs.grace#L269)

```grace
pub const ENTRY_LINK: i64  = 3
```

Symbolic link entry kind.

## Functions

### `make_temp_dir` · [L11](https://github.com/egoist/grace/blob/master/std/fs.grace#L11)

```grace
pub fn make_temp_dir(prefix: str) -> str with fs.Write
```

**Effects:** `with fs.Write`

Atomically creates a private directory under the system temporary directory.
Returns the path, or an empty string if creation fails. The caller owns
the directory and can release it with `remove_all`.

### `read_text` · [L16](https://github.com/egoist/grace/blob/master/std/fs.grace#L16)

```grace
pub fn read_text(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Reads entire UTF-8 file at `path`.

### `read_bytes` · [L21](https://github.com/egoist/grace/blob/master/std/fs.grace#L21)

```grace
pub fn read_bytes(path: str) -> Bytes with fs.Read
```

**Effects:** `with fs.Read`

Reads entire raw file at `path` into owned `Bytes`.

### `read_head` · [L27](https://github.com/egoist/grace/blob/master/std/fs.grace#L27)

```grace
pub fn read_head(path: str, max_bytes: i64) -> Bytes with fs.Read
```

**Effects:** `with fs.Read`

Reads at most `max_bytes` from the start of `path` into owned `Bytes`.
Avoids reading entire multi-megabyte files when probing magic bytes or NULs.

### `read_lines` · [L32](https://github.com/egoist/grace/blob/master/std/fs.grace#L32)

```grace
pub fn read_lines(path: str) -> StrVec with fs.Read
```

**Effects:** `with fs.Read`

Reads UTF-8 file at `path` and returns its lines as a `StrVec`.

### `write_text` · [L37](https://github.com/egoist/grace/blob/master/std/fs.grace#L37)

```grace
pub fn write_text(path: str, content: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes `content` to `path` (creating or truncating).

### `write_bytes` · [L42](https://github.com/egoist/grace/blob/master/std/fs.grace#L42)

```grace
pub fn write_bytes(path: str, content: Bytes) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes raw `Bytes` buffer `content` to `path`.

### `append_text` · [L47](https://github.com/egoist/grace/blob/master/std/fs.grace#L47)

```grace
pub fn append_text(path: str, content: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Appends UTF-8 `content` to the end of file at `path` (creating if missing).

### `exists` · [L52](https://github.com/egoist/grace/blob/master/std/fs.grace#L52)

```grace
pub fn exists(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if a file or directory exists at `path`.

### `file_size` · [L57](https://github.com/egoist/grace/blob/master/std/fs.grace#L57)

```grace
pub fn file_size(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Returns byte size of file at `path`, or `-1` if missing.

### `remove` · [L62](https://github.com/egoist/grace/blob/master/std/fs.grace#L62)

```grace
pub fn remove(path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Removes file at `path`; returns `true` on success.

### `remove_all` · [L67](https://github.com/egoist/grace/blob/master/std/fs.grace#L67)

```grace
pub fn remove_all(path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Recursively removes a file or directory tree.

### `mkdir_all` · [L72](https://github.com/egoist/grace/blob/master/std/fs.grace#L72)

```grace
pub fn mkdir_all(path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Recursively creates directory tree at `path`; returns `true` on success.

### `copy_file` · [L77](https://github.com/egoist/grace/blob/master/std/fs.grace#L77)

```grace
pub fn copy_file(src: str, dst: str) -> bool with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Copies a binary or text file from `src` to `dst`; returns `true` on success.

### `is_file` · [L82](https://github.com/egoist/grace/blob/master/std/fs.grace#L82)

```grace
pub fn is_file(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `path` is a regular file.

### `is_dir` · [L87](https://github.com/egoist/grace/blob/master/std/fs.grace#L87)

```grace
pub fn is_dir(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `path` is a directory.

### `mtime_sec` · [L92](https://github.com/egoist/grace/blob/master/std/fs.grace#L92)

```grace
pub fn mtime_sec(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Returns last modification time in Unix seconds (or 0 if missing).

### `rename` · [L97](https://github.com/egoist/grace/blob/master/std/fs.grace#L97)

```grace
pub fn rename(from: str, to: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Atomically renames `from` to `to`.

### `hard_link` · [L102](https://github.com/egoist/grace/blob/master/std/fs.grace#L102)

```grace
pub fn hard_link(src: str, dst: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Creates a hard link `dst` pointing to `src`.

### `chmod_exec` · [L107](https://github.com/egoist/grace/blob/master/std/fs.grace#L107)

```grace
pub fn chmod_exec(path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Marks `path` executable (`0755`).

### `list_dir` · [L112](https://github.com/egoist/grace/blob/master/std/fs.grace#L112)

```grace
pub fn list_dir(path: str) -> StrVec with fs.Read
```

**Effects:** `with fs.Read`

Returns sorted entry names inside directory `path`.

### `walk_dir` · [L117](https://github.com/egoist/grace/blob/master/std/fs.grace#L117)

```grace
pub fn walk_dir(root: str) -> StrVec with fs.Read
```

**Effects:** `with fs.Read`

Recursively walks `root` and returns sorted file paths as an owned `StrVec`.

### `abs_path` · [L122](https://github.com/egoist/grace/blob/master/std/fs.grace#L122)

```grace
pub fn abs_path(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Resolves `path` to an absolute filesystem path.

### `glob_match` · [L127](https://github.com/egoist/grace/blob/master/std/fs.grace#L127)

```grace
pub fn glob_match(pattern: str, text: str) -> bool
```

Matches `text` against a glob `pattern` supporting `*`, `**`, `?`, and `[a-z]`.

### `path_parent` · [L132](https://github.com/egoist/grace/blob/master/std/fs.grace#L132)

```grace
pub fn path_parent(path: str) -> str
```

Returns parent directory of `path`.

### `path_stem` · [L137](https://github.com/egoist/grace/blob/master/std/fs.grace#L137)

```grace
pub fn path_stem(path: str) -> str
```

Returns filename stem without extension.

### `path_ext` · [L142](https://github.com/egoist/grace/blob/master/std/fs.grace#L142)

```grace
pub fn path_ext(path: str) -> str
```

Returns file extension without leading dot.

### `path_join` · [L147](https://github.com/egoist/grace/blob/master/std/fs.grace#L147)

```grace
pub fn path_join(a: str, b: str) -> str
```

Joins two path segments.

### `lock_file` · [L155](https://github.com/egoist/grace/blob/master/std/fs.grace#L155)

```grace
pub fn lock_file(path: str, exclusive: bool) -> i64 with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Acquires a non-blocking advisory file lock, creating `path` if needed.
Uses `flock`/`fcntl` on POSIX and `LockFileEx` on Windows.
Returns a descriptor `>= 0` on success or `-1` when the lock is held or
unsupported (Web). Release with `unlock_file(fd)`.

### `unlock_file` · [L160](https://github.com/egoist/grace/blob/master/std/fs.grace#L160)

```grace
pub fn unlock_file(fd: i64) with fs.Write
```

**Effects:** `with fs.Write`

Releases a file lock and closes the descriptor returned by `lock_file`.

### `dir` · [L177](https://github.com/egoist/grace/blob/master/std/fs.grace#L177)

```grace
pub fn dir(root: str) -> DirCap with fs.Read
```

**Effects:** `with fs.Read`

Returns a directory-scoped capability rooted at `root`.

### `chmod` · [L298](https://github.com/egoist/grace/blob/master/std/fs.grace#L298)

```grace
pub fn chmod(path: str, mode: i64) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Sets POSIX file permission bits (e.g. `0o600`, `0o755`) on `path`.

### `write_text_mode` · [L303](https://github.com/egoist/grace/blob/master/std/fs.grace#L303)

```grace
pub fn write_text_mode(path: str, content: str, mode: i64) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes UTF-8 text to `path` with explicit POSIX permission bits `mode`.

### `write_bytes_mode` · [L308](https://github.com/egoist/grace/blob/master/std/fs.grace#L308)

```grace
pub fn write_bytes_mode(path: str, content: Bytes, mode: i64) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes raw bytes to `path` with explicit POSIX permission bits `mode`.

### `symlink` · [L313](https://github.com/egoist/grace/blob/master/std/fs.grace#L313)

```grace
pub fn symlink(target: str, link_path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Creates a symbolic link at `link_path` pointing to `target`.

### `readlink` · [L318](https://github.com/egoist/grace/blob/master/std/fs.grace#L318)

```grace
pub fn readlink(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Reads the target of symbolic link `path`, or `""` on error.

### `is_symlink` · [L323](https://github.com/egoist/grace/blob/master/std/fs.grace#L323)

```grace
pub fn is_symlink(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `path` exists as a symbolic link (does not follow links).

### `is_executable` · [L328](https://github.com/egoist/grace/blob/master/std/fs.grace#L328)

```grace
pub fn is_executable(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `path` is an executable regular file.

### `mtime_ns` · [L333](https://github.com/egoist/grace/blob/master/std/fs.grace#L333)

```grace
pub fn mtime_ns(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Returns modification time of `path` in Unix nanoseconds, or `0` on error.

### `file_id` · [L340](https://github.com/egoist/grace/blob/master/std/fs.grace#L340)

```grace
pub fn file_id(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Names the file or directory that `path` leads to, whatever it is called there: two paths with
the same `file_id` are one file, also through hard links, network shares of this machine and
second mounts. Empty when nothing is there.

### `link_count` · [L347](https://github.com/egoist/grace/blob/master/std/fs.grace#L347)

```grace
pub fn link_count(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Number of hard links to the file `path` leads to, or `0` when nothing is there.

### `realpath` · [L353](https://github.com/egoist/grace/blob/master/std/fs.grace#L353)

```grace
pub fn realpath(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Resolves `path` to a canonical absolute path expanding symlinks (alias of `abs_path`).

### `read_dir_entries` · [L359](https://github.com/egoist/grace/blob/master/std/fs.grace#L359)

```grace
pub fn read_dir_entries(path: str) -> DirEntries with fs.Read
```

**Effects:** `with fs.Read`

Lists directory `path` with entry kinds (`ENTRY_FILE`, `ENTRY_DIR`, `ENTRY_LINK`)
directly from `d_type`, avoiding per-entry `stat()` syscalls.

## Methods

### `DirCap.close` · [L188](https://github.com/egoist/grace/blob/master/std/fs.grace#L188)

```grace
pub fn close(self) with fs.Read
```

**Effects:** `with fs.Read`

Releases the underlying directory descriptor (no-op on Windows/Web).

### `DirCap.resolve` · [L193](https://github.com/egoist/grace/blob/master/std/fs.grace#L193)

```grace
pub fn resolve(self, rel: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Resolves `rel` inside this capability, or returns `""` if it escapes.

### `DirCap.read_text` · [L213](https://github.com/egoist/grace/blob/master/std/fs.grace#L213)

```grace
pub fn read_text(self, rel: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Reads a UTF-8 file relative to this capability root.

### `DirCap.read_bytes` · [L220](https://github.com/egoist/grace/blob/master/std/fs.grace#L220)

```grace
pub fn read_bytes(self, rel: str) -> Bytes with fs.Read
```

**Effects:** `with fs.Read`

Reads raw bytes relative to this capability root.

### `DirCap.exists` · [L227](https://github.com/egoist/grace/blob/master/std/fs.grace#L227)

```grace
pub fn exists(self, rel: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `rel` exists inside this capability root.

### `DirCap.write_text` · [L234](https://github.com/egoist/grace/blob/master/std/fs.grace#L234)

```grace
pub fn write_text(self, rel: str, content: str) -> bool with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Writes UTF-8 `content` to `rel`; returns `false` if `rel` escapes.

### `DirCap.mkdir` · [L241](https://github.com/egoist/grace/blob/master/std/fs.grace#L241)

```grace
pub fn mkdir(self, rel: str) -> bool with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Creates a directory (and missing parents) relative to this capability root.

### `DirCap.list_dir` · [L248](https://github.com/egoist/grace/blob/master/std/fs.grace#L248)

```grace
pub fn list_dir(self, rel: str) -> StrVec with fs.Read
```

**Effects:** `with fs.Read`

Lists a directory relative to this capability root.

### `DirCap.remove` · [L255](https://github.com/egoist/grace/blob/master/std/fs.grace#L255)

```grace
pub fn remove(self, rel: str) -> bool with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Removes a file relative to this capability root.

### `DirEntries.len` · [L279](https://github.com/egoist/grace/blob/master/std/fs.grace#L279)

```grace
pub fn len(self) -> i64
```

Returns the number of entries in this listing.

### `DirEntries.name` · [L282](https://github.com/egoist/grace/blob/master/std/fs.grace#L282)

```grace
pub fn name(self, i: i64) -> str
```

Returns the entry name at index `i`.

### `DirEntries.kind` · [L285](https://github.com/egoist/grace/blob/master/std/fs.grace#L285)

```grace
pub fn kind(self, i: i64) -> i64
```

Returns the `ENTRY_*` kind at index `i`.

### `DirEntries.is_file` · [L288](https://github.com/egoist/grace/blob/master/std/fs.grace#L288)

```grace
pub fn is_file(self, i: i64) -> bool
```

Returns `true` if entry `i` is a regular file.

### `DirEntries.is_dir` · [L291](https://github.com/egoist/grace/blob/master/std/fs.grace#L291)

```grace
pub fn is_dir(self, i: i64) -> bool
```

Returns `true` if entry `i` is a directory.

### `DirEntries.is_symlink` · [L294](https://github.com/egoist/grace/blob/master/std/fs.grace#L294)

```grace
pub fn is_symlink(self, i: i64) -> bool
```

Returns `true` if entry `i` is a symbolic link.

