# `std.fs`

```grace
use std.fs
```

Grace Capability-Gated Filesystem (`std.fs`).

All host filesystem access is statically capability-gated (`with fs.Read`, `with fs.Write`)
and seamlessly mockable in tests with `with fs.memory(...)`.

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/fs.grace)

## Types & Structs

### `DirCap` · [L164](https://github.com/egoist/grace/blob/master/std/fs.grace#L164)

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

### `DirEntries` · [L261](https://github.com/egoist/grace/blob/master/std/fs.grace#L261)

```grace
pub struct DirEntries {
    pub names: StrVec,
    pub kinds: Bytes,
}
```

Typed directory listing backed by POSIX `d_type` (avoids per-entry `stat`).

## Constants

### `ENTRY_OTHER` · [L252](https://github.com/egoist/grace/blob/master/std/fs.grace#L252)

```grace
pub const ENTRY_OTHER: i64 = 0
```

Directory entry kind returned by `read_dir_entries`.

### `ENTRY_FILE` · [L254](https://github.com/egoist/grace/blob/master/std/fs.grace#L254)

```grace
pub const ENTRY_FILE: i64  = 1
```

Regular file entry kind.

### `ENTRY_DIR` · [L256](https://github.com/egoist/grace/blob/master/std/fs.grace#L256)

```grace
pub const ENTRY_DIR: i64   = 2
```

Directory entry kind.

### `ENTRY_LINK` · [L258](https://github.com/egoist/grace/blob/master/std/fs.grace#L258)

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

### `read_lines` · [L26](https://github.com/egoist/grace/blob/master/std/fs.grace#L26)

```grace
pub fn read_lines(path: str) -> StrVec with fs.Read
```

**Effects:** `with fs.Read`

Reads UTF-8 file at `path` and returns its lines as a `StrVec`.

### `write_text` · [L31](https://github.com/egoist/grace/blob/master/std/fs.grace#L31)

```grace
pub fn write_text(path: str, content: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes `content` to `path` (creating or truncating).

### `write_bytes` · [L36](https://github.com/egoist/grace/blob/master/std/fs.grace#L36)

```grace
pub fn write_bytes(path: str, content: Bytes) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes raw `Bytes` buffer `content` to `path`.

### `append_text` · [L41](https://github.com/egoist/grace/blob/master/std/fs.grace#L41)

```grace
pub fn append_text(path: str, content: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Appends UTF-8 `content` to the end of file at `path` (creating if missing).

### `exists` · [L46](https://github.com/egoist/grace/blob/master/std/fs.grace#L46)

```grace
pub fn exists(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if a file or directory exists at `path`.

### `file_size` · [L51](https://github.com/egoist/grace/blob/master/std/fs.grace#L51)

```grace
pub fn file_size(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Returns byte size of file at `path`, or `-1` if missing.

### `remove` · [L56](https://github.com/egoist/grace/blob/master/std/fs.grace#L56)

```grace
pub fn remove(path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Removes file at `path`; returns `true` on success.

### `remove_all` · [L61](https://github.com/egoist/grace/blob/master/std/fs.grace#L61)

```grace
pub fn remove_all(path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Recursively removes a file or directory tree.

### `mkdir_all` · [L66](https://github.com/egoist/grace/blob/master/std/fs.grace#L66)

```grace
pub fn mkdir_all(path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Recursively creates directory tree at `path`; returns `true` on success.

### `copy_file` · [L71](https://github.com/egoist/grace/blob/master/std/fs.grace#L71)

```grace
pub fn copy_file(src: str, dst: str) -> bool with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Copies a binary or text file from `src` to `dst`; returns `true` on success.

### `is_file` · [L76](https://github.com/egoist/grace/blob/master/std/fs.grace#L76)

```grace
pub fn is_file(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `path` is a regular file.

### `is_dir` · [L81](https://github.com/egoist/grace/blob/master/std/fs.grace#L81)

```grace
pub fn is_dir(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `path` is a directory.

### `mtime_sec` · [L86](https://github.com/egoist/grace/blob/master/std/fs.grace#L86)

```grace
pub fn mtime_sec(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Returns last modification time in Unix seconds (or 0 if missing).

### `rename` · [L91](https://github.com/egoist/grace/blob/master/std/fs.grace#L91)

```grace
pub fn rename(from: str, to: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Atomically renames `from` to `to`.

### `hard_link` · [L96](https://github.com/egoist/grace/blob/master/std/fs.grace#L96)

```grace
pub fn hard_link(src: str, dst: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Creates a hard link `dst` pointing to `src`.

### `chmod_exec` · [L101](https://github.com/egoist/grace/blob/master/std/fs.grace#L101)

```grace
pub fn chmod_exec(path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Marks `path` executable (`0755`).

### `list_dir` · [L106](https://github.com/egoist/grace/blob/master/std/fs.grace#L106)

```grace
pub fn list_dir(path: str) -> StrVec with fs.Read
```

**Effects:** `with fs.Read`

Returns sorted entry names inside directory `path`.

### `walk_dir` · [L111](https://github.com/egoist/grace/blob/master/std/fs.grace#L111)

```grace
pub fn walk_dir(root: str) -> StrVec with fs.Read
```

**Effects:** `with fs.Read`

Recursively walks `root` and returns sorted file paths as an owned `StrVec`.

### `abs_path` · [L116](https://github.com/egoist/grace/blob/master/std/fs.grace#L116)

```grace
pub fn abs_path(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Resolves `path` to an absolute filesystem path.

### `glob_match` · [L121](https://github.com/egoist/grace/blob/master/std/fs.grace#L121)

```grace
pub fn glob_match(pattern: str, text: str) -> bool
```

Matches `text` against a glob `pattern` supporting `*`, `**`, `?`, and `[a-z]`.

### `path_parent` · [L126](https://github.com/egoist/grace/blob/master/std/fs.grace#L126)

```grace
pub fn path_parent(path: str) -> str
```

Returns parent directory of `path`.

### `path_stem` · [L131](https://github.com/egoist/grace/blob/master/std/fs.grace#L131)

```grace
pub fn path_stem(path: str) -> str
```

Returns filename stem without extension.

### `path_ext` · [L136](https://github.com/egoist/grace/blob/master/std/fs.grace#L136)

```grace
pub fn path_ext(path: str) -> str
```

Returns file extension without leading dot.

### `path_join` · [L141](https://github.com/egoist/grace/blob/master/std/fs.grace#L141)

```grace
pub fn path_join(a: str, b: str) -> str
```

Joins two path segments.

### `lock_file` · [L148](https://github.com/egoist/grace/blob/master/std/fs.grace#L148)

```grace
pub fn lock_file(path: str, exclusive: bool) -> i64 with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Acquires a non-blocking advisory file lock, creating `path` if needed.
Returns a descriptor `>= 0` on success or `-1` when the lock is held or
unsupported (Windows/Web). Release with `unlock_file(fd)`.

### `unlock_file` · [L153](https://github.com/egoist/grace/blob/master/std/fs.grace#L153)

```grace
pub fn unlock_file(fd: i64) with fs.Write
```

**Effects:** `with fs.Write`

Releases a file lock and closes the descriptor returned by `lock_file`.

### `dir` · [L170](https://github.com/egoist/grace/blob/master/std/fs.grace#L170)

```grace
pub fn dir(root: str) -> DirCap with fs.Read
```

**Effects:** `with fs.Read`

Returns a directory-scoped capability rooted at `root`.

### `chmod` · [L287](https://github.com/egoist/grace/blob/master/std/fs.grace#L287)

```grace
pub fn chmod(path: str, mode: i64) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Sets POSIX file permission bits (e.g. `0o600`, `0o755`) on `path`.

### `write_text_mode` · [L292](https://github.com/egoist/grace/blob/master/std/fs.grace#L292)

```grace
pub fn write_text_mode(path: str, content: str, mode: i64) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes UTF-8 text to `path` with explicit POSIX permission bits `mode`.

### `write_bytes_mode` · [L297](https://github.com/egoist/grace/blob/master/std/fs.grace#L297)

```grace
pub fn write_bytes_mode(path: str, content: Bytes, mode: i64) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes raw bytes to `path` with explicit POSIX permission bits `mode`.

### `symlink` · [L302](https://github.com/egoist/grace/blob/master/std/fs.grace#L302)

```grace
pub fn symlink(target: str, link_path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Creates a symbolic link at `link_path` pointing to `target`.

### `readlink` · [L307](https://github.com/egoist/grace/blob/master/std/fs.grace#L307)

```grace
pub fn readlink(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Reads the target of symbolic link `path`, or `""` on error.

### `is_symlink` · [L312](https://github.com/egoist/grace/blob/master/std/fs.grace#L312)

```grace
pub fn is_symlink(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `path` exists as a symbolic link (does not follow links).

### `is_executable` · [L317](https://github.com/egoist/grace/blob/master/std/fs.grace#L317)

```grace
pub fn is_executable(path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `path` is an executable regular file.

### `mtime_ns` · [L322](https://github.com/egoist/grace/blob/master/std/fs.grace#L322)

```grace
pub fn mtime_ns(path: str) -> i64 with fs.Read
```

**Effects:** `with fs.Read`

Returns modification time of `path` in Unix nanoseconds, or `0` on error.

### `realpath` · [L327](https://github.com/egoist/grace/blob/master/std/fs.grace#L327)

```grace
pub fn realpath(path: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Resolves `path` to a canonical absolute path expanding symlinks (alias of `abs_path`).

### `read_dir_entries` · [L333](https://github.com/egoist/grace/blob/master/std/fs.grace#L333)

```grace
pub fn read_dir_entries(path: str) -> DirEntries with fs.Read
```

**Effects:** `with fs.Read`

Lists directory `path` with entry kinds (`ENTRY_FILE`, `ENTRY_DIR`, `ENTRY_LINK`)
directly from `d_type`, avoiding per-entry `stat()` syscalls.

## Methods

### `DirCap.close` · [L180](https://github.com/egoist/grace/blob/master/std/fs.grace#L180)

```grace
pub fn close(self) with fs.Read
```

**Effects:** `with fs.Read`

Releases the underlying directory descriptor (no-op on Windows/Web).

### `DirCap.resolve` · [L185](https://github.com/egoist/grace/blob/master/std/fs.grace#L185)

```grace
pub fn resolve(self, rel: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Resolves `rel` inside this capability, or returns `""` if it escapes.

### `DirCap.read_text` · [L202](https://github.com/egoist/grace/blob/master/std/fs.grace#L202)

```grace
pub fn read_text(self, rel: str) -> str with fs.Read
```

**Effects:** `with fs.Read`

Reads a UTF-8 file relative to this capability root.

### `DirCap.read_bytes` · [L209](https://github.com/egoist/grace/blob/master/std/fs.grace#L209)

```grace
pub fn read_bytes(self, rel: str) -> Bytes with fs.Read
```

**Effects:** `with fs.Read`

Reads raw bytes relative to this capability root.

### `DirCap.exists` · [L216](https://github.com/egoist/grace/blob/master/std/fs.grace#L216)

```grace
pub fn exists(self, rel: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if `rel` exists inside this capability root.

### `DirCap.write_text` · [L223](https://github.com/egoist/grace/blob/master/std/fs.grace#L223)

```grace
pub fn write_text(self, rel: str, content: str) -> bool with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Writes UTF-8 `content` to `rel`; returns `false` if `rel` escapes.

### `DirCap.mkdir` · [L230](https://github.com/egoist/grace/blob/master/std/fs.grace#L230)

```grace
pub fn mkdir(self, rel: str) -> bool with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Creates a directory (and missing parents) relative to this capability root.

### `DirCap.list_dir` · [L237](https://github.com/egoist/grace/blob/master/std/fs.grace#L237)

```grace
pub fn list_dir(self, rel: str) -> StrVec with fs.Read
```

**Effects:** `with fs.Read`

Lists a directory relative to this capability root.

### `DirCap.remove` · [L244](https://github.com/egoist/grace/blob/master/std/fs.grace#L244)

```grace
pub fn remove(self, rel: str) -> bool with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Removes a file relative to this capability root.

### `DirEntries.len` · [L268](https://github.com/egoist/grace/blob/master/std/fs.grace#L268)

```grace
pub fn len(self) -> i64
```

Returns the number of entries in this listing.

### `DirEntries.name` · [L271](https://github.com/egoist/grace/blob/master/std/fs.grace#L271)

```grace
pub fn name(self, i: i64) -> str
```

Returns the entry name at index `i`.

### `DirEntries.kind` · [L274](https://github.com/egoist/grace/blob/master/std/fs.grace#L274)

```grace
pub fn kind(self, i: i64) -> i64
```

Returns the `ENTRY_*` kind at index `i`.

### `DirEntries.is_file` · [L277](https://github.com/egoist/grace/blob/master/std/fs.grace#L277)

```grace
pub fn is_file(self, i: i64) -> bool
```

Returns `true` if entry `i` is a regular file.

### `DirEntries.is_dir` · [L280](https://github.com/egoist/grace/blob/master/std/fs.grace#L280)

```grace
pub fn is_dir(self, i: i64) -> bool
```

Returns `true` if entry `i` is a directory.

### `DirEntries.is_symlink` · [L283](https://github.com/egoist/grace/blob/master/std/fs.grace#L283)

```grace
pub fn is_symlink(self, i: i64) -> bool
```

Returns `true` if entry `i` is a symbolic link.

