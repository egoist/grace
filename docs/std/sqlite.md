# `std.sqlite`

```grace
use std.sqlite
```

In-memory relational engine with SQLite SQL and binary file I/O.

Supports UTF-8 and UTF-16 databases, page sizes from 512 to 65,536 bytes,
auto-vacuum (NONE, FULL, INCREMENTAL), VACUUM / VACUUM INTO, rowid and
WITHOUT ROWID tables, STRICT tables, generated columns (VIRTUAL and STORED),
explicit collations (BINARY, NOCASE, RTRIM), partial and expression indexes,
composite constraints, triggers, views, window functions, CTEs, JSON1 and
SQLite date/time functions.
File transactions use SQLite byte-range locks and synced rollback journals or WAL.
The empty 12-byte page trailers used by Apple's SQLite are preserved.
Other reserved layouts are read-only and snapshots retain the original bytes.
Writers serialize at publication. Deferred transactions reject stale snapshots.
Explicit transactions and savepoints use an in-memory undo log.

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/sqlite.grace)

## Types & Structs

### `SqliteRows` · [L696](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L696)

```grace
pub struct SqliteRows {
    projection: SqlProjectionTypes,
    pub nrows: i64,
    pub ncols: i64,
    pub col_names: StrVec,
    pub col_name_map: StrMap,
    pub vals: Vec[i64],
    pub tags: Bytes,
    pub slab: Bytes,
}
```

### `Sqlite` · [L3995](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L3995)

```grace
pub struct Sqlite {
    pub path: str,
    pub is_memory: bool,
    pub readonly: bool,
    pub snapshot: bool,
    pub auto_flush: bool,
    pub dirty: bool,
    pub file_image: Bytes,
    pages: PageMap, // the parts of file_image that are in memory
    schema_cookie: i64,
    loaded_pages: i64,
    free_pages: i64,
    file_roots: Vec[i64],
    index_roots: Vec[i64],
    wal_mark: Bytes,
    patch_dirty: Bytes,
    patch_old: Bytes,
    patch_hdr: Bytes,
    patch_wal: Bytes,
    patch_pgs: Vec[i64],
    writer_fd: i64,
    pub file_exists: bool,
    pub page_size: i64,
    encoding: i64,
    auto_vacuum: i64,
    pending_size: i64,
    pending_vacuum: i64,
    pub valid: bool,
    pub closed: bool,
    pub last_err: str,
    pub last_code: i64,
    pub last_changes: i64,
    pub total_changes: i64,
    pub last_rowid: i64,
    pub schema_gen: i64,
    pub user_version: i64,
    pub application_id: i64,
    pub foreign_keys: bool,
    defer_foreign_keys: bool,
    fk_pending: i64,
    fks: Vec[SqlForeignKey],
    tbl_fk_start: Vec[i64],
    tbl_fk_count: Vec[i64],
    fk_heads: Vec[i64],
    fk_actions: Vec[SqlFkAction],
    fk_generation: i64,
    fk_depth: i64,
    fk_cascaded: bool,
    pub journal_mode: str,
    pub synchronous: str,
    wal_threshold: i64,
    data_version: i64,
    pub busy_timeout_ms: i64,
    pub temp_store: i64,
    pub cache_size: i64,
    pub journal_size_limit: i64,

    // Table schema SoA
    triggers: Vec[SqlTrigger],
    trigger_dropped: Vec[i64],
    trigger_name_map: StrMap,
    trigger_stack: Vec[i64],
    trigger_row: SqlTriggerRow,
    trigger_raise: i64,
    recursive_triggers: bool,
    views: Vec[SqlPlanSlot],
    view_names: StrMap,
    view_hidden: Bytes,
    view_stack: Vec[i64],
    view_runs: Vec[SqlViewRun],
    pub tbl_name_map: StrMap,
    pub tbl_names: StrVec,
    pub tbl_sql: StrVec,
    pub tbl_dropped: Vec[i64],
    tbl_loaded: Vec[i64],
    any_deferred: bool,
    defer_usable: i64,
    pub tbl_col_start: Vec[i64],
    pub tbl_col_count: Vec[i64],
    pub tbl_pk_col: Vec[i64],
    pub tbl_without_rowid: Vec[i64],
    pub tbl_is_temp: Vec[i64],
    tbl_checks: Vec[i64], // -1 for unconstrained tables, otherwise an index into checks
    checks: Vec[SqlChecks],
    pub tbl_next_rowid: Vec[i64],
    pub tbl_row_count: Vec[i64],
    pub tbl_total_slots: Vec[i64],
    pub tbl_has_deletes: Vec[i64],
    pub tbl_seq_pk: Vec[i64],
    pub tbl_first_blk: Vec[i64],
    pub tbl_last_blk: Vec[i64],
    pub tbl_blk_count: Vec[i64],
    pub tbl_blk_map: HashMap,     // (tid << 24) | blk_ord -> blk_id

    // Column schema SoA
    pub col_names: StrVec,
    pub col_names_lower: StrVec,
    pub col_types: StrVec,
    pub col_defaults: StrVec,
    pub col_aff: Vec[i64],
    pub col_flags: Vec[i64],
    pub col_def_tag: Vec[i64],
    pub col_def_val: Vec[i64],
    pub col_def_expr: Vec[i64],
    def_pools: Vec[SqlPlanSlot],

    // Secondary Index SoA
    pub idx_name_map: StrMap,
    pub idx_names: StrVec,
    pub idx_sql: StrVec,
    pub idx_dropped: Vec[i64],
    pub idx_tid: Vec[i64],
    idx_keys: Vec[SqlIndexKey],
    pub idx_col: Vec[i64],
    pub idx_unique: Vec[i64],
    key_scratch: SqlCheckRow,
    multi_heads: Vec[SqlRowIndex],
    pub idx_int_head: HashMap,    // ((iid+1) << 48) | hash(int) -> chain node + 1
    pub idx_str_head: StrMap,     // "iid\x01text" -> chain node + 1
    pub idx_chain_loc: Vec[i64],  // (blk_id << BLK_SHIFT) | slot
    pub idx_chain_next: Vec[i64], // next chain node or -1

    row_indexes: Vec[SqlRowIndex],

    // PAX 512-row Columnar Block Pool
    pub blk_tid: Vec[i64],
    pub blk_count: Vec[i64],
    pub blk_next: Vec[i64],
    pub blk_cell_base: Vec[i64],
    pub blk_row_base: Vec[i64],
    pub cell_vals: Vec[i64],
    pub cell_tags: Bytes,
    pub row_ids: Vec[i64],
    pub row_alive: Bytes,
    pub blob_arena: Bytes,
    pub big_blobs: Bytes,
    pub big_blob_off: Vec[i64],
    pub big_blob_len: Vec[i64],
    // Where the value is in the file: (table << 16) | column and rowid, or -1. Its
    // offset in big_blobs is -1 while it is only there.
    big_key: Vec[i64],
    big_rid: Vec[i64],
    big_loaded: Vec[i64],
    big_min: i64,
    flushing: bool,
    loading: bool,
    big_pinned: bool, // a read transaction needs the values it started with
    big_floor: i64,   // bytes that the last db_big_evict had to keep
    cold_failed: i64, // why a value could not be read, or 0
    load_busy: i64,
    cold_unread: Vec[i64], // the values with zeros in place of their text because of that

    // Transaction and savepoint undo log
    pub tx_depth: i64,
    pub tx_dirty: bool,
    pub sp_dirty: Vec[i64],
    pub sp_names: StrVec,
    pub sp_marks: Vec[i64],
    pub undo_op: Vec[i64],
    pub undo_a: Vec[i64],
    pub undo_b: Vec[i64],
    pub undo_c: Vec[i64],
    pub undo_d: Vec[i64],

    // Connection-level O(1) compiled prepared statement cache
    pub stmt_cache_map: StrMap,
    pub stmt_cache_plans: Vec[SqlPlanSlot],
}
```

In-memory database with optional SQLite file storage.

### `SqliteStmt` · [L22732](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22732)

```grace
pub struct SqliteStmt {
    pub db: Sqlite,
    pub plan: SqlPlan,
    pub params: SqlParams,
    pub next_bind: i64,
    range_error: bool,
    // Streaming cursor state (zero allocation for PK point lookup & simple scans!)
    pub cursor_active: bool,
    pub cursor_mode: i64,     // 0=none, 1=direct_loc (1 row), 2=pax_scan, 3=materialized SqliteRows
    pub cursor_loc: i64,      // current `(bid << BLK_SHIFT) | slot` for modes 1 & 2
    pub cursor_bid: i64,
    pub cursor_slot: i64,
    pub cursor_done: bool,
    cursor_key: SqlProbe,
    pub cursor_lim: i64,
    pub cursor_off: i64,
    pub cursor_emitted: i64,
    pub cursor_skipped: i64,
    cursor_rows: SqlRows,
    pub cursor_row_idx: i64,
}
```

Compiled SQLite prepared statement with fluent chainable parameter binding,
O(1) direct PK/index streaming cursor, flat-arena materialization, and vectorized fetch.

## Constants

### `SQLITE_NULL` · [L34](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L34)

```grace
pub const SQLITE_NULL: i64 = 0
```

SQLite storage class: NULL.

### `SQLITE_INT` · [L36](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L36)

```grace
pub const SQLITE_INT: i64  = 1
```

SQLite storage class: 64-bit signed integer.

### `SQLITE_REAL` · [L38](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L38)

```grace
pub const SQLITE_REAL: i64 = 2
```

SQLite storage class: IEEE-754 64-bit floating point.

### `SQLITE_TEXT` · [L40](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L40)

```grace
pub const SQLITE_TEXT: i64 = 3
```

SQLite storage class: UTF-8 text.

### `SQLITE_BLOB` · [L42](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L42)

```grace
pub const SQLITE_BLOB: i64 = 4
```

SQLite storage class: raw binary BLOB.

### `SQLITE_OK` · [L45](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L45)

```grace
pub const SQLITE_OK: i64         = 0
```

SQLite result status codes.

### `SQLITE_ERROR` · [L46](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L46)

```grace
pub const SQLITE_ERROR: i64      = 1
```

### `SQLITE_IOERR` · [L47](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L47)

```grace
pub const SQLITE_IOERR: i64 = 10
```

### `SQLITE_CORRUPT` · [L48](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L48)

```grace
pub const SQLITE_CORRUPT: i64 = 11
```

### `SQLITE_FULL` · [L49](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L49)

```grace
pub const SQLITE_FULL: i64 = 13
```

### `SQLITE_CANTOPEN` · [L50](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L50)

```grace
pub const SQLITE_CANTOPEN: i64 = 14
```

### `SQLITE_BUSY` · [L51](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L51)

```grace
pub const SQLITE_BUSY: i64       = 5
```

### `SQLITE_READONLY` · [L52](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L52)

```grace
pub const SQLITE_READONLY: i64   = 8
```

### `SQLITE_TOOBIG` · [L53](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L53)

```grace
pub const SQLITE_TOOBIG: i64     = 18
```

### `SQLITE_CONSTRAINT` · [L54](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L54)

```grace
pub const SQLITE_CONSTRAINT: i64 = 19
```

### `SQLITE_MISUSE` · [L55](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L55)

```grace
pub const SQLITE_MISUSE: i64     = 21
```

### `SQLITE_RANGE` · [L56](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L56)

```grace
pub const SQLITE_RANGE: i64      = 25
```

### `SQLITE_MAX_VARIABLE_NUMBER` · [L57](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L57)

```grace
pub const SQLITE_MAX_VARIABLE_NUMBER: i64 = 32766
```

### `SQLITE_ROW` · [L58](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L58)

```grace
pub const SQLITE_ROW: i64        = 100
```

### `SQLITE_DONE` · [L59](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L59)

```grace
pub const SQLITE_DONE: i64       = 101
```

### `SQLITE_MAX_LENGTH` · [L69](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L69)

```grace
pub const SQLITE_MAX_LENGTH: i64 = 1_000_000_000
```

## Functions

### `open_memory` · [L23975](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23975)

```grace
pub fn open_memory() -> Sqlite
```

Opens an in-memory SQLite database (`:memory:`).

### `open` · [L23978](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23978)

```grace
pub fn open(path: str) -> Sqlite with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Opens (or creates) a SQLite 3 database file at `path`.

### `open_fast` · [L23981](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23981)

```grace
pub fn open_fast(path: str) -> Sqlite with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Opens (or creates) a performance-tuned SQLite 3 database file at `path`.

### `open_readonly` · [L23984](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23984)

```grace
pub fn open_readonly(path: str) -> Sqlite with fs.Read
```

**Effects:** `with fs.Read`

Opens an existing SQLite 3 database file in read-only mode.

### `open_snapshot` · [L23987](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23987)

```grace
pub fn open_snapshot(path: str) -> Sqlite with fs.Read
```

**Effects:** `with fs.Read`

Opens an immutable point-in-time read-only snapshot of an existing SQLite 3 database file.

### `from_bytes` · [L23990](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23990)

```grace
pub fn from_bytes(data: Bytes) -> Sqlite
```

Loads a SQLite 3 database from an in-memory binary `.db` buffer.

## Methods

### `SqliteRows.free` · [L814](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L814)

```grace
pub fn free(mut self)
```

Releases the memory of a result that is no longer needed. Text and blobs read from it
before are copies and stay valid. The result is empty afterwards.

### `SqliteRows.len` · [L827](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L827)

```grace
pub fn len(self) -> i64
```

Returns the number of rows in the result set.

### `SqliteRows.is_empty` · [L831](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L831)

```grace
pub fn is_empty(self) -> bool
```

Returns `true` if there are zero rows.

### `SqliteRows.col_count` · [L835](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L835)

```grace
pub fn col_count(self) -> i64
```

Returns the number of columns per row.

### `SqliteRows.col_name` · [L838](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L838)

```grace
pub fn col_name(self, col: i64) -> str
```

Returns the column name at 0-based index `col`.

### `SqliteRows.col_index` · [L844](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L844)

```grace
pub fn col_index(self, name: str) -> i64
```

Resolves a column name (case-insensitive) to its 0-based index, or `-1`.

### `SqliteRows.col_type` · [L848](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L848)

```grace
pub fn col_type(self, row: i64, col: i64) -> i64
```

Returns SQLite storage class (`SQLITE_NULL..SQLITE_BLOB`) at `(row, col)`.

### `SqliteRows.is_null` · [L852](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L852)

```grace
pub fn is_null(self, row: i64, col: i64) -> bool
```

Returns `true` if cell `(row, col)` is `NULL`.

### `SqliteRows.i64` · [L858](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L858)

```grace
pub fn i64(self, row: i64, col: i64) -> i64
```

Reads cell `(row, col)` as `i64` (coercing REAL/TEXT if needed, or `0` for NULL).

### `SqliteRows.at_i64` · [L862](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L862)

```grace
pub fn at_i64(self, row: i64, col: i64) -> i64
```

Alias for `rows.i64(row, col)`.

### `SqliteRows.f64` · [L866](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L866)

```grace
pub fn f64(self, row: i64, col: i64) -> f64
```

Reads cell `(row, col)` as `f64` (coercing INT/TEXT if needed, or `0.0` for NULL).

### `SqliteRows.at_f64` · [L870](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L870)

```grace
pub fn at_f64(self, row: i64, col: i64) -> f64
```

Alias for `rows.f64(row, col)`.

### `SqliteRows.bool` · [L874](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L874)

```grace
pub fn bool(self, row: i64, col: i64) -> bool
```

Reads cell `(row, col)` as `bool` (non-zero INT/REAL or non-empty non-"0"/"false" TEXT).

### `SqliteRows.at_bool` · [L878](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L878)

```grace
pub fn at_bool(self, row: i64, col: i64) -> bool
```

Alias for `rows.bool(row, col)`.

### `SqliteRows.str` · [L881](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L881)

```grace
pub fn str(self, row: i64, col: i64) -> str
```

Reads cell `(row, col)` as UTF-8 `str` (formatting INT/REAL, `""` for NULL).

### `SqliteRows.at_str` · [L884](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L884)

```grace
pub fn at_str(self, row: i64, col: i64) -> str
```

Alias for `rows.str(row, col)`.

### `SqliteRows.str_eq` · [L888](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L888)

```grace
pub fn str_eq(self, row: i64, col: i64, expected: str) -> bool
```

Zero-allocation string equality check against cell `(row, col)`.

### `SqliteRows.bytes` · [L891](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L891)

```grace
pub fn bytes(self, row: i64, col: i64) -> Bytes
```

Reads cell `(row, col)` as owned `Bytes` (BLOB or UTF-8 bytes of TEXT).

### `SqliteRows.get_i64` · [L894](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L894)

```grace
pub fn get_i64(self, row: i64, name: str) -> i64
```

Reads `i64` by column name (case-insensitive).

### `SqliteRows.get_f64` · [L901](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L901)

```grace
pub fn get_f64(self, row: i64, name: str) -> f64
```

Reads `f64` by column name (case-insensitive).

### `SqliteRows.get_bool` · [L908](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L908)

```grace
pub fn get_bool(self, row: i64, name: str) -> bool
```

Reads `bool` by column name (case-insensitive).

### `SqliteRows.get_str` · [L915](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L915)

```grace
pub fn get_str(self, row: i64, name: str) -> str
```

Reads `str` by column name (case-insensitive).

### `SqliteRows.get_bytes` · [L922](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L922)

```grace
pub fn get_bytes(self, row: i64, name: str) -> Bytes
```

Reads `Bytes` by column name (case-insensitive).

### `SqliteRows.get_is_null` · [L929](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L929)

```grace
pub fn get_is_null(self, row: i64, name: str) -> bool
```

Returns `true` if named column in `row` is `NULL`.

### `SqliteRows.col_i64_vec` · [L936](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L936)

```grace
pub fn col_i64_vec(self, col: i64) -> Vec[i64]
```

Extracts an entire `i64` column into a contiguous `Vec[i64]`.

### `SqliteRows.col_str_vec` · [L952](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L952)

```grace
pub fn col_str_vec(self, col: i64) -> StrVec
```

Extracts an entire string column into a `StrVec`.

### `SqliteRows.to_json` · [L966](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L966)

```grace
pub fn to_json(self) -> str
```

Directly streams all rows into a compact RFC 8259 JSON array of objects (`[{...},...]`)
with pre-formatted key prefixes and word-at-a-time string escaping.

### `SqliteStmt.is_valid` · [L22766](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22766)

```grace
pub fn is_valid(self) -> bool
```

Returns `true` if the statement compiled without syntax errors.

### `SqliteStmt.ok` · [L22770](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22770)

```grace
pub fn ok(self) -> bool
```

Returns `true` if the statement and last execution succeeded.

### `SqliteStmt.last_error` · [L22773](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22773)

```grace
pub fn last_error(self) -> ref str of(self)
```

Returns the last error message (from parse or execution).

### `SqliteStmt.param_count` · [L22782](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22782)

```grace
pub fn param_count(self) -> i64
```

Returns the number of bind parameters in this statement.

### `SqliteStmt.col_count` · [L22785](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22785)

```grace
pub fn col_count(self) -> i64
```

Returns the output width, including wildcard and compound projections.

### `SqliteStmt.col_name` · [L22803](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22803)

```grace
pub fn col_name(self, idx: i64) -> str
```

Returns the name of output column `idx`.

### `SqliteStmt.reset` · [L22833](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22833)

```grace
pub fn reset(mut self) -> ref mut SqliteStmt of(self)
```

Resets the cursor and all parameters to NULL, retaining buffer capacity.
The next positional argument fills parameter 1.

### `SqliteStmt.clear_bindings` · [L22855](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22855)

```grace
pub fn clear_bindings(mut self) -> ref mut SqliteStmt of(self)
```

Clears the bindings and cursor, retaining parameter buffers for reuse.

### `SqliteStmt.bind_i64` · [L22904](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22904)

```grace
pub fn bind_i64(mut self, idx: i64, v: i64) -> ref mut SqliteStmt of(self)
```

Binds an `i64` to 1-based parameter `idx`. Returns `self` for fluent chaining.

### `SqliteStmt.bind_f64` · [L22910](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22910)

```grace
pub fn bind_f64(mut self, idx: i64, v: f64) -> ref mut SqliteStmt of(self)
```

Binds an `f64` to 1-based parameter `idx`. Returns `self`.

### `SqliteStmt.bind_bool` · [L22916](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22916)

```grace
pub fn bind_bool(mut self, idx: i64, v: bool) -> ref mut SqliteStmt of(self)
```

Binds a `bool` (`1` / `0`) to 1-based parameter `idx`. Returns `self`.

### `SqliteStmt.bind_str` · [L22923](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22923)

```grace
pub fn bind_str(mut self, idx: i64, s: str) -> ref mut SqliteStmt of(self)
```

Copies text into the statement buffer. An oversized binding fails
execution with SQLITE_TOOBIG until reset() or clear_bindings().

### `SqliteStmt.bind_bytes` · [L22934](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22934)

```grace
pub fn bind_bytes(mut self, idx: i64, b: Bytes) -> ref mut SqliteStmt of(self)
```

Binds raw `Bytes` as a BLOB to 1-based parameter `idx`. Returns `self`.

### `SqliteStmt.bind_null` · [L22943](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22943)

```grace
pub fn bind_null(mut self, idx: i64) -> ref mut SqliteStmt of(self)
```

Binds `NULL` to 1-based parameter `idx`. Returns `self`.

### `SqliteStmt.arg_i64` · [L22951](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22951)

```grace
pub fn arg_i64(mut self, v: i64) -> ref mut SqliteStmt of(self)
```

Binds the next positional parameter (`1, 2, 3, ...`) as `i64`. Returns `self`.

### `SqliteStmt.arg_f64` · [L22958](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22958)

```grace
pub fn arg_f64(mut self, v: f64) -> ref mut SqliteStmt of(self)
```

Binds the next positional parameter as `f64`. Returns `self`.

### `SqliteStmt.arg_bool` · [L22965](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22965)

```grace
pub fn arg_bool(mut self, v: bool) -> ref mut SqliteStmt of(self)
```

Binds the next positional parameter as `bool`. Returns `self`.

### `SqliteStmt.arg_str` · [L22972](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22972)

```grace
pub fn arg_str(mut self, s: str) -> ref mut SqliteStmt of(self)
```

Binds the next positional parameter as UTF-8 `str`. Returns `self`.

### `SqliteStmt.arg_bytes` · [L22979](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22979)

```grace
pub fn arg_bytes(mut self, b: Bytes) -> ref mut SqliteStmt of(self)
```

Binds the next positional parameter as `Bytes` BLOB. Returns `self`.

### `SqliteStmt.arg_null` · [L22986](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22986)

```grace
pub fn arg_null(mut self) -> ref mut SqliteStmt of(self)
```

Binds the next positional parameter as `NULL`. Returns `self`.

### `SqliteStmt.parameter_index` · [L22992](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22992)

```grace
pub fn parameter_index(self, name: str) -> i64
```

Returns the one-based slot or zero if the name is missing or ambiguous.

### `SqliteStmt.bind_named_i64` · [L22997](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L22997)

```grace
pub fn bind_named_i64(mut self, name: str, v: i64) -> ref mut SqliteStmt of(self)
```

Binds named parameter (`":name"`, `"$name"`, `"@name"`, or `"name"`) as `i64`.

### `SqliteStmt.bind_named_f64` · [L23002](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23002)

```grace
pub fn bind_named_f64(mut self, name: str, v: f64) -> ref mut SqliteStmt of(self)
```

Binds named parameter as `f64`.

### `SqliteStmt.bind_named_bool` · [L23007](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23007)

```grace
pub fn bind_named_bool(mut self, name: str, v: bool) -> ref mut SqliteStmt of(self)
```

Binds named parameter as `bool`.

### `SqliteStmt.bind_named_str` · [L23012](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23012)

```grace
pub fn bind_named_str(mut self, name: str, s: str) -> ref mut SqliteStmt of(self)
```

Binds named parameter as `str`.

### `SqliteStmt.bind_named_bytes` · [L23017](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23017)

```grace
pub fn bind_named_bytes(mut self, name: str, b: Bytes) -> ref mut SqliteStmt of(self)
```

Binds named parameter as `Bytes`.

### `SqliteStmt.bind_named_null` · [L23022](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23022)

```grace
pub fn bind_named_null(mut self, name: str) -> ref mut SqliteStmt of(self)
```

Binds named parameter as `NULL`.

### `SqliteStmt.exec` · [L23028](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23028)

```grace
pub fn exec(mut self) -> i64
```

Executes a non-query statement (INSERT/UPDATE/DELETE/DDL) and returns affected rows (or `-1` on error).

### `SqliteStmt.run` · [L23064](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23064)

```grace
pub fn run(mut self) -> bool
```

Executes the statement and returns `true` iff it succeeded.

### `SqliteStmt.step` · [L23068](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23068)

```grace
pub fn step(mut self) -> bool
```

Advances the zero-allocation streaming cursor to the next row. Returns `true` if a row is ready.

### `SqliteStmt.col_i64` · [L23168](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23168)

```grace
pub fn col_i64(self, col: i64) -> i64
```

Reads current row's column `col` as `i64` (zero-allocation direct PAX load!).

### `SqliteStmt.col_f64` · [L23187](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23187)

```grace
pub fn col_f64(self, col: i64) -> f64
```

Reads current row's column `col` as `f64` (zero-allocation direct PAX load!).

### `SqliteStmt.col_bool` · [L23205](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23205)

```grace
pub fn col_bool(self, col: i64) -> bool
```

Reads current row's column `col` as `bool`.

### `SqliteStmt.col_str` · [L23211](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23211)

```grace
pub fn col_str(self, col: i64) -> str
```

Reads current row's column `col` as UTF-8 `str`.

### `SqliteStmt.col_eq_str` · [L23229](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23229)

```grace
pub fn col_eq_str(self, col: i64, expected: str) -> bool
```

Zero-allocation check whether current row's text column `col` equals `expected`.

### `SqliteStmt.col_into_bytes` · [L23244](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23244)

```grace
pub fn col_into_bytes(self, col: i64, mut out: Bytes)
```

Zero-allocation copy of current row's text/blob column `col` onto `out`.

### `SqliteStmt.col_bytes` · [L23267](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23267)

```grace
pub fn col_bytes(self, col: i64) -> Bytes
```

Reads current row's column `col` as owned `Bytes`.

### `SqliteStmt.col_type` · [L23283](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23283)

```grace
pub fn col_type(self, col: i64) -> i64
```

Returns storage class (`SQLITE_NULL..SQLITE_BLOB`) of current row's column `col`.

### `SqliteStmt.col_is_null` · [L23296](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23296)

```grace
pub fn col_is_null(self, col: i64) -> bool
```

Returns `true` if current row's column `col` is `NULL`.

### `SqliteStmt.get_i64` · [L23304](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23304)

```grace
pub fn get_i64(self, name: str) -> i64
```

Reads current row's named column as `i64`.

### `SqliteStmt.get_f64` · [L23311](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23311)

```grace
pub fn get_f64(self, name: str) -> f64
```

Reads current row's named column as `f64`.

### `SqliteStmt.get_bool` · [L23318](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23318)

```grace
pub fn get_bool(self, name: str) -> bool
```

Reads current row's named column as `bool`.

### `SqliteStmt.get_str` · [L23325](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23325)

```grace
pub fn get_str(self, name: str) -> str
```

Reads current row's named column as `str`.

### `SqliteStmt.get_bytes` · [L23332](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23332)

```grace
pub fn get_bytes(self, name: str) -> Bytes
```

Reads current row's named column as `Bytes`.

### `SqliteStmt.get_is_null` · [L23339](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23339)

```grace
pub fn get_is_null(self, name: str) -> bool
```

Returns `true` if current row's named column is `NULL`.

### `SqliteStmt.all` · [L23346](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23346)

```grace
pub fn all(mut self) -> SqliteRows
```

Executes the statement and returns all rows in a 3-allocation flat-arena `SqliteRows`.

### `SqliteStmt.query` · [L23353](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23353)

```grace
pub fn query(mut self) -> SqliteRows
```

Alias for `stmt.all()`.

### `SqliteStmt.query_i64` · [L23357](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23357)

```grace
pub fn query_i64(mut self) -> i64
```

Executes the statement and returns the first row's first column as `i64` (zero `SqliteRows` allocation on PK fast path!).

### `SqliteStmt.query_f64` · [L23382](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23382)

```grace
pub fn query_f64(mut self) -> f64
```

Executes the statement and returns the first row's first column as `f64`.

### `SqliteStmt.query_str` · [L23389](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23389)

```grace
pub fn query_str(mut self) -> str
```

Executes the statement and returns the first row's first column as `str`.

### `SqliteStmt.query_bool` · [L23413](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23413)

```grace
pub fn query_bool(mut self) -> bool
```

Executes the statement and returns the first row's first column as `bool`.

### `SqliteStmt.to_json` · [L23420](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23420)

```grace
pub fn to_json(mut self) -> str
```

Directly streams all matching rows into compact RFC 8259 JSON (`[{...},...]`).

### `SqliteStmt.fetch_all_i64` · [L23432](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23432)

```grace
pub fn fetch_all_i64(mut self, col: i64) -> Vec[i64]
```

Vectorized single-loop extraction of `i64` column `col` across all matching rows into `Vec[i64]`.

### `SqliteStmt.fetch_all_str` · [L23470](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23470)

```grace
pub fn fetch_all_str(mut self, col: i64) -> StrVec
```

Vectorized single-loop extraction of `str` column `col` across all matching rows into `StrVec`.

### `SqliteStmt.changes` · [L23475](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23475)

```grace
pub fn changes(self) -> i64
```

Returns number of rows affected by the last DML execution.

### `SqliteStmt.last_insert_rowid` · [L23478](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23478)

```grace
pub fn last_insert_rowid(self) -> i64
```

Returns the rowid of the most recently inserted row.

### `Sqlite.open_memory` · [L23487](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23487)

```grace
pub fn open_memory() -> Sqlite
```

Opens an in-memory SQLite database (zero disk I/O, zero `fs` capability needed).

### `Sqlite.from_bytes` · [L23492](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23492)

```grace
pub fn from_bytes(data: Bytes) -> Sqlite
```

Loads a SQLite 3 database directly from an in-memory binary `.db` `Bytes` buffer.

### `Sqlite.open` · [L23499](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23499)

```grace
pub fn open(path: str) -> Sqlite with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Opens (or creates) a SQLite 3 database file at `path` with atomic auto-flush on commit.

### `Sqlite.open_fast` · [L23507](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23507)

```grace
pub fn open_fast(path: str) -> Sqlite with fs.Read + fs.Write
```

**Effects:** `with fs.Read + fs.Write`

Opens a database with writes buffered until flush, save or close.

### `Sqlite.open_readonly` · [L23513](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23513)

```grace
pub fn open_readonly(path: str) -> Sqlite with fs.Read
```

**Effects:** `with fs.Read`

Opens an existing SQLite file for reading.

### `Sqlite.open_snapshot` · [L23520](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23520)

```grace
pub fn open_snapshot(path: str) -> Sqlite with fs.Read
```

**Effects:** `with fs.Read`

Opens an immutable point-in-time read-only snapshot of an existing SQLite file
(acquires SQLite read locks once, replays any WAL, then serves all queries from
memory without re-reading the file on disk).

### `Sqlite.is_valid` · [L23526](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23526)

```grace
pub fn is_valid(self) -> bool
```

Returns `true` if the database handle is open and valid.

### `Sqlite.ok` · [L23530](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23530)

```grace
pub fn ok(self) -> bool
```

Returns `true` if the last operation succeeded (`last_code == SQLITE_OK`).

### `Sqlite.last_error` · [L23533](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23533)

```grace
pub fn last_error(self) -> ref str of(self)
```

Returns the last error message (or `""` if ok).

### `Sqlite.last_code` · [L23537](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23537)

```grace
pub fn last_code(self) -> i64
```

Returns the last SQLite status/error code (`0` = `SQLITE_OK`).

### `Sqlite.changes` · [L23541](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23541)

```grace
pub fn changes(self) -> i64
```

Returns the number of rows modified by the most recent INSERT/UPDATE/DELETE.

### `Sqlite.total_changes` · [L23545](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23545)

```grace
pub fn total_changes(self) -> i64
```

Returns total rows modified across this connection.

### `Sqlite.last_insert_rowid` · [L23549](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23549)

```grace
pub fn last_insert_rowid(self) -> i64
```

Returns the rowid of the most recently inserted row.

### `Sqlite.in_transaction` · [L23553](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23553)

```grace
pub fn in_transaction(self) -> bool
```

Returns `true` if currently inside an open transaction.

### `Sqlite.table_names` · [L23556](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23556)

```grace
pub fn table_names(self) -> StrVec
```

Returns all live user table names as a `StrVec`.

### `Sqlite.has_table` · [L23568](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23568)

```grace
pub fn has_table(self, name: str) -> bool
```

Returns `true` if table `name` exists.

### `Sqlite.row_count` · [L23574](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23574)

```grace
pub fn row_count(self, name: str) -> i64
```

Returns exact live row count of table `name` in O(1) time.

### `Sqlite.prepare` · [L23586](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23586)

```grace
pub fn prepare(mut self, sql: str) -> SqliteStmt
```

Compiles `sql` into a reusable prepared statement (`SqliteStmt`) using the O(1) connection plan cache.

### `Sqlite.exec` · [L23611](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23611)

```grace
pub fn exec(mut self, sql: str) -> bool
```

Executes one or more semicolon-separated SQL statements. Returns `true` iff all succeeded.

### `Sqlite.query` · [L23633](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23633)

```grace
pub fn query(mut self, sql: str) -> SqliteRows
```

Executes `sql` using the O(1) connection plan cache and returns all rows in a flat-arena `SqliteRows`.

### `Sqlite.query_all` · [L23643](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23643)

```grace
pub fn query_all(mut self, sql: str) -> SqliteRows
```

Alias for `db.query(sql)`.

### `Sqlite.query_i64` · [L23646](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23646)

```grace
pub fn query_i64(mut self, sql: str) -> i64
```

Executes `sql` and returns the first row's first column as `i64` (or `0`).

### `Sqlite.query_i64_or` · [L23653](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23653)

```grace
pub fn query_i64_or(mut self, sql: str, default_val: i64) -> i64
```

Executes `sql` and returns the first row's first column as `i64`, or `default_val` if no rows.

### `Sqlite.query_f64` · [L23660](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23660)

```grace
pub fn query_f64(mut self, sql: str) -> f64
```

Executes `sql` and returns the first row's first column as `f64` (or `0.0`).

### `Sqlite.query_str` · [L23667](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23667)

```grace
pub fn query_str(mut self, sql: str) -> str
```

Executes `sql` and returns the first row's first column as `str` (or `""`).

### `Sqlite.query_bool` · [L23674](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23674)

```grace
pub fn query_bool(mut self, sql: str) -> bool
```

Executes `sql` and returns the first row's first column as `bool`.

### `Sqlite.query_json` · [L23681](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23681)

```grace
pub fn query_json(mut self, sql: str) -> str
```

Executes `sql` and returns the result set directly as compact RFC 8259 JSON (`[{...},...]`).

### `Sqlite.begin` · [L23688](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23688)

```grace
pub fn begin(mut self) -> bool
```

Pins a snapshot. A conflicting commit returns SQLITE_BUSY until rollback.

### `Sqlite.begin_immediate` · [L23754](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23754)

```grace
pub fn begin_immediate(mut self) -> bool
```

Reserve the writer slot before reading the latest committed snapshot.

### `Sqlite.commit` · [L23773](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23773)

```grace
pub fn commit(mut self) -> bool
```

Commits the active transaction (and atomically persists file-backed DBs when `auto_flush` is enabled).

### `Sqlite.rollback` · [L23792](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23792)

```grace
pub fn rollback(mut self) -> bool
```

Rolls back all changes since `begin()`.

### `Sqlite.savepoint` · [L23808](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23808)

```grace
pub fn savepoint(mut self, name: str) -> bool
```

Creates a named savepoint (automatically starts a transaction if none is active).

### `Sqlite.release` · [L23821](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23821)

```grace
pub fn release(mut self, name: str) -> bool
```

Releases named savepoint `name` (commits outer transaction only if started implicitly by `savepoint`).

### `Sqlite.rollback_to` · [L23842](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23842)

```grace
pub fn rollback_to(mut self, name: str) -> bool
```

Rolls back all changes made since savepoint `name` (keeping the savepoint open per SQLite spec).

### `Sqlite.transaction` · [L23866](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23866)

```grace
pub fn transaction(mut self, body: fn() -> bool) -> bool
```

Runs `body` inside a transaction: commits if `body()` returns `true`,
otherwise rolls back all changes automatically.

### `Sqlite.to_bytes` · [L23877](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23877)

```grace
pub fn to_bytes(self) -> Bytes
```

Encodes committed data, or returns empty bytes for an unavailable snapshot.

### `Sqlite.save` · [L23883](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23883)

```grace
pub fn save(mut self) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Forces a rewrite of the opened file.

### `Sqlite.flush` · [L23894](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23894)

```grace
pub fn flush(mut self) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Flushes committed changes to disk.

### `Sqlite.backup_to` · [L23905](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23905)

```grace
pub fn backup_to(self, dest_path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Writes a committed snapshot under a destination lock and rollback journal.

### `Sqlite.save_to` · [L23911](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23911)

```grace
pub fn save_to(self, dest_path: str) -> bool with fs.Write
```

**Effects:** `with fs.Write`

Alias for `backup_to(dest_path)`.

### `Sqlite.set_auto_flush` · [L23916](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23916)

```grace
pub fn set_auto_flush(mut self, enabled: bool)
```

Toggles automatic disk flushing on autocommit/commit for file-backed databases.

### `Sqlite.checkpoint` · [L23919](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23919)

```grace
pub fn checkpoint(mut self) -> bool
```

Copy committed WAL pages to the main file and retire the sidecars.

### `Sqlite.wal_mode` · [L23932](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23932)

```grace
pub fn wal_mode(mut self) -> bool
```

Enable durable WAL commits for this file.

### `Sqlite.foreign_keys` · [L23935](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23935)

```grace
pub fn foreign_keys(mut self, on: bool)
```

Enables or disables per-connection foreign key checks outside a transaction.

### `Sqlite.busy_timeout` · [L23938](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23938)

```grace
pub fn busy_timeout(mut self, ms: i64)
```

Maximum milliseconds to wait for another writer or checkpoint.

### `Sqlite.pragma_i64` · [L23941](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23941)

```grace
pub fn pragma_i64(mut self, name: str, val: i64)
```

Sets a numeric PRAGMA (`PRAGMA <name> = <val>`).

### `Sqlite.pragma_str` · [L23946](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23946)

```grace
pub fn pragma_str(mut self, name: str, val: str)
```

Sets a string PRAGMA (`PRAGMA <name> = <val>`).

### `Sqlite.optimize` · [L23951](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23951)

```grace
pub fn optimize(mut self)
```

Flushes pending committed changes on file-backed databases.

### `Sqlite.close` · [L23959](https://github.com/egoist/grace/blob/master/std/sqlite.grace#L23959)

```grace
pub fn close(mut self)
```

Rolls back an active transaction before flushing earlier committed changes.
A failed flush leaves the handle open for a retry.

