# Using SQLite and PostgreSQL from Grace

Both modules are written in Grace and ship with the compiler. Native programs
can import them directly without installing a database client library.

- Use `std.sqlite` for in-process queries over data that fits in memory. It
  implements a subset of SQLite SQL and can read and write compatible SQLite 3
  files. Multiple handles can read snapshots. One writer can publish at a time.
- Use `std.postgres` to talk to a running PostgreSQL server over the version 3
  wire protocol. The server runs the SQL. Each connection performs blocking
  I/O and has its own transaction state and prepared statements.

Save each Grace block below as a separate program. For example, build the first
one with `grace build notes.grace --backend native --release -o notes` or run it
with `grace run notes.grace`. The PostgreSQL programs read `DATABASE_URL` and
require permission to create temporary tables. Neither touches permanent tables.

## Prepared CRUD with SQLite

This program inserts two notes, edits the first and removes the second in one
transaction. It prints `ready`. Returning `false` from the closure rolls back
the transaction, so the first failed row-count check stops the sequence.

```grace
use std.sqlite.{Sqlite}

fn main() {
    var db = Sqlite.open_memory()
    defer { db.close() }
    assert(db.is_valid(), db.last_error())
    assert(db.exec(sql"CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL)"), db.last_error())

    var add = db.prepare(sql"INSERT INTO notes (id, body) VALUES (?, ?)")
    var edit = db.prepare(sql"UPDATE notes SET body = :body WHERE id = :id")
    var remove = db.prepare(sql"DELETE FROM notes WHERE id = ?")
    assert(add.is_valid(), add.last_error())
    assert(edit.is_valid(), edit.last_error())
    assert(remove.is_valid(), remove.last_error())

    let saved = db.transaction(|| {
        add.reset().arg_i64(1).arg_str("draft").exec() == 1 &&
        add.reset().arg_i64(2).arg_str("discard").exec() == 1 &&
        edit.reset().bind_named_i64("id", 1).bind_named_str("body", "ready").exec() == 1 &&
        remove.reset().arg_i64(2).exec() == 1
    })
    assert(saved, db.last_error())

    var find = db.prepare(sql"SELECT id, body FROM notes WHERE id = ?")
    assert(find.is_valid(), find.last_error())
    let _ = find.reset().arg_i64(1)
    while find.step() {
        println(find.col_str(1))
    }
    assert(find.ok(), find.last_error())
}
```

`SqliteStmt` belongs to its database. It has no separate `close()`. Keep the
database open while using it. `step()` moves the statement to the next row.
Read `col_i64(0)`, `col_str(1)`, `col_is_null(1)` or `get_str("body")` before
stepping again or resetting. Finish the scan before modifying its source table.
Primary-key lookups and simple scans can read cells directly. Other plans,
including general joins, can materialize rows even when using `step()`.

## Binding and results in both modules

Use `sql"..."` for fixed SQL and bind values separately. The tag catches some
unsafe interpolation at compile time. It does not validate the database schema
or bind arguments. Placeholders stand for values. Choose table names, column
names and sort directions from trusted SQL fragments.

| Operation | SQLite | PostgreSQL |
| --- | --- | --- |
| Prepare one statement | `db.prepare(sql)` returns `SqliteStmt` | `pg.prepare(sql)` returns `PgStmt` |
| Positional placeholders | `?`, `?1`, `$1` | `$1`, `$2` and so on |
| Named placeholders | `:name`, `@name`, `$name` | Use numbered parameters |
| Execute fixed SQL, discarding rows | `db.exec(sql)` returns `bool` | `pg.exec(sql)` returns `bool` |
| Fetch a result set | `db.query(sql)` returns `SqliteRows` | `pg.query(sql)` returns `PgRows` |
| Inspect the last write | `changes()`, `total_changes()`, `last_insert_rowid()` | `rows_affected()` |

Check `stmt.is_valid()` after preparation. A SQLite plan can parse successfully
and still fail when executed. PostgreSQL infers parameter types while preparing
on the server. Cast ambiguous parameters explicitly, for example `$1::bigint`.

**Parameters start at 1. Rows and columns start at 0.** Use `arg_i64`,
`arg_f64`, `arg_bool`, `arg_str`, `arg_bytes` and `arg_null()` in parameter
order. The corresponding `bind_*` methods take an explicit position first,
as in `bind_str(2, "draft")`. Check `param_count()` if generating bindings.
SQLite distinguishes `:id`, `@id` and `:ID`. A bare name works if its prefix
is unambiguous. `parameter_index(name)` returns the one-based slot or zero.
Binding a missing name or an invalid position sets `SQLITE_RANGE` and blocks
execution until reset. The maximum numbered SQLite parameter is 32,766.

Call `reset()` before reusing a statement. It clears all slots to NULL, rewinds
the argument counter and retains the allocated buffers. Both modules also
offer `clear_bindings()` with the same behavior. They copy string and byte
arguments into statement-owned storage. The bindings and materialized rows
support values larger than 16 MiB. SQLite limits an individual value to
1,000,000,000 bytes and returns `SQLITE_TOOBIG` when a binding exceeds that
limit. PostgreSQL uses signed 32-bit wire lengths. Individual server types
can impose smaller limits. The PostgreSQL client uses 33-bit offsets within a
materialized result buffer. Use a cursor to keep each batch small enough to
fit in memory and avoid reaching the 8 GiB offset limit.

### Choosing a result shape

- `stmt.exec()` returns the affected row count or `-1` on failure. Zero is a
  valid count. `stmt.run()` returns a success flag. Use `all()` for `RETURNING`.
- `stmt.all()` and `stmt.query()` execute and materialize the result. A row set
  owns its values, so it can be read after resetting the statement. Inspect
  `len()`, `is_empty()`, `col_count()`, `col_name(i)` and `col_index(name)`.
  `col_index` returns the first matching zero-based index or `-1` if the name
  is missing. It uses the same ASCII case-insensitive lookup as the named
  getters. Give joined columns distinct aliases.
- Read `i64(row, col)`, `f64`, `bool`, `str` or `bytes`, or use named getters
  such as `get_i64(row, "id")`. Check bounds and `is_null(row, col)` or
  `get_is_null(row, "body")` first when NULL matters. Out-of-range accesses
  can look like NULL. `col_type(row, col)` gives the decoded type tag.
  `col_i64_vec(col)` and `col_str_vec(col)` extract whole columns.
- `query_i64`, `query_f64`, `query_str` and `query_bool` return the first cell.
  Call them on a connection with SQL or on a bound statement without arguments.
  An empty result, NULL or error can produce the same zero, empty string or
  `false`. SQLite also has `db.query_i64_or(sql, fallback)`.
- `stmt.to_json()` executes the statement. `rows.to_json()` encodes an existing
  result without executing it again. `query_json(sql)` materializes results
  first. The statement path can encode SQLite scans or PostgreSQL wire rows
  directly, but the returned string still holds the complete array of objects.
  Binary data becomes Base64 and non-finite floats become JSON `null`.

Check `ok()` and `last_error()` immediately after a query, even if it returned
rows or JSON. Errors can yield empty or partial results. Execution status is
shared across statements on a connection. Read it before another command,
including rollback, can replace it. `is_valid()` checks the handle, so a
constraint error can leave a valid connection with `ok() == false`.

## SQLite files and transactions

| Constructor | Behavior |
| --- | --- |
| `Sqlite.open_memory()` | Empty in-memory database. No file access required. |
| `Sqlite.from_bytes(image)` | Load a complete SQLite image into memory. An empty buffer opens an empty database. |
| `Sqlite.open(path)` | Read an existing file or start empty if missing. Write on each successful autocommit change or outer commit. |
| `Sqlite.open_fast(path)` | Buffer committed changes until `flush()`, `save()` or `close()`. A successful commit alone leaves them in memory. |
| `Sqlite.open_readonly(path)` | Require an existing file and reject writes. |
| `Sqlite.open_snapshot(path)` | Require an existing file, load it once (including any WAL) and reject writes. Later queries run from memory and do not see commits from other handles. |

The two writable file constructors require `fs.Read + fs.Write`. For either,
`""` and `":memory:"` open an in-memory database. The read-only and
snapshot constructors require `fs.Read`. Check `db.is_valid()` before use. Inspect `db.last_code()`
and `db.last_error()` on failure. Common codes include `SQLITE_CONSTRAINT` (19),
`SQLITE_READONLY` (8), `SQLITE_BUSY` (5) and `SQLITE_MISUSE` (21).

### Commit, rollback and close

`db.exec(sql)` accepts multiple statements and stops at the first failure.
Earlier statements may already have committed. Wrap a group of writes in
`begin()` and `commit()`, or use `transaction(|| { ... })` as above. Check every
operation. In an explicit transaction a failed statement can leave earlier
changes pending. Use `rollback()` to undo them. If a file write makes an
explicit `commit()` fail, the transaction remains open for retry or rollback.

Nested `begin()` calls fail. Use `savepoint("part")` for a nested unit of work.
`rollback_to("part")` undoes changes and keeps the savepoint. `release("part")`
removes it. An outermost savepoint created outside a transaction starts one
and commits it on release.

- `flush()` writes dirty committed data. `save()` forces a rewrite.
  `set_auto_flush(true)` enables automatic writes on future commits.
- `to_bytes()` creates a committed snapshot. `backup_to(path)` and its alias
  `save_to(path)` can replace a different destination file. During a transaction
  `to_bytes()` returns empty bytes and flush, save and backup fail.
- `close()` rolls back any open transaction and attempts to flush earlier
  committed changes. It returns no status. For buffered files, check `flush()`
  before closing. If closing fails to flush, the handle remains open and
  `is_valid()` stays true. Inspect `last_error()` and preserve the handle for
  retry or backup.

### Snapshots and competing writers

A file-backed handle refreshes its snapshot when it starts a SELECT or a
transaction, unless it has an open transaction or buffered changes. Finish
stepping a statement before starting another operation on the same handle.
Use a separate handle for each concurrent caller.

- `begin()` starts a deferred transaction. Reads see the same snapshot until
  the transaction ends. If another writer publishes first, committing changes
  based on the stale snapshot can return `SQLITE_BUSY`. Roll back and repeat
  the transaction against fresh data, including any reads that determined
  the writes.
- `begin_immediate()` or `BEGIN IMMEDIATE` reserves the writer slot before
  reading the latest snapshot. This is useful for read-modify-write
  operations. Keep the transaction short. Competing writers can fail to
  acquire the slot.
- `db.busy_timeout(1500)` sets a lock wait of up to 1,500 milliseconds for
  that handle. The default is zero. A timeout can help with a temporary
  lock. It cannot reconcile conflicting snapshots. Inspect `last_code()`
  and `last_error()` before rolling back.

With `open_fast`, a commit can leave buffered changes on the handle after
the writer reservation ends. A subsequent `flush()` can detect a conflict.
Use `open` when other handles need to see each successful commit immediately.

### Journaling and checkpoints

New file databases default to a rollback journal. Grace writes and syncs
the original versions of affected pages to a sibling `-journal` before
writing those pages in the main file. It syncs the database and removes the journal after the write.
A writable open can recover a supported interrupted journal. A read-only
open can return `SQLITE_BUSY` when recovery needs a write.

Call `wal_mode()` on a writable file handle outside a transaction to switch
to write-ahead logging. Run this example in a scratch directory. It creates
or updates `events.db` and inserts one row per run.

```grace
use std.sqlite.{Sqlite}

fn main() with fs.Read + fs.Write {
    var db = Sqlite.open("events.db")
    defer { db.close() }
    assert(db.is_valid(), db.last_error())
    db.busy_timeout(1500)
    assert(db.wal_mode(), db.last_error())
    assert(db.begin_immediate(), db.last_error())
    assert(db.exec(sql"CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, name TEXT)"), db.last_error())
    assert(db.exec(sql"INSERT INTO events(name) VALUES ('opened')"), db.last_error())
    assert(db.commit(), db.last_error())
    assert(db.checkpoint(), db.last_error())
}
```

In WAL mode, Grace appends changed pages and a commit marker to the log. The main file alone can be behind the latest commit. Grace
validates checksums, replays frames through the last valid commit and ignores
incomplete or uncommitted trailing frames. Preserve the sidecars with the
database. Never delete them to resolve a lock error.

Grace checkpoints automatically when a commit reaches 1,000 WAL frames.
Set `PRAGMA wal_autocheckpoint=250` to change the threshold on one connection.
Zero disables threshold-based checkpoints. An incomplete tail or a shared
index can still require a checkpoint before another append. Use
`PRAGMA data_version` on the same connection to detect newly observed
commits from other handles. A pinned transaction keeps its snapshot.

Call `checkpoint()` outside a transaction to flush buffered changes and
move committed WAL pages into the database. The journal mode stays WAL.
`PRAGMA wal_checkpoint(NOOP)` reports three columns without writing any
pages. The `busy` column indicates lock contention, `log` counts committed
frames and `checkpointed` counts frames copied to the main file. The latter
two are -1 outside WAL mode.

`PASSIVE` skips waiting. `FULL`, `RESTART` and `TRUNCATE` use the configured
busy timeout. An explicit checkpoint needs an exclusive database lock, so an
open external SQLite connection blocks it. Commits do not: next to an open
connection Grace appends to the shared log as SQLite itself does. Grace retires
the whole log after a successful checkpoint. It cannot checkpoint a partial
prefix while another reader pins the log. `TRUNCATE` reports zero frames
on success. If a checkpoint fails after a successful commit, retry only
the checkpoint to avoid duplicating the write.

File connections default to `PRAGMA synchronous=FULL`. `EXTRA` keeps the
same conservative directory synchronization in DELETE mode. Use
`synchronous=NORMAL` only if losing recent commits after power loss is
acceptable. In WAL mode it defers syncing appended frames until a
checkpoint. This includes the first frames of a new log, unless that commit
also reaches the auto-checkpoint threshold.
Rollback journaling retains full synchronization. Changes to this setting
are connection-local and require a transaction boundary. Grace rejects
`synchronous=OFF`.

### Compatibility limits

The engine loads the database into memory, keeps an undo log for transactions
and caches up to 512 parsed plans per handle. It supports prepared CRUD,
multi-row inserts, targeted UPSERT, `RETURNING *`, views, `WITH RECURSIVE`,
derived tables, `VALUES` queries, inner, left, right and full outer joins, grouping,
`HAVING`, aggregates, `UNION [ALL]`, `INTERSECT`, `EXCEPT`, ordering with explicit
NULL placement and limits. Use `EXPLAIN QUERY PLAN` to
inspect the selected Grace plan. `table_names()`, `has_table(name)`,
`row_count(name)` and `PRAGMA table_info(name)` inspect the loaded schema.
Use `PRAGMA index_list(name)` and `PRAGMA index_xinfo(index_name)` for index
metadata. You can also query `sqlite_schema` with filters and joins.

For a join on columns with the same names, use `USING(tenant_id, id)`.
A plain `SELECT *` includes each shared column once. A qualified reference
such as `left_table.id` still reads that side, including NULL for an
unmatched row. `NATURAL JOIN` matches all shared column names, so adding a
column can change the result. Use an explicit key list for a stable query.

Composite keys can mix ascending and descending fields. The following
schema keeps invoice numbers unique within each account and ensures
each payment references an existing invoice.

```sql
PRAGMA foreign_keys = ON;
CREATE TABLE invoices (
  account_id INTEGER NOT NULL,
  number INTEGER NOT NULL,
  amount INTEGER NOT NULL,
  PRIMARY KEY (account_id, number DESC)
);
CREATE TABLE payments (
  account_id INTEGER NOT NULL,
  invoice_no INTEGER NOT NULL,
  FOREIGN KEY (account_id, invoice_no)
    REFERENCES invoices (account_id, number) ON DELETE CASCADE
);
```

Bind both values in `SELECT amount FROM invoices WHERE account_id=? AND number=?`
to probe the full key. The comparison order in the WHERE clause can differ
from the declared key order. `PRAGMA table_info(invoices)` reports each key
column's one-based position. `PRAGMA index_xinfo` also reports sort direction.

Common table expressions and uncorrelated subqueries materialize within
the statement. Rebinding and executing again gets a new snapshot. A view
uses the connection's current snapshot and its own name scope. Use
`CREATE VIEW active_names AS SELECT name FROM users WHERE active` to store
a query and `DROP VIEW active_names` to remove it. A view accepts writes
when it has a matching `INSTEAD OF` trigger.

Recursive CTEs support `UNION` for duplicate elimination and `UNION ALL` for
repeated rows. Each recursive arm needs one direct reference to the CTE.
An inner `ORDER BY` sets the queue priority. Put a bound inside the CTE to
limit work even when the outer query needs all rows.

```sql
WITH RECURSIVE seq(n) AS (
  VALUES(1) UNION ALL SELECT n + 1 FROM seq LIMIT 100
)
SELECT sum(n) FROM seq
```

Queries can nest 64 levels. A correlated scalar subquery, `IN` or `EXISTS`
can reference the current row using an outer alias. For example, this query
returns one row per user who placed at least one order.

```sql
SELECT u.name FROM users AS u
WHERE EXISTS (SELECT 1 FROM orders AS o WHERE o.user_id = u.id)
```

Grace can build a reusable lookup for equality probes. Recursive arms
do not support aggregates.

Use window functions to rank rows or compute running aggregates without
collapsing each group. For example, the following query assigns an order
number and a running total within each account.

```sql
SELECT account_id, id,
       row_number() OVER w AS position,
       sum(amount) OVER w AS balance
FROM entries
WINDOW w AS (PARTITION BY account_id ORDER BY id)
ORDER BY account_id, id
```

An explicit frame can use `ROWS`, `RANGE` or `GROUPS`. The window's
`ORDER BY` controls the calculation. Use the outer `ORDER BY` to control
the order of the returned rows. Grace materializes window results.
Wide frames using `EXCLUDE` or `group_concat` can require repeated scans.

SQLite checks `ON CONFLICT` clauses in order. An optional final clause
without a target handles remaining unique conflicts. A false or NULL
`DO UPDATE ... WHERE` condition leaves the existing row unchanged and
produces no `RETURNING` row.

- Use UTF-8 or UTF-16 (`PRAGMA encoding = 'UTF-8' | 'UTF-16le' | 'UTF-16be'`)
  rowid or `WITHOUT ROWID` tables, single-column or composite `PRIMARY KEY`
  and `UNIQUE` constraints, `NOT NULL`, literal or dynamic `DEFAULT (expr)` /
  `CURRENT_TIMESTAMP` defaults, and `GENERATED ALWAYS AS (...) VIRTUAL | STORED`
  generated columns. Use `INTEGER PRIMARY KEY` for a rowid alias. Adding
  `AUTOINCREMENT` records the committed high-water mark in `sqlite_sequence`.
  A rollback undoes sequence changes. `arg_bool` stores 1 or 0.
- Explicit collations (`COLLATE BINARY`, `COLLATE NOCASE`, `COLLATE RTRIM`)
  apply across expressions, sorting, grouping, `DISTINCT`, set operations,
  windows, joins, `UNIQUE`/`PRIMARY KEY` constraints, composite indexes,
  foreign keys, `UPSERT`, `PRAGMA index_xinfo` and `REINDEX`.
- Partial indexes (`CREATE [UNIQUE] INDEX ... WHERE ...`) and expression
  indexes (`CREATE INDEX ... ON t(lower(name), ...)`) are enforced on writes,
  persisted in SQLite's native index B-tree format and verified with the
  `sqlite3` CLI.
- Column and table `CHECK` constraints evaluate the candidate row and reject a
  false result. A NULL result passes. Parameters and subqueries are unsupported
  in checks.
- `STRICT` tables enforce column types (including `STRICT, WITHOUT ROWID`).
  Use `ANY` to preserve a value's storage class. Use `ALTER TABLE` to add a
  column, drop a column (`DROP COLUMN`), rename a table or rename a column.
  Renames rewrite dependent schema definitions and reject changes that would
  make a reference ambiguous.
- `UPDATE ... FROM ...`, `CREATE TEMP TABLE/INDEX/VIEW/TRIGGER`, `REINDEX`,
  `ANALYZE`, `VACUUM` and `VACUUM INTO 'path'` are supported.
- Single-column and composite foreign keys support `NO ACTION`, `RESTRICT`, `CASCADE`,
  `SET NULL` and `SET DEFAULT` on parent deletes and updates. A restriction
  applies immediately, including on a deferred foreign key. Enable enforcement on each connection using `db.foreign_keys(true)`
  before starting a transaction. Check `PRAGMA foreign_key_list(table_name)`
  for declarations and `PRAGMA foreign_key_check` for existing violations.
  A failed deferred commit leaves the transaction open for repair or rollback.
  As in SQLite, a NULL in any child component exempts the row from the
  foreign key check. Grace accepts `MATCH` names and uses `MATCH SIMPLE`
  semantics for all of them.
- Use `BEFORE` and `AFTER` triggers on tables or `INSTEAD OF` on views.
  A trigger runs once per affected row. Use `OLD` for deletes, `NEW` for
  inserts and both for updates. The body can contain `SELECT`, `INSERT`,
  `UPDATE` and `DELETE` statements. Parameters, schema changes and nested
  `RETURNING` clauses are rejected. Enable recursive firing with
  `PRAGMA recursive_triggers=ON`. Trigger nesting is limited to 64 levels.
- Column affinity applies to writes and comparisons. For example, an ordinary
  `NUMERIC` column stores `'3.0e+5'` as integer 300000. A `TEXT` column stores
  the real number `1.0` as `'1.0'`.
- Built-in scalar functions include SQLite Date/Time (`date`, `time`,
  `datetime`, `julianday`, `unixepoch`, `strftime`, `timediff` with modifiers)
  and JSON1 (`json`, `json_valid`, `json_type`, `json_extract`, `->`, `->>`,
  `json_array`, `json_object`, `json_insert`, `json_replace`, `json_set`,
  `json_remove`, `json_patch`, `json_array_length`, `json_quote`,
  `json_group_array`, `json_group_object`, `json_each`, `json_tree`).
- Text `length` and `substr` count Unicode code points. Blob operations count
  bytes. Unknown scalar functions and invalid argument counts fail preparation.
- File databases support power-of-two page sizes from 512 to 65,536 bytes
  (`PRAGMA page_size`) and `PRAGMA auto_vacuum = NONE | FULL | INCREMENTAL`
  (plus `PRAGMA incremental_vacuum`), including SQLite pointer-map pages.
  A valid file can still be read-only when it reserves page space for
  extensions. Empty 12-byte page trailers are preserved on rewrite. Other
  reserved layouts and nonempty trailers allow exact snapshots only.
- Budget memory and disk space for a full image and journal or WAL. File
  databases default to 4,096-byte pages and preserve the configured page size
  across commits. Switching modes or changing page size can require a
  rollback-journal write. Updates to unindexed values patch records in place
  (including in-place cell shrinking within SQLite's fragmented free-byte
  budget) or repack the affected leaf pages without cloning the full file
  image. Page splits, overflow changes and indexed updates can require
  rebuilding the B-trees. Both journal modes publish only the pages affected
  by a commit.
- File databases support `journal_mode=DELETE`, `journal_mode=WAL` and
  the synchronization settings above. Recovery supports a single-segment
  rollback journal, including sparse page records. Use SQLite itself to recover other journal layouts.
  `from_bytes` reads only the supplied image and cannot discover sidecars.
  Browser builds support `open_memory()` and byte images. Opening a local path
  in the browser reports `SQLITE_CANTOPEN`. Windows flushes file handles and
  requests a directory flush where the filesystem supports it.
- `PRAGMA integrity_check` and
  `quick_check` inspect the loaded data. Use the SQLite CLI independently to
  check an exported file.

## Prepared CRUD with PostgreSQL

Set `DATABASE_URL` to a test database, for example
`postgresql://app@db.example.org:5432/example?sslmode=verify-full`. Supply the
password through `PGPASSWORD` if omitted from the URL. The program checks each
operation, reports the error before rolling back and closes the connection even
if startup fails.

```grace
use std.postgres.{PgConn}
use std.sys

fn edit_notes(mut pg: PgConn) -> bool {
    if !pg.exec(sql"CREATE TEMP TABLE notes (id INT PRIMARY KEY, body TEXT) ON COMMIT DROP") {
        return false
    }
    var add = pg.prepare(sql"INSERT INTO pg_temp.notes (id, body) VALUES ($1, $2)")
    if !add.is_valid() || add.reset().arg_i64(1).arg_str("draft").exec() != 1 { return false }

    var edit = pg.prepare(sql"UPDATE pg_temp.notes SET body = $1 WHERE id = $2")
    if !edit.is_valid() || edit.reset().arg_str("ready").arg_i64(1).exec() != 1 { return false }

    var find = pg.prepare(sql"SELECT id, body FROM pg_temp.notes WHERE id = $1")
    if !find.is_valid() { return false }
    let rows = find.reset().arg_i64(1).all()
    if !pg.ok() || rows.len() != 1 { return false }
    println(rows.get_str(0, "body"))

    var remove = pg.prepare(sql"DELETE FROM pg_temp.notes WHERE id = $1")
    remove.is_valid() && remove.reset().arg_i64(1).exec() == 1
}

fn main() -> i64 with env.Read + net.Connect + net.Dns + fs.Read {
    let uri = sys.env("DATABASE_URL")
    if uri == "" { println("Set DATABASE_URL first"); return 1 }
    var pg = PgConn.connect(uri)
    defer { pg.close() }
    if !pg.is_valid() || !pg.begin() || !edit_notes(mut pg) || !pg.commit() {
        println("Transaction failed " + pg.sqlstate() + " " + pg.last_error())
        if pg.is_valid() && pg.in_transaction() { let _ = pg.rollback() }
        return 1
    }
    0
}
```

### Connecting and authenticating

`PgConn.connect(text)` uses `PgConfig.parse(text)`. For programmatic settings,
pass a config to `PgConn.connect_config(cfg)`. `PgConfig.from_env()` reads
`PGHOST`, `PGHOSTADDR`, `PGPORT`, `PGUSER`, `PGPASSWORD`, `PGPASSFILE`,
`PGDATABASE`, `PGOPTIONS`, `PGSSLMODE`, `PGSSLROOTCERT`, `PGSSLCERT`,
`PGSSLKEY`, `PGCHANNELBINDING`, `PGGSSENCMODE` and `PGTARGETSESSIONATTRS`.
When no password is supplied directly, Grace looks up matching credentials in
`passfile`, `PGPASSFILE` or `~/.pgpass` (enforcing mode `0600` on Unix).
Defaults are `127.0.0.1`, port 5432, `USER` or `postgres`, an empty password,
the initial user name as the database, and `prefer`. Parsing overlays values on
these defaults. Specify the database explicitly when changing users.

- Both `postgres://` and `postgresql://` URLs accept percent-encoded values.
  Keyword/value strings support single quotes and backslash escapes, for
  example `host=localhost dbname='demo shop' application_name=report`.
  Supported libpq options include `options`, `passfile`, `sslrootcert`,
  `sslcert`, `sslkey`, `gssencmode` (`disable` or `prefer`; `require` is
  rejected), `keepalives`, `keepalives_idle`, `keepalives_interval`,
  `keepalives_count` and `load_balance_hosts` (`disable` or `random`).
  `cfg.is_valid()` and `cfg.validation_error()` report malformed settings or
  unknown options before dialing.
- For failover, pass a comma-separated list such as
  `host=db1,db2 port=5432,5433 target_session_attrs=read-write sslmode=verify-full`.
  Hosts are tried in order (or shuffled when `load_balance_hosts=random`). Use
  a shared port or one per host. A parallel `hostaddr` list can specify dial
  addresses separately from TLS hostnames.
  Authentication rejection stops retries. The chosen connection keeps its
  actual endpoint for cancellation. Failover applies when connecting and
  never replays a failed SQL operation.
- `target_session_attrs` accepts `any`, `primary`, `standby`, `read-write`,
  `read-only` and `prefer-standby`. A primary can have a read-only default.
  Inspect `host_count()`, `host_at(i)`, `port_at(i)` and `hostaddr_at(i)`
  on the configuration using zero-based indexes.
- `connect_timeout` is in seconds and defaults to 10. `PgConn.connect_timeout`
  and `cfg.with_timeout_ms` take milliseconds. The timeout also configures TCP
  socket I/O. It is not an overall deadline for an SQL statement.
- Native TCP supports dual-stack IPv4 and IPv6 literals and DNS (`A` and `AAAA`
  records, trying resolved addresses in order). Put IPv6 literals in brackets
  in a URI, as in `postgres://[::1]:5432/example`. A host beginning with `/`
  selects a Unix socket. For example,
  `postgres:///example?host=/var/run/postgresql&port=5432` selects the socket
  named `.s.PGSQL.5432` in that directory. This requires a runtime and server
  with Unix socket support. Unix socket connections bypass TLS for all modes.
- The startup exchange accepts AuthenticationOk, cleartext password, MD5,
  SCRAM-SHA-256, SCRAM-SHA-256-PLUS and TLS client-certificate (`cert` / mTLS)
  authentication via `sslcert` and `sslkey` (or `TlsConfig.with_client_cert`).
  GSS/SSPI authentication is unsupported. Without required channel binding, a
  cleartext password request can be honored even on a plaintext connection.
- Set `channel_binding=require` with `sslmode=verify-full` to require
  SCRAM-SHA-256-PLUS over verified TLS. The default `prefer` selects PLUS
  when offered over TLS. `disable` opts out. Supply the policy in the
  connection string, `PGCHANNELBINDING` or `cfg.with_channel_binding(policy)`.
  `pg.is_channel_bound()` reports whether the current session authenticated
  with PLUS. Grace rejects PLUS when it cannot derive the TLS endpoint
  binding from the certificate's signature digest.

### TLS on TCP

Set `sslmode=verify-full` explicitly for a remote host whose certificate
matches its name. The default can fall back to plaintext.

| `sslmode` | Behavior |
| --- | --- |
| `disable` | Connect in plaintext. |
| `prefer` | Request TLS. Continue in plaintext if the server declines the request. Skip certificate and hostname verification. |
| `require` | Require TLS. Skip certificate and hostname verification. |
| `verify-ca` | Require TLS and validate the certificate chain. Skip hostname verification. |
| `verify-full` | Require TLS, validate the chain and check the host name. |

`allow` maps to `prefer`. Unrecognized modes fail validation. An unsuccessful TLS
handshake fails the connection. Grace supports TLS 1.3 only. By default it
sends a PostgreSQL SSLRequest first. `sslnegotiation=direct` starts TLS
immediately with the `postgresql` ALPN protocol on compatible servers.

By default, certificate validation uses the runtime CA bundle. It checks
`GRACE_CA_FILE`, then `SSL_CERT_FILE`, then the platform trust store. For a
custom PEM bundle or mTLS client certificate, pass `sslrootcert`, `sslcert`
and `sslkey` in the connection string (or `PGSSLROOTCERT`, `PGSSLCERT`,
`PGSSLKEY`), or import `TlsConfig` from `std.tls` and use
`cfg.with_tls(TlsConfig.with_ca(pem, ""))` / `TlsConfig.with_client_cert(...)`
or pass the TLS config to `PgConn.connect_tls`. The PostgreSQL SSL mode
controls verification even with a custom CA. `connect_tls` upgrades
`disable` and `prefer` to `require` for TCP. Check `is_tls()` for encryption
status. It does not indicate which verification checks ran.

### Statements, types and errors

A `PgConn` should have one owner at a time. `prepare(sql)` caches a named
server statement by exact SQL on that connection. Repeated preparations can
share the same server statement. `stmt.close()` closes that statement and
evicts the cache entry. Other handles for the same SQL become invalid.
Use `pg.cached_statements()` to inspect the cache. `pg.clear_statement_cache()`
closes the driver's cached statements in one round trip and preserves
statements created with SQL `PREPARE`. Drain open pipelines and close cursors
before clearing the cache. `pg.deallocate_all()` invalidates all prepared
handles. `pg.close()` ends the session, including its cached statements. Avoid generating unbounded distinct
SQL strings on long-lived connections.

`pg.exec(sql)` uses the simple query protocol. `pg.query(sql)` normally uses
the prepared path. Multiple statements use the simple protocol, which
retains only the last row set. A trailing semicolon or a semicolon inside a
quoted value or comment keeps the prepared path. Use `query_simple(sql)` to
request text results explicitly. `rows.col_oid(col)` exposes the server type.

| Prepared result | Grace representation |
| --- | --- |
| `int2`, `int4`, `int8`, `oid` | `i64`. Check the target width before binding an integer. |
| `float4`, `float8`, `bool` | `f64` or `bool` |
| `bytea` | `Bytes`. Use `arg_bytes` for raw binary input. |
| Text types, `xml`, `uuid` | `str`, including the formatted UUID (`arg_uuid` / `bind_uuid` encode binary UUIDs) |
| `json`, `jsonb` | JSON text via `str`, embedded values in JSON exports (`arg_jsonb` / `bind_jsonb` encode binary JSONB) |
| `date`, `timestamp`, `timestamptz` | `datetime(row, col)` converts finite values to `DateTime`; `str()` and `to_json()` format ISO-8601 strings |
| `time`, `timetz`, `interval`, `money`, `bit`, `varbit` | Binary-decoded canonical text via `str()` |
| `inet`, `cidr`, `macaddr`, `macaddr8` | Binary-decoded canonical network/MAC text via `str()` |
| `point`, `line`, `lseg`, `box`, `path`, `polygon`, `circle` | Binary-decoded geometric text via `str()` |
| `numeric` | Exact binary-decoded decimal text (`NaN`, `Infinity`, scale preserved) via `numeric(row, col)` or `str()`; bind with `arg_numeric` |
| Built-in ranges & multiranges (`int4range`, `numrange`, `tsrange`, `tstzrange`, `daterange`, `int8range`, `*_multirange`) | Binary-decoded PostgreSQL range text via `str()` |
| Built-in arrays (scalar & multidimensional, binary-decoded) | `array(row, col)` returns a `PgArray` with shape, bounds and typed element access |
| Other custom/extension types | Server text. |

Bind a `DateTime` using `arg_datetime(dt)`. A `date` or `timestamp` keeps
local calendar fields. A `timestamptz` keeps the instant. The wire format
uses microseconds. For `WHERE id = ANY($1::bigint[])`, pass a `Vec[i64]`
to `arg_i64_array`. Typed one-dimensional binary array binders cover
`arg_i64_array`, `arg_f64_array`, `arg_str_array`, `arg_bool_array`,
`arg_bytes_array` and `arg_uuid_array`. Use `arg_null()` for a SQL NULL array.
Use `stmt.query_into(mut rows)` to reuse an existing `PgRows` buffer across
repeated queries without allocating a new row container.

For nullable or multidimensional arrays, use `rows.array(row, col)` or
construct a `PgArray.new(OID_TEXT)` with the matching element OID. Push
elements using `push_str`, `push_i64`, `push_f64`, `push_bool`, `push_bytes`,
`push_datetime` or `push_null()` for SQL NULL. The string `"NULL"` stays a
string. Use `reshape(sizes, lower_bounds)` to specify up to six dimensions in
row-major order. Check its boolean return value. Bind the array with
`arg_array(a)` or `bind_array(index, a)` to snapshot values and bounds in
binary wire format.

For a server error, capture `sqlstate()`, `last_error()`, `error_severity()`,
`error_detail()`, `error_hint()`, `error_constraint()`, `error_where()`,
`error_position()`, `error_schema()`, `error_table()` and `error_column()` as
needed. Server `NoticeResponse` diagnostics (`RAISE NOTICE`, warnings) are
collected in a bounded queue readable via `has_pending_notice()`,
`pop_notice()` (returning `PgNotice`) and `clear_notices()`. A unique
violation has SQLSTATE `23505`. Local and transport failures can have an empty
SQLSTATE. Close an invalid connection. `ping()` issues `SELECT 1` and changes
the last operation status. `cancel()` sends a cancellation request on a
separate connection without negotiating TLS, even when the query uses TLS. A
true return value confirms only that the request was written.

`begin()`, `commit()`, `rollback()` and `transaction(|| { ... })` work on the
current session. Nested `transaction` calls use savepoints and preserve the
statement error after a successful rollback. `begin_isolation` accepts
`READ UNCOMMITTED`, `READ COMMITTED`, `REPEATABLE READ` and `SERIALIZABLE`. Use `savepoint`, `rollback_to` and `release` inside
an explicit transaction. `tx_status()` reports 73 (idle), 84 (in transaction)
or 69 (failed transaction). `in_transaction()` includes the failed state.
After a statement error in a transaction, roll back to a prior savepoint or
roll back the transaction before issuing more queries.

## COPY, pipelines and pooling

This program acquires a connection, copies two rows into a temporary table,
then queues two lookups in reverse ID order. The result vector follows request
order. The two `defer` blocks run in reverse order, returning the connection
before the pool closes.

```grace
use std.postgres.{PgConn, PgPool}
use std.sys

fn load_scores(mut pg: PgConn) -> bool {
    if !pg.exec(sql"CREATE TEMP TABLE scores (id INT PRIMARY KEY, score INT) ON COMMIT DROP") {
        return false
    }
    if !pg.copy_begin(sql"COPY pg_temp.scores (id, score) FROM STDIN") { return false }
    if !pg.copy_write_str("1\t80\n2\t95\n") {
        pg.copy_abort("input failed")
        return false
    }
    if pg.copy_end() != 2 { return false }

    var score = pg.prepare(sql"SELECT score FROM pg_temp.scores WHERE id = $1")
    if !score.is_valid() { return false }
    var batch = pg.pipeline()
    let _ = batch.push_stmt(score.reset().arg_i64(2))
    let _ = batch.push_stmt(score.reset().arg_i64(1))
    let values = batch.query_all_i64()
    pg.ok() && values.len() == 2 && values[0] == 95 && values[1] == 80
}

fn main() -> i64 with env.Read + net.Connect + net.Dns + fs.Read {
    let uri = sys.env("DATABASE_URL")
    if uri == "" { println("Set DATABASE_URL first"); return 1 }
    var pool = PgPool.connect(uri, 4)
    defer { pool.close() }
    var pg = pool.acquire()
    if !pg.is_valid() {
        println(pg.last_error())
        pg.close()
        return 1
    }
    defer { pool.release(mut pg) }
    if !pg.begin() || !load_scores(mut pg) || !pg.commit() {
        println("Batch failed " + pg.last_error())
        if pg.is_valid() && pg.in_transaction() { let _ = pg.rollback() }
        return 1
    }
    println("Read scores in request order")
    0
}
```

### Bulk input and large results

For input, call `copy_begin` with `COPY ... FROM STDIN`, then
send chunks with `copy_write_str` or `copy_write_bytes`. Supply delimiters,
escaping, NULL markers and any binary framing required by the COPY format.
Call `copy_abort(reason)` to abandon an active import. A successful write
only means the chunk was sent. Check `copy_end()` for the server's final row
count or `-1` on error.

For typed binary input, use `copy_binary`. The writer buffers rows, streams
chunks incrementally and checks the field count. Supply the exact wire types
of the destination columns (`i16`, `i32`, `i64`, `f32`, `f64`, `bool`, `str`,
`bytes`, `date`, `timestamp`, `timestamptz`, `uuid`, `jsonb`, `numeric`,
`i64_array`, `f64_array`, `str_array` or `null`). Call `abort()` to cancel.

```grace
use std.postgres.{PgConn}

fn load_binary(mut pg: PgConn) -> bool {
    var writer = pg.copy_binary("COPY scores(id, score) FROM STDIN (FORMAT binary)")
    if !writer.is_valid() { return false }
    let _ = writer.row().i32(1).i32(80)
    let _ = writer.row().i32(2).i32(95)
    writer.finish() == 2
}
```

For typed output, start `pg.copy_binary_out("COPY scores TO STDOUT (FORMAT binary)")`.
Call `next()` to advance, then read fields with `i64(col)`, `u32(col)`,
`f64(col)`, `bool(col)`, `str(col)`, `bytes(col)`, `date(col)`,
`timestamp(col)`, `timestamptz(col)`, `uuid(col)`, `jsonb(col)`,
`numeric(col)` or `array(col)`. Check `is_null(col)` or `size(col)`
to distinguish NULL and empty values. COPY reports field formats without
type OIDs, so choose the getter for the actual column type. `finish()` drains
an early exit and returns the final row count or -1 on failure.

For raw output, call `copy_out_begin("COPY ... TO STDOUT")`. Reuse a `Bytes`
buffer with `copy_read_into(mut chunk)`. A positive return value is the
payload size, zero marks the end and -1 signals an error. `copy_out_end()`
drains any remaining data and reports the server row count. Binary COPY
includes the stream header and trailer. Treat chunks as wire payloads.

For bounded batches of query results, call `open_cursor()` on a bound
statement inside a transaction. Check `cursor.is_valid()`. Loop over
`cursor.fetch(1000)` and read each `cursor.rows()`. Call `cursor.close()`
even after an early exit. Check `pg.ok()` before committing.

### Pipelining independent queries

Prepare all statements on the same connection before calling `pg.pipeline()`.
`push_stmt` encodes the current arguments immediately, so the statement can
be rebound for the next request. Use one of the following methods to consume
the results. Each sends the batch if needed.

- `exec_all()` returns the total affected count or `-1` for an error.
- `query_all_i64()` reads the first cell of each completed query. Missing
  rows and NULLs produce zero. Check `pg.ok()` and the result count.
- `next()` advances one result at a time. Read `rows()` or `affected()` after
  each success. Keep calling `next()` until it returns false, then check
  `pg.ok()`. Calling `sync()` alone sends the batch and leaves results unread.

Call `pipe.reset()` after fully consuming a pipeline to reuse its buffers for
another batch, or create a fresh pipeline per batch. Keep batches bounded
because the outbound buffer grows with the queued work. A server error can
skip later commands until the protocol sync point. Avoid interleaving a
pipeline, COPY, a cursor, notification polling or other queries on the same
connection. Close a connection with unread results if you cannot drain it.

### Returning connections

`PgPool.connect(uri, limit)` initializes a pool and opens connections lazily.
Configure lifecycle policies with `with_max_idle_ms(ms)`,
`with_max_lifetime_ms(ms)` and `with_reset_on_release(true)`.
The minimum limit is one. `pool.is_valid()` only checks initialization.
`acquire()` reuses a healthy idle handle (evicting expired idle/lifetime
connections and non-blocking dead peers whose backend disconnected or
terminated) or opens a fresh connection up to the limit. When full, it waits
up to the configured timeout. `try_acquire()` skips this wait.
`acquire_timeout(ms)` overrides the slot wait. Dialing a new connection still
uses the connection timeout. A failed acquisition returns an invalid handle.
Inspect its error and close it without releasing it into the pool.

Call `pool.release(mut pg)` exactly once per successful acquisition, even if
the connection later failed. Stop using the handle and all associated
statements and cursors after release. Release attempts to roll back an open
transaction and discards invalid connections and sessions with unfinished
COPY, cursor or pipeline operations. When `with_reset_on_release(true)` is
enabled, release runs `DISCARD ALL`, clears queued notices and notifications
and resets cached prepared statements; by default (`false`), session settings,
temporary tables and cached statements stay warm for reuse. Use a dedicated
connection for long-lived `listen(channel)` subscriptions.
`notify(channel, payload)` sends a notification. `pop_notify()` reads queued
events and `poll_notify(ms)` can wait for one. Check `is_valid()` on the
returned `PgNotify` before reading `channel()`, `payload()` or `pid()`.

Use `active_count()` and `idle_count()` to inspect the pool. Stop new
acquisitions and return all connections before `close()` or `close_all()`.
Once closed, `close()` / `close_all()` close all idle connections and reject
future acquisitions (`acquire()` / `try_acquire()` return an invalid handle).

## Testing and benchmarks

From the repository root, run `grace test tests/db_tests.grace` for SQLite
and a loopback PostgreSQL protocol test. It also checks files against
`sqlite3` when installed and contacts a real server if `GRACE_DB_TEST_URL`
is set. Run `grace test tests/sqlite_integrity_tests.grace` for additional
file and rollback tests and `grace test tests/sqlite_wal_codec_tests.grace`
for WAL replay and damaged-frame tests. Run `grace test tests/sqlite_pager_tests.grace`
for interrupted journal recovery. With Python 3 installed, `python3 tests/sqlite_concurrency.py`
tests competing processes, lock timeouts and interoperability with Python’s SQLite.
On POSIX, add `--kill-during-write` to interrupt a test writer after it modifies
page one and verify byte-for-byte recovery with both engines.
The [benchmark runner](../bench/db/README.md) can
start a disposable PostgreSQL server with `python3 bench/db/run.py --tests-only`.
Add `--test-tls` to exercise verified TLS and direct negotiation with an ephemeral test certificate.
