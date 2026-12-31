# Grace standard library

The compiler embeds the Grace sources under [std/](std/) using [`include_str`](compiler/embedded.grace). Each `use` selects a module or its public members. The compiler loads the platform implementations needed by the program. If you edit a standard library module in this checkout, rebuild the compiler before testing the change through an import.

## Read a CSV file into an ordered map

```grace
use std.csv.{CsvDoc}
use std.str
use std.collections_ext.{BTreeMap}

fn main() {
    let rows = CsvDoc.parse_with_headers("id,qty\n5,12\n2,9\n")
    assert(rows.is_valid(), rows.error_msg())
    var by_id = BTreeMap.new()
    for i in 0..rows.row_count() {
        let id = rows.get_i64_by_header(i, "id")
        let qty = rows.get_i64_by_header(i, "qty")
        by_id.insert(id, qty)
    }
    println(str.from_i64(by_id.get_or(5, 0)))
}
```

Save the example as `inventory.grace` and run `grace run inventory.grace`. It prints `12`. The CSV header supplies the column names. The first data row has index zero. `BTreeMap` stores integer keys and values and supports ordered range queries.

## Core values and containers

| Module | What to use it for |
| --- | --- |
| `std.prelude`, `std.effects` | Core traits, option and result types, and effect declarations |
| `std.str` | UTF-8 validation, byte offsets, slices, search, splitting, formatting and parsing. Use `StringBuilder` for incremental text and `StrVec` for lists of strings. |
| `std.bytes` | Search, count, compare or fill bytes. The built-in `Bytes` type also has endian-aware integer reads and writes, `copy_from` and `slice_copy`. |
| `std.collections` | `HashMap`, `SecureMap`, `HashSet`, `StrMap`, `Dict`, `Deque` and `BinaryHeap`. Use `Vec[T]` for indexed sequences. |
| `std.iter` | Generic `Vec[T]` combinators that borrow their source (`ref Vec[T]`): `map`, `filter`, `fold`, `for_each`, `any`, `all`, `count`, `sum_i64` and explicit `clone_vec`. Zero-allocation lazy cursors: `iter`, `filter_lazy`, `map_lazy`, `filter_map_lazy` (`Iter[T]`, `FilterIter[T]`, `MappedIter[T, U]`, `FilteredMappedIter[T, U]`) with chaining `iter(v).filter(p).map(f)`, `has_next`, `next`, read-only `fold`/`collect`. For string vectors use `StrVec`. |
| `std.collections_ext` | `BTreeMap`, `BTreeSet`, `LruCache`, `RingBuf`, `BloomFilter` and `DynBitSet` |
| `std.sort` | Ascending and descending integer, float and string sorts, comparator sorting, selection, binary search and lower and upper bounds |
| `std.mem`, `std.bits` | Alignment and padding, integer rotations, byte swaps, wrapping arithmetic, carry and borrow, variable-length integers and `BitSet` |
| `std.arena` | Explicit cumulative byte-budgeted arena capability (`arena.with_capacity(limit)`, `alloc`, `used`, `budget`), trapping with `arena_budget_exceeded` on overflow; the underlying first-class `Arena` is released by RAII at scope exit |
| `std.math`, `std.bigint` | Integer and floating-point math, conversions, transcendental functions and arbitrary-precision `BigInt` arithmetic |
| `std.simd`, `std.hint` | Vector operations, masks, reductions, prefetch and branch hints. Check instruction requirements on the deployment CPU. |
| `std.hash`, `std.rand` | WyHash, CRC-32C, SipHash and FNV-1a. Seed `Rng` for repeatable sampling and shuffling. |

## Formats, encoding and text

| Module | Main interfaces |
| --- | --- |
| `std.json` | `JsonDoc` and `JsonBuilder`, validation, minification and path queries |
| `std.toml`, `std.yaml` | `TomlDoc`, `YamlDoc`, builders, path lookup and JSON conversion |
| `std.csv` | `CsvDoc` and `CsvWriter` with headers, custom delimiters and TSV support |
| `std.enc` | Hex, Base32, Base64 and Base64URL. The Base64 decoder accepts either alphabet. The URL decoder rejects standard-only characters. Invalid input yields an empty buffer. |
| `std.compress` | DEFLATE, zlib, gzip, LZ4 blocks and frames, CRC-32, Adler-32 and xxHash32. The checked decoders return `DecompressResult`. |
| `std.regex` | `Regex.compile`, matching, captures, search and replacement |
| `std.url`, `std.uuid` | `Url`, `QueryParams`, percent and form encoding, UUID v4 and v7, and ULIDs |
| `std.time`, `std.datetime` | Monotonic and wall clocks, sleeping, `Instant`, `Duration`, `DateTime`, UTC offsets, ISO 8601 and HTTP dates |

## Processes and concurrency

| Module | Main interfaces |
| --- | --- |
| `std.io`, `std.fs` | Standard streams, text and binary file I/O, directory traversal, path helpers, `fs.dir(root)` directory-scoped capability (`DirCap`), and non-blocking advisory `fs.lock_file` / `fs.unlock_file` (POSIX only) |
| `std.sys`, `std.cli` | Arguments, environment, process execution, captured output, `sys.kill(pid, sig)` with `SIGINT`/`SIGKILL`/`SIGTERM` (POSIX only), CLI parsing, prompts and terminal styling |
| `std.log`, `std.test` | Text and JSON logging with levels, assertion helpers for strings, bytes, numbers and approximate float comparisons |
| `std.thread` | `thread.spawn`, `Thread.join`, thread IDs, yielding, sleeping and a bounded `ThreadPool` |
| `std.sync`, `std.sync_ext` | `AtomicI64`, `Mutex`, atomic bitwise operations, `RwLock`, `Condvar`, `Barrier`, `Once`, `Semaphore` and `Channel` |

Filesystem APIs declare their capabilities. For example, a function that reads and writes a file declares `with fs.Read + fs.Write`. `fs.dir(root)` returns a `DirCap` whose methods reject absolute paths, drive prefixes and `..` traversal; on POSIX it holds an open directory fd and traverses every component with `openat(..., O_NOFOLLOW)`, so symlinks inside the root cannot escape. Call `cap.close()` to release the descriptor (Windows/Web fall back to lexical checks only). `fs.lock_file(path, exclusive)` returns a descriptor `>= 0` or `-1` if the non-blocking advisory lock is held or unsupported (Windows/Web); pass the descriptor to `fs.unlock_file(fd)` to release it. When using native threads, keep shared handles alive through `join()` or `pool.wait()` and synchronize concurrent mutations. Check `worker.is_valid()` after spawning and the return value of `pool.submit(...)`.

## Databases

The [database guide](docs/guide-databases.md) includes complete examples for both modules. Bind data separately from SQL text. Parameters start at one and result columns start at zero. Check execution status after fetching rows, including when the result is empty.

| Module | Use and limits |
| --- | --- |
| [`std.sqlite`](std/sqlite.grace) | In-memory queries and compatible SQLite 3 files, prepared statements, composite keys, outer joins, correlated subqueries, window functions, row triggers, transactions and savepoints. The engine supports a subset of SQLite SQL and schemas. File-backed handles use snapshots, byte-range locks and a rollback journal or write-ahead log (WAL). |
| [`std.postgres`](std/postgres.grace) | `PgConfig`, `PgConn`, `PgStmt`, `PgRows`, `PgArray`, `PgBinaryCopy`, `PgBinaryReader`, `PgCursor`, `PgPipeline` and `PgPool`. Supports IPv4 and IPv6, SCRAM channel binding, prepared statement caching and streaming COPY in both directions. This client speaks the PostgreSQL wire protocol to a running server. Connections perform blocking I/O. The default `sslmode=prefer` can fall back to plaintext. Use `verify-full` for certificate and hostname checks over TCP. |

SQLite allows one writer at a time. Clean handles refresh on a new SELECT. Use `begin_immediate()` to reserve the writer before reading. A deferred write based on a stale snapshot can fail with `SQLITE_BUSY`. Call `busy_timeout(ms)` to limit lock waits. In WAL mode, Grace appends changed pages to a verified log and periodically checkpoints committed frames. A live external WAL connection can block publication or an explicit `checkpoint()`.

## Networking and applications

| Module | Main interfaces |
| --- | --- |
| `std.net` | `TcpListener`, `TcpStream` and `EventLoop`. Linux offers io_uring and epoll, macOS uses kqueue and Windows uses WSAPoll. |
| `std.crypto`, `std.tls` | OS randomness, hashes, MACs, key derivation, authenticated encryption, signature operations, TLS 1.3 streams, certificate parsing and verification |
| `std.http`, `std.h2` | HTTP clients and servers, routing, requests and responses, HTTP/2 connections and HPACK |
| `std.ws`, `std.sse` | WebSocket connections and frames, server-sent event parsing, streaming and writing |
| `std.web`, `std.ui` | HTML generation, Markdown rendering, UI trees, windows, signals, routing and canvas drawing |
| `std.ann`, `std.gguf` | HNSW and IVF-PQ vector indexes, GGUF readers and writers, quantization and model inference primitives |

Desktop windows use GTK 4 on Linux and AppKit on macOS. WebView support requires the corresponding web engine. Windows desktop UI is deferred. Browser applications use the WebAssembly target `web` and the bundled JavaScript host. Operating system features such as sockets, process execution and native threads depend on the target.

## Find the exact API and run tests

Generate HTML from the source comments or run a focused suite from the repository root.

```sh
grace doc std/csv.grace --prefix std. -o build/csv-api
grace test tests/std_collections_ext_tests.grace
grace test tests/std_new_primitives_tests.grace
grace test tests/native_thread_tests.grace
grace test tests/toml_yaml_tests.grace
grace test tests/db_tests.grace
grace test tests/sqlite_integrity_tests.grace
```

`tests/db_tests.grace` exercises local sockets. It runs additional tests when `sqlite3` is on the path or `GRACE_DB_TEST_URL` is set. See [testing](docs/guide-testing.md), [cross-compilation](docs/guide-build.md) and the [database benchmark runner](bench/db/README.md) for more detail.
