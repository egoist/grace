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
| `std.prelude`, `std.ops`, `std.effects` | Core traits, algebraic operator overloading (`Add`, `Sub`, `Mul`, `Div`, `Rem`, `Neg`, `Bit*`, `Index`), `Option[T]`/`Result[T, E]`, and effect declarations |
| `std.iter` | Lazy zero-silent-clone iterator pipelines (`Iter[T]`, `EnumIter[T]`, `.map`, `.filter`, `.take`, `.skip`, `.enumerate`, `.fold`, `.collect`) and `for x in it` protocol |
| `std.str` | 24-byte 23B-SSO `Str`, zero-copy 16-byte `StrSlice` (`s[a..b]`/`s[a..=b]`), UTF-8 validation, search, splitting, formatting and parsing. Use `StringBuilder` for incremental text and `StrVec` for lists of strings. |
| `std.bytes` | Search, count, compare or fill bytes, and convert them to a checked `str` (`to_str_checked`). The built-in `Bytes` type also has endian-aware integer reads and writes, `copy_from` and `slice_copy`. |
| `std.collections` | Generic `Map[K, V]`, `Set[T]`, insertion-order-preserving `IndexMap[K, V]` & `IndexSet[T]`, plus monomorphic `HashMap`, `SecureMap`, `HashSet`, `StrMap`, `Dict`, `Deque` and `BinaryHeap`. Use `Vec[T]` for indexed sequences. All of them have `.clone()` for an independent copy. |
| `std.collections_ext` | `BTreeMap`, `BTreeSet`, `LruCache`, `RingBuf`, `BloomFilter` and `DynBitSet`, each with `.clone()` |
| `std.sort` | Ascending and descending integer, float and string sorts, comparator sorting, selection, binary search and lower and upper bounds |
| `std.mem`, `std.bits` | Alignment and padding, integer rotations, byte swaps, wrapping arithmetic, carry and borrow, variable-length integers and `BitSet` |
| `std.math`, `std.bigint` | Integer and floating-point math, conversions, transcendental functions and arbitrary-precision `BigInt` arithmetic |
| `std.simd`, `std.hint` | Vector operations, masks, reductions, prefetch and branch hints. Check instruction requirements on the deployment CPU. |
| `std.hash`, `std.rand` | WyHash, CRC-32C, SipHash and FNV-1a. Seed `Rng` for repeatable sampling and shuffling. |

## Formats, encoding and text

| Module | Main interfaces |
| --- | --- |
| `std.json` | `JsonDoc` and `JsonBuilder`, strict UTF-8 validation, minification, path queries and O(1) flat-tape node cursors (`node_*`, `obj_find`, `obj_get_*`) |
| `std.toml`, `std.yaml` | `TomlDoc`, `YamlDoc`, builders, path lookup and JSON conversion |
| `std.csv` | `CsvDoc` and `CsvWriter` with headers, custom delimiters and TSV support |
| `std.enc` | Hex, Base32, Base64 and Base64URL. The Base64 decoder accepts either alphabet. The URL decoder rejects standard-only characters. Invalid input yields an empty buffer. |
| `std.compress` | DEFLATE, zlib, gzip, LZ4 blocks and frames, CRC-32, Adler-32 and xxHash32. The checked decoders return `DecompressResult`. |
| `std.regex` | `Regex.compile`, matching, captures, offset scanning (`find_all_starts`/`find_all_ends`), search and replacement |
| `std.url`, `std.uuid` | `Url`, `QueryParams`, percent and form encoding, UUID v4 and v7, and ULIDs |
| `std.time`, `std.datetime` | Monotonic and wall clocks, sleeping, `Instant`, `Duration`, `DateTime`, UTC offsets, ISO 8601 and HTTP dates |

## Processes and concurrency

| Module | Main interfaces |
| --- | --- |
| `std.io`, `std.fs`, `std.memfs` | Standard streams, text and binary file I/O (`read_head` bounded prefix read, zero-copy positioned reads via `open_readonly`/`close_fd`/`fd_size`/`read_at_into`), explicit-mode writes (`chmod`, `write_text_mode`, `write_bytes_mode`), symlinks (`symlink`, `readlink`, `is_symlink`, `realpath`, which follows dangling links to their missing target on Linux/macOS and returns `""` on link loops, past the OS link limit — `> 40` symlinks on Linux, `ELOOP`/`> 32` dangling links on macOS, `ERROR_CANT_RESOLVE_FILENAME` on Windows — or on Windows for any unopenable/dangling link), `is_executable`, `mtime_ns`, zero-stat `d_type` `read_dir_entries` (`DirEntries`), directory traversal, path helpers, kernel-enforced `fs.dir`/`DirCap` (`openat(..., O_NOFOLLOW)` on POSIX), advisory `fs.lock_file`/`unlock_file`, pure in-memory `MemFs`, and attenuated `with fs.scoped_dir(root, read_only)` sandboxing |
| `std.ffi`, `std.wasm_sandbox`, `std.sandbox` | Safe FFI ABI primitives (`NonNullPtr[T]`, `NonNullMut[T]`, `CStr`, linear `must PinnedBuf`), pure-Grace in-process Wasm32 SFI bounds-checked sandbox VM (`WasmSandbox`), and OS process sandboxing (`std.sandbox`: Linux Landlock ABI v1–v5 and macOS Seatbelt `confine_and_exec`) |
| `std.sys`, `std.term`, `std.cli` | Arguments, environment (`env_entries`, attenuable via `with env.allow_keys`), `Command`/`Child` streaming subprocesses with custom cwd/env/merged stderr/session leaders (`kill_group`, `exec_replace`, `self_exe`, `setsid`, `ignore_sigpipe`, non-blocking `SIGINT` polling, attenuable via `with proc.allow_bins` before path lookup on the Linux runtime's `exec_parallel`, `exec_replace`, and `Command.output`/`spawn`, with atomic full-batch pre-checks in `exec_parallel` across Linux, macOS, and Windows), explicit opt-in process resource quotas (`ResourceLimits`, `set_resource_limits`), POSIX signals (`sys.kill`, `SIGINT`/`SIGKILL`/`SIGTERM`), terminal raw mode & TTY I/O + `StdioCapture` (`std.term`), CLI parsing, prompts and terminal styling. Allowlist frames are per thread (failing closed on uninitialized TLS), isolated per cooperative fiber (`task.all`/`race`/`race_ok`/`timeout` and `ctl`/`resume`), and inherited by copy across `thread.spawn` and `ThreadPool` job submissions |
| `std.log`, `std.test` | Text and JSON logging with levels, assertion helpers for strings, bytes, numbers and approximate float comparisons |
| `std.task` | Library-level structured concurrency (`task.scope`, `s.spawn -> must Task[T]`, `task.race`, `task.race_ok`, `task.all`, `task.timeout`, `task.sleep`, `with task.deterministic(seed)`, `with task.multi_thread()`) |
| `std.thread` | `thread.scope` structured scoped threads (`Scope`), `thread.spawn`, `Thread.join`, thread IDs, yielding, sleeping and a bounded `ThreadPool` |
| `std.sync` | Data-protecting `Mutex[T]`, `RwLock[T]` (with atomic `downgrade()`), lexical `must` guards (`LockGuard[T]`, `ReadGuard[T]`, `WriteGuard[T]`), `Shared[T]`, generic `Channel[T]` (`RecvError`), `Condvar`, `Barrier`, `Once`, `Semaphore`, ordered `AtomicI64`, `AtomicBool`, `RawMutex` and `RawRwLock` |

Filesystem APIs declare their capabilities. For example, a function that reads and writes a file declares `with fs.Read + fs.Write`, and manifests declaring `caps: [...]` / `test_caps: [...]` statically enforce host capability allowlists (`error[undeclared_capability]`). Use `with fs.scoped_dir(root, read_only)` to confine host I/O to a directory without escalating capabilities. Prefer `thread.scope` when borrowing stack-allocated `Mutex[T]` or `RwLock[T]` across worker threads, or wrap shared state in `Shared[T]` / transfer owned values with `move ||` for detached threads (`thread.spawn`) and `ThreadPool` jobs (the checker recursively rejects `!Send` structs/enums, un-moved owned containers, `Scope` handles, and borrowed local references in non-scoped thread closures). Blocking primitives in `std.sync` and structured fiber combinators (`task.race`, `task.all`, `task.timeout`) also yield cooperatively in virtual time under `with task.deterministic(seed)`. Check `worker.is_valid()` after spawning and the return value of `pool.submit(...)`.

## Databases

The [database guide](docs/guide-databases.md) includes complete examples for both modules. Bind data separately from SQL text. Parameters start at one and result columns start at zero. Check execution status after fetching rows, including when the result is empty.

| Module | Use and limits |
| --- | --- |
| [`std.sqlite`](std/sqlite.grace) | In-memory queries and compatible SQLite 3 files, prepared statements, composite keys, outer joins, correlated subqueries, window functions, row triggers, transactions and savepoints. The engine supports a subset of SQLite SQL and schemas. File-backed handles use snapshots, byte-range locks and a rollback journal or write-ahead log (WAL). `Sqlite.open_readonly` opens an existing file read-only with lazy on-disk table/index reads; `Sqlite.open_snapshot` loads a file once for read-only queries from memory. |
| [`std.postgres`](std/postgres.grace) | `PgConfig`, `PgConn`, `PgStmt`, `PgRows`, `PgArray`, `PgBinaryCopy`, `PgBinaryReader`, `PgCursor`, `PgPipeline` and `PgPool`. Supports IPv4 and IPv6, SCRAM channel binding, prepared statement caching and streaming COPY in both directions. This client speaks the PostgreSQL wire protocol to a running server. Connections perform blocking I/O. The default `sslmode=prefer` can fall back to plaintext. Use `verify-full` for certificate and hostname checks over TCP. |

SQLite allows one writer at a time. Clean handles refresh on a new SELECT. Use `begin_immediate()` to reserve the writer before reading. A deferred write based on a stale snapshot can fail with `SQLITE_BUSY`. Call `busy_timeout(ms)` to limit lock waits. In WAL mode, Grace appends changed pages to a verified log and periodically checkpoints committed frames. Grace also commits while SQLite connections in other processes stay open on the same WAL database. They can still block an explicit `checkpoint()`.

## Networking and applications

| Module | Main interfaces |
| --- | --- |
| `std.net` | `TcpListener`, `TcpStream`, `EventLoop`, DNS resolution, and `is_private_ip` SSRF classification. `with net.allow_hosts` matches a host name, not `host:port`, and is checked before DNS, literal parsing, UDP connect/send, TCP connect, and HTTP keep-alive reuse. An empty host used as loopback is checked as `127.0.0.1`. Linux offers io_uring and epoll, macOS uses kqueue and Windows uses WSAPoll. |
| `std.crypto`, `std.tls` | OS randomness, BLAKE3 (`blake3_raw`/`blake3_bytes`/`blake3_str`), SHA-2, MACs, key derivation, authenticated encryption, signatures, TLS 1.3 streams, certificate parsing (`X509Cert` with `KeyUsage` and `SubjectKeyIdentifier`) and verification, and explicit opt-in revocation (`RevocationPolicy` `.None`/`.OCSPStapling`/`.OCSPStaplingCRL`, `TlsConfig.with_revocation` / `with_revocation_skew` / `with_crl_der` / `with_prefetched_ocsp_der`, `TlsServerConfig.with_ocsp_staple`, `verify_ocsp_response`, `verify_ocsp_response_with_skew`, `verify_crl`, `OcspResult`, `CrlResult`) |
| `std.http`, `std.h2` | HTTP clients and servers (`ServerLimits`, `with_limits`, `max_body_bytes`, `start_bg_host`, auto gzip/deflate decompression), routing, NUL-safe binary `Response.bytes`/`body_bytes`, HTTP/2 connections and HPACK |
| `std.ws`, `std.sse` | WebSocket connections and frames, server-sent event parsing, cancellable streaming (`poll_readable`, response `header()`, error/JSON `read_body`), and writing |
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
grace test tests/sync_concurrency_tests.grace
grace test tests/language_soundness_v044_tests.grace
GRACE_TEST_BIN="$PWD/build/grace" grace test tests/v050_wave1_tests.grace
GRACE_TEST_BIN="$PWD/build/grace" grace test tests/v050_wave2_tests.grace
GRACE_TEST_BIN="$PWD/build/grace" grace test tests/v050_wave3_tests.grace
GRACE_TEST_BIN="$PWD/build/grace" grace test tests/v050_wave4_tests.grace
grace test tests/toml_yaml_tests.grace
grace test tests/db_tests.grace
grace test tests/sqlite_integrity_tests.grace
```

`tests/db_tests.grace` exercises local sockets. It runs additional tests when `sqlite3` is on the path or `GRACE_DB_TEST_URL` is set. See [testing](docs/guide-testing.md), [cross-compilation](docs/guide-build.md) and the [database benchmark runner](bench/db/README.md) for more detail.
