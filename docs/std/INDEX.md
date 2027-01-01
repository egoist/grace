# Grace Standard Library

| Module | Items | Summary |
|---|---:|---|
| [`std.ann`](ann.md) | 48 | Grace Pure-Grace SIMD Approximate Nearest Neighbor & Vector Search Engine (`std.ann`). |
| [`std.bigint`](bigint.md) | 53 | Grace Arbitrary-Precision Signed Integers (`std.bigint`). |
| [`std.bits`](bits.md) | 44 | Grace Bitsets & Canonical Bit Codecs (`std.bits`). |
| [`std.bytes`](bytes.md) | 5 | Grace Dense Byte Buffers, Inline Wide Codecs & Zero-Copy Slices (`std.bytes`). |
| [`std.cli`](cli.md) | 39 | Grace CLI Argument Parser & ANSI Terminal Styling (`std.cli`). |
| [`std.collections`](collections.md) | 141 | Grace High-Performance Zero-RC Collections (`std.collections`). |
| [`std.collections_ext`](collections_ext.md) | 86 | Grace Extended Pure-Grace Ordered & Specialized Collections (`std.collections_ext`). |
| [`std.compress`](compress.md) | 29 | Grace Pure-Grace Compression & Checksum Suite (`std.compress`). |
| [`std.crypto`](crypto.md) | 47 | Grace Zero-Dependency Cryptographic Suite (`std.crypto`). |
| [`std.csv`](csv.md) | 39 | Grace Pure-Grace SIMD RFC 4180 CSV & TSV Parser and Writer (`std.csv`). |
| [`std.datetime`](datetime.md) | 64 | Grace Pure Calendar DateTime, Duration & Monotonic Instant (`std.datetime`). |
| [`std.effects`](effects.md) | 11 | Grace Standard Library Core Algebraic Effects (`std.effects`). |
| [`std.effects_rt`](effects_rt.md) | 28 | Thread-Safe Scoped Algebraic Effect Runtime (`std.effects_rt`). |
| [`std.enc`](enc.md) | 13 | Hexadecimal, Base64, Base64URL and Base32 codecs. |
| [`std.ffi`](ffi.md) | 24 | Safe FFI ABI Primitives (`std.ffi`). |
| [`std.fs`](fs.md) | 62 | Grace Capability-Gated Filesystem (`std.fs`). |
| [`std.gguf`](gguf.md) | 87 | Grace Pure-Grace GGUF v3 Parser & Quantized (Q4_0 / Q8_0 / F32) Qwen3.5 Inference Engine (`std.gguf`). |
| [`std.h2`](h2.md) | 49 | Pure-Grace HTTP/2 (`std.h2`) — RFC 9113 Binary Framing + RFC 7541 HPACK & Huffman. |
| [`std.hash`](hash.md) | 7 | Grace Non-Cryptographic & Keyed Hashing (`std.hash`). |
| [`std.hint`](hint.md) | 10 | Optimization and hardware hints for native Grace and WebAssembly. |
| [`std.http`](http.md) | 88 | Grace Zero-Dependency Async HTTP/1.1, HTTPS (TLS 1.3), HTTP/2, WebSockets & SSE (`std.http`). |
| [`std.io`](io.md) | 7 | Grace Capability-Gated I/O (`std.io`). |
| [`std.iter`](iter.md) | 28 | Grace Zero-Silent-Clone Lazy Iterator Pipelines (`std.iter`). |
| [`std.json`](json.md) | 69 | Grace High-Performance Flat-Tape JSON Parser & Serializer (`std.json`). |
| [`std.log`](log.md) | 52 | Grace Structured Logging Suite (`std.log`). |
| [`std.math`](math.md) | 78 | Grace Mathematics & Bitwise Intrinsics (`std.math`). |
| [`std.mem`](mem.md) | 12 | Grace Memory & Region Allocation (`std.mem`). |
| [`std.memfs`](memfs.md) | 35 | In-Memory & Scoped-Directory Filesystem Service Handler (`std.memfs`). |
| [`std.net`](net.md) | 55 | Grace Zero-Dependency Async Networking & OS Event Loop (`std.net`). |
| [`std.ops`](ops.md) | 12 | Grace Standard Algebraic Operator Overloading Traits (`std.ops`). |
| [`std.postgres`](postgres.md) | 395 | PostgreSQL client using the version 3 wire protocol over std.net and std.tls. |
| [`std.prelude`](prelude.md) | 102 | Grace Standard Library Prelude (`std.prelude`). |
| [`std.prop`](prop.md) | 22 | Grace Property-Based Testing with Choice-Tape Shrinking (`std.prop`). |
| [`std.rand`](rand.md) | 12 | Grace Fast Deterministic PRNG (`std.rand`). |
| [`std.regex`](regex.md) | 19 | Grace Extended Regular Expressions (`std.regex`). |
| [`std.sandbox`](sandbox.md) | 6 | OS process sandboxing (`std.sandbox`): Linux Landlock (ABI v1–v5) and macOS Seatbelt. |
| [`std.simd`](simd.md) | 351 | Grace Portable Hardware SIMD Vectors (`std.simd`). |
| [`std.sort`](sort.md) | 12 | Grace 100% Pure-Grace Sorting, Selection & Binary Search (`std.sort`). |
| [`std.sqlite`](sqlite.md) | 161 | In-memory relational engine with SQLite SQL and binary file I/O. |
| [`std.sse`](sse.md) | 35 | Pure-Grace WHATWG Server-Sent Events (`std.sse`) — Streaming Client & Server. |
| [`std.str`](str.md) | 75 | Grace UTF-8 Strings & Zero-Copy Text Utilities (`std.str`). |
| [`std.sync`](sync.md) | 132 | Grace Synchronization, Atomics & Shared Concurrency Primitives (`std.sync`). |
| [`std.sys`](sys.md) | 75 | Grace OS, CLI Arguments, Environment, Process & Stdio (`std.sys`). |
| [`std.task`](task.md) | 13 | Grace Library-Level Structured Concurrency (`std.task`). |
| [`std.term`](term.md) | 23 | Terminal raw mode, window dimensions, controlling TTY I/O, and stdio pipe capture (`std.term`). |
| [`std.test`](test.md) | 13 | Grace Testing & Assertion Utilities (`std.test`). |
| [`std.thread`](thread.md) | 18 | Native threads and a bounded worker pool. |
| [`std.time`](time.md) | 10 | Grace Monotonic & Virtual Time (`std.time`). |
| [`std.tls`](tls.md) | 48 | Grace 100% Pure-Grace TLS 1.3 (RFC 8446) & X.509 v3 PKI (`std.tls`). |
| [`std.toml`](toml.md) | 37 | Grace Pure-Grace Zero-Copy SIMD TOML v1.0.0 Parser & Serializer (`std.toml`). |
| [`std.ui`](ui.md) | 361 | Grace Native Cross-Platform UI Framework (`std.ui`). |
| [`std.url`](url.md) | 45 | URL parsing, reference resolution and query parameters in Grace. |
| [`std.uuid`](uuid.md) | 45 | Grace Pure-Grace RFC 9562 UUID (v4 & v7) and Crockford Base32 ULID (`std.uuid`). |
| [`std.verify`](verify.md) | 32 | Grace Bounded Finite-State Model Checker (`std.verify`). |
| [`std.wasm_sandbox`](wasm_sandbox.md) | 9 | Pure-Grace In-Process Wasm32 SFI Sandbox Runtime (`std.wasm_sandbox`). |
| [`std.web`](web.md) | 40 | Grace SSR HTML, CSS, Markdown, Syntax Highlighting & WASM Islands (`std.web`). |
| [`std.ws`](ws.md) | 34 | Pure-Grace RFC 6455 WebSockets (`std.ws`) with Hardware SIMD Masking. |
| [`std.yaml`](yaml.md) | 43 | Grace Pure-Grace Zero-Copy SIMD YAML 1.2 Parser & Serializer (`std.yaml`). |
