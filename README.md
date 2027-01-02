# Grace

Grace is a systems and web programming language with ownership, explicit effects and static checks for bounds and arithmetic. The self-hosted compiler, native runtime and standard library are written in Grace. The compiler generates x86-64 and ARM64 machine code and writes ELF, Mach-O and PE executables directly. It also emits WebAssembly.

[Language tour](docs/tour.md) · [AI coding guide](docs/guide-ai.md) · [From Rust and Zig](docs/from-rust-zig.md) · [Standard library](STDLIB.md) · [SQLite and PostgreSQL](docs/guide-databases.md) · [Build guide](docs/guide-build.md) · [Examples](examples/) · [Website](https://grace.egoist.dev)

## Build from source

From the repository root, use a POSIX shell, gzip and standard shell utilities. The bootstrap script unpacks a native compiler seed for your host and compiles [the driver](compiler/main.grace). Seeds cover Linux, macOS and Windows on x86-64 and ARM64. On Windows, run the shell commands from a compatible environment such as Git Bash.

```sh
sh bootstrap/build.sh
export PATH="$PWD/build:$PATH"
grace --version
```

Run `sh bootstrap/build.sh --verify` to rebuild the compiler, compare successive generations and run the verification suite. See [builds and cross-testing](docs/guide-build.md) for host requirements and target limits. [GitHub Releases](https://github.com/egoist/grace/releases) also hosts packaged versions. Use a source build to try changes from this checkout.

## Start a project

```sh
grace new hello
cd hello
grace check src/main.grace
grace run
grace build --release -o hello
```

The generated [package manifest](docs/guide-packages.md) selects `src/main.grace` as the default entry point. You can also run a single file without a project. Save this program as `query.grace` and run `grace run query.grace`. It prints `42`.

```grace
use std.sqlite.{Sqlite}

fn main() {
    var db = Sqlite.open_memory()
    defer { db.close() }
    assert(db.is_valid(), db.last_error())

    var query = db.prepare(sql"SELECT ? + ? AS total")
    assert(query.is_valid(), query.last_error())
    let _ = query.reset().arg_i64(20).arg_i64(22)
    assert(query.step(), query.last_error())
    println(query.col_i64(0))
}
```

`std.sqlite` runs a subset of SQLite SQL in memory and supports compatible SQLite 3 files with rollback journals, WAL and serialized writers. `std.postgres` connects to a running PostgreSQL server. The [database guide](docs/guide-databases.md) covers prepared statements, transactions, SQLite file limits, TLS settings, COPY and connection pools.

## Run examples and tests

Run these commands from the repository root after adding `build` to your path.

```sh
grace run examples/web_api_server.grace -- --self-test
grace test tests/stdlib_tests.grace
grace test tests/db_tests.grace
grace test tests/native_thread_tests.grace --release
GRACE_TEST_BIN="$PWD/build/grace" grace test tests/day_to_day_tests.grace
```

The database suite uses loopback sockets. It adds SQLite CLI interoperability checks when `sqlite3` is installed and live PostgreSQL tests when `GRACE_DB_TEST_URL` points to a test database. The day-to-day suite launches the compiler and uses Git for package tests.

## Choose an output

```sh
grace build examples/deterministic_sim.grace --release -o build/sim
grace build examples/deterministic_sim.grace --emit-mir -o build/sim.mir
grace build examples/deterministic_sim.grace --target windows-x64 -o build/sim.exe
grace build tests/std_collections_ext_tests.grace --test-runner --target linux-arm64 -o build/arm64-tests
grace build examples/wasm_math.grace --target wasm32 -o build/math.wasm
grace build examples/wasm_math.grace --emit component -o build/math.component.wasm
grace bench bench/grace/mandelbrot_4k.grace -n 3
grace profile examples/deterministic_sim.grace
grace opt-check examples/wasm_math.grace
```

Use `grace test` on the host. For a cross-build, run the generated test executable on the target or under an appropriate emulator. Native desktop UI uses GTK 4 on Linux and AppKit on macOS. Windows desktop UI is deferred. Browser UI uses `--target web` and a JavaScript host.

## Explore the language

| Topic | Guides |
| --- | --- |
| First steps | [Installation](docs/index.md), [language tour](docs/tour.md), [packages](docs/guide-packages.md) |
| Memory and control flow | [Ownership, borrows and arenas](docs/ownership.md), [effects and errors](docs/effects.md), [tail calls, traits and FFI](docs/systems.md) |
| Compile-time checks | [Constants and embedded files](docs/comptime.md), [contracts and static verification](docs/verification.md) |
| Data and tools | [Standard library](STDLIB.md), [data formats](docs/guide-data.md), [databases](docs/guide-databases.md), [CLI tools](docs/guide-cli.md) |
| Applications | [HTTP](docs/guide-http.md), [HTML and browser UI](docs/guide-web-ui.md), [desktop UI](docs/guide-native-ui.md) |
| Development | [Testing and API docs](docs/guide-testing.md), [builds, cache and cross-compilation](docs/guide-build.md), [grammar](GRACE.md), [contributing](CONTRIBUTING.md), [changelog](CHANGELOG.md), [security policy](SECURITY.md) |

## Compiler architecture

| Stage | Implementation |
| --- | --- |
| Driver and modules | [CLI](compiler/main.grace), [target selection](compiler/native_target.grace), [package resolution](compiler/pkg.grace) and [embedded sources](compiler/embedded.grace) |
| Front end | [Lexer](compiler/lexer.grace), [parser and module loading](compiler/parser.grace), [AST and source locations](compiler/ast.grace), [type, borrow, effect and bounds checks](compiler/checker.grace) |
| Native compilation | [Pipeline](compiler/native.grace), [whole-program cache](compiler/native_cache.grace) and [definition-level BLAKE3 incremental cache](compiler/incr_cache.grace) |
| Intermediate representation | [MIR](compiler/mir.grace), [lowering](compiler/mir_lower.grace), [ownership verification](compiler/mir_own.grace), [optimization](compiler/mir_opt.grace) and [runtime symbol resolution](compiler/native_std.grace) |
| Machine code | [x86-64](compiler/x64_isel.grace) and [ARM64](compiler/arm64_isel.grace) instruction selection, register allocation and encoding |
| Native executable formats | [x86-64 ELF](compiler/elf_linker.grace), [ARM64 ELF](compiler/arm64_elf.grace), [Mach-O](compiler/macho_linker.grace), [x86-64 PE](compiler/pe_linker.grace) and [ARM64 PE](compiler/arm64_pe.grace) |
| WebAssembly | [Backend for standalone and browser modules](compiler/mir_wasm.grace), [island host functions](std/rt_island.grace), [web packaging](compiler/build_pipe.grace) and [browser host](runtime/ui_web_host.js) |
| Runtime | [Allocation and startup](std/rt_alloc.grace), [containers, synchronization and threads](std/rt_core.grace), and platform modules under [std](std/) |
