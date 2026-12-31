# Builds, caching and cross-compilation

Use `grace check` to get diagnostics, `grace run` to compile and launch a program on this machine, and `grace build` to keep the output. The compiler, runtime and native code generators are written in Grace. The native toolchain selects instructions, allocates registers and writes the executable directly.

## Bootstrap from a checkout

Run the script from the repository root in a POSIX shell with gzip and standard shell utilities. Windows users can use Git Bash.

```sh
sh bootstrap/build.sh
export PATH="$PWD/build:$PATH"
grace --version
grace --help
```

The script unpacks a native seed from `bootstrap/grace_stage0.<host>.gz`, such as `bootstrap/grace_stage0.linux-x64.gz`. There are six host combinations, covering Linux, macOS and Windows on x86-64 and ARM64. This seed compiles `compiler/main.grace` into `build/grace` or `build/grace.exe`. The resulting compiler embeds standard library sources and the browser host. Rebuild it after changing these files.

```sh
sh bootstrap/build.sh --verify
```

Verification disables the executable cache, rebuilds the compiler with itself and compares the two native binaries byte for byte with `cmp`. It then runs host-specific tests and checks examples and library modules. A matching pair checks that self-compilation has reached a fixed point on that host. A successful cross-build by itself does not establish that the output runs on another system. Some integration tests use Git, loopback sockets or platform-specific facilities. Check the test output for skipped cases.

## Compile a program

The commands below use `main.grace` from the [first program](./index.md). In a package you can omit the file when `package.grace` or `src/main.grace` supplies the default entry.

```sh
grace check main.grace
grace run main.grace -- first second
grace build main.grace --dev -o app
grace build main.grace --release --checked-arith -o app-checked
grace build main.grace --release --emit-mir -o app.mir
```

| Option | Effect |
| --- | --- |
| `--dev` or `-O0` | Default development build |
| `-O1`, `-O2` | Intermediate optimization levels |
| `--release` or `-O3` | Highest standard optimization level |
| `--checked-arith` | Enable signed integer overflow traps |
| `--emit-mir` or `--emit-ir` | Write the compiler's verified intermediate representation as text and stop before linking |
| `--emit shared` or `--emit cdylib` | Emit a Linux x86-64 `ET_DYN` shared library (`.so`) exporting `@export` functions with `DT_INIT` runtime initialization |
| `-l <lib>` or `--link-lib <lib>` | Link a shared library (`DT_NEEDED` / `LC_LOAD_DYLIB`) or, on Linux x86-64, statically link an ELF-64 `.o` object or GNU `ar` `.a` archive directly |
| `--test-runner` | Build an executable for the source file's test blocks |
| `--backend native` | Select the built-in backend explicitly. This is already the default. |

The compiler selects the instruction set for the target architecture. `--cpu=native` prints a note and does not select a separate host-tuned mode. Code that uses CPU-specific instructions, including some SIMD operations, needs a compatible processor.

## Check results and native executables

`grace check` parses the entire program before looking up a previous successful check in `check/<key>.gcheck`. The key covers the compiler image, target, entry path, resolved modules, dependencies and included file contents. A hit reuses the checked-function and proof counts. Checks with warnings or errors do not populate this cache.

Every native build parses the reachable sources and runs semantic checks. The compiler then looks for a complete executable at `native/<key>.gexe` under the cache root. A hit skips lowering, optimization and linking. Grace verifies the cached checksum and publishes an independent executable at the requested path.

The executable key also includes the target triple, optimization level, checked arithmetic and test mode. Editing a private function body or replacing an `include_str` file with different text of the same length invalidates both kinds of entry. Changing only `-o` allows executable reuse.

| Variable | Use |
| --- | --- |
| `GRACE_CACHE_DIR` | Choose a private cache directory. Common defaults are `$XDG_CACHE_HOME/grace` and `$HOME/.cache/grace`. |
| `GRACE_CACHE_TRACE=1` | Print `check cache hit` or `native cache hit` and the entry path to standard error on successful reuse. |
| `GRACE_NO_CACHE=1` | Bypass the check and executable caches. Unset the variable to restore caching. |

```sh
GRACE_CACHE_DIR="$PWD/build/cache" grace build main.grace -o build/app
GRACE_CACHE_DIR="$PWD/build/cache" GRACE_CACHE_TRACE=1 grace build main.grace -o build/copy
GRACE_NO_CACHE=1 grace build main.grace -o build/fresh
```

An unreadable or damaged entry causes Grace to repeat the check or build. Keep the directory writable only by trusted users because it contains executable code. MIR dumps, supercompilation, REPL evaluations and browser output bypass the executable cache.

## Native targets

The default target is `native`. Use `--target` to select a different architecture, operating system or Linux loader ABI.

| Target names | Output and runtime requirements |
| --- | --- |
| `linux-x64`, `linux-arm64` | ELF. Programs with live external calls use the GNU dynamic loader. |
| `linux-x64-musl`, `linux-arm64-musl` | ELF. Programs with live external calls require the matching musl loader. |
| `macos-x64`, `macos-arm64` | Mach-O for Intel or Apple Silicon, using macOS system libraries. |
| `ios-arm64` | ARM64 Mach-O (`PLATFORM_IOS`, iOS 15.0+, `LC_ENCRYPTION_INFO_64`, ad-hoc signed 16 KiB pages, zero raw `svc` syscalls). Native UI is not supported yet. |
| `ios-sim`, `ios-simulator` | ARM64 Mach-O (`PLATFORM_IOSSIMULATOR`, iOS 15.0+, runnable via `xcrun simctl spawn`). Native UI is not supported yet. |
| `android-arm64` | ARM64 PIE ELF (`ET_DYN`, 64 KiB segment alignment for 4 KiB and 16 KiB page kernels). Syscall-only builds emit a self-relocating static PIE; live external calls or `-l` link eagerly via `/system/bin/linker64` and Bionic `libc.so`. Native UI is not supported yet. |
| `windows-x64`, `windows-arm64` | PE executables. Grace appends `.exe` when needed. Windows desktop UI is deferred. |

```sh
grace check main.grace --target linux-arm64-musl
grace build main.grace --release --target linux-arm64-musl -o build/app-linux
grace build main.grace --release --target macos-arm64 -o build/app-mac
grace build main.grace --release --target ios-arm64 -o build/app-ios
grace build main.grace --release --target ios-sim -o build/app-ios-sim
grace build main.grace --release --target android-arm64 -o build/app-android
grace build main.grace --release --target windows-x64 -o build/app.exe
```

Linux programs without live external calls use a static ELF image and direct system calls. On Linux x86-64, `-l path/to/lib.a`, `-l path/to/obj.o`, `@link("...")`, and `package.grace` `libs: [...]` also directly link ELF-64 `.o` objects and GNU `ar` `.a` static archives (with selective archive member extraction and GOT/PLT relocation resolution) into either executables or `--emit shared` (`ET_DYN` `.so`) shared libraries. A musl target by itself does not guarantee static linking. Dynamic programs can also require additional system libraries, such as GTK 4 for Linux desktop windows. The compiler accepts matching target triples such as `aarch64-unknown-linux-musl`. Arbitrary triples and arbitrary foreign-library link flags are unsupported.

## Run tests on another architecture

`grace test` builds and executes a host test runner. `grace run` cannot execute a foreign native target. To test another platform, use `build --test-runner` and transfer the resulting executable to that system or run it under an emulator.

```sh
grace test main.grace --release
grace build main.grace --test-runner --release --target linux-arm64 -o build/tests-arm64
qemu-aarch64-static build/tests-arm64
```

The last command assumes Linux with QEMU user-mode emulation installed. For dynamic programs, supply a matching loader and libraries, for example `qemu-aarch64-static -L /path/to/arm64-sysroot build/tests-arm64`. A cross-built test that launches subprocesses, opens a display or reads repository fixtures still needs those resources on the execution host. The [database tests](./guide-databases.md) explain the optional SQLite CLI and PostgreSQL server checks.

## WebAssembly and browser builds

Run these examples from the repository root.

```sh
grace build examples/wasm_math.grace --target wasm32 -o build/math.wasm
grace build examples/wasm_math.grace --emit component -o build/math.component.wasm
grace build examples/fullstack_app.grace --target web --release -o build/web-app
```

`wasm32` emits a standalone module for supported code such as exported numeric functions. `--emit component` wraps the module in a Wasm Component Model v13 binary with an embedded WIT interface custom section. `web` packages a browser application with a JavaScript host and can build a native server for `@server` functions. Use `--no-ssr` to skip prerendering or `--server` to request a server with a directory bundle. Neither target supports `--test-runner` or `--supercompile`.

## Benchmarking and profiling (`grace bench`, `grace profile`)

```sh
grace bench bench/grace/mandelbrot_4k.grace -n 3
grace profile examples/deterministic_sim.grace
grace test tests/v050_wave1_tests.grace -k "IndexMap" --seed 42
grace lint --fix src/main.grace
```

`grace bench` builds at `-O3`, runs warmup + measured iterations, and reports timing. `grace profile` breaks down every compiler phase (`parse`, `derive`, `mono`, `eff`, `check`, `lower`, `own`, `opt`, `cg`) alongside binary runtime.

## Effect-verified supercompiler (`--supercompile`)

This option requires a Linux x86-64 host and target. Use it only for trusted programs because the compiler can **run the program during the build**.

```sh
grace build main.grace --supercompile -o build/precomputed
```

When the whole-program analysis accepts a closed program, Grace evaluates it once and can emit a small ELF that writes the captured standard output and returns the captured exit status. Programs that read arguments or depend on external state generally keep the optimized native executable. Grace also keeps that executable if evaluation writes to standard error or returns an unsupported status. You cannot combine this mode with MIR dumps or test runners.
