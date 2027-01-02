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
| `--verify-proofs` | Keep every check the prover removed, and trap with `proof_violation` if one fails. See [checking the prover](./verification.md#checking-the-prover---verify-proofs). |
| `--emit-mir` or `--emit-ir` | Write the compiler's verified intermediate representation as text and stop before linking |
| `--emit shared` or `--emit cdylib` | Emit a Linux x86-64 `ET_DYN` shared library (`.so`) exporting `@export` functions with `DT_INIT` runtime initialization |
| `-l <lib>` or `--link-lib <lib>` | Link a shared library (`DT_NEEDED` / `LC_LOAD_DYLIB`) or, on Linux x86-64, statically link an ELF-64 `.o` object or GNU `ar` `.a` archive directly |
| `--test-runner` | Build an executable for the source file's test blocks |
| `--backend native` | Select the built-in backend explicitly. This is already the default. |

`-O3` may compute `a * b + c` on floating-point values with one rounding instead of two (a fused multiply-add). Results can then differ from `-O0` in the last bit.

The compiler selects the instruction set for the target architecture. `--cpu=native` prints a note and does not select a separate host-tuned mode. Code that uses CPU-specific instructions, including some SIMD operations, needs a compatible processor.

## Check results and native executables

`grace check` parses the entire program before looking up a previous successful check in `check/<key>.gcheck`. The key covers the compiler image, target, entry path, resolved modules, dependencies and included file contents. A hit reuses the checked-function and proof counts. Checks with warnings or errors do not populate this cache.

Every native build parses the reachable sources and runs semantic checks. The compiler then looks for a complete executable at `native/<key>.gexe` under the cache root. A hit skips lowering, optimization and linking. Grace verifies the cached checksum and publishes an independent executable at the requested path.

The executable key also includes the target triple, optimization level, checked arithmetic, proof verification and test mode. Editing a private function body or replacing an `include_str` file with different text of the same length invalidates both kinds of entry. Changing only `-o` allows executable reuse.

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

## Machine-readable diagnostics (`--message-format=json`)

Pass `--message-format=json` (or `--message-format json`) to `grace check`, `build`, `run`, `test`, `lint` or `opt-check` to print diagnostics as JSON Lines on stderr. `stdout` and exit codes keep their usual meaning, so programs and test runners are unaffected. Each stderr line is one self-contained record:

```json
{"schema":"grace-diagnostic-v1","severity":"error","code":"type_mismatch","message":"type mismatch: expected `str`, found `i64`","file":"err.grace","line":3,"col":5,"end_line":3,"end_col":19,"byte_start":30,"byte_end":44,"snippet":"    let y: str = x","help":""}
```

| Field | Meaning |
| --- | --- |
| `schema` | Always `grace-diagnostic-v1` |
| `severity` | `error` or `warning` |
| `code` | Diagnostic code from `error[code]` / `warning[code]` |
| `message` | Diagnostic message without the `error[code]: ` prefix |
| `file` | Source file of the span (an imported module when the diagnostic points there) |
| `line`, `col` | 1-based start position; `col` counts UTF-8 bytes, like the `--> file:line:col` header |
| `end_line`, `end_col` | End position, `end_col` exclusive |
| `byte_start`, `byte_end` | 0-based byte offsets into `file`, `byte_end` exclusive |
| `snippet` | The `line` source text with trailing whitespace trimmed and leading indentation kept, capped at 200 bytes on a UTF-8 boundary |
| `help` | The `= help:` text, or `""` |

Lines on stderr that are not valid JSON are non-diagnostic failures (usage errors, unreadable files, manifest load failures, traps). `--message-format=human` (the default) keeps the annotated source output. An unknown value exits `1` with `error: unknown message format`.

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

`wasm32` emits a standalone module that exports the public functions of the entry file. It supports the same language as `web`, leaves out every part of the runtime that the program does not use, and imports only the host functions that it calls. See [Standalone WebAssembly](./systems.md) for the exported types and the imports. `--emit component` wraps the module in a Wasm Component Model v13 binary with an embedded WIT interface custom section. `web` packages a browser application with a JavaScript host and can build a native server for `@server` functions. Use `--no-ssr` to skip prerendering or `--server` to request a server with a directory bundle. Neither target supports `--test-runner` or `--supercompile`.

## Benchmarking and profiling (`grace bench`, `grace profile`)

```sh
grace bench bench/grace/mandelbrot_4k.grace -n 3
grace profile examples/deterministic_sim.grace
grace test tests/v050_wave1_tests.grace -k "IndexMap" --seed 42
grace lint --fix src/main.grace
```

`grace bench` builds at `-O3`, runs warmup + measured iterations, and reports timing. `grace profile` breaks down every compiler phase (`parse`, `derive`, `mono`, `eff`, `check`, `lower`, `own`, `opt`, `cg`) alongside binary runtime.

## Checking the optimizer on your code (`grace opt-check`)

`grace opt-check` looks for functions whose meaning changes between `-O0` and `--release`. It calls each function in a file with generated arguments in both builds, and compares results, changed `mut` arguments, printed output and traps. A difference is a compiler bug, with the exceptions listed below.

```sh
grace opt-check src/parser.grace
grace opt-check src/parser.grace -k parse_header --runs 5000
```

```text
src/parser.grace: 23 functions, 4127 calls compared, 0 mismatches (7 functions cannot be generated for, 0 gave nothing to compare)
```

| Option | Effect |
| --- | --- |
| `-k SUBSTR` | Only functions whose name contains the text |
| `--runs N` | Inputs per function (default 200) |
| `--seed N` | First input number. A mismatch prints the command that repeats it. |
| `--keep FILE` | Write the generated driver program to a file |

Arguments can be integers, floats, `bool`, `str`, `Bytes`, `Vec`, `StrVec`, `Option`, tuples, and structs and enums declared in the same file. Generic functions, functions with effects and functions taking closures are counted as “cannot be generated for”. The exit status is 0 without a mismatch, 1 with one, and 2 when the file could not be checked.

The functions run in a process that can only compute. The kernel stops it on any attempt to open a file, use the network or start a program, so calling a delete function with random arguments does no harm. This needs Linux.

This is a test, not a proof: it finds a wrong optimization only if an input it tried shows it. Fused multiply-add is turned off in the compared build, so it is not checked. Two kinds of mismatch are not compiler bugs:

- a function that returns an address or its command line arguments;
- raw memory code (`__mem`) that relies on a promise random arguments break, such as a length field that fits its buffer.

## Effect-verified supercompiler (`--supercompile`)

This option requires a Linux x86-64 host and target. Use it only for trusted programs because the compiler can **run the program during the build**.

```sh
grace build main.grace --supercompile -o build/precomputed
```

When the whole-program analysis accepts a closed program, Grace evaluates it once and can emit a small ELF that writes the captured standard output and returns the captured exit status. Programs that read arguments or depend on external state generally keep the optimized native executable. Grace also keeps that executable if evaluation writes to standard error or returns an unsupported status. You cannot combine this mode with MIR dumps or test runners.

## Trap backtraces and debug information (`backtrace: .OnTrap`)

Trap diagnostics are compile-time opt-in in `package.grace` (see [SECURITY.md](../SECURITY.md)):

```grace
Package {
    name: "service"
    backtrace: .OnTrap
}
```

The default `backtrace: .None` links **zero bytes** of backtrace code, strings, anchor, or symbol table; even `GRACE_BACKTRACE=1` cannot emit frames. With `.OnTrap`, standard frame pointers are preserved on x64/arm64 and traps emit a bounded frame chain only when `GRACE_BACKTRACE=1` (exact value `"1"`, gated by `env.allow_keys` / `grace_cap_env_check`). Invalid manifest values fail closed with `error[manifest_parse]`.

**Compact symbol table (implemented):** when `.OnTrap` is active and the dedicated runtime anchor slot (`bt_anchor_ro_id`) is live in the linked module, the ELF x64 (including hot/cold split `.rodata` for `>= 16 KiB` `.rodata`) and Mach-O (macOS/iOS arm64 and x64) linkers append a read-only, sorted `fn_vaddr -> module.fn` entry table (56-byte `GRACEBT1` header carrying `anchor_vaddr` and `text_end_vaddr`, 16 bytes per entry + NUL-terminated names) to `.rodata`, patching only the dedicated anchor slot (never scanning raw `.rodata` bytes, so user literals are never modified). The runtime binary-searches entries for `ret - 1` into a stack-local buffer (thread-safe, zero mutable globals), rejects any address outside `[entries[0].fn_vaddr + slide, text_end_vaddr + slide)` (so static C `.o`/`.a` functions, `.plt`/`__stubs`, `_start`, and libc/dyld frames stay plain hex), and prints `  #N 0x<16-hex> module.fn (+0x<hex>)` for matched Grace frames — no name is ever fabricated. The chain still enforces alignment, strict monotonicity, 32 KiB per-frame step, 64 KiB total span, exact 64 KiB fiber stack bounds and the 32-frame cap. This is a symbol table replacement for the *function-name* part of debug info, **not** DWARF.

**Coverage / not implemented (honest scope):**

| Target | Frame-pointer chain | Function-entry symbolization |
| --- | --- | --- |
| Linux x64 ELF (static and dynamic) | yes | yes (`.OnTrap` only) |
| macOS / iOS arm64 & x64 Mach-O | yes | yes (`.OnTrap` only) |
| Linux ARM64 ELF, Android ARM64 ELF | yes | no (hex return addresses only) |
| Windows x64 / ARM64 PE | yes | no (hex return addresses only) |
| WebAssembly (`wasm32`) | no | no |

- **No DWARF:** no `.debug_line` (source line tables), `.debug_info`/`.debug_abbrev`/`.debug_str`, `.symtab` section, or variable/type inspection. `compiler/elf_linker.grace` skips `.eh_frame`, so unwinding through foreign C frames relies on their frame pointers and stops at the first invalid step.
- **Mach-O static objects:** `compiler/macho_obj.grace:326` deliberately skips `__DWARF` and all `S_ATTR_DEBUG` sections (as well as `__compact_unwind`/`__eh_frame`) when merging `.o`/`.a` inputs, so linked Mach-O images contain no DWARF from Grace or C archives. Preserving them requires adding a `__DWARF` segment with load commands and rebasing for `__debug_*` sections.
- **Future DWARF path:** emit `.debug_line`/minimal `.debug_info` + `.symtab` behind an explicit opt-in debug flag and `SHT_PROGBITS` section headers in ELF (currently section headers are emitted only for `ET_DYN` shared libraries), and preserve `__DWARF` in `macho_obj.grace`. Emitting `.eh_frame` (or `PT_GNU_EH_FRAME`) would complement frame pointers for C frames. None of these are enabled by default, preserving Zero Silent Cost.

## Production hardening (v0.5.5)

Grace v0.5.5 prioritizes raw speed in its defaults; enable the following for services that accept untrusted input. These defaults are intentional and documented in [DESIGN.md](../DESIGN.md) and [GRACE.md](../GRACE.md).

1. **Trap on integer overflow:** pass `--checked-arith` to `grace build` / `grace run` / `grace test`, declare `arith: .Trap` in `package.grace`, or annotate critical scopes with `@overflow(trap)`. Bounds and division-by-zero are already checked unless the DBM verifier proves them safe; signed overflow is opt-in in v0.5.5.
2. **Use `SecureMap` / `BTreeMap` for attacker-controlled keys:** `Map[K, V]`, `Set[T]`, `IndexMap[K, V]`, `IndexSet[T]`, `HashMap`, `HashSet`, `StrMap`, and `Dict` use fast unkeyed hashes. `std.collections.SecureMap` uses keyed SipHash-1-3 (`i64 -> i64`) with a random key (deterministic under `with task.deterministic(seed)`), and `std.collections_ext.BTreeMap`/`BTreeSet` provide worst-case O(log N) ordering. Declaring `hash: .Secure` in `package.grace` makes the checker reject unkeyed `std.collections` hash container constructors with `error[insecure_hash_default]`.
3. **Declare an explicit capability allowlist in `package.grace`:** set `caps: [...]` and `test_caps: [...]`, plus `ffi: .Deny` or `ffi: .SandboxWasm` (only use `ffi: .TrustedNative([...])` for audited libraries). Restrict direct dependencies with `Dep { ..., caps: [...], ffi: ... }` (omitted `Dep.ffi` defaults to `.Deny`); transitive dependencies fail closed (`caps: []`, `ffi: .Deny`) unless explicitly granted in `grants: [Grant { via: [...], caps: [...], ffi: ... }]` (see [guide-packages.md](guide-packages.md)). Without root `caps:` the root package does not constrain ambient effects; audit with `grace audit <file> --strict-ffi --strict-prod` (which also attests **every hop** of `Grant.via` paths against `grace.lock` digests under slash-chain aliases and requires full-SHA git pins; run `grace pkg lock` after changing dependencies) and verify deps with `grace pkg verify`.
4. **Attenuate ambient handlers:** prefer `with fs.scoped_dir(root, read_only)`, `with env.allow_keys([...])`, `with proc.allow_bins([...])`, and `with net.allow_hosts([...])`; nested frames intersect rather than escalate permissions.
5. **Treat untrusted C libraries as privileged:** `extern (trusted: native)` bypasses Grace's memory safety. Keep them behind `extern (sandbox: wasm)` / `std.wasm_sandbox.WasmSandbox` where possible.
6. **Keep platform expectations explicit:** direct `.o`/`.obj`/`.a`/`.lib` static linking works across ELF x64/ARM64, Mach-O ARM64/x64, and Windows PE x64/ARM64; `--emit shared` (`.so`) is Linux x86-64 only. Run `sh bootstrap/build.sh --verify` and `sh tools/ci_check.sh` as release gates (set `NO_COLOR=1` in CI pipelines that grep CLI output).
7. **Opt into certificate revocation explicitly:** `std.tls.TlsConfig.revocation` defaults to `RevocationPolicy.None` (zero revocation work, zero extra I/O). Declare `revocation: .OCSPStapling` or `revocation: .OCSPStaplingCRL` in `package.grace` (required by `grace audit --strict-prod` whenever the program transitively imports `std.tls` or `std.http`, whether `revocation:` is omitted or explicitly `.None`) and configure `config.with_revocation_skew(policy, skew_secs)` (default `0`, max `86400`), `with_crl_der(...)`, and optional fallback `with_prefetched_ocsp_der(...)` (a server-stapled OCSP response is always verified first and can never be masked by a prefetched response). Missing, stale, untrusted, malformed or revoked responses fail closed with `ocsp_*`/`crl_*` errors and never degrade to an implicit live lookup. Active `.OCSP`/`.CRL` fetches are not implemented; see [SECURITY.md](../SECURITY.md). Verify release artifacts with `python3 tools/release_attest.py verify --dist <dir> --require-signature --verify-cmd "..." --expected-artifacts "..."` and `bootstrap/SHA256SUMS`.

A complete production manifest therefore declares `caps`, `ffi`, `arith: .Trap`, `hash: .Secure`, and explicit `caps`/`ffi` on every direct dependency:

```grace
Package {
    name: "service"
    version: "1.0.0"
    entry: "src/main.grace"
    caps: [.FsRead, .NetListen, .Clock]
    ffi: .Deny
    arith: .Trap
    hash: .Secure
    deps: {}
}
```

Malformed manifests (unknown/duplicate fields, bad syntax) fail compilation with `error[manifest_parse]` instead of silently disabling checks. Verify the full gate locally with:

```sh
GRACE_CACHE_DIR="$PWD/build/cache" grace build src/main.grace --release -o build/app
grace audit src/main.grace --strict-ffi --strict-prod
grace pkg verify
sh tools/security_baseline.sh
```

## Explicit process resource quotas (`sys.set_resource_limits`)

`std.http.ServerLimits` caps a server's requests; it does not cap the process.
For an explicit process-level quota, opt in with `std.sys`:

```grace
use std.sys.{ResourceLimits}

let ok = sys.set_resource_limits(ResourceLimits {
    max_rss_bytes: 4294967296,   // 4 GiB address-space / data cap; 0 = unset
    max_cpu_seconds: 3600,       // cumulative CPU seconds; 0 = unset
    max_open_files: 512,         // open file descriptors; 0 = unset
})
```

`ResourceLimits.new()` returns all-zero fields. **Every `0` field leaves that OS
limit completely untouched** — no syscall, no implicit cost, no behavior change.
`set_resource_limits` returns `true` only when every requested (non-zero) limit
was installed; negative values, unsupported platforms and failing syscalls
return `false` (fail-closed, never a silent downgrade). All-zero limits make no
OS calls and return `true` on every platform.

On POSIX targets, requested values are pre-checked against the current hard
limit (`prlimit64` on Linux/Android, `getrlimit` on macOS/iOS), then both the
soft and hard limits are lowered to the requested value (`prlimit64` on
Linux/Android, `setrlimit` on macOS/iOS). A lowered hard limit cannot be raised
again without `CAP_SYS_RESOURCE`, so the call is irreversible for the lifetime
of the process; requesting a larger value later returns `false`. `RLIMIT_CPU`
delivers `SIGXCPU` at the soft limit and `SIGKILL` at the hard limit.

| Target | `max_rss_bytes` | `max_cpu_seconds` | `max_open_files` |
| --- | --- | --- | --- |
| Linux x64 / arm64 (`linux-*`, `android-arm64`, musl) | `RLIMIT_AS` (virtual address space, not RSS) | `RLIMIT_CPU` | `RLIMIT_NOFILE` |
| macOS / iOS x64 & arm64 | `RLIMIT_DATA`; modern macOS returns `EINVAL` when lowering from `RLIM_INFINITY`, so this field fails closed | `RLIMIT_CPU` | `RLIMIT_NOFILE` |
| Windows x64 / arm64 | unsupported (`false`) | unsupported (`false`) | unsupported (`false`) |
| `wasm32` / `web` | unsupported (`false`) | unsupported (`false`) | unsupported (`false`) |

**Limitations:** there is no cgroup `memory.max` / `cpu.max` integration and no
Windows Job Object or `SetProcessInformation(ProcessMemoryLimit)` support; the
API does not raise limits, reserve memory, or isolate individual fibers. On
Windows and WebAssembly any non-zero quota fails closed with `false`. If an
unexpected kernel error occurs after earlier limits in the same call were
already applied, `set_resource_limits` still returns `false` without rolling
back those already-lowered hard limits. See `tests/sys_limits_tests.grace` for
the platform-gated behavior matrix.

## Static audit of platform runtimes (`std/rt_*.grace`)

The 43 trusted host-ABI modules under `std/rt_*.grace` declare raw `extern "C"` symbols and a small number of `with` effects. Instead of excluding the whole directory from static checks, `sh tools/ci_check.sh` applies a **layered, explicit baseline**:

- `grace lint` runs on every `compiler/*.grace` and `std/*.grace` file, including all `std/rt_*.grace`; `grace audit --strict-ffi` still runs on every non-`rt_*` file.
- `python3 tools/rt_ffi_audit.py --check` lexes all 43 files with a character-by-character Grace lexer (handling nested `/* /* */ */` comments, `"..."`, `b"..."`, `c"..."`, `"""..."""`, `r#"..."#`, and `'...'`) and checks them against `tools/rt_ffi_baseline.json` (`grace-rt-ffi-baseline/v2`): per-file `extern` block/item headers (ABI, tier, library, `@link` libraries, kind), every `extern "C"` symbol with its normalized C ABI signature (param types, `...` varargs, return type), every `extern "C" fn` callback definition and signature, every `@export`/`@wasm` exported function and signature, every `@link("...")` library name, every `extern struct`, and every function-signature `with` effect term (`allowed_effect_terms`, excluding scoped handler expressions like `with Arena.new()`). Added, removed, or changed symbols/signatures/libraries/exports, unknown effects, and unbaselined `std/rt_*.grace` files fail closed with `file:line` diagnostics.
- `python3 tools/rt_ffi_audit.py --selftest` (run in both `tools/ci_check.sh` and `tools/security_baseline.sh`) verifies the gate itself against adversarial parser/lexer bypasses (nested comment quote desync, raw/triple/byte/C string desync, `pub extern "C"`, same-line multi-`fn` extern blocks, `@link`, `@export`, parameter/varargs/return signature mutation, scoped `with` handlers) and tampered baselines.

```sh
python3 tools/rt_ffi_audit.py --check            # verify current sources against baseline
python3 tools/rt_ffi_audit.py --selftest         # verify the gate's fail-closed behavior
python3 tools/rt_ffi_audit.py --update-baseline  # explicit maintainer-only regeneration
```

**Maintaining the baseline:** when a change intentionally adds, removes, or edits a C symbol or `with` effect in `std/rt_*.grace`, run `update-baseline`, review the JSON diff, and commit the baseline in the same change. CI never regenerates the baseline automatically.

**Host-target exception:** `grace lint` resolves virtual modules for the current host platform. For `std/rt_ui_browser.grace` (the browser implementation of `std.rt_ui_ssr`), a native host therefore produces two known `type_mismatch` diagnostics for `NuiServer` / `NuiFetch`. `ci_check.sh` attests that exact diagnostic output (any change fails the gate) and additionally runs `grace check std/rt_ui_browser.grace --target web`, which checks the file under its real target.

**Limitations:** this baseline is a reproducible regression gate over Grace's own runtime sources, **not** a third-party external audit and **not** a proof of memory safety for `extern "C"` calls. It checks syntactic declarations and effect terms only; it does not sandbox native FFI, verify C libraries, or analyze dynamic symbol resolution. The checks run in CI or on explicit invocation and add zero default build/runtime cost. See [SECURITY.md](../SECURITY.md) for the security policy context.

