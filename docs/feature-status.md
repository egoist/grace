# Feature Status Matrix

`DESIGN.md` and `GRACE.md` describe both the implemented language and proposed
features. This matrix separates what is available in a checkout from what is
still a design proposal, so the documentation can be read without guessing.

Status values:

- **Implemented** — present in the compiler or standard library and covered by
  tests or examples in this repository.
- **Limited** — works on a subset of hosts/targets or with documented caveats.
- **Proposed** — described in `DESIGN.md` / `GRACE.md` but not implemented in
  `compiler/` or `std/` at this version.

## Compiler and targets

| Feature | Status | Evidence / notes |
|---|---|---|
| Self-hosted compiler (Grace writes Grace) | Implemented | `bootstrap/build.sh`, `compiler/main.grace`; `--verify` compares two uncached generations byte for byte |
| Direct x86-64 / ARM64 machine code + ELF / Mach-O / PE writers | Implemented | `compiler/x64_isel.grace`, `compiler/arm64_isel.grace`, `compiler/{elf,macho,pe}_linker.grace`; no external assembler or linker |
| Standalone WebAssembly (`--target wasm32`) | Implemented | `compiler/wasm_codegen.grace`, `examples/wasm_math.grace` |
| Browser / full-stack web (`--target web`) | Implemented | `compiler/build_pipe.grace`, `runtime/ui_web_host.js`, `examples/fullstack_app.grace` (174 KB wasm + SSR + `@server` RPC) |
| Cross-compilation to 6 native targets | Implemented | `docs/guide-build.md`; generated ELF/Mach-O/PE verified with `file`. Execution on the target host still requires testing on that target |
| Effect-verified supercompiler (`--supercompile`) | Limited | Linux x86-64 host/target only; may execute the program at build time; trusted programs only (`docs/guide-build.md`) |
| Definition-level incremental query engine (`Stage<R>`, `CacheKey`) | Proposed | Current caching is whole-program check/native executable cache (`compiler/native_cache.grace`, `docs/guide-build.md`) |

## Language semantics

| Feature | Status | Evidence / notes |
|---|---|---|
| Ownership, `ref T of(...)`, split borrows, `Arena`, `copy struct`, `must` | Implemented | `compiler/checker.grace`, `compiler/mir_own.grace`, `tests/type_soundness_tests.grace`, `docs/ownership.md`; first-class `Arena` values support `Arena.new()` / `alloc` with RAII release; `std.arena.Budget` adds an explicit cumulative byte cap with `arena_budget_exceeded` trap (`tests/std_arena_budget_tests.grace`). `collect_in(mut arena)` and `of(arena)`-parameterized container types remain Proposed |
| Explicit capabilities (`with fs.Read`, `package.grace caps`) | Implemented | `compiler/effects_lower.grace`, `compiler/pkg.grace`, `grace audit`, `tests/compiler_tests.grace` |
| `throws` / `try` / `catch` | Implemented | `tests/compiler_tests.grace` |
| DBM / Octagon static verifier (`requires`, `ensures`, bounds & div0 elimination) | Implemented | `docs/verification.md`; `grace check` reports proof counts and diagnoses `precondition_violated` / `refinement_violated`; `tests/type_soundness_tests.grace`, `tests/refined_types_contracts_tests.grace` |
| Integer refinement types (`{ x: i64 \| pred }`, `type T = ...`) | Implemented | `compiler/parser.grace` (`NK_TY_REFINED`), `compiler/checker.grace` (`chk_check_refinement`), `compiler/mir_lower.grace` (`ml_emit_refined_check`); checked at construction and call sites (`tests/refined_types_contracts_tests.grace`). Non-integer / container refinements (e.g. `Vec.len() > 0`) parse but predicates are not enforced; loop invariants and `decreases` remain Proposed |
| Guaranteed tail calls (`become expr`) | Implemented | `tests/compiler_tests.grace` (1,000,000 deep with O(1) stack) |
| `@derive` and `comptime for` field reflection | Implemented | `compiler/derive.grace` |
| Unified typed algebraic effects (`abort`, `sync`, `ctl`) with handlers | Implemented | `std/effects.grace`, `compiler/parser.grace` (`NK_EFFECT`/`NK_HANDLER`), `compiler/effects_lower.grace`, `tests/effects_handlers_tests.grace`, `docs/effects.md` |
| User generics and `dyn Trait` | Implemented | `compiler/ast.grace` (`g_dyn_ty_set`, `SYM_DYN_FIELD`, `g_ast_has_generic`), `compiler/checker.grace`, `tests/type_soundness_tests.grace` |
| Generic `Vec[T]` higher-order combinators (`std.iter`) | Implemented | `std/iter.grace`: `map`, `filter`, `fold`, `for_each`, `any`, `all`, `count`, `sum_i64`, `clone_vec`; all borrow with `ref Vec[T]` (`tests/std_iter_tests.grace`). A built-in `Vec.iter()` method remains Proposed |
| Blanket trait impls (`impl[T] Trait for T`, `impl[T: Bound] Trait for T`) | Implemented | `compiler/mono.grace` (`mono_type_implements_trait`, `mono_ensure_blanket_impls_for_ty`), `tests/blanket_impl_tests.grace` |
| Lazy `Iter[T]` / `FilterIter[T]` / `MappedIter[T, U]` / `FilteredMappedIter[T, U]` cursors | Implemented | `std/iter.grace`: `iter`, `filter_lazy`, `map_lazy`, `filter_map_lazy`, chained `iter(v).filter(p).map(f)`, `has_next`, `next`, read-only `fold`/`collect`; zero-allocation cursors borrow the source with `of(v)` (`tests/std_lazy_iter_tests.grace`). A built-in `Vec.iter()` method remains Proposed |
| Directory-scoped capability (`fs.dir(root)` / `DirCap`) | Implemented | `std/fs.grace` + POSIX runtimes: holds an open directory fd and traverses with `openat(..., O_NOFOLLOW)` so symlinks inside root cannot escape (`tests/std_dir_cap_symlink_tests.grace`, verified on macOS and Linux); call `close()` to release the fd. Windows/Web fall back to lexical path checks only. `Net.allow_hosts(...)` remains Proposed |
| FFI trust tiers (`extern (trusted: native)`, `grace audit --strict-ffi`) | Limited | `compiler/parser.grace`, `compiler/fmt_lint_lsp.grace`; `extern (sandbox: wasm)` is explicitly rejected with `unsupported_ffi_sandbox` instead of silently calling native code. Actual Wasm/RLBox SFI isolation remains Proposed (`DESIGN.md:417`, `GRACE.md:870`) |
| `requires` / `ensures` on trait and effect methods | Implemented | `parse_fn_item` parses clauses for `NK_TRAIT` / `NK_EFFECT` methods; `compiler/checker.grace` proves them at call sites (`tests/trait_effect_contracts_tests.grace`) |
| Bounded CTFE interpreter, custom `@tag_literal("name")`, `@budget(max_steps, max_allocs)`, `@ast_macro("name")` | Limited | `compiler/ctfe.grace`, `compiler/parser.grace`, `compiler/checker.grace`, `compiler/derive.grace`; pure string/integer/bool subset with scoped frames, user `comptime fn` calls (depth limit 32), `const` folding and top-level AST code generation (`tests/ctfe_tag_literal_tests.grace`, `tests/ast_macro_tests.grace`). Full CTFE (`val.(field)`, arbitrary control flow, nested derive in generated code) remains Proposed |
| Apple ARM64 variadic C calls (`extern "C" fn(..., ...)`) | Implemented | `compiler/mir_lower.grace` marks variadic external calls, `compiler/arm64_isel.grace` passes fixed args in x0..x7/v0..v7 and variadic args in 8-byte stack slots (`tests/ffi_darwin_varargs_tests.grace`, `tests/ffi_elf_ergonomics_tests.grace`); verified at both `-O0` and `-O3` |

## Standard library and applications

| Feature | Status | Evidence / notes |
|---|---|---|
| Core containers, strings, bytes, SIMD, math, crypto, encoding, formats | Implemented | `STDLIB.md`, `tests/stdlib_tests.grace`, `tests/tls_net_tests.grace` |
| Advisory file locks (`fs.lock_file` / `fs.unlock_file`) and `sys.kill(pid, sig)` | Limited | POSIX (Linux/macOS) via `flock`/`F_OFD_SETLK` and `kill`; Windows/Web stubs return `-1` / `false` (`tests/std_lock_signal_tests.grace`) |
| SQLite subset engine (in-memory, WAL, rollback journal, sqlite3 interop) | Implemented | `std/sqlite*`, `tests/db_tests.grace` |
| PostgreSQL client (wire protocol, TLS, COPY, pipeline, pool) | Implemented | `std/postgres.grace`, `tests/db_tests.grace` (live server requires `GRACE_DB_TEST_URL`) |
| HTTP/1.1, TLS 1.3, HTTP/2, WebSocket, SSE | Implemented | `tests/tls_net_tests.grace`, `examples/https_ai_stream_and_ws.grace -- --self-test` |
| Native desktop UI (GTK 4 / AppKit) | Limited | Linux and macOS only; Windows desktop UI is deferred (`docs/guide-native-ui.md`) |
| Browser UI DSL and HTML SSR | Implemented | `compiler/view_dsl.grace`, `tests/view_dsl_tests.grace` |
| Developer toolchain (`check`, `test`, `run`, `build`, `web`, `doc`, `fmt`, `lint`, `audit`, `repl`, `lsp`, `pkg`) | Implemented | `grace --help`, `docs/guide-testing.md`, `docs/guide-cli.md`; `grace test --filter SUBSTR` compiles only matching test blocks with isolated cache entries |
| Lockfile integrity (`grace.lock` v2 `sha256:` digests, `grace pkg verify`) | Implemented | `compiler/pkg.grace`: pins git revs plus SHA-256 digests of `.grace` sources for path/git dependencies; `grace pkg verify` detects tampering and `grace pkg install` refuses to re-sign modified dependencies (`tests/pkg_lock_integrity_tests.grace`). No central package registry yet |
| Target-side execution verification | Limited | `tools/verify_target_run.sh` executes probe binaries on `macos-arm64` (native), `macos-x64` (Rosetta 2), `linux-x64` / `linux-arm64` / `android-arm64` (Docker), and `ios-sim` (simctl); Windows and physical iOS arm64 require dedicated runners |

## Platform-gated tests

Tests that depend on a specific OS or architecture declare a header directive such as
`// @platform(linux)`, `// @platform(linux-x64)` or comma-separated `// @platform(macos, linux)`. See `docs/guide-testing.md`.
