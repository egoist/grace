# Changelog

All notable changes to Grace are listed here. Upstream releases are tagged
`v*`; the entries below summarize the release commit subjects in
`git log --simplify-by-decoration`.

## Unreleased (fork `chy3xyz/grace`)

- Fixed macOS / Linux ARM64 code generation: `MOP_CPUID` is now lowered to leaf 0
  with a zeroed 16-byte output buffer instead of failing compilation, allowing
  `ARCH_X64`-guarded software fallbacks to run (`compiler/arm64_isel.grace`).
- Added `@platform(os)` / `@platform(os-arch)` test directives; `grace test`
  reports `skipped: <file> (requires ...; host ...)` on incompatible hosts
  (`compiler/main.grace`, `tests/native_*_tests.grace`).
- Added [feature status matrix](docs/feature-status.md) separating implemented
  functionality from proposals in `DESIGN.md` / `GRACE.md`.
- Added [benchmark provenance guide](docs/guide-benchmarks.md) documenting the
  compiler versions behind checked-in `bench/results*.json`, and extended
  `bench/run.py` metadata with `os`, `captured_at`, and `grace_git_sha`.
- Added `tools/verify_cross.sh` for cross-target artifact format verification and
  `tools/lsp_smoke.py` for `grace lsp` diagnostics smoke testing.
- Added [editor integration guide](docs/guide-editor.md).

- Added `grace test --filter SUBSTR` (or `--filter=SUBSTR`) to compile only matching
  test blocks; filter-aware native cache keys keep filtered and unfiltered runs isolated.
- Added `std.iter` generic `Vec[T]` combinators (`map`, `filter`, `fold`, `for_each`,
  `any`, `all`, `count`, `sum_i64`, `clone_vec`) that borrow their source with `ref Vec[T]`.
- Added `fs.dir(root)` / `DirCap` directory-scoped capability with lexical path
  containment checks (`resolve`, `read_text`, `read_bytes`, `write_text`, `exists`,
  `mkdir`, `list_dir`, `remove`); symlink resolution is not enforced.
- Added POSIX advisory file locks (`fs.lock_file` / `fs.unlock_file`) and
  `sys.kill(pid, sig)` with `SIGINT`/`SIGKILL`/`SIGTERM`; Windows/Web stubs return
  `-1` / `false`.

- Added explicit FFI trust tiers: `extern (trusted: native) "C" { ... }`,
  `grace audit --strict-ffi` to reject unannotated `extern` blocks, and an
  explicit `unsupported_ffi_sandbox` diagnostic for `extern (sandbox: wasm)`.
- Fixed bounded blanket trait impls (`impl[T: Bound] Trait for T`) so ordinary
  method calls instantiate the impl when its bounds are satisfied
  (`compiler/mono.grace`, `tests/blanket_impl_tests.grace`).
- Added tests for trait/effect method `requires`/`ensures` contracts
  (`tests/trait_effect_contracts_tests.grace`) and FFI trust tiers
  (`tests/ffi_tier_tests.grace`).

- Added user-defined `@tag_literal("name")` handlers with a bounded CTFE
  interpreter (`compiler/ctfe.grace`) and `@budget(max_steps, max_allocs)`;
  unknown tags and budget overruns emit `unknown_tag_literal` /
  `ctfe_budget_exceeded` (`tests/ctfe_tag_literal_tests.grace`).
- Added zero-allocation lazy cursors `Iter[T]` / `FilterIter[T]` /
  `MappedIter[T, U]` / `FilteredMappedIter[T, U]` to `std.iter` (`iter`,
  `filter_lazy`, `map_lazy`, `filter_map_lazy`, chained `filter().map()`,
  `has_next`, `next`, read-only `fold`/`collect`), borrowing the source with
  `of(v)` (`tests/std_lazy_iter_tests.grace`).
- Extended CTFE with scoped local frames and user `comptime fn` calls
  (recursion depth limit 32) for `@tag_literal` handlers.
- Merged upstream through `e67f76e` (v0.4.1 + MIT license + Android/iOS
  arm64 targets) and normalized Linux versioned `.so` names on Darwin
  (`compiler/macho_linker.grace`).
- Implemented the Apple ARM64 variadic C ABI: fixed args in x0..x7 / v0..v7,
  variadic args in 8-byte-aligned stack slots (`compiler/mir_lower.grace`,
  `compiler/arm64_isel.grace`, `tests/ffi_darwin_varargs_tests.grace`).
- Added SHA-256 verification for all six bootstrap stage0 seeds
  (`bootstrap/SHA256SUMS`, `bootstrap/build.sh`).
- Added `.github/workflows/ci.yml` running platform `--verify`, quality checks
  (`tools/ci_check.sh`: fmt/lint/strict-ffi audit/diff-fuzz) and target-side
  execution (`tools/verify_target_run.sh`) on every push and pull request.
- Upgraded `fs.dir(root)` / `DirCap` to kernel-enforced POSIX directory fd
  isolation: `openat(..., O_NOFOLLOW)` traversal blocks symlink escapes and
  TOCTOU redirection; `close()` releases the fd; Windows/Web retain lexical
  checks (`tests/std_dir_cap_symlink_tests.grace`).
- `@platform(...)` now accepts comma-separated target lists.
- Added `grace.lock` v2 content digests (`sha256:` column) and `grace pkg verify`
  in `compiler/pkg.grace`; `grace pkg install` refuses to re-sign a lockfile
  when a locked dependency was modified (`tests/pkg_lock_integrity_tests.grace`).
  `pkg install` and `pkg verify` also accept an optional target directory.
- Extended `tools/verify_target_run.sh` to execute `macos-x64` (Rosetta 2) and
  `android-arm64` (Docker), bringing real target-side execution coverage to six
  targets.
- Fixed CTFE rewriting of `NK_CONST` initializers and demoted evaluated custom
  tagged literals to `NK_LIT_STR`, so `const PREFIX = upper"api"` and
  `comptime fn`-generated integer tables work at compile time.
- Added `@ast_macro("name")` compile-time code generation: module-level
  `name"..."` invocations evaluate a bounded `comptime fn`, parse its output as
  Grace source and splice declarations into the AST before checking. CTFE gained
  `str.find`, `str.find_from` and `str.byte_at` (`tests/ast_macro_tests.grace`,
  `docs/comptime.md`).
- Added `std.arena.Budget`: an explicit cumulative byte budget layered on a
  first-class RAII `Arena`, trapping with `arena_budget_exceeded` on overflow
  (`tests/std_arena_budget_tests.grace`, `tools/ci_check.sh`).
- Documented and added regression coverage for integer refinement types and
  `requires`/`ensures` call-site proving (`tests/refined_types_contracts_tests.grace`,
  `docs/feature-status.md`).

## 0.3.x (self-hosted native backend)

- **0.3.8** — integer-typed static prover, cast truncation & DBM bounds soundness.
- **0.3.7** — modular ownership, explicit provenance, copy struct, arena escape,
  interprocedural `mir_own` & DBM soundness.
- **0.3.6** — affine recurrence exponentiation, invariant reduction hoisting,
  escape-iter AVX2 & Ichor v0.4.1 17/17 sweep.
- **0.3.5** — type soundness, generics / `dyn Trait`, algebraic effects,
  `@derive`, `std.prop` / `std.verify`, `mir_own` & diff-fuzz fixes.
- **0.3.4** — `requires` enforcement, typed `comptime` / `const` eval,
  narrow / unsigned ints & `std.str` fixes.
- **0.3.3** — 3.8x–30x faster builds, 20-workload core benchmarks & MIR/x64
  optimizations.
- **0.3.2** — FP/SIMD compiler opts, stdlib speedups, GTK/AppKit UI layout &
  fast web builds.
- **0.3.1** — web/SSR UI styling, typography & scroll fixes.
- **0.3.0** — self-hosted native optimizer, pure-Grace stdlib & multi-arch backend.

## 0.2.x (self-hosting and platform expansion)

- **0.2.17** — generated stdlib docs prefix and source links.
- **0.2.16** — declarative router, SSR/RPC, pure CSS emission & unified stdlib docs.
- **0.2.15** — website style restoration.
- **0.2.14** — `web` release PATH resolution for `GRACE_BIN`.
- **0.2.12** — systems core: C-ABI / `@packed` structs, unboxed `Vec[T]`,
  portable AVX2/NEON `std.simd`, `std.hint`, inline bit-ops & codecs.
- **0.2.11** — 16B flat-node SIMD `std.toml` and `std.yaml`.
- **0.2.10** — ARM64 CRC32C / SHA-256 / NEON Base64, SwissTable, JSON, Floyd Heap,
  L1-hot sort.
- **0.2.9** — checker soundness fixes (NLL borrow conflicts, DBM invalidation,
  struct literal/field typing).
- **0.2.8** — effect-verified direct x86-64 ELF supercompiler.
- **0.2.7** — true references, `package.grace` & third-party packages.
- **0.2.6** — scoped stdlib runtime types under `std.*`.
- **0.2.5** — built-in `grace doc` generator (HTML/MD/JSON).
- **0.2.4** — first-class cross-compilation (`--target`, `--cc`, `--sysroot`)
  and Windows support.
- **0.2.3** — per-module `.gmeta` + `.o` caching, ABI hashing, parallel compilation.
- **0.2.2** — namespaced modules, capturing closures, tuples, static type checks.
- **0.2.1** — day-to-day language & stdlib gaps for CLI and web servers.
- **0.2.0** — self-hosted Grace compiler & CLI in pure Grace; Rust dropped.

## 0.1.x

- **0.1.0** — cached LLVM native builds, 30x–800x faster dev path, IR-hash cache.
