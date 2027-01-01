# Changelog

All notable changes to Grace are documented here. Grace is pre-1.0; see [SECURITY.md](SECURITY.md) for supported versions and [RELEASING.md](RELEASING.md) for the local release process.

## Unreleased (post-v0.5.5 hardening)

### Changed
- **Storing a value moves it:** a struct field, tuple, array literal, `push` or assignment now takes its value over like an enum payload does, and using the name afterwards is `error[use_after_move]`. Use `.clone()` to keep both.
- **Names of parts end with the part:** reading an element, field, loop item or pattern payload after its container was changed is an error instead of a read of freed memory.
- **Element types:** a `Vec[i64]` is no longer accepted as a `Vec[str]`, nor in tuples, fields, arguments and results. `grace check` reports it, and calls of methods that a struct or enum does not have (`undefined_method`).
- **New errors:** `mixed_ownership`, `cannot_replace_borrowed`, `not_iterable`, and `dangling_ref_escape` for blocks whose value borrows from a local of the block.

### Added
- **`.clone()`** on `Vec[T]`, `Bytes`, `StrVec`, tuples, `Option`, `Result`, maps, sets and the other containers, and in generic code. `@derive(Clone)` works on generic types and on fields of all of these. New errors: `missing_clone`, `missing_type`.

### Fixed
- **Recursive types:** a list or tree drops all of its values, not only the first, and a very long list no longer overflows the stack.
- **Statics:** assigning to a `static mut` drops its old value, and using a part of one after it may have been replaced is an error.
- **Loops:** `for (a, b) in pairs` binds the names. It parsed before, but they were undefined.
- **Plain structs and tuples** that functions return are freed when only the caller has them.
- **Maps:** text that a `for_each` closure stores is copied, as the map frees its own, and `with_get_mut` may assign a literal.
- **References and patterns:** `let &e = v` no longer stops `v` from being dropped, and `let (a, b) = t; f(take a)` no longer drops the value twice.
- **Destructors:** elements of `Vec`s, tuples, generic structs, temporaries, replaced values, captures of local closures and the fields of structs with their own `__drop` are dropped exactly once, on every path.
- **Text:** `str` variables free what they replace, and text built by a function is freed by its caller.
- **`--target wasm32`:** compiles the whole language, including `Vec`, maps, closures and strings, through the same backend as `--target web`.
- **Errors in `main`:** an error that `main` does not handle traps with `uncaught_error` and exit code 101 instead of ending silently. Computed `assert` messages are shown.
- **SQLite WAL writes next to open SQLite connections:** a libsqlite3 connection holds a shared lock on a WAL database for as long as it is open, even when idle, so every Grace commit waited for `busy_timeout` and failed with `database busy or snapshot changed`. Grace now appends to the log under SQLite's own WAL locks and publishes the new frames in the `-shm` WAL-index, and restarts the log at the automatic checkpoint threshold when no one is reading. `tests/sqlite_concurrency.py` covers idle and active peers, simultaneous writers, and killed processes.
- **TTY/ANSI detection:** `cli.is_tty()`, `cli.color_enabled()` and `cli_ansi_wrap` probe stdout (fd 1) via native `isatty` equivalents instead of `TERM` heuristics, while `examples/cli_grep_tool.grace` checks stdin via `term.is_tty_fd(0)`. Added `grace_term_color_enabled` across Linux, macOS, Windows and web runtimes (`NO_COLOR` checked before `FORCE_COLOR`/`CLICOLOR_FORCE`), with env lookups guarded by `grace_cap_env_check` so color helpers degrade gracefully under `with env.allow_keys(...)`.
- **Runtime trap diagnostics:** assertion, index-out-of-bounds, division-by-zero, `--checked-arith` / `@overflow(trap)` overflow, precondition, `@budget`, and let-else traps now include `file:line` via `grace_trap_at`; line indexes are prebuilt once at lowering entry to avoid O(N) source rescans.
- **Win64 indirect `extern "C" fn` calls:** `compiler/x64_isel.grace` now marshals indirect `extern "C" fn(...)` calls (`MOP_CALL_IND`) using the Microsoft x64 ABI on Windows targets (including shadow space, pointer-passed 16B structs, and hidden `RCX` sret returns), matching `compiler/pe_linker.grace`'s Win64 callback trampolines.
- **Strict manifest AST parsing:** `compiler/pkg.grace` parses `package.grace` / `workspace.grace` into a strictly validated token-level AST (nested comments, escapes, optional commas, `package "name" { ... }` and lowercase `package { ... }` / `workspace { ... }` compatibility, recursion-depth guard, embedded NUL rejection, and strict root/field/enum schema checks) shared across all compiler, `pkg`, `lint`, `audit`, and `lsp` paths; malformed manifests fail closed with `error[manifest_parse]` before caching, codegen, execution, or lockfile updates. Also fixes parallel `refs` vector alignment when mixing `path` and `git` dependencies.
- **Trap source context:** compiler-injected trap locations now include the offending source line (`file:line | <snippet>`, capped at 100 bytes on a valid UTF-8 codepoint boundary after skipping leading whitespace) with zero runtime cost.

### Security
- **Module-origin tracking & fail-closed dependency grants:** module discovery records whether each non-std module is a root-package module, a direct dependency (alias), or a transitive dependency (full `a/b` chain). Root-package submodules (`src/*.grace`) are governed only by root `caps`/`test_caps` and `with` handlers, while transitive dependencies without a matching root `Grant { via: [...] }` fail closed (`caps: []`, `ffi: .Deny`).
- **Per-dependency `Dep.ffi` & `Dep.caps` enforcement:** omitted `Dep.ffi` defaults to `.Deny`; root and dependency `TrustedNative([...])` allowlists are intersected independently across all linked libraries (rejecting empty allowlists `[]` and unannotated `extern "C"` blocks without a library name). `grace audit` now reports `TrustedNative([...])` libraries, `(unconstrained)` omitted `Dep.caps`, and `[GRANT]` entries; `grace lint` and `grace lsp` also apply `package.grace` policy.
- **Specification alignment:** `GRACE.md` and `DESIGN.md` document `SecureMap` and `--checked-arith` as opt-in in v0.5.5; `docs/guide-build.md` and `docs/guide-packages.md` add a production hardening checklist and least-privilege dependency grant documentation.

### Tooling & CI
- **`grace lsp` v0.2.0:** tracks open documents per URI (`Dict`), applies `package.grace` policy to diagnostics, and adds `textDocument/formatting`, `documentSymbol`, `definition` and `hover` (handling `static mut`, `extern "C" fn`, percent-decoded/Windows URIs, and skipping `build/`/`.git/`/`.grace_deps/`); covered by `tools/lsp_smoke.py` in `tools/ci_check.sh`.
- **`grace lsp` v0.3.0:** `textDocumentSync: 2` with UTF-16-aware incremental `range` edits, `textDocument/completion` (keywords + top-level/package declarations with prefix filtering), and `textDocument/rename` (whole-word edits within the active document, skipping strings/comments and rejecting invalid identifiers); smoke coverage extended in `tools/lsp_smoke.py`.
- **Release attestation (`tools/release_attest.py`):** generates SPDX 2.3 `sbom.spdx.json`, `PROVENANCE.json` and `SHA256SUMS.txt` with explicit `--sign-cmd` / `--require-signature` (fail-closed when no signature exists) and `verify` consistency checks; wired into `RELEASING.md`, `SECURITY.md` and `tools/ci_check.sh` selftest.
- **`Grant.via` lockfile attestation:** `grace audit --strict-prod` now requires each granted path's root dependency to be content-pinned in `grace.lock` with a matching installed digest, and requires git dependencies to pin a 40-character commit SHA (`error[grant_lock_attestation]`); covered by `tests/pkg_grant_lock_tests.grace` in `tools/security_baseline.sh`.
- **P2 post-v0.5 diagnostics (`Zero Silent Danger`):** `i128`/`u128`/`f16` type annotations (`error[post_v05_scalar_type]`), `const` generic parameters (`error[post_v05_const_generics]`) and trait/impl associated types (`error[post_v05_associated_types]`) now fail closed with actionable migration hints instead of silently degrading to 64-bit or being discarded. Removed the unused dead `type Error` declaration from `std.prelude.Close`; documented per-feature post-v0.5 implementation contracts in `DESIGN.md`.
- **Windows CI & cross-platform tests:** `.github/workflows/ci.yml` adds `windows-2022` to the verify and target-execution matrices and checks `site/app.grace`; `tools/verify_target_run.sh` skips Linux Docker targets on Windows/non-Linux Docker engines and executes native Windows PE binaries; cross-platform tests use `lldiv`, `sys.temp_dir()`, and OS guards for POSIX-only APIs.
- **Governance:** added `SECURITY.md`, `CONTRIBUTING.md`, and this changelog (preserving local release packaging per `RELEASING.md`).

### Production guardrails (design-law alignment)
- **Manifest-level `arith: .Trap`:** `grace run`, `grace build`, `grace test`, and `grace web build` enable checked integer overflow when declared in `package.grace`, without imposing the cost on programs that explicitly opt for `.Wrap` (Zero Silent Cost).
- **Manifest-level `hash: .Secure`:** the checker rejects unkeyed `std.collections` hash containers (`HashMap`, `HashSet`, `StrMap`, `Dict`, `Map[K, V]`, `Set[T]`, `IndexMap[K, V]`, `IndexSet[T]`)—including aliased, module-qualified, and monomorphized generic constructors—in user modules with `error[insecure_hash_default]`, directing them to `std.collections.SecureMap` (`i64 -> i64`, keyed SipHash-1-3) or `std.collections_ext.BTreeMap`/`BTreeSet`.
- **`grace audit --strict-prod`:** enforces explicit `caps`, `ffi`, `arith: .Trap`, `hash: .Secure`, and explicit `caps`/`ffi` on every third-party direct dependency (built-in `source: .Std` requires `caps` only); `tools/security_baseline.sh` runs a reproducible TLS/crypto/SQLite/guardrail gate plus seeded `--crypto-audit` differential fuzzing and is wired into `tools/ci_check.sh`. `SECURITY.md` documents the current OCSP/CRL revocation gap and an explicit, cost-honest design path consistent with Grace's design laws.

### Tests
- Added `tests/cli_tty_tests.grace`, `tests/pkg_dep_grants_tests.grace`, `tests/pkg_grants_transitive_tests.grace`, `tests/trap_location_tests.grace`, and `tests/prod_guardrails_tests.grace`, and expanded `tools/lsp_smoke.py`.

## v0.5.5 (2027-01-01)

- Direct static `.o`/`.obj`/`.a`/`.lib` object and archive linking across Linux/Android ARM64 ELF, macOS/iOS Mach-O (ARM64 & x64), and Windows PE/COFF (x64 & ARM64) with `{target}` path substitution and Win64 1..16B struct-by-value / callback trampolines.
- CLI `--help` usage output and strict unexpected-argument validation for `grace install`, `grace pkg`, `grace web`, and `grace doc`.
- Post-tag fixes on `master`: Windows `rt_windows`/`rt_web` process, env, `self_exe`, and `grace_term_is_tty` implementations (#41); Darwin and WinARM64 TLS restoration on C-ABI callbacks (#42).

## v0.5.4 (2027-01-01)

- Bounded `fs.read_head(path, max_bytes)` prefix reads, `Sqlite.open_snapshot(path)` read-only snapshots, faster B-tree loading, incremental in-place B-tree `INSERT` patching, deferred WAL publish fsync under `synchronous=NORMAL`, and serialized `PRAGMA journal_mode=WAL` transitions.
- Fixed plain-struct stack escape on calls/method receivers/`match` arms, `Vec[T]` struct field index element type checking, and site spec heading anchors.

## v0.5.3 (2027-01-01)

Self-hosted compiler with direct x86-64/ARM64/Wasm32 code generation and ELF/Mach-O/PE/WebAssembly output without an external C toolchain. Highlights from the release commit: `include_bytes`, C ABI struct-by-value, ELF `.o`/`.a` static linking and Linux x86-64 `.so` emission, `std.term`, `std.wasm_sandbox`, pure-Grace TLS 1.3 and HTTP/2, DBM static verification, algebraic effects, capability-scoped handlers, and 6 SHA-256-verified bootstrap seeds. See [DESIGN.md](DESIGN.md) and [GRACE.md](GRACE.md) for the full feature status.
