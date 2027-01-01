# Changelog

All notable changes to Grace are documented here. Grace is pre-1.0; see [SECURITY.md](SECURITY.md) for supported versions and [RELEASING.md](RELEASING.md) for the local release process.

## Unreleased

### Added
- **Direct static Linux ELF linking for self-contained C archives:** `compiler/elf_linker.grace` and `compiler/arm64_elf.grace` emit static Linux ELF executables without `PT_INTERP` / `libc.so.6` when linked `.o`/`.a` inputs have no unresolved dynamic symbols, eliminating ~2 MB of dynamic linker and glibc RSS overhead.
- **Hot/cold code & `.rodata` layout (`compiler/x64_isel.grace`, `compiler/mir.grace`, `compiler/mir_opt.grace`):** separates `@cold` functions and cold read-only data from hot startup/runtime paths so CLI programs fault far fewer executable folios.
- **Deferred SQLite table loading & on-disk B-tree index seeks (`std/sqlite.grace`, `std/rt_sqlite_pager.grace`):** large sparse databases defer loading table B-trees on open and execute primary-key, secondary-index, `ORDER BY ... LIMIT`, and correlated `COUNT` queries directly against on-disk B-tree pages with bounded page eviction. Read-only `BEGIN` transactions pin the OS snapshot lock (`pages_hold`) without eagerly loading tables or large values, while writable transactions load deferred table skeletons atomically under busy-timeout retries.
- **Low-level read-only file descriptor helpers (`std/fs.grace`):** added `fs.open_readonly`, `fs.fd_size`, and `fs.read_at_into` across Linux, macOS, and Windows (plus `std/rt_web.grace` stubs) for streaming reads into reusable `Bytes` buffers without per-file allocation.

### Fixed
- **Linux `getdents64` directory listing leak (`std/rt_fs_sys_time.grace`):** `read_dir_entries_fd` now constructs directory entry names directly from the NUL-terminated kernel buffer via `__mem.str_from_ptr` instead of leaking sliced temporary strings.
- **SQLite `pages_hold` busy-timeout retry & rollback dirty state (`std/sqlite.grace`, `std/rt_sqlite_pager.grace`):** `pages_hold` retries transient `SQLITE_BUSY` lock contention up to `busy_timeout_ms`, and `SqliteStmt.exec()` no longer overwrites `tx_dirty` during transactions.

## v0.5.6

### Changed
- **Storing a value moves it:** a struct field, tuple, array literal, `push` or assignment now takes its value over like an enum payload does, and using the name afterwards is `error[use_after_move]`. Use `.clone()` to keep both.
- **Names of parts end with the part:** reading an element, field, loop item or pattern payload after its container was changed is an error instead of a read of freed memory.
- **Element types:** a `Vec[i64]` is no longer accepted as a `Vec[str]`, nor in tuples, fields, arguments and results. `grace check` reports it, and calls of methods that a struct or enum does not have (`undefined_method`).
- **New errors:** `mixed_ownership`, `cannot_replace_borrowed`, `not_iterable`, and `dangling_ref_escape` for blocks whose value borrows from a local of the block.

### Added
- **`.clone()`** on `Vec[T]`, `Bytes`, `StrVec`, tuples, `Option`, `Result`, maps, sets and the other containers, and in generic code. `@derive(Clone)` works on generic types and on fields of all of these. New errors: `missing_clone`, `missing_type`.

- **`Thread.detach()`** lets a thread run on by itself. Dropping a handle waits for its thread, and so does `let _ = thread.spawn(...)`. The stack and the record of a detached thread are freed after it ends.
- **Terminals on Windows:** `std.term` opens the console, reads keys, the mouse and pastes as the escape sequences other systems send, and captures output. `sys.sigint_enable` works, and ctrl+d ends the input of a console.
- **`sys.release_memory()`** gives memory that the program has freed back to the system, for the quiet time after a burst of work. Threads also start with normal pages instead of 2 MB ones, which makes small programs take less memory.
- **`fs.file_id(path)` and `fs.link_count(path)`** tell whether two paths are one file, whatever they are called.

### Fixed
- **`HttpClient.with_redirects` kept sending credentials:** `Authorization`, `Cookie` and custom headers such as `X-Api-Key` went along to whatever host a redirect named. At another scheme, host or port, only headers that describe the request are sent now. A redirect from https to http is no longer followed but returned as the response, and relative locations (`sib`, `../x`, `?q`, `//host/x`) resolve as in RFC 3986.
- **Body-less stdlib, UI/SIMD, and builtin signature enforcement:** `compiler/checker.grace` now enforces `NK_PARAM` type signatures, arities, and callee `Self` owner resolution on body-less stdlib declarations (`g_n_i2 < 0`) — including `std.ui` handles and `std.simd` instance methods — via a dedicated signature node, while keeping `i64 <-> f64` coercion scoped strictly to `std.ui` declarations and `UiNode.prop_f64` (and `Response` short overloads scoped to `std.http.Response`). Also enforces argument types and arities for ambient builtins (`StringBuilder`, `Bytes`, `StrVec`, `Arena`, `Vec` constructors) and `str` instance methods so `Dict.set("k", 1)`, `StrMap.insert("k", 3.14)`, `d.get()`, `Style.new().justify(1)`, `u8x16.zero().store(1, 0)`, `Bytes.from_str(1)`, and `"hi".contains(1)` fail cleanly at compile time instead of segfaulting or miscompiling. Covered by `tests/stdlib_signature_tests.grace` in `tools/security_baseline.sh`.
- **Text kept by a function:** `fn set(mut t: T, s: str) { t.s = s }`, or storing `s` behind a lock, left the field with text that the caller freed afterwards. The caller now keeps its hands off text that the function may have stored.
- **Text that was never freed:** the result of a function that returns text it made on some paths and a literal on others, text made for a call (`f(a + b)`), what a `var` is assigned from a local, and the arguments of `Dict.set`, `Bytes.from_str` and `json.parse`.
- **`return` of a `var` that only ever had a literal** or another name's text handed the caller text it may not free.
- **`fs.abs_path` and `fs.realpath` on Windows** only tidied the path. They now resolve junctions, symbolic links, 8.3 names and `\\?\` prefixes as on other systems, for as much of the path as exists.
- **C values narrower than a register:** C may leave anything in the bits above a `bool` or a small integer. Grace used them, so a C function that returned `false` could read as `true`, and an `i32` of -1 as 4294967295. This covers results, function pointers and the parameters of `extern "C"` and `@export` functions.
- **Static C libraries on Linux x64:** text in the program was replaced by garbage when the linked objects had no read-only data of their own.
- **Consoles on Windows** show UTF-8 text and colours whatever their code page is. It is put back when the program ends.
- **`new_session` on Windows** gives the child a hidden console of its own, so it cannot take the keys or change the modes of ours.
- **`std.term` without `std.sys` or `std.fs`** failed to build.
- **`kill_group` on Windows** ends everything a `new_session` child started, not only the child. `kill` no longer takes a child's handle for the id of an unrelated process.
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
- **SQLite lost changes at a checkpoint:** after a commit that made a WAL database smaller, such as an update to a shorter text, Grace no longer knew every page in the log. The next checkpoint copied only some of them and deleted the log, which left a damaged database. All earlier versions with WAL support are affected. Update if you write to WAL databases, and run `PRAGMA integrity_check` on them.
- **SQLite memory:** a database file was in memory twice, as the file and as decoded rows. Files from 256 KB on are now read page by page, and values from 1 KB on stay on disk until something reads them. An 83 MB database takes 12 MB instead of over 250 MB. The first write after opening one no longer reads and compares the whole file.
- **SQLite writes next to other writers:** a single `INSERT`, `UPDATE` or `DELETE` that another connection got ahead of starts over until `busy_timeout`, as in SQLite, instead of failing with `database busy or snapshot changed`. Opening a file while SQLite starts up on it no longer fails with `SQLite storage failure`.
- **SQLite statements** kept 3 to 10 KB each (parameters, contexts of expressions, subqueries and recursive queries). `SqliteRows` and `SqliteStmt` are now freed with their variables.
- **Files:** reading at the end of a file or pipe, `Tty.write`, `Child.write_stdin` and starting a program each kept a buffer.
- **SQLite memory growth:** `ORDER BY`, `LIMIT`/`OFFSET` and compound `SELECT`s freed neither the rows they replaced nor the right-hand side, a commit that rebuilds the file kept the previous image of the whole database, and the one-value helpers (`query_i64`, `query_str`, ...) kept their result. All are released now, and `SqliteRows.free()` releases a result that the caller is done with.
- **Allocator growth with many short threads:** a thread that used its 4 MiB medium chunk only partly left an end that later threads could not use for small requests, so each new thread mapped another chunk. The unused end is now handed to the next thread.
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
