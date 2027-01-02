# Contributing to Grace

Grace is self-hosted: the compiler in `compiler/` is written in Grace and builds native binaries without an external C compiler or linker. Almost all development can be done with the checked-in bootstrap seed.

## Local setup

```sh
sh bootstrap/build.sh                     # verify seed SHA-256 and build ./build/grace
sh bootstrap/build.sh --verify            # self-compilation fixed point + full host test suite
./build/grace check site/app.grace        # embedded specification docs
sh tools/ci_check.sh                      # fmt, lint, audit --strict-ffi, LSP smoke, diff-fuzz, Node bridge suite
sh tools/verify_cross.sh                  # all target executable formats
sh tools/verify_target_run.sh             # execute binaries on available targets
```

`bootstrap/build.sh --verify` verifies `stage2 == stage3` byte-for-byte, so any change to the compiler or embedded stdlib must reach a self-hosting fixed point. `tools/ci_check.sh` also runs `tools/lsp_smoke.py`, `tools/diff_fuzz.py`, and `node tests/web_host_bridge_tests.js` (requires Node.js).

## Where code lives

| Area | Files |
| --- | --- |
| Front end | `compiler/lexer.grace`, `compiler/parser.grace`, `compiler/ast.grace` |
| Semantic verification | `compiler/checker.grace`, `compiler/mono.grace`, `compiler/effects_lower.grace` |
| Lowering and codegen | `compiler/mir_lower.grace`, `compiler/x64_isel.grace`, `compiler/arm64_isel.grace`, `compiler/*_linker.grace` |
| Runtime and stdlib | `std/rt_*.grace`, `std/*.grace`, embedded by `compiler/embedded.grace` |
| CLI, packages, tooling | `compiler/main.grace`, `compiler/pkg.grace`, `compiler/fmt_lint_lsp.grace` |
| Tests | `tests/*_tests.grace` (run with `./build/grace test <file>`) |

After editing `std/` or `runtime/`, rebuild `./build/grace` before testing via imports, because the stdlib is embedded.

## Documentation sync is mandatory

See [AGENTS.md](AGENTS.md). Whenever a change affects language design, grammar, semantics, memory/ABI layout, ownership, effects, verification, packages/capabilities, FFI, stdlib laws, targets, caches, compiler pipeline or CLI, update the corresponding sections of `GRACE.md`, `DESIGN.md`, `docs/`, `STDLIB.md` and `README.md` in the **same change**. Keep `./build/grace check site/app.grace` passing (balanced headings/code fences and valid relative links).

## API stability & breaking changes

Grace is pre-1.0, but production users need a predictable upgrade contract. The user-facing policy lives in [docs/api-stability.md](docs/api-stability.md); this section is the contributor checklist that enforces it.

### What counts as a breaking change

Any change in the following surfaces is **breaking** unless it is purely additive and leaves existing valid programs, manifests, lockfiles, diagnostics and binaries behaving identically:

| Surface | Breaking examples |
| --- | --- |
| Syntax & grammar | Removing/renaming keywords, tokens, operators, precedence or statement-termination rules; making previously accepted `.grace` source fail to parse or check; activating a previously proposed syntax form with different semantics. |
| Type, ownership & effect signatures | Changing `pub` function/method/type signatures, `with` effect rows, `throws` unions, `requires`/`ensures` contracts, `must` obligations, provenance/borrow rules, or `pub` struct/enum field visibility/types; changing the meaning of `arith`/`hash` defaults. |
| Stdlib public API | Adding, removing, renaming or changing the signature, capability requirements or documented laws of `pub` items in `std/*.grace` (embedded via `compiler/embedded.grace`), including `docs/std/*` generated surfaces. |
| Manifest & lock format | Changing `package.grace` / `workspace.grace` field names, schema, enum variants or compatibility aliases, or the `grace.lock` row format / digest scheme (`grace pkg lock`, `grace install`, `grace pkg verify`). |
| CLI exit codes & diagnostic codes | Changing subcommand/flag behavior, process exit status, or the meaning/existence of an `error[...]` code that scripts or CI match against (including `--strict-*` gate behavior). |
| Target ABI | Changing size, alignment or field layout of `pub` types (`Str`, `StrSlice`, `Vec[T]`, enums), calling conventions, `extern "C"` marshalling, emitted ELF/Mach-O/PE/Wasm formats, or bootstrap seed layout. |

Fail-closed tightening that fixes memory safety, capability isolation, verification soundness or manifest parsing (e.g. `error[manifest_parse]`, `error[grant_lock_attestation]`, `error[insecure_hash_default]`) is **also breaking** for programs that relied on the old permissive behavior. It may ship without the usual deprecation window when needed to close a security or soundness hole ([SECURITY.md](SECURITY.md)); call this out explicitly in the PR and `CHANGELOG.md`.

### Mandatory documentation sync

- **Grammar, types, ownership, effects, verification, ABI, targets or CLI:** update the relevant sections and `v0.x.y` status notes in `GRACE.md` and `DESIGN.md` (moving items between *Implemented*, *Intentionally evolved* and *Proposed* per [AGENTS.md](AGENTS.md)), plus the affected `docs/` guide and `README.md`.
- **Stdlib public API:** update `STDLIB.md` and regenerate `docs/std/*.md` with `grace doc std -o docs/std --format md --prefix std.` (also refreshed automatically by `grace web build site`).
- **Manifest, lock, diagnostics or CLI:** update `docs/guide-packages.md`, `docs/guide-build.md` and/or `docs/guide-testing.md`.
- **Every user-visible change, including all breaking changes and deprecations:** add an entry under `Unreleased` in `CHANGELOG.md` with a `### Breaking` / `### Deprecated` subsection, the old vs. new behavior, the affected `error[...]` code if any, and a concrete migration path.
- **Tier or policy changes:** update [docs/api-stability.md](docs/api-stability.md) in the same PR.

### Labeling and verification in a PR

1. Prefix the PR title with `breaking:` or `deprecation:` when either applies (the repository does not enforce GitHub labels; the title and PR body are the record).
2. Add an **API impact** section to the PR body listing: affected tier(s) (Stable / Experimental / Internal), exact surface (file + symbol/flag/code), whether a deprecation release already announced it, the migration path, and the docs updated.
3. For a deprecation, keep the old behavior working through at least one minor release transition per [docs/api-stability.md](docs/api-stability.md); the removal must be a separate `breaking:` PR.
4. Add positive and negative regression tests under `tests/` (for a new/changed diagnostic, assert its `error[...]` code); do not rely on `@deprecated`, which the compiler does not implement yet.
5. Verify: `sh bootstrap/build.sh --verify`, `sh tools/ci_check.sh`, `./build/grace check site/app.grace`, plus `sh tools/verify_cross.sh` for codegen/target changes and `grace audit <file> --strict-ffi --strict-prod` / `grace pkg verify` for manifest, lock or capability-policy changes.
6. Never refresh `bootstrap/SHA256SUMS` or seed blobs without a documented, reproducible seed refresh (see [RELEASING.md](RELEASING.md)).

## Formatting and tests

- Run `./build/grace fmt <file>` on files you touch. `tools/ci_check.sh` currently exempts `compiler/checker.grace`, `compiler/mir_lower.grace` and `compiler/parser.grace` from whole-file formatting because their upstream baseline is not fmt-clean; avoid introducing new formatting drift there.
- Add a focused regression test under `tests/` for every bug fix and a negative test for every new diagnostic or capability check. For CLI/subprocess tests, set `GRACE_TEST_BIN="$PWD/build/grace"`.
- Tests that spawn servers use loopback ports; do not assume writable global paths. Clean up temp directories with `defer`.

## Pull request checklist

- [ ] `sh bootstrap/build.sh --verify` passes (including the TERM/NO_COLOR CLI smoke test)
- [ ] `sh tools/ci_check.sh` and `./build/grace check site/app.grace` pass
- [ ] `sh tools/verify_cross.sh` passes for changed codegen/target code
- [ ] Specification and guide docs updated for any user-visible behavior change, and `CHANGELOG.md` updated for every user-visible change
- [ ] `breaking:` / `deprecation:` title prefix and API impact section filled in when the change touches a Stable surface (see [docs/api-stability.md](docs/api-stability.md))
- [ ] Regression tests added or updated, including negative tests for new/changed diagnostics
- [ ] `grace audit <file> --strict-ffi --strict-prod` and `grace pkg verify` checked when manifest, lock or capability policy changed
- [ ] No bootstrap seeds updated without a documented, reproducible seed refresh (see [RELEASING.md](RELEASING.md))

## Security issues

Do not file public issues for vulnerabilities; follow [SECURITY.md](SECURITY.md).

## Releases

See [RELEASING.md](RELEASING.md) for the local reproducible release checklist.
