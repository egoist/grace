# API Stability & Deprecation Policy

> **Status (v0.5.7):** Grace is **pre-1.0**. This document is the upgrade contract for production users. It complements [SECURITY.md](../SECURITY.md) ("Grace is pre-1.0. APIs, defaults and manifests may still change between minor releases"), [CONTRIBUTING.md](../CONTRIBUTING.md) (contributor rules), [RELEASING.md](../RELEASING.md) (local release process) and [CHANGELOG.md](../CHANGELOG.md) (the per-release record).

Grace's design laws shape this contract: **Modular Signatures Only** means a public signature is the boundary callers rely on; **Zero Silent Cost, Zero Silent Danger** means unsafe or unsound behavior fails closed with a diagnostic instead of silently changing meaning; **content-pinned dependencies and explicit capabilities** mean an upgrade is reproducible and reviewable before it reaches production.

## 1. Version commitment

Versions follow `0.minor.patch` (plus `-rc.N` pre-releases). See [RELEASING.md](../RELEASING.md) for how releases are built, attested and published locally.

| Release step | Compatibility promise |
| --- | --- |
| Patch (`0.5.x` → `0.5.y`) | **No breaking changes to Stable APIs.** Bug fixes, performance work, additive APIs and documentation are compatible. Security fixes are delivered only in the latest patch of the supported minor series ([SECURITY.md](../SECURITY.md)). |
| Minor (`0.5.x` → `0.6.0`) | May change or remove Stable APIs **only after the deprecation window in §3**, with a `### Breaking` / `### Deprecated` entry and migration path in [CHANGELOG.md](../CHANGELOG.md), and updated status annotations in [GRACE.md](../GRACE.md) and [DESIGN.md](../DESIGN.md). New Experimental features may land. |
| Pre-release (`v0.6.0-rc.1`) | No compatibility promise; intended for testing and migration feedback. |
| `1.0.0` | A future goal, not a dated promise. This policy carries forward rather than resetting at 1.0. |

**Security and soundness exception.** When leaving old behavior in place would permit memory corruption, capability escalation, manifest fail-open or verification unsoundness, Grace may tighten the check immediately in a patch release (for example `error[manifest_parse]`, `error[grant_lock_attestation]`, `error[insecure_hash_default]`). Such changes are still documented under `### Breaking` in [CHANGELOG.md](../CHANGELOG.md) and follow the private reporting process in [SECURITY.md](../SECURITY.md) when they are vulnerabilities.

## 2. API tiers

Every public surface belongs to one of three tiers, declared on `pub` items via the compiler-enforced `@stable`, `@experimental`, and `@internal` attributes (with untagged `pub` declarations defaulting to Stable) and mirrored in specification prose and documentation comments.

| Tier | Marker | What it covers | Compatibility |
| --- | --- | --- | --- |
| **Stable** | `@stable` attribute on a `pub` declaration (compiler-enforced), `[Stable]` in `///` / `//!` doc comments or section headings in [GRACE.md](../GRACE.md), [DESIGN.md](../DESIGN.md), [STDLIB.md](../STDLIB.md) and `docs/`, or an untagged `pub` item (default tier) | Core grammar, type/ownership/effect semantics, `pub` stdlib APIs listed in [STDLIB.md](../STDLIB.md) and `docs/std/`, `package.grace` / `grace.lock` fields, `grace` subcommands and flags, CLI exit codes and `error[...]` codes, and the documented ABI of released targets. | Patch-compatible; minor changes only through §3. |
| **Experimental** | `@experimental` attribute on a `pub` declaration (compiler-enforced), `[Experimental]` in `///` / `//!` doc comments or guide headings; also `v0.x.y Status` / *Post-v0.5 Exploration* notes in [DESIGN.md](../DESIGN.md) | Features whose shape may still evolve. Current post-v0.5 examples documented in [DESIGN.md](../DESIGN.md) §6 are `i128`/`u128`/`f16`, const generics, associated types/consts, `Box[dyn Trait]`, folder-as-module and Wasm32 stackless `ctl` — these **fail closed** today with `error[post_v05_scalar_type]`, `error[post_v05_const_generics]`, `error[post_v05_associated_types]` rather than being usable APIs. | May change in any minor release; do not build production contracts on them. |
| **Internal** | `@internal` attribute on a `pub` declaration (compiler-enforced), `[Internal]` in comments, or no `pub` at all | File-private items (the default visibility in v0.5.7), `compiler/*.grace`, `std/rt_*`, `bootstrap/` seed internals, build caches and generated files. See [GRACE.md](../GRACE.md) §11 and [DESIGN.md](../DESIGN.md) §6 for the implemented visibility model. | No compatibility promise; may change in any release. |

**What is enforced today.** `pub` vs. file-private visibility and struct field visibility (`pub`, `pub(read)`, private → `error[private_field]`) are checked by the compiler. `@deprecated` / `@deprecated("reason")` declarations emit `warning[deprecated]` at every use site (§3). `@stable`, `@experimental` and `@internal` are compiler-enforced attributes on `fn`, `struct`, `enum`, `trait`, `const`, `extern` blocks/fns and `impl`/`trait` methods: invalid placement, arguments, duplicates or conflicting tiers fail closed with `error[api_tier_attr]`, and references to `@experimental` / `@internal` items emit `warning[experimental_api]` / `warning[internal_api]` (non-blocking, following the same user-project-module and `@deprecated` self-suppression rules). `grace api surface` emits a deterministic sorted JSONL snapshot of public signatures with `tier` and `deprecated` fields; `grace api diff <old> <new> [--strict]` reports additions, removals and signature/tier/deprecation changes, failing closed under `--strict` on removals, signature changes, or tier demotions of Stable (including untagged default-Stable) items. Tier attributes and snapshots add zero runtime cost. Textual `[Stable]` / `[Experimental]` / `[Internal]` markers remain doc-comment annotations and are not validated by `grace doc`; experimental status for unimplemented features is tracked in the status notes of [GRACE.md](../GRACE.md) and [DESIGN.md](../DESIGN.md).

**Default semantics are Stable, not Experimental.** Intentional v0.5.7 defaults such as wrapping signed integer overflow and unkeyed hash containers are documented in [DESIGN.md](../DESIGN.md), [GRACE.md](../GRACE.md) and [docs/guide-build.md](./guide-build.md). Production services should opt into `arith: .Trap` and `hash: .Secure` (and `ffi: .Deny` / `.SandboxWasm`) as described in [docs/guide-packages.md](./guide-packages.md).

## 3. Deprecation workflow

A Stable API removal follows three ordered steps:

1. **Announce (compiler diagnostic + documentation annotation).** Annotate the declaration with `@deprecated` or `@deprecated("reason")`, add a deprecation note in the item's `///` / `//!` doc comment, document the replacement in [STDLIB.md](../STDLIB.md) or the relevant guide, and add a `### Deprecated` entry in [CHANGELOG.md](../CHANGELOG.md) with the release number, replacement API or migration step, and the release that will remove it.

   **Implemented compiler support (v0.5.7):** `@deprecated` and `@deprecated("reason")` may be attached to `fn`, `struct`, `enum`, `trait`, `const`, `extern` blocks/functions, and `impl`/`trait` method declarations (including `pub` and generic declarations). The reason must be a plain string literal (lexer escapes apply) of at most 256 bytes. Every reference to a deprecated declaration — function call or value use (including monomorphized generics with unmangled names), type annotation / aliased import / `dyn Trait` (local and cross-module) / `impl Trait for T`, struct literal, enum variant constructor or pattern, method call (including `dyn Trait` methods), `extern` call, or `const` use, including cross-module references — emits a non-fatal warning with the exact `file:line` of the use site (warnings are suppressed inside enclosing `@deprecated` declarations so deprecated items do not warn on themselves):

   ```text
   warning[deprecated]: old_fn is deprecated
     --> src/main.grace:19:13
      |
   19 |     let a = old_fn()
      |             ^^^^^^
      = help: use `new_fn` instead
   ```

   The reason string (when provided) is shown in `= help:`; otherwise the help suggests replacing the use. An omitted reason produces `= help: replace this use of deprecated \`old_fn\``. `warning[deprecated]` follows the same policy as `warning[unused_value]`: it never blocks compilation (`check`, `build`, `test`, `lint` exit `0`), and is not emitted for stdlib or third-party dependency modules. `grace lint` reuses the checker diagnostics and counts them in its warning total. Invalid attribute placement or syntax (for example `@deprecated` on a statement or struct field, `@deprecated(123)`, `@deprecated("a", "b")`, an over-long reason, or duplicate `@deprecated`) fails closed with `error[deprecated_attr]`, an exact span, and a correction hint.
2. **Transition (at least one minor release).** If the deprecation first appears in `0.N.*` (including a patch `0.N.k`), the old API keeps working through all patches of `0.N.*` and through the entire subsequent `0.(N+1).*` series. The replacement API must be available no later than the deprecation announcement, and the migration path must be mechanical and documented.
3. **Remove.** Removal ships no earlier than `0.(N+2).0`, listed under `### Breaking` in [CHANGELOG.md](../CHANGELOG.md) together with the diagnostic (existing or new `error[...]` code) and a link back to the deprecation notice. Contributors implement each step in its own PR prefixed `deprecation:` or `breaking:` per [CONTRIBUTING.md](../CONTRIBUTING.md).

The §1 security/soundness exception can shorten or skip steps 1–2 when the old behavior is unsafe; an advisory and `CHANGELOG.md` entry still accompany it.

## 4. Pinning for production

Because pre-1.0 defaults and manifests can change between minor releases, production deployments should pin every link in the toolchain:

1. **Compiler version and bootstrap seed.** Install a versioned release archive from GitHub Releases and check `grace --version` plus the archive `SHA256SUMS.txt` ([RELEASING.md](../RELEASING.md)). When building from source, pin the exact commit and the host seed hash recorded in [bootstrap/SHA256SUMS](../bootstrap/SHA256SUMS); `sh bootstrap/build.sh` verifies that SHA-256 before executing the seed and builds `./build/grace`. Use `sh bootstrap/build.sh --verify` as the reproducible fixed-point gate (§5).
2. **Dependencies and lockfile.** Commit both `package.grace` and `grace.lock`. Prefer `--rev <40-char commit SHA>` (or an immutable tag) for Git dependencies; `grace install` checks out the exact pinned commits recorded in `grace.lock`, which stores SHA-256 content digests. Verify with `grace pkg verify` and inspect with `grace pkg list` / `grace pkg why <alias>`. Treat `grace pkg update` as an intentional upgrade, not a routine build step. See [docs/guide-packages.md](./guide-packages.md).
3. **Production guardrails.** Run `grace audit <file> --strict-ffi --strict-prod` and `grace pkg verify` in CI. `--strict-prod` requires explicit `caps`, `ffi`, `arith: .Trap`, `hash: .Secure`, explicit `caps`/`ffi` on every direct dependency, and per-hop `Grant.via` lock attestation (`error[grant_lock_attestation]`): every hop of a granted path must be declared in its parent manifest and content-pinned in `grace.lock` under the slash-chain alias with a matching installed digest, and Git dependencies must pin a 40-character commit SHA. See [docs/guide-build.md](./guide-build.md) and [SECURITY.md](../SECURITY.md).
4. **Upgrade procedure.** Patch upgrades: rebuild with the pinned seed, run `sh bootstrap/build.sh --verify`, `sh tools/ci_check.sh`, `grace audit <file> --strict-ffi --strict-prod` and `grace pkg verify`, then roll out. Minor upgrades: first read the `### Breaking` and `### Deprecated` sections of [CHANGELOG.md](../CHANGELOG.md) and the status notes in [GRACE.md](../GRACE.md) / [DESIGN.md](../DESIGN.md), apply the migration path, then run the same gates plus `./build/grace check site/app.grace`. Security fixes only target the latest patch of the supported minor series ([SECURITY.md](../SECURITY.md)).

## 5. Verification gates and what they actually check

These are the real mechanisms in this repository (CI wiring: [.github/workflows/ci.yml](../.github/workflows/ci.yml)). They validate builds, semantics, policies, docs and deterministic API surface snapshots.

| Mechanism | What it verifies |
| --- | --- |
| `sh bootstrap/build.sh` | Host seed SHA-256 against [bootstrap/SHA256SUMS](../bootstrap/SHA256SUMS), then builds `./build/grace` from the checked-in seed. |
| `sh bootstrap/build.sh --verify` | Uncached self-compilation fixed point (`stage2 == stage3` byte-for-byte), full host test suite (`tests/*_tests.grace`, selected examples, CLI smoke including `TERM`/`NO_COLOR`). |
| `sh tools/ci_check.sh` | `grace fmt --check`, `grace lint`, `grace audit --strict-ffi`, LSP smoke, differential fuzzing (`diff_fuzz.py`, proof fuzz), Linux `opt-check`, `tools/security_baseline.sh`, and `release_attest.py selftest`. |
| `sh tools/security_baseline.sh` | Reproducible TLS/crypto/SQLite/guardrail suites plus seeded differential crypto fuzzing; a regression gate, not an external audit ([SECURITY.md](../SECURITY.md)). |
| `grace api surface [path] [--out <file>]` | Emits canonical sorted JSONL public API signatures with `module`, `kind`, `name`, `signature`, `tier` and `deprecated`; deterministic across runs. |
| `grace api diff <old> <new> [--strict]` | Compares two JSONL snapshots or source trees; `--strict` fails closed (`error[api_surface_diff]`) on Stable removals, signature changes, or tier demotions and reports malformed snapshots as `error[api_surface_parse]`. |
| `./build/grace check site/app.grace` | Checks the site app and its `include_str`-embedded specification and guide Markdown ([GRACE.md](../GRACE.md), [DESIGN.md](../DESIGN.md), [STDLIB.md](../STDLIB.md), `docs/*.md`), catching missing or broken embedded docs. Balanced headings, code fences and valid relative links are maintained by contributors; no automated Markdown link checker is wired into CI. |
| `grace audit <file> --strict-ffi --strict-prod` | Capability/FFI guardrails, production manifest fields, per-hop `Grant.via` lock attestation against `grace.lock`, and `Grant.via` import-graph consistency (rejecting both uncovered transitive imports and unused grants). |
| `grace pkg verify` | On-disk `.grace` source digests of installed dependencies against `grace.lock`, plus `Grant.via` import-graph coverage (`--grant-graph` also rejects declared-but-unused grants). |
| `sh tools/verify_cross.sh` / `sh tools/verify_target_run.sh` | Emitted executable formats for all targets / execution on available targets. |
| `python3 tools/release_attest.py verify --dist <dir> --require-signature --verify-cmd "gpg --verify {sig} {file}"` | Release archive `SHA256SUMS.txt`, SPDX 2.3 SBOM and `PROVENANCE.json` consistency plus the explicit detached signature when one was produced; omit `--require-signature` / `--verify-cmd` for unsigned releases ([RELEASING.md](../RELEASING.md), [SECURITY.md](../SECURITY.md)). |
| [CHANGELOG.md](../CHANGELOG.md), [GRACE.md](../GRACE.md), [DESIGN.md](../DESIGN.md) | Human-readable contract: what changed, whether it was breaking or deprecated, and which implementation status applies. |

**Future direction.** Not implemented and therefore not part of the current gate: blocking `error[...]` enforcement on every cross-package `@internal` reference (today `@internal` emits `warning[internal_api]`), CI-gated baseline-to-head `grace api diff --strict` against an archived release snapshot, and automated Markdown link/heading validation. Compiler-enforced `@deprecated` (`warning[deprecated]` / `error[deprecated_attr]`) and `@stable` / `@experimental` / `@internal` (`warning[experimental_api]` / `warning[internal_api]` / `error[api_tier_attr]`) diagnostics are implemented and visible in `grace check`, `grace build`, `grace test`, and `grace lint`; `grace api surface` and `grace api diff --strict` provide the machine-readable surface contract.

## 6. Governance

To propose a breaking change, report a compatibility regression, or report a security issue, follow [CONTRIBUTING.md](../CONTRIBUTING.md) and [SECURITY.md](../SECURITY.md). Release checklists and attestation live in [RELEASING.md](../RELEASING.md); start with the [documentation index](./index.md) for the rest of the guides.
