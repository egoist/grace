# Guide: Grace for AI Coding Agents

This guide is for coding agents and the people who configure them. It covers which Grace context to load, the rules that most often decide whether generated code passes `grace check` on the first try, and the verification loop that keeps repair rounds short. Full explanations live in the linked guides; this page only states the working rules.

The compiler is pre-1.0. This page tracks 0.5.7: check `grace --version`. Known post-v0.5 syntax is rejected with explicit diagnostics (`error[post_v05_const_generics]`, `error[post_v05_associated_types]`, `error[post_v05_scalar_type]`) rather than accepted and ignored.

## 1. Load only the context the task needs

Do not write Grace from memory of Rust, Zig or Go. Load the matching guide and the signatures of the modules being called.

| Task | Read | Covers |
| --- | --- | --- |
| Any Grace code | [Language tour](./tour.md) | Bindings, control flow, structs, traits, enums, errors, references, effects, modules |
| Owned values, borrows, cleanup | [Ownership and borrowing](./ownership.md) | `let`/`var`, moves, `.clone()`, `ref T of(...)`, split borrows, `must`, `Arena` |
| Errors, capabilities, concurrency | [Effects and concurrency](./effects.md) | `with` effect rows, `throws`/`?`/`catch`, `task.deterministic`, `caps`, `fs.scoped_dir` |
| Bounds, preconditions, arithmetic | [Static verification](./verification.md) | DBM proofs, `requires`/`ensures`, `check`, refined types, `--checked-arith` |
| Comptime, tagged literals | [Comptime](./comptime.md) | `comptime fn`, `include_str`, `re"..."`, `sql"..."` |
| Traits, FFI, Wasm, tail calls | [Systems programming](./systems.md) | `become`, `impl Trait for T`, `extern`, `--target wasm32` |
| CLI tools, JSON/TOML/YAML, HTTP, web UI, databases | [CLI](./guide-cli.md), [Data](./guide-data.md), [HTTP](./guide-http.md), [Web UI](./guide-web-ui.md), [Databases](./guide-databases.md) | Task-specific patterns and runnable examples |
| Tests, `grace doc`, LSP | [Testing and tools](./guide-testing.md) | `grace test`, `grace doc`, `lint`, `audit`, `fmt`, `lsp` |
| Packages and manifests | [Packages](./guide-packages.md) | `package.grace`, dependencies, `caps`/`ffi` |
| Porting habits | [Migrating from Rust and Zig](./from-rust-zig.md) | Side-by-side construct mapping |

For a standard library module, read `docs/std/<module>.md` (or `std/<module>.grace`) instead of guessing method names. Those files are generated from source by `grace doc std --format md -o docs/std` (bare `grace doc std` defaults to HTML in `docs/`); `STDLIB.md` maps tasks to modules. When a tool needs machine-readable signatures, `grace doc <path> --format json -o <dir>` writes `docs.json` with `module`, `kind`, `name`, `sig`, `doc`, `effects` and `line` per item.

Only `Vec`, `Bytes`, `StrVec`, `StringBuilder`, `Arena`, `println`/`print`/`eprintln`/`eprint`, `Clock`, `task` and `sim` are ambient. `Option`, `Result` (including `try expr`) and `Ordering` require importing from `std.prelude` (for example `use std.prelude.{Option, Result, Ordering}` or `use std.prelude.*`), as must every other stdlib module and type (for example `use std.collections.{HashMap}` or `use std.fs`).

## 2. Rules that decide most first-pass failures

| Rule | Grace behavior | Typical diagnostic |
| --- | --- | --- |
| Mutability is explicit | `let` is immutable; use `var` for reassignment and in-place mutation | `error[cannot_mutate_immutable]` |
| Owned values move | Storing an owned value (struct field, tuple, array literal, `push`) or passing it to a `take` parameter moves it; call `.clone()` to keep both copies | `error[use_after_move]`, `error[missing_clone]` |
| Functions are pure by default | Calling an effectful item requires `with fs.Read`, `with fs.Write`, `net.*`, `Clock` and so on; callers declare or handle the same effect | `error[unhandled_effect]` |
| Errors are typed values | `throws E` on the signature, `throw e`, `expr?` to propagate, `expr catch e => fallback` to handle | unhandled error leaving `fn main() throws E` is `grace trap [uncaught_error]`, exit code 101 (`[uncaught_throw]` only when an unhandled throw escapes a non-`throws` function) |
| `must` results cannot be dropped | Ignoring a `must fn` result or discarding a `must struct`/`must enum` is a compile error; bind resources with `use name = value` | `error[unused_must]`, `error[unconsumed_must]` |
| Contracts are code | `requires`/`ensures` are checked and fed to the DBM prover; `check cond else return/throw` narrows proofs | runtime `precondition_failed` trap |
| Visibility is closed by default | Items need `pub`; struct fields need `pub` or `pub(read)`; construction across modules needs `pub` fields | `error[private_field]`, `error[undefined_name]` |
| Generics use brackets | `fn id[T](take x: T) -> T`, `struct Box[T]`, `impl[T] Show for T`; there are no lifetime parameters | `error[type_mismatch]`, `error[undefined_name]` |
| Strings interpolate directly | `"$name ${expr}"`; escape a literal `$` as `$$`; `+` concatenates; `StringBuilder` builds incrementally | `error[type_mismatch]` |
| Return types are explicit | Named functions declare `-> Type`; omitting it means unit `()` and discards the trailing expression | `warning[unused_value]` |
| Exit status comes from `main` | `fn main()` exits `0`; `fn main() -> i64` returns the status | — |
| No null | Import `Option` from `std.prelude` (`use std.prelude.{Option}`) and use `Option[T]` (`.Some(x)` / `.None`) with `??`, `match`, or `let .Some(x) = expr else { ... }` | `error[undefined_name]`, `error[type_mismatch]` |
| Switch on values with `match` | `match` supports integers, strings, ranges (`300..=399`), OR patterns and enum variants; end value matches with `_ => ...` | — |

Storing an owned value in a field, tuple, array literal or `push` moves it; using the name after the move is `error[use_after_move]`, and cloning a struct with an owning field requires `@derive(Clone)` (otherwise `error[missing_clone]`). If both the container and the original are needed, derive `Clone` and clone explicitly:

```grace
@derive(Clone)
struct Batch {
    pub items: Vec[i64],
}

fn main() {
    var batches: Vec[Batch] = []
    let a = Batch { items: [1, 2] }
    batches.push(a.clone())
    assert batches.len() == 1 && a.items.len() == 2
}
```

## 3. The edit → check → test loop

Run the smallest command that answers the current question. Diagnostics go to stderr; the `ok:` summary goes to stdout.

| Step | Command | What it tells you |
| --- | --- | --- |
| Format | `grace fmt file.grace` (`--check` in CI) | Canonical 4-space layout |
| Type, borrow, effect, DBM check | `grace check file.grace` | `ok: file.grace checked in ...ms (N checked \| DBM proved: ...)` or `error[kind]` with span and `= help:` |
| Tests | `grace test file.grace` | Runs every `test "..."` block natively; stops at the first failure with `grace trap [assertion_failed]` and exit code 101 |
| One test | `grace test file.grace -k SUBSTR` | Filters test blocks by substring |
| Deterministic replay | `grace test file.grace --seed N` / `--replay N` | Seeds and reproduces `with task.deterministic` scheduling; a failing seeded run prints the replay command |
| Lints | `grace lint file.grace` | Style and semantic lints, `--fix` where available |
| Capabilities and FFI | `grace audit file.grace --strict-ffi` (add `--strict-prod` for production manifests) | Inventories effects, extern blocks and manifest policy violations |
| Run with overflow traps | `grace run file.grace --checked-arith` | Traps signed overflow instead of wrapping |
| Optimized build | `grace build file.grace --release -o out` | Native executable; bounds and other safety traps remain active |
| Proof audit | `grace build file.grace --verify-proofs` | Keeps every check the prover removed and reports a wrong proof |
| API surface | `grace api surface <path> [--out <file>] [--private]` | Canonical sorted JSONL of public items (`module`, `kind`, `name`, `signature`, `tier`, `deprecated`) to avoid guessing signatures |
| API compatibility | `grace api diff <old> <new> [--strict]` | Added/removed/changed public items; `--strict` fails closed on Stable breakage |
| Debug/sanitize facts | `grace debug capabilities [--out <file>]` | Canonical JSON matrix of implemented debug/sanitize support and manifest posture; never assume DWARF or sanitizers exist |
| Cross-package LSP | `grace lsp --semantic` | Opt-in AST/import-graph index for canonical `module.name` definition, references, rename and tier-aware workspace symbols |

A diagnostic has the form `error[kind]: message`, a `--> file:line:col` location, a source excerpt with carets, and usually one `= help:` line. When an unresolved name is close to one in scope (a local, top-level declaration, `use` alias, glob-imported item, field, enum variant, `impl` method or builtin), the `= help:` line names it directly: `= help: did you mean \`read_text\`?`. Fix the first error and re-run; later errors are often consequences of the first one.

Tests are ordinary functions with `assert`:

```grace
use std.str

fn parse_port(raw: str) -> i64 throws i64 {
    let n = raw.parse_i64_or(-1)
    check n > 0 && n <= 65535 else throw 400
    n
}

fn port_label(raw: str) -> str throws i64 {
    let port = parse_port(raw)?
    "port:" + str.from_i64(port)
}

test "labels a valid port" {
    let label = port_label("8080") catch _ => "invalid"
    assert label == "port:8080"
}

test "rejects an out-of-range port" {
    let code = port_label("70000") catch e => e
    assert code == 400
}
```

## 4. Runtime safety facts

- Bounds, division by zero and failed `requires` contracts trap in every build, including `--release`, as `grace trap [index_oob]` (or `[div_by_zero]`, `[precondition_failed]`) with the source location. The DBM prover removes checks it can prove; unknown cases keep their runtime check.
- Signed integer arithmetic wraps by default. Pass `--checked-arith` (or set `arith: .Trap` in `package.grace`, which also makes `grace test` trap) while developing and in tests.
- Concurrency is deterministic when wrapped in `with task.deterministic(seed: N) { ... }`: fibers and `Clock` run on a virtual-time scheduler, so the same seed reproduces the same interleaving.
- Calling a suspending operation (`task.sleep`, `task.race`, `ctl fn` effects) inside a lock guard is rejected at compile time with `error[cannot_suspend_under_lock]`.
- An unhandled `throws` error that leaves `fn main() throws E` ends the program with exit code 101 and `grace trap [uncaught_error]` (`[uncaught_throw]` only fires when an unhandled throw escapes a non-`throws` function); pending `defer` blocks still run.

## 5. Shortcuts to avoid

- Do not add `extern` FFI, `@export` or `@link` unless the task requires it. `grace audit --strict-ffi` rejects unannotated `extern` blocks, and `--strict-prod` requires manifest `caps`, `ffi`, `arith: .Trap`, `hash: .Secure`, `revocation: .OCSPStapling | .OCSPStaplingCRL` (when transitively importing `std.tls` or `std.http`), per-hop `Grant.via` lock attestation (`error[grant_lock_attestation]`), and `Grant.via` import-graph validation (`error[grant_graph_mismatch]`).
- Do not rely on wrapping arithmetic for security-relevant bounds; use `--checked-arith` or the manifest policy and explicit checks.
- Do not try post-v0.5 constructs (`i128`, const generics, associated types); the compiler rejects them instead of approximating them.
- Do not silence a diagnostic by weakening a contract (`requires`), widening an effect row or deleting a `must` consumption unless the design change is intended.
- Do not guess stdlib method names. Check `docs/std/<module>.md`, `grace api surface std`, or the module source first; `grep` in `std/` is faster than a repair round. Untagged public items are Stable, `@experimental` / `@internal` emit non-blocking use-site warnings, and `debug:` / `sanitize:` manifest values beyond `.None` fail closed because DWARF and sanitizers are not implemented.

## 6. Repair protocol for one or two passes

1. Write the smallest complete unit: types with visibility, signatures with `throws`/`with`/`requires`, and at least one `test "..."` block covering the success path and one error or edge path.
2. Run `grace check` and fix the first diagnostic. Re-run before reading further errors.
3. Run `grace test`, then `grace lint` and `grace audit --strict-ffi`. Treat new warnings as failures to investigate, not noise.
4. **Circuit breaker:** if the same diagnostic survives two fixes, stop editing. Produce a minimal repro (under 15 lines), name the invariant being violated, and list what was tried. Do not stack casts, clones or `let _ =` on top of a symptom.
5. Before handing work back, report the exact commands run and their result lines (`ok: ...`, test names, audit summary), and list any check you could not run.

For performance work, verify correctness first, record a baseline (`grace bench`), then measure the change against it. Do not trade safety checks for speed before the tests pass.
