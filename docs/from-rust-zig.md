# Migrating from Rust and Zig

This guide maps Rust and Zig habits onto Grace: syntax, ownership, errors, effects, tooling and the places where a construct that looks familiar behaves differently. It targets Grace 0.5.7. Every `grace` block below is a complete file that passes `grace check` (test blocks pass `grace test`).

## Command map

| Task | Rust | Zig | Grace |
| --- | --- | --- | --- |
| Format | `cargo fmt` | `zig fmt` | `grace fmt file.grace` |
| Type-check without building | `cargo check` | `zig build` | `grace check file.grace` |
| Run | `cargo run` | `zig build run` | `grace run file.grace` |
| Test | `cargo test` | `zig test file.zig` | `grace test file.grace` |
| Filter tests | `cargo test name` | — | `grace test file.grace -k name` |
| Release build | `cargo build --release` | `zig build -Doptimize=ReleaseFast` | `grace build file.grace --release -o app` |
| Dependencies | `Cargo.toml` + `Cargo.lock` | `build.zig.zon` | `package.grace` + `grace.lock` |
| Add a dependency | `cargo add` | edit `build.zig.zon` | `grace add <spec>` |
| Lint / capability audit | `cargo clippy` | — | `grace lint`, `grace audit --strict-ffi` |
| API docs | `cargo doc` | — | `grace doc` |

## Imports and modules

Each `.grace` file is a module. Items are private unless marked `pub`. Import forms mirror Rust's `use`:

| Rust | Zig | Grace |
| --- | --- | --- |
| `use std::collections::HashMap;` | `const std = @import("std");` | `use std.collections.{HashMap}` |
| `use std::fs;` | `std.fs` | `use std.fs` or `use std.fs as fs` |
| `crate::foo::bar()` | `@import("foo.zig").bar()` | `use foo` (for `src/foo.grace`) / `use sub.foo` (for `src/sub/foo.grace`), then `foo.bar()` |

Only `Vec`, `Bytes`, `StrVec`, `StringBuilder`, `Arena`, `println`/`print`/`eprintln`/`eprint`, `Clock`, `task` and `sim` are ambient. `Option`, `Result` (including `try expr`) and `Ordering` require importing from `std.prelude` (for example `use std.prelude.{Option, Result, Ordering}` or `use std.prelude.*`), as does every other module and type.

## Bindings, generics and types

| Concept | Rust | Zig | Grace |
| --- | --- | --- | --- |
| Immutable binding | `let x = 1;` | `const x: i64 = 1;` | `let x = 1` |
| Mutable binding | `let mut x = 1;` | `var x: i64 = 1;` | `var x: i64 = 1` |
| Generic function | `fn id<T>(x: T) -> T` | `fn id(comptime T: type, x: T) T` | `fn id[T](take x: T) -> T` |
| Trait / interface | `trait`, `impl Trait for T` | `anytype` / comptime | `trait`, `impl Trait for T` |
| Derive | `#[derive(Clone)]` | — | `@derive(Clone)` |
| Growable array | `Vec<T>` | `std.ArrayList(T)` | `Vec[T]` |
| Map | `HashMap<K, V>` | `std.AutoHashMap(K, V)` | `Map[K, V]` or `HashMap` |
| Optional value | `Option<T>` | `?T` | `Option[T]` (from `std.prelude`) |
| Fallible result | `Result<T, E>` | `E!T` | `throws E` on the function |
| String | `String` / `&str` | `[]const u8` | `str` |
| Formatting | `format!("{x}")` | `std.fmt.allocPrint` | `"$x"` / `"${expr}"` |
| Exit status | `fn main() -> ExitCode` | `pub fn main() !void` | `fn main() -> i64` |

```grace
fn id[T](take x: T) -> T { x }

@derive(Clone)
struct Point {
    pub x: i64,
    pub y: i64,
}

fn main() {
    let xs: Vec[i64] = [1, 2, 3]
    let p = Point { x: 1, y: 2 }
    let q = p.clone()
    assert q.x == 1
    assert id("grace") == "grace"
    assert xs.len() == 3
}
```

- Grace has no lifetime parameters. Returning a reference uses a provenance set: `fn pick(a: ref i64, b: ref i64, first: bool) -> ref i64 of(a, b)`.
- Struct fields are module-private by default: mark them `pub` to construct or read them from other modules, or `pub(read)` to allow reads only.
- `copy struct` opts into bitwise copy; ordinary structs and enums use scoped destructors.

## Ownership, references and memory

| Rust | Zig | Grace |
| --- | --- | --- |
| `&T` parameter | pointer / `*const T` | `x: T` (read borrow by default) |
| `&mut T` parameter | `*T` | `mut x: T` |
| Move into a function | manual | `take x: T` |
| `Box<T>`, `String` | allocator + `defer allocator.free` | owned `str` and structs, dropped at scope exit |
| `Rc<RefCell<T>>` / `Arc<Mutex<T>>` | manual | `Shared[T]`, `Mutex[T]` from `std.sync` |
| Lifetimes `<'a>` | — | `ref T of(a, b)` provenance sets |
| `unsafe` raw pointers | `@ptrCast`, `@intFromPtr` | `extern` FFI boundaries only; ordinary code uses references |
| Arena / bump allocator | `std.heap.ArenaAllocator` | `with Arena.new() { ... }` |

- Storing an owned value (`push`, a struct field, an array literal, assignment to an existing place) moves it. Using the old name afterwards is `error[use_after_move]`; call `.clone()` when both places need the value.
- Passing to a parameter is a read borrow unless the parameter is `take`. Mutable parameters (`mut x: T`) are exclusive borrows.
- Returning a reference to a local is `error[dangling_ref_escape]`. Methods can borrow fields independently with `mut self.{a, b}`.
- No manual allocation is required for normal code. Containers own and free their storage deterministically when they leave scope.

```grace
struct Session {
    pub hits: i64,
}

impl Session {
    fn bump(mut self, delta: i64) {
        self.hits += delta
    }
}

fn main() {
    var s = Session { hits: 0 }
    s.bump(2)
    assert s.hits == 2
}
```

## Errors and control flow

| Rust | Zig | Grace |
| --- | --- | --- |
| `Result<T, E>` return type | `E!T` | `-> T throws E` |
| `?` | `try` | `?` |
| `match` on error | `catch \|e\| switch (e)` | `catch e => fallback`, or exhaustive `catch { .A => ..., .B => ... }` |
| `panic!` / `unreachable` | `unreachable` | `assert cond, "message"`; `check cond else return/throw` for recoverable paths |
| `defer` (drop guard) | `defer` | `defer { ... }` |
| Error-path cleanup | `errdefer` | `errdefer { ... }` |
| `fn main() -> Result<...>` with `?` | `pub fn main() !void` / `try` | `fn main() throws E` (exits 101 with `uncaught_error`), or handle with `catch` |

- `throws E` accepts any error type: an `enum`, a struct, `str` or `i64`. `throws A | B` forms a union and `?` widens into it automatically.
- `try expr` converts a throwing call into `Result[T, E]` when you want to inspect or store the error (requires importing `Result` from `std.prelude`, e.g. `use std.prelude.{Result}` or `use std.prelude.*`).
- `??` coalesces `Option[T]` and `throws` expressions to a fallback value.
- `check cond else throw e` both validates and tells the DBM prover that `cond` holds afterwards.

```grace
struct IoErr {
    pub code: i64,
}

fn read_code(fail: bool) -> i64 throws IoErr {
    if fail { throw IoErr { code: 404 } }
    200
}

fn double_code(fail: bool) -> i64 throws IoErr {
    let code = read_code(fail)?
    code * 2
}

fn main() {
    let ok = double_code(false) catch _ => 0
    let err = double_code(true) catch e => e.code
    assert ok == 400 && err == 404
}
```

## Effects instead of ambient I/O

Rust marks I/O through types and `Result`; Zig passes allocators and I/O objects explicitly. Grace makes every function pure by default and lists host capabilities in a `with` row:

| Rust | Zig | Grace |
| --- | --- | --- |
| `fn f() -> io::Result<String>` taking `&Path` | `fn f(alloc, path) ![]u8` | `fn f(path: str) -> str with fs.Read` |
| Any function calling `std::fs::read_to_string` | Any function calling file APIs | Must add `with fs.Read` (or handle it with a `with` block) |
| `#[cfg]` / feature flags for test seams | dependency injection | `with MemFs.new()`, `with fs.scoped_dir(root)`, custom `effect` handlers |

Calling an effectful function from a pure function fails with `error[unhandled_effect]`. A manifest can additionally restrict ambient host capabilities via `caps` / `test_caps` in `package.grace`, which are checked at **compile time** (`error[undeclared_capability]`) and audited by `grace audit --strict-prod`, while attenuated handlers (`fs.scoped_dir`, `env.allow_keys`, `net.allow_hosts`, `proc.allow_bins`) enforce runtime boundaries (`capability_denied`).

```grace
use std.fs

fn config_len(path: str) -> i64 with fs.Read {
    fs.read_text(path).len()
}
```

## Strings and collections

```grace
use std.str
use std.collections.{Map}

fn main() {
    let name = "Grace"
    let msg = "hello $name: ${1 + 2}"
    assert msg == "hello Grace: 3"

    var parts = StrVec.new()
    parts.push("a")
    parts.push("b")
    assert parts.join(",") == "a,b"

    assert "42".parse_i64_or(0) == 42

    var counts = Map[str, i64].new()
    counts.insert("a", 1)
    assert counts.get_or("a", 0) == 1
    assert counts.get("missing").is_none()
}
```

- `str` is one UTF-8 string type: owned heap text or a literal, with interpolation, `+`, `==`, ranges and methods. Use `StringBuilder` for incremental construction and `StrVec` for lists of strings.
- `Option[T]` and `Result[T, E]` (imported from `std.prelude`) provide `is_some()`, `is_none()`, `is_ok()`, `is_err()`, `unwrap()` and `unwrap_or()`. Prefer `match`, `??`, or a refutable `let .Some(x) = expr else { ... }` / `let .Ok(x) = expr else { ... }` over `unwrap()` in library code.
- `Vec[T]` is the indexed sequence; `Map[K, V]` and `Set[T]` are generic; `Dict`/`StrMap`/`HashMap` are monomorphic specializations. All have `.clone()`.

## Concurrency

| Rust | Zig | Grace |
| --- | --- | --- |
| `std::thread::spawn` | `std.Thread.spawn` | `thread.spawn` with `move \|\| { ... }` |
| `tokio::spawn` / `select!` | event loop | `task.race`, `task.all`, `task.timeout` under `with task.deterministic(seed) { ... }` |
| `Mutex<T>` | `std.Thread.Mutex` | `std.sync.{Mutex, RwLock, Channel, ...}` |
| Flaky timing tests | sleep + retries | virtual `Clock` and deterministic scheduler; reproduce with `grace test file.grace --replay N` |

- Suspending operations (`task.sleep`, `task.race`, `ctl fn` effects) are rejected inside lock guards with `error[cannot_suspend_under_lock]`.
- Capturing owned values in a detached thread or `task.multi_thread()` requires `move ||`; unsynchronized shared mutation is rejected with `error[static_mut_data_race]` or `error[captured_mut_data_race]`.

```grace
fn fastest() -> i64 with task.Async + Clock {
    task.race(
        || { task.sleep(40.ms); 1 },
        || { task.sleep(10.ms); 2 },
    )
}

fn main() {
    with task.deterministic(seed: 42) {
        assert fastest() == 2
        assert Clock.now() == 10.ms
    }
}
```

## Comptime and tests

| Rust | Zig | Grace |
| --- | --- | --- |
| `const fn` / declarative macros | `comptime` | `comptime fn`, `comptime { ... }` |
| `#[derive(...)]` | — | `@derive(Clone, Eq, Debug, Json, ...)` |
| `include_str!` | `@embedFile` | `include_str("path")` / `include_bytes("path")` |
| `#[test] fn name()` | `test "name" { ... }` | `test "name" { ... }` |
| `assert_eq!(a, b)` | `try std.testing.expectEqual` | `assert cond` / `assert cond, "message"` |

```grace
test "parsing a port" {
    let port = "8080".parse_i64_or(0)
    assert port == 8080
}

test "rejects a bad port" {
    let port = "http".parse_i64_or(-1)
    assert port == -1
}
```

## Differences that bite

| Habit | What Grace does | Fix |
| --- | --- | --- |
| `let` then mutate | `error[cannot_mutate_immutable]` | declare with `var` |
| Using a value after storing it | `error[use_after_move]` | `.clone()` before the move, or restructure |
| Calling file/network/time APIs from any function | `error[unhandled_effect]` | add `with fs.Read` / `fs.Write` / `net.*` / `Clock` |
| Ignoring a result ("it's `#[must_use]` only in Rust") | `error[unused_must]` for `must fn`; `error[unconsumed_must]` for `must` types | consume it or bind with `use name = value` |
| Zig `try` | `try expr` yields `Result[T, E]` (with `use std.prelude.{Result}`); use `expr?` to propagate | `?` propagates, `try` converts |
| Overflow checks | signed overflow wraps by default | use `--checked-arith` or `arith: .Trap` in `package.grace` |
| `println!("{}", x)` | no format macros | `println("$x")` or `println(str.from_i64(x))` |
| Returning a borrowed parameter | `error[borrowed_value_escape]` | add `take x: T` to take ownership, or return `ref T of(x)` |
| Returning `&local` | `error[dangling_ref_escape]` | return the value, or annotate `-> ref T of(...)` from a parameter |
| `unreachable!()` for impossible states | no `unreachable` keyword | `assert false, "reason"`, or return a typed error |
| `Rc<RefCell<T>>` for shared state | no runtime borrow checks | pass `mut` references, return values, or use `std.sync` primitives |
| `#[cfg(test)]` modules | tests live in the same file | `test "..."` blocks run with `grace test`, skip with platform directives |
| `unsafe` blocks | no `unsafe` keyword | keep `extern` declarations explicit; `grace audit --strict-ffi` verifies them |

For the full rules see the [language tour](./tour.md), [ownership guide](./ownership.md), [effects guide](./effects.md) and [static verification guide](./verification.md). `grace check` reports the first violation with a diagnostic code and a span, so ported code usually needs a handful of focused fixes rather than a rewrite.
