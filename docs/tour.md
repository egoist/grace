# Language Tour

A complete tour of Grace in one page — from bindings, literals, and control flow to **`comptime`**, **true references & split borrows**, **zero-GC arenas**, **DBM static proofs**, **algebraic effects**, **tail calls**, **data formats**, and **modules**. Save a complete example as `app.grace` and run it with `grace run app.grace`.

## 1. Bindings, Constants, Types & Literals

Bindings are immutable by default (`let`). Use `var` when a variable will be reassigned or mutated in place (`error[cannot_mutate_immutable]`). Top-level compile-time constants use `const`, and module-level mutable globals use `static mut`.

| Primitive | Description |
|---|---|
| `i64`, `i32`, `i16`, `i8` | Signed integers (defaults to `i64`; supports `1_000_000`, `0xFF`, `0o755`, `0b1010`) |
| `u64`, `u32`, `u16`, `u8` | Unsigned integers |
| `f64`, `f32` | IEEE-754 floating-point numbers (`3.14`, `1.5e-3`) |
| `bool` | `true` / `false` |
| `str` | UTF-8 strings with `+`, `==`, `!=`, `<`, `>`, `$var` / `${expr}` interpolation, raw `r#"..."#`, block `"""..."""`, and rich methods |
| `char` | Unicode scalar value (`'a'`); plus byte strings `b"..."` and C strings `c"..."` |

Explicit numeric casts use `as`, literal `$` is escaped as `$$`, and `??` falls back when the left-hand string is empty (or an integer is `0`):

```grace
use std.str
use std.sys

const BASE_YEAR: i64 = 2026
static mut g_hits: i64 = 0

fn main() -> i64 {
    let answer: i64 = 42
    var count: i64 = 0
    count += 1
    g_hits += 1

    assert 0xFF == 255 && 0o755 == 493 && 0b1010 == 10

    let ratio: f64 = (answer as f64) / 4.0
    assert ratio > 10.4 && ratio < 10.6

    let lang = "Grace"
    let banner = "Welcome to $lang ${BASE_YEAR + count} (cost: $$0)"
    assert banner == "Welcome to Grace 2027 (cost: $0)"

    let raw = r#"no \escapes or $interp"#
    assert raw.contains("$$interp")
    let magic = b"GRAC"
    assert magic.len() == 4 && magic[0] == 71

    let port = sys.env("APP_PORT") ?? "8080"
    let tags = "fast,safe,native".split(",")
    assert tags.len() == 3 && tags.get(0) == "fast"
    assert port.len() > 0 && g_hits == 1
    0
}
```

## 2. Functions, Closures, Tuples & `become` Tail Calls

Named functions declare explicit parameter and return types. Omitting `-> Type` on a named `fn` defaults to the unit type `()` — Grace never infers a named function's return type from its body (closures still infer their return type when omitted). Returning a non-unit value via `return expr` or `fn f() = expr` without a matching `-> Type` is a compile error (`error[type_mismatch]`). Single-expression functions can use `= expr`, the final expression of a value-returning block is its return value, and block-bodied unit functions discard a trailing non-`must` expression statement (so optional semicolons work naturally). Discarding a pure value (like `fn calculate() { 6 * 7 }` or an unused `x + 1;`) emits `warning[unused_value]` suggesting `-> Type` or `let _ = ...` to discard it explicitly.

- `fn main()` returns `()` and always exits with status `0`; declare `fn main() -> i64` to return an explicit process exit code.
- `must fn` makes ignoring the return value a compile error (`error[unused_must]`).
- `become fn(...)` emits an explicit tail call in Grace’s intermediate representation (MIR). The native backend can reuse the stack frame for self-recursion and compatible calls. See [Tail Calls, Traits & FFI](./systems.html).
- Tuples `(T1, T2, ...)` destructure with `let (a, b) = ...` or index with `.0`, `.1`. Nested tuples chain: `t.0.1`.
- Closures (`|x| expr`, `move || expr`, or `{ x => expr }`) are first-class values (`fn(Args...) -> Ret`); use `move ||` to transfer owned RAII values into a closure or detached thread.

```grace
fn double(x: i64) -> i64 = x * 2

must fn checksum(x: i64) -> i64 {
    (x * 31) ^ 0x5A5A
}

fn tail_sum(n: i64, acc: i64) -> i64 {
    if n <= 0 { return acc }
    become tail_sum(n - 1, acc + n)
}

fn divmod(a: i64, b: i64) -> (i64, i64, bool) {
    if b == 0 { return (0, 0, false) }
    (a / b, a % b, true)
}

fn apply(f: fn(i64) -> i64, x: i64) -> i64 {
    f(x)
}

fn main() -> i64 {
    let c = checksum(double(21))
    assert c != 0
    assert tail_sum(1_000_000, 0) == 500000500000

    let (q, r, ok) = divmod(23, 5)
    assert ok && q == 4 && r == 3

    let scale: i64 = 3
    let bias: i64 = 10
    assert apply(|x: i64| x * scale + bias, 5) == 25
    0
}
```

### Array Literals

An array literal is built as the vector its destination expects, wherever that is: an annotation, a parameter, a field, an enum payload, a return type or `push`. Without one, the first element decides. Every element must have the same type, and a `Vec[i64]` is never silently used as a `Vec[f64]`:

```grace
struct Point { x: f64, y: f64 }

fn mean(xs: Vec[f64]) -> f64 { (xs[0] + xs[1]) / 2.0 }

fn corners() -> Vec[Point] { [Point { x: 0.0, y: 0.0 }, Point { x: 1.0, y: 2.0 }] }

fn main() {
    assert mean([1.0, 2.0]) == 1.5
    assert corners()[1].y == 2.0
    let rows: Vec[Vec[str]] = [["a", "b"], ["c"]]
    assert rows[0][1] == "b"
    // let bad: Vec[str] = [1]   // error[type_mismatch]
}
```

`let w = v` is another name for the same vector. `v.clone()` makes an independent copy, elements included:

```grace
fn main() {
    let v: Vec[Vec[i64]] = [[1, 2], [3]]
    var w = v.clone()
    w[0][0] = 9
    w.push([4])
    assert v[0][0] == 1 && v.len() == 2
    assert w[0][0] == 9 && w.len() == 3
}
```

An element type that owns memory needs a `clone` for that, which `@derive(Clone)` writes for you: see [Copying a Value](./ownership.html#copying-a-value-with-clone).

## 3. Control Flow, Loops & `match`

`if` is an expression. `for` iterates over half-open ranges (`0..n`), inclusive ranges (`0..=n`), or directly over `Vec`, `StrVec`, `Bytes`, `str`, and array literals. `for (a, b) in pairs` takes tuples apart. `match` supports integers, strings, ranges (`300..=399`), OR patterns (`200 | 201`), and `is` checks:

```grace
use std.str

fn classify(code: i64) -> str {
    match code {
        200 | 201 | 204 => "ok",
        300..=399 => "redirect",
        404 => "not_found",
        _ => "other",
    }
}

fn main() -> i64 {
    let tier = if 10 > 5 { "high" } else { "low" }
    assert tier == "high"
    assert classify(201) == "ok" && classify(302) == "redirect"

    var sum: i64 = 0
    for i in 0..5 { sum += i }
    assert sum == 10

    var joined: str = ""
    for word in ["zero", "gc", "native"] { joined += word + "-" }
    assert joined == "zero-gc-native-"

    let cmd = "build"
    assert cmd is "run" | "build"
    0
}
```

## 4. Structs, Traits, Enums & Typed Errors

Structs and enums encapsulate data with inherent `impl` blocks and `trait` implementations (`impl Trait for Type`). Fields are module-private by default, readable across modules with `pub(read)`, or fully exported with `pub` (`error[private_field]` on violations). Payload enums automatically run `__drop` destructors, two-variant pointer enums (`Option[T]`) use a zero-allocation direct pointer niche, `let pat = expr else { ... }` extracts fallible patterns cleanly, and `must struct` / `must enum` + checked `use ... [on_close { ... }]` enforce linear resource cleanup.

Errors use typed `throws E`, `?` propagation, `catch e => fallback`, `check cond else throw/return`, and LIFO `defer` / `errdefer` blocks. The native calling convention uses a thread-local error flag and passes the error payload in a return register.

```grace
use std.str

trait Labeled {
    fn label(self) -> str
}

struct User {
    pub name: str,
    pub score: i64,
}

impl User {
    pub fn new(name: str, score: i64) -> User {
        User { name: name, score: score }
    }
    pub fn add_points(mut self, delta: i64) {
        self.score += delta
    }
}

impl Labeled for User {
    pub fn label(self) -> str {
        self.name + ":" + str.from_i64(self.score)
    }
}

enum Op {
    Zero,
    Add(i64, i64),
    Neg(i64),
}

fn eval(op: Op) -> i64 {
    match op {
        .Zero => 0,
        .Add(a, b) => a + b,
        .Neg(x) => -x,
    }
}

fn safe_div(a: i64, b: i64, mut log: StrVec) -> i64 throws i64 {
    log.push("enter")
    defer { log.push("exit") }
    errdefer { log.push("err") }
    check b != 0 else throw 400
    a / b
}

fn main() -> i64 {
    var u = User.new("Grace", 10)
    u.add_points(32)
    assert u.label() == "Grace:42"
    assert eval(Op.Add(19, 23)) == 42

    var ok_log = StrVec.new()
    let q = safe_div(20, 4, mut ok_log) catch _ => -1
    assert q == 5 && ok_log.join(",") == "enter,exit"

    var err_log = StrVec.new()
    let code = safe_div(20, 0, mut err_log) catch e => e
    assert code == 400 && err_log.join(",") == "enter,err,exit"
    0
}
```

## 5. Comptime, `include_str` & Tagged Literals (`re"..."`, `sql"..."`)

Grace handles constant folding, asset embedding and literal validation during compilation. See [Comptime & Metaprogramming](./comptime.html).

- **`const`** folds supported arithmetic and bit expressions. The compiler checks **`comptime fn`** and **`comptime { ... }`** and lowers their expressions to MIR for optimization.
- **`include_str("path")`** and **`include_bytes("path")`** embed UTF-8 text (`str`) or raw binary file contents (`Bytes`) in the program. The check and executable caches track changes to those contents.
- **`re"..."`** statically rejects malformed regex syntax (`error[invalid_regex]`).
- **`sql"..."`** statically rejects interpolated variables inside single quotes (`error[sql_injection]`).
- **`--supercompile`** can run a closed program during a Linux x86-64 build and emit a small ELF that replays its output and exit status. Use it only with trusted inputs.

```grace
use std.regex.{Regex}

comptime fn square(x: i64) -> i64 { x * x }
const HEADER_BYTES: i64 = 64 + 56

fn main() -> i64 {
    let area = comptime square(6)
    let slots = comptime { 8 * 8 }
    assert area == 36 && slots == 64 && HEADER_BYTES == 120

    // Statically validated at compile time (`error[invalid_regex]` on bad syntax)
    let slug_pat = re"^[a-z0-9]+(-[a-z0-9]+)*$"
    assert Regex.compile(slug_pat).is_match("grace-02")

    // Statically rejects `'$var'` interpolation (`error[sql_injection]`)
    let q = sql"SELECT id FROM users WHERE role = $1"
    assert q.contains("SELECT")
    0
}
```

## 6. References, Split Borrows & Provenance

Grace gives you **true zero-copy references**, **modular split borrows**, and **NLL active-borrow UAF protection** without Rust's `<'a, 'b>` lifetime annotations — see [Ownership, Borrows & Arenas](./ownership.html):

| Syntax | Semantics |
|---|---|
| `let &r = place` / `var &r = mut place` | Local immutable or exclusive mutable reference aliasing `place` in place |
| `x: T` / `mut x: T` / `take x: T` | Read borrow (default), exclusive mutable borrow, or ownership move (`error[use_after_move]`) |
| `-> ref T of(a, b)` / `-> ref mut T of(a, b)` | Modular provenance set (returning a local fails with `error[dangling_ref_escape]`) |
| `mut self.{rx_bytes, frames}` | Modular split-borrow projection locking only named fields |

```grace
struct Session {
    pub x: i64,
    pub y: i64,
}

impl Session {
    pub fn bump_x(self.{mut x}, delta: i64) {
        self.x += delta
    }
}

fn swap(mut a: i64, mut b: i64) {
    let tmp = a
    a = b
    b = tmp
}

fn consume(take n: i64) -> i64 {
    n * 2
}

fn pick(a: ref i64, b: ref i64, first: bool) -> ref i64 of(a, b) {
    if first { a } else { b }
}

fn pick_mut(mut a: i64, mut b: i64, first: bool) -> ref mut i64 of(a, b) {
    if first { a } else { b }
}

fn main() -> i64 {
    // 1. Local immutable & mutable references
    var x: i64 = 10
    let &ro = x
    assert ro == 10
    var &rw = mut x
    rw += 5
    assert x == 15

    // 2. Mutable references into struct fields, Vec elements & split-borrow methods
    var s = Session { x: 1, y: 2 }
    s.bump_x(98)
    assert s.x == 99

    var v = Vec.new()
    v.push(10); v.push(20)
    var &elem = mut v[1]
    elem += 7
    assert v[1] == 27

    // 3. Pass-by-ref `mut` params & disjoint split-field borrows
    var a: i64 = 3
    var b: i64 = 9
    swap(mut a, mut b)
    swap(mut s.x, mut s.y)
    assert a == 9 && b == 3 && s.x == 2 && s.y == 99

    // 4. Returning references tracked by provenance `of(a, b)`
    let &chosen = pick(a, b, true)
    assert chosen == 9
    var &target = mut pick_mut(mut a, mut b, false)
    target = 77
    assert b == 77

    // 5. Explicit ownership move (`take`)
    let val = 21
    assert consume(take val) == 42
    0
}
```

## 7. Scoped Arenas, `requires` Contracts & DBM Static Proofs

Grace uses deterministic cleanup for owned containers. Within `with Arena.new() { ... }`, allocations use a bump pointer and the runtime releases the arena’s slabs together on scope exit.

Grace’s **relational (DBM) prover** checks index bounds, nonzero divisors and `requires` preconditions. MIR lowering uses these proofs to omit redundant runtime checks. See [Static Verification & DBM](./verification.html).

```grace
enum Tree {
    Leaf,
    Node(Tree, Tree),
}

fn make_tree(d: i64) -> Tree {
    if d <= 0 { return Tree.Leaf }
    Tree.Node(make_tree(d - 1), make_tree(d - 1))
}

fn count_tree(t: Tree) -> i64 {
    match t {
        .Leaf => 1,
        .Node(l, r) => 1 + count_tree(l) + count_tree(r),
    }
}

fn safe_at(v: Vec[i64], idx: i64) -> i64
    requires idx >= 0 && idx < v.len()
{
    v[idx] // Proved by `requires` -> bounds check elided!
}

fn sum_and_avg(v: Vec[i64]) -> i64 {
    let n = v.len()
    check n > 0 else return 0

    var total: i64 = 0
    for i in 0..n {
        total += v[i] // DBM proves 0 <= i < v.len() -> bounds check elided!
    }
    total / n         // DBM proves n > 0 -> div0 check elided!
}

fn main() -> i64 {
    with Arena.new() {
        assert count_tree(make_tree(10)) == 2047
    }
    var xs = Vec.with_capacity(4)
    xs.push(10); xs.push(20); xs.push(30); xs.push(40)
    assert safe_at(xs, 2) == 30
    assert sum_and_avg(xs) == 25
    0
}
```

## 8. Algebraic Effects & Deterministic Concurrency

Functions are **pure by default**. Any function touching disk (`fs.Read`, `fs.Write`), network (`net.Listen`, `net.Http`), or time (`Clock`) declares those capabilities in its `with` row — calling I/O from a pure function fails with `error[unhandled_effect]`. You can also declare custom `effect`s (`abort`, `sync`, `ctl`) and replay concurrent races inside `with task.deterministic(seed)` — see [Effects & Concurrency](./effects.html):

```grace
use std.fs

pub effect Log {
    sync fn info(msg: str)
}

fn read_manifest(path: str) -> str with fs.Read {
    fs.read_text(path)
}

fn fastest_replica() -> i64 with task.Async + Clock {
    task.race(
        || { task.sleep(25.ms); 1 },
        || { task.sleep(4.ms);  2 },
    )
}

fn main() -> i64 {
    with task.deterministic(seed: 42) {
        assert fastest_replica() == 2
        assert Clock.now() == 4.ms
    }
    let _ = read_manifest("package.grace")
    0
}
```

## 9. Modules, Imports & the Standard Library

Every `.grace` file is an isolated namespace whose items are private unless marked `pub`. Only the minimal [std.prelude](../std/prelude.html) (`Vec`, `Bytes`, `StrVec`, `StringBuilder`, `Arena`, `println`/`print`/`eprintln`/`eprint`, `Clock`, `task`, `sim`) is ambient; every other stdlib type (`Cli`, `Regex`, `HashMap`, `Dict`, `HttpServer`, `Request`, `Response`, `JsonDoc`, `JsonBuilder`, `TomlDoc`, `YamlDoc`, `Html`, `UiNode`, `Rng`, `AtomicI64`, `BitSet`, `Deque`, `BinaryHeap`, ...) **must be imported** from its `std.*` module.

All 5 import forms work uniformly across `std.*`, local project files, and third-party packages:

```grace
use std.cli                       // module alias: `cli.Cli.new(...)`, `cli.cyan(...)`
use std.cli.{Cli as ArgParser}    // aliased selective import (works in exprs & types!)
use std.collections as col        // custom module alias: `col.Dict.new()`
use std.collections.{HashMap}     // selective import: `HashMap.new()`
use std.toml.{TomlDoc}            // TOML v1.0.0 documents
use std.yaml.{YamlDoc}            // YAML 1.2 documents
use std.math.{gcd}

fn count_pos(p: ArgParser) -> i64 { p.pos_count() }

fn main() -> i64 {
    var d: col.Dict = col.Dict.new()
    d.set("mode", "strict")
    assert d.get("mode") == "strict"

    var m = HashMap.new()
    m.insert(1, 99)
    assert m.get_or(1, 0) == 99

    let cfg = TomlDoc.parse("port = 8080\n")
    assert cfg.is_valid() && cfg.get_i64("port") == 8080

    let y = YamlDoc.parse("env: prod\n")
    assert y.is_valid() && y.get_str("env") == "prod"

    var cmd = ArgParser.new("demo", "0.2.11", "Tour demo")
    var args = StrVec.new()
    args.push("run")
    assert cmd.parse_args(args) && count_pos(cmd) == 1
    assert gcd(18, 24) == 6
    0
}
```

Next up: explore Grace's compile-time model in [Comptime & Metaprogramming](./comptime.html), or jump straight into [Packages & Third-Party Dependencies](./guide-packages.html).
