# Algebraic Effects, Errors & Deterministic Concurrency

Grace unifies **capabilities** (filesystem, network, clock), **typed errors**, **scoped arenas**, and **deterministic concurrency** under one orthogonal primitive: **Typed Algebraic Effects**.

Functions are **pure by default** (`with {}`). No hidden global I/O, no ambient filesystem authority, and no surprise side effects in library helpers.

## 1. The Capability Firewall (`with ...`)

Any function that reads disk, writes disk, accesses the clock, or opens network sockets must declare those capabilities in its `with` row (joined with `+`). Calling an effectful operation from a pure function fails at compile time with `error[unhandled_effect]`:

```grace
use std.fs

// Explicit capability row: callers know this only reads files and never writes!
fn load_config(path: str) -> str with fs.Read {
    fs.read_text(path)
}

fn save_backup(src: str, dst: str) -> bool with fs.Read + fs.Write {
    let data = fs.read_text(src)
    fs.write_text(dst, data)
}

fn main() -> i64 {
    let _ = load_config("package.grace")
    0
}
```

Attempting to read a file from a pure function without declaring `with fs.Read` is rejected statically:

```grace
use std.fs

// Compile error: `error[unhandled_effect]: calling `fs.read_text` requires effect `fs.Read`, which is not in scope`
fn sneaky_pure() -> str {
    fs.read_text("/etc/hosts")
}
```

### Core Standard Effects (`std.effects`)

| Effect | Operations / Meaning |
|---|---|
| `fs.Read` (`FsRead`) | Read-only host filesystem access (`fs.read_text`, `fs.read_bytes`) |
| `fs.Write` (`FsWrite`) | Mutating host filesystem access (`fs.write_text`, `fs.write_bytes`) |
| `Clock` | Monotonic / virtual clock access (`Clock.now()`) |
| `net.Http` / `net.Listen` | Outbound HTTP requests & TCP socket binding |
| `task.Async` | Cooperative async suspension (`task.sleep`, `task.race`, `task.all`, `task.timeout`) |
| `Random`, `Env`, `Stdio`, `Log`, `Yield[T]`, `Fail[E]` | Defined in [std.effects](../std/effects.html) |

## 2. Custom Effects & the Three Resumption Disciplines

Every operation inside an `effect` declaration specifies one of three explicit resumption disciplines so the compiler always picks the lowest-cost lowering:

| Discipline | Semantics | Compilation Strategy |
|---|---|---|
| `abort fn` | Never resumes; unwinds to enclosing handler running `defer` / `errdefer` LIFO | Zero-cost dual-return `%GraceResult` ABI |
| `sync fn` | Tail-resumptive (always resumes once with a return value) | Direct call / evidence passing — zero stack switch |
| `ctl fn` | One-shot delimited continuation (`resume` consumed at most once; dropping cancels cleanly) | Native cooperative fibers / state machine |

```grace
pub effect Log {
    sync fn info(msg: str)
    sync fn warn(msg: str)
}

pub effect AbortCode {
    abort fn fail(code: i64) -> never
}

pub effect Yield[T] {
    ctl fn yield(value: T)
}

pub handler Log.Noop for Log {
    sync fn info(msg: str) {}
    sync fn warn(msg: str) {}
}

fn audited_step(x: i64) -> i64 with Log {
    x * 2
}

fn main() -> i64 {
    assert audited_step(21) == 42
    0
}
```

> **Why one-shot `ctl` continuations?** Because a one-shot continuation can never be resumed twice, moved values and `must` resources can never be duplicated or double-freed — making algebraic effects 100% sound with Grace's zero-GC ownership model. See [GRACE.md Section 8](../grammar.html) for full effect-polymorphic higher-order handlers and middleware `..` forwarding.

## 3. Unified Typed Error Handling (`throws`, `?`, `catch`, `defer`, `errdefer`)

Typed errors use `throws E` (sugar for `with Fail[E]`), compiling directly to stack-returned `%GraceResult` values with **zero heap allocation and zero exception tables**:

- `throw err` aborts the current function with an error value.
- `expr?` propagates errors upward to the enclosing `throws` function.
- An error that leaves `main` ends the program with exit code 101 and `uncaught_error`, naming the error's type. Pending `defer` blocks run first.
- `expr catch e => fallback` handles errors inline.
- `check cond else throw err` validates a condition, throws on failure, and injects `cond` into the DBM verifier.
- `defer { ... }` runs LIFO on **every** exit (normal return, early `return`, `break`, or `throw`).
- `errdefer { ... }` runs LIFO **only** when exiting via `throw`.

```grace
use std.str

fn parse_port(raw: str, mut trace: StrVec) -> i64 throws i64 {
    trace.push("open")
    defer { trace.push("close") }
    errdefer { trace.push("rollback") }

    let n = raw.parse_i64_or(-1)
    check n > 0 && n <= 65535 else throw 400
    n
}

fn double_port(raw: str, mut trace: StrVec) -> i64 throws i64 {
    let p = parse_port(raw, mut trace)?
    p * 2
}

fn main() -> i64 {
    var ok_trace = StrVec.new()
    let p = double_port("8080", mut ok_trace) catch _ => 0
    assert p == 16160 && ok_trace.join(",") == "open,close"

    var err_trace = StrVec.new()
    let err = double_port("nope", mut err_trace) catch e => e
    assert err == 400 && err_trace.join(",") == "open,rollback,close"
    0
}
```

## 4. Native Deterministic Virtual-Time Concurrency (`task.deterministic`)

Because `task.Async` and `Clock` are algebraic effects, wrapping concurrent code in `with task.deterministic(seed: N) { ... }` replaces real wall-clock waiting with a **native compiled discrete-event scheduler and virtual clock**:

- `task.race(a, b)`, `task.all(a, b)` (returning `(A, B)`), and `task.timeout(dur, block)` (returning `(ok, val)`) execute cooperative fibers natively at full `-O3` speed (no VM interpreter divergence!), supporting both virtual time under `with task.deterministic(seed)` and real wall-clock time outside it.
- Virtual time (`Clock.now()`) jumps directly to the winning branch's duration (`10.ms` finishes in microseconds of real CPU time!).
- Synchronization primitives in `std.sync` (`Mutex[T]`, `RwLock[T]`, `Condvar`, `Channel[T]`, `Semaphore`, `Barrier`, `Once`) route contended waits cooperatively through the fiber scheduler under `with task.deterministic(seed)`, advancing virtual time for timed waits and trapping cleanly on deadlock instead of blocking the OS thread.
- Closure-scoped lock critical sections (`Mutex.with_lock`, `RwLock.read`, `RwLock.write`) statically reject suspending `ctl` operations such as `task.sleep`, `task.race`, `task.all`, `task.timeout`, or user `ctl fn` effects (`error[cannot_suspend_under_lock]`).
- Re-running with the same seed reproduces the exact same race interleaving every time — ideal for flaky-free distributed systems testing.

```grace
fn race_replicas() -> i64 with task.Async + Clock {
    task.race(
        || { task.sleep(40.ms); 1 },
        || { task.sleep(10.ms); 2 },
    )
}

fn main() -> i64 {
    with task.deterministic(seed: 42) {
        let winner = race_replicas()
        assert winner == 2
        assert Clock.now() == 10.ms
    }
    0
}
```

See the runnable showcase in [examples/deterministic_sim.grace](https://github.com/egoist/grace/blob/master/examples/deterministic_sim.grace).

## 5. Manifest Capabilities (`caps`) & Attenuated Directory Sandboxing (`fs.scoped_dir`)

- **Manifest capability allowlists:** When `package.grace` declares `caps: [...]` (and optionally `test_caps: [...]`), `main()` and `test` blocks cannot exercise ambient host capabilities (`fs.Read`, `fs.Write`, `net.Listen`, `net.Http`, `Clock`, etc.) unless granted in the manifest or handled by an enclosing `with` block (`error[undeclared_capability]`). Pure in-memory `with MemFs.new()` and deterministic `with task.deterministic(seed)` satisfy `fs.*` and `Clock` locally even under `caps: []`.
- **Attenuated `fs.scoped_dir(root, read_only)`:** Confines all `std.fs` calls within a lexical scope to `root` without escalating caller capabilities (requiring `fs.Read` for read-only and `fs.Read + fs.Write` for writable scopes). Relative paths resolve inside `root`; `..` or absolute path escapes trap at runtime, and `read_only = true` rejects writes both statically (`unhandled_effect`) and at runtime:

```grace
use std.fs

fn read_plugin_config(dir: str) -> str with fs.Read {
    with fs.scoped_dir(dir, true) {
        fs.read_text("config.toml")
    }
}
```

Grace v0.5.0 also ships non-escalatable intersection allowlist handlers for environment variables (`with env.allow_keys(["PATH"])`), child processes (`with proc.allow_bins(["/bin/true"])`), and outbound sockets (`with net.allow_hosts(["127.0.0.1"])`)—any nested handler can only narrow permissions, and violations trap with `capability_denied`. The Linux runtime checks `proc.allow_bins` before path lookup in `exec_argv`, `exec_capture`, `exec_parallel`, `exec_replace`, `spawn_ex`, and `Command.output` / `Command.spawn`, and `exec_parallel` validates every command in the batch up front across Linux, macOS, and Windows before spawning any child. The network check runs before DNS lookup, address-literal parsing, UDP connect/send, named and literal TCP connect, and HTTP keep-alive reuse, and `net_cap_require` fails closed without an empty-string bypass. An empty host that becomes `127.0.0.1` is checked as `127.0.0.1`, while `localhost` is checked as `localhost`. Allowlists match host names, not `host:port`. Each thread keeps its frames in its TLS record (failing closed with `capability_denied` if TLS is uninitialized when pushing or adopting frames). `thread.spawn` copies the parent's active frames and releases that copy when the thread returns, even if the parent has already left the `with` block; cooperative fibers (`task.all`, `task.race`, `task.race_ok`, `task.timeout`, and `ctl`/`resume`) snapshot, swap, and drop their own stacks across yields and cancellations so neither sibling fibers nor the caller are poisoned; and `ThreadPool` captures a snapshot at job submission time, runs each job under it, restores the worker's stack on completion, and releases snapshots for any unexecuted jobs drained on shutdown. With no frames on the current thread the check is one load and does not walk an allowlist.

## 6. One-Shot Continuations (`ctl`/`resume`), Structural Multi-Errors & `std.task`

- **One-shot delimited continuations (`ctl fn` + linear `resume(val)` + `return x => expr`):** Generators, coroutines, and custom schedulers suspend via `ctl` operations and resume at most once (`double_resume` and `resume_outside_ctl` are compile errors; dropping a continuation runs inner `defer`s LIFO).
- **Effect polymorphism & topological `with`:** Generic functions quantify over effects (`fn map[T, U, effect e](...) with e`), and `with H1, H2 { ... }` topologically orders handler stacks.
- **Structural error unions (`throws E1 | E2`):** `throw` and `?` auto-widen into unions; `try expr` yields `Result[T, E]`; `catch { ... }` checks exhaustiveness across variants; `??` coalesces `Option[T]` and `throws` expressions.
- **Library-level structured concurrency (`std.task`):** `task.scope`, `s.spawn -> must Task[T]`, `task.race`, `task.race_ok`, `task.all`, `task.timeout`, `with task.deterministic(seed)`, and `with task.multi_thread()`.

## 7. Auditing Capabilities & FFI (`grace audit`)

Run `grace audit` on any file to inspect enclosing `workspace.grace`, `package.grace` capabilities and FFI policy, every custom `effect`, every function declaring `with` capabilities, and every `extern` FFI block (`sandbox: wasm` vs `trusted: native`) in one glance:

```bash
grace audit src/main.grace
```

`grace audit` also backs Grace's [`--supercompile`](./guide-build.html#effect-verified-supercompiler-supercompile) purity guarantee: only programs whose full AST and effect rows prove zero external host side effects can be supercompiled into a static zero-libc ELF.

> Explore the interactive Wasm32 capability firewall diagram on the [Grace homepage](../index.html#effects).

Next: learn about constant-stack tail calls, traits, C FFI, literals, and standalone Wasm32 in [Tail Calls (`become`), Traits, FFI & Wasm32](./systems.html).
