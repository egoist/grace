# Grace — Language Design Specification

> This design document includes proposed features. The [feature status matrix](docs/feature-status.md) separates implemented features from proposals, and the [build guide](docs/guide-build.md) describes the compiler, targets and cache behavior available today.

> **Tagline:** *Effortless speed. Modular safety. Unified effects.*
>
> **Thesis:** [Blood](https://github.com/anomalyco/blood) proved that a general-purpose, zero-GC, incremental, capability-tracked systems language with sub-second edits across millions of lines is achievable. **Grace** takes Blood's strongest breakthroughs and resolves its ten deepest architectural cracks from first principles—producing a language that is simultaneously **simpler**, **sounder**, **more expressive**, **more ergonomic**, and **faster to compile and execute**.

---

## 1. Diagnosis: What Blood Gets Right vs. Where Blood Cracks

An audit of the `anomalyco/blood` repository (`docs/features/ownership-spec.md`, `skills/blood/references/{language,traps,errors}.md`, `docs/style.md`, `docs/invariants.md`, `docs/blood-defaults.md`, `docs/guide/{effects,concurrency,packages,ffi}.md`, `.github/SECURITY.md`, `compiler/prove/README.md`, and `compiler/own/`) reveals a clear split between **brilliant foundations** and **structural tensions**.

### Blood's Breakthroughs (Keep & Elevate)
1. **Definition-level incremental query engine (`Stage<R>`, `CacheKey`)**: Content-addressed, dependency-tracked queries and reaching-test selection delivering ~0.2s incremental checks across 3.6M LoC.
2. **Zero-GC, Zero-RC value semantics**: 24-byte owned buffers, inline SSO strings, predictable latency, and compact WebAssembly binaries (~25–27% smaller than Rust).
3. **Explicit capabilities and package sandboxing**: `needs`/`provide` for testability; least-privilege external dependencies (`Dep.caps`, `Grant`).
4. **Deterministic property testing, shrinking, and model checking** (`Tape`, replay tokens, `verify`).
5. **Fast, deterministic BIR verification (`compiler/prove`)**: Discharging bounds/overflow checks without SMT solver timeouts.
6. **Declarative `@derive` metaprogramming & clean expression-oriented surface** (leading-dot enum inference `.Some(x)`, trailing brace closures, checked arithmetic by default).

### Blood's Ten Structural Cracks (What Grace Fixes From First Principles)

| # | Crack in Blood (Evidence from `anomalyco/blood`) | Root Cause | How Grace Solves It |
|---|---|---|---|
| **1** | **Whole-body interprocedural ownership inference breaks modularity & caching.** Editing a function body changes its inferred loan/mutation summary and breaks callers (`ownership-spec.md`). Rule 11: `-> str` locks the caller if the body returns a slice. `compiler/own/` needs ~4.9 MB of tests/code yet `SECURITY.md` still flags soundness gaps. | Trying to avoid `'a` lifetimes via hidden global inference instead of modular signature contracts. | **Lifetime-free modular provenance (`ref T of(a, b)`) + explicit split-borrow projections (`mut p.{score}`)**. Single-source elision handles ~95% of code; bodies never leak into caller contracts or cache keys. |
| **2** | **Second-class closures, no `dyn Trait`, no lazy iterators, no blanket impls.** Capturing closures cannot be stored or returned (Rule 15: `unsup:closure`); `dyn` fails `unsupported_type`; `Vec.iter()`/`Map.iter()` don't exist; `for x in m` is rejected; `xs.filter` clones eagerly. | No first-class representation of captured provenance or effect polymorphism. | **Unified callables (`Fn` / `own Fn` / `ref Fn of(...)`), `dyn Trait`, blanket impls, and zero-alloc lazy `Iter[T]` pipelines.** |
| **3** | **Five separate, fragmented effect mechanisms—and split VM vs. native semantics.** `needs` (static DI), `fails` (errors), `Arena` (magic zero-op service), `std.tasks` (hardwired concurrency), and missing generators/streams. Worse: `Tasks.Deterministic` + `SimClock` only truly work in `--engine vm`; natively, forks run inline and break `race` timing (`concurrency.md`). | Services are synchronous vtables, not resumable algebraic effects. | **One unified Typed Algebraic Effect system (`abort`, `sync`, `ctl`)** with evidence-passing compilation. Errors, capabilities, generators, and async/simulation share one core—running **deterministically at full native speed**. |
| **4** | **Silent-clone defaults & HashDoS-by-default.** `v.get(i)`, `v.slice`, `v.filter`, `Map.get`, `Map.keys`, `OrderedMap.get` all silently clone (`traps.md`, `std-silent-clone-ratchet.tsv`). `let tail = s[a..b]` silently allocates unless annotated `: view str`. `Map`/`Set` are unseeded and HashDoS-vulnerable (`blood-defaults.md`). | Mixing borrowing and owning conventions under short names; unseeded default hash. | **Zero-Silent-Clone Law**: `get` -> `Option[ref T]`, slicing always borrows (`ref [T]`), `pop` -> `Option[T]`, cloning is always explicit. **Keyed HashDoS-safe `Map`/`Set` by default** (seeded deterministically under `SimRuntime`). |
| **5** | **Linear type friction explodes APIs.** `Vec.new_linear`/`push_linear`/`pop_linear`, `Shared`/`Mutex`/`Channel` are all `linear` requiring manual `.release(move x)` calls, `<T>` implicitly forces `Discard` (forcing `?Discard` everywhere), and `provide` hardcodes compiler magic just to release `Shared<Mutex<T>>`. | Conflating *unique ownership* with *non-droppable protocol obligations*. | **Three clean tiers:** `copy`, affine owned (RAII `Drop`—`Shared`/`Mutex`/`Channel` auto-release!), and **`must` obligations** (only for fallible/semantic close like `File`, `Tx`, `Task`). Containers automatically inherit `must` iff `T` is `must`—**zero `_linear` API duplication**. |
| **6** | **No imports, global namespace collisions, and labyrinthine visibility.** Call sites repeat `std.sys.Stdio.write_out` and `std.r#test.TempDir`; `pub` names must be globally unique across all packages (`local_taken_ns_match`); file-local `priv fn Type.method` differs from namespace-wide free `priv fn`; `priv` fields have 4 distinct visibility rules (`style.md`). | Omitting lexical imports and organically evolving visibility. | **Folder = Module + explicit `use` imports + manifest-aliased packages** (zero global squatting). **Two visibility modes**: package-private (default) and `pub` (plus `pub(read)` fields). |
| **7** | **Mutability & numeric footguns + no tail calls.** `let` is mutable by default (`let mut` is rejected); `let r = rows[i]; r.n = 5` silently mutates a local copy (`ownership-spec.md` Rule 6!); `u64`-only indexing penalizes `wasm32`; `to_u8()` silently truncates while `f.to_u32()` silently saturates; no operator traits beyond `Eq`/`Ord`; no TCO (`traps.md`). | Asymmetric defaults and missing algebraic abstractions. | **`let` immutable / `var` mutable**; mutating a `ref` is a compile error; `usize` indexing; explicit `truncate`/`saturate`/`try_to`; full `ops` traits; **guaranteed tail calls (`become expr`)**. |
| **8** | **Runtime-only contracts & purity leaks.** `requires`/`ensures` are runtime checks banned on traits/services (`language.md`). `where` traps at runtime. `str.clear()` accidentally taints `Pure` tests into uncacheable `HostEffectful` (`traps.md`). | Narrow unsigned-interval prover; ad-hoc purity tagging on runtime intrinsics. | **Static Relational Verifier (Octagon/DBM domain, deterministic, zero-SMT)**: `requires`/`ensures` are statically proved at call sites and supported on traits/effects. **Structurally sealed purity** (no internal runtime leaks). |
| **9** | **Error-handling duality & `catch` friction.** Awkward split between `fails { E }` and `Result<T, E>`; `try f()` only handles one error type; multi-error `catch { e => ... }` can't format `e`; `catch` forbids `.Variant`. | Separate exception-row and sum-type error worlds. | **`throws E1 \| E2` is sugar for `with Fail[E1] + Fail[E2]`**. `try expr` produces `Result[T, E1 \| E2]` (closed structural union supporting `Show`, `.Variant` matching, and uniform `?`). |
| **10** | **Leaky sandboxing & store/comptime limits.** Workspace pkgs without `caps` get everything; `caps` ignores caller-passed access; `allow_ffi: true` gives unrestricted native memory access; `blood load .` store projection can strip comments; metaprogramming is `@derive`-only. | Coarse ambient capability checks and inflexible staging. | **True attenuated Object Capabilities** (`Fs.dir(...)`, `Net.allow_hosts(...)`), **Wasm/RLBox-sandboxed FFI by default** (`ffi(sandbox: wasm)` vs `ffi(trusted: native)`), **disk-as-source-of-truth transparent cache**, and **staged `comptime` + typed string macros** (`sql"..."`, `re"..."`). |

---

## 2. Design Principles

Grace follows five non-negotiable laws:

1. **Local Signatures Tell the Whole Truth.** You never have to read a function's body to know what it mutates, what its return value borrows from, what effects it performs, what failures it raises, or what preconditions it requires. Editing a body without changing its signature can **never** break a caller or invalidate a caller's type/ownership cache.
2. **One Orthogonal Concept per Dimension.** Effects unify errors, I/O, arenas-less state, generators, and concurrency. Provenance unifies slices, field borrows, arena allocations, and scoped closures.
3. **Zero Silent Cost, Zero Silent Danger.** No hidden GC, no hidden RC, no silent clones, no silent copy-on-mutate, no HashDoS default, no silent truncation, no ambient authority.
4. **Static Guarantees Without Algebraic Torture.** Memory safety without `'a` lifetime annotations; static bounds/contract verification without SMT solver hangs; linear resource safety without duplicating container APIs.
5. **Single Semantics Across Every Target.** Dev builds, release builds, WebAssembly, and deterministic simulation execute the **exact same language semantics**.

---

## 3. Core Architecture (The 8 Pillars of Grace)

### Pillar 1: Modular Scoped Provenance & Split-Borrow Ownership

Grace keeps Rust's and Blood's core safety invariant (**aliasing XOR mutability**, **unique ownership**, **no GC**) while eliminating both Rust's `'a` lifetime notation and Blood's non-modular interprocedural body inference.

#### 3.1 Bindings and Parameter Modes
- **Local bindings:** `let x = expr` is **immutable**; `var x = expr` is **mutable**.
- **Parameter passing modes** (explicit at both declaration and call site for `mut` and `take`, matching receiver conventions on dot-calls):
  - `x: T` — **shared read borrow** (default; caller retains ownership; callee cannot mutate or move).
  - `mut x: T` — **exclusive mutable borrow** (call site writes `f(mut x)`; dot-calls infer `mut` on `self` when the method declares `mut self`).
  - `take x: T` — **consuming move** (call site writes `f(take x)` unless `x` is a fresh temporary or `copy` type; transfers ownership).
- **No silent copy-on-mutate:** Indexing `let r = rows[i]` yields `ref Row`. Writing `r.n = 5` is a **compile error** (`cannot_mutate_ref`), fixing Blood's Rule 6 footgun. To mutate an element in place, write `rows[i].n = 5` or bind an exclusive reference `var &r = mut rows[i]; r.n = 5`.

#### 3.2 Lifetime-Free Modular Provenance (`ref T` and `of(...)`)
A borrowed type is written `ref T` (immutable borrow), `ref mut T` (exclusive borrow), or `[T]` / `mut [T]` (borrowed slice, shorthand for `ref Slice[T]` / `ref mut Slice[T]`).

Every function signature returning or storing a borrow establishes its **provenance set** solely from its parameters:
- **Automatic Elision (95% of functions):**
  - If there is one borrowing parameter (or `self`), a returned `ref U` automatically has provenance `of(that_param)` / `of(self)`.
  - If there are zero borrowing parameters, returning a `ref` is only legal if it has `'static` provenance (`of(static)`).
- **Explicit Provenance Sets (no invented `'a` names!):**
  ```grace
  fn pick(a: str, b: str, first: bool) -> ref str of(a, b) {
      if first { a } else { b }
  }
  ```
  The caller's borrow checker reads **only the signature**: the returned `ref str` keeps both `a` and `b` borrowed until the returned value's last use. Changing the body of `pick` to inspect lengths or swap branches **never** changes its provenance contract or invalidates callers!
- **Structs holding borrows** declare a single **provenance parameter** only when they store references—no `'a` ticks, just a named region slot bound automatically from fields:
  ```grace
  struct Token[origin src] {
      text: ref str of(src)
      span: Span
  }

  // At use sites, origin is inferred automatically:
  fn lex_first(input: str) -> Token[of(input)] { ... }
  ```
  Crucially, `origin` is purely a set of source bindings (a lattice of places), not a lifetime constraint graph with variance traps—making error messages concrete (*"`tok` borrows from `input`, which is mutated on line 14"*).

#### 3.3 Modular Split-Borrow Projections (`mut p.{field}`)
Blood Rule 5 allowed a view of `g.name` to survive `advance(mut g)` by inspecting `advance`'s body. That breaks SemVer and incremental compilation.

Grace achieves the same ergonomic win **modularly** via **place projections** in signatures:
```grace
struct Game {
    pub name: str
    pub score: u64
    pub level: u32
}

// Declares explicitly in the API that it only mutates `score` (and reads `level`)
fn advance(g.{mut score, level}: Game) {
    g.score += u64.from(g.level) * 10
}

// Or cleaner method form:
impl Game {
    pub fn advance(self.{mut score, level}) {
        self.score += u64.from(self.level) * 10
    }
}

fn update(mut g: Game) {
    let title: ref str = g.name   // borrows g.name
    g.advance()                   // mutates only g.score — disjoint!
    assert title == g.name        // valid, modular, cache-stable!
}
```
- Omitting `.{...}` (`mut self`) reserves the whole struct (default, preserves implementation freedom).
- Writing `mut self.{score}` is an explicit, checked, SemVer-visible promise that lets callers hold disjoint borrows across calls!

#### 3.4 Flow-Sensitive Polonius Loans & Temporary Holes
Grace retains Blood's best intra-procedural ergonomics:
- **Non-lexical last-use release:** A loan ends immediately after the holder's last use.
- **Branch-sensitive (Polonius) returns:**
  ```grace
  impl Names {
      pub fn first_or_add(mut self) -> ref str {
          if self.vals.get(0) is .Some(v) { return v }
          self.vals.push("none")
          self.vals[0]
      }
  }
  ```
- **Temporary `mut` holes:** Moving out of `mut p.field` is legal as long as every normal and error exit refills `p.field` before leaving scope (enforced on the CFG, including `throws` edges—eliminating `mem::replace` boilerplate when straight-line refill is obvious).

#### 3.5 First-Class Arenas as Regular Provenance Roots
Instead of Blood's special-cased `provide { std.mem.Arena }` magic, an `Arena` is an ordinary value whose allocations yield borrows tied to `of(arena)`:
```grace
fn build_index(mut arena: Arena, src: str) -> Index[of(arena, src)] {
    let words: [ref str of(src)] of(arena) =
        src.split_whitespace().collect_in(mut arena)
    Index { words }
}
```
Look at what this unlocks that Blood **cannot** express:
1. **Returning arena-allocated data into a caller's arena** (zero copies across parse/IR/layout boundaries!).
2. **Multiple simultaneous arenas** (e.g., `frame_arena` vs `level_arena` vs `scratch_arena`) with compile-time proof that a `frame_arena` pointer never leaks into `level_arena`!
3. **Zero special compiler passes for `Arena`**—it is 100% subsumed by the provenance lattice!

#### 3.6 First-Class Closures & `dyn Trait`
Every callable belongs to one clean family:
- `fn(A) -> B [with e]` — callable by shared borrow (multi-call).
- `mut fn(A) -> B [with e]` — callable by exclusive borrow (multi-call, may mutate captures).
- `once fn(A) -> B [with e]` — consuming single-call closure (may move captures).

And orthogonal **storage qualification**:
- **Scoped (default in parameter position):** `f: fn(T) -> U with e` — non-escaping, stack-allocated, monomorphized or thin `(env_ptr, fn_ptr)` pair; may freely capture local borrows and `mut` references with zero heap allocation.
- **Region-bound storable:** `ref fn(T) -> U of(x)` — may be stored in structs/locals that do not outlive `x` (or an `Arena`).
- **Owned storable (`own`):** `own fn(T) -> U with e` (equivalently `Box[dyn Fn(T) -> U with e]` when type-erased, or unboxed via generic `F: Fn(T) -> U with e`) — moves or explicitly clones captures; can be returned, stored in heap collections, sent across tasks (when `Send`), and placed in UI widgets or middleware!

Dynamic dispatch (`dyn Trait`) is first-class:
- `ref dyn Shape` (borrowed trait object, zero allocation, fat pointer `(data_ptr, vtable_ptr)`).
- `Box[dyn Shape]` or `ref dyn Shape of(arena)` (owned or arena-allocated heterogeneous collections!).
- Blanket implementations (`impl[T: Display] ToString for T`) are fully supported with standard coherence rules.

---

### Pillar 2: Unified Typed Algebraic Effects & Handlers

Where Blood splits side effects across five incompatible mechanisms (`needs`/`provide`, `fails`/`try`/`catch`, `Arena`, `std.tasks`, and unimplemented generators), Grace has **one unifying abstraction: `effect`**.

#### 2.1 Effect Declarations & Resumption Disciplines
Every effect operation declares its resumption discipline so the compiler knows the exact lowest-cost lowering:

```grace
// 1. Abort-only effect -> compiles identically to Result / tagged return value (ZERO continuation cost!)
pub effect Fail[E] {
    abort fn raise(err: E) -> never
}

// 2. Tail-resumptive (sync) effect -> compiles to direct static/evidence call (ZERO heap/stack switch!)
pub effect Clock {
    sync fn now() -> Instant
}

// 3. General one-shot delimited continuation (ctl) -> powers async I/O, generators, simulation!
pub effect Yield[T] {
    ctl fn yield(value: T)
}

pub effect Async {
    ctl fn suspend(wait: WaitToken)
    sync fn spawn_detached(...) // ...
}
```

| Discipline | Semantics | Compilation Strategy | Runtime Overhead |
|---|---|---|---|
| `abort` | Never resumes; unwinds to enclosing handler (running `defer`s LIFO) | Dual-return ABI (`(val, tag)`) or zero-cost stack unwind | **0 ns** on happy path |
| `sync` | Resumes immediately with a single return value (tail-resumptive) | Static monomorphization when handler is statically known; direct evidence-vector call when polymorphic | **0 ns** (inlined) or 1 indirect call |
| `ctl` | Captures one-shot delimited continuation `resume` | Stackless state-machine transform (default, Wasm-friendly, tiny frames) or segmented fiber stack (opt-in for deep C recursion) | ~10–30 ns suspend/resume, **zero OS thread block** |

> **Why one-shot (`ctl`) instead of multi-shot?** Multi-shot continuations (resuming the same frame twice) break unique ownership and `must` linearity because a moved value would be consumed twice! Restricting `ctl` to **linear one-shot continuations** (`resume` is itself a `must` value consumed at most once, or dropped to trigger structured cancellation + LIFO `defer` cleanup!) makes algebraic effects **100% sound with zero-GC linear ownership!**

#### 2.2 Ergonomic Surface & Sugar
Grace keeps the ergonomics of everyday code razor-clean:
- **Pure by default:** `fn add(a: i64, b: i64) -> i64` has effect row `with {}` (pure, deterministic, freely cacheable and comptime-executable).
- **Effect row:** `fn load(p: Path) -> Config with fs.Read + Clock throws IoError | ParseError`
  - `throws E1 | E2` is exact syntactic sugar for `with Fail[E1] + Fail[E2]`.
- **Automatic Effect Polymorphism:**
  ```grace
  pub fn map[T, U, effect e](xs: [T], f: fn(T) -> U with e) -> Vec[U] with e {
      var out = Vec.with_capacity(xs.len())
      for x in xs { out.push(f(x)) }
      out
  }
  ```
  Call `map(xs) { x => x * 2 }` -> pure!
  Call `map(xs) { x => parse(x)? }` -> `throws ParseError`!
  Call `map(xs) { x => fetch(x) }` -> `with Net + Async throws HttpError`!
- **Handlers (`handle` / `with`):**
  - Inline stateful handlers **can capture `mut` borrows** from their lexical scope (fixing Blood's `layer_captures_borrow`!).
  - Named reusable handlers (`handler Clock.Fixed(at: Instant) for Clock { ... }`) compose left-to-right in a single `with` block just like Blood's `provide`, with topological dependency ordering and LIFO teardown:
    ```grace
    with fs.memory({"a.txt": "42"}), Clock.fixed(0.ms) {
        assert read_config()? == 42
    }
    ```
  - Middleware/wrapping handlers forward unhandled operations with `..` (inheriting Blood's cleanest layer idiom).

#### 2.3 Unified Error Handling (No `fails` vs. `Result` Friction)
- Raising an error: `throw .NotFound` (leading-dot infers from unique matching type in `throws`).
- Propagating an error: `let data = fs.read(path)?` (works identically on `throws`, `Result`, and `Option`!).
- Defaulting: `let port = parse_u16(s) ?? 8080`.
- Reifying into a value (`try`):
  - `let res = try load(path)` works for **any number of error types**, returning `Result[Config, IoError | ParseError]` — an **open/closed structural error union**!
  - Because `IoError | ParseError` automatically implements `Display` / `Show` whenever every member does, **multi-error catch-alls (`catch { e => log.error("$e") }`) work seamlessly** (solving Blood's awkward multi-error restriction!).
- Pattern matching in `catch` supports leading-dot variants (`.NotFound`), `|` alternatives, guards, and explicit exhaustive checking:
  ```grace
  let cfg = try {
      load(path)?
  } catch {
      IoError { kind: .NotFound, .. } => Config.default()
      ParseError { line, .. } => throw AppError.BadConfig(line)
      e => throw AppError.Unexpected("$e")
  }
  ```

#### 2.4 Native Deterministic Concurrency & Structured Cancellation
Because `Async`, `Clock`, `Random`, `Fs`, and `Net` are genuine `ctl` / `sync` effects:
- **Structured Concurrency** is a library built on `Async` (not magical compiler-only intrinsics):
  - `task.scope { s => ... }` — waits for all child tasks before exiting; `s.spawn { ... }` returns a `must` `Task[T]` handle (which *must* be joined or cancelled; dropping scope cancels remaining tasks cleanly).
  - `task.all(a, b)`, `task.race(a, b)`, `task.race_ok(a, b)`, `task.timeout(50.ms) { ... }`.
- **Uniform Cooperative Cancellation:**
  - Cancellation drops the suspended `ctl` continuation cleanly—automatically running every `defer` and `use` cleanup in reverse order and **waking EVERY synchronization primitive uniformly** (`sleep`, `Channel`, `Net`, `Semaphore`, `Latch`, `Barrier`, `Mutex` wait)—eliminating Blood's inconsistent list of primitives that ignore cancellation!
- **100% Identical Semantics in Native & Simulation:**
  - `with task.deterministic(seed: 42) { ... }` installs a **native compiled single-threaded discrete-event scheduler + virtual `Clock` + deterministic `Random`**!
  - `race` with `sleep(40.ms)` vs `sleep(10.ms)` advances virtual time to `10.ms` and picks the faster branch **in native `-O3` machine code**—making property fuzzing, shrinking, and model checking **50–100× faster than Blood's BIR VM interpreter** with zero semantic divergence!

---

### Pillar 3: Affine Ownership + `must` Obligations (Zero Linear API Duplication)

Blood's `linear` types catch resource leaks at compile time, *but* forcing `Shared`, `Mutex`, `Channel`, and containers into a separate `linear` world caused massive boilerplate (`Vec.new_linear`, `push_linear`, `Shared.release_mutex_with`, `?Discard` everywhere).

Grace separates **memory lifetime** from **protocol obligation**:

1. **`copy` types** (`copy struct Point { x: f64, y: f64 }`): Plain bitwise copyable values (`<= 64 B` enforced unless `@copy(large)`).
2. **Owned affine types (default, implements `Drop`):** Unique ownership with automatic deterministic destructor at end of scope / last use:
   - `Vec[T]`, `str`, `Map[K, V]`, `Box[T]`, **`Shared[T]`**, **`Mutex[T]`**, **`Channel[T]`** are all ordinary `Drop` types!
   - When `Shared[T]`'s last handle drops, it atomically decrements and frees `T`—no manual `Shared.release(move s)`!
   - When a `Sender[T]`'s last handle drops, the channel automatically closes and wakes waiting receivers!
3. **`must` obligation types** (`must struct File`, `must struct Tx`, `must struct Task[T]`, `must struct Secret`):
   - Reserved strictly for resources where silent drop would **lose an error, break a transaction, leak a task, or skip zeroing secrets**.
   - Must be explicitly consumed by a `take self` terminal method (`file.close()?`, `tx.commit()?`, `tx.rollback()`, `task.join()?`, `secret.wipe()`).
   - **Conditional linearity in generics (zero `_linear` APIs!):**
     - Generic type parameters `[T]` do **not** implicitly require `T: Drop`!
     - Only methods that actually discard a `T` (e.g., `Vec.clear(mut self) where T: Drop`) require `T: Drop`.
     - A composite type (`Vec[T]`, `Option[T]`, `Result[T, E]`, `Shared[T]`, user structs) is automatically `Drop` iff all its fields are `Drop`; otherwise it is automatically `must`!
     - So `Vec[File]` works with the **exact same `Vec.new()`, `v.push(take f)`, `v.pop()`, `for take f in v { f.close()? }`**—zero `Vec.new_linear`, zero `push_linear`, zero `Shared.release_mutex_with`!
   - **Checked `use` bindings:**
     - Any `must` type implementing `trait Close { fn close(take self) throws Self.Error }` works with `use` (`use f = ...` for read-only, `use mut f = ...` when mutated):
       ```grace
       fn write_log(path: Path, line: str) throws IoError with fs.Write {
           use mut f = File.create(path)?   // guaranteed f.close()? on exit
           f.write_all(line)?
       }
       ```
     - If the body succeeds, `f.close()?` propagates any close error. If the body already failed with `err`, `f.close()` still runs (with close failure attached as a suppressed cause or handled via `use mut f = ... on_close { close_err => ... }`), never silently losing cleanup *or* corrupting linear ownership!

---

### Pillar 4: Zero-Silent-Clone Standard Library, Safe Defaults & Expressive Numerics

#### 4.1 The Zero-Silent-Clone Law
Every collection operation obeys one predictable matrix—no traps, no ratchet files needed:

| Operation | Return Type | Cost | Behavior |
|---|---|---|---|
| `v.get(i)` / `m.get(k)` | `Option[ref T]` | O(1), 0 alloc | Safe borrowed lookup |
| `v.get_mut(i)` / `m.get_mut(k)` | `Option[ref mut T]` | O(1), 0 alloc | Safe mutable lookup |
| `v[i]` | `ref T` | O(1), 0 alloc | Statically proved OR checked trap |
| `v[a..b]` / `s[a..b]` | `ref [T]` / `ref str` | O(1), 0 alloc | **Always borrows** (never allocates!) |
| `v.pop()` / `m.remove(k)` | `Option[T]` | O(1), 0 alloc | Extracts owned value |
| `v.iter()` / `m.iter()` | Lazy `Iter[ref T]` | O(1), 0 alloc | Composable lazy pipelines |
| `v.into_iter()` | Consuming `Iter[T]` | O(1), 0 alloc | Moves elements out (works for `must`!) |
| `v.clone()` / `opt.cloned()` | Owned `T` | Explicit | The ONLY way deep cloning happens |
| `s.trim()` | `ref str` | O(1), 0 alloc | Borrows slice of `s` (`.to_owned()` if owned copy desired) |
| `v.append(take other)` | `()` | O(1) if empty | Moves elements; no silent `append_cloned` |

- `for x in xs` borrows; `for mut x in xs` mutates in place; `for take x in xs` consumes; works uniformly on `Vec`, arrays, slices, `Map`, `Set`, ranges, and any `IntoIter` / `Yield` generator!

#### 4.2 Safe-by-Default Data Structures
- **`Map[K, V]` and `Set[T]`** use a fast randomized keyed hash (FoldHash / SipHash-1-3 keyed from `Random` on first use) so untrusted keys are **HashDoS-safe by default**!
- Under deterministic simulation (`with task.deterministic(seed)`) or `comptime`, the hash seed derives automatically from the deterministic seed—giving **both** security in production **and** 100% reproducibility in tests and builds!
- `BTreeMap[K, V]` and `IndexMap[K, V]` live in `std.collections` with identical zero-clone APIs.

#### 4.3 Clean Numerics, Operator Traits & Guaranteed Tail Calls
- **Pointer-sized indexing:** `usize` / `isize` for lengths, indices, and spans—native 32-bit registers on `wasm32` (smaller, faster Wasm than Blood's `u64`-everywhere!) and 64-bit on 64-bit hosts.
- **Checked arithmetic by default** (overflow, div-by-zero, shift `>= width` checked; elided wherever the static relational verifier proves safety!). Explicit per-op `.wrapping_add`, `.saturating_add`, `.checked_add` OR scoped `@overflow(wrap)` block for crypto/hash kernels.
- **Honest numeric conversions (no silent truncation/saturation traps!):**
  - Widening lossless: `u64.from(x)` (always safe, never fails).
  - Checked narrowing: `u8.try_from(x)` -> `Option[u8]` (or `throws Overflow`).
  - Explicit lossy: `x.truncate[u8]()`, `x.saturate[i32]()`, `x.bitcast[u32]()`.
- **Full Algebraic Operator Traits (`std.ops`):** `Add`, `Sub`, `Mul`, `Div`, `Rem`, `Neg`, `BitAnd/Or/Xor`, `Index`, `Eq`, `Ord`, `Hash`—so `Vec3`, `Mat4`, `Duration`, `Decimal`, `Complex`, and `Simd[T, N]` read like mathematics.
- **Guaranteed Tail Calls (`become`):**
  ```grace
  fn eval_step(mut vm: Vm, pc: usize) -> Value {
      match vm.code[pc] {
          .Add => { vm.add(); become eval_step(mut vm, pc + 1) }
          .Jump(target) => become eval_step(mut vm, target)
          .Halt => vm.pop()
      }
  }
  ```
  Grace lowers `become` to an explicit MIR tail call. See [tail-call support by target](docs/systems.md) for the conditions under which a call can reuse its frame.

---

### Pillar 5: Deterministic Static Relational Verifier (No SMT, Real Proofs)

Blood's `compiler/prove` proved that a fast, deterministic, pure abstract interpreter on IR is hugely valuable—but stopped short: `requires`/`ensures` stayed runtime-only, traits/services couldn't carry contracts, and relational facts like `at + k <= len` failed to verify.

Grace upgrades the verifier to a **Fast Relational Octagon / Difference-Bound Matrix (DBM) + Congruence Domain** (pure Grace, zero external SMT, O(k²) over tracked integer variables per basic block, typically <0.5 ms per function):

1. **Statically Checked Contracts (`requires` / `ensures`):**
   ```grace
   pub fn read_u32_le(buf: [u8], at: usize) -> u32
       requires at + 4 <= buf.len()
   {
       // Proven statically by DBM: at <= at + 4 <= buf.len()
       // Emits ZERO bounds checks and ZERO overflow checks!
       u32.from_le_bytes(buf[at..at + 4])
   }
   ```
   - Callers must satisfy `requires` statically (either via surrounding `if`/`while` guards, prior contracts, or a refined type like `Index[buf]`).
   - Need a dynamic check at an untrusted boundary? Write `check at + 4 <= buf.len() else throw .Truncated` — which both checks at runtime AND introduces the proven relational fact for the rest of the block!
   - Contracts work on **`trait` and `effect` methods** (implementations may weaken `requires` and strengthen `ensures`—true Liskov behavioral subtyping!).
2. **Statically Verified Refined Types:**
   ```grace
   pub type NonEmpty[T] = Vec[T] where self.len() > 0
   pub type Percent = u8 where self <= 100
   ```
   Constructing `Percent(n)` without a static proof is a **compile error** (never a surprise runtime trap like Blood's `Percent(n)`!); runtime validation explicitly uses `Percent.try_new(n)` -> `Option[Percent]` or `Percent.check(n)?`.
3. **Structurally Sealed Purity:**
   - Every function with `with {}` is guaranteed referentially transparent and cacheable.
   - Internal stdlib buffer mutations (like `str.clear()` or `Vec.push()`) mutate only exclusively owned local memory (`mut self`), NEVER leaking raw runtime non-determinism into caller effect sets—making Blood's `str.clear()` purity-taint bug impossible by construction.

---

### Pillar 6: Clean Modules, Explicit Imports & Two-Level Visibility

Grace completely eliminates Blood's global namespace conflicts, `std.r#test` clashes, and 4-mode visibility matrix:

1. **Folder = Module, Package = Aliasable Namespace Root:**
   - Every directory under `src/` is a module (`src/net/http/client.grace` -> `net.http`).
   - External packages are mounted under their local alias in `package.grace` (`deps: { http = ... }`), so two dependencies can never collide globally!
2. **Explicit, Scoped `use` Imports:**
   ```grace
   use std.fs
   use std.collections.{Map, Set}
   use http.Client as HttpClient
   ```
   - Zero wildcard `use foo.*` by default (keeps grep, incremental resolution, and AI/human readability 100% unambiguous!).
   - Prelude is ultra-minimal and unshadowable-warned (`Option`, `Result`, `Vec`, `Map`, `Set`, `Box`, `str`, `usize`, `Copy`, `Drop`, `Clone`, `Eq`, `Ord`, `Hash`, `Display`).
   - Built-in test blocks use a keyword (`test "name" { ... }`), while the testing library lives at `std.testing`—never colliding with the `test` keyword!
3. **Radical Visibility Simplicity:**
   - **Bare (default):** package-private (any file in the same package can call free functions and methods—no file-local `priv fn Type.method` trap!).
   - **`pub`:** exported outside the package.
   - **`pub(read)` (struct fields only):** readable anywhere, writable/constructible only inside the struct's defining module.
   - Struct fields without `pub` or `pub(read)` are writable only inside their defining module and readable within the package.
   - No `priv` keyword. No special compiler/`std` privacy backdoors.

---

### Pillar 7: Attenuated Object Capabilities & Truly Sandboxed FFI

Blood's `caps` system was a huge leap over Cargo/npm, but had three major holes (`SECURITY.md`, `packages.md`): workspace packages omitting `caps` got full authority; `caps` didn't constrain passed-in services; and `allow_ffi: true` handed full native process memory to C code.

Grace closes all three:

1. **Zero Ambient Authority Everywhere:**
   - Every package (including workspace packages!) starts with **`caps: []` (pure)** unless explicitly granted capabilities in `package.grace` / `workspace.grace`.
   - `std.perf.now_ns()` requires `Clock.Monotonic`; `dbg()` uses a structured `Trace` effect (no silent stderr writes or timing side-channels in pure code).
2. **Attenuable First-Class Capabilities (Fine-Grained Least Privilege):**
   - Instead of granting an image-resize library `.Fs` (the entire disk!), you pass an attenuated handler scoped to one directory:
     ```grace
     with fs.scoped_dir("/var/uploads", mode: .ReadOnly) {
         process_uploads()?
     }
     ```
   - Similarly: `net.allow_hosts(["api.example.com:443"])`, `env.allow_keys(["PORT", "LOG_LEVEL"])`, `proc.allow_bins(["/usr/bin/git"])`.
3. **Two-Tier FFI Isolation (`sandbox: wasm` by Default!):**
   - **`ffi(sandbox: wasm)` (default for third-party C/C++/Rust libs):** Compiles C sources (via embedded Clang -> Wasm32 / RLBox SFI) into an in-process hardware-isolated sandbox. A buffer overflow or UAF inside `libpng`, `sqlite`, or `zlib` **cannot read or corrupt Grace's heap or steal keys!**
   - **`ffi(trusted: native)`:** Direct zero-overhead C ABI linking for trusted OS/GPU drivers (`wgpu`, Vulkan, Metal, POSIX syscalls). Requires explicit root approval + symbol manifest + `grace audit` lockfile attestation.
   - **Safe Pointer Interop:** `NonNullPtr[T]` / `NonNullMut[T]` (null-niched `Option[NonNullPtr[T]]` matches C pointer ABI with zero wrapper overhead); slices carry automatic `(ptr, len)` or `@c_ptr` bindings; explicit `pinned` lifetime guards prevent C from seeing freed buffers!

---

### Pillar 8: Staged `comptime` Metaprogramming & Transparent Incremental Architecture

#### 8.1 Beyond `@derive`: Staged Pure `comptime` + Typed Tagged Literals
Blood limited metaprogramming to `@derive(...)` with `quote`, forcing users into boilerplate whenever they wanted compile-time schema validation, regex compilation, or generic field traversal.

Grace keeps fast declarative `@derive` AND adds **hygienic, pure `comptime`**:
- **Generic Type Reflection (`comptime for`):** Write generic JSON, binary codecs, SQL mappers, and `SoA` layouts in plain Grace without writing AST-quoting derivers:
  ```grace
  pub fn encode_json[T](val: T, mut out: Bytes) {
      out.push_byte('{')
      comptime for i, field in Type.fields(T) {
          comptime if i > 0 { out.push_byte(',') }
          out.push_str(comptime "\"${field.name}\":")
          encode_json(val.(field), mut out)
      }
      out.push_byte('}')
  }
  ```
- **Compile-Time Validated Tagged Literals (`sql"..."`, `re"..."`, `route"..."`, `json"..."`):**
  ```grace
  // Compiled into a zero-allocation static DFA at compile time!
  const EMAIL_RE = re"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"

  // Parameterized SQL parsed, syntax-checked, and bound-typed at compile time!
  let rows = db.query_as[Order](sql"SELECT customer, total FROM orders WHERE total > $min_total")?
  ```
- Because all `comptime` code is **strictly pure (`with {}`)** and runs under deterministic resource budgets, its results are **100% content-addressed and incrementally cached**—never slowing down incremental builds!

#### 8.2 Compilation Pipeline & Transparent Query Store
Grace keeps Blood's definition-level query engine (`Stage<R>` + cryptographic BLAKE3 read-sets + reaching-test selection) while fixing its UX:
- **Disk files are ALWAYS the sole source of truth:** No `grace load .` ceremony, no store projection overwriting or dropping comments. A background/on-demand content-addressed cache in `$XDG_CACHE_HOME/grace` watches file digests transparently.
- **Modular Signatures = Firewall Against Cascading Recompiles:** Because Grace forbids hidden body-derived ownership summaries, editing a function body **only** recompiles that function and re-runs tests that reach it—**zero caller re-typechecking or re-borrow-checking!**
- **Multi-Tier Single-Semantics Backends:**
  ```
  Source (.grace)
    └─▶ Lex/Parse ─▶ Resolve & Effects ─▶ Type + Provenance Check ─▶ Typed Core IR
          └─▶ Comptime Eval (pure, cached)
          └─▶ Algebraic Effect Lowering (abort -> Result ABI, sync -> evidence, ctl -> state machine)
          └─▶ Relational Static Verifier (Octagon/DBM + Ownership Certificate Check -> Verified GIR)
                ├─▶ Dev Backend (direct x86_64/arm64 native codegen, <50ms incremental edit->run)
                ├─▶ Release Backend (optimized MIR, native x86-64 and ARM64 code generation)
                └─▶ Wasm Backend (Wasm32 + Component Model + SIMD128 + tail-call)
  ```
- **Tooling Built In:** `grace check`, `grace test` (incremental reaching tests + native deterministic fuzzing/shrinking + `--replay` + model checking), `grace fmt`, `grace lint`, `grace audit` (capability & FFI trust graph), `grace bench`, `grace profile`, `grace lsp`.

---

## 4. Language Surface Reference (Concise Grammar & Idioms)

| Construct | Grace Syntax | Notes |
|---|---|---|
| Immutable / Mutable local | `let x = 1` / `var x = 1` | Explicit mutability |
| Function | `pub fn f(x: T, mut y: U, take z: V) -> R with E throws Err` | Modular signature; `throws` = `Fail` effect |
| Provenance return | `fn pick(a: str, b: str, c: bool) -> ref str of(a, b)` | Zero `'a` ticks; elided when single source |
| Split-borrow method | `fn bump(self.{mut score, level})` | Explicit, modular disjoint field borrowing |
| Copy / Owned / Obligation | `copy struct Pt` / `struct User` / `must struct File` | 3 clean resource tiers |
| Struct field visibility | `pub id: u64`, `pub(read) len: usize`, `raw: u32` | Package-private default |
| Generic brackets | `Vec[T]`, `Map[K, V]`, `Result[T, E]` | Square brackets `[T]` eliminate `< >` turbofish/comparison ambiguity! |
| Slice / Array types | `[T]` (borrowed slice), `[T; N]` (fixed array) | Unambiguous: `xs: [u8]`, `Vec[u8]`, `[u8; 4]` |
| Enums & leading-dot | `enum Opt[T] { None, Some(T) }` -> `.Some(42)`, `.None` | Clean positional & named variants |
| Pattern matching | `match x { .Some(v) if v > 0 => v, _ => 0 }`, `if x is .Some(v)` | Exhaustive, `let .Some(v) = x else { return }` |
| Closures | `xs.iter().filter { x => x > 0 }`, `retry() { ping() }` | Trailing braces; first-class `own fn` / `ref fn` |
| Effects & Handlers | `effect Log { sync fn info(msg: str) }`, `with Log.Stdout { ... }` | Unified `abort`, `sync`, `ctl` |
| Checked resource scope | `use f = File.open(p)?` | LIFO checked close for `must` types |
| Static contracts | `requires at + 4 <= buf.len()`, `ensures r => r > 0` | Statically proved by DBM verifier |
| Guaranteed tail call | `become eval_step(mut vm, next_pc)` | See [tail-call support by target](docs/systems.md) |
| Modules & imports | `use std.fs`, `use http.{Client, Request}` | Folder = module, no global squatting |
| Comptime & tagged strings | `comptime for f in Type.fields(T)`, `sql"..."`, `re"..."` | Pure, cached, hygienic |

> **Why `[T]` for generics instead of `<T>`?**
> Blood uses `<T>` (causing turbofish/parser disambiguations like `Vec.new<T>()` and `f<u64> { ... }`). Using `Vec[T]` cleanly eliminates `<`/`>` lexical ambiguity with comparison operators (`a < b > c`), keeps nested generics crisp (`Map[str, Vec[Option[u64]]]`), and stays unambiguous with borrowed slices (`[u8]` in type position has no preceding type name, whereas `Vec[u8]` does—proven cleanly in Scala 3 and Mojo).

---

## 5. Comparison Matrix: Blood vs. Rust vs. Grace

| Dimension | Rust | Blood (`anomalyco/blood`) | **Grace** |
|---|---|---|---|
| **Memory safety without GC** | Yes (`'a` lifetimes) | Yes (whole-body inference, pre-alpha gaps) | **Yes (modular `of(...)` provenance, zero `'a`, Polonius)** |
| **Editing a fn body can break callers' borrow check?** | No | **Yes** (interprocedural summary) | **No** (strictly modular signatures) |
| **Split borrows across method calls** | No (must inline/split struct) | Yes (non-modular body inference) | **Yes (modular `mut self.{field}` projections)** |
| **Return into caller's arena** | Yes (via `'a` lifetimes) | No (`provide { Arena }` trapped to block) | **Yes (`-> Ast of(arena)`, zero `'a`)** |
| **Storable capturing closures & `dyn Trait`** | Yes | **No** (Rule 15 / `unsupported_type`) | **Yes (`own fn`, `ref fn of(...)`, `dyn Trait`)** |
| **Zero-alloc lazy iterators (`Map.iter`, `filter`)** | Yes | **No** (eager cloning / missing `iter`) | **Yes (effect-polymorphic lazy `Iter[T]`)** |
| **Silent clones in stdlib** | Rare | **Pervasive** (`get`, `slice`, `filter`, `Map`) | **Zero** (enforced by Zero-Silent-Clone Law) |
| **Effect / capability tracking** | No | Partial (`needs` DI + separate `fails` + magic `Arena`) | **Unified Algebraic Effects (`abort`/`sync`/`ctl`)** |
| **Deterministic concurrency simulation** | External crates (partial) | **VM interpreter only** (diverges from native!) | **Native compiled speed** (identical semantics!) |
| **Linear resource obligations** | No (only affine `Drop`) | Yes (`linear`, but duplicates container APIs) | **Yes (`must` + conditional-`Drop` generics, zero dup)** |
| **Static contract & bounds verification** | Runtime panics | Runtime `requires`/`ensures` + unsigned intervals | **Static Relational DBM Verifier** (on traits/effects too!) |
| **Guaranteed tail calls** | No | No | **Yes (`become`)** |
| **Default map HashDoS safety** | Yes (SipHash) | **No** (unseeded default) | **Yes** (keyed hash; deterministic under simulation) |
| **Third-party C FFI sandboxing** | No (unsafe native) | No (`allow_ffi` = full process memory) | **Yes (`ffi(sandbox: wasm)` default + `trusted: native`)** |
| **Incremental compilation speed** | Slow (crate-level) | **Sub-second** (def-level `Stage<R>`) | **Sub-second + stronger cache firewall** (modular sigs) |
| **Metaprogramming** | Token proc-macros (slow, opaque) | `@derive` + `quote` only | **`@derive` + pure `comptime` reflection + typed literals** |

---

## 6. Roadmap for Bootstrapping Grace

1. **Stage 0 (Core Frontend & Provenance Checker):** Lexer, parser, folder-module resolver, type + provenance checker (`ref T of(...)`, `mut self.{field}`), and Girard-style `must`/affine obligation checker.
2. **Stage 1 (Algebraic Effects & Relational Verifier):** Evidence-passing lowering for `abort`/`sync`, stackless state-machine lowering for one-shot `ctl`, and the Octagon/DBM static verifier on GIR.
3. **Stage 2 (Dual Backends & Query Engine):** Native development and release builds plus Wasm32 code generation behind the content-addressed incremental query graph (disk-as-truth cache).
4. **Stage 3 (Self-Hosting, Sandboxed FFI & Batteries):** Standard library obeying the Zero-Silent-Clone Law, native `SimRuntime` deterministic fuzzer/model-checker, Wasm-sandboxed C FFI, and self-hosted compiler.

See runnable language showcases in [`examples/`](examples/) (`web_api_server.grace`, `cli_grep_tool.grace`, `ui_and_web_dsl.grace`, `deterministic_sim.grace`, `tailcall_vm.grace`, and `wasm_math.grace`).
