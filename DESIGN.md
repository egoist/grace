# Grace — Language Design Specification

> **Status note (v0.5.7):** This document describes Grace's overarching architecture and design goals (originally drafted at v0.1). Each pillar below includes a **v0.5.7 Status** note distinguishing what is shipped today, where the implementation intentionally evolved, and what remains proposed. For current usage, see the [language tour](docs/tour.md), [standard library](STDLIB.md), and [build guide](docs/guide-build.md).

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

1. **Local Signatures Tell the Whole Truth.** You never have to read a function's body to know what it returns, what it mutates, what its return value borrows from, what effects it performs, what failures it raises, or what preconditions it requires. Named `fn` declarations without `-> Type` always return unit `()` (never body-inferred; closures still infer return types), and editing a body without changing its signature can **never** break a caller or invalidate a caller's type/ownership cache.
2. **One Orthogonal Concept per Dimension.** Effects unify errors, I/O, arenas-less state, generators, and concurrency. Provenance unifies slices, field borrows, arena allocations, and scoped closures.
3. **Zero Silent Cost, Zero Silent Danger.** No hidden GC, no hidden RC, no silent clones, no silent copy-on-mutate, no HashDoS default, no silent truncation, no ambient authority, and no implicit certificate-revocation I/O or caching (`.None` default is zero-cost; OCSP/CRL checks, clock skew and DER inputs are explicit opt-in and fail closed).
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

> **v0.5.7 Status (Pillar 1):**
> - **Implemented:** `let`/`var`, `let &r = place` / `var &r = mut place`, `read`/`mut`/`take` parameter modes (`use_after_move`), **single ownership of stored values** (every store moves, `cannot_move_borrowed`; tracked through branches, loops, patterns, aliases and nested fields), **names of parts that end with the part** and **structs that borrow some fields** (`cannot_replace_borrowed`, `mixed_ownership`), closures that give a capture away callable once (`once_fn_expected`), `cannot_rebind_mut_handle` guarding `mut` struct/handle parameters, signature-level split-borrow projections **`mut self.{f1, f2}`** (`split_borrow_violation` + disjoint call-site borrows), **`move ||`** moving closures + `cannot_mutate_captured_var`, modular return provenance `ref T of(...)` (`dangling_ref_escape`, `provenance_mismatch`), NLL borrow conflict checking (`borrow_conflict`), **Polonius CFG-aware early-return and mutually-exclusive branch loans**, **temporary `mut` holes** (`take x.f` + refill `x.f = val`, `partial_move_hole`), disjoint call-site field borrows (`swap(mut p.x, mut p.y)`), **first-class caller-passed arenas** (`mut arena: Arena`, `of(arena)`, `[origin a]`, `arena.alloc(val)`, `.reset()`, `.bytes_used`, `with_capacity`), block-scoped arenas (`with Arena.new() { ... }` with static `arena_escape`), **storable callable qualifiers** (`own fn` with `own_fn_borrows_local`, `ref fn of(x)`, linear single-shot `once fn`), MIR-level CFG ownership verification (`compiler/mir_own.grace`), pipe (`|x| expr`) and brace (`{ x => expr }`) closures, generics (`impl[T]`, `Option[T]`/`Result[T, E]` methods, trait bounds, default trait methods, conditional generic impls), and `dyn Trait` (lowered as a portable tagged dispatch struct `__dyn_<Trait> { __tag, __data }` in `compiler/mono.grace` rather than `(data_ptr, vtable_ptr)` fat pointers).
> - **Proposed (post-v0.5):** Heap-erased `Box[dyn Trait]` fat pointers.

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

> **v0.5.7 Status (Pillar 2):**
> - **Implemented:** User-defined `effect`, named `handler`, inline `handle ... with` (including in generic programs), `with Handler` blocks with **topological dependency ordering** (`with H1, H2`), **`sync`**, **`abort`**, and **one-shot delimited continuations (`ctl fn` + linear `resume(val)` + `return x => expr`)** backed by pooled-fiber `CtlFrame` execution (statically rejecting double-resume and `resume` outside `ctl` handlers, plus LIFO `defer` unwinding on drop/cancel), **effect polymorphism** (`[T, effect e]`, `with {}`, `with { E1, E2 }`), stateful capturing handlers, partial forwarding, `std.memfs.MemFs`, and attenuated `with fs.scoped_dir` / `env.allow_keys` / `proc.allow_bins` / `net.allow_hosts`; **structural multi-error unions** (`throws E1 | E2`, auto-widening `throw`/`?`, exhaustive multi-arm `catch { ... }`, `try expr -> Result[T, E]`, and `??` on `Option[T]` and `throws`); **library-level structured concurrency in `std.task`** (`task.scope`, `s.spawn -> must Task[T]`, `task.race`, `task.race_ok`, `task.all`, `task.timeout`, `task.sleep`, `with task.deterministic(seed)`, `with task.multi_thread()`); `thread.scope` structured OS threads in `std.thread`; and unified `std.sync` (`Mutex[T]`, `RwLock[T]` with `downgrade()`, lexical `must` guards with `of(self)`, `Condvar`, `Channel[T]`, `Shared[T]`, `Barrier`, `Once`, `Semaphore`, atomics, `cannot_suspend_under_lock`, recursive structural `!Send` `non_send_capture`, `move ||`, and **race-freedom diagnostics** across `thread.spawn`, `ThreadPool.submit`/`try_submit`, `thread.Scope.spawn`, and `TaskScope.spawn` outside `with task.deterministic(seed)`—including indirect callees and closure variables: unsynchronized `static mut` (same- or cross-module) reports `error[static_mut_data_race]` and unsynchronized shared mutable non-`Copy` bindings report `error[captured_mut_data_race]`, exempting `Copy` scalars, `move ||` ownership transfers, genuine `std.sync` wrappers, and accesses serialized under exclusive locks such as `Mutex.with_lock`/`lock`, `RwLock.write`/`write_lock`, or `RawMutex`/`RawRwLock` write locks; `with task.deterministic(seed)` runs single-threaded and is exempt).
> - **Proposed (post-v0.5):** Stackless state-machine `ctl` lowering for Wasm32 (native targets use pooled-fiber `CtlFrame`s).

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

> **v0.5.7 Status (Pillar 3):**
> - **Implemented:** `copy struct`, affine RAII `Drop` (automatic NLL cleanup for containers, manual and auto-synthesized struct, tuple, generic struct **and payload enum** `__drop` destructors, container elements, temporaries and the captures of closures that stay in their function; a user-written `__drop` runs before the fields are dropped; zero-alloc direct pointer niche on `Option[Pointer]`, stack-unboxed `Vec`/`Bytes`), **`Shared[T]`** atomic reference-counted owner with recursive RAII drop, **`must fn`** (`unused_must`), linear **`must struct` / `must enum`** (`unconsumed_must`), **conditional-`Drop` linearity propagation in generics and containers** (`Option[Must]`, `Wrapper[Must]`, `Vec[Must]` rejecting `.clear()`/`.truncate()` with `error[cannot_drop_must]`, consuming `for take x in v`, and `match` consumption of `must` enums), checked **`use [mut] f = expr [on_close { ... }]`** scopes with LIFO `.close()` cleanup and safe error unwinding, and **`let pat = expr else { ... }`** (`let_else_must_diverge`).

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
| `v.clone()` / `opt.cloned()` | Owned `T` | Explicit | The ONLY way deep cloning happens. A type that owns something but has no `clone` is `error[missing_clone]` |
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

> **v0.5.7 Status (Pillar 4):**
> - **Implemented:** **deep `.clone()`** of `Vec[T]` for every `T`, tuples, `Option`, `Result`, the builtin buffers and all of `std.collections` (`.cloned()` is proposed); **24-byte 23B-SSO `Str` + zero-copy 16-byte `StrSlice`** (`std.str`) with `s[a..b]`/`s[a..=b]` slicing and interior-NUL safety; **`usize`/`isize`**, honest numeric conversions (`T.from`, `T.try_from -> Option[T]`, `.truncate[T]()`, `.saturate[T]()`, `.bitcast[T]()`, `.wrapping_*`, `.saturating_*`, `.checked_* -> Option[T]`), scoped `@overflow(wrap)`/`@overflow(trap)` blocks, and fixed `INT64_MIN` negation under `--checked-arith`; **algebraic operator overloading (`std.ops`)** (`Add`, `Sub`, `Mul`, `Div`, `Rem`, `Neg`, `BitAnd`/`Or`/`Xor`, `Index`, `Eq`, `Ord`, `Hash`); **lazy zero-silent-clone `std.iter`** (`Iter[T]`, `EnumIter[T]`, `.map`/`.filter`/`.take`/`.skip`/`.enumerate`/`.fold`/`.collect`, and `for x in it` protocol); **insertion-order-preserving `IndexMap[K, V]` & `IndexSet[T]`** alongside generic **`Map[K, V]`** and **`Set[T]`** and monomorphic zero-RC containers (`HashMap`, `SecureMap`, `HashSet`, `StrMap`, `Dict`, `Deque`, `BinaryHeap`, `BTreeMap`, `BTreeSet`, `LruCache`, `RingBuf`, `BloomFilter`, `DynBitSet`); concrete hardware SIMD (`std.simd`: `u8x16`..`f64x4`); and `become` explicit MIR tail calls.
> - **Intentional v0.5.7 differences:** Default `HashMap` uses unkeyed WyHash for peak speed, while keyed SipHash-1-3 HashDoS resistance is opt-in via **`SecureMap`**. Bare `str` remains a NUL-terminated UTF-8 pointer for zero-overhead C/runtime ABI compatibility while `Str` / `StrSlice` provide 23B-SSO and zero-copy arbitrary-byte slicing. Overflow traps remain opt-in via `--checked-arith` or `@overflow(trap)` (bounds and div-by-zero are always checked unless DBM-proved).

---

### Pillar 5: Deterministic Static Relational Verifier (No SMT, Real Proofs)

Blood's `compiler/prove` proved that a fast, deterministic, pure abstract interpreter on IR is hugely valuable—but stopped short: `requires`/`ensures` stayed runtime-only, traits/services couldn't carry contracts, and relational facts like `at + k <= len` failed to verify.

Grace upgrades the verifier to a **fast relational domain: intervals plus Difference-Bound (DBM) edges over value numbers** (pure Grace, zero external SMT; loop invariants are guessed and then checked, and proofs are per value, so names and shadowing play no part):

1. **Statically Checked Contracts (`requires` / `ensures`):**
   ```grace
   pub fn read_u32_le(buf: [u8], at: usize) -> u32
       requires buf.len() >= 4 && at <= buf.len() - 4
   {
       // Proven statically: at + 4 <= buf.len(), and at + 4 cannot wrap.
       // (`requires at + 4 <= buf.len()` would not do: `at + 4` itself may wrap.)
       u32.from_le_bytes(buf[at..at + 4])
   }
   ```
   - Callers must satisfy `requires` statically (either via surrounding `if`/`while` guards, prior contracts, or a refined type like `Index[buf]`).
   - Need a dynamic check at an untrusted boundary? Write `check at <= buf.len() - 4 else throw .Truncated` — which both checks at runtime AND introduces the proven relational fact for the rest of the block!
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

> **v0.5.7 Status (Pillar 5):**
> - **Implemented:** Relational bounds and div-by-zero elision ([compiler/relprove.grace](compiler/relprove.grace)) with interprocedural resize analysis, `--verify-proofs` and `tools/proof_fuzz.py` to test the prover itself, `requires`, including on `trait` and `effect` methods, `ensures` (with implicit `result` binding, e.g. `ensures result > 0`), `check cond else ...`, and inline refined types **`{ v: T | pred }`** (see [docs/verification.md](docs/verification.md)).
> - **Implemented:** `grace opt-check` ([compiler/opt_check.grace](compiler/opt_check.grace)), differential testing of the optimizer on the user’s own functions (`-O0` against `--release`, generated arguments, sandboxed; Linux). See [docs/guide-build.md](docs/guide-build.md).
> - **Proposed (post-v0.5):** per-pass translation validation, which would prove rather than test that an optimizer pass kept a function’s meaning.
> - **Implemented (container refinement length bounds):** `{ v: Vec[T] | v.len() > 0 }` and `.is_empty()` predicates evaluate statically known length intervals on builtin/`std.collections` `new`/`with_capacity`, constant `Vec`/`Bytes.zeroed(n)`, array literals, and `const` arrays (rejecting proved violations at `grace check` with `refinement_violated`), while `compiler/relprove.grace` discharges runtime checks and bounds checks inside functions using sound DBM length tracking across mutations, aliasing, loops, and refined local bindings. Named refined container aliases unwrap in MIR kind/type inference so unproved length predicates lower and trap at runtime (`refinement_failed`).
> - **3-valued hybrid enforcement (intentional v0.5.7 model):** Statically proved violations are compile errors (`precondition_violated`, `postcondition_violated`, `refinement_violated`); proved valid checks are elided; statically **unknown** cases fail closed to runtime traps (`precondition_failed`, `refinement_failed`) instead of rejecting all dynamic values at compile time.
> - **Proposed (post-v0.5):** `type Percent = u8 where self <= 100` alias syntax, overflow-check elision, octagonal and congruence facts, and behavioral-subtyping rules for overriding contracts.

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

> **v0.5.7 Status (Pillar 6):**
> - **Implemented (intentional v0.5.7 model):** **File = Module** (`foo/bar.grace` or `foo/bar/mod.grace`), **file-private** default visibility (`pub` exports across modules), **enforced struct field visibility** (`pub`, `pub(read)`, private -> `error[private_field]`), explicit + selective + aliased + wildcard (`use mod.*`) imports, **`workspace.grace` workspaces** (`grace new --workspace`), `package.grace` local/Git/GitHub dependency aliases (`Dep { path: ... }`, `Dep { github: ..., tag: ... }`, `Dep { git: ..., rev: ... }`, `libs: [...]`, `ffi:` policy, per-dep grants) with BLAKE3-hashed `grace.lock` (`grace pkg lock|update|why`), full dependency confinement (relative imports, `deps:` entrypoints/submodules/manifests, bounded manifest discovery, canonical-realpath module cache isolation with disambiguated prefixes, and confined `include_str`/`include_bytes`, symlinks followed), and `std.test` (see [docs/guide-packages.md](docs/guide-packages.md)). The ambient prelude in `std/prelude.grace` provides `Vec`, `Bytes`, `StrVec`, `StringBuilder`, `Arena`, `Option`, `Result`, `Ordering`, `Eq`, `Ord`, `Hash`, `Display`, `Clone`, `Default`, and `Close`.
> - **Proposed (post-v0.5):** Folder-as-module and package-private default visibility.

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
   - Similarly: `net.allow_hosts(["api.example.com"])`, `env.allow_keys(["PORT", "LOG_LEVEL"])`, `proc.allow_bins(["/usr/bin/git"])`. The process check runs before path lookup on the Linux runtime's `Command.output`, `Command.spawn`, `exec_argv`, `exec_capture`, `exec_parallel`, `exec_replace`, and `spawn_ex`, and `exec_parallel` pre-checks the entire command batch up front on Linux, macOS, and Windows before spawning any child. The network check runs before DNS lookup, literal parsing, UDP connect/send, TCP connect, and HTTP keep-alive reuse, including an empty host treated as `127.0.0.1` (`net_cap_require` fails closed with no empty-string bypass). Allowlists match host names, not `host:port`. Frames live in the calling thread's TLS record (failing closed when TLS is uninitialized), are isolated per cooperative fiber (`task.all`, `task.race`, `task.race_ok`, `task.timeout`, and `ctl`/`resume`), and are inherited by copy across `thread.spawn` and `ThreadPool` job submissions (restoring the worker's stack on job completion and freeing snapshots on exit or shutdown drain).
3. **Two-Tier FFI Isolation (`sandbox: wasm` by Default!):**
   - **`ffi(sandbox: wasm)` (default for third-party C/C++/Rust libs):** Compiles C sources (via embedded Clang -> Wasm32 / RLBox SFI) into an in-process hardware-isolated sandbox. A buffer overflow or UAF inside `libpng`, `sqlite`, or `zlib` **cannot read or corrupt Grace's heap or steal keys!**
   - **`ffi(trusted: native)`:** Direct zero-overhead C ABI linking for trusted OS/GPU drivers (`wgpu`, Vulkan, Metal, POSIX syscalls). Requires explicit root approval + symbol manifest + `grace audit` lockfile attestation.
   - **Safe Pointer Interop:** `NonNullPtr[T]` / `NonNullMut[T]` (null-niched `Option[NonNullPtr[T]]` matches C pointer ABI with zero wrapper overhead); slices carry automatic `(ptr, len)` or `@c_ptr` bindings; explicit `pinned` lifetime guards prevent C from seeing freed buffers!

> **v0.5.7 Status (Pillar 7):**
> - **Implemented:** Compile-time `with` effect checking (`unhandled_effect`), **strict AST-parsed, fail-closed `package.grace` `caps` / `test_caps` / `ffi` policies** (`manifest_parse`, `undeclared_capability`, `ffi_policy_denied`), plus manifest-level `arith: .Trap`, `hash: .Secure` (`insecure_hash_default`), and compile-time opt-in `backtrace: .None | .OnTrap` (`GRACE_BACKTRACE=1`, zero cost under `.None`) guardrails auditable via `grace audit --strict-prod`, **`workspace.grace`** multi-package workspaces, **attenuated non-escalatable runtime handlers** (`with fs.scoped_dir(root, read_only)`, `with env.allow_keys([...])`, `with proc.allow_bins([...])`, `with net.allow_hosts([...])`, trapping `capability_denied` with intersection semantics across nested frames, checked before Linux path lookup, atomically across all commands in `exec_parallel` on Linux/macOS/Windows, and before DNS, literal parsing, UDP connect/send, TCP connect, and HTTP keep-alive reuse, with host-only patterns and per-thread TLS frames isolated across cooperative fibers and inherited at `thread.spawn` and `ThreadPool` job submission), `std.memfs.MemFs`, **two-tier FFI isolation** (`extern (sandbox: wasm)` + pure-Grace bounds-checked **`std.wasm_sandbox.WasmSandbox`** SFI runtime, vs `extern (trusted: native)` + `extern "C"` direct C ABI with 1..16-byte integer struct pass/return by value on SysV AMD64, AAPCS64 & Win64 x64), **safe FFI primitives in `std.ffi`** (`NonNullPtr[T]`, `NonNullMut[T]`, `CStr`, linear `must PinnedBuf`), `grace audit` workspace/manifest/grant/FFI reporting (with `--strict-prod` **per-hop `Grant.via` attestation** against `grace.lock` digests under slash-chain aliases, aligned root-lockfile transitive git resolution, and full-SHA git pinning), explicit zero-default-cost TLS 1.3 revocation (`std.tls.RevocationPolicy` `.None` default / `.OCSPStapling` / `.OCSPStaplingCRL`, RFC 6960 OCSP stapling + RFC 5280 CRL parsing, explicit `skew_secs` default 0, caller-provided OCSP/CRL DER with zero implicit I/O or caching, auditable `revocation:` manifest policy with fail-closed `error[manifest_parse]` and `--strict-prod` gap diagnostics), and `--supercompile` closed-program purity verification.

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
    └─▶ Parallel Lex/Parse ─▶ @derive & Concrete comptime for ─▶ Generics/dyn Mono ─▶ Effects Lowering
          └─▶ Semantic Type, Provenance, Effect & DBM Check
          └─▶ MIR Lowering ─▶ MIR Verifier & CFG Ownership Check (`mir_own`) ─▶ MIR Optimizer
                ├─▶ Native Backend (direct x86-64 & ARM64 codegen + ELF/Mach-O/PE direct linkers for Linux, macOS, Windows, iOS, Android; -O0..-O3)
                ├─▶ Supercompiler (`--supercompile`, Linux x86-64 pure closed-program residual ELF)
                └─▶ Wasm Backends (MIR->Wasm32 + SIMD128 + return_call; `--target web` adds the browser host + SSR/RPC, `--target wasm32` is standalone and imports only what it uses)
  ```
- **Tooling Built In (v0.5.7):** `grace new [--lib|--workspace]`, `grace add` / `install` / `remove` / `pkg <add|install|remove|list|lock|update|why>`, `grace check`, `grace test [-k SUBSTR] [--seed N] [--replay TOKEN]` (native test runner; `std.prop` deterministic shrinking + `std.verify` BFS model checker), `grace run`, `grace build [--emit exe|shared|cdylib|wasm|component|mir|staticlib]` (including direct static `.o`/`.obj`/`.a`/`.lib` object/archive linking across Linux/Android ELF x64 & ARM64, macOS/iOS Mach-O ARM64 & x64, and Windows PE x64 & ARM64 with `{target}` path substitution, plus Linux x86-64 `ET_DYN` `.so` emission), `grace opt-check`, `grace bench [-n N|--iters N]`, `grace profile`, `grace web build|dev`, `grace doc`, `grace api [MODULE|MODULE.SYMBOL|FILE.grace ...] [--docs]`, `grace fmt`, `grace lint [--fix]`, `grace audit`, `grace repl`, `grace lsp`. `grace check`/`test`/`run` diagnostics end with a `= help:` line; unresolved identifier, function, method, field, module-item, `use` and enum-variant errors suggest the closest category-appropriate name actually in scope as `did you mean \`X\`?` (bounded edit distance over 3–64 byte names, deterministic tie-breaking, no private cross-module items/fields or internal `__*` symbols).

> **v0.5.7 Status (Pillar 8):**
> - **Implemented:** **`@derive(Eq, Clone, Debug, Default, Json, Ord, Hash, Display, Pack, SoA, Abi.C)`** (`SoA` generates `<Name>SoA` columnar structs; `Clone` also works on generic types), **post-monomorphization generic `comptime for Type.fields(T)` reflection** (`val.(field)`, `comptime if`), **`@budget(max_steps: N, max_allocs: M)`** bounded execution, typed `const`/`comptime` evaluation, `include_str("path")` / `include_bytes("path")`, **user-defined `@tag_literal("tag")`** plus compile-time **`.rodata` regex bytecode NFA/DFA** (`re"...".is_match(s)`) and `sql"..."` static validation, unified `html { ... }` / `ui { ... }` View DSL, `--supercompile`, parallel self-hosted native compiler, **Wasm Component Model (`--emit component` with embedded WIT interface)**, **definition-level signature-firewalled BLAKE3 incremental cache (`compiler/incr_cache.grace` with reaching-test selection)** alongside whole-program caches (`.gfast`, `.gcheck`, `.gexe`), and built-in `grace bench` / `grace profile` / `grace lint --fix`.

#### 8.3 Built-in Language Server (`grace lsp`, v0.4.0)
`grace lsp` speaks JSON-RPC 2.0 over stdio with `Content-Length` framing. It maintains a per-URI open-document buffer (`textDocumentSync: 2` incremental UTF-16 edits mapped to UTF-8 byte offsets) and publishes package-policy-aware diagnostics on `didOpen` / `didChange`. Under Grace's *Zero Silent Cost, Zero Silent Danger* law, every capability is lexical + declaration-resolution based: comments, strings, char literals and shadowed local bindings are excluded, and unanswered requests return `null` or `[]` rather than fabricated symbols.

| LSP capability | Advertised key | Method / semantics |
| --- | --- | --- |
| Incremental sync | `textDocumentSync: 2` | `didOpen` / `didChange` / `didClose`; UTF-16 `range` edits applied to the UTF-8 buffer, full-text edits also supported |
| Diagnostics | (server push) | `textDocument/publishDiagnostics` with `package.grace` policy checks, bounded to active buffer offsets |
| Completion | `completionProvider` (`[".", ":"]`) | `textDocument/completion`: keywords + top-level/package declarations filtered by identifier prefix |
| Rename | `renameProvider: true` | `textDocument/rename`: whole-word edits in the active document, skipping strings/comments and rejecting invalid identifiers |
| Definition / Hover | `definitionProvider`, `hoverProvider` | `textDocument/definition`, `textDocument/hover`: declaration header lookup through the open buffer and bounded package files |
| Document symbols | `documentSymbolProvider: true` | `textDocument/documentSymbol`: top-level and `extern` block declarations with precise UTF-16 ranges |
| Formatting | `documentFormattingProvider: true` | `textDocument/formatting`: canonical 4-space replacement over the full original buffer |
| References | `referencesProvider: true` | `textDocument/references`: exact occurrences of the declaration resolved by definition/rename rules; honors `context.includeDeclaration` (including `extern` blocks); skips strings, comments, char literals, other declarations, unrelated open files that declare the same top-level name, and shadowed single/multi-line parameter/`let [mut]`/`var [mut]`/`for [take]` bindings (while scanning `let x = x()` RHS before binding); `[]` when unresolved |
| Workspace symbols | `workspaceSymbolProvider: true` | `workspace/symbol`: case-insensitive substring filter over top-level and `impl`-method declarations (including next-line `{` `impl` blocks) in currently open session documents; deduplicated by `(uri, line, column, name)`, capped at 120 items |

Cross-package semantic rename and stdlib navigation remain post-v0.5; `tools/lsp_smoke.py` is the end-to-end verification gate for all advertised capabilities.

---

## 4. Language Surface Reference (Concise Grammar & Idioms)

| Construct | Grace Syntax | Notes |
|---|---|---|
| Immutable / Mutable local | `let x = 1` / `var x = 1` | Explicit mutability (`static mut` for globals) |
| Function | `pub fn f(x: T, mut y: U, take z: V) -> R with E throws Err` | Modular signature; omitted `-> Type` defaults to `()` (never body-inferred; closures still infer); `fn main()` exits `0`, `fn main() -> i64` returns an explicit exit code; `must fn` checks unused returns |
| Provenance return | `fn pick(a: str, b: str, c: bool) -> ref str of(a, b)` | Zero `'a` ticks; elided when single source |
| Split-borrow method | `fn bump(mut self.{score, level})` | Enforced in method bodies (`split_borrow_violation`) and disjoint call-site borrows |
| Copy / Owned / Obligation | `copy struct Pt` / `struct User` / `must struct File` | `copy struct`, struct & enum RAII `Drop`, `must fn`, and `must struct`/`must enum` enforced |
| Struct field visibility | `pub id: u64`, `pub(read) len: i64`, `raw: u32` | Cross-module `private_field` enforcement on reads, writes, and struct literals |
| Generic brackets | `Vec[T]`, `Map[K, V]`, `Set[T]`, `Result[T, E]` | Square brackets `[T]` eliminate `< >` turbofish/comparison ambiguity |
| Slice / Array types | `[T]` (borrowed slice), `[T; N]` (fixed array) | Unambiguous: `xs: [u8]`, `Vec[u8]`, `[u8; 4]` |
| Enums & leading-dot | `enum Opt[T] { None, Some(T) }` -> `.Some(42)`, `.None` | Direct pointer niche for `Option[Pointer]`; automatic payload `__drop` |
| Pattern matching | `match x { .Some(v) if v > 0 => v, _ => 0 }`, `if x is .Some(v)`, `let .Some(v) = x else { return }` | Exhaustive; `let ... else` requires diverging `else` |
| Closures | `\|x\| x * 2`, `move \|\| { ... }`, `xs.filter { x => x > 0 }` | Pipe, moving (`move`), and brace closures; `cannot_mutate_captured_var` prevents lost writes |
| Effects & Handlers | `effect Yield[T] { ctl fn yield(v: T) }`, `with H1, H2 { ... }`, `resume(v)`, `[T, effect e]` | `sync`, `abort`, one-shot `ctl`/`resume`, effect polymorphism, `throws E1 \| E2`, `try`, `??`, attenuated handlers |
| Checked resource scope | `use f = File.open(p)?`, `use f = res on_close { e => ... }`, `for take x in v` | LIFO checked `.close()` cleanup + conditional-`Drop` linearity in `Vec[Must]`/`Option[Must]` |
| Static contracts & refinements | `requires at <= buf.len() - 4`, `ensures result > 0`, `{ v: i64 \| v > 0 }` | DBM-verified (3-valued hybrid); `ensures { r => ... }` & `type T = U where ...` post-v0.5 |
| Guaranteed tail call | `become eval_step(mut vm, next_pc)` | See [tail-call support by target](docs/systems.md) |
| Modules & imports | `use std.fs`, `use http.{Client, Request}`, `use mod.*` | File = module, `workspace.grace`, manifest-aliased packages |
| Two-tier FFI & View DSL *(v0.5.7)* | `extern (sandbox: wasm)`, `extern (trusted: native)`, `extern "C"`, `std.ffi`, `html { ... }`, `ui { ... }` | Sandboxed Wasm SFI + direct C ABI + compile-time HTML/UI views |
| Comptime & tagged strings | `comptime for f in Type.fields(T)`, `@tag_literal`, `@budget`, `re"..."`, `sql"..."` | Post-mono generic reflection, `.rodata` regex bytecode, `@derive(...SoA, Abi.C)` |

> **Reserved operator names:** `take` is a unary ownership operator, not a valid free function name. Free and `extern` declarations `fn take(...)` are rejected with `error[reserved_keyword_fn_name]` instead of silently letting `take(x)` parse as `UOP_TAKE(x)`; dot-qualified keyword *member* methods such as `x.take()` and `x.copy()` remain valid.

> **Why `[T]` for generics instead of `<T>`?**
> Blood uses `<T>` (causing turbofish/parser disambiguations like `Vec.new<T>()` and `f<u64> { ... }`). Using `Vec[T]` cleanly eliminates `<`/`>` lexical ambiguity with comparison operators (`a < b > c`), keeps nested generics crisp (`Map[str, Vec[Option[u64]]]`), and stays unambiguous with borrowed slices (`[u8]` in type position has no preceding type name, whereas `Vec[u8]` does—proven cleanly in Scala 3 and Mojo).

---

## 5. Comparison Matrix: Blood vs. Rust vs. Grace

> *This matrix compares Grace's **target architecture** against Rust and Blood; see the **v0.5.7 Status** notes under Pillars 1–8 above for exact implementation details.*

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
| **Default map HashDoS safety** | Yes (SipHash) | **No** (unseeded default) | **Opt-in** (`SecureMap`, keyed SipHash-1-3; default `HashMap` uses unkeyed WyHash for speed — v0.5.7 intentional divergence) |
| **Third-party C FFI sandboxing** | No (unsafe native) | No (`allow_ffi` = full process memory) | **Yes (`ffi(sandbox: wasm)` default + `trusted: native`)** |
| **Incremental compilation speed** | Slow (crate-level) | **Sub-second** (def-level `Stage<R>`) | **Sub-second + stronger cache firewall** (modular sigs) |
| **Metaprogramming** | Token proc-macros (slow, opaque) | `@derive` + `quote` only | **`@derive` + pure `comptime` reflection + typed literals** |

---

## 6. Implementation Status & Remaining Roadmap

Grace is **self-hosted** (`0.5.7`) with its compiler, native runtime, and standard library written in Grace:

- **Shipped in v0.5.5 (completing the v0.5 roadmap across all 4 waves):**
  - **Wave 1 — Core ABI, Numerics, Operators & Collections:** 24-byte 23B-SSO `Str` + zero-copy 16-byte `StrSlice` (`s[a..b]`/`s[a..=b]`), `usize`/`isize`, honest conversions (`T.from`, `T.try_from -> Option[T]`, `.truncate[T]()`, `.saturate[T]()`, `.bitcast[T]()`, `.wrapping_*`, `.saturating_*`, `.checked_*`), `@overflow(wrap)`/`@overflow(trap)`, `std.ops` algebraic operator overloading, lazy zero-silent-clone `std.iter` (`Iter[T]`, `EnumIter[T]`, `for x in it`), and insertion-order-preserving `IndexMap[K, V]` / `IndexSet[T]`.
  - **Wave 2 — Full Algebraic Effects, Structural Multi-Errors & Structured Concurrency:** One-shot delimited continuations (`ctl fn` + linear `resume(val)` + `return x => expr` + pooled-fiber `CtlFrame` runtime), effect polymorphism (`[T, effect e]`, `with {}`, `with { E1, E2 }`), topological `with H1, H2` handler ordering, structural multi-error unions (`throws E1 | E2`, auto-widening `throw`/`?`, exhaustive multi-arm `catch`, `try expr -> Result[T, E]`, `??` on `Option`/`throws`), and library-level `std.task` (`task.scope`, `s.spawn -> must Task[T]`, `task.race_ok`, `with task.deterministic(seed)`, `with task.multi_thread()`).
  - **Wave 3 — Ownership, Arenas, Callables & Staged Metaprogramming:** Conditional-`Drop` linearity propagation in generics/containers (`Option[Must]`, `Wrapper[Must]`, `Vec[Must]` + `for take x in v`), first-class caller-passed arenas (`mut arena: Arena`, `of(arena)`, `[origin a]`, `.alloc`, `.reset`, `.bytes_used`), Polonius CFG-aware branch loans, temporary `mut` holes (`take x.f` + refill), storable callable qualifiers (`own fn`, `ref fn of(x)`, `once fn`), post-monomorphization generic `comptime for Type.fields(T)` reflection, extra `@derive(Ord, Hash, Display, Pack, SoA, Abi.C)`, user-defined `@tag_literal`, compile-time `.rodata` regex bytecode (`re"...".is_match`), and `@budget(max_steps, max_allocs)`.
  - **Wave 4 — Sandboxed FFI, Attenuated Capabilities, Workspaces, Incremental BLAKE3 & Tooling:** Safe FFI primitives (`std.ffi`: `NonNullPtr[T]`, `NonNullMut[T]`, `CStr`, linear `must PinnedBuf`), two-tier FFI (`extern (sandbox: wasm)` + pure-Grace SFI `std.wasm_sandbox.WasmSandbox` vs `extern (trusted: native)`) with `package.grace` `ffi:` policy, non-escalatable attenuated capability handlers (`env.allow_keys`, `proc.allow_bins`, `net.allow_hosts`, `fs.scoped_dir`), `workspace.grace` workspaces (`grace new --workspace`), BLAKE3 (`std.crypto.blake3_*`) & signature-firewalled definition-level incremental cache (`compiler/incr_cache.grace`), Wasm Component Model (`--emit component` + embedded WIT), and built-in CLI tooling (`grace pkg lock|update|why`, `grace test -k/--seed/--replay`, `grace lint --fix`, `grace bench`, `grace profile`, upgraded `grace audit`).
  - **v0.5.7 Patch Highlights:** Static Linux ELF linking for self-contained C archives without `libc.so.6`, hot/cold x86-64 function and `.rodata` layout, deferred SQLite table loading with on-disk B-tree index seeks and OS-pinned read-only `BEGIN` snapshots, `fs.open_readonly`/`fs.fd_size`/`fs.read_at_into` + zero-copy Linux `getdents64`, and `unused_value` checker warnings. Unreleased hardening adds compile-time opt-in symbolized trap backtraces (`package.grace` `backtrace: .OnTrap` + `GRACE_BACKTRACE=1`, compact `GRACEBT1` symbol table on Linux x64 ELF and macOS/iOS Mach-O with explicit `bt_anchor_ro_id` and `text_end_vaddr` bounds), RFC 5280 CRL + OCSP stapling revocation (`RevocationPolicy.OCSPStaplingCRL`, `verify_crl`, explicit `skew_secs`, TLS-aware `--strict-prod` manifest check), layered per-file `std/rt_*` FFI baseline (`tools/rt_ffi_audit.py` v2), explicit opt-in `HttpServer.with_limits` (`ServerLimits`: body, header, monotonic read timeout across HTTP/1.1, TLS, and HTTP/2, and concurrent connections), and the pre-1.0 [API stability policy](docs/api-stability.md).
  - **v0.5.6 Patch Highlights:** SQLite no longer loses changes at a checkpoint after a commit that made the database smaller, and reads large database files page by page instead of keeping them in memory twice; values move when they are stored; `.clone()`; terminals on Windows; `Thread.detach()`, `fs.file_id()` and `sys.release_memory()`.
  - **v0.5.5 Patch Highlights:** Direct static `.o`/`.obj`/`.a`/`.lib` object and archive linking across Linux/Android ARM64 ELF, macOS/iOS Mach-O (ARM64 & x86-64), and Windows PE/COFF (x86-64 & ARM64) with `{target}` path substitution and Win64 x64 1..16B struct-by-value / callback ABI trampolines, `Vec[T]` element types tracked through every expression with array literals laid out for their destination and mismatched elements rejected, plus `--help` usage output and strict unexpected-argument validation for `grace install`, `grace pkg`, `grace web`, and `grace doc`.
  - **v0.5.4 Patch Highlights:** Bounded `fs.read_head(path, max_bytes)` prefix reads, `Sqlite.open_snapshot(path)` point-in-time read-only snapshots, faster SQLite B-tree loading, in-place incremental B-tree patching for SQLite `INSERT` commits, deferred WAL publication fsync under `synchronous=NORMAL`, serialized concurrent `PRAGMA journal_mode=WAL` transitions, a fix for plain structs dangling when passed to calls, used as method receivers, or returned from `match` arms, element type checking when indexing `Vec[T]` struct fields, and working heading anchors on the site's spec pages.
  - **v0.5.3 Patch Highlights:** Compile-time `include_bytes("path")` binary embedding, 1..16B C ABI by-value integer struct passing/returning on x86-64 and ARM64, direct ELF-64 `.o`/`.a` static linking and `--emit shared` (`.so`) on Linux x86-64, new `std.term` and `std.sandbox` modules plus extended `std.fs`/`std.sys` process APIs, HTTP body bytes/limits/decompression, SSE helpers, `std.net` private IP checks, SQLite pragmas and `:memory:` WAL mode, `Bytes.pop`, flat `Vec` struct/bool layout inference, cross-module nested generic resolution, user struct/enum shadowing of stdlib handle names, Linux ARM64 varargs & Darwin/Windows env/proc capability fixes, and local cross-build release packaging ([RELEASING.md](RELEASING.md)).
  - **v0.5.1–v0.5.2 Patch Highlights:** ARM64 `MOP_CPUID` leaf-0 zeroing, Apple ARM64 C variadic stack ABI, Darwin `.so.N` -> `.dylib` normalization, bounded blanket trait impl resolution (`impl[T: Bound] Trait for T`), kernel-enforced POSIX `openat(..., O_NOFOLLOW)` `fs.dir`/`DirCap`, advisory `fs.lock_file`/`unlock_file` and POSIX `sys.kill`, `grace.lock` v2 SHA-256 content digests with `grace pkg verify`, `grace audit --strict-ffi`, `grace test --filter` + `// @platform(...)` gates, `bootstrap/SHA256SUMS` seed verification, `.github/workflows/ci.yml`, flat-tape `JsonDoc` cursors, `Regex` literal-alt fast path & `find_all_ends`, `BigInt` divide-and-conquer `to_str`, and large-cache allocator reuse.
  - **Foundation from v0.4.x:** Self-hosted MIR optimizer, direct x86-64 & ARM64 codegen, direct ELF/Mach-O/PE linkers (Linux, macOS, Windows, iOS/iOS-sim ARM64, Android ARM64 PIE), `--target web` (SIMD128, `return_call`, SSR/RPC), `--supercompile`, relational (DBM) static verifier, `std.sync`/`std.thread`, `std.prop`/`std.verify`, `std.sqlite`, `std.postgres`, `std.http`/`h2`/`tls`/`ws`, `std.ui`, `std.ann`/`gguf`.
- **Post-v0.5 Exploration (explicitly diagnosed, never silently degraded):** Folder-as-module & package-private defaults, stackless state-machine `ctl` lowering for Wasm32, `i128`/`u128`/`f16` scalar types (`error[post_v05_scalar_type]`), const generics (`Simd[T, const N]`, `error[post_v05_const_generics]`), associated types/consts (`error[post_v05_associated_types]`), `Box[dyn Trait]` owned fat pointers, and `type T = U where ...` alias syntax. Grace's *Zero Silent Cost, Zero Silent Danger* law requires unimplemented syntax to fail closed with an actionable migration hint; `tests/post_v05_diagnostics_tests.grace` enforces this.

#### Post-v0.5 implementation contracts (pending)

| Feature | Required compiler/runtime work | Verification gate |
| --- | --- | --- |
| `i128` / `u128` / `f16` | `VALUE_KIND` + ABI classification (two integer registers / Wasm pair, half-precision scalar), DBM range widening, checked-arith lowering for 128-bit overflow | Differential tests against `bits.mul_u128_hi`, `math.f16_to_f32`/`f32_to_f16` and Python bigint/struct oracles on all three backends |
| Const generics (`Simd[T, const N]`) | Retain const parameters in AST/mono specialization keys, integer value substitution in layout/loop bounds, reject non-power-of-two SIMD widths | Mono cache collision tests + cross-backend SIMD codegen/layout parity |
| Associated types / consts | Trait associated-item table, impl conformance check (`Self::Item` resolves to concrete type), mono substitution in method signatures | Negative conformance tests + generic trait bound propagation |
| `Box[dyn Trait]` | Owned tagged dispatch struct with `__drop`, `Send` propagation and heap allocation; unify tag/vtable ABI with `ref dyn Trait` | Drop-order, provenance and `!Send` tests across targets |
| Wasm32 stackless `ctl` | CPS/state-machine lowering with explicit resume frames, preserving native `ctl` effect/ownership semantics | Native-vs-Wasm differential effect traces |
| `type T = U where ...` | Alias predicate elaboration into refined types and static verifier facts | DBM proof/refutation tests |

See runnable v0.5.7 language showcases in [`examples/`](examples/) (`web_api_server.grace`, `cli_grep_tool.grace`, `ui_and_web_dsl.grace`, `deterministic_sim.grace`, `tailcall_vm.grace`, `wasm_math.grace`, `fullstack_app.grace`, `https_ai_stream_and_ws.grace`, `local_ai_engine.grace`, `native_ui_studio.grace`, and `simd_toml_parser.grace`).
