# Comptime & Compile-Time Metaprogramming

Grace validates tagged literals, embeds resources and folds supported constants and static markup during compilation. A separate `--supercompile` mode can evaluate a closed program at build time.

## What Runs at Compile Time in Grace

| Mechanism | Syntax / Flag | What Happens at Compile Time |
|---|---|---|
| Compile-time functions & blocks | `comptime fn`, `comptime { ... }` | Parses and checks the code, then lowers expressions through the normal optimization pipeline |
| Compile-time constants | `const NAME: T = expr` | Evaluates supported integer and string constants for use in MIR |
| File embedding | `include_str("path")`, `include_bytes("path")` | Reads text (`str`) or binary data (`Bytes`), embeds it in `.rodata` and records the content digest for cache lookup |
| Validated tagged literals | `re"..."`, `sql"..."` | Checks regex delimiters and escapes, and rejects variable interpolation inside single-quoted SQL text |
| Static HTML folding | `html { ... }` | Combines static markup into a single literal and checks HTML void elements |
| Whole-program evaluation | `grace build --supercompile` | Can emit a small Linux x86-64 ELF that replays captured output and exit status |

## 1. `comptime` Functions, Expressions & `const` Folding

Use `const` for supported constant arithmetic, bit expressions and strings. Grace also accepts `comptime fn`, `comptime expr` and `comptime { ... }`. These expressions go through ordinary MIR lowering and optimization. A `comptime` annotation alone does not guarantee that the compiler will evaluate a function call.

```grace
comptime fn factorial(n: i64) -> i64 {
    if n <= 1 { return 1 }
    n * factorial(n - 1)
}

const PAGE_SIZE: i64 = 4096
const BUF_BYTES: i64 = PAGE_SIZE * 4
const FLAG_MASK: i64 = (1 << 16) - 1

fn main() -> i64 {
    let f5 = comptime factorial(5)
    let slots = comptime { 64 * 8 }

    assert f5 == 120
    assert slots == 512
    assert BUF_BYTES == 16384
    assert FLAG_MASK == 65535
    0
}
```

Use `const` for immutable constants. Use `static` or `static mut` when the module needs storage that persists across calls.

## 2. Compile-Time File Embedding (`include_str` & `include_bytes`)

For `include_str("relative/path")` and `include_bytes("relative/path")`, the compiler first checks the working directory, then the directory containing the source file. `include_str` embeds UTF-8 text as a `str`; `include_bytes` embeds arbitrary binary data (including interior NUL bytes, compressed assets, or images) into `.rodata` and evaluates to an owned `Bytes` buffer. Reading either at runtime requires no `fs.Read` effect or external asset file.

The self-hosted compiler uses `include_str` in `compiler/embedded.grace` to bundle the standard library, including the Grace runtime modules selected for each target.

```grace
// Place package.grace next to this source file when compiling.
pub const MANIFEST: str = include_str("package.grace")
pub const RAW_MANIFEST: Bytes = include_bytes("package.grace")

fn main() -> i64 {
    assert MANIFEST.contains("Package")
    assert RAW_MANIFEST.len() == MANIFEST.len()
    0
}
```

### Cache invalidation

During parsing, Grace records the path and SHA-256 digest of each included file. Both the post-parse check cache and the post-check native executable cache use this information. Editing embedded text or binary bytes changes the whole-program key, even when the source files and file size stay unchanged. A missing include produces `error[include_str_missing]` or `error[include_bytes_missing]` before either lookup.

## 3. Compile-Time Validated Tagged Literals (`re"..."` & `sql"..."`)

Grace supports tagged string literals that are **checked statically by the compiler** before your program ever runs:

### Regex Literals (`re"..."`)

Regex syntax errors (unclosed `[...]` character classes, unmatched `(` / `)` groups, trailing `\` escapes) are caught at compile time with `error[invalid_regex]`:

```grace
use std.regex.{Regex}

fn main() -> i64 {
    let slug_pat = re"^[a-z0-9]+(-[a-z0-9]+)*$"
    let slug_re = Regex.compile(slug_pat)

    assert slug_re.is_match("grace-lang-02")
    assert !slug_re.is_match("Invalid Slug!")
    0
}
```

Invalid regex syntax halts compilation immediately:

```grace
// Compile error: `error[invalid_regex]: unclosed character class `[` in regex literal`
fn bad_regex() {
    let _ = re"[unclosed"
}
```

### SQL Literals (`sql"..."`)

The compiler rejects `$var` interpolation inside single-quoted SQL text with `error[sql_injection]`. This check covers a specific interpolation pattern. The literal does not bind parameters or execute a query. See the [database guide](./guide-databases.html) for passing values separately to the driver.

```grace
fn build_query() -> str {
    sql"SELECT id, name FROM users WHERE role = $1"
}

fn main() -> i64 {
    assert build_query().contains("SELECT")
    0
}
```

Attempting to splice an interpolated variable inside single quotes fails statically:

```grace
// Compile error: `error[sql_injection]: interpolated variable inside SQL string quote risks SQL injection`
fn bad_sql(user: str) {
    let _ = sql"SELECT * FROM users WHERE name = '$user'"
}
```

## 4. Compile-Time View Folding (`html { ... }`)

The [`html { ... }` View DSL](./guide-web-ui.html) checks that HTML void elements have no children. For example, `br { "oops" }` produces `error[void_html_children]`.

During MIR lowering, a fully static view becomes one string literal. A dynamic view uses a builder with coalesced static fragments and escaped text interpolations.

```grace
fn hero_banner() -> str {
    // Folds into one string literal.
    html {
        header#top.hero {
            h1 { "Grace" }
            p { "Zero runtime allocation." }
        }
    }
}

fn main() -> i64 {
    assert hero_banner() == "<header id=\"top\" class=\"hero\"><h1>Grace</h1><p>Zero runtime allocation.</p></header>"
    0
}
```

## 5. Whole-Program Compile-Time Residualization (`--supercompile`)

Use `grace build app.grace --supercompile -o app` on a Linux x86-64 host targeting Linux x86-64. **Use this mode only with trusted code.** It can run the compiled program during the build.

Grace first creates a native executable. It examines user modules for effects and external inputs. An ineligible program, such as one that reads `sys.argc()`, keeps its native executable. If the analysis accepts the program, Grace runs it once and captures its output and exit status.

When standard error is empty and the exit status is between 0 and 125, the compiler can replace the executable with a small ELF that writes the captured standard output and exits with that status. For example, a program that prints between 1 and 127 bytes and exits with status 0 needs 142 bytes of ELF headers and code plus the output. Larger payloads and other exit statuses can change the size. If evaluation fails, Grace keeps the native executable.

See [Builds, Caching, Supercompile & Cross-Compilation](./guide-build.html#effect-verified-supercompiler-supercompile).

## 6. Staged Reflection, `@derive`, `@tag_literal` & `@budget`

Grace supports pure staged metaprogramming built on top of `comptime`:

- **Post-monomorphization generic type reflection (`comptime for` & `val.(field)`):** Unroll struct fields at monomorphization time across generic type parameters `[T]` to write zero-overhead encoders, serializers, and mappers in plain Grace:
  ```grace
  pub fn count_fields[T](val: T) -> i64 {
      var n: i64 = 0
      comptime for f in Type.fields(T) {
          let _ = val.(f)
          n += 1
      }
      n
  }
  ```
  The concrete struct argument is resolved at the generic instantiation site, so the generic function may live in a different module from the struct (including when both modules declare a type with the same short name). Qualified iterator forms such as `Type.fields(models.Model)` resolve through module aliases; non-public or unresolved types fail closed. `Type.fields(...)` is a `comptime for` iterator, not a general runtime expression.
- **Declarative `@derive(...)`:** Built-in derives for `Eq`, `Ord`, `Hash`, `Clone`, `Debug`, `Display`, `Default`, `Json`, `Pack`, `SoA` (synthesizing columnar `<Name>SoA` structs), and `Abi.C`.
- **`@derive(Clone)`** makes a `clone` that copies every field or payload deeply: vectors, maps, `Option`s, tuples, and other structs and enums with a `clone`. A field whose type owns something but has no `clone` is `error[missing_clone]`. It also works on generic types (`@derive(Clone) struct Page[T] { rows: Vec[T] }`); the other derives need a type without parameters. See [Copying a Value](./ownership.html#copying-a-value-with-clone).
- **User-defined `@tag_literal("...")` & `.rodata` regex bytecode:** Custom compile-time tagged string handlers plus zero-alloc `.rodata` regex bytecode matching for `re"...".is_match(s)`.
- **Bounded execution (`@budget(max_steps: N, max_allocs: M)`):** Enforce compile-time/runtime loop step budgets (trapping `budget_exceeded` on overrun).

### Current Implementation Status (v0.5.0)

| Feature | Status |
|---|---|
| `const` integer and string folding | Implemented in the compiler |
| `include_str("path")` | Embedded during parsing and tracked in caches |
| `re"..."` (`.rodata` bytecode `.is_match`) and `sql"..."` | Implemented with `invalid_regex` and `sql_injection` checks |
| Fully static `html { ... }` | Folded to a literal during lowering |
| `--supercompile` | Available on Linux x86-64 for eligible programs |
| `comptime for Type.fields(T)` & `val.(field)` | Implemented for both concrete and post-monomorphization generic types |
| `@derive(Eq, Ord, Hash, Clone, Debug, Display, Default, Json, Pack, SoA, Abi.C)` | Implemented in `compiler/derive.grace` |
| `@tag_literal("tag")` & `@budget(max_steps: N, max_allocs: M)` | Implemented in parser, derive expander, and MIR lowering |

Next: dive into Grace's zero-GC memory model in [Ownership, Borrows, Arenas & Resource Tiers](./ownership.html).
