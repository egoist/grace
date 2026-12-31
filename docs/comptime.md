# Comptime & Compile-Time Metaprogramming

Grace validates tagged literals, embeds resources and folds supported constants and static markup during compilation. A separate `--supercompile` mode can evaluate a closed program at build time.

## What Runs at Compile Time in Grace

| Mechanism | Syntax / Flag | What Happens at Compile Time |
|---|---|---|
| Compile-time functions & blocks | `comptime fn`, `comptime { ... }` | Parses and checks the code, then lowers expressions through the normal optimization pipeline |
| Compile-time constants | `const NAME: T = expr` | Evaluates supported integer and string constants for use in MIR |
| File embedding | `include_str("path")` | Reads text, embeds it as a literal and records the content digest for cache lookup |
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

## 2. Compile-Time File Embedding (`include_str`)

For `include_str("relative/path")`, the compiler first checks the working directory, then the directory containing the source file. It embeds the text as a literal. Reading the literal at runtime requires no `fs.Read` effect or external asset file.

The self-hosted compiler uses this mechanism in `compiler/embedded.grace` to bundle the standard library, including the Grace runtime modules selected for each target.

```grace
// Place package.grace next to this source file when compiling.
pub const MANIFEST: str = include_str("package.grace")

fn main() -> i64 {
    assert MANIFEST.contains("Package")
    0
}
```

### Cache invalidation

During parsing, Grace records the path and SHA-256 digest of each included file. Both the post-parse check cache and the post-check native executable cache use this information. Editing embedded text changes the whole-program key, even when the source files and text length stay unchanged. A missing include produces `error[include_str_missing]` before either lookup.

## 3b. User-Defined Tagged Literals (`@tag_literal` + Bounded CTFE)

Define a `pub comptime fn` handler and bind it to a tag name with `@tag_literal`:

```grace
use std.str

@tag_literal("upper")
@budget(max_steps: 5000, max_allocs: 64)
pub comptime fn upper_tag(s: str) -> str {
    return s.to_upper()
}

fn main() {
    println(upper"hello grace") // prints HELLO GRACE; no runtime work
}
```

The handler is evaluated by a bounded AST interpreter (`compiler/ctfe.grace`)
before type checking and native lowering. It supports `let`/`var`, assignment and
compound assignment, `if`/`while`/`return`, integer and boolean operators, and
pure `str` helpers (`len`, `to_upper`, `to_lower`, `trim`, `slice`, `contains`,
`starts_with`, `ends_with`, `replace_all`, `find`, `find_from`, `byte_at`,
`concat`, `eq`, `from_i64`).
Handlers may also call auxiliary `comptime fn` helpers (scoped local frames,
recursion depth limit 32); only functions explicitly marked `comptime` are
callable at compile time. `@budget(max_steps: N, max_allocs: M)` caps interpreter
work; exceeding it emits `ctfe_budget_exceeded`. Unknown tags emit
`unknown_tag_literal`, and string interpolation is not allowed in custom tagged
literals. Host I/O, foreign calls, and mutable globals are unavailable at
compile time.

Custom handlers also work inside `const` declarations and compile-time tables:
`const PREFIX = upper"api"` and `const ROUTE_IDS = [route_id(1), route_id(2)]`
(where `route_id` is a `comptime fn` returning `i64`) are folded before MIR
lowering. `const` arrays currently support integer/byte elements only; string
tables should use a `b"...\0..."` byte blob.

## 2b. Compile-Time AST Macros (`@ast_macro("name")`)

A `comptime fn` annotated with `@ast_macro("name")` becomes a **module-level code
generator**. Invoking `name"..."` at module top level evaluates the handler with
the bounded CTFE interpreter, parses its returned string as Grace source, and
splices the resulting declarations into the module AST before type checking:

```grace
use std.str

@ast_macro("emit")
@budget(max_steps: 20000, max_allocs: 256)
pub comptime fn emit_tag(spec: str) -> str {
    let c = str.find(spec, ",")
    let a = str.trim(str.slice(spec, 0, c))
    let b = str.trim(str.slice(spec, c + 1, str.len(spec)))
    var out = "const ROUTE_COUNT: i64 = 2\n"
    out = out + "fn route_" + a + "() -> str { return \"/" + a + "\" }\n"
    out = out + "fn route_" + b + "() -> str { return \"/" + b + "\" }\n"
    return out
}

emit"users,orders"
```

This enables compile-time route tables, scaffolded declarations, and declarative
module wiring without external code generators. `@budget` applies to macro
handlers as well; output is capped at 64 KiB and at most 64 expansions per
module. Unknown top-level tags emit `unknown_ast_macro`, and invoking an
`@ast_macro` inside an expression or function emits
`ast_macro_top_level_only`. Generated declarations are ordinary Grace items;
they cannot themselves contain `@ast_macro` invocations or `@derive` / `comptime for`.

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

## 6. Full Language Spec: Staged Reflection, `@derive` & `@tag_literal`

The [Grace Language Specification](../grammar.html) (Section 10) and [Architecture Spec](../spec.html) (Pillar 8) define the full staged metaprogramming model that builds on top of `comptime`:

- **Compile-time type reflection (`comptime for` & `val.(field)`):** Unroll struct fields at monomorphization time to write zero-overhead generic encoders, ORM mappers, CLI parsers, and SoA layouts in plain Grace:
  ```grace
  // Spec syntax (GRACE.md Section 10 — planned full staged CTFE evaluator)
  pub fn encode_json_object[T](val: T, mut out: Bytes) {
      out.push_byte(b'{')
      comptime for i, field in Type.fields(T) {
          comptime if i > 0 { out.push_byte(b',') }
          out.push_str(comptime "\"${field.name}\":")
          std.json.encode_into(val.(field), mut out)
      }
      out.push_byte(b'}')
  }
  ```
- **Declarative `@derive(...)`:** Built-in and library derives for `Eq`, `Ord`, `Hash`, `Clone`, `Display`, `Default`, `Json`, `Pack`, `Sql.Row`, `Http.Api`, `Cli`, `SoA`, and `Abi.C`.
- **User-defined hygienic `@tag_literal("...")`:** Custom compile-time string parsers (`@tag_literal("re") pub comptime fn compile_regex(...)`) with resource budgets (`@budget(max_steps: ..., max_allocs: ...)`).

### Current Implementation Status

| Feature | Status |
|---|---|
| `const` integer and string folding | Implemented in the compiler |
| `include_str("path")` | Embedded during parsing and tracked in both whole-program caches |
| `re"..."` and `sql"..."` | Implemented with `invalid_regex` and `sql_injection` checks |
| Fully static `html { ... }` | Folded to a literal during lowering |
| `--supercompile` | Available on Linux x86-64 for eligible programs |
| `comptime fn` and `comptime { ... }` | Parsed, checked and optimized through MIR |
| `@derive`, `comptime for` and `Type.fields(T)` struct-field reflection | Implemented in `compiler/derive.grace` |
| Bounded CTFE interpreter, custom `@tag_literal("name")` / `@budget(max_steps, max_allocs)` | Implemented in `compiler/ctfe.grace` (pure string/integer/bool subset; no host I/O); `val.(field)` syntax remains roadmap |

Next: dive into Grace's zero-GC memory model in [Ownership, Borrows, Arenas & Resource Tiers](./ownership.html).
