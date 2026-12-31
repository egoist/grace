# Guide: Testing, Diagnostics & `grace doc`

Grace ships an integrated developer toolchain inside the single `grace` binary: native tests, deterministic simulation testing, a built-in API documentation generator, formatter, linter, capability auditor, REPL, and Language Server.

## Native Tests (`grace test`)

Write `test "description" { ... }` blocks right alongside your code or in dedicated `tests/*.grace` files. Every test block is compiled to native machine code and executed directly:

```grace
use std.math

fn clamp(x: i64, lo: i64, hi: i64) -> i64 {
    if x < lo { return lo }
    if x > hi { return hi }
    x
}

test "clamp bounds values cleanly" {
    assert clamp(-5, 0, 10) == 0
    assert clamp(5, 0, 10) == 5
    assert clamp(42, 0, 10) == 10
    assert math.gcd(18, 24) == 6
}
```

Run all tests in a file:

```bash
grace test tests/my_tests.grace
grace test tests/my_tests.grace --filter "clamp"   # only test blocks whose name contains "clamp"
```

`--filter SUBSTR` (or `--filter=SUBSTR`) compiles only the matching `test "..."`
blocks and reports `N filtered` in the summary. Filtered and unfiltered test
runners use separate cache entries.

### Platform-gated tests

A test file that depends on a specific OS or architecture can declare a directive in its header comment:

```grace
// @platform(linux-x64)
```

Supported values are `linux`, `macos`, `windows`, or `<os>-<arch>` such as `linux-x64`, `macos-arm64`, and `windows-x64` (`arm64`/`aarch64` and `x64`/`x86_64` are treated as equivalent). Comma-separated lists such as `// @platform(macos, linux)` match any listed target. On a non-matching host, `grace test` prints `skipped: <file> (requires <spec>; host <os>-<arch>)` and exits 0 instead of compiling platform-specific code.

## Generating API Documentation (`grace doc`)

Grace parses `//!` module-level doc comments and `///` item-level doc comments straight from your AST, extracting exact signatures, algebraic effect rows (`with ...`), `must` obligations, `throws` clauses, and DBM `requires` preconditions.

### Documenting a Module

```grace
//! Key-value storage helpers (`app.store`).
//!
//! All disk operations are explicitly gated by `fs.Read` / `fs.Write`.

use std.fs

/// Storage configuration record.
pub struct StoreConfig {
    pub path: str,
}

impl StoreConfig {
    /// Creates a new configuration pointing at `path`.
    pub fn new(path: str) -> StoreConfig {
        StoreConfig { path: path }
    }
}

/// Reads the raw store payload from disk.
pub fn load_store(cfg: StoreConfig) -> str with fs.Read {
    fs.read_text(cfg.path)
}
```

### Running `grace doc`

```bash
# Generate a complete searchable HTML documentation site
grace doc src -o docs --title "My Package" --prefix "mypkg."

# Generate and preview live in your browser
grace doc src --serve --port 8090

# Generate GitHub-flavored Markdown (INDEX.md + <mod>.md)
grace doc src -o docs_md --format md

# Generate structured JSON (docs.json) for tooling / LLMs
grace doc src -o docs_json --format json

# Include private (non-pub) items
grace doc src --private
```

Every generated HTML site includes:

- Instant client-side symbol search (`search-index.json`) across names, signatures, doc comments, and effect capabilities.
- Syntax-highlighted Grace signatures with capability badges (`with fs.Read`), `must`, `throws`, and `requires` tags.
- Clean raw `.grace` source mirrors alongside every module page.

The entire [Grace Standard Library API Reference](../std/index.html) (26 modules, 500+ documented types, methods, and functions) is generated in ~8 ms by `grace doc std`.

## Formatting, Linting, Auditing, REPL & LSP

| Command | Purpose |
|---|---|
| `grace fmt file.grace` | Canonical 4-space formatter (`--check` for CI verification) |
| `grace lint file.grace` | Static semantic checks & style lints |
| `grace audit file.grace` | Inventories every `effect`, capability-requiring function, and `extern` FFI block |
| `grace check file.grace` | Fast parse + type/borrow/effect/DBM verification with exact source spans |
| `grace repl` | Interactive native-compiled Grace REPL |
| `grace lsp` | JSON-RPC 2.0 Language Server for editor diagnostics & navigation |
