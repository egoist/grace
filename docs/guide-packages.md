# Guide: Packages & Third-Party Dependencies

Declare packages in `package.grace` at the project root. Grace resolves imports using this manifest and records pinned Git revisions in `grace.lock`.

## Creating an App or Library Package

Scaffold an executable application or reusable library package with `grace new`:

```bash
# Executable app (creates package.grace + src/main.grace)
grace new my_app
cd my_app
grace run

# Reusable library package (creates package.grace + src/lib.grace)
grace new --lib mathkit
```

When you run `grace check`, `grace run`, or `grace build` inside a package directory without passing a file path, Grace automatically reads `entry:` from `package.grace` (defaulting to `src/main.grace`).

## Anatomy of `package.grace`

Every Grace package lives in a directory containing `package.grace`:

```grace
Package {
    name: "my_app"
    version: "0.1.0"
    entry: "src/main.grace"
    caps: [.Stdio, .FsRead, .FsWrite]
    test_caps: [.FsRead, .FsWrite, .Clock, .NetListen]
    deps: {
        "std": Dep { source: .Std, caps: [] }
        "mathkit": Dep { path: "../mathkit" }
        "slug": Dep { github: "egoist/grace-slug", tag: "v0.1.0" }
        "extra": Dep { git: "https://example.com/grace/extra.git", rev: "9f8e7d6c5b" }
    }
}
```

| Field | Description |
|---|---|
| `name` | Package name |
| `version` | Semantic version string |
| `entry` | Default entry file (`"src/main.grace"` for apps, `"src/lib.grace"` for libraries) |
| `caps` | Optional host capability allowlist enforced on `main()` (e.g., `.FsRead`, `.FsWrite`, `.NetListen`, `.NetHttp`, `.Clock`, or `"fs.Read"`). Omitting a required ambient capability fails with `error[undeclared_capability]`. |
| `test_caps` | Additional host capabilities granted only inside `test "..." { ... }` blocks |
| `libs` | Optional list of native system libraries to link (e.g., `["m"]`) |
| `deps` | Map of local import alias (`"slug"`) to `Dep { ... }` source specification |
| `ffi` | Root FFI policy: `.Deny`, `.SandboxWasm`, or `.TrustedNative(["lib"])` |
| `grants` | Transitive dependency grants: `Grant { via: ["a", "b"], caps: [...], ffi: ... }` |
| `arith` | `.Trap` enables checked integer overflow in `grace run` / `grace build` / `grace test` / `grace web build` (`.Wrap` leaves the default wrapping behavior) |
| `hash` | `.Secure` makes the checker reject unkeyed `std.collections` hash containers (`HashMap`, `HashSet`, `StrMap`, `Dict`, `Map[K, V]`, `Set[T]`, `IndexMap[K, V]`, `IndexSet[T]`) with `error[insecure_hash_default]`, directing user code to `std.collections.SecureMap` (`i64 -> i64`, keyed SipHash-1-3) or `std.collections_ext.BTreeMap`/`BTreeSet` |
| `backtrace` | Compile-time opt-in trap diagnostics: `.None` (default: links zero backtrace code, strings, anchor, or symbol table and never reads the environment or frame pointers) or `.OnTrap` (preserves standard frame pointers on x86-64 and ARM64 and checks exact `GRACE_BACKTRACE=1`, gated by `env.allow_keys`, to print up to 32 frames on traps; Linux x64 ELF and macOS/iOS Mach-O embed a compact read-only symbol table for `module.fn (+0xN)` frames bounded by `text_end_vaddr`, while Linux ARM64/Android ELF and Windows PE emit hex return addresses only; unavailable on wasm32) |
| `revocation` | Explicit TLS certificate revocation contract: `.None` (default: zero revocation work, zero network I/O, revoked-but-unexpired certificates accepted), `.OCSPStapling` (server-stapled RFC 6960 response), or `.OCSPStaplingCRL` (stapled OCSP plus caller-provided RFC 5280 CRL DER). Runtime enforcement requires explicit `std.tls.TlsConfig.with_revocation_skew` / `with_crl_der` / `with_prefetched_ocsp_der`; `std.tls` never fetches or caches revocation data implicitly |

Manifests are parsed with a strict token-level AST parser and schema validator: unknown/duplicate/conflicting fields (`caps` + `capabilities`, `entry` + `main`), invalid field value kinds or enum variants, embedded NUL escapes, unterminated strings/comments, and trailing tokens fail closed with `error[manifest_parse]` across all compiler, `pkg`, `lint`, `audit`, and `lsp` commands rather than being skipped as an empty (unrestricted) grant set. `package "name" { ... }` and lowercase `package { ... }` / `workspace { ... }` are accepted as compatibility aliases for `Package { ... }` / `Workspace { ... }`, and `capabilities: [...]` as an alias for `caps: [...]`.

> When `caps` is present, checker-visible host calls in `main` must be granted by `caps`, and calls in `test` by `caps` or `test_caps`. An ordinary function is different: it needs the capability on its effect row, and a manifest grant does not replace that row. The checker-visible non-grant rule is `with env.allow_keys`, `with proc.allow_bins`, `with net.allow_hosts`, and an unmapped `with` handler. Those do not grant a capability the applicable row or grant omitted, and `net.allow_hosts` does not turn `net.Http` into `net.Tcp` or the reverse (`error[unhandled_effect]` on an ordinary function, `error[undeclared_capability]` at `main` or `test`). Pure local handlers like `with MemFs.new()` and `with task.deterministic(seed)` still pass under `caps: []`, while `with fs.scoped_dir(root, read_only)` requires the caller's existing `fs.Read` (or `fs.Read + fs.Write`) capability so it can only attenuate, never escalate. The same grant rule applies to `Dep.caps` and `Grant.caps`: a dependency cannot obtain `Env`, `Process`, `net.Http`, or `net.Tcp` by wrapping the use in an attenuation handler.

### Explicit certificate revocation policy (v0.5.7)

`revocation:` is a declarative, fail-closed production guardrail (invalid enum values fail with `error[manifest_parse]`). `grace audit` prints `[MANIFEST] revocation: .None | .OCSPStapling | .OCSPStaplingCRL` and a `hint[revocation_policy]` explaining the runtime opt-in. Under `grace audit --strict-prod`, whenever the audited program transitively imports `std.tls` or `std.http`, **both** an omitted `revocation:` field and an explicit `revocation: .None` fail closed with `error[strict_prod]: missing production guardrail: \`revocation: .OCSPStapling | .OCSPStaplingCRL\``; for non-TLS programs, omitted and explicit `.None` behave identically (zero cost, non-fatal hint). Neither the manifest nor `std.tls` fetches OCSP/CRL responders or maintains an implicit cache: the caller explicitly supplies DER snapshots (e.g. from a caller-owned TTL cache), sets `skew_secs` (default `0`, max `86400`), and opts in via `TlsConfig.with_revocation_skew(RevocationPolicy.OCSPStaplingCRL, skew_secs).with_crl_der(crl_der)` (with optional fallback `with_prefetched_ocsp_der(ocsp_der)`, which never masks a server-stapled revocation); see [SECURITY.md](../SECURITY.md).

### Least-privilege dependency grants (v0.5.5)

A dependency can only restrict, never escalate, the root manifest's permissions:

```grace
Package {
    name: "my_app"
    version: "0.1.0"
    entry: "src/main.grace"
    caps: [.FsRead, .FsWrite]
    ffi: .SandboxWasm
    deps: {
        "mathkit": Dep { path: "../mathkit", caps: [.FsRead], ffi: .Deny }
    }
    grants: [
        Grant { via: ["mathkit", "codec"], caps: [.FsRead], ffi: .SandboxWasm }
    ]
}
```

- `Dep.caps` restricts ambient host effects declared by that direct dependency's modules (`error[undeclared_capability]`). Omitting `caps` leaves the dependency unconstrained by a dep-specific list; `caps: []` forbids all ambient effects. Root-package submodules (`src/*.grace`) are governed by root `caps` / `test_caps` and enclosing `with` handlers, never by dependency grants.
- `Dep.ffi` restricts `extern` declarations in that dependency to `.Deny`, `.SandboxWasm`, or specific `.TrustedNative(["lib"])` libraries (`error[ffi_policy_denied]`), intersected with the root `ffi:` policy. Omitting `Dep.ffi` defaults to `.Deny`. Under `.TrustedNative([...])`, every linked library must appear in both root and dependency allowlists, `.TrustedNative([])` denies all native FFI, and unannotated `extern "C"` blocks without a library name are rejected.
- `Grant.via` grants capabilities and FFI to transitive dependencies by their full dependency chain (e.g. `["mathkit", "codec"]`). Any transitive dependency without a matching root `Grant` fails closed with zero ambient capabilities (`caps: []`) and `ffi: .Deny`. Under `grace audit --strict-prod`, **every hop** of each granted path must be declared in its parent manifest and content-pinned in `grace.lock` under its slash-chain alias (e.g. `foreign/trans/leaf`) with a matching installed sha256 digest, and git dependencies must pin a 40-character commit SHA (`error[grant_lock_attestation]`, with `hint[grant_lock_attestation]` pointing to `grace pkg lock`).
- **Grant topology check (`error[grant_graph_mismatch]`):** `grace pkg verify`, `grace pkg lock`, and `grace audit --strict-prod` parse the real top-level `use <pkg>` imports across all `.grace` sources of the root and installed dependencies (ignoring comments, strings, `std.*` and local submodules) and require **every** actual transitive cross-package import edge to have an exact-chain `Grant.via` — including pure transitive dependencies, which still declare `Grant { via: [...], caps: [], ffi: .Deny }` (direct root dependencies are governed by `Dep.caps` / `Dep.ffi`). `grace audit --strict-prod`, `grace pkg verify --grant-graph`, and `grace pkg lock --grant-graph` additionally reject declared-but-never-imported `Grant.via` hops. `hint[grant_graph_mismatch]` tells you to remove unused grants or add the missing grant/`use` import and re-run `grace pkg lock`. This is a static manifest/lock/source cross-check, not a runtime call-graph proof; simple projects without grants or external dependencies incur no extra work.

> Local aliases prevent global name collisions: if two dependencies share a repo name, give each its own alias in `deps` (or pass `--as <alias>` to `grace add`).

## Adding Local Path Dependencies

For monorepos, workspaces, or sibling libraries on disk, add a relative or absolute path dependency:

```bash
grace add ../mathkit
# or with a custom import alias:
grace add ../mathkit --as mk
```

Grace records `"mathkit": Dep { path: "../mathkit" }` in `package.grace`, verifies the directory exists, and updates `grace.lock`. Edits to imported source files in `../mathkit` take effect on the next `grace run` or `grace build`.

## Adding Third-Party Git & GitHub Packages

Any public or private Git repository containing a `package.grace` (or `src/lib.grace` / `lib.grace`) is a valid Grace package — zero central registry required:

```bash
# GitHub shorthand (expands to https://github.com/owner/repo.git)
grace add github:owner/grace-slug --tag v0.2.0

# Pin to a branch, commit SHA, or custom alias
grace add github:owner/grace-http-router --branch main --as router
grace add https://git.example.com/team/crypto-extra.git --rev a1b2c3d4 --as cextra
```

### How Fetching & `grace.lock` Work

1. `grace add` appends the dependency to `package.grace` and runs `grace install`.
2. `grace install` clones each Git dependency into `$GRACE_CACHE_DIR/pkgs/<alias>-<hash>`, checks out the requested `--tag` / `--branch` / `--rev` (or the exact commit already pinned in `grace.lock`), and writes the full resolved commit SHA to `grace.lock`.
3. Commit both `package.grace` and `grace.lock` to version control. On another machine or in CI, running `grace install` checks out the **exact pinned commits** recorded in `grace.lock`.

## Importing From Packages

Once declared in `package.grace` (and installed via `grace install` / `grace add`), import a package root or any of its submodules directly by its alias:

```grace
// Root module (`<dep>/src/lib.grace` or `entry` from dep's `package.grace`)
use mathkit

// Submodule (`<dep>/src/stats.grace` or `<dep>/src/stats/mod.grace`)
use mathkit.stats

// Selective & aliased imports work identically to `std.*`
use slug.{slugify as to_slug}
use mathkit.{Vec2}
```

### Module Resolution Order

Given `use foo` or `use foo.bar` inside a file:

1. **`std.*`** — resolved from the compiler's embedded standard library.
2. **Declared `package.grace` dependencies** — if `foo` matches a key in the nearest `package.grace`'s `deps`, resolves inside that dependency's directory (`entry` / `src/lib.grace` / `lib.grace` for root; `src/bar.grace` / `src/bar/mod.grace` / `bar.grace` for submodules). Dependencies can have their own `package.grace` for transitive imports!
3. **Project modules** — `<pkg_root>/src/foo/bar.grace` or `<pkg_root>/foo/bar.grace`, then paths relative to the current file.

Dependency resolution is strictly confined to each dependency's own directory (the tree whose digest `grace.lock` records), with symlinks followed via canonical real paths:

- **Relative & project-module imports (step 3):** inside a dependency, the working directory is never searched, and any match must have a real path strictly inside that dependency's directory (`error[module_not_found]` otherwise).
- **Declared `deps:` entrypoints, submodules, and manifests (step 2):** `entry:`, default entrypoints (`src/lib.grace`, `lib.grace`, etc.), `dep.submod` files, and the dependency's `package.grace` itself must all resolve inside `dep_dir` (blocking `../`, absolute paths, and outward symlinks; an escaping `package.grace` fails with `error[manifest_parse]`).
- **Bounded manifest discovery:** a manifest-less dependency never climbs above its own directory to read an enclosing package's `package.grace`, so it cannot inherit sibling `deps:` or have its own local modules hijacked by the root project's `deps:`.
- **Module cache isolation:** non-`std.*` imports always run full path resolution and confinement before deduplicating by canonical real path, and dependency modules use disambiguated canonical keys/symbol prefixes so root and sibling dependencies with identical `use` names (`helper`, `main`, etc.) never leak into or shadow one another.
- **Compile-time includes:** `include_str(...)` and `include_bytes(...)` inside a dependency never probe the working directory or accept absolute paths, and require the resolved real path to lie inside the dependency directory (`error[include_str_confined]` / `error[include_bytes_confined]` or `*_missing`). Root-package `include_str`/`include_bytes` behavior is unchanged.

### How dependencies affect the build cache

Grace parses the reachable module graph, including imported package sources. A change to a dependency’s implementation or an embedded file changes the whole-program cache key, even when its public signatures stay the same.

- `grace check` looks up a successful, diagnostic-free check after parsing. A hit restores the function and proof counts.
- Native builds perform semantic checks before looking up the complete executable. A hit skips MIR lowering, optimization and linking. Changing only `-o` can reuse the executable.

Set `GRACE_CACHE_TRACE=1` to see hits on standard error. See [Builds and caching](./guide-build.html) for cache locations and options.

## Managing Dependencies CLI Reference

| Command | Action |
|---|---|
| `grace new [--lib \| --workspace] <name>` | Scaffold a new app (`src/main.grace`), library (`src/lib.grace`), or multi-package workspace (`workspace.grace`) |
| `grace add <spec> [--as a] [--tag t \| --branch b \| --rev sha]` | Add a path, `github:owner/repo`, or Git URL dependency, fetch it, and update `grace.lock` |
| `grace install` | Fetch & verify all dependencies from `package.grace` honoring pinned commits in `grace.lock` |
| `grace remove <alias>` | Remove a dependency from `package.grace` and update `grace.lock` |
| `grace pkg list` | Display all declared dependencies, sources, refs, and pinned commit SHAs |
| `grace pkg lock [--grant-graph]` | Regenerate `grace.lock` with content hashes (fail closed on uncovered transitive imports; `--grant-graph` also rejects unused `Grant.via`) |
| `grace pkg verify [--grant-graph] [dir]` | Verify every locked dependency's on-disk `.grace` source digest against `grace.lock` and check the `Grant.via` import topology |
| `grace pkg update` | Refresh dependencies and update `grace.lock` |
| `grace pkg why <alias>` | Explain why a dependency is present in the manifest / workspace |

`grace install --help` and `grace pkg --help` print usage without changing anything. `grace install` rejects unknown arguments.

## Publishing Your Own Grace Package

To publish a tagged release, follow these steps.

1. Run `grace new --lib my_pkg` and export your public API from `src/lib.grace` (and optional submodules under `src/*.grace`) using `pub` + `//!` / `///` doc comments.
2. Verify with `grace test src/lib.grace` and preview docs with `grace doc src --serve`.
3. Push to GitHub and tag a release (`git tag v0.1.0 && git push --tags`). Anyone can now install it with `grace add github:you/my_pkg --tag v0.1.0`.
