# Welcome to Grace

Grace compiles systems programs, command-line tools, servers and web applications. Its compiler and runtime are written in Grace. Native builds target x86-64 and ARM64 on Linux, macOS and Windows. WebAssembly outputs include standalone numeric modules and browser applications.

## Get the compiler

For a packaged version, choose an archive for your host from [GitHub Releases](https://github.com/egoist/grace/releases). Check `grace --version` and `grace --help` to see which commands your release provides.

To use the compiler described in this checkout, start with Git, a POSIX shell, gzip and standard shell utilities. The script selects a compressed native compiler seed for your host. On Windows, use a compatible shell such as Git Bash.

```sh
git clone https://github.com/egoist/grace.git
cd grace
sh bootstrap/build.sh
export PATH="$PWD/build:$PATH"
grace --version
```

The path setting lasts for this shell session. To compare successive compiler builds and run the verification suite, use `sh bootstrap/build.sh --verify`. The [build guide](./guide-build.md) explains native seeds, target requirements and cross-testing.

## Run your first program

Save this file as `main.grace`. A program starts at `main`. A test runs when you ask the compiler to build a test runner.

```grace
use std.str

fn greet(name: str) -> str {
    "Hello, $name!"
}

fn main() {
    println(greet("Grace"))
}

test "greets by name" {
    assert greet("Ada") == "Hello, Ada!"
}
```

```sh
grace check main.grace
grace run main.grace
grace test main.grace
grace build main.grace --release -o hello
```

`grace check` reports diagnostics without producing a binary. `grace run` prints `Hello, Grace!` and `grace test` runs the assertion. The last command creates an optimized executable named `hello` or `hello.exe` on Windows.

## Create a package

```sh
grace new myapp
cd myapp
grace run
```

`grace new` writes a `package.grace` manifest and a `src/main.grace` entry point. Use `grace run -- arg1 arg2` to pass arguments to the program. See [packages and dependencies](./guide-packages.md) for local modules, Git dependencies and the lockfile.

## Pick a guide

| Goal | Guide |
| --- | --- |
| Learn the syntax and type system | [Language tour](./tour.md) |
| Write Grace with an AI coding agent | [AI coding guide](./guide-ai.md) |
| Port code or habits from Rust or Zig | [Migrating from Rust and Zig](./from-rust-zig.md) |
| Manage owned values, references, split borrows and arenas | [Ownership and borrowing](./ownership.md) |
| Declare capabilities, handle errors and schedule deterministic tasks | [Effects and concurrency](./effects.md) |
| Embed text files and use tagged literals | [Compile-time features](./comptime.md) |
| Understand bounds proofs, contracts and checked arithmetic | [Static verification](./verification.md) |
| Work with tail calls, traits, foreign functions or WebAssembly | [Systems programming](./systems.md) |
| Build a command-line application | [CLI tools](./guide-cli.md) |
| Read and write JSON, TOML and YAML | [Data formats](./guide-data.md) |
| Bind parameters, run transactions and choose a database | [SQLite and PostgreSQL](./guide-databases.md) |
| Serve HTTP or use a client | [HTTP and networking](./guide-http.md) |
| Render HTML or build a browser interface | [HTML and web UI](./guide-web-ui.md) |
| Build a GTK 4 or AppKit application | [Desktop UI](./guide-native-ui.md) |
| Run tests, inspect diagnostics and generate API docs | [Testing and tools](./guide-testing.md) |
| Inspect MIR, use the cache or build for another machine | [Builds and cross-compilation](./guide-build.md) |
| Review pre-1.0 compatibility, tiers and deprecation rules | [API stability and deprecation](./api-stability.md) |

Desktop `std.ui` targets Linux and macOS. Windows desktop UI is deferred. Native Windows builds are available for programs that do not import `std.ui`.

Browse the [standard library overview](../STDLIB.md) to choose a module, the [API reference](./std/INDEX.md) for signatures and the [language grammar](../GRACE.md) for formal syntax.
