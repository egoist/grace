# Guide: Building Native CLI Tools

Grace compiles CLI utilities into fast, zero-dependency single binaries (~30ms release compile, instant startup, ~1–2 MiB RSS) with built-in argument parsing, POSIX extended regex, recursive directory walking, glob filtering, and TTY-aware ANSI colors.

## Declarative Argument Parsing (`std.cli`)

Import `Cli` from [std.cli](../std/cli.html) to declare boolean flags, value options with defaults, positional arguments, and automatic `--help` / `--version` output:

```grace
use std.str
use std.fs
use std.sys
use std.cli
use std.cli.{Cli}
use std.regex.{Regex}

fn main() -> i64 {
    var cmd = Cli.new("ggrep", "0.2.6", "Fast native regex file search")
    cmd.opt("glob", "g", "*.grace", "Only scan files matching glob")
    cmd.flag("line-number", "n", "Print 1-based line numbers")
    cmd.flag("count", "c", "Print match count per file")

    cmd.strict(true)
    if !cmd.parse() {
        eprintln(cmd.errors())
        return 2
    }
    if cmd.wants_help() {
        println(cmd.help_text())
        return 0
    }
    if cmd.wants_version() {
        println(cmd.version_text())
        return 0
    }
    if cmd.pos_count() < 1 {
        eprintln("error: missing search pattern")
        return 2
    }

    let pattern = cmd.pos(0)
    let root = if cmd.pos_count() >= 2 { cmd.pos(1) } else { "." }
    let glob = cmd.get("glob")
    let show_line = cmd.has("line-number")
    let count_only = cmd.has("count")

    let re = Regex.compile(pattern)
    if !re.is_valid() {
        eprintln("error: invalid regex `$pattern`")
        return 2
    }

    let files = fs.walk_dir(root)
    var total_matches: i64 = 0
    for path in files {
        if !fs.glob_match(glob, path) { continue }
        let lines = fs.read_lines(path)
        var file_hits: i64 = 0
        var ln_no: i64 = 0
        for line in lines {
            ln_no += 1
            if re.is_match(line) {
                file_hits += 1
                total_matches += 1
                if !count_only {
                    if show_line {
                        println("${cli.cyan(path)}:${cli.yellow(str.from_i64(ln_no))}:$line")
                    } else {
                        println("${cli.cyan(path)}:$line")
                    }
                }
            }
        }
        if count_only && file_hits > 0 {
            println("${cli.cyan(path)}:${cli.green(str.from_i64(file_hits))}")
        }
    }
    if total_matches == 0 { return 1 }
    0
}
```

Use `cmd.name()`, `cmd.version()`, and `cmd.description()` to read the values
passed to `Cli.new`. The first line of `cmd.help_text()` is available as
`cmd.version_text()` without the trailing newline.

Build and run it right away:

```bash
grace build ggrep.grace --release -o ggrep
./ggrep -g "*.grace" -n "pub struct" std
```

## Process Exit Codes (`fn main()` vs. `fn main() -> i64`)

- **`fn main()`** (omitted `-> Type`) returns unit `()`, discards any trailing expression in its body, and always exits with status `0`.
- **`fn main() -> i64`** returns its `i64` result directly as the process exit code (as in `ggrep` above: `0` for matches found, `1` for no matches, `2` for CLI/regex errors).

## Strict argument parsing

By default, the parser ignores unknown options. Call `cmd.strict(true)` before
`parse()` or `parse_args(args)` to reject unknown options, values attached to
boolean flags (such as `--verbose=no`), and missing option values at the end
of the argument list. Both methods return `false` if any errors occur.
`cmd.errors()` returns all messages in argument order, separated by newlines.
To read individual messages, use `cmd.error_count()` and `cmd.error(idx)`.
Indices start at zero. An out-of-range index returns `""`.

```grace
for i in 0..cmd.error_count() {
    eprintln(cmd.error(i))
}
```

Each parse clears previous messages. The setting persists until you call
`cmd.strict(false)`. A value-taking option consumes the next argument even
when it begins with a dash, so `--offset -42` works. In strict mode,
`-h`/`--help` and `-V`/`--version` (including `h` and `V` in short clusters)
are recognized as help and version unless you register those options yourself.
Use `--` before positional arguments that start with a dash.

## Repeated options and floating-point values

Register a repeatable option with `opt` just like any other option.
For `-d src --dir=tests`, `cmd.get_list("dir")` returns `src` and `tests` in
that order, while `cmd.get("dir")` returns only `tests`. If the option is
absent, the list is empty even when the option has a default.

```grace
var cmd = Cli.new("scan", "1.0", "Scan directories")
cmd.opt("dir", "d", ".", "Directory to scan (repeatable)")
cmd.opt("scale", "s", "1.0", "Scale factor")
if cmd.parse() {
    let dirs = cmd.get_list("dir")
    for dir in dirs { println(dir) }
    let scale = cmd.get_f64("scale", 1.0)
    println(scale)
}
```

`get_f64` parses the last supplied value or the registered default. It returns
the fallback argument if the option is unknown or the value cannot be parsed.

## Subcommands, Short Flag Bundling & `--`

`Cli` handles POSIX/GNU conventions automatically:

- Combined short flags: `-vj` sets both `-v` (`verbose`) and `-j` (`json`).
- Inline or separated options: `--port=9090`, `--port 9090`, or `-p 9090`.
- End-of-options separator `--`: everything after `--` is captured verbatim as positional arguments.
- `cmd.subcommand()` returns the first positional argument (e.g. `"serve"`).

## TTY-Aware ANSI Colors & Prompts

All helpers in [std.cli](../std/cli.html) (`cli.bold`, `cli.dim`, `cli.red`, `cli.green`, `cli.yellow`, `cli.blue`, `cli.magenta`, `cli.cyan`, `cli.gray`) automatically inspect stdout TTY status plus the `NO_COLOR` and `FORCE_COLOR` environment variables — outputting plain text when piped to files or CI logs.

- `term.is_tty_fd(0)` (with `use std.term`) checks whether stdin is a terminal. See [std.term](../std/term.html).
- `cli.is_tty()` — `true` if stdout is an interactive terminal.
- `cli.term_width()` — current terminal width in columns (defaults to `80`).
- `cli.strip_ansi(s)` — strips ANSI CSI and OSC escape codes for clean width measurement or logging.
- `cli.prompt("Name: ")` — prints label and reads a line from stdin.
- `cli.confirm("Continue?", true)` — interactive yes/no confirmation with default.

## Unit-Testing Your CLI Parser

Pass an explicit `StrVec` to `cmd.parse_args(args)` inside a `test "..."` block so you can test flag parsing, defaults, and subcommands without spawning a subprocess:

```grace
use std.str
use std.cli
use std.cli.{Cli}

test "cli parser handles bundled flags, options, and --" {
    var cmd = Cli.new("demo", "0.2.6", "Demo CLI")
    cmd.flag("verbose", "v", "Verbose logs")
    cmd.opt("port", "p", "3000", "Listen port")

    var args = StrVec.new()
    args.push("serve")
    args.push("-v")
    args.push("--port=8080")
    args.push("--")
    args.push("--raw-arg")

    assert cmd.parse_args(args)
    assert cmd.subcommand() == "serve"
    assert cmd.has("verbose")
    assert cmd.get_i64("port", 0) == 8080
    assert cmd.pos(1) == "--raw-arg"
    assert cmd.help_text().contains("--port <VAL>")
}
```

See the full working tool in [examples/cli_grep_tool.grace](https://github.com/egoist/grace/blob/master/examples/cli_grep_tool.grace).
