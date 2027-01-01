// examples/cli_grep_tool.grace — Fast Native Regex Search & Code Stats CLI (`ggrep`).
//
// Demonstrates day-to-day CLI development in Grace:
// - `Cli` declarative flag/option parser with auto `--help` & `--version`
// - `Regex` extended POSIX regex matching
// - `fs.walk_dir` + `fs.glob_match` recursive filtered file scanning
// - `for path in files` & `for line in lines` collection loops
// - TTY-aware ANSI colors (honoring `NO_COLOR`)
// - Run: `grace run examples/cli_grep_tool.grace -- -g "*.grace" -n "pub fn" std`

use std.str
use std.fs
use std.sys
use std.term
use std.cli
use std.cli.{Cli}
use std.regex.{Regex}

fn main() -> i64 {
    var cmd = Cli.new("ggrep", "0.2.2", "Fast native regex file search written in Grace")
    cmd.opt("glob", "g", "*", "Filter filenames by glob pattern (e.g. '*.grace')")
    cmd.flag("line-number", "n", "Show 1-based line numbers")
    cmd.flag("count", "c", "Print only total match count per file")
    cmd.flag("files-only", "l", "Print only matching file paths")
    let _ = cmd.parse()

    if cmd.wants_help() {
        print(cmd.help_text())
        return 0
    }
    if cmd.wants_version() {
        println(cmd.version_text())
        return 0
    }
    if cmd.pos_count() < 1 {
        eprintln(cli.red("error:") + " missing search pattern (try --help)")
        return 2
    }

    let pattern = cmd.pos(0)
    let root = cmd.pos(1) ?? "."
    let glob = cmd.get("glob")
    let show_nums = cmd.has("line-number")
    let count_only = cmd.has("count")
    let files_only = cmd.has("files-only")

    let re = Regex.compile(pattern)
    if !re.is_valid() {
        eprintln(cli.red("error:") + " invalid regex pattern: " + pattern)
        return 2
    }

    // If invoked with only a pattern and piped stdin, search stdin directly (UNIX filter mode)
    if cmd.pos_count() == 1 && !term.is_tty_fd(0) {
        let stdin_text = sys.read_stdin_all()
        var hits: i64 = 0
        var lineno: i64 = 0
        for line in stdin_text.lines() {
            lineno += 1
            if re.is_match(line) {
                hits += 1
                if !count_only && !files_only {
                    if show_nums {
                        println(cli.green(str.from_i64(lineno)) + ":" + line)
                    } else {
                        println(line)
                    }
                }
            }
        }
        if count_only { println(str.from_i64(hits)) }
        else if files_only && hits > 0 { println("(stdin)") }
        if hits > 0 { return 0 } else { return 1 }
    }

    let files = fs.walk_dir(root)
    var total_matches: i64 = 0
    var matched_files: i64 = 0

    for fpath in files {
        let fname = fs.path_stem(fpath) + (if fs.path_ext(fpath).is_empty() { "" } else { "." + fs.path_ext(fpath) })
        if glob != "*" && !fs.glob_match(glob, fname) && !fs.glob_match(glob, fpath) {
            continue
        }
        let lines = fs.read_lines(fpath)
        var file_hits: i64 = 0
        var lineno: i64 = 0
        for line in lines {
            lineno += 1
            if re.is_match(line) {
                file_hits += 1
                total_matches += 1
                if !count_only && !files_only {
                    let hdr = cli.cyan(fpath)
                    if show_nums {
                        println(hdr + ":" + cli.green(str.from_i64(lineno)) + ":" + line)
                    } else {
                        println(hdr + ":" + line)
                    }
                }
            }
        }
        if file_hits > 0 {
            matched_files += 1
            if files_only {
                println(cli.cyan(fpath))
            } else if count_only {
                println(cli.cyan(fpath) + ":" + cli.bold(str.from_i64(file_hits)))
            }
        }
    }

    if count_only {
        println(cli.dim("total: $total_matches matches across $matched_files files"))
    }
    if total_matches > 0 { 0 } else { 1 }
}
