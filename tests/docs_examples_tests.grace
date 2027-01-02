// tests/docs_examples_tests.grace — documentation regression gate for the
// AI-facing guides (docs/guide-ai.md, docs/from-rust-zig.md):
//   - every ```grace code fence is properly closed and passes `grace check`
//   - fenced blocks with top-level `test "..."` also pass `grace test`
//   - fenced blocks with top-level `fn main(...)` also pass `grace run`
//   - every `grace <command>` mentioned in those guides is listed under
//     `COMMANDS:` in `grace --help` (ignoring flags and the runtime
//     `grace trap [...]` prefix)
//
// When adding a guide to gate_docs(), make sure all of its ```grace blocks are
// self-contained, pure/deterministic programs; keep fences standalone so this
// gate can check and execute them.

use std.fs
use std.str
use std.sys

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

fn gate_docs() -> StrVec {
    var docs = StrVec.new()
    docs.push("docs/guide-ai.md")
    docs.push("docs/from-rust-zig.md")
    docs
}

fn contains_str(list: StrVec, needle: str) -> bool {
    var i = 0
    while i < list.len() {
        if list.get(i) == needle { return true }
        i = i + 1
    }
    false
}

fn extract_grace_blocks(src: str, mut out: StrVec) -> bool {
    let lines = str.lines(src)
    var in_block = false
    var buf = ""
    for line in lines {
        let t = str.trim(line)
        if !in_block {
            if t == "```grace" {
                in_block = true
                buf = ""
            }
        } else if t == "```" {
            out.push(buf)
            in_block = false
        } else {
            buf = buf + line + "\n"
        }
    }
    !in_block
}

fn has_top_level_test(src: str) -> bool {
    for line in str.lines(src) {
        let t = str.trim(line)
        if str.starts_with(t, "test \"") { return true }
    }
    false
}

fn has_top_level_main(src: str) -> bool {
    for line in str.lines(src) {
        let t = str.trim(line)
        if str.starts_with(t, "fn main(") || str.starts_with(t, "pub fn main(") {
            return true
        }
    }
    false
}

fn run_grace_cmd(gbin: str, cmd: str, file: str, doc: str, block_num: i64) {
    var argv = StrVec.new()
    argv.push(gbin)
    argv.push(cmd)
    argv.push(file)
    let rc = sys.exec_capture(argv)
    if rc != 0 {
        let err = sys.last_stderr()
        let out = sys.last_stdout()
        var msg = doc + ": grace block #" + str.from_i64(block_num) + " fails `grace " + cmd + "` (exit " + str.from_i64(rc) + ")"
        if str.len(err) > 0 {
            msg = msg + "\nstderr:\n" + err
        }
        if str.len(out) > 0 {
            msg = msg + "\nstdout:\n" + out
        }
        assert false, msg
    }
}

fn referenced_commands(src: str, mut out: StrVec) {
    let marker = "`grace "
    let n = str.len(src)
    var at = 0
    while true {
        let i = str.find_from(src, marker, at)
        if i < 0 { break }
        let start = i + str.len(marker)
        var tok_start = start
        while tok_start < n {
            let c = str.byte_at(src, tok_start)
            if c == 32 || c == 9 {
                tok_start = tok_start + 1
            } else {
                break
            }
        }
        let rest = str.slice(src, tok_start, n)
        if !str.starts_with(rest, "trap [") {
            var en = 0
            while en < str.len(rest) {
                let c = str.byte_at(rest, en)
                // Scan full token up to ASCII whitespace or closing backtick (` = 96).
                if c == 32 || c == 9 || c == 10 || c == 13 || c == 96 { break }
                en = en + 1
            }
            if en > 0 {
                let word = str.slice(rest, 0, en)
                if !str.starts_with(word, "-") {
                    out.push(word)
                }
            }
        }
        at = start
    }
}

fn is_section_header(line: str) -> bool {
    if str.starts_with(line, " ") || str.starts_with(line, "\t") { return false }
    let t = str.trim(line)
    let n = str.len(t)
    if n < 2 || !str.ends_with(t, ":") { return false }
    var has_upper = false
    var i = 0
    while i < n - 1 {
        let c = str.byte_at(t, i)
        let is_upper = c >= 65 && c <= 90
        let is_other = (c >= 48 && c <= 57) || c == 32 || c == 45 || c == 95
        if is_upper {
            has_upper = true
        } else if !is_other {
            return false
        }
        i = i + 1
    }
    has_upper
}

fn parse_help_commands(help_text: str, mut out: StrVec) {
    let lines = str.lines(help_text)
    var in_commands = false
    for line in lines {
        let t = str.trim(line)
        if !in_commands {
            if t == "COMMANDS:" {
                in_commands = true
            }
        } else {
            if is_section_header(line) { break }
            // Command entries are indented with exactly two spaces; deeper
            // indentation holds option descriptions.
            if str.starts_with(line, "  ") && !str.starts_with(line, "   ") {
                var en = 0
                while en < str.len(t) {
                    let c = str.byte_at(t, en)
                    if c == 32 || c == 9 { break }
                    en = en + 1
                }
                if en > 0 {
                    let word = str.slice(t, 0, en)
                    if !str.starts_with(word, "-") {
                        out.push(word)
                    }
                }
            }
        }
    }
}

fn help_commands(gbin: str, mut out: StrVec) {
    var argv = StrVec.new()
    argv.push(gbin)
    argv.push("--help")
    let rc = sys.exec_capture(argv)
    assert rc == 0, sys.last_stderr()
    parse_help_commands(sys.last_stdout(), mut out)
    assert out.len() > 0, "grace --help yielded no commands under COMMANDS:"
    assert !contains_str(out, "grace"), "help_commands must not include `grace` from USAGE:"
}

test "grace code fences in the AI guides pass check, test, and run" {
    let gbin = grace_bin()
    let dir = fs.make_temp_dir("grace_docs_gate_")
    assert str.len(dir) > 0, "failed to create temp dir"
    defer { let _ = fs.remove_all(dir) }
    var total = 0
    var tested = 0
    var ran = 0
    for doc in gate_docs() {
        assert fs.is_file(doc), "missing gated doc: " + doc
        let src = fs.read_text(doc)
        var blocks = StrVec.new()
        assert extract_grace_blocks(src, mut blocks), "unclosed ```grace fence in " + doc
        assert blocks.len() > 0, "no ```grace blocks found in " + doc
        var idx = 0
        while idx < blocks.len() {
            let block = blocks.get(idx)
            let f = fs.path_join(dir, "block_" + str.from_i64(total) + ".grace")
            assert fs.write_text(f, block), "failed to write extracted block: " + f
            run_grace_cmd(gbin, "check", f, doc, idx + 1)
            if has_top_level_test(block) {
                run_grace_cmd(gbin, "test", f, doc, idx + 1)
                tested = tested + 1
            }
            if has_top_level_main(block) {
                run_grace_cmd(gbin, "run", f, doc, idx + 1)
                ran = ran + 1
            }
            total = total + 1
            idx = idx + 1
        }
    }
    assert total >= 9, "expected the AI guides to contain grace examples"
    assert tested >= 2, "expected the AI guides to contain runnable test blocks"
    assert ran >= 6, "expected the AI guides to contain runnable main blocks"
}

test "every grace command mentioned in the AI guides exists in grace --help" {
    let gbin = grace_bin()
    var help = StrVec.new()
    help_commands(gbin, mut help)
    var checked = 0
    for doc in gate_docs() {
        assert fs.is_file(doc), "missing gated doc: " + doc
        let src = fs.read_text(doc)
        var cmds = StrVec.new()
        referenced_commands(src, mut cmds)
        assert cmds.len() > 0, "no `grace <command>` references found in " + doc
        var i = 0
        while i < cmds.len() {
            let cmd = cmds.get(i)
            assert contains_str(help, cmd), doc + " mentions `grace " + cmd + "` but `grace --help` has no such command"
            checked = checked + 1
            i = i + 1
        }
    }
    assert checked > 0, "expected the AI guides to mention grace commands"
}

test "docs gate parser helpers catch malformed fences, tokens, and help sections" {
    // Unclosed ```grace fences fail closed.
    var closed = StrVec.new()
    assert extract_grace_blocks("```grace\nfn main() {}\n```\n", mut closed)
    assert closed.len() == 1
    assert has_top_level_main(closed.get(0))
    assert !has_top_level_test(closed.get(0))

    var unclosed = StrVec.new()
    assert !extract_grace_blocks("```grace\nfn main() {}\n", mut unclosed)
    var trailing_unclosed = StrVec.new()
    assert !extract_grace_blocks("```grace\nfn a() {}\n```\n```grace\nfn b() {}\n", mut trailing_unclosed)

    assert has_top_level_test("test \"ok\" {\n    assert true\n}\n")
    assert has_top_level_main("pub fn main() {}\n")
    assert !has_top_level_test("fn helper() -> i64 { 1 }\n")
    assert !has_top_level_main("fn helper() -> i64 { 1 }\n")

    // Full-token parsing preserves invalid suffixes/casing and bare `trap`,
    // while skipping flags and runtime `grace trap [...]` messages.
    let sample = "Use `grace check`, `grace opt-check`, `grace --version`, `grace -h`, `grace trap [bounds]`, `grace trap`, `grace check_all`, `grace Foo`, and `grace grace`."
    var cmds = StrVec.new()
    referenced_commands(sample, mut cmds)
    assert cmds.len() == 6
    assert cmds.get(0) == "check"
    assert cmds.get(1) == "opt-check"
    assert cmds.get(2) == "trap"
    assert cmds.get(3) == "check_all"
    assert cmds.get(4) == "Foo"
    assert cmds.get(5) == "grace"

    // Help parsing restricts to COMMANDS:, stops at subsequent headers,
    // ignores flags and deeper option indentation, and excludes USAGE's `grace`.
    let fake_help = "USAGE:\n  grace <command> [options]\n\nCOMMANDS:\n  check [file]  Check source\n  opt-check <file>\n    --release   Option under build\n  --version     Print version\n\nOPTIONS:\n  fakeopt       Should not be parsed as a command\n"
    var parsed = StrVec.new()
    parse_help_commands(fake_help, mut parsed)
    assert parsed.len() == 2
    assert contains_str(parsed, "check")
    assert contains_str(parsed, "opt-check")
    assert !contains_str(parsed, "grace")
    assert !contains_str(parsed, "--version")
    assert !contains_str(parsed, "--release")
    assert !contains_str(parsed, "fakeopt")

    // Live `grace --help` excludes `grace` and includes the core commands.
    var live = StrVec.new()
    help_commands(grace_bin(), mut live)
    assert contains_str(live, "check")
    assert contains_str(live, "test")
    assert contains_str(live, "run")
    assert !contains_str(live, "grace")
}
