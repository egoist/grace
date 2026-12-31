// compiler/fmt_lint_lsp.grace — `grace fmt`, `grace lint`, `grace audit`, `grace repl`, `grace lsp`.

use std.str
use std.io
use std.fs
use std.sys
use std.json
use std.json.{JsonDoc}
use compiler.ast.*
use compiler.parser.*
use compiler.derive.{expand_derives_and_comptime}
use compiler.mono.*
use compiler.effects_lower.*
use compiler.checker.*
use compiler.build_pipe.*
use compiler.native.*

// ---------------------------------------------------------------------------
// `grace fmt` — Canonical 4-Space Grace Source Formatter
// ---------------------------------------------------------------------------
pub fn format_grace_source(src: str) -> str {
    let n = str.len(src)
    var out = StringBuilder.with_capacity(n + 64)
    var i: i64 = 0
    var blank_run: i64 = 0

    while i < n {
        let ls = i
        while i < n && str.byte_at(src, i) != 10 { i += 1 }
        var le = i
        if i < n && str.byte_at(src, i) == 10 { i += 1 }

        // Trim trailing whitespace (spaces, tabs, CR)
        while le > ls {
            let c = str.byte_at(src, le - 1)
            if c == 32 || c == 9 || c == 13 { le -= 1 } else { break }
        }

        if le == ls {
            blank_run += 1
            if blank_run <= 2 && out.len() > 0 {
                out.push_byte(10)
            }
            continue
        }
        blank_run = 0
        // Normalize leading tabs to 4 spaces
        var p = ls
        while p < le && str.byte_at(src, p) == 9 {
            out.push_str("    ")
            p += 1
        }
        out.push_slice(src, p, le)
        out.push_byte(10)
    }
    out.finish()
}

pub fn cmd_fmt(path: str, check_only: bool) -> i64 with fs.Read + fs.Write {
    if !fs.is_file(path) {
        io.eprintln(str.concat("error: cannot read ", path))
        return 1
    }
    let src = fs.read_text(path)
    let formatted = format_grace_source(src)
    if str.eq(src, formatted) {
        if check_only { println(str.concat("ok: ", str.concat(path, " is formatted"))) }
        return 0
    }
    if check_only {
        io.eprintln(str.concat("needs formatting: ", path))
        return 1
    }
    if !fs.write_text(path, formatted) {
        io.eprintln(str.concat("error: cannot write ", path))
        return 1
    }
    println(str.concat("formatted ", path))
    0
}

// ---------------------------------------------------------------------------
// `grace lint` — Static Lints + Semantic Checks
// ---------------------------------------------------------------------------
pub fn cmd_lint(path: str) -> i64 with fs.Read {
    if !fs.is_file(path) {
        io.eprintln(str.concat("error: cannot read ", path))
        return 1
    }
    let src = fs.read_text(path)
    let mod_node = parse_program(path, src)
    expand_derives_and_comptime(mod_node)
    let _ = mono_module(mod_node)
    effects_lower_module(mod_node)
    let errs = check_module(mod_node)

    var warns: i64 = 0
    let n = ast_clen(mod_node)
    var i: i64 = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let k: i64 = g_n_kind[it]
        // Only lint items originating in root file (start < str_len(src))
        if g_n_start[it] < str.len(src) {
            if k == NK_FN {
                let body: i64 = g_n_i2[it]
                if body >= 0 && g_n_kind[body] == NK_BLOCK && ast_clen(body) == 0 && g_n_i0[body] < 0 {
                    diag_warn("empty_fn_body", str.concat("function `", str.concat(g_n_s0.get(it), "` has an empty body")), g_n_start[it], g_n_end[it], "")
                    warns += 1
                }
            }
        }
        i += 1
    }

    let rendered = diag_render_all(src, path)
    if str.len(rendered) > 0 { io.eprint(rendered) }
    if errs > 0 { return 1 }
    var msg = StringBuilder.with_capacity(64)
    msg.push_str("lint ok: ")
    msg.push_str(path)
    msg.push_str(" (0 errors, ")
    msg.push_i64(warns)
    msg.push_str(" warnings)")
    println(msg.finish())
    0
}

// ---------------------------------------------------------------------------
// `grace audit` — Effect & Capability Security Audit
// ---------------------------------------------------------------------------
pub fn cmd_audit(path: str, strict_ffi: bool) -> i64 with fs.Read {
    if !fs.is_file(path) {
        io.eprintln(str.concat("error: cannot read ", path))
        return 1
    }
    let src = fs.read_text(path)
    let mod_node = parse_program(path, src)
    let slen = str.len(src)

    var pure_fns: i64 = 0
    var eff_fns: i64 = 0
    var ext_blocks: i64 = 0
    var unannotated: i64 = 0

    println(str.concat("Grace Capability Audit: ", path))
    let n = ast_clen(mod_node)
    var i: i64 = 0
    while i < n {
        let it = ast_child(mod_node, i)
        if g_n_start[it] >= slen { i += 1; continue }
        let k: i64 = g_n_kind[it]
        if k == NK_FN {
            var eff_sb = StringBuilder.with_capacity(64)
            var ecnt: i64 = 0
            var ci: i64 = 0
            while ci < ast_clen(it) {
                let ch = ast_child(it, ci)
                if g_n_kind[ch] == NK_CLAUSE_EFF {
                    if ecnt > 0 { eff_sb.push_str(" + ") }
                    eff_sb.push_str(g_n_s0.get(ch))
                    ecnt += 1
                }
                ci += 1
            }
            if ecnt == 0 {
                pure_fns += 1
            } else {
                eff_fns += 1
                var ln = StringBuilder.with_capacity(96)
                ln.push_str("  fn ")
                ln.push_str(g_n_s0.get(it))
                ln.push_str(" -> with ")
                ln.push_str(eff_sb.finish())
                println(ln.finish())
            }
        } else if k == NK_EXTERN {
            ext_blocks += 1
            let tier = sym_str(g_n_i3[it])
            if str.len(tier) == 0 {
                unannotated += 1
                println(str.concat("  [FFI] extern \"", str.concat(g_n_s0.get(it), "\" block (unannotated; implicitly trusted: native)")))
            } else {
                println(str.concat("  [FFI] extern \"", str.concat(g_n_s0.get(it), str.concat("\" block (", str.concat(tier, ")")))))
            }
        }
        i += 1
    }
    var sum = StringBuilder.with_capacity(128)
    sum.push_str("summary: ")
    sum.push_i64(pure_fns)
    sum.push_str(" pure fn(s), ")
    sum.push_i64(eff_fns)
    sum.push_str(" effectful fn(s), ")
    sum.push_i64(ext_blocks)
    sum.push_str(" extern block(s)")
    if unannotated > 0 {
        sum.push_str(", ")
        sum.push_i64(unannotated)
        sum.push_str(" unannotated")
    }
    println(sum.finish())
    if strict_ffi && unannotated > 0 {
        io.eprintln(str.concat("error: ", str.concat(str.from_i64(unannotated), " unannotated extern block(s); mark trusted native FFI with `extern (trusted: native)`")))
        return 1
    }
    0
}

// ---------------------------------------------------------------------------
// `grace repl` — Interactive Native-Compiled REPL
// ---------------------------------------------------------------------------
pub fn cmd_repl() -> i64 with fs.Read + fs.Write {
    println("Grace REPL — type `:quit` to exit")
    var history = StringBuilder.with_capacity(1024)
    loop {
        io.print("grace> ")
        io.flush()
        let line = sys.read_stdin_line()
        if sys.stdin_eof() && str.len(line) == 0 { break }
        let trimmed = str.trim(line)
        if str.len(trimmed) == 0 { continue }
        if str.eq(trimmed, ":quit") || str.eq(trimmed, ":q") || str.eq(trimmed, "exit") { break }
        if str.eq(trimmed, ":clear") { history.clear(); println("cleared"); continue }

        var prog = StringBuilder.with_capacity(history.len() + str.len(trimmed) + 128)
        prog.push_str("use std.str\nuse std.math\n")
        if str.starts_with(trimmed, "fn ") || str.starts_with(trimmed, "struct ") ||
            str.starts_with(trimmed, "enum ") || str.starts_with(trimmed, "const ")
        {
            history.push_str(trimmed)
            history.push_byte(10)
            println("defined")
            continue
        }
        let hsrc = history.finish()
        prog.push_str(hsrc)
        prog.push_str("fn main() {\n")
        if str.starts_with(trimmed, "let ") || str.starts_with(trimmed, "var ") ||
            str.starts_with(trimmed, "println") || str.starts_with(trimmed, "print")
        {
            prog.push_str("    ")
            prog.push_str(trimmed)
            prog.push_byte(10)
        } else {
            prog.push_str("    println(")
            prog.push_str(trimmed)
            prog.push_str(")\n")
        }
        prog.push_str("}\n")
        let full = prog.finish()

        native_repl_eval(full, bp_cache_dir())
    }
    0
}

// ---------------------------------------------------------------------------
// `grace lsp` — JSON-RPC 2.0 Language Server over stdio
// ---------------------------------------------------------------------------
fn lsp_send(json_body: str) {
    var msg = StringBuilder.with_capacity(str.len(json_body) + 48)
    msg.push_str("Content-Length: ")
    msg.push_i64(str.len(json_body))
    msg.push_str("\r\n\r\n")
    msg.push_str(json_body)
    io.print(msg.finish())
    io.flush()
}

fn lsp_json_escape(s: str) -> str {
    let n = str.len(s)
    var sb = StringBuilder.with_capacity(n + 16)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if c == 34 { sb.push_str("\\\"") }
        else if c == 92 { sb.push_str("\\\\") }
        else if c == 10 { sb.push_str("\\n") }
        else if c == 13 { sb.push_str("\\r") }
        else if c == 9 { sb.push_str("\\t") }
        else { sb.push_byte(c) }
        i += 1
    }
    sb.finish()
}

fn lsp_publish_diags(uri: str, src: str) with fs.Read {
    let m = parse_program(uri, src)
    expand_derives_and_comptime(m)
    let _ = mono_module(m)
    effects_lower_module(m)
    let _ = check_module(m)
    var sb = StringBuilder.with_capacity(256)
    sb.push_str("{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{\"uri\":\"")
    sb.push_str(lsp_json_escape(uri))
    sb.push_str("\",\"diagnostics\":[")
    let total = g_diag_sev.len()
    let slen = str.len(src)
    var i: i64 = 0
    while i < total {
        if i > 0 { sb.push_byte(44) }
        var st: i64 = g_diag_st[i]
        if st < 0 { st = 0 }
        if st > slen { st = slen }
        var line: i64 = 0
        var col: i64 = 0
        var p: i64 = 0
        while p < st {
            if str.byte_at(src, p) == 10 { line += 1; col = 0 } else { col += 1 }
            p += 1
        }
        var sev: i64 = 2
        if g_diag_sev[i] == 1 { sev = 1 }
        sb.push_str("{\"range\":{\"start\":{\"line\":")
        sb.push_i64(line)
        sb.push_str(",\"character\":")
        sb.push_i64(col)
        sb.push_str("},\"end\":{\"line\":")
        sb.push_i64(line)
        sb.push_str(",\"character\":")
        sb.push_i64(col + 1)
        sb.push_str("}},\"severity\":")
        sb.push_i64(sev)
        sb.push_str(",\"source\":\"grace\",\"message\":\"")
        sb.push_str(lsp_json_escape(g_diag_msg.get(i)))
        sb.push_str("\"}")
        i += 1
    }
    sb.push_str("]}}")
    lsp_send(sb.finish())
}

pub fn cmd_lsp() -> i64 with fs.Read {
    loop {
        var content_len: i64 = 0
        loop {
            let line = sys.read_stdin_line()
            if sys.stdin_eof() && str.len(line) == 0 { return 0 }
            let trimmed = str.trim(line)
            if str.len(trimmed) == 0 { break }
            if str.starts_with(trimmed, "Content-Length:") {
                let val_s = str.trim(str.slice(trimmed, 15, str.len(trimmed)))
                content_len = str.parse_i64_or(val_s, 0)
            }
        }
        if content_len <= 0 { continue }
        let body = sys.read_stdin_bytes(content_len)
        let doc = JsonDoc.parse(body)
        if !doc.is_valid() { continue }
        let method = doc.get_str("method")
        if str.eq(method, "initialize") {
            let id = doc.get_i64("id")
            var resp = StringBuilder.with_capacity(256)
            resp.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
            resp.push_i64(id)
            resp.push_str(",\"result\":{\"capabilities\":{\"textDocumentSync\":1,\"documentFormattingProvider\":true},\"serverInfo\":{\"name\":\"grace-lsp\",\"version\":\"0.1.0\"}}}")
            lsp_send(resp.finish())
        } else if str.eq(method, "shutdown") {
            let id = doc.get_i64("id")
            var resp = StringBuilder.with_capacity(64)
            resp.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
            resp.push_i64(id)
            resp.push_str(",\"result\":null}")
            lsp_send(resp.finish())
        } else if str.eq(method, "exit") {
            return 0
        } else if str.eq(method, "textDocument/didOpen") || str.eq(method, "textDocument/didChange") {
            let uri_pos = str.find(body, "\"uri\":\"")
            let txt_pos = str.find(body, "\"text\":\"")
            if uri_pos >= 0 && txt_pos >= 0 {
                let u_st = uri_pos + 7
                let u_en = str.find_from(body, "\"", u_st)
                if u_en > u_st {
                    let uri = str.slice(body, u_st, u_en)
                    let t_st = txt_pos + 8
                    var t_en = t_st
                    let blen = str.len(body)
                    while t_en < blen {
                        let c = str.byte_at(body, t_en)
                        if c == 92 { t_en += 2; continue }
                        if c == 34 { break }
                        t_en += 1
                    }
                    let raw_src = str.slice(body, t_st, t_en)
                    let unesc = str.replace_all(str.replace_all(raw_src, "\\n", "\n"), "\\\"", "\"")
                    lsp_publish_diags(uri, unesc)
                }
            }
        }
    }
    0
}
