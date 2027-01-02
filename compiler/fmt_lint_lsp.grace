// compiler/fmt_lint_lsp.grace — `grace fmt`, `grace lint`, `grace audit`, `grace repl`, `grace lsp`.

use std.str
use std.io
use std.fs
use std.sys
use std.json
use std.json.{JsonDoc}
use std.collections.{Dict, StrMap}
use compiler.ast.*
use compiler.parser.*
use compiler.derive.{expand_derives_and_comptime, expand_comptime_for_post_mono}
use compiler.mono.*
use compiler.effects_lower.*
use compiler.checker.*
use compiler.build_pipe.*
use compiler.native.*
use compiler.pkg.*
use compiler.lsp_semantic.*

fn fl_apply_pkg_ast(ast: PkgAst) {
    var caps = StrVec.new()
    var tcaps = StrVec.new()
    chk_set_pkg_caps(pkg_ast_read_caps(ast, mut caps, mut tcaps), caps, tcaps)
    var flibs = StrVec.new()
    chk_set_pkg_ffi_policy(pkg_ast_read_ffi_policy(ast, mut flibs), flibs)
    var dal = StrVec.new()
    var dcaps = StrVec.new()
    var dffis = StrVec.new()
    var dflibs = StrVec.new()
    pkg_ast_read_dep_grants(ast, mut dal, mut dcaps, mut dffis, mut dflibs)
    chk_set_pkg_dep_grants(dal, dcaps, dffis, dflibs)
    var gvias = StrVec.new()
    var gcaps = StrVec.new()
    var gffis = StrVec.new()
    var gflibs = StrVec.new()
    pkg_ast_read_grants(ast, mut gvias, mut gcaps, mut gffis, mut gflibs)
    chk_set_pkg_grants(gvias, gcaps, gffis, gflibs)
    chk_set_pkg_hash_policy(pkg_ast_read_hash_policy(ast))
}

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
pub fn cmd_lint(path: str, fix: bool) -> i64 with fs.Read + fs.Write {
    if !fs.is_file(path) {
        io.eprintln(str.concat("error: cannot read ", path))
        return 1
    }
    let pkg_root = pkg_find_root(path)
    let pkg_ast = pkg_ast_load(pkg_root)
    if !pkg_ast.ok {
        io.eprintln(pkg_ast_format_error(pkg_root, pkg_ast))
        return 1
    }
    var src = fs.read_text(path)
    if fix {
        var fixed = str.replace_all(src, " == true", "")
        fixed = str.replace_all(fixed, " != false", "")
        fixed = format_grace_source(fixed)
        if !str.eq(fixed, src) {
            let _ = fs.write_text(path, fixed)
            src = fixed
            println(str.concat("lint --fix: updated ", path))
        }
    }
    let mod_node = parse_program(path, src)
    expand_derives_and_comptime(mod_node)
    let _ = mono_module(mod_node)
    expand_comptime_for_post_mono(mod_node)
    effects_lower_module(mod_node)
    fl_apply_pkg_ast(pkg_ast)
    let errs = check_module(mod_node)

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
                }
            }
        }
        i += 1
    }

    let warns = diag_warn_count()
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
pub fn cmd_audit(path: str, strict_ffi: bool, strict_prod: bool) -> i64 with fs.Read {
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
    let ws_root = pkg_find_workspace_root(path)
    if str.len(ws_root) > 0 {
        let wpath = fs.path_join(ws_root, "workspace.grace")
        let wast = pkg_ast_parse_kind(fs.read_text(wpath), "Workspace")
        if !wast.ok {
            io.eprintln(pkg_ast_format_path_error(wpath, wast))
            return 1
        }
        println(str.concat("  [WORKSPACE] ", ws_root))
    }
    let pkg_root = pkg_find_root(path)
    if str.len(pkg_root) > 0 {
        let pkg_ast = pkg_ast_load(pkg_root)
        if !pkg_ast.ok {
            io.eprintln(pkg_ast_format_error(pkg_root, pkg_ast))
            return 1
        }
        var pcaps = StrVec.new()
        var ptcaps = StrVec.new()
        let enf = pkg_ast_read_caps(pkg_ast, mut pcaps, mut ptcaps)
        if enf {
            var csb = StringBuilder.with_capacity(64)
            var ci: i64 = 0
            while ci < pcaps.len() {
                if ci > 0 { csb.push_str(", ") }
                csb.push_str(pcaps.get(ci))
                ci += 1
            }
            println(str.concat("  [MANIFEST] caps: [", str.concat(csb.finish(), "]")))
        }
        var tlibs = StrVec.new()
        let fpol = pkg_ast_read_ffi_policy(pkg_ast, mut tlibs)
        if fpol == FFI_POL_DENY { println("  [MANIFEST] ffi: .Deny") }
        else if fpol == FFI_POL_SANDBOX_WASM { println("  [MANIFEST] ffi: .SandboxWasm") }
        else if fpol == FFI_POL_TRUSTED_NATIVE {
            var lsb = StringBuilder.with_capacity(64)
            var li: i64 = 0
            while li < tlibs.len() {
                if li > 0 { lsb.push_str(", ") }
                lsb.push_str(tlibs.get(li))
                li += 1
            }
            println(str.concat("  [MANIFEST] ffi: .TrustedNative([", str.concat(lsb.finish(), "])")))
        }
        var dal = StrVec.new()
        var dcaps = StrVec.new()
        var dffis = StrVec.new()
        var dflibs = StrVec.new()
        pkg_ast_read_dep_grants(pkg_ast, mut dal, mut dcaps, mut dffis, mut dflibs)
        var di: i64 = 0
        while di < dal.len() {
            let cap_s = dcaps.get(di)
            let cap_fmt = if str.eq(cap_s, "*") { "(unconstrained)" } else { str.concat("[", str.concat(cap_s, "]")) }
            let ffi_s = dffis.get(di)
            let ffi_fmt = if str.eq(ffi_s, "TrustedNative") {
                str.concat("TrustedNative([", str.concat(dflibs.get(di), "])"))
            } else { ffi_s }
            println(str.concat("  [DEP] ", str.concat(dal.get(di), str.concat(" caps=", str.concat(cap_fmt, str.concat(" ffi=", ffi_fmt))))))
            di += 1
        }
        var gvias = StrVec.new()
        var gcaps = StrVec.new()
        var gffis = StrVec.new()
        var gflibs = StrVec.new()
        pkg_ast_read_grants(pkg_ast, mut gvias, mut gcaps, mut gffis, mut gflibs)
        var gi: i64 = 0
        while gi < gvias.len() {
            let gf = gffis.get(gi)
            let gf_fmt = if str.eq(gf, "TrustedNative") {
                str.concat("TrustedNative([", str.concat(gflibs.get(gi), "])"))
            } else { gf }
            println(str.concat("  [GRANT] via=", str.concat(gvias.get(gi), str.concat(" caps=[", str.concat(gcaps.get(gi), str.concat("] ffi=", gf_fmt))))))
            gi += 1
        }
        let apol = pkg_ast_read_arith_policy(pkg_ast)
        if apol == PKG_ARITH_TRAP { println("  [MANIFEST] arith: .Trap") }
        else if apol == PKG_ARITH_WRAP { println("  [MANIFEST] arith: .Wrap") }
        let hpol = pkg_ast_read_hash_policy(pkg_ast)
        if hpol == PKG_HASH_SECURE { println("  [MANIFEST] hash: .Secure") }
        else if hpol == PKG_HASH_FAST { println("  [MANIFEST] hash: .Fast") }
        let rpol = pkg_ast_read_revocation_policy(pkg_ast)
        if rpol == PKG_REVOCATION_OCSP_STAPLING_CRL { println("  [MANIFEST] revocation: .OCSPStaplingCRL") }
        else if rpol == PKG_REVOCATION_OCSP_STAPLING { println("  [MANIFEST] revocation: .OCSPStapling") }
        else { println("  [MANIFEST] revocation: .None") }
        if strict_prod {
            let uses_tls = g_mod_by_key.contains("std.tls") || g_mod_by_key.contains("std.http")
            if rpol == PKG_REVOCATION_OCSP_STAPLING_CRL {
                io.eprintln("hint[revocation_policy]: `.OCSPStaplingCRL` requires explicit `TlsConfig.with_revocation_skew` plus caller-provided CRL/OCSP DER (`with_crl_der` / `with_prefetched_ocsp_der`); std.tls performs zero implicit fetches or caching")
            } else if rpol == PKG_REVOCATION_OCSP_STAPLING {
                io.eprintln("hint[revocation_policy]: `.OCSPStapling` requires explicit `TlsConfig.with_revocation_skew` and a server-stapled RFC 6960 response (or caller-provided `with_prefetched_ocsp_der`); no implicit live lookup")
            } else if uses_tls {
                io.eprintln("hint[revocation_policy]: program uses std.tls/std.http with `revocation: .None` (revoked-but-unexpired certs are accepted); set `revocation: .OCSPStapling | .OCSPStaplingCRL` and opt in explicitly in `TlsConfig`")
            } else {
                io.eprintln("hint[revocation_policy]: revocation defaults to `.None` (zero cost; no std.tls/std.http import detected); set `revocation: .OCSPStapling | .OCSPStaplingCRL` when enabling TLS")
            }
            let gaps = pkg_ast_prod_gaps_for(pkg_root, pkg_ast, uses_tls)
            var pi: i64 = 0
            while pi < gaps.len() {
                io.eprintln(str.concat("error[strict_prod]: missing production guardrail: ", gaps.get(pi)))
                pi += 1
            }
            let lgaps = pkg_ast_grant_lock_gaps(pkg_ast, pkg_root)
            var lgi: i64 = 0
            while lgi < lgaps.len() {
                io.eprintln(str.concat("error[grant_lock_attestation]: ", lgaps.get(lgi)))
                lgi += 1
            }
            if lgaps.len() > 0 {
                io.eprintln("hint[grant_lock_attestation]: run `grace pkg lock` to content-pin every Grant.via hop (sha256 digest + 40-character git SHA) in grace.lock, then re-run `grace audit --strict-prod`")
            }
            let ggaps = pkg_ast_grant_graph_gaps_ex(pkg_ast, pkg_root, true)
            var ggi: i64 = 0
            while ggi < ggaps.len() {
                io.eprintln(str.concat("error[grant_graph_mismatch]: ", ggaps.get(ggi)))
                ggi += 1
            }
            if ggaps.len() > 0 {
                io.eprintln("hint[grant_graph_mismatch]: every actual cross-package transitive `use` import must be covered by an exact-chain Grant.via, and every declared Grant.via hop must correspond to a real `use` import; remove unused grants or add the missing grant/import, then run `grace pkg lock`")
            }
            if gaps.len() > 0 || lgaps.len() > 0 || ggaps.len() > 0 { return 1 }
        }
    } else if strict_prod {
        io.eprintln("error[strict_prod]: no package.grace found for production audit")
        return 1
    }
    var m_err = false
    var mi_d: i64 = 0
    while mi_d < g_diag_code.len() {
        if str.eq(g_diag_code.get(mi_d), "manifest_parse") {
            io.eprintln(g_diag_msg.get(mi_d))
            m_err = true
        }
        mi_d += 1
    }
    if m_err { return 1 }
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
            let tier: i64 = g_n_i0[it]
            if tier == EXTERN_TIER_DEFAULT { unannotated += 1 }
            let tier_lbl = if tier == EXTERN_TIER_SANDBOX_WASM { "sandbox: wasm" }
                else if tier == EXTERN_TIER_TRUSTED_NATIVE { "trusted: native" }
                else { "unannotated; implicitly trusted: native" }
            let lib_nm = if g_n_sym1[it] > 0 { str.concat(" [", str.concat(sym_str(g_n_sym1[it]), "]")) } else { "" }
            println(str.concat("  [FFI] extern (", str.concat(tier_lbl, str.concat(")", str.concat(lib_nm, " block")))))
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
        io.eprintln(str.concat("error: ", str.concat(str.from_i64(unannotated), " unannotated extern block(s); mark trusted native FFI with `extern (trusted: native)` or sandboxed FFI with `extern (sandbox: wasm)`")))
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

static mut g_lsp_docs_init: i64 = 0
static mut g_lsp_docs: Dict = 0

fn lsp_docs_ensure() {
    if g_lsp_docs_init == 0 {
        g_lsp_docs = Dict.with_capacity(16)
        g_lsp_docs_init = 1
    }
}

fn lsp_doc_set(uri: str, text: str) {
    lsp_docs_ensure()
    g_lsp_docs.set(uri, text)
}

fn lsp_doc_remove(uri: str) {
    lsp_docs_ensure()
    let _ = g_lsp_docs.remove(uri)
}

fn lsp_doc_get(uri: str) -> (bool, str) with fs.Read {
    lsp_docs_ensure()
    if g_lsp_docs.contains(uri) {
        return (true, g_lsp_docs.get(uri))
    }
    let path = lsp_uri_to_path(uri)
    if str.len(path) > 0 && fs.is_file(path) {
        return (true, fs.read_text(path))
    }
    (false, "")
}

fn lsp_hex_val(c: i64) -> i64 {
    if c >= 48 && c <= 57 { return c - 48 }
    if c >= 65 && c <= 70 { return c - 55 }
    if c >= 97 && c <= 102 { return c - 87 }
    -1
}

fn lsp_percent_decode(s: str) -> str {
    let n = str.len(s)
    var sb = StringBuilder.with_capacity(n)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if c == 37 && i + 2 < n {
            let h1 = lsp_hex_val(str.byte_at(s, i + 1))
            let h2 = lsp_hex_val(str.byte_at(s, i + 2))
            if h1 >= 0 && h2 >= 0 {
                sb.push_byte((h1 << 4) | h2)
                i += 3
                continue
            }
        }
        sb.push_byte(c)
        i += 1
    }
    sb.finish()
}

fn lsp_uri_to_path(uri: str) -> str {
    if str.starts_with(uri, "file://") {
        var p = lsp_percent_decode(str.slice(uri, 7, str.len(uri)))
        p = str.replace_all(p, "\\", "/")
        if str.starts_with(p, "/") && str.len(p) >= 3 && str.byte_at(p, 2) == 58 {
            p = str.slice(p, 1, str.len(p)) // file:///C:/...
        }
        return p
    }
    str.replace_all(uri, "\\", "/")
}

fn lsp_path_to_uri(path: str) -> str {
    if str.starts_with(path, "file://") { return str.concat(path, "") }
    let norm = str.replace_all(str.replace_all(path, "\\", "/"), " ", "%20")
    if str.starts_with(norm, "/") { return str.concat("file://", norm) }
    str.concat("file:///", norm)
}

fn lsp_is_ident_char(c: i64) -> bool {
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95
}

fn lsp_line_bounds(src: str, line_no: i64) -> (i64, i64) {
    if line_no < 0 { return (-1, -1) }
    let bsrc = Bytes.from_str(src)
    let n = bsrc.len()
    var line: i64 = 0
    var ls: i64 = 0
    while ls <= n {
        let nl = if ls < n { bsrc.find_byte(10, ls) } else { -1 }
        let le = if nl >= 0 { nl } else { n }
        if line == line_no { return (ls, le) }
        if nl < 0 { break }
        line += 1
        ls = nl + 1
    }
    (-1, -1)
}

fn lsp_word_at(src: str, line_no: i64, col: i64) -> str {
    let b = lsp_line_bounds(src, line_no)
    if b.0 < 0 { return "" }
    let ls = b.0
    let le = b.1
    let line_str = str.slice(src, ls, le)
    let bcol = if col > 0 { lsp_utf16_to_byte_col(line_str, col) } else { 0 }
    var p = ls + bcol
    if p < ls { p = ls }
    if p > le { p = le }
    var st = p
    var en = p
    while st > ls && lsp_is_ident_char(str.byte_at(src, st - 1)) { st -= 1 }
    while en < le && lsp_is_ident_char(str.byte_at(src, en)) { en += 1 }
    if en <= st { return "" }
    str.slice(src, st, en)
}

/// Returns only the identifier prefix immediately preceding UTF-16 column `col`
/// (e.g. completing at `al|pha` yields `"al"`, not `"alpha"`).
fn lsp_prefix_at(src: str, line_no: i64, col: i64) -> str {
    let b = lsp_line_bounds(src, line_no)
    if b.0 < 0 { return "" }
    let ls = b.0
    let le = b.1
    let line_str = str.slice(src, ls, le)
    let bcol = if col > 0 { lsp_utf16_to_byte_col(line_str, col) } else { 0 }
    var p = ls + bcol
    if p < ls { p = ls }
    if p > le { p = le }
    var st = p
    while st > ls && lsp_is_ident_char(str.byte_at(src, st - 1)) { st -= 1 }
    if p <= st { return "" }
    str.slice(src, st, p)
}

fn lsp_skip_ws(s: str, start: i64) -> i64 {
    let n = str.len(s)
    var p = start
    while p < n && (str.byte_at(s, p) == 32 || str.byte_at(s, p) == 9) { p += 1 }
    p
}

fn lsp_starts_word(s: str, pos: i64, word: str) -> bool {
    let wl = str.len(word)
    let n = str.len(s)
    if pos + wl > n { return false }
    if !str.eq(str.slice(s, pos, pos + wl), word) { return false }
    if pos + wl == n { return true }
    !lsp_is_ident_char(str.byte_at(s, pos + wl))
}

struct LspDecl {
    kw: str,
    name: str,
    col: i64,
}

/// Parses a declaration header on an untrimmed line, preserving the exact 0-based
/// column of the declared identifier. Handles `pub`, `pub(...)`, `copy`/`must`/
/// `value`/`packed`, `extern "C" fn ...`, `extern (trusted: native) "lib" { fn ... }`,
/// and `static mut NAME`.
fn lsp_parse_decl_line(raw_line: str) -> LspDecl {
    let n = str.len(raw_line)
    var p = lsp_skip_ws(raw_line, 0)
    if p >= n { return LspDecl { kw: "", name: "", col: 0 } }
    if p + 1 < n && str.byte_at(raw_line, p) == 47 &&
       (str.byte_at(raw_line, p + 1) == 47 || str.byte_at(raw_line, p + 1) == 42)
    {
        return LspDecl { kw: "", name: "", col: 0 }
    }
    var changed = true
    while changed && p < n {
        changed = false
        if lsp_starts_word(raw_line, p, "pub") {
            p += 3
            if p < n && str.byte_at(raw_line, p) == 40 {
                let cp = str.find_from(raw_line, ")", p)
                if cp < 0 { return LspDecl { kw: "", name: "", col: 0 } }
                p = cp + 1
            }
            p = lsp_skip_ws(raw_line, p)
            changed = true
        } else if lsp_starts_word(raw_line, p, "copy") {
            p = lsp_skip_ws(raw_line, p + 4); changed = true
        } else if lsp_starts_word(raw_line, p, "must") {
            p = lsp_skip_ws(raw_line, p + 4); changed = true
        } else if lsp_starts_word(raw_line, p, "value") {
            p = lsp_skip_ws(raw_line, p + 5); changed = true
        } else if lsp_starts_word(raw_line, p, "packed") {
            p = lsp_skip_ws(raw_line, p + 6); changed = true
        } else if lsp_starts_word(raw_line, p, "extern") {
            p = lsp_skip_ws(raw_line, p + 6)
            if p < n && str.byte_at(raw_line, p) == 40 {
                let cp = str.find_from(raw_line, ")", p)
                if cp < 0 { return LspDecl { kw: "", name: "", col: 0 } }
                p = lsp_skip_ws(raw_line, cp + 1)
            }
            if p < n && str.byte_at(raw_line, p) == 91 {
                let cb = str.find_from(raw_line, "]", p)
                if cb < 0 { return LspDecl { kw: "", name: "", col: 0 } }
                p = lsp_skip_ws(raw_line, cb + 1)
            }
            if p < n && str.byte_at(raw_line, p) == 34 {
                var q = p + 1
                while q < n {
                    let qc = str.byte_at(raw_line, q)
                    if qc == 92 { q += 2; continue }
                    if qc == 34 { q += 1; break }
                    q += 1
                }
                p = lsp_skip_ws(raw_line, q)
            }
            // Single-line `extern "C" { fn foo(...) }` block only: do NOT skip `{`
            // if a declaration keyword like `fn` already appears before `{`.
            if p < n && str.byte_at(raw_line, p) == 123 {
                p = lsp_skip_ws(raw_line, p + 1)
            }
            changed = true
        }
    }
    let kws = ["fn", "struct", "enum", "trait", "const", "static", "impl", "type", "effect"]
    var kw = ""
    var i: i64 = 0
    while i < kws.len() {
        let cand = kws.get(i)
        if lsp_starts_word(raw_line, p, cand) {
            let after = p + str.len(cand)
            if after < n && (str.byte_at(raw_line, after) == 32 || str.byte_at(raw_line, after) == 9) {
                kw = cand
                p = lsp_skip_ws(raw_line, after)
                break
            }
        }
        i += 1
    }
    if str.len(kw) == 0 { return LspDecl { kw: "", name: "", col: 0 } }
    if str.eq(kw, "static") && lsp_starts_word(raw_line, p, "mut") {
        let after_mut = p + 3
        if after_mut < n && (str.byte_at(raw_line, after_mut) == 32 || str.byte_at(raw_line, after_mut) == 9) {
            p = lsp_skip_ws(raw_line, after_mut)
        }
    }
    let col = p
    var en = p
    while en < n && lsp_is_ident_char(str.byte_at(raw_line, en)) { en += 1 }
    if en <= col { return LspDecl { kw: "", name: "", col: 0 } }
    LspDecl { kw: kw, name: str.slice(raw_line, col, en), col: col }
}

fn lsp_sym_kind(kw: str) -> i64 {
    if str.eq(kw, "fn") { return 12 }
    if str.eq(kw, "struct") { return 23 }
    if str.eq(kw, "enum") { return 10 }
    if str.eq(kw, "trait") { return 11 }
    if str.eq(kw, "impl") { return 5 }
    if str.eq(kw, "type") { return 26 }
    if str.eq(kw, "effect") { return 11 }
    if str.eq(kw, "const") { return 14 }
    13
}

struct LspScanState {
    brace_depth: i64,
    comment_depth: i64,
    in_str: bool,
    in_triple_str: bool,
    in_extern_block: bool,
}

fn lsp_scan_state_new() -> LspScanState {
    LspScanState {
        brace_depth: 0,
        comment_depth: 0,
        in_str: false,
        in_triple_str: false,
        in_extern_block: false,
    }
}

fn lsp_line_opens_extern_block(raw_line: str) -> bool {
    var p = lsp_skip_ws(raw_line, 0)
    if lsp_starts_word(raw_line, p, "pub") {
        p += 3
        if p < str.len(raw_line) && str.byte_at(raw_line, p) == 40 {
            let cp = str.find_from(raw_line, ")", p)
            if cp >= 0 { p = cp + 1 }
        }
        p = lsp_skip_ws(raw_line, p)
    }
    if !lsp_starts_word(raw_line, p, "extern") { return false }
    // `extern "C" fn ... {` is a function body, not an extern declaration block.
    let d = lsp_parse_decl_line(raw_line)
    str.len(d.kw) == 0
}

fn lsp_scan_advance_line(mut st: LspScanState, ln: str) {
    let n = str.len(ln)
    let may_extern = st.brace_depth == 0 && st.comment_depth == 0 && !st.in_str && !st.in_triple_str && lsp_line_opens_extern_block(ln)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(ln, i)
        if st.comment_depth > 0 {
            if c == 47 && i + 1 < n && str.byte_at(ln, i + 1) == 42 {
                st.comment_depth += 1; i += 2; continue
            }
            if c == 42 && i + 1 < n && str.byte_at(ln, i + 1) == 47 {
                st.comment_depth -= 1; i += 2; continue
            }
            i += 1
            continue
        }
        if st.in_triple_str {
            if c == 34 && i + 2 < n && str.byte_at(ln, i + 1) == 34 && str.byte_at(ln, i + 2) == 34 {
                st.in_triple_str = false; i += 3; continue
            }
            i += 1
            continue
        }
        if st.in_str {
            if c == 92 && i + 1 < n { i += 2; continue }
            if c == 34 { st.in_str = false }
            i += 1
            continue
        }
        if c == 47 && i + 1 < n {
            let nx = str.byte_at(ln, i + 1)
            if nx == 47 { break }
            if nx == 42 { st.comment_depth += 1; i += 2; continue }
        }
        if c == 34 {
            if i + 2 < n && str.byte_at(ln, i + 1) == 34 && str.byte_at(ln, i + 2) == 34 {
                st.in_triple_str = true; i += 3; continue
            }
            st.in_str = true; i += 1; continue
        }
        if c == 39 {
            // Skip character literal ('a' or '\n') so '{' / '}' don't shift brace_depth.
            if i + 1 < n && str.byte_at(ln, i + 1) == 92 {
                if i + 3 < n && str.byte_at(ln, i + 3) == 39 { i += 4; continue }
            } else if i + 2 < n && str.byte_at(ln, i + 2) == 39 {
                i += 3; continue
            }
        }
        if c == 123 {
            if st.brace_depth == 0 && may_extern { st.in_extern_block = true }
            st.brace_depth += 1
        } else if c == 125 {
            if st.brace_depth > 0 { st.brace_depth -= 1 }
            if st.brace_depth == 0 { st.in_extern_block = false }
        }
        i += 1
    }
}

struct LspHit {
    uri: str,
    line: i64,
    col: i64,
    text: str,
}

fn lsp_find_decl_in(src: str, uri: str, name: str) -> LspHit {
    var hit = LspHit { uri: "", line: -1, col: 0, text: "" }
    var st = lsp_scan_state_new()
    var line: i64 = 0
    for ln in src.lines() {
        let can_decl = st.comment_depth == 0 && !st.in_str && !st.in_triple_str &&
                       (st.brace_depth == 0 || (st.in_extern_block && st.brace_depth == 1))
        if can_decl {
            let d = lsp_parse_decl_line(ln)
            if str.len(d.kw) > 0 && str.eq(d.name, name) {
                hit = LspHit { uri: str.concat(uri, ""), line: line, col: lsp_byte_to_utf16_col(ln, d.col), text: str.trim(ln) }
                return hit
            }
        }
        lsp_scan_advance_line(mut st, ln)
        line += 1
    }
    hit
}

fn lsp_should_skip_path(f: str) -> bool {
    let nf = str.replace_all(f, "\\", "/")
    str.contains(nf, "/build/") || str.starts_with(nf, "build/") ||
    str.contains(nf, "/.git/") || str.starts_with(nf, ".git/") ||
    str.contains(nf, "/.grace_deps/") || str.starts_with(nf, ".grace_deps/")
}

fn lsp_find_decl(uri: str, src: str, name: str) -> LspHit with fs.Read {
    let local = lsp_find_decl_in(src, uri, name)
    if local.line >= 0 { return local }
    let self_path = lsp_uri_to_path(uri)
    let root = pkg_find_root(self_path)
    if str.len(root) == 0 { return local }
    var files = fs.walk_dir(root)
    var i: i64 = 0
    var scanned: i64 = 0
    while i < files.len() && scanned < 400 {
        let f = files.get(i)
        if str.ends_with(f, ".grace") && !lsp_should_skip_path(f) &&
           !str.eq(self_path, str.replace_all(f, "\\", "/"))
        {
            scanned += 1
            let text = fs.read_text(f)
            let hit = lsp_find_decl_in(text, lsp_path_to_uri(f), name)
            if hit.line >= 0 { return hit }
        }
        i += 1
    }
    local
}

fn lsp_document_symbols(id: i64, uri: str) with fs.Read {
    let doc_res = lsp_doc_get(uri)
    let src = if doc_res.0 { doc_res.1 } else { "" }
    var sb = StringBuilder.with_capacity(512)
    sb.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
    sb.push_i64(id)
    sb.push_str(",\"result\":[")
    var st = lsp_scan_state_new()
    var line: i64 = 0
    var count: i64 = 0
    for ln in src.lines() {
        let can_decl = st.comment_depth == 0 && !st.in_str && !st.in_triple_str &&
                       (st.brace_depth == 0 || (st.in_extern_block && st.brace_depth == 1))
        if can_decl {
            let d = lsp_parse_decl_line(ln)
            if str.len(d.kw) > 0 && str.len(d.name) > 0 {
                if count > 0 { sb.push_byte(44) }
                let endc = lsp_byte_to_utf16_col(ln, str.len(ln))
                let dcol = lsp_byte_to_utf16_col(ln, d.col)
                let dend = lsp_byte_to_utf16_col(ln, d.col + str.len(d.name))
                sb.push_str("{\"name\":\"")
                sb.push_str(lsp_json_escape(d.name))
                sb.push_str("\",\"kind\":")
                sb.push_i64(lsp_sym_kind(d.kw))
                sb.push_str(",\"range\":{\"start\":{\"line\":")
                sb.push_i64(line)
                sb.push_str(",\"character\":0},\"end\":{\"line\":")
                sb.push_i64(line)
                sb.push_str(",\"character\":")
                sb.push_i64(endc)
                sb.push_str("}},\"selectionRange\":{\"start\":{\"line\":")
                sb.push_i64(line)
                sb.push_str(",\"character\":")
                sb.push_i64(dcol)
                sb.push_str("},\"end\":{\"line\":")
                sb.push_i64(line)
                sb.push_str(",\"character\":")
                sb.push_i64(dend)
                sb.push_str("}}}")
                count += 1
            }
        }
        lsp_scan_advance_line(mut st, ln)
        line += 1
    }
    sb.push_str("]}")
    lsp_send(sb.finish())
}

fn lsp_formatting(id: i64, uri: str) with fs.Read {
    let doc_res = lsp_doc_get(uri)
    var result = "null"
    if doc_res.0 {
        let src = doc_res.1
        let formatted = format_grace_source(src)
        // Compute replacement range end from the ORIGINAL buffer so shorter
        // formatted outputs replace the entire document without duplicating tail lines.
        var end_line: i64 = 0
        var end_col: i64 = 0
        var p: i64 = 0
        let slen = str.len(src)
        while p < slen {
            let ch = str.byte_at(src, p)
            if ch == 10 {
                end_line += 1
                end_col = 0
            } else if ch != 13 {
                end_col += 1
            }
            p += 1
        }
        var sb = StringBuilder.with_capacity(str.len(formatted) + 128)
        sb.push_str("[{\"range\":{\"start\":{\"line\":0,\"character\":0},\"end\":{\"line\":")
        sb.push_i64(end_line)
        sb.push_str(",\"character\":")
        sb.push_i64(end_col)
        sb.push_str("}},\"newText\":\"")
        sb.push_str(lsp_json_escape(formatted))
        sb.push_str("\"}]")
        result = sb.finish()
    }
    var resp = StringBuilder.with_capacity(str.len(result) + 48)
    resp.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
    resp.push_i64(id)
    resp.push_str(",\"result\":")
    resp.push_str(result)
    resp.push_str("}")
    lsp_send(resp.finish())
}

fn lsp_symbol_result(method: str, id: i64, uri: str, src: str, line: i64, col: i64) with fs.Read {
    let word = lsp_word_at(src, line, col)
    if str.len(word) == 0 {
        var null_resp = StringBuilder.with_capacity(64)
        null_resp.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
        null_resp.push_i64(id)
        null_resp.push_str(",\"result\":null}")
        lsp_send(null_resp.finish())
        return
    }
    let hit = lsp_find_decl(uri, src, word)
    var resp = StringBuilder.with_capacity(256)
    resp.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
    resp.push_i64(id)
    resp.push_str(",\"result\":")
    if hit.line < 0 {
        resp.push_str("null")
    } else if str.eq(method, "textDocument/definition") {
        resp.push_str("{\"uri\":\"")
        resp.push_str(lsp_json_escape(hit.uri))
        resp.push_str("\",\"range\":{\"start\":{\"line\":")
        resp.push_i64(hit.line)
        resp.push_str(",\"character\":")
        resp.push_i64(hit.col)
        resp.push_str("},\"end\":{\"line\":")
        resp.push_i64(hit.line)
        resp.push_str(",\"character\":")
        resp.push_i64(hit.col + str.len(word))
        resp.push_str("}}}")
    } else {
        resp.push_str("{\"contents\":{\"kind\":\"plaintext\",\"value\":\"")
        resp.push_str(lsp_json_escape(hit.text))
        resp.push_str("\"}}")
    }
    resp.push_str("}")
    lsp_send(resp.finish())
}

fn lsp_publish_diags(uri: str, src: str) with fs.Read {
    let path = lsp_uri_to_path(uri)
    let m = parse_program(path, src)
    expand_derives_and_comptime(m)
    let _ = mono_module(m)
    expand_comptime_for_post_mono(m)
    effects_lower_module(m)
    let pkg_root = pkg_find_root(path)
    let pkg_ast = pkg_ast_load(pkg_root)
    if !pkg_ast.ok {
        let merr = pkg_ast_format_error(pkg_root, pkg_ast)
        var already = false
        var di_m: i64 = 0
        while di_m < g_diag_msg.len() {
            if str.eq(g_diag_code.get(di_m), "manifest_parse") && str.eq(g_diag_msg.get(di_m), merr) {
                already = true
                break
            }
            di_m += 1
        }
        if !already {
            diag_error("manifest_parse", merr, 0, 0, "fix package.grace syntax or schema")
        }
        fl_apply_pkg_ast(pkg_ast_parse_kind("Package {}", "Package"))
    } else {
        fl_apply_pkg_ast(pkg_ast)
    }
    let _ = check_module(m)
    var sb = StringBuilder.with_capacity(256)
    sb.push_str("{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{\"uri\":\"")
    sb.push_str(lsp_json_escape(uri))
    sb.push_str("\",\"diagnostics\":[")
    let total = g_diag_sev.len()
    let slen = str.len(src)
    var emitted: i64 = 0
    var i: i64 = 0
    while i < total {
        var st: i64 = g_diag_st[i]
        // Diagnostics from imported modules live at byte offsets > slen; skip them
        // so we never publish another file's warning/error onto `uri` at EOF.
        if st > slen {
            i += 1
            continue
        }
        if emitted > 0 { sb.push_byte(44) }
        if st < 0 { st = 0 }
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
        emitted += 1
        i += 1
    }
    sb.push_str("]}}")
    lsp_send(sb.finish())
}

fn lsp_line_byte_start(src: str, line_no: i64) -> i64 {
    if line_no <= 0 { return 0 }
    var line: i64 = 0
    var i: i64 = 0
    let n = str.len(src)
    while i < n {
        if str.byte_at(src, i) == 10 {
            line += 1
            if line == line_no { return i + 1 }
        }
        i += 1
    }
    -1
}

fn lsp_line_slice(src: str, line_no: i64) -> str {
    let b = lsp_line_bounds(src, line_no)
    if b.0 < 0 { return "" }
    str.slice(src, b.0, b.1)
}

/// LSP positions are UTF-16 code units; Grace source buffers are UTF-8 bytes.
fn lsp_utf16_to_byte_col(line: str, col: i64) -> i64 {
    var u: i64 = 0
    var i: i64 = 0
    let n = str.len(line)
    while i < n && u < col {
        let c = str.byte_at(line, i)
        if c < 128 { i += 1; u += 1 }
        else if c < 224 { i += if i + 1 < n { 2 } else { 1 }; u += 1 }
        else if c < 240 { i += if i + 2 < n { 3 } else { 1 }; u += 1 }
        else { i += if i + 3 < n { 4 } else { 1 }; u += 2 }
    }
    i
}

fn lsp_byte_to_utf16_col(line: str, byte_col: i64) -> i64 {
    var u: i64 = 0
    var i: i64 = 0
    let n = str.len(line)
    while i < byte_col && i < n {
        let c = str.byte_at(line, i)
        if c < 128 { i += 1; u += 1 }
        else if c < 224 { i += if i + 1 < n { 2 } else { 1 }; u += 1 }
        else if c < 240 { i += if i + 2 < n { 3 } else { 1 }; u += 1 }
        else { i += if i + 3 < n { 4 } else { 1 }; u += 2 }
    }
    u
}

/// Applies LSP `textDocument/didChange` `contentChanges` (full-text or incremental
/// `range` edits) to the current buffer using the parsed `JsonDoc` tape API.
/// Handles arbitrary JSON key order, whitespace, `\uXXXX` escapes, unbounded edit
/// arrays, and UTF-16 <-> UTF-8 column conversion.
fn lsp_apply_content_changes(src: str, doc: JsonDoc) -> str {
    let params_idx = doc.obj_find(0, "params")
    if params_idx < 0 || doc.node_kind(params_idx) != 6 { return str.concat(src, "") }
    let changes_idx = doc.obj_find(params_idx, "contentChanges")
    if changes_idx < 0 || doc.node_kind(changes_idx) != 5 { return str.concat(src, "") }
    var text = str.concat(src, "")
    let arr_end = doc.node_end(changes_idx)
    var idx = changes_idx + 1
    while idx < arr_end {
        if doc.node_kind(idx) != 6 {
            idx = doc.node_next(idx)
            continue
        }
        let text_idx = doc.obj_find(idx, "text")
        if text_idx < 0 || doc.node_kind(text_idx) != 4 {
            idx = doc.node_next(idx)
            continue
        }
        let new_text = doc.node_str(text_idx)
        let range_idx = doc.obj_find(idx, "range")
        if range_idx >= 0 && doc.node_kind(range_idx) == 6 {
            let start_idx = doc.obj_find(range_idx, "start")
            let end_idx = doc.obj_find(range_idx, "end")
            if start_idx >= 0 && doc.node_kind(start_idx) == 6 &&
               end_idx >= 0 && doc.node_kind(end_idx) == 6
            {
                let sl_idx = doc.obj_find(start_idx, "line")
                let sc_idx = doc.obj_find(start_idx, "character")
                let el_idx = doc.obj_find(end_idx, "line")
                let ec_idx = doc.obj_find(end_idx, "character")
                if sl_idx >= 0 && sc_idx >= 0 && el_idx >= 0 && ec_idx >= 0 {
                    let sl = doc.node_i64(sl_idx)
                    let sc = doc.node_i64(sc_idx)
                    let el = doc.node_i64(el_idx)
                    let ec = doc.node_i64(ec_idx)
                    if sl >= 0 && sc >= 0 && el >= sl && ec >= 0 {
                        let tlen = str.len(text)
                        let sb = lsp_line_byte_start(text, sl)
                        let eb = lsp_line_byte_start(text, el)
                        if sb >= 0 && eb >= 0 && eb <= tlen {
                            let bst = sb + lsp_utf16_to_byte_col(lsp_line_slice(text, sl), sc)
                            let ben = eb + lsp_utf16_to_byte_col(lsp_line_slice(text, el), ec)
                            if bst <= ben && ben <= tlen {
                                text = str.concat(str.slice(text, 0, bst), str.concat(new_text, str.slice(text, ben, tlen)))
                            }
                        }
                    }
                }
            }
        } else {
            text = new_text
        }
        idx = doc.node_next(idx)
    }
    text
}

/// Collects top-level declaration names and their keyword kinds as flat
/// `(name, keyword)` pairs. Kept separate from JSON emission so mutable
/// collections stay local to a single frame (no `mut Dict` parameters).
fn lsp_decl_names(src: str) -> StrVec {
    var items = StrVec.with_capacity(64)
    var st = lsp_scan_state_new()
    for ln in src.lines() {
        let can_decl = st.comment_depth == 0 && !st.in_str && !st.in_triple_str &&
                       (st.brace_depth == 0 || (st.in_extern_block && st.brace_depth == 1))
        if can_decl {
            let d = lsp_parse_decl_line(ln)
            if str.len(d.kw) > 0 && str.len(d.name) > 0 && items.len() < 240 {
                items.push(d.name)
                items.push(d.kw)
            }
        }
        lsp_scan_advance_line(mut st, ln)
    }
    items
}

fn lsp_completion_kind(kw: str) -> i64 {
    if str.eq(kw, "kw") { return 14 }
    if str.eq(kw, "fn") { return 3 }
    if str.eq(kw, "struct") { return 22 }
    if str.eq(kw, "enum") { return 13 }
    if str.eq(kw, "trait") || str.eq(kw, "effect") { return 8 }
    if str.eq(kw, "const") { return 21 }
    6
}

/// `textDocument/completion`: keyword + local/package declaration prefix completion.
/// Pure lexical scanning keeps the response bounded and deterministic.
fn lsp_completion(id: i64, uri: str, src: str, line: i64, col: i64) with fs.Read {
    let prefix = lsp_prefix_at(src, line, col)
    var items = StrVec.with_capacity(256)
    let kw_csv = "and,as,async,await,break,catch,comptime,const,continue,copy,defer,dyn,effect,else,enum,extern,false,fn,for,handle,handler,if,impl,in,is,let,loop,match,must,mut,not,or,pub,ref,return,self,Self,static,struct,take,test,throw,throws,trait,true,try,type,union,use,var,where,while,with"
    var kp: i64 = 0
    let kn = str.len(kw_csv)
    while kp < kn {
        var ke = kp
        while ke < kn && str.byte_at(kw_csv, ke) != 44 { ke += 1 }
        if items.len() < 240 {
            items.push(str.slice(kw_csv, kp, ke))
            items.push("kw")
        }
        kp = ke + 1
    }
    let local = lsp_decl_names(src)
    var i: i64 = 0
    while i < local.len() && items.len() < 400 {
        items.push(local.get(i))
        items.push(local.get(i + 1))
        i += 2
    }
    let self_path = lsp_uri_to_path(uri)
    let root = pkg_find_root(self_path)
    if str.len(root) > 0 {
        var files = fs.walk_dir(root)
        var fi: i64 = 0
        var scanned: i64 = 0
        while fi < files.len() && scanned < 100 && items.len() < 400 {
            let f = files.get(fi)
            if str.ends_with(f, ".grace") && !lsp_should_skip_path(f) &&
               !str.eq(self_path, str.replace_all(f, "\\", "/"))
            {
                scanned += 1
                let more = lsp_decl_names(fs.read_text(f))
                var mi: i64 = 0
                while mi < more.len() && items.len() < 400 {
                    items.push(more.get(mi))
                    items.push(more.get(mi + 1))
                    mi += 2
                }
            }
            fi += 1
        }
    }
    var sb = StringBuilder.with_capacity(1024)
    sb.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
    sb.push_i64(id)
    sb.push_str(",\"result\":[")
    var seen = StrVec.with_capacity(128)
    var count: i64 = 0
    i = 0
    while i + 1 < items.len() && count < 120 {
        let label = items.get(i)
        let kw = items.get(i + 1)
        var dup = false
        var j: i64 = 0
        while j < seen.len() {
            if str.eq(seen.get(j), label) { dup = true; break }
            j += 1
        }
        if str.len(label) > 0 && !dup && str.starts_with(label, prefix) {
            seen.push(label)
            if count > 0 { sb.push_byte(44) }
            sb.push_str("{\"label\":\"")
            sb.push_str(lsp_json_escape(label))
            sb.push_str("\",\"kind\":")
            sb.push_i64(lsp_completion_kind(kw))
            sb.push_str("}")
            count += 1
        }
        i += 2
    }
    sb.push_str("]}")
    lsp_send(sb.finish())
}

fn lsp_valid_rename_name(name: str) -> bool {
    let n = str.len(name)
    if n == 0 { return false }
    var i: i64 = 0
    while i < n {
        if !lsp_is_ident_char(str.byte_at(name, i)) { return false }
        i += 1
    }
    let c = str.byte_at(name, 0)
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 95
}

fn lsp_is_keyword(name: str) -> bool {
    let kws = ",and,as,assert,async,await,become,break,catch,check,comptime,const,continue,copy,defer,dyn,effect,else,enum,errdefer,extern,false,fn,for,handle,handler,if,impl,in,is,let,loop,match,must,mut,never,not,or,pub,ref,return,self,Self,static,struct,take,test,throw,throws,trait,true,try,type,union,use,var,where,while,with,"
    str.contains(kws, str.concat(",", str.concat(name, ",")))
}

/// `textDocument/rename`: whole-word replacement within the active document,
/// skipping comments, strings and character literals to avoid corrupting literals.
fn lsp_rename(id: i64, uri: str, src: str, line: i64, col: i64, new_name: str) {
    let old = lsp_word_at(src, line, col)
    if str.len(old) == 0 || !lsp_valid_rename_name(old) || !lsp_valid_rename_name(new_name) ||
       lsp_is_keyword(old) || lsp_is_keyword(new_name)
    {
        var err = StringBuilder.with_capacity(128)
        err.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
        err.push_i64(id)
        err.push_str(",\"error\":{\"code\":-32602,\"message\":\"invalid rename target or newName\"}}")
        lsp_send(err.finish())
        return
    }
    let target_line_str = lsp_line_slice(src, line)
    let target_bcol = if col > 0 { lsp_utf16_to_byte_col(target_line_str, col) } else { 0 }
    let old_len = str.len(old)
    var sb = StringBuilder.with_capacity(256)
    var count: i64 = 0
    var cursor_in_code = false
    var st = lsp_scan_state_new()
    var lno: i64 = 0
    for ln in src.lines() {
        let n = str.len(ln)
        var i: i64 = 0
        while i < n {
            let c = str.byte_at(ln, i)
            if st.comment_depth > 0 {
                if c == 47 && i + 1 < n && str.byte_at(ln, i + 1) == 42 { st.comment_depth += 1; i += 2; continue }
                if c == 42 && i + 1 < n && str.byte_at(ln, i + 1) == 47 { st.comment_depth -= 1; i += 2; continue }
                i += 1
                continue
            }
            if st.in_triple_str {
                if c == 34 && i + 2 < n && str.byte_at(ln, i + 1) == 34 && str.byte_at(ln, i + 2) == 34 {
                    st.in_triple_str = false; i += 3; continue
                }
                i += 1
                continue
            }
            if st.in_str {
                if c == 92 && i + 1 < n { i += 2; continue }
                if c == 34 { st.in_str = false }
                i += 1
                continue
            }
            if c == 47 && i + 1 < n {
                let nx = str.byte_at(ln, i + 1)
                if nx == 47 { break }
                if nx == 42 { st.comment_depth += 1; i += 2; continue }
            }
            if c == 34 {
                if i + 2 < n && str.byte_at(ln, i + 1) == 34 && str.byte_at(ln, i + 2) == 34 {
                    st.in_triple_str = true; i += 3; continue
                }
                st.in_str = true; i += 1; continue
            }
            if c == 39 {
                if i + 1 < n && str.byte_at(ln, i + 1) == 92 {
                    if i + 3 < n && str.byte_at(ln, i + 3) == 39 { i += 4; continue }
                } else if i + 2 < n && str.byte_at(ln, i + 2) == 39 {
                    i += 3; continue
                }
            }
            if c == 123 { st.brace_depth += 1; i += 1; continue }
            if c == 125 {
                if st.brace_depth > 0 { st.brace_depth -= 1 }
                i += 1
                continue
            }
            if lsp_is_ident_char(c) {
                let wst = i
                while i < n && lsp_is_ident_char(str.byte_at(ln, i)) { i += 1 }
                if i - wst == old_len && str.eq(str.slice(ln, wst, i), old) {
                    if lno == line && wst <= target_bcol && target_bcol <= i {
                        cursor_in_code = true
                    }
                    if count > 0 { sb.push_byte(44) }
                    sb.push_str("{\"range\":{\"start\":{\"line\":")
                    sb.push_i64(lno)
                    sb.push_str(",\"character\":")
                    sb.push_i64(lsp_byte_to_utf16_col(ln, wst))
                    sb.push_str("},\"end\":{\"line\":")
                    sb.push_i64(lno)
                    sb.push_str(",\"character\":")
                    sb.push_i64(lsp_byte_to_utf16_col(ln, i))
                    sb.push_str("}},\"newText\":\"")
                    sb.push_str(lsp_json_escape(new_name))
                    sb.push_str("\"}")
                    count += 1
                }
                continue
            }
            i += 1
        }
        lno += 1
    }
    if !cursor_in_code {
        var err = StringBuilder.with_capacity(128)
        err.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
        err.push_i64(id)
        err.push_str(",\"error\":{\"code\":-32602,\"message\":\"cannot rename inside comment or string literal\"}}")
        lsp_send(err.finish())
        return
    }
    let edits_json = sb.finish()
    var resp = StringBuilder.with_capacity(str.len(edits_json) + 128)
    resp.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
    resp.push_i64(id)
    resp.push_str(",\"result\":{\"changes\":{\"")
    resp.push_str(lsp_json_escape(uri))
    resp.push_str("\":[")
    resp.push_str(edits_json)
    resp.push_str("]}}}")
    lsp_send(resp.finish())
}

/// Fixed-width depth key so lexical scope containment is a string comparison.
fn lsp_depth_key(depth: i64) -> str {
    str.pad_left(str.from_i64(depth), 5, "0")
}

fn lsp_local_shadowed(locals: StrVec, name: str, depth: i64) -> bool {
    let cur = lsp_depth_key(depth)
    var i = locals.len() - 2
    while i >= 0 {
        if str.cmp(locals.get(i), cur) <= 0 && str.eq(locals.get(i + 1), name) {
            return true
        }
        i -= 2
    }
    false
}

fn lsp_locals_pop_depth(mut locals: StrVec, depth: i64) {
    let key = lsp_depth_key(depth)
    while locals.len() >= 2 && str.eq(locals.get(locals.len() - 2), key) {
        let _ = locals.pop()
        let _ = locals.pop()
    }
}

fn lsp_vec_has(v: StrVec, needle: str) -> bool {
    var i: i64 = 0
    while i < v.len() {
        if str.eq(v.get(i), needle) { return true }
        i += 1
    }
    false
}

/// Parses the bound identifier after `let`, `var`, or `for`, skipping leading
/// `mut`, `take`, `ref`, and `&` modifiers. Returns `(start_col, end_col)` or
/// `(-1, -1)` if no identifier follows.
fn lsp_parse_binding_ident(ln: str, after_kw: i64) -> (i64, i64) {
    let n = str.len(ln)
    var p = lsp_skip_ws(ln, after_kw)
    var mods: i64 = 0
    while mods < 4 && p < n {
        if str.byte_at(ln, p) == 38 {
            p = lsp_skip_ws(ln, p + 1)
            mods += 1
            continue
        }
        var e = p
        while e < n && lsp_is_ident_char(str.byte_at(ln, e)) { e += 1 }
        if e == p { return (-1, -1) }
        let w = str.slice(ln, p, e)
        if str.eq(w, "mut") || str.eq(w, "take") || str.eq(w, "ref") {
            p = lsp_skip_ws(ln, e)
            mods += 1
            continue
        }
        return (p, e)
    }
    (-1, -1)
}

/// True when `raw_line` begins a top-level/member construct that does not
/// match `lsp_parse_decl_line` (e.g. `test`, `handler`, `union`, `comptime`,
/// `use`, generic `impl[...]`, or an `extern "..." {` block) and therefore
/// terminates any preceding bodyless `fn` signature.
fn lsp_line_starts_non_decl_item(raw_line: str) -> bool {
    if lsp_line_opens_extern_block(raw_line) { return true }
    let n = str.len(raw_line)
    var p = lsp_skip_ws(raw_line, 0)
    if p >= n { return false }
    if lsp_starts_word(raw_line, p, "pub") {
        p += 3
        if p < n && str.byte_at(raw_line, p) == 40 {
            let cp = str.find_from(raw_line, ")", p)
            if cp < 0 { return false }
            p = cp + 1
        }
        p = lsp_skip_ws(raw_line, p)
    }
    lsp_starts_word(raw_line, p, "test") ||
        lsp_starts_word(raw_line, p, "handler") ||
        lsp_starts_word(raw_line, p, "impl") ||
        lsp_starts_word(raw_line, p, "union") ||
        lsp_starts_word(raw_line, p, "comptime") ||
        lsp_starts_word(raw_line, p, "use")
}

/// Single lexical pass over one document that both verifies the cursor is in
/// active code (not a comment/string/shadowed local) and collects exact whole-word
/// occurrences of `name`, skipping comments, strings, char literals, other
/// declarations and shadowed local bindings. Hits are flat
/// `(line, u16_start, u16_end, is_target_decl)` quadruples.
fn lsp_scan_refs(src: str, uri: str, name: str, decl_uri: str, decl_line: i64,
                 decl_col: i64, include_decl: bool, cursor_line: i64,
                 cursor_bcol: i64, max_hits: i64) -> (bool, StrVec) {
    var hits = StrVec.with_capacity(32)
    var locals = StrVec.with_capacity(32)
    var st = lsp_scan_state_new()
    var cursor_ok = false
    var cursor_checked = false
    // State for multi-line `fn` parameter lists and bodyless `fn` declarations
    // (extern/trait signatures): params are buffered until the body `{` actually
    // opens so bodyless `fn`s never leak shadowed names into later items.
    var pending_fn_active = false
    var pending_fn_seen_lparen = false
    var fn_param_paren_depth: i64 = 0
    var pending_fn_params = StrVec.with_capacity(8)
    // State for `extern "..." { ... }` blocks (including next-line `{`).
    var pending_extern = false
    // State for `let`/`var` (scan RHS initializer before pushing local shadow)
    // and `for` (push loop binder at loop body depth `brace_depth + 1`).
    var pending_let_name = ""
    var pending_let_depth: i64 = -1
    var pending_let_col: i64 = -1
    var pending_for_binder = ""
    var pending_for_col: i64 = -1
    var line: i64 = 0
    for ln in src.lines() {
        let n = str.len(ln)
        pending_let_col = -1
        pending_for_col = -1
        let in_code = st.comment_depth == 0 && !st.in_str && !st.in_triple_str
        let can_decl = in_code &&
                       (st.brace_depth == 0 || (st.in_extern_block && st.brace_depth == 1))
        let any_decl = if in_code && fn_param_paren_depth == 0 {
            lsp_parse_decl_line(ln)
        } else {
            LspDecl { kw: "", name: "", col: 0 }
        }
        let d = if can_decl { any_decl } else { LspDecl { kw: "", name: "", col: 0 } }
        let decl_word_col = if str.len(d.kw) > 0 && str.eq(d.name, name) { d.col } else { -1 }
        if in_code && st.brace_depth == 0 && lsp_line_opens_extern_block(ln) {
            pending_extern = true
        }
        // A new declaration or non-decl block opener while a previous `fn` header
        // never opened a `{` body means the previous `fn` was bodyless (extern/trait
        // signature): discard its params so they cannot leak into following blocks.
        if pending_fn_active && in_code && fn_param_paren_depth == 0 &&
           (str.len(any_decl.kw) > 0 || lsp_line_starts_non_decl_item(ln))
        {
            pending_fn_active = false
            pending_fn_seen_lparen = false
            pending_fn_params.clear()
        }
        var fn_header_name_end: i64 = -1
        if in_code && fn_param_paren_depth == 0 && str.eq(any_decl.kw, "fn") {
            pending_fn_active = true
            pending_fn_seen_lparen = false
            pending_fn_params.clear()
            fn_header_name_end = any_decl.col + str.len(any_decl.name)
            pending_extern = false
        } else if in_code && st.brace_depth == 0 && str.len(d.kw) > 0 {
            pending_extern = false
        }
        var i: i64 = 0
        while i < n {
            if !cursor_checked && line == cursor_line && i >= cursor_bcol {
                if st.comment_depth > 0 || st.in_str || st.in_triple_str {
                    cursor_ok = false
                    cursor_checked = true
                } else if !lsp_is_ident_char(str.byte_at(ln, i)) {
                    let shadowed_now = lsp_local_shadowed(locals, name, st.brace_depth) ||
                        (pending_fn_active && pending_fn_seen_lparen && lsp_vec_has(pending_fn_params, name))
                    cursor_ok = !shadowed_now
                    cursor_checked = true
                }
            }
            let c = str.byte_at(ln, i)
            if st.comment_depth > 0 {
                if c == 47 && i + 1 < n && str.byte_at(ln, i + 1) == 42 { st.comment_depth += 1; i += 2; continue }
                if c == 42 && i + 1 < n && str.byte_at(ln, i + 1) == 47 { st.comment_depth -= 1; i += 2; continue }
                i += 1
                continue
            }
            if st.in_triple_str {
                if c == 34 && i + 2 < n && str.byte_at(ln, i + 1) == 34 && str.byte_at(ln, i + 2) == 34 {
                    st.in_triple_str = false; i += 3; continue
                }
                i += 1
                continue
            }
            if st.in_str {
                if c == 92 && i + 1 < n { i += 2; continue }
                if c == 34 { st.in_str = false }
                i += 1
                continue
            }
            if c == 47 && i + 1 < n {
                let nx = str.byte_at(ln, i + 1)
                if nx == 47 {
                    if !cursor_checked && line == cursor_line && cursor_bcol >= i {
                        cursor_ok = false
                        cursor_checked = true
                    }
                    break
                }
                if nx == 42 { st.comment_depth += 1; i += 2; continue }
            }
            if c == 34 {
                if i + 2 < n && str.byte_at(ln, i + 1) == 34 && str.byte_at(ln, i + 2) == 34 {
                    st.in_triple_str = true; i += 3; continue
                }
                st.in_str = true; i += 1; continue
            }
            if c == 39 {
                if i + 1 < n && str.byte_at(ln, i + 1) == 92 {
                    if i + 3 < n && str.byte_at(ln, i + 3) == 39 { i += 4; continue }
                } else if i + 2 < n && str.byte_at(ln, i + 2) == 39 {
                    i += 3; continue
                }
            }
            if c == 40 {
                if pending_fn_active && i >= fn_header_name_end &&
                   (!pending_fn_seen_lparen || fn_param_paren_depth > 0)
                {
                    pending_fn_seen_lparen = true
                    fn_param_paren_depth += 1
                }
                i += 1
                continue
            }
            if c == 41 {
                if fn_param_paren_depth > 0 { fn_param_paren_depth -= 1 }
                i += 1
                continue
            }
            if c == 59 {
                if pending_fn_active && fn_param_paren_depth == 0 {
                    pending_fn_active = false
                    pending_fn_seen_lparen = false
                    pending_fn_params.clear()
                }
                if str.len(pending_let_name) > 0 && st.brace_depth == pending_let_depth {
                    locals.push(lsp_depth_key(pending_let_depth))
                    locals.push(pending_let_name)
                    pending_let_name = ""
                    pending_let_depth = -1
                }
                i += 1
                continue
            }
            if lsp_is_ident_char(c) {
                let wst = i
                while i < n && lsp_is_ident_char(str.byte_at(ln, i)) { i += 1 }
                let w = str.slice(ln, wst, i)
                var is_local_binding_here = false
                if pending_fn_active && fn_param_paren_depth == 1 {
                    let q = lsp_skip_ws(ln, i)
                    if q < n && str.byte_at(ln, q) == 58 && !lsp_is_keyword(w) {
                        pending_fn_params.push(w)
                        is_local_binding_here = true
                    }
                }
                if str.eq(w, "let") || str.eq(w, "var") {
                    let b = lsp_parse_binding_ident(ln, i)
                    if b.0 >= 0 && b.1 > b.0 {
                        let bname = str.slice(ln, b.0, b.1)
                        if !lsp_is_keyword(bname) {
                            pending_let_name = bname
                            pending_let_depth = st.brace_depth
                            pending_let_col = b.0
                        }
                    }
                } else if str.eq(w, "for") {
                    let b = lsp_parse_binding_ident(ln, i)
                    if b.0 >= 0 && b.1 > b.0 {
                        let bname = str.slice(ln, b.0, b.1)
                        if !lsp_is_keyword(bname) {
                            pending_for_binder = bname
                            pending_for_col = b.0
                        }
                    }
                }
                if wst == pending_let_col || wst == pending_for_col {
                    is_local_binding_here = true
                }
                let is_decl_here = wst == decl_word_col
                let shadowed_here = !is_decl_here && (
                    is_local_binding_here ||
                    lsp_local_shadowed(locals, name, st.brace_depth) ||
                    (pending_fn_active && pending_fn_seen_lparen && lsp_vec_has(pending_fn_params, name))
                )
                if !cursor_checked && line == cursor_line && wst <= cursor_bcol && cursor_bcol <= i {
                    cursor_ok = !shadowed_here
                    cursor_checked = true
                }
                if str.eq(w, name) {
                    let u16_st = lsp_byte_to_utf16_col(ln, wst)
                    let is_target_decl = is_decl_here && str.eq(uri, decl_uri) &&
                                         line == decl_line && u16_st == decl_col
                    if (!is_decl_here || (is_target_decl && include_decl)) &&
                       hits.len() < max_hits * 4 &&
                       !shadowed_here
                    {
                        hits.push(str.from_i64(line))
                        hits.push(str.from_i64(u16_st))
                        hits.push(str.from_i64(lsp_byte_to_utf16_col(ln, i)))
                        hits.push(if is_target_decl { "1" } else { "0" })
                    }
                }
                continue
            }
            if c == 123 {
                if st.brace_depth == 0 && pending_extern {
                    st.in_extern_block = true
                    pending_extern = false
                }
                st.brace_depth += 1
                if pending_fn_active && fn_param_paren_depth == 0 {
                    let fk = lsp_depth_key(st.brace_depth)
                    var pi: i64 = 0
                    while pi < pending_fn_params.len() {
                        locals.push(fk)
                        locals.push(pending_fn_params.get(pi))
                        pi += 1
                    }
                    pending_fn_params.clear()
                    pending_fn_active = false
                    pending_fn_seen_lparen = false
                }
                if str.len(pending_for_binder) > 0 {
                    locals.push(lsp_depth_key(st.brace_depth))
                    locals.push(pending_for_binder)
                    pending_for_binder = ""
                }
                i += 1
                continue
            }
            if c == 125 {
                if pending_fn_active && fn_param_paren_depth == 0 {
                    pending_fn_active = false
                    pending_fn_seen_lparen = false
                    pending_fn_params.clear()
                }
                if str.len(pending_let_name) > 0 && st.brace_depth == pending_let_depth {
                    pending_let_name = ""
                    pending_let_depth = -1
                }
                if st.brace_depth > 0 {
                    lsp_locals_pop_depth(mut locals, st.brace_depth)
                    st.brace_depth -= 1
                }
                if st.brace_depth == 0 { st.in_extern_block = false }
                i += 1
                continue
            }
            i += 1
        }
        if str.len(pending_let_name) > 0 && st.brace_depth == pending_let_depth {
            locals.push(lsp_depth_key(pending_let_depth))
            locals.push(pending_let_name)
            pending_let_name = ""
            pending_let_depth = -1
        }
        if !cursor_checked && line == cursor_line {
            let shadowed_eol = lsp_local_shadowed(locals, name, st.brace_depth) ||
                (pending_fn_active && pending_fn_seen_lparen && lsp_vec_has(pending_fn_params, name))
            cursor_ok = st.comment_depth == 0 && !st.in_str && !st.in_triple_str && !shadowed_eol
            cursor_checked = true
        }
        line += 1
    }
    (cursor_ok, hits)
}

fn lsp_send_empty_locations(id: i64) {
    var resp = StringBuilder.with_capacity(64)
    resp.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
    resp.push_i64(id)
    resp.push_str(",\"result\":[]}")
    lsp_send(resp.finish())
}

/// Candidate URIs for `textDocument/references`: active doc, other open session
/// docs, then bounded package files on disk (each URI appears at most once).
fn lsp_ref_doc_uris(active_uri: str) -> StrVec with fs.Read {
    var uris = StrVec.with_capacity(32)
    var seen = StrMap.with_capacity(256)
    if str.len(active_uri) > 0 {
        uris.push(active_uri)
        seen.insert(active_uri, 1)
    }
    lsp_docs_ensure()
    let open = g_lsp_docs.keys()
    var i: i64 = 0
    while i < open.len() && uris.len() < 260 {
        let u = open.get(i)
        if str.ends_with(u, ".grace") && !seen.contains(u) {
            uris.push(u)
            seen.insert(u, 1)
        }
        i += 1
    }
    var self_path = if str.len(active_uri) > 0 { lsp_uri_to_path(active_uri) } else { "" }
    if str.len(self_path) == 0 && uris.len() > 0 {
        self_path = lsp_uri_to_path(uris.get(0))
    }
    let root = if str.len(self_path) > 0 { pkg_find_root(self_path) } else { "" }
    if str.len(root) > 0 {
        var files = fs.walk_dir(root)
        var fi: i64 = 0
        var scanned: i64 = 0
        while fi < files.len() && scanned < 200 && uris.len() < 260 {
            let f = files.get(fi)
            let norm = str.replace_all(f, "\\", "/")
            if str.ends_with(norm, ".grace") && !lsp_should_skip_path(norm) {
                let furi = lsp_path_to_uri(f)
                if !seen.contains(furi) {
                    scanned += 1
                    uris.push(furi)
                    seen.insert(furi, 1)
                }
            }
            fi += 1
        }
    }
    uris
}

/// `textDocument/references`: exact whole-word references to the declaration
/// resolved by the existing definition/rename rules. Returns `[]` (never
/// fabricated symbols) when the cursor is on a comment, string, keyword or
/// shadowed local, or when no declaration resolves.
fn lsp_references(id: i64, uri: str, src: str, line: i64, col: i64,
                  include_decl: bool) with fs.Read {
    let word = lsp_word_at(src, line, col)
    if str.len(word) == 0 || !lsp_valid_rename_name(word) || lsp_is_keyword(word) {
        lsp_send_empty_locations(id)
        return
    }
    let hit = lsp_find_decl(uri, src, word)
    let b = lsp_line_bounds(src, line)
    if hit.line < 0 || b.0 < 0 {
        lsp_send_empty_locations(id)
        return
    }
    let line_str = str.slice(src, b.0, b.1)
    let bcol = if col > 0 { lsp_utf16_to_byte_col(line_str, col) } else { 0 }
    let uris = lsp_ref_doc_uris(uri)
    var sb = StringBuilder.with_capacity(512)
    sb.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
    sb.push_i64(id)
    sb.push_str(",\"result\":[")
    var count: i64 = 0
    var ui: i64 = 0
    while ui < uris.len() && count < 500 {
        let u = uris.get(ui)
        let dr = lsp_doc_get(u)
        if dr.0 {
            // Skip other open/package documents that declare their own top-level
            // item of the same name so unrelated local definitions do not bleed
            // references across files.
            if !str.eq(u, hit.uri) && lsp_find_decl_in(dr.1, u, word).line >= 0 {
                ui += 1
                continue
            }
            let scan = lsp_scan_refs(dr.1, u, word, hit.uri, hit.line, hit.col,
                                     include_decl, if ui == 0 { line } else { -1 },
                                     if ui == 0 { bcol } else { -1 }, 500)
            if ui == 0 && !scan.0 {
                lsp_send_empty_locations(id)
                return
            }
            let hits = scan.1
            var hi: i64 = 0
            while hi + 3 < hits.len() && count < 500 {
                if count > 0 { sb.push_byte(44) }
                sb.push_str("{\"uri\":\"")
                sb.push_str(lsp_json_escape(u))
                sb.push_str("\",\"range\":{\"start\":{\"line\":")
                sb.push_str(hits.get(hi))
                sb.push_str(",\"character\":")
                sb.push_str(hits.get(hi + 1))
                sb.push_str("},\"end\":{\"line\":")
                sb.push_str(hits.get(hi))
                sb.push_str(",\"character\":")
                sb.push_str(hits.get(hi + 2))
                sb.push_str("}}}")
                count += 1
                hi += 4
            }
        }
        ui += 1
    }
    sb.push_str("]}")
    lsp_send(sb.finish())
}

fn lsp_ws_symbol_match(name: str, query: str) -> bool {
    if str.len(query) == 0 { return true }
    str.contains(str.to_lower(name), str.to_lower(query))
}

/// `workspace/symbol`: case-insensitive substring filter over top-level and
/// `impl`-method declarations in currently open session documents, capped at
/// 120 items with deduplication by (uri, line, column, name).
fn lsp_workspace_symbols(id: i64, query: str) with fs.Read {
    lsp_docs_ensure()
    let uris = g_lsp_docs.keys()
    var sb = StringBuilder.with_capacity(1024)
    sb.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
    sb.push_i64(id)
    sb.push_str(",\"result\":[")
    var seen = StrVec.with_capacity(256)
    var count: i64 = 0
    var ui: i64 = 0
    while ui < uris.len() && ui < 200 && count < 120 {
        let u = uris.get(ui)
        let dr = lsp_doc_get(u)
        if dr.0 && str.ends_with(u, ".grace") {
            var st = lsp_scan_state_new()
            var impl_depth: i64 = -1
            var impl_entered = false
            var line: i64 = 0
            for ln in dr.1.lines() {
                let can_top = st.comment_depth == 0 && !st.in_str && !st.in_triple_str &&
                              (st.brace_depth == 0 || (st.in_extern_block && st.brace_depth == 1))
                let can_impl = impl_depth >= 0 && impl_entered && st.brace_depth == impl_depth &&
                               st.comment_depth == 0 && !st.in_str && !st.in_triple_str
                if can_top || can_impl {
                    let d = lsp_parse_decl_line(ln)
                    if can_top && str.eq(d.kw, "impl") {
                        impl_depth = st.brace_depth + 1
                        impl_entered = false
                    } else if can_top && !impl_entered && str.len(d.kw) > 0 {
                        impl_depth = -1
                    }
                    if str.len(d.kw) > 0 && str.len(d.name) > 0 && lsp_ws_symbol_match(d.name, query) {
                        let dcol = lsp_byte_to_utf16_col(ln, d.col)
                        let dend = lsp_byte_to_utf16_col(ln, d.col + str.len(d.name))
                        let key = str.concat(u, str.concat("|", str.concat(str.from_i64(line),
                                  str.concat("|", str.concat(str.from_i64(dcol), str.concat("|", d.name))))))
                        var dup = false
                        var si: i64 = 0
                        while si < seen.len() {
                            if str.eq(seen.get(si), key) { dup = true; break }
                            si += 1
                        }
                        if !dup {
                            seen.push(key)
                            if count > 0 { sb.push_byte(44) }
                            sb.push_str("{\"name\":\"")
                            sb.push_str(lsp_json_escape(d.name))
                            sb.push_str("\",\"kind\":")
                            sb.push_i64(lsp_sym_kind(d.kw))
                            sb.push_str(",\"location\":{\"uri\":\"")
                            sb.push_str(lsp_json_escape(u))
                            sb.push_str("\",\"range\":{\"start\":{\"line\":")
                            sb.push_i64(line)
                            sb.push_str(",\"character\":")
                            sb.push_i64(dcol)
                            sb.push_str("},\"end\":{\"line\":")
                            sb.push_i64(line)
                            sb.push_str(",\"character\":")
                            sb.push_i64(dend)
                            sb.push_str("}}}}")
                            count += 1
                        }
                    }
                }
                lsp_scan_advance_line(mut st, ln)
                if impl_depth >= 0 {
                    if !impl_entered && st.brace_depth >= impl_depth {
                        impl_entered = true
                    } else if impl_entered && st.brace_depth < impl_depth {
                        impl_depth = -1
                        impl_entered = false
                    }
                }
                line += 1
                if count >= 120 { break }
            }
        }
        ui += 1
    }
    sb.push_str("]}")
    lsp_send(sb.finish())
}


// ---------------------------------------------------------------------------
// Cross-package semantic LSP layer (AST declarations + `use` import graph)
// ---------------------------------------------------------------------------

static mut g_sem_syms: StrVec = 0
static mut g_sem_imports: StrVec = 0
static mut g_sem_files: StrVec = 0     // uri \t module
static mut g_sem_canonical: StrVec = 0 // realpath \t uri
static mut g_sem_file_mod: Dict = 0    // uri -> module
static mut g_sem_src_cache: Dict = 0   // uri -> indexed source text
static mut g_sem_init: i64 = 0
static mut g_sem_active_uri: str = ""
static mut g_sem_enabled: i64 = 0
static mut g_sem_dirty: i64 = 1
static mut g_sem_built_root: str = ""

struct LspSemCursor {
    in_code: bool,
    shadowed: bool,
    fail_closed: bool,
    word: str,
    qual: str,
    is_use_alias: bool,
    use_alias_target: str,
    byte_col: i64,
}

fn lsp_sem_ensure() {
    if g_sem_init == 0 {
        g_sem_syms = StrVec.with_capacity(256)
        g_sem_imports = StrVec.with_capacity(64)
        g_sem_files = StrVec.with_capacity(64)
        g_sem_canonical = StrVec.with_capacity(64)
        g_sem_file_mod = Dict.with_capacity(64)
        g_sem_src_cache = Dict.with_capacity(64)
        g_sem_init = 1
        g_sem_dirty = 1
    }
}

fn lsp_sem_src_get(uri: str) -> (bool, str) with fs.Read {
    lsp_docs_ensure()
    if g_lsp_docs.contains(uri) {
        return (true, g_lsp_docs.get(uri))
    }
    lsp_sem_ensure()
    if g_sem_src_cache.contains(uri) {
        return (true, g_sem_src_cache.get(uri))
    }
    lsp_doc_get(uri)
}

fn lsp_sem_module_for_norm(norm: str, mut root_cache: Dict) -> str with fs.Read {
    if str.len(norm) == 0 { return "" }
    let root = pkg_find_root(norm)
    var rel = norm
    if str.len(root) > 0 {
        var rnorm = root_cache.get(root)
        if str.len(rnorm) == 0 {
            let rrp = fs.realpath(root)
            rnorm = str.replace_all(if str.len(rrp) > 0 { rrp } else { root }, "\\", "/")
            while str.len(rnorm) > 1 && str.ends_with(rnorm, "/") {
                rnorm = str.slice(rnorm, 0, str.len(rnorm) - 1)
            }
            root_cache.set(root, rnorm)
        }
        if str.eq(rnorm, "/") {
            if str.starts_with(norm, "/") {
                rel = str.slice(norm, 1, str.len(norm))
            }
        } else {
            let prefix = str.concat(rnorm, "/")
            if str.starts_with(norm, prefix) {
                rel = str.slice(norm, str.len(prefix), str.len(norm))
            }
        }
    }
    while str.starts_with(rel, "/") {
        rel = str.slice(rel, 1, str.len(rel))
    }
    if str.ends_with(rel, ".grace") { rel = str.slice(rel, 0, str.len(rel) - 6) }
    str.replace_all(rel, "/", ".")
}

/// Rebuilds the bounded semantic index from open buffers and package files
/// when invalidated (`g_sem_dirty != 0`) or when switching package roots.
/// Deduplicates by canonical realpath while preserving the first-seen client
/// URI spelling. Deterministic; never reads the environment or spawns threads.
fn lsp_sem_build(active_uri: str) with fs.Read {
    lsp_sem_ensure()
    let active_path = if str.len(active_uri) > 0 { lsp_uri_to_path(active_uri) } else { "" }
    let req_root = if str.len(active_path) > 0 { pkg_find_root(active_path) } else { g_sem_built_root }
    if g_sem_dirty == 0 && str.eq(req_root, g_sem_built_root) {
        if str.len(active_uri) == 0 || str.len(lsp_sem_file_module(active_uri)) > 0 {
            return
        }
    }
    g_sem_syms.clear()
    g_sem_imports.clear()
    g_sem_files.clear()
    g_sem_canonical.clear()
    g_sem_file_mod.clear()
    g_sem_src_cache.clear()
    sem_reset()
    var seen_real = StrMap.with_capacity(256)
    var root_cache = Dict.with_capacity(8)
    let uris = lsp_ref_doc_uris(active_uri)
    var ui: i64 = 0
    while ui < uris.len() && ui < 260 && g_sem_syms.len() < 12000 {
        let u = uris.get(ui)
        let path = lsp_uri_to_path(u)
        let rp = if str.len(path) > 0 { fs.realpath(path) } else { "" }
        let real = if str.len(rp) > 0 { rp } else { u }
        if !seen_real.contains(real) {
            let dr = lsp_doc_get(u)
            if dr.0 {
                let norm = if str.len(path) > 0 {
                    str.replace_all(if str.len(rp) > 0 { rp } else { path }, "\\", "/")
                } else { "" }
                let module = lsp_sem_module_for_norm(norm, mut root_cache)
                if str.len(module) > 0 {
                    seen_real.insert(real, 1)
                    g_sem_canonical.push(str.concat(real, str.concat("\t", u)))
                    g_sem_files.push(str.concat(u, str.concat("\t", module)))
                    g_sem_file_mod.set(u, module)
                    g_sem_src_cache.set(u, dr.1)
                    sem_index_file(u, module, dr.1, mut g_sem_syms, mut g_sem_imports)
                }
            }
        }
        ui += 1
    }
    g_sem_imports = sem_normalize_imports(mut g_sem_syms, mut g_sem_imports)
    g_sem_built_root = req_root
    g_sem_dirty = 0
}

fn lsp_sem_file_module(uri: str) -> str {
    lsp_sem_ensure()
    g_sem_file_mod.get(uri)
}

fn lsp_sem_field(rec: str, idx: i64) -> str {
    if idx < 0 { return "" }
    let n = str.len(rec)
    var cur: i64 = 0
    var st: i64 = 0
    var i: i64 = 0
    while i <= n {
        if i == n || str.byte_at(rec, i) == 9 {
            if cur == idx { return str.slice(rec, st, i) }
            cur += 1
            st = i + 1
        }
        i += 1
    }
    ""
}

/// True when a non-range member/variant dot `.` immediately precedes the
/// identifier at byte offset `wst` (distinguishing `.Variant`, `get_box().m()`,
/// and `arr[0].m()` from range operators `0..hi` / `..hi`).
fn lsp_sem_has_leading_dot(raw: str, wst: i64) -> bool {
    var p = wst - 1
    while p >= 0 && (str.byte_at(raw, p) == 32 || str.byte_at(raw, p) == 9) {
        p -= 1
    }
    p >= 0 && str.byte_at(raw, p) == 46 && !(p >= 1 && str.byte_at(raw, p - 1) == 46)
}

/// Extracts the full dotted qualifier chain immediately preceding `.word`
/// starting at byte offset `wst` (e.g. `sub2.util` for `sub2.util.foo`,
/// `lib.Point` for `lib.Point.origin`, `""` for `..foo`, `.Some`,
/// `get_box().foo`, or chained `get_box().lib.foo`).
fn lsp_sem_dotted_qual(raw: str, wst: i64) -> str {
    if wst <= 1 || str.byte_at(raw, wst - 1) != 46 { return "" }
    let end_q = wst - 1
    var cur = end_q
    loop {
        if cur == 0 || !lsp_is_ident_char(str.byte_at(raw, cur - 1)) { break }
        while cur > 0 && lsp_is_ident_char(str.byte_at(raw, cur - 1)) { cur -= 1 }
        if cur > 1 && str.byte_at(raw, cur - 1) == 46 && lsp_is_ident_char(str.byte_at(raw, cur - 2)) {
            cur -= 1
            continue
        }
        break
    }
    if cur < end_q {
        if lsp_sem_has_leading_dot(raw, cur) { return "" }
        return str.slice(raw, cur, end_q)
    }
    ""
}

fn lsp_sem_is_decl_kw(w: str) -> bool {
    str.eq(w, "fn") || str.eq(w, "struct") || str.eq(w, "enum") ||
    str.eq(w, "trait") || str.eq(w, "const") || str.eq(w, "static") ||
    str.eq(w, "type") || str.eq(w, "effect") || str.eq(w, "union")
}

fn lsp_sem_src_has_any_alias(src: str, aliases: str) -> bool {
    let n = str.len(aliases)
    var p: i64 = 0
    while p < n {
        var e = p
        while e < n && str.byte_at(aliases, e) != 9 { e += 1 }
        if e > p && str.contains(src, str.slice(aliases, p, e)) { return true }
        p = e + 1
    }
    false
}

fn lsp_sem_first_segment(path: str) -> str {
    let dot = str.find(path, ".")
    if dot > 0 { str.slice(path, 0, dot) } else { str.slice(path, 0, str.len(path)) }
}

/// Scans `src` from line 0 through `target_line` with full lexical comment/
/// string/char-literal tracking, local binding scope tracking (`fn` params,
/// `let`, `var`, `for`, block `use`), `enum` body / `impl` header tracking,
/// and `use` import-list context.
fn lsp_sem_cursor_info(src: str, target_line: i64, target_col: i64) -> LspSemCursor {
    var res = LspSemCursor {
        in_code: false,
        shadowed: false,
        fail_closed: false,
        word: "",
        qual: "",
        is_use_alias: false,
        use_alias_target: "",
        byte_col: -1,
    }
    if target_line < 0 { return res }
    var locals = StrVec.with_capacity(32)
    var st = lsp_scan_state_new()
    var pending_fn_active = false
    var pending_fn_seen_lparen = false
    var fn_param_paren_depth: i64 = 0
    var pending_fn_params = StrVec.with_capacity(8)
    var pending_extern = false
    var pending_enum = false
    var enum_body_depth: i64 = -1
    var enum_paren_depth: i64 = 0
    var enum_bracket_depth: i64 = 0
    var enum_after_eq = false
    var pending_impl = false
    var pending_impl_target = ""
    var impl_hdr_bracket: i64 = 0
    var impl_body_depth: i64 = -1
    var impl_target = ""
    var pending_decl_name = false
    var pending_let_name = ""
    var pending_let_depth: i64 = -1
    var pending_let_col: i64 = -1
    var pending_for_binder = ""
    var pending_for_col: i64 = -1
    var in_use_stmt = false
    var in_use_brace = false
    var use_brace_mod = ""
    var use_path_buf = ""
    var use_last_mod = ""
    var use_last_sym = ""
    var use_after_as = false
    var line: i64 = 0
    for ln in src.lines() {
        let n = str.len(ln)
        if line > target_line { break }
        let target_bcol = if line == target_line { lsp_utf16_to_byte_col(ln, target_col) } else { -1 }
        var cursor_checked = false
        pending_let_col = -1
        pending_for_col = -1
        pending_decl_name = false
        if !in_use_brace {
            in_use_stmt = false
            use_path_buf = ""
            use_last_mod = ""
            use_last_sym = ""
            use_after_as = false
        }
        if enum_body_depth > 0 && st.brace_depth == enum_body_depth &&
           enum_paren_depth == 0 && enum_bracket_depth == 0
        {
            enum_after_eq = false
        }
        let in_code = st.comment_depth == 0 && !st.in_str && !st.in_triple_str
        let any_decl = if in_code && fn_param_paren_depth == 0 && !in_use_brace {
            lsp_parse_decl_line(ln)
        } else {
            LspDecl { kw: "", name: "", col: 0 }
        }
        if in_code && st.brace_depth == 0 && lsp_line_opens_extern_block(ln) {
            pending_extern = true
        }
        if pending_fn_active && in_code && fn_param_paren_depth == 0 &&
           (str.len(any_decl.kw) > 0 || lsp_line_starts_non_decl_item(ln))
        {
            pending_fn_active = false
            pending_fn_seen_lparen = false
            pending_fn_params.clear()
        }
        if pending_enum && in_code && fn_param_paren_depth == 0 &&
           ((str.len(any_decl.kw) > 0 && !str.eq(any_decl.kw, "enum")) || lsp_line_starts_non_decl_item(ln))
        {
            pending_enum = false
        }
        if pending_impl && in_code && fn_param_paren_depth == 0 &&
           ((str.len(any_decl.kw) > 0 && !str.eq(any_decl.kw, "impl")) ||
            (lsp_line_starts_non_decl_item(ln) && !lsp_starts_word(ln, lsp_skip_ws(ln, 0), "impl")))
        {
            pending_impl = false
            pending_impl_target = ""
            impl_hdr_bracket = 0
        }
        var fn_header_name_end: i64 = -1
        if in_code && fn_param_paren_depth == 0 && str.eq(any_decl.kw, "fn") {
            pending_fn_active = true
            pending_fn_seen_lparen = false
            pending_fn_params.clear()
            fn_header_name_end = any_decl.col + str.len(any_decl.name)
            pending_extern = false
        } else if in_code && st.brace_depth == 0 && str.len(any_decl.kw) > 0 {
            pending_extern = false
        }
        var i: i64 = 0
        while i < n {
            let c = str.byte_at(ln, i)
            if st.comment_depth > 0 {
                if !cursor_checked && line == target_line && i >= target_bcol {
                    res.in_code = false
                    cursor_checked = true
                }
                if c == 47 && i + 1 < n && str.byte_at(ln, i + 1) == 42 { st.comment_depth += 1; i += 2; continue }
                if c == 42 && i + 1 < n && str.byte_at(ln, i + 1) == 47 { st.comment_depth -= 1; i += 2; continue }
                i += 1
                continue
            }
            if st.in_triple_str {
                if !cursor_checked && line == target_line && i >= target_bcol {
                    res.in_code = false
                    cursor_checked = true
                }
                if c == 34 && i + 2 < n && str.byte_at(ln, i + 1) == 34 && str.byte_at(ln, i + 2) == 34 {
                    st.in_triple_str = false; i += 3; continue
                }
                i += 1
                continue
            }
            if st.in_str {
                if !cursor_checked && line == target_line && i >= target_bcol {
                    res.in_code = false
                    cursor_checked = true
                }
                if c == 92 && i + 1 < n { i += 2; continue }
                if c == 34 { st.in_str = false }
                i += 1
                continue
            }
            if c == 47 && i + 1 < n {
                let nx = str.byte_at(ln, i + 1)
                if nx == 47 {
                    if !cursor_checked && line == target_line && target_bcol >= i {
                        res.in_code = false
                        cursor_checked = true
                    }
                    break
                }
                if nx == 42 {
                    if !cursor_checked && line == target_line && target_bcol >= i && target_bcol < i + 2 {
                        res.in_code = false
                        cursor_checked = true
                    }
                    st.comment_depth += 1; i += 2; continue
                }
            }
            if c == 34 {
                if i + 2 < n && str.byte_at(ln, i + 1) == 34 && str.byte_at(ln, i + 2) == 34 {
                    if !cursor_checked && line == target_line && target_bcol >= i && target_bcol < i + 3 {
                        res.in_code = false
                        cursor_checked = true
                    }
                    st.in_triple_str = true; i += 3; continue
                }
                if !cursor_checked && line == target_line && target_bcol == i {
                    res.in_code = false
                    cursor_checked = true
                }
                st.in_str = true; i += 1; continue
            }
            if c == 39 {
                if i + 1 < n && str.byte_at(ln, i + 1) == 92 {
                    if i + 3 < n && str.byte_at(ln, i + 3) == 39 {
                        if !cursor_checked && line == target_line && target_bcol >= i && target_bcol <= i + 3 {
                            res.in_code = false
                            cursor_checked = true
                        }
                        i += 4; continue
                    }
                } else if i + 2 < n && str.byte_at(ln, i + 2) == 39 {
                    if !cursor_checked && line == target_line && target_bcol >= i && target_bcol <= i + 2 {
                        res.in_code = false
                        cursor_checked = true
                    }
                    i += 3; continue
                }
            }
            if !cursor_checked && line == target_line && !lsp_is_ident_char(c) && i > target_bcol {
                res.in_code = true
                cursor_checked = true
            }
            if c == 40 {
                pending_decl_name = false
                if pending_fn_active && i >= fn_header_name_end &&
                   (!pending_fn_seen_lparen || fn_param_paren_depth > 0)
                {
                    pending_fn_seen_lparen = true
                    fn_param_paren_depth += 1
                }
                if enum_body_depth > 0 && st.brace_depth >= enum_body_depth {
                    enum_paren_depth += 1
                }
                i += 1
                continue
            }
            if c == 41 {
                pending_decl_name = false
                if fn_param_paren_depth > 0 { fn_param_paren_depth -= 1 }
                if enum_body_depth > 0 && enum_paren_depth > 0 { enum_paren_depth -= 1 }
                i += 1
                continue
            }
            if c == 91 {
                pending_decl_name = false
                if pending_impl { impl_hdr_bracket += 1 }
                if enum_body_depth > 0 && st.brace_depth >= enum_body_depth {
                    enum_bracket_depth += 1
                }
                i += 1
                continue
            }
            if c == 93 {
                pending_decl_name = false
                if pending_impl && impl_hdr_bracket > 0 { impl_hdr_bracket -= 1 }
                if enum_body_depth > 0 && enum_bracket_depth > 0 { enum_bracket_depth -= 1 }
                i += 1
                continue
            }
            if c == 61 {
                pending_decl_name = false
                if enum_body_depth > 0 && st.brace_depth == enum_body_depth &&
                   enum_paren_depth == 0 && enum_bracket_depth == 0
                {
                    enum_after_eq = true
                }
                i += 1
                continue
            }
            if c == 44 {
                pending_decl_name = false
                if in_use_brace {
                    use_after_as = false
                    use_last_sym = ""
                }
                if enum_body_depth > 0 && st.brace_depth == enum_body_depth &&
                   enum_paren_depth == 0 && enum_bracket_depth == 0
                {
                    enum_after_eq = false
                }
                i += 1
                continue
            }
            if c == 59 {
                pending_decl_name = false
                pending_enum = false
                pending_impl = false
                pending_impl_target = ""
                impl_hdr_bracket = 0
                if pending_fn_active && fn_param_paren_depth == 0 {
                    pending_fn_active = false
                    pending_fn_seen_lparen = false
                    pending_fn_params.clear()
                }
                if str.len(pending_let_name) > 0 && st.brace_depth == pending_let_depth {
                    locals.push(lsp_depth_key(pending_let_depth))
                    locals.push(pending_let_name)
                    pending_let_name = ""
                    pending_let_depth = -1
                }
                in_use_stmt = false
                in_use_brace = false
                use_brace_mod = ""
                use_after_as = false
                i += 1
                continue
            }
            if lsp_is_ident_char(c) {
                let wst = i
                while i < n && lsp_is_ident_char(str.byte_at(ln, i)) { i += 1 }
                let w = str.slice(ln, wst, i)
                var is_use_alias = false
                var use_alias_target = ""
                if st.brace_depth == 0 && !in_use_stmt && !in_use_brace && str.eq(w, "use") {
                    in_use_stmt = true
                    use_path_buf = ""
                    use_last_mod = ""
                    use_last_sym = ""
                    use_after_as = false
                    if !cursor_checked && line == target_line && wst <= target_bcol && target_bcol <= i {
                        res.in_code = true
                        res.word = w
                        res.byte_col = wst
                        cursor_checked = true
                    }
                    continue
                }
                if in_use_stmt || in_use_brace {
                    var qual = lsp_sem_dotted_qual(ln, wst)
                    if str.eq(w, "as") {
                        use_after_as = true
                    } else if in_use_brace {
                        if use_after_as {
                            is_use_alias = true
                            if str.len(use_brace_mod) > 0 && str.len(use_last_sym) > 0 {
                                use_alias_target = str.concat(use_brace_mod, str.concat(".", use_last_sym))
                            }
                            use_after_as = false
                        } else {
                            qual = use_brace_mod
                            use_last_sym = w
                        }
                    } else {
                        if use_after_as {
                            is_use_alias = true
                            if str.len(use_last_mod) > 0 && str.len(use_last_sym) > 0 {
                                use_alias_target = str.concat(use_last_mod, str.concat(".", use_last_sym))
                            }
                            use_after_as = false
                        } else {
                            if str.len(qual) > 0 {
                                use_path_buf = str.concat(qual, str.concat(".", w))
                                use_last_mod = qual
                                use_last_sym = w
                            } else {
                                use_path_buf = w
                                use_last_mod = ""
                                use_last_sym = w
                            }
                        }
                    }
                    if !cursor_checked && line == target_line && wst <= target_bcol && target_bcol <= i {
                        res.in_code = true
                        res.word = w
                        res.qual = qual
                        res.is_use_alias = is_use_alias
                        res.use_alias_target = use_alias_target
                        res.byte_col = wst
                        cursor_checked = true
                    }
                    continue
                }
                var is_inline_decl_name = false
                if pending_decl_name {
                    if str.eq(w, "mut") {
                        // `static mut NAME`: keep pending_decl_name active for NAME.
                    } else {
                        is_inline_decl_name = true
                        pending_decl_name = false
                    }
                } else if lsp_sem_is_decl_kw(w) {
                    let nxt = lsp_skip_ws(ln, i)
                    if nxt < n && lsp_is_ident_char(str.byte_at(ln, nxt)) {
                        pending_decl_name = true
                        if str.eq(w, "enum") && enum_body_depth < 0 {
                            pending_enum = true
                        } else if str.eq(w, "fn") && fn_param_paren_depth == 0 {
                            pending_fn_active = true
                            pending_fn_seen_lparen = false
                            pending_fn_params.clear()
                            fn_header_name_end = nxt
                        }
                    }
                }
                if st.brace_depth == 0 && str.eq(w, "impl") {
                    pending_impl = true
                    pending_impl_target = ""
                    impl_hdr_bracket = 0
                } else if pending_impl && impl_hdr_bracket == 0 &&
                          !str.eq(w, "for") && !str.eq(w, "where") && !str.eq(w, "pub")
                {
                    pending_impl_target = w
                }
                var is_local_binding_here = false
                if pending_fn_active && fn_param_paren_depth == 1 {
                    let q = lsp_skip_ws(ln, i)
                    if q < n && str.byte_at(ln, q) == 58 && !lsp_is_keyword(w) {
                        pending_fn_params.push(w)
                        is_local_binding_here = true
                    }
                }
                if str.eq(w, "let") || str.eq(w, "var") || (st.brace_depth > 0 && str.eq(w, "use")) {
                    let b = lsp_parse_binding_ident(ln, i)
                    if b.0 >= 0 && b.1 > b.0 {
                        let bname = str.slice(ln, b.0, b.1)
                        if !lsp_is_keyword(bname) {
                            pending_let_name = bname
                            pending_let_depth = st.brace_depth
                            pending_let_col = b.0
                        }
                    }
                } else if str.eq(w, "for") {
                    let b = lsp_parse_binding_ident(ln, i)
                    if b.0 >= 0 && b.1 > b.0 {
                        let bname = str.slice(ln, b.0, b.1)
                        if !lsp_is_keyword(bname) {
                            pending_for_binder = bname
                            pending_for_col = b.0
                        }
                    }
                }
                if wst == pending_let_col || wst == pending_for_col {
                    is_local_binding_here = true
                }
                if !cursor_checked && line == target_line && wst <= target_bcol && target_bcol <= i {
                    var qual = lsp_sem_dotted_qual(ln, wst)
                    let leading_dot = lsp_sem_has_leading_dot(ln, wst)
                    let is_decl_here = is_inline_decl_name ||
                        (str.len(any_decl.kw) > 0 && wst == any_decl.col && str.eq(any_decl.name, w))
                    if is_decl_here && impl_body_depth > 0 && st.brace_depth == impl_body_depth &&
                       str.len(impl_target) > 0 && str.len(qual) == 0
                    {
                        qual = impl_target
                    }
                    let in_enum_variant = !is_decl_here && enum_body_depth > 0 &&
                        st.brace_depth == enum_body_depth &&
                        enum_paren_depth == 0 && enum_bracket_depth == 0 && !enum_after_eq
                    var is_field_label = false
                    if !is_decl_here && str.len(qual) == 0 {
                        let after_ws = lsp_skip_ws(ln, i)
                        if after_ws < n && str.byte_at(ln, after_ws) == 58 {
                            if !(after_ws + 1 < n && str.byte_at(ln, after_ws + 1) == 58) {
                                is_field_label = true
                            }
                        }
                    }
                    let fail_closed = (str.len(qual) == 0 && leading_dot) || in_enum_variant || is_field_label
                    var shadowed = false
                    if str.len(qual) == 0 {
                        shadowed = !is_decl_here && (
                            is_local_binding_here ||
                            lsp_local_shadowed(locals, w, st.brace_depth) ||
                            (pending_fn_active && pending_fn_seen_lparen && lsp_vec_has(pending_fn_params, w))
                        )
                    } else {
                        let qroot = lsp_sem_first_segment(qual)
                        shadowed = !is_decl_here && (
                            lsp_local_shadowed(locals, qroot, st.brace_depth) ||
                            (pending_fn_active && pending_fn_seen_lparen && lsp_vec_has(pending_fn_params, qroot))
                        )
                    }
                    res.in_code = true
                    res.shadowed = shadowed
                    res.fail_closed = fail_closed
                    res.word = w
                    res.qual = qual
                    res.byte_col = wst
                    cursor_checked = true
                }
                continue
            }
            if c == 123 {
                pending_decl_name = false
                if in_use_stmt && st.brace_depth == 0 {
                    in_use_brace = true
                    use_brace_mod = use_path_buf
                    use_after_as = false
                    use_last_sym = ""
                    st.brace_depth += 1
                    i += 1
                    continue
                }
                if st.brace_depth == 0 && pending_extern {
                    st.in_extern_block = true
                    pending_extern = false
                }
                st.brace_depth += 1
                if pending_enum {
                    enum_body_depth = st.brace_depth
                    enum_paren_depth = 0
                    enum_bracket_depth = 0
                    enum_after_eq = false
                    pending_enum = false
                }
                if pending_impl {
                    impl_body_depth = st.brace_depth
                    impl_target = pending_impl_target
                    pending_impl = false
                    pending_impl_target = ""
                    impl_hdr_bracket = 0
                }
                if pending_fn_active && fn_param_paren_depth == 0 {
                    let fk = lsp_depth_key(st.brace_depth)
                    var pi: i64 = 0
                    while pi < pending_fn_params.len() {
                        locals.push(fk)
                        locals.push(pending_fn_params.get(pi))
                        pi += 1
                    }
                    pending_fn_params.clear()
                    pending_fn_active = false
                    pending_fn_seen_lparen = false
                }
                if str.len(pending_for_binder) > 0 {
                    locals.push(lsp_depth_key(st.brace_depth))
                    locals.push(pending_for_binder)
                    pending_for_binder = ""
                }
                i += 1
                continue
            }
            if c == 125 {
                pending_decl_name = false
                if in_use_brace && st.brace_depth == 1 {
                    in_use_brace = false
                    in_use_stmt = false
                    use_brace_mod = ""
                    use_after_as = false
                    st.brace_depth = 0
                    i += 1
                    continue
                }
                if pending_fn_active && fn_param_paren_depth == 0 {
                    pending_fn_active = false
                    pending_fn_seen_lparen = false
                    pending_fn_params.clear()
                }
                if str.len(pending_let_name) > 0 && st.brace_depth == pending_let_depth {
                    pending_let_name = ""
                    pending_let_depth = -1
                }
                if st.brace_depth > 0 {
                    lsp_locals_pop_depth(mut locals, st.brace_depth)
                    st.brace_depth -= 1
                }
                if enum_body_depth > 0 && st.brace_depth < enum_body_depth {
                    enum_body_depth = -1
                    enum_paren_depth = 0
                    enum_bracket_depth = 0
                    enum_after_eq = false
                }
                if impl_body_depth > 0 && st.brace_depth < impl_body_depth {
                    impl_body_depth = -1
                    impl_target = ""
                }
                if st.brace_depth == 0 { st.in_extern_block = false }
                i += 1
                continue
            }
            if c != 32 && c != 9 { pending_decl_name = false }
            i += 1
        }
        if str.len(pending_let_name) > 0 && st.brace_depth == pending_let_depth {
            locals.push(lsp_depth_key(pending_let_depth))
            locals.push(pending_let_name)
            pending_let_name = ""
            pending_let_depth = -1
        }
        if line == target_line {
            if !cursor_checked {
                res.in_code = st.comment_depth == 0 && !st.in_str && !st.in_triple_str
            }
            break
        }
        line += 1
    }
    res
}

fn lsp_sem_resolve_cursor(uri: str, cur: LspSemCursor) -> str {
    if !cur.in_code || cur.shadowed || cur.fail_closed { return "" }
    if cur.is_use_alias && str.len(cur.use_alias_target) > 0 {
        if str.len(sem_decl_record(mut g_sem_syms, cur.use_alias_target)) > 0 {
            return str.slice(cur.use_alias_target, 0, str.len(cur.use_alias_target))
        }
        return ""
    }
    if str.len(cur.word) == 0 || !lsp_valid_rename_name(cur.word) || lsp_is_keyword(cur.word) { return "" }
    let module = lsp_sem_file_module(uri)
    sem_resolve(uri, module, cur.word, cur.qual, mut g_sem_syms, mut g_sem_imports)
}

fn lsp_sem_ambiguous_cursor(uri: str, cur: LspSemCursor) -> bool {
    if !cur.in_code || cur.shadowed || cur.fail_closed || cur.is_use_alias { return false }
    if str.len(cur.word) == 0 || !lsp_valid_rename_name(cur.word) || lsp_is_keyword(cur.word) { return false }
    let module = lsp_sem_file_module(uri)
    sem_is_ambiguous(uri, module, cur.word, cur.qual, mut g_sem_syms, mut g_sem_imports)
}

fn lsp_sem_null_result(id: i64) {
    var sb = StringBuilder.with_capacity(64)
    sb.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
    sb.push_i64(id)
    sb.push_str(",\"result\":null}")
    lsp_send(sb.finish())
}

fn lsp_sem_empty_changes(id: i64) {
    var sb = StringBuilder.with_capacity(80)
    sb.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
    sb.push_i64(id)
    sb.push_str(",\"result\":{\"changes\":{}}}")
    lsp_send(sb.finish())
}

/// Emits a `Location` JSON object for a canonical semantic symbol key.
/// Returns true when handled semantically (including fail-closed `null` on
/// comment/string cursors, shadowed locals, leading-dot member/variant
/// accesses, enum variants, field labels, ambiguity, or unresolved qualified
/// references like `bogus.foo`).
fn lsp_sem_definition(id: i64, uri: str, src: str, line: i64, col: i64) -> bool with fs.Read {
    let cur = lsp_sem_cursor_info(src, line, col)
    if !cur.in_code || cur.shadowed || cur.fail_closed {
        lsp_sem_null_result(id)
        return true
    }
    if lsp_sem_ambiguous_cursor(uri, cur) {
        lsp_sem_null_result(id)
        return true
    }
    let key = lsp_sem_resolve_cursor(uri, cur)
    if str.len(key) == 0 {
        if str.len(cur.qual) > 0 {
            lsp_sem_null_result(id)
            return true
        }
        return false
    }
    let rec = sem_decl_record(mut g_sem_syms, key)
    if str.len(rec) == 0 { return false }
    let duri = lsp_sem_field(rec, 0)
    let dline = str.parse_i64_or(lsp_sem_field(rec, 5), 0)
    let dcol = str.parse_i64_or(lsp_sem_field(rec, 6), 0)
    let wlen = str.len(sem_last_segment(lsp_sem_field(rec, 3)))
    var sb = StringBuilder.with_capacity(256)
    sb.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
    sb.push_i64(id)
    sb.push_str(",\"result\":{\"uri\":\"")
    sb.push_str(lsp_json_escape(duri))
    sb.push_str("\",\"range\":{\"start\":{\"line\":")
    sb.push_i64(dline)
    sb.push_str(",\"character\":")
    sb.push_i64(dcol)
    sb.push_str("},\"end\":{\"line\":")
    sb.push_i64(dline)
    sb.push_str(",\"character\":")
    sb.push_i64(dcol + wlen)
    sb.push_str("}}}}")
    lsp_send(sb.finish())
    true
}

/// Emits a `Hover` JSON object for a canonical semantic symbol key.
/// Fails closed (`null`) on comment/string cursors, shadowed locals,
/// leading-dot member/variant accesses, enum variants, field labels,
/// ambiguity, or unresolved qualifiers.
fn lsp_sem_hover(id: i64, uri: str, src: str, line: i64, col: i64) -> bool with fs.Read {
    let cur = lsp_sem_cursor_info(src, line, col)
    if !cur.in_code || cur.shadowed || cur.fail_closed {
        lsp_sem_null_result(id)
        return true
    }
    if lsp_sem_ambiguous_cursor(uri, cur) {
        lsp_sem_null_result(id)
        return true
    }
    let key = lsp_sem_resolve_cursor(uri, cur)
    if str.len(key) == 0 {
        if str.len(cur.qual) > 0 {
            lsp_sem_null_result(id)
            return true
        }
        return false
    }
    let rec = sem_decl_record(mut g_sem_syms, key)
    if str.len(rec) == 0 { return false }
    let duri = lsp_sem_field(rec, 0)
    let dline = str.parse_i64_or(lsp_sem_field(rec, 5), 0)
    let dr = lsp_sem_src_get(duri)
    var text = if dr.0 { str.trim(lsp_line_slice(dr.1, dline)) } else { "" }
    if str.len(text) == 0 { text = key }
    var sb = StringBuilder.with_capacity(256)
    sb.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
    sb.push_i64(id)
    sb.push_str(",\"result\":{\"contents\":{\"kind\":\"plaintext\",\"value\":\"")
    sb.push_str(lsp_json_escape(text))
    sb.push_str("\"}}}")
    lsp_send(sb.finish())
    true
}

/// Collects all scope-aware canonical references to `key` across the semantic
/// index. Respects local bindings (`let`/`var`/`for`/params), skips comments/
/// strings/char literals, leading-dot member/variant accesses, enum variant
/// declarations, and struct field labels, requires strict scoped resolution
/// (imports/qualifier/same-module/unambiguous glob), and preserves explicit
/// `as` aliases when `for_rename` is true. Returns `line\tutf16_col\turi\tword_len`
/// records; bounded to 500 hits.
fn lsp_sem_collect_refs(key: str, include_decl: bool, for_rename: bool) -> StrVec with fs.Read {
    var hits = StrVec.with_capacity(32)
    let drec = sem_decl_record(mut g_sem_syms, key)
    let duri = if str.len(drec) > 0 { lsp_sem_field(drec, 0) } else { "" }
    let dline = if str.len(drec) > 0 { str.parse_i64_or(lsp_sem_field(drec, 5), -1) } else { -1 }
    let dcol = if str.len(drec) > 0 { str.parse_i64_or(lsp_sem_field(drec, 6), -1) } else { -1 }
    let target_sym = sem_last_segment(key)
    var fi: i64 = 0
    while fi < g_sem_files.len() && hits.len() < 500 {
        let frec = g_sem_files.get(fi)
        let tab = str.find(frec, "\t")
        let u = str.slice(frec, 0, tab)
        let module = str.slice(frec, tab + 1, str.len(frec))
        let file_aliases = if for_rename { "" } else { sem_file_aliases_for_key(mut g_sem_imports, u, key) }
        let dr = lsp_sem_src_get(u)
        if dr.0 {
            let has_candidate = str.contains(dr.1, target_sym) ||
                (!for_rename && str.len(file_aliases) > 0 && lsp_sem_src_has_any_alias(dr.1, file_aliases))
            if !has_candidate {
                fi += 1
                continue
            }
            var locals = StrVec.with_capacity(32)
            var st = lsp_scan_state_new()
            var pending_fn_active = false
            var pending_fn_seen_lparen = false
            var fn_param_paren_depth: i64 = 0
            var pending_fn_params = StrVec.with_capacity(8)
            var pending_extern = false
            var pending_enum = false
            var enum_body_depth: i64 = -1
            var enum_paren_depth: i64 = 0
            var enum_bracket_depth: i64 = 0
            var enum_after_eq = false
            var pending_decl_name = false
            var pending_let_name = ""
            var pending_let_depth: i64 = -1
            var pending_let_col: i64 = -1
            var pending_for_binder = ""
            var pending_for_col: i64 = -1
            var in_use_stmt = false
            var in_use_brace = false
            var use_brace_mod = ""
            var use_path_buf = ""
            var use_last_mod = ""
            var use_last_sym = ""
            var use_after_as = false
            var li: i64 = 0
            for raw in dr.1.lines() {
                if hits.len() >= 500 { break }
                let n = str.len(raw)
                pending_let_col = -1
                pending_for_col = -1
                pending_decl_name = false
                if !in_use_brace {
                    in_use_stmt = false
                    use_path_buf = ""
                    use_last_mod = ""
                    use_last_sym = ""
                    use_after_as = false
                }
                if enum_body_depth > 0 && st.brace_depth == enum_body_depth &&
                   enum_paren_depth == 0 && enum_bracket_depth == 0
                {
                    enum_after_eq = false
                }
                let in_code = st.comment_depth == 0 && !st.in_str && !st.in_triple_str
                let any_decl = if in_code && fn_param_paren_depth == 0 && !in_use_brace {
                    lsp_parse_decl_line(raw)
                } else {
                    LspDecl { kw: "", name: "", col: 0 }
                }
                if in_code && st.brace_depth == 0 && lsp_line_opens_extern_block(raw) {
                    pending_extern = true
                }
                if pending_fn_active && in_code && fn_param_paren_depth == 0 &&
                   (str.len(any_decl.kw) > 0 || lsp_line_starts_non_decl_item(raw))
                {
                    pending_fn_active = false
                    pending_fn_seen_lparen = false
                    pending_fn_params.clear()
                }
                if pending_enum && in_code && fn_param_paren_depth == 0 &&
                   ((str.len(any_decl.kw) > 0 && !str.eq(any_decl.kw, "enum")) || lsp_line_starts_non_decl_item(raw))
                {
                    pending_enum = false
                }
                var fn_header_name_end: i64 = -1
                if in_code && fn_param_paren_depth == 0 && str.eq(any_decl.kw, "fn") {
                    pending_fn_active = true
                    pending_fn_seen_lparen = false
                    pending_fn_params.clear()
                    fn_header_name_end = any_decl.col + str.len(any_decl.name)
                    pending_extern = false
                } else if in_code && st.brace_depth == 0 && str.len(any_decl.kw) > 0 {
                    pending_extern = false
                }
                var i: i64 = 0
                while i < n && hits.len() < 500 {
                    let c = str.byte_at(raw, i)
                    if st.comment_depth > 0 {
                        if c == 47 && i + 1 < n && str.byte_at(raw, i + 1) == 42 { st.comment_depth += 1; i += 2; continue }
                        if c == 42 && i + 1 < n && str.byte_at(raw, i + 1) == 47 { st.comment_depth -= 1; i += 2; continue }
                        i += 1; continue
                    }
                    if st.in_triple_str {
                        if c == 34 && i + 2 < n && str.byte_at(raw, i + 1) == 34 && str.byte_at(raw, i + 2) == 34 {
                            st.in_triple_str = false; i += 3; continue
                        }
                        i += 1; continue
                    }
                    if st.in_str {
                        if c == 92 && i + 1 < n { i += 2; continue }
                        if c == 34 { st.in_str = false }
                        i += 1; continue
                    }
                    if c == 47 && i + 1 < n {
                        let nx = str.byte_at(raw, i + 1)
                        if nx == 47 { break }
                        if nx == 42 { st.comment_depth += 1; i += 2; continue }
                    }
                    if c == 34 {
                        if i + 2 < n && str.byte_at(raw, i + 1) == 34 && str.byte_at(raw, i + 2) == 34 {
                            st.in_triple_str = true; i += 3; continue
                        }
                        st.in_str = true; i += 1; continue
                    }
                    if c == 39 {
                        if i + 1 < n && str.byte_at(raw, i + 1) == 92 {
                            if i + 3 < n && str.byte_at(raw, i + 3) == 39 { i += 4; continue }
                        } else if i + 2 < n && str.byte_at(raw, i + 2) == 39 {
                            i += 3; continue
                        }
                    }
                    if c == 40 {
                        pending_decl_name = false
                        if pending_fn_active && i >= fn_header_name_end &&
                           (!pending_fn_seen_lparen || fn_param_paren_depth > 0)
                        {
                            pending_fn_seen_lparen = true
                            fn_param_paren_depth += 1
                        }
                        if enum_body_depth > 0 && st.brace_depth >= enum_body_depth {
                            enum_paren_depth += 1
                        }
                        i += 1; continue
                    }
                    if c == 41 {
                        pending_decl_name = false
                        if fn_param_paren_depth > 0 { fn_param_paren_depth -= 1 }
                        if enum_body_depth > 0 && enum_paren_depth > 0 { enum_paren_depth -= 1 }
                        i += 1; continue
                    }
                    if c == 91 {
                        pending_decl_name = false
                        if enum_body_depth > 0 && st.brace_depth >= enum_body_depth {
                            enum_bracket_depth += 1
                        }
                        i += 1; continue
                    }
                    if c == 93 {
                        pending_decl_name = false
                        if enum_body_depth > 0 && enum_bracket_depth > 0 { enum_bracket_depth -= 1 }
                        i += 1; continue
                    }
                    if c == 61 {
                        pending_decl_name = false
                        if enum_body_depth > 0 && st.brace_depth == enum_body_depth &&
                           enum_paren_depth == 0 && enum_bracket_depth == 0
                        {
                            enum_after_eq = true
                        }
                        i += 1; continue
                    }
                    if c == 44 {
                        pending_decl_name = false
                        if in_use_brace {
                            use_after_as = false
                            use_last_sym = ""
                        }
                        if enum_body_depth > 0 && st.brace_depth == enum_body_depth &&
                           enum_paren_depth == 0 && enum_bracket_depth == 0
                        {
                            enum_after_eq = false
                        }
                        i += 1; continue
                    }
                    if c == 59 {
                        pending_decl_name = false
                        pending_enum = false
                        if pending_fn_active && fn_param_paren_depth == 0 {
                            pending_fn_active = false
                            pending_fn_seen_lparen = false
                            pending_fn_params.clear()
                        }
                        if str.len(pending_let_name) > 0 && st.brace_depth == pending_let_depth {
                            locals.push(lsp_depth_key(pending_let_depth))
                            locals.push(pending_let_name)
                            pending_let_name = ""
                            pending_let_depth = -1
                        }
                        in_use_stmt = false
                        in_use_brace = false
                        use_brace_mod = ""
                        use_after_as = false
                        i += 1; continue
                    }
                    if lsp_is_ident_char(c) {
                        let wst = i
                        while i < n && lsp_is_ident_char(str.byte_at(raw, i)) { i += 1 }
                        let word = str.slice(raw, wst, i)
                        if st.brace_depth == 0 && !in_use_stmt && !in_use_brace && str.eq(word, "use") {
                            in_use_stmt = true
                            use_path_buf = ""
                            use_last_mod = ""
                            use_last_sym = ""
                            use_after_as = false
                            continue
                        }
                        if in_use_stmt || in_use_brace {
                            if str.eq(word, "as") {
                                use_after_as = true
                            } else if in_use_brace {
                                if use_after_as {
                                    let alias_tgt = if str.len(use_brace_mod) > 0 && str.len(use_last_sym) > 0 {
                                        str.concat(use_brace_mod, str.concat(".", use_last_sym))
                                    } else { "" }
                                    use_after_as = false
                                    if !for_rename && str.eq(alias_tgt, key) {
                                        let col = lsp_byte_to_utf16_col(raw, wst)
                                        let wlen = str.len(word)
                                        hits.push(str.concat(str.from_i64(li), str.concat("\t", str.concat(str.from_i64(col),
                                            str.concat("\t", str.concat(u, str.concat("\t", str.from_i64(wlen))))))))
                                    }
                                } else {
                                    use_last_sym = word
                                    if str.eq(word, target_sym) {
                                        let resolved = sem_resolve_scoped(u, module, word, use_brace_mod, mut g_sem_syms, mut g_sem_imports)
                                        if str.eq(resolved, key) {
                                            let col = lsp_byte_to_utf16_col(raw, wst)
                                            let wlen = str.len(word)
                                            hits.push(str.concat(str.from_i64(li), str.concat("\t", str.concat(str.from_i64(col),
                                                str.concat("\t", str.concat(u, str.concat("\t", str.from_i64(wlen))))))))
                                        }
                                    }
                                }
                            } else {
                                if use_after_as {
                                    let alias_tgt = if str.len(use_last_mod) > 0 && str.len(use_last_sym) > 0 {
                                        str.concat(use_last_mod, str.concat(".", use_last_sym))
                                    } else { "" }
                                    use_after_as = false
                                    if !for_rename && str.eq(alias_tgt, key) {
                                        let col = lsp_byte_to_utf16_col(raw, wst)
                                        let wlen = str.len(word)
                                        hits.push(str.concat(str.from_i64(li), str.concat("\t", str.concat(str.from_i64(col),
                                            str.concat("\t", str.concat(u, str.concat("\t", str.from_i64(wlen))))))))
                                    }
                                } else {
                                    let uqual = lsp_sem_dotted_qual(raw, wst)
                                    if str.len(uqual) > 0 {
                                        use_path_buf = str.concat(uqual, str.concat(".", word))
                                        use_last_mod = uqual
                                        use_last_sym = word
                                        if str.eq(word, target_sym) {
                                            let resolved = sem_resolve_scoped(u, module, word, uqual, mut g_sem_syms, mut g_sem_imports)
                                            if str.eq(resolved, key) {
                                                let col = lsp_byte_to_utf16_col(raw, wst)
                                                let wlen = str.len(word)
                                                hits.push(str.concat(str.from_i64(li), str.concat("\t", str.concat(str.from_i64(col),
                                                    str.concat("\t", str.concat(u, str.concat("\t", str.from_i64(wlen))))))))
                                            }
                                        }
                                    } else {
                                        use_path_buf = word
                                        use_last_mod = ""
                                        use_last_sym = word
                                    }
                                }
                            }
                            continue
                        }
                        var is_inline_decl_name = false
                        if pending_decl_name {
                            if str.eq(word, "mut") {
                                // `static mut NAME`: keep pending_decl_name active for NAME.
                            } else {
                                is_inline_decl_name = true
                                pending_decl_name = false
                            }
                        } else if lsp_sem_is_decl_kw(word) {
                            let nxt = lsp_skip_ws(raw, i)
                            if nxt < n && lsp_is_ident_char(str.byte_at(raw, nxt)) {
                                pending_decl_name = true
                                if str.eq(word, "enum") && enum_body_depth < 0 {
                                    pending_enum = true
                                } else if str.eq(word, "fn") && fn_param_paren_depth == 0 {
                                    pending_fn_active = true
                                    pending_fn_seen_lparen = false
                                    pending_fn_params.clear()
                                    fn_header_name_end = nxt
                                }
                            }
                        }
                        var is_local_binding_here = false
                        if pending_fn_active && fn_param_paren_depth == 1 {
                            let q = lsp_skip_ws(raw, i)
                            if q < n && str.byte_at(raw, q) == 58 && !lsp_is_keyword(word) {
                                pending_fn_params.push(word)
                                is_local_binding_here = true
                            }
                        }
                        if str.eq(word, "let") || str.eq(word, "var") || (st.brace_depth > 0 && str.eq(word, "use")) {
                            let b = lsp_parse_binding_ident(raw, i)
                            if b.0 >= 0 && b.1 > b.0 {
                                let bname = str.slice(raw, b.0, b.1)
                                if !lsp_is_keyword(bname) {
                                    pending_let_name = bname
                                    pending_let_depth = st.brace_depth
                                    pending_let_col = b.0
                                }
                            }
                        } else if str.eq(word, "for") {
                            let b = lsp_parse_binding_ident(raw, i)
                            if b.0 >= 0 && b.1 > b.0 {
                                let bname = str.slice(raw, b.0, b.1)
                                if !lsp_is_keyword(bname) {
                                    pending_for_binder = bname
                                    pending_for_col = b.0
                                }
                            }
                        }
                        if wst == pending_let_col || wst == pending_for_col {
                            is_local_binding_here = true
                        }
                        let is_target_word = str.eq(word, target_sym)
                        let is_target_alias = !is_target_word && !for_rename &&
                            str.len(file_aliases) > 0 && sem_tab_list_has(file_aliases, word)
                        if !is_target_word && !is_target_alias {
                            continue
                        }
                        let col = lsp_byte_to_utf16_col(raw, wst)
                        let is_decl = str.eq(duri, u) && li == dline && col == dcol && is_target_word
                        if is_decl {
                            if include_decl {
                                let wlen = str.len(word)
                                hits.push(str.concat(str.from_i64(li), str.concat("\t", str.concat(str.from_i64(col),
                                    str.concat("\t", str.concat(u, str.concat("\t", str.from_i64(wlen))))))))
                            }
                            continue
                        }
                        // Skip other declaration headers (including single-line `impl Boxed { pub fn shared_fn(...) }`)
                        if is_inline_decl_name ||
                           (str.len(any_decl.kw) > 0 && wst == any_decl.col && str.eq(any_decl.name, word))
                        {
                            continue
                        }
                        // Skip enum variant declarations inside `enum Name { ... }` bodies.
                        if enum_body_depth > 0 && st.brace_depth == enum_body_depth &&
                           enum_paren_depth == 0 && enum_bracket_depth == 0 && !enum_after_eq
                        {
                            continue
                        }
                        let qual = lsp_sem_dotted_qual(raw, wst)
                        if str.len(qual) > 0 {
                            let qroot = lsp_sem_first_segment(qual)
                            if lsp_local_shadowed(locals, qroot, st.brace_depth) ||
                               (pending_fn_active && pending_fn_seen_lparen && lsp_vec_has(pending_fn_params, qroot))
                            {
                                continue
                            }
                            let resolved = sem_resolve_scoped(u, module, word, qual, mut g_sem_syms, mut g_sem_imports)
                            if str.eq(resolved, key) {
                                let wlen = str.len(word)
                                hits.push(str.concat(str.from_i64(li), str.concat("\t", str.concat(str.from_i64(col),
                                    str.concat("\t", str.concat(u, str.concat("\t", str.from_i64(wlen))))))))
                            }
                        } else {
                            // Fail closed on chained `.method()` / leading-dot `.Variant`.
                            if lsp_sem_has_leading_dot(raw, wst) { continue }
                            let shadowed = is_local_binding_here ||
                                lsp_local_shadowed(locals, word, st.brace_depth) ||
                                (pending_fn_active && pending_fn_seen_lparen && lsp_vec_has(pending_fn_params, word))
                            if shadowed { continue }
                            // Skip struct field names / labels (`field: val` or `field: Type`)
                            let after_ws = lsp_skip_ws(raw, i)
                            if after_ws < n && str.byte_at(raw, after_ws) == 58 {
                                if !(after_ws + 1 < n && str.byte_at(raw, after_ws + 1) == 58) {
                                    continue
                                }
                            }
                            if for_rename {
                                let imp = sem_import_info(mut g_sem_imports, u, word)
                                if str.len(imp.0) > 0 && str.len(imp.1) > 0 && imp.3 {
                                    // Explicit `as` alias call site: preserve local alias on rename.
                                    continue
                                }
                            }
                            let resolved = sem_resolve_scoped(u, module, word, "", mut g_sem_syms, mut g_sem_imports)
                            if str.eq(resolved, key) {
                                let wlen = str.len(word)
                                hits.push(str.concat(str.from_i64(li), str.concat("\t", str.concat(str.from_i64(col),
                                    str.concat("\t", str.concat(u, str.concat("\t", str.from_i64(wlen))))))))
                            }
                        }
                        continue
                    }
                    if c == 123 {
                        pending_decl_name = false
                        if in_use_stmt && st.brace_depth == 0 {
                            in_use_brace = true
                            use_brace_mod = use_path_buf
                            use_after_as = false
                            use_last_sym = ""
                            st.brace_depth += 1
                            i += 1; continue
                        }
                        if st.brace_depth == 0 && pending_extern {
                            st.in_extern_block = true
                            pending_extern = false
                        }
                        st.brace_depth += 1
                        if pending_enum {
                            enum_body_depth = st.brace_depth
                            enum_paren_depth = 0
                            enum_bracket_depth = 0
                            enum_after_eq = false
                            pending_enum = false
                        }
                        if pending_fn_active && fn_param_paren_depth == 0 {
                            let fk = lsp_depth_key(st.brace_depth)
                            var pi: i64 = 0
                            while pi < pending_fn_params.len() {
                                locals.push(fk)
                                locals.push(pending_fn_params.get(pi))
                                pi += 1
                            }
                            pending_fn_params.clear()
                            pending_fn_active = false
                            pending_fn_seen_lparen = false
                        }
                        if str.len(pending_for_binder) > 0 {
                            locals.push(lsp_depth_key(st.brace_depth))
                            locals.push(pending_for_binder)
                            pending_for_binder = ""
                        }
                        i += 1; continue
                    }
                    if c == 125 {
                        pending_decl_name = false
                        if in_use_brace && st.brace_depth == 1 {
                            in_use_brace = false
                            in_use_stmt = false
                            use_brace_mod = ""
                            use_after_as = false
                            st.brace_depth = 0
                            i += 1; continue
                        }
                        if pending_fn_active && fn_param_paren_depth == 0 {
                            pending_fn_active = false
                            pending_fn_seen_lparen = false
                            pending_fn_params.clear()
                        }
                        if str.len(pending_let_name) > 0 && st.brace_depth == pending_let_depth {
                            pending_let_name = ""
                            pending_let_depth = -1
                        }
                        if st.brace_depth > 0 {
                            lsp_locals_pop_depth(mut locals, st.brace_depth)
                            st.brace_depth -= 1
                        }
                        if enum_body_depth > 0 && st.brace_depth < enum_body_depth {
                            enum_body_depth = -1
                            enum_paren_depth = 0
                            enum_bracket_depth = 0
                            enum_after_eq = false
                        }
                        if st.brace_depth == 0 { st.in_extern_block = false }
                        i += 1; continue
                    }
                    if c != 32 && c != 9 { pending_decl_name = false }
                    i += 1
                }
                if str.len(pending_let_name) > 0 && st.brace_depth == pending_let_depth {
                    locals.push(lsp_depth_key(pending_let_depth))
                    locals.push(pending_let_name)
                    pending_let_name = ""
                    pending_let_depth = -1
                }
                li += 1
            }
        }
        fi += 1
    }
    hits
}

/// Semantic `textDocument/references`: resolves the canonical cross-package
/// symbol key instead of matching bare words. Fails closed (`[]`) on comment/
/// string cursors, shadowed locals, leading-dot member/variant accesses, enum
/// variants, field labels, ambiguity, or unresolved qualified names.
fn lsp_sem_references(id: i64, uri: str, src: str, line: i64, col: i64,
                      include_decl: bool) -> bool with fs.Read {
    let cur = lsp_sem_cursor_info(src, line, col)
    if !cur.in_code || cur.shadowed || cur.fail_closed {
        lsp_send_empty_locations(id)
        return true
    }
    if lsp_sem_ambiguous_cursor(uri, cur) {
        lsp_send_empty_locations(id)
        return true
    }
    let key = lsp_sem_resolve_cursor(uri, cur)
    if str.len(key) == 0 {
        if str.len(cur.qual) > 0 {
            lsp_send_empty_locations(id)
            return true
        }
        return false
    }
    let hits = lsp_sem_collect_refs(key, include_decl, false)
    var sb = StringBuilder.with_capacity(512)
    sb.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
    sb.push_i64(id)
    sb.push_str(",\"result\":[")
    var i: i64 = 0
    while i < hits.len() {
        if i > 0 { sb.push_byte(44) }
        let rec = hits.get(i)
        let hline = lsp_sem_field(rec, 0)
        let hcol = lsp_sem_field(rec, 1)
        let huri = lsp_sem_field(rec, 2)
        let hend = str.from_i64(str.parse_i64_or(hcol, 0) + str.parse_i64_or(lsp_sem_field(rec, 3), 0))
        sb.push_str("{\"uri\":\"")
        sb.push_str(lsp_json_escape(huri))
        sb.push_str("\",\"range\":{\"start\":{\"line\":")
        sb.push_str(hline)
        sb.push_str(",\"character\":")
        sb.push_str(hcol)
        sb.push_str("},\"end\":{\"line\":")
        sb.push_str(hline)
        sb.push_str(",\"character\":")
        sb.push_str(hend)
        sb.push_str("}}}")
        i += 1
    }
    sb.push_str("]}")
    lsp_send(sb.finish())
    true
}

/// Semantic `textDocument/rename`: rewrites every scope-aware canonical
/// reference across indexed open and package files, preserves explicit `as`
/// aliases, rejects comments/strings with `-32602`, and never fabricates edits
/// on ambiguity, leading-dot accesses, enum variants, field labels, or
/// shadowed locals.
fn lsp_sem_rename(id: i64, uri: str, src: str, line: i64, col: i64,
                  new_name: str) -> bool with fs.Read {
    let cur = lsp_sem_cursor_info(src, line, col)
    if !cur.in_code {
        var err = StringBuilder.with_capacity(128)
        err.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
        err.push_i64(id)
        err.push_str(",\"error\":{\"code\":-32602,\"message\":\"cannot rename inside comment or string literal\"}}")
        lsp_send(err.finish())
        return true
    }
    if !lsp_valid_rename_name(new_name) || lsp_is_keyword(new_name) { return false }
    if cur.shadowed || cur.fail_closed {
        lsp_sem_empty_changes(id)
        return true
    }
    if lsp_sem_ambiguous_cursor(uri, cur) {
        lsp_sem_empty_changes(id)
        return true
    }
    let key = lsp_sem_resolve_cursor(uri, cur)
    if str.len(key) == 0 {
        if str.len(cur.qual) > 0 {
            lsp_sem_empty_changes(id)
            return true
        }
        return false
    }
    let hits = lsp_sem_collect_refs(key, true, true)
    if hits.len() == 0 {
        lsp_sem_empty_changes(id)
        return true
    }
    var sb = StringBuilder.with_capacity(512)
    sb.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
    sb.push_i64(id)
    sb.push_str(",\"result\":{\"changes\":{")
    var emitted = 0
    var fi: i64 = 0
    while fi < g_sem_files.len() {
        let frec = g_sem_files.get(fi)
        let tab = str.find(frec, "\t")
        let u = str.slice(frec, 0, tab)
        var edits = StrVec.with_capacity(16)
        var hi: i64 = 0
        while hi < hits.len() {
            let hrec = hits.get(hi)
            if str.eq(lsp_sem_field(hrec, 2), u) { edits.push(hrec) }
            hi += 1
        }
        if edits.len() > 0 {
            if emitted > 0 { sb.push_byte(44) }
            sb.push_str("\"")
            sb.push_str(lsp_json_escape(u))
            sb.push_str("\":[")
            var ei: i64 = 0
            while ei < edits.len() {
                if ei > 0 { sb.push_byte(44) }
                let hrec = edits.get(ei)
                let hline = lsp_sem_field(hrec, 0)
                let hcol = lsp_sem_field(hrec, 1)
                let hend = str.from_i64(str.parse_i64_or(hcol, 0) + str.parse_i64_or(lsp_sem_field(hrec, 3), 0))
                sb.push_str("{\"range\":{\"start\":{\"line\":")
                sb.push_str(hline)
                sb.push_str(",\"character\":")
                sb.push_str(hcol)
                sb.push_str("},\"end\":{\"line\":")
                sb.push_str(hline)
                sb.push_str(",\"character\":")
                sb.push_str(hend)
                sb.push_str("}},\"newText\":\"")
                sb.push_str(lsp_json_escape(new_name))
                sb.push_str("\"}")
                ei += 1
            }
            sb.push_str("]")
            emitted += 1
        }
        fi += 1
    }
    sb.push_str("}}}")
    lsp_send(sb.finish())
    true
}

/// Semantic `workspace/symbol`: searches canonical `module.name` declarations
/// including tier and deprecation metadata, deduped and capped at 120.
fn lsp_sem_workspace_symbols(id: i64, query: str) -> bool {
    if g_sem_syms.len() == 0 { return false }
    var sb = StringBuilder.with_capacity(1024)
    sb.push_str("{\"jsonrpc\":\"2.0\",\"id\":")
    sb.push_i64(id)
    sb.push_str(",\"result\":[")
    var seen = StrMap.with_capacity(128)
    var count: i64 = 0
    var i: i64 = 0
    while i < g_sem_syms.len() && count < 120 {
        let rec = g_sem_syms.get(i)
        let key = lsp_sem_field(rec, 1)
        let module = lsp_sem_field(rec, 2)
        let name = lsp_sem_field(rec, 3)
        if lsp_ws_symbol_match(module, query) || lsp_ws_symbol_match(name, query) ||
           lsp_ws_symbol_match(key, query) {
            if !seen.contains(key) {
                seen.insert(key, 1)
                let kind = lsp_sem_field(rec, 4)
                let tier = lsp_sem_field(rec, 7)
                let dep = str.eq(lsp_sem_field(rec, 8), "1")
                let col_i = str.parse_i64_or(lsp_sem_field(rec, 6), 0)
                let end_col = col_i + str.len(sem_last_segment(name))
                if count > 0 { sb.push_byte(44) }
                sb.push_str("{\"name\":\"")
                sb.push_str(lsp_json_escape(key))
                sb.push_str("\",\"kind\":")
                sb.push_i64(lsp_sym_kind(kind))
                sb.push_str(",\"location\":{\"uri\":\"")
                sb.push_str(lsp_json_escape(lsp_sem_field(rec, 0)))
                sb.push_str("\",\"range\":{\"start\":{\"line\":")
                sb.push_str(lsp_sem_field(rec, 5))
                sb.push_str(",\"character\":")
                sb.push_i64(col_i)
                sb.push_str("},\"end\":{\"line\":")
                sb.push_str(lsp_sem_field(rec, 5))
                sb.push_str(",\"character\":")
                sb.push_i64(end_col)
                sb.push_str("}}},\"detail\":\"[")
                sb.push_str(lsp_json_escape(tier))
                sb.push_str("] ")
                sb.push_str(lsp_json_escape(module))
                if dep { sb.push_str(" (deprecated)") }
                sb.push_str("\"}")
                count += 1
            }
        }
        i += 1
    }
    sb.push_str("]}")
    lsp_send(sb.finish())
    true
}

pub fn cmd_lsp(argc: i64) -> i64 with fs.Read {
    g_sem_enabled = 0
    g_sem_dirty = 1
    g_sem_active_uri = ""
    g_sem_built_root = ""
    var ai: i64 = 2
    while ai < argc {
        let a = sys.arg(ai)
        if str.eq(a, "--semantic") {
            g_sem_enabled = 1
        } else if str.eq(a, "--help") || str.eq(a, "-h") {
            io.println("usage: grace lsp [--semantic]")
            return 0
        } else {
            io.eprintln(str.concat("error: unexpected lsp argument `", str.concat(a, "`")))
            return 1
        }
        ai += 1
    }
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
            resp.push_str(",\"result\":{\"capabilities\":{\"textDocumentSync\":2,\"completionProvider\":{\"triggerCharacters\":[\".\",\":\"]},\"renameProvider\":true,\"documentFormattingProvider\":true,\"documentSymbolProvider\":true,\"definitionProvider\":true,\"hoverProvider\":true,\"referencesProvider\":true,\"workspaceSymbolProvider\":true,\"experimental\":{\"semanticCrossPackage\":")
            if g_sem_enabled == 1 { resp.push_str("true") } else { resp.push_str("false") }
            resp.push_str("}},\"serverInfo\":{\"name\":\"grace-lsp\",\"version\":\"0.5.0\"}}}")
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
        } else if str.eq(method, "textDocument/didOpen") {
            let uri = doc.get_path("params.textDocument.uri")
            if str.len(uri) > 0 {
                let unesc = doc.get_path("params.textDocument.text")
                lsp_doc_set(uri, unesc)
                g_sem_active_uri = uri
                g_sem_dirty = 1
                lsp_publish_diags(uri, unesc)
            }
        } else if str.eq(method, "textDocument/didChange") {
            let uri = doc.get_path("params.textDocument.uri")
            if str.len(uri) > 0 {
                let prev = lsp_doc_get(uri)
                let unesc = lsp_apply_content_changes(if prev.0 { prev.1 } else { "" }, doc)
                lsp_doc_set(uri, unesc)
                g_sem_active_uri = uri
                g_sem_dirty = 1
                lsp_publish_diags(uri, unesc)
            }
        } else if str.eq(method, "textDocument/didSave") {
            let uri = doc.get_path("params.textDocument.uri")
            if str.len(uri) > 0 && doc.has_path("params.text") {
                let saved_text = doc.get_path("params.text")
                lsp_doc_set(uri, saved_text)
                g_sem_active_uri = uri
                lsp_publish_diags(uri, saved_text)
            }
            g_sem_dirty = 1
        } else if str.eq(method, "textDocument/didClose") {
            let uri = doc.get_path("params.textDocument.uri")
            if str.len(uri) > 0 {
                lsp_doc_remove(uri)
                if str.eq(g_sem_active_uri, uri) { g_sem_active_uri = "" }
            }
            g_sem_dirty = 1
        } else if str.eq(method, "textDocument/documentSymbol") {
            lsp_document_symbols(doc.get_i64("id"), doc.get_path("params.textDocument.uri"))
        } else if str.eq(method, "textDocument/formatting") {
            lsp_formatting(doc.get_i64("id"), doc.get_path("params.textDocument.uri"))
        } else if str.eq(method, "textDocument/definition") || str.eq(method, "textDocument/hover") {
            let uri = doc.get_path("params.textDocument.uri")
            let doc_res = lsp_doc_get(uri)
            let src = if doc_res.0 { doc_res.1 } else { "" }
            let line = doc.get_path_i64("params.position.line")
            let col = doc.get_path_i64("params.position.character")
            var done = false
            if g_sem_enabled == 1 {
                lsp_sem_build(uri)
                if str.eq(method, "textDocument/definition") {
                    done = lsp_sem_definition(doc.get_i64("id"), uri, src, line, col)
                } else {
                    done = lsp_sem_hover(doc.get_i64("id"), uri, src, line, col)
                }
            }
            if !done {
                lsp_symbol_result(method, doc.get_i64("id"), uri, src, line, col)
            }
        } else if str.eq(method, "textDocument/completion") {
            let uri = doc.get_path("params.textDocument.uri")
            let doc_res = lsp_doc_get(uri)
            let src = if doc_res.0 { doc_res.1 } else { "" }
            lsp_completion(doc.get_i64("id"), uri, src,
                doc.get_path_i64("params.position.line"),
                doc.get_path_i64("params.position.character"))
        } else if str.eq(method, "textDocument/rename") {
            let uri = doc.get_path("params.textDocument.uri")
            let doc_res = lsp_doc_get(uri)
            let src = if doc_res.0 { doc_res.1 } else { "" }
            let line = doc.get_path_i64("params.position.line")
            let col = doc.get_path_i64("params.position.character")
            let new_name = doc.get_path("params.newName")
            var done = false
            if g_sem_enabled == 1 {
                lsp_sem_build(uri)
                done = lsp_sem_rename(doc.get_i64("id"), uri, src, line, col, new_name)
            }
            if !done {
                lsp_rename(doc.get_i64("id"), uri, src, line, col, new_name)
            }
        } else if str.eq(method, "textDocument/references") {
            let uri = doc.get_path("params.textDocument.uri")
            let doc_res = lsp_doc_get(uri)
            let src = if doc_res.0 { doc_res.1 } else { "" }
            let line = doc.get_path_i64("params.position.line")
            let col = doc.get_path_i64("params.position.character")
            let inc = doc.has_path("params.context.includeDeclaration") &&
                      doc.get_path_bool("params.context.includeDeclaration")
            var done = false
            if g_sem_enabled == 1 {
                lsp_sem_build(uri)
                done = lsp_sem_references(doc.get_i64("id"), uri, src, line, col, inc)
            }
            if !done {
                lsp_references(doc.get_i64("id"), uri, src, line, col, inc)
            }
        } else if str.eq(method, "workspace/symbol") {
            var done = false
            if g_sem_enabled == 1 {
                lsp_sem_build(g_sem_active_uri)
                done = lsp_sem_workspace_symbols(doc.get_i64("id"), doc.get_path("params.query"))
            }
            if !done {
                lsp_workspace_symbols(doc.get_i64("id"), doc.get_path("params.query"))
            }
        }
    }
    0
}
