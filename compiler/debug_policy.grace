//! compiler/debug_policy.grace — Machine-readable debug/sanitize capability report.
//!
//! `grace debug capabilities [--out <file>]` emits a deterministic, sorted JSON
//! object describing what diagnostic/debug tooling is actually implemented for
//! each target and what `package.grace` currently requests. Grace's Zero Silent
//! Cost / Zero Silent Danger laws forbid advertising or silently ignoring
//! unimplemented features: unsupported `debug:` / `sanitize:` manifest values
//! fail closed in the strict manifest AST parser.

use std.str
use std.io
use std.fs
use std.sys
use compiler.pkg.*

fn dbg_json_str(s: str) -> str {
    var out = StringBuilder.with_capacity(str.len(s) + 8)
    out.push_byte(34)
    var i: i64 = 0
    while i < str.len(s) {
        let b = str.byte_at(s, i)
        if b == 34 { out.push_str("\\\"") }
        else if b == 92 { out.push_str("\\\\") }
        else if b < 32 { out.push_str("?") }
        else { out.push_byte(b) }
        i += 1
    }
    out.push_byte(34)
    out.finish()
}

fn dbg_str_list(mut items: StrVec) -> str {
    var sb = StringBuilder.with_capacity(128)
    sb.push_byte(91)
    var i: i64 = 0
    while i < items.len() {
        if i > 0 { sb.push_byte(44) }
        sb.push_str(dbg_json_str(items.get(i)))
        i += 1
    }
    sb.push_byte(93)
    sb.finish()
}

fn dbg_manifest_value(ast: PkgAst, key: str, take fallback: str) -> str {
    let root = pkg_ast_root(ast)
    if root < 0 { return fallback }
    let node = pkg_ast_field(ast, root, key)
    if node < 0 { return fallback }
    let short = pkg_ast_enum_short(pkg_ast_text(ast, node))
    if str.len(short) == 0 { return fallback }
    str.concat(".", short)
}

pub fn cmd_debug(argc: i64) -> i64 with fs.Read + fs.Write {
    if argc < 3 || str.eq(sys.arg(2), "--help") || str.eq(sys.arg(2), "-h") {
        io.println("usage: grace debug capabilities [--out <file>]")
        io.println("       prints a canonical JSON capability matrix for debug/sanitize tooling")
        return 0
    }
    if !str.eq(sys.arg(2), "capabilities") {
        io.eprintln(str.concat("error: unknown debug subcommand `", str.concat(sys.arg(2), "` (expected `capabilities`)")))
        return 1
    }
    var out_path: str = ""
    var i: i64 = 3
    while i < argc {
        let a = sys.arg(i)
        if str.eq(a, "--help") || str.eq(a, "-h") {
            io.println("usage: grace debug capabilities [--out <file>]")
            io.println("       prints a canonical JSON capability matrix for debug/sanitize tooling")
            return 0
        } else if str.eq(a, "--out") || str.eq(a, "-o") {
            if i + 1 >= argc { io.eprintln("error: --out requires a path"); return 1 }
            i += 1
            out_path = sys.arg(i)
        } else {
            io.eprintln(str.concat("error: unexpected debug capabilities argument `", str.concat(a, "`")))
            return 1
        }
        i += 1
    }

    let root = pkg_find_root(".")
    let ast = pkg_ast_load(root)
    if !ast.ok {
        io.eprintln(pkg_ast_format_error(root, ast))
        return 1
    }
    var backtrace_symbols = StrVec.new()
    backtrace_symbols.push("ios-arm64")
    backtrace_symbols.push("ios-sim")
    backtrace_symbols.push("linux-x64")
    backtrace_symbols.push("macos-arm64")
    backtrace_symbols.push("macos-x64")
    var backtrace_hex = StrVec.new()
    backtrace_hex.push("android-arm64")
    backtrace_hex.push("linux-arm64")
    backtrace_hex.push("windows-arm64")
    backtrace_hex.push("windows-x64")

    var sb = StringBuilder.with_capacity(768)
    sb.push_str("{\"capabilities\":{")
    sb.push_str("\"backtrace_hex\":")
    sb.push_str(dbg_str_list(mut backtrace_hex))
    sb.push_str(",\"backtrace_symbols\":")
    sb.push_str(dbg_str_list(mut backtrace_symbols))
    sb.push_str(",\"coverage\":false,\"dwarf_line_tables\":false,\"eh_frame\":false,\"sanitizers\":[],\"trap_location\":true")
    sb.push_str("},\"manifest\":{")
    sb.push_str("\"arith\":")
    sb.push_str(dbg_json_str(dbg_manifest_value(ast, "arith", "none")))
    sb.push_str(",\"backtrace\":")
    sb.push_str(dbg_json_str(dbg_manifest_value(ast, "backtrace", ".None")))
    sb.push_str(",\"debug\":")
    sb.push_str(dbg_json_str(dbg_manifest_value(ast, "debug", ".None")))
    sb.push_str(",\"hash\":")
    sb.push_str(dbg_json_str(dbg_manifest_value(ast, "hash", "none")))
    sb.push_str(",\"revocation\":")
    sb.push_str(dbg_json_str(dbg_manifest_value(ast, "revocation", ".None")))
    sb.push_str(",\"sanitize\":")
    sb.push_str(dbg_json_str(dbg_manifest_value(ast, "sanitize", ".None")))
    sb.push_str("},\"version\":1}")
    let text = str.concat(sb.finish(), "\n")
    if str.len(out_path) > 0 {
        if !fs.write_text(out_path, text) {
            io.eprintln(str.concat("error: cannot write `", str.concat(out_path, "`")))
            return 1
        }
        io.eprintln(str.concat("wrote ", out_path))
    } else {
        io.print(text)
    }
    0
}
