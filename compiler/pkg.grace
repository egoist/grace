// compiler/pkg.grace — Grace Package Manifest (`package.grace`), Lockfile (`grace.lock`),
// Local/Git Third-Party Dependency Fetcher, and `grace add / install / remove / pkg` CLI.

use std.str
use std.io
use std.fs
use std.sys
use std.crypto
use std.collections.{Dict}
use compiler.ast.{FFI_POL_UNSPECIFIED, FFI_POL_DENY, FFI_POL_SANDBOX_WASM, FFI_POL_TRUSTED_NATIVE}
use compiler.incr_cache.{incr_blake3_str}
use compiler.gmeta.*

// ---------------------------------------------------------------------------
// Strict Manifest AST (token-level, no line scanning)
//
// `package.grace` / `workspace.grace` are Grace struct-literal expressions.
// Parsing them into a real AST eliminates the fail-open risks of line scanning
// (multi-line values, nested comments, escaped quotes, unknown fields) while
// keeping the manifest parser isolated from the compiler's global AST tables.
// ---------------------------------------------------------------------------
pub const PKG_AST_STR: i64    = 1
pub const PKG_AST_ENUM: i64   = 2
pub const PKG_AST_IDENT: i64  = 3
pub const PKG_AST_INT: i64    = 4
pub const PKG_AST_ARRAY: i64  = 5
pub const PKG_AST_STRUCT: i64 = 6
pub const PKG_AST_CALL: i64   = 7

const PKG_AST_MAX_DEPTH: i64  = 64

pub struct PkgAst {
    pub(read) ok: bool,
    pub(read) err: str,
    pub(read) err_line: i64,
    pub(read) root: i64,
    kinds: Vec[i64],
    texts: StrVec,
    lines: Vec[i64],
    kstart: Vec[i64],
    kcount: Vec[i64],
    kids: Vec[i64],
}

struct PkgAstParser {
    src: str,
    n: i64,
    pos: i64,
    line: i64,
    depth: i64,
    ok: bool,
    err: str,
    err_line: i64,
    kinds: Vec[i64],
    texts: StrVec,
    lines: Vec[i64],
    kstart: Vec[i64],
    kcount: Vec[i64],
    kids: Vec[i64],
    kid_stk: Vec[i64],
}

fn pk_ast_commit_kids(mut p: PkgAstParser, mark: i64) -> i64 {
    let kstart = p.kids.len()
    let cnt = p.kid_stk.len() - mark
    var i: i64 = 0
    while i < cnt {
        p.kids.push(p.kid_stk[mark + i])
        i += 1
    }
    while p.kid_stk.len() > mark {
        let _ = p.kid_stk.pop()
    }
    kstart
}

fn pk_ast_fail_at(mut p: PkgAstParser, line: i64, msg: str) {
    if p.ok {
        p.ok = false
        p.err = msg
        p.err_line = line
    }
}

fn pk_ast_fail(mut p: PkgAstParser, msg: str) {
    pk_ast_fail_at(mut p, p.line, msg)
}

fn pk_ast_ws(mut p: PkgAstParser) {
    while p.pos < p.n && p.ok {
        let c = str.byte_at(p.src, p.pos)
        if c == 10 { p.line += 1; p.pos += 1 }
        else if c == 32 || c == 9 || c == 13 || c == 11 || c == 12 { p.pos += 1 }
        else if c == 47 && p.pos + 1 < p.n && str.byte_at(p.src, p.pos + 1) == 47 {
            p.pos += 2
            while p.pos < p.n && str.byte_at(p.src, p.pos) != 10 { p.pos += 1 }
        } else if c == 47 && p.pos + 1 < p.n && str.byte_at(p.src, p.pos + 1) == 42 {
            let start_line = p.line
            p.pos += 2
            var depth: i64 = 1
            while p.pos < p.n && depth > 0 {
                if str.byte_at(p.src, p.pos) == 10 { p.line += 1 }
                if str.byte_at(p.src, p.pos) == 47 && p.pos + 1 < p.n && str.byte_at(p.src, p.pos + 1) == 42 {
                    depth += 1
                    p.pos += 2
                } else if str.byte_at(p.src, p.pos) == 42 && p.pos + 1 < p.n && str.byte_at(p.src, p.pos + 1) == 47 {
                    depth -= 1
                    p.pos += 2
                } else {
                    p.pos += 1
                }
            }
            if depth > 0 {
                p.pos = p.n
                pk_ast_fail_at(mut p, start_line, "unterminated block comment")
            }
        } else {
            break
        }
    }
}

fn pk_ast_new(
    mut p: PkgAstParser, kind: i64, text: str, line: i64, kstart: i64, kcount: i64
) -> i64 {
    let id = p.kinds.len()
    p.kinds.push(kind)
    p.texts.push(text)
    p.lines.push(line)
    p.kstart.push(kstart)
    p.kcount.push(kcount)
    id
}

fn pk_ast_is_ident_start(c: i64) -> bool {
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 95
}
fn pk_ast_is_ident_cont(c: i64) -> bool {
    pk_ast_is_ident_start(c) || (c >= 48 && c <= 57)
}

fn pk_ast_hex_val(c: i64) -> i64 {
    if c >= 48 && c <= 57 { c - 48 }
    else if c >= 65 && c <= 70 { c - 55 }
    else if c >= 97 && c <= 102 { c - 87 }
    else { -1 }
}

// Parses a double-quoted string literal with Grace escapes into its decoded value.
fn pk_ast_string(mut p: PkgAstParser) -> i64 {
    let line = p.line
    p.pos += 1 // opening quote
    var sb = StringBuilder.with_capacity(64)
    while p.pos < p.n {
        let c = str.byte_at(p.src, p.pos)
        if c == 34 {
            p.pos += 1
            let val = sb.finish()
            return pk_ast_new(mut p, PKG_AST_STR, val, line, 0, 0)
        }
        if c == 0 {
            pk_ast_fail_at(mut p, line, "embedded NUL byte not allowed in manifest string")
            return -1
        }
        if c == 10 { pk_ast_fail_at(mut p, line, "unterminated string literal"); return -1 }
        if c != 92 {
            sb.push_byte(c)
            p.pos += 1
            continue
        }
        p.pos += 1
        if p.pos >= p.n { pk_ast_fail_at(mut p, line, "unterminated escape sequence"); return -1 }
        let e = str.byte_at(p.src, p.pos)
        p.pos += 1
        if e == 110 { sb.push_byte(10) }
        else if e == 114 { sb.push_byte(13) }
        else if e == 116 { sb.push_byte(9) }
        else if e == 48 {
            pk_ast_fail_at(mut p, line, "embedded NUL escape (`\\0`) not allowed in manifest string")
            return -1
        }
        else if e == 92 { sb.push_byte(92) }
        else if e == 34 { sb.push_byte(34) }
        else if e == 39 { sb.push_byte(39) }
        else if e == 120 {
            if p.pos + 1 >= p.n {
                pk_ast_fail_at(mut p, line, "invalid \\x escape")
                return -1
            }
            let h1 = pk_ast_hex_val(str.byte_at(p.src, p.pos))
            let h2 = pk_ast_hex_val(str.byte_at(p.src, p.pos + 1))
            if h1 < 0 || h2 < 0 { pk_ast_fail_at(mut p, line, "invalid \\x escape"); return -1 }
            let bv = (h1 << 4) | h2
            if bv == 0 {
                pk_ast_fail_at(mut p, line, "embedded NUL escape (`\\x00`) not allowed in manifest string")
                return -1
            }
            sb.push_byte(bv)
            p.pos += 2
        } else {
            pk_ast_fail_at(mut p, line, "unknown escape sequence in manifest string")
            return -1
        }
    }
    pk_ast_fail_at(mut p, line, "unterminated string literal")
    -1
}

fn pk_ast_field_allowed(struct_name: str, key: str) -> bool {
    if str.eq(struct_name, "Package") || str.eq(struct_name, "package") {
        return str.eq(key, "name") || str.eq(key, "version") || str.eq(key, "entry") ||
            str.eq(key, "main") || str.eq(key, "libs") || str.eq(key, "caps") ||
            str.eq(key, "test_caps") || str.eq(key, "capabilities") || str.eq(key, "ffi") ||
            str.eq(key, "deps") || str.eq(key, "test_deps") || str.eq(key, "grants") ||
            str.eq(key, "arith") || str.eq(key, "hash") || str.eq(key, "backtrace") ||
            str.eq(key, "revocation")
    }
    if str.eq(struct_name, "Workspace") || str.eq(struct_name, "workspace") {
        return str.eq(key, "name") || str.eq(key, "members") || str.eq(key, "shared_lock")
    }
    if str.eq(struct_name, "Dep") {
        return str.eq(key, "source") || str.eq(key, "path") || str.eq(key, "github") ||
            str.eq(key, "git") || str.eq(key, "rev") || str.eq(key, "tag") ||
            str.eq(key, "branch") || str.eq(key, "caps") || str.eq(key, "ffi")
    }
    if str.eq(struct_name, "Grant") {
        return str.eq(key, "via") || str.eq(key, "caps") || str.eq(key, "ffi")
    }
    false
}

fn pk_ast_value(mut p: PkgAstParser) -> i64

fn pk_ast_struct_body(mut p: PkgAstParser, type_name: str, line: i64) -> i64 {
    let mark = p.kid_stk.len()
    var seen = StrVec.new()
    p.pos += 1 // `{`
    pk_ast_ws(mut p)
    while p.ok && p.pos < p.n && str.byte_at(p.src, p.pos) != 125 {
        let fline = p.line
        let c = str.byte_at(p.src, p.pos)
        var key_node: i64 = -1
        var key = ""
        if c == 34 {
            key_node = pk_ast_string(mut p)
            if key_node < 0 { break }
            key = p.texts.get(key_node)
        } else if pk_ast_is_ident_start(c) {
            let st = p.pos
            while p.pos < p.n && pk_ast_is_ident_cont(str.byte_at(p.src, p.pos)) { p.pos += 1 }
            key = str.slice(p.src, st, p.pos)
            key_node = pk_ast_new(mut p, PKG_AST_STR, key, fline, 0, 0)
        } else {
            pk_ast_fail(mut p, "expected manifest field name")
            break
        }
        pk_ast_ws(mut p)
        if !p.ok || p.pos >= p.n || str.byte_at(p.src, p.pos) != 58 {
            pk_ast_fail(mut p, "expected `:` after manifest field name")
            break
        }
        p.pos += 1
        pk_ast_ws(mut p)
        if str.len(type_name) > 0 && !pk_ast_field_allowed(type_name, key) {
            pk_ast_fail(mut p, str.concat("unknown manifest field `", str.concat(key, str.concat("` in ", type_name))))
            break
        }
        var dup = false
        var si: i64 = 0
        while si < seen.len() {
            if str.eq(seen.get(si), key) { dup = true; break }
            si += 1
        }
        if dup {
            pk_ast_fail(mut p, str.concat("duplicate manifest field `", str.concat(key, "`")))
            break
        }
        seen.push(key)
        let val = pk_ast_value(mut p)
        if !p.ok { break }
        p.kid_stk.push(key_node)
        p.kid_stk.push(val)
        pk_ast_ws(mut p)
        // Grace manifests separate fields by newlines; commas are optional.
        if p.pos < p.n && str.byte_at(p.src, p.pos) == 44 {
            p.pos += 1
            pk_ast_ws(mut p)
        }
    }
    if p.ok {
        if p.pos >= p.n || str.byte_at(p.src, p.pos) != 125 {
            pk_ast_fail(mut p, "expected `}` closing manifest struct")
        } else {
            p.pos += 1
        }
    }
    let kstart = pk_ast_commit_kids(mut p, mark)
    pk_ast_new(mut p, PKG_AST_STRUCT, type_name, line, kstart, (p.kids.len() - kstart))
}

fn pk_ast_args(mut p: PkgAstParser, callee: str, line: i64) -> i64 {
    let mark = p.kid_stk.len()
    p.pos += 1 // `(`
    pk_ast_ws(mut p)
    while p.ok && p.pos < p.n && str.byte_at(p.src, p.pos) != 41 {
        let arg = pk_ast_value(mut p)
        if !p.ok { break }
        p.kid_stk.push(arg)
        pk_ast_ws(mut p)
        if p.pos < p.n && str.byte_at(p.src, p.pos) == 44 {
            p.pos += 1
            pk_ast_ws(mut p)
        } else {
            break
        }
    }
    if p.ok {
        if p.pos >= p.n || str.byte_at(p.src, p.pos) != 41 {
            pk_ast_fail(mut p, "expected `)` closing manifest call")
        } else {
            p.pos += 1
        }
    }
    let kstart = pk_ast_commit_kids(mut p, mark)
    pk_ast_new(mut p, PKG_AST_CALL, callee, line, kstart, (p.kids.len() - kstart))
}

fn pk_ast_array(mut p: PkgAstParser, line: i64) -> i64 {
    let mark = p.kid_stk.len()
    p.pos += 1 // `[`
    pk_ast_ws(mut p)
    while p.ok && p.pos < p.n && str.byte_at(p.src, p.pos) != 93 {
        let item = pk_ast_value(mut p)
        if !p.ok { break }
        p.kid_stk.push(item)
        pk_ast_ws(mut p)
        if p.pos < p.n && str.byte_at(p.src, p.pos) == 44 {
            p.pos += 1
            pk_ast_ws(mut p)
        } else {
            break
        }
    }
    if p.ok {
        if p.pos >= p.n || str.byte_at(p.src, p.pos) != 93 {
            pk_ast_fail(mut p, "expected `]` closing manifest array")
        } else {
            p.pos += 1
        }
    }
    let kstart = pk_ast_commit_kids(mut p, mark)
    pk_ast_new(mut p, PKG_AST_ARRAY, "", line, kstart, (p.kids.len() - kstart))
}

fn pk_ast_value_inner(mut p: PkgAstParser) -> i64 {
    pk_ast_ws(mut p)
    let line = p.line
    if !p.ok { return -1 }
    if p.pos >= p.n {
        pk_ast_fail(mut p, "unexpected end of manifest")
        return -1
    }
    let c = str.byte_at(p.src, p.pos)
    if c == 34 { return pk_ast_string(mut p) }
    if c == 91 { return pk_ast_array(mut p, line) }
    if c == 123 { return pk_ast_struct_body(mut p, "", line) }
    if c == 46 || pk_ast_is_ident_start(c) {
        var path = StringBuilder.with_capacity(48)
        if c == 46 { path.push_byte(46); p.pos += 1 }
        let st = p.pos
        while p.pos < p.n && (pk_ast_is_ident_cont(str.byte_at(p.src, p.pos)) || str.byte_at(p.src, p.pos) == 46) {
            path.push_byte(str.byte_at(p.src, p.pos))
            p.pos += 1
        }
        if p.pos == st {
            pk_ast_fail(mut p, "expected identifier in manifest")
            return -1
        }
        let txt = path.finish()
        pk_ast_ws(mut p)
        if !p.ok { return -1 }
        // Accepts `package "name" { ... }` / `workspace "name" { ... }` as aliases
        // for `Package { ... }` / `Workspace { ... }`; never swallows `"name"` without `{`.
        if (str.eq(txt, "package") || str.eq(txt, "Package")) &&
           p.pos < p.n && str.byte_at(p.src, p.pos) == 34
        {
            let _pkg_name = pk_ast_string(mut p)
            if !p.ok { return -1 }
            pk_ast_ws(mut p)
            if !p.ok { return -1 }
            if p.pos < p.n && str.byte_at(p.src, p.pos) == 123 {
                return pk_ast_struct_body(mut p, "Package", line)
            }
            pk_ast_fail(mut p, "expected `{` after `package \"...\"`")
            return -1
        }
        if (str.eq(txt, "workspace") || str.eq(txt, "Workspace")) &&
           p.pos < p.n && str.byte_at(p.src, p.pos) == 34
        {
            let _ws_name = pk_ast_string(mut p)
            if !p.ok { return -1 }
            pk_ast_ws(mut p)
            if !p.ok { return -1 }
            if p.pos < p.n && str.byte_at(p.src, p.pos) == 123 {
                return pk_ast_struct_body(mut p, "Workspace", line)
            }
            pk_ast_fail(mut p, "expected `{` after `workspace \"...\"`")
            return -1
        }
        if p.pos < p.n && str.byte_at(p.src, p.pos) == 40 {
            let call = pk_ast_args(mut p, txt, line)
            pk_ast_ws(mut p)
            if p.ok && (str.eq(txt, "package") || str.eq(txt, "Package")) &&
               p.pos < p.n && str.byte_at(p.src, p.pos) == 123
            {
                let _ = call
                return pk_ast_struct_body(mut p, "Package", line)
            }
            return call
        }
        if p.pos < p.n && str.byte_at(p.src, p.pos) == 123 && str.len(txt) > 0 {
            let last_dot = str.rfind(txt, ".")
            let struct_name = if last_dot >= 0 { str.slice(txt, last_dot + 1, str.len(txt)) } else { txt }
            if str.eq(struct_name, "package") {
                return pk_ast_struct_body(mut p, "Package", line)
            }
            if str.eq(struct_name, "workspace") {
                return pk_ast_struct_body(mut p, "Workspace", line)
            }
            let first = str.byte_at(struct_name, 0)
            if first >= 65 && first <= 90 {
                return pk_ast_struct_body(mut p, struct_name, line)
            }
        }
        let is_path = str.starts_with(txt, ".") || str.find(txt, ".") >= 0
        let kind = if is_path { PKG_AST_ENUM } else { PKG_AST_IDENT }
        return pk_ast_new(mut p, kind, txt, line, 0, 0)
    }
    if (c >= 48 && c <= 57) || c == 45 {
        let st = p.pos
        p.pos += 1
        while p.pos < p.n && pk_ast_is_ident_cont(str.byte_at(p.src, p.pos)) { p.pos += 1 }
        return pk_ast_new(mut p, PKG_AST_INT, str.slice(p.src, st, p.pos), line, 0, 0)
    }
    pk_ast_fail(mut p, "unexpected character in manifest")
    -1
}

fn pk_ast_value(mut p: PkgAstParser) -> i64 {
    if p.depth >= PKG_AST_MAX_DEPTH {
        pk_ast_fail(mut p, "manifest nesting depth exceeds maximum (64)")
        return -1
    }
    p.depth += 1
    let res = pk_ast_value_inner(mut p)
    p.depth -= 1
    res
}

fn pk_p_child(p: PkgAstParser, node: i64, i: i64) -> i64 {
    if node < 0 || node >= p.kstart.len() { return -1 }
    let idx = p.kstart[node] + i
    if i < 0 || i >= p.kcount[node] || idx >= p.kids.len() { return -1 }
    p.kids[idx]
}

fn pk_ast_cap_valid(raw: str) -> bool {
    var s = str.trim(raw)
    let n = str.len(s)
    if n == 0 { return false }
    if n >= 2 && str.starts_with(s, "\"") && str.ends_with(s, "\"") {
        s = str.slice(s, 1, n - 1)
    } else if str.starts_with(s, "Cap.") {
        s = str.slice(s, 4, n)
    } else if str.starts_with(s, ".") {
        s = str.slice(s, 1, n)
    }
    str.eq(s, "FsRead") || str.eq(s, "fs.Read") ||
    str.eq(s, "FsWrite") || str.eq(s, "fs.Write") ||
    str.eq(s, "NetListen") || str.eq(s, "net.Listen") ||
    str.eq(s, "NetHttp") || str.eq(s, "net.Http") ||
    str.eq(s, "NetTcp") || str.eq(s, "net.Tcp") ||
    str.eq(s, "Clock") || str.eq(s, "time.Clock") ||
    str.eq(s, "Env") || str.eq(s, "sys.Env") ||
    str.eq(s, "Process") || str.eq(s, "Proc") || str.eq(s, "sys.Process") ||
    str.eq(s, "Db") || str.eq(s, "IO") || str.eq(s, "All") ||
    str.eq(s, "Stdio") || str.eq(s, "Async") || str.eq(s, "Random") ||
    str.eq(s, "Net") || str.eq(s, "Fs")
}

fn pk_ast_validate_str_array(mut p: PkgAstParser, node: i64, label: str, allow_empty_item: bool) {
    if !p.ok || node < 0 { return }
    if p.kinds[node] != PKG_AST_ARRAY {
        pk_ast_fail_at(mut p, p.lines[node], str.concat("manifest field `", str.concat(label, "` must be an array of strings")))
        return
    }
    let cnt = p.kcount[node]
    var i: i64 = 0
    while i < cnt {
        let ch = pk_p_child(p, node, i)
        if ch < 0 || p.kinds[ch] != PKG_AST_STR {
            let ln = if ch >= 0 { p.lines[ch] } else { p.lines[node] }
            pk_ast_fail_at(mut p, ln, str.concat("elements of `", str.concat(label, "` must be string literals")))
            return
        }
        if !allow_empty_item && str.len(p.texts.get(ch)) == 0 {
            pk_ast_fail_at(mut p, p.lines[ch], str.concat("elements of `", str.concat(label, "` must be non-empty strings")))
            return
        }
        i += 1
    }
}

fn pk_ast_validate_caps(mut p: PkgAstParser, node: i64, label: str) {
    if !p.ok || node < 0 { return }
    if p.kinds[node] != PKG_AST_ARRAY {
        pk_ast_fail_at(mut p, p.lines[node], str.concat("manifest field `", str.concat(label, "` must be an array of capabilities")))
        return
    }
    let cnt = p.kcount[node]
    var i: i64 = 0
    while i < cnt {
        let ch = pk_p_child(p, node, i)
        if ch < 0 { return }
        let k = p.kinds[ch]
        if k != PKG_AST_ENUM && k != PKG_AST_IDENT && k != PKG_AST_STR {
            pk_ast_fail_at(mut p, p.lines[ch], str.concat("invalid capability entry in `", str.concat(label, "`")))
            return
        }
        let txt = p.texts.get(ch)
        if !pk_ast_cap_valid(txt) {
            pk_ast_fail_at(mut p, p.lines[ch], str.concat("unknown capability `", str.concat(txt, str.concat("` in `", str.concat(label, "`")))))
            return
        }
        i += 1
    }
}

fn pk_ast_validate_ffi(mut p: PkgAstParser, node: i64) {
    if !p.ok || node < 0 { return }
    let k = p.kinds[node]
    let txt = p.texts.get(node)
    if k == PKG_AST_ENUM {
        let short = pkg_ast_enum_short(txt)
        if str.eq(short, "Deny") || str.eq(short, "SandboxWasm") { return }
        pk_ast_fail_at(mut p, p.lines[node], str.concat("invalid `ffi` policy `", str.concat(txt, "`; expected `.Deny`, `.SandboxWasm`, or `.TrustedNative([...])`")))
        return
    }
    if k == PKG_AST_CALL {
        let has_dot = str.starts_with(txt, ".") || str.find(txt, ".") >= 0
        let short = pkg_ast_enum_short(txt)
        if has_dot && str.eq(short, "TrustedNative") && p.kcount[node] == 1 {
            let arg0 = pk_p_child(p, node, 0)
            pk_ast_validate_str_array(mut p, arg0, "ffi.TrustedNative", false)
            return
        }
    }
    pk_ast_fail_at(mut p, p.lines[node], "invalid `ffi` policy; expected `.Deny`, `.SandboxWasm`, or `.TrustedNative([\"lib\", ...])`")
}

fn pkg_is_alnum(c: i64) -> bool {
    (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
}

fn pkg_git_forbidden_byte(s: str) -> bool {
    var i: i64 = 0
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        if c < 32 || c == 127 || c == 92 { return true }
        i += 1
    }
    false
}

/// A git ref may be a tag, branch, or commit id. It must not be an option.
pub fn pkg_git_ref_ok(gref: str) -> bool {
    let n = str.len(gref)
    if n == 0 || n > 256 { return false }
    let c0 = str.byte_at(gref, 0)
    if c0 == 45 || c0 == 47 { return false }
    if pkg_git_forbidden_byte(gref) { return false }
    if str.contains(gref, "..") || str.contains(gref, "@{") { return false }
    if str.ends_with(gref, ".") || str.ends_with(gref, ".lock") { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(gref, i)
        if c == 32 || c == 126 || c == 94 || c == 58 || c == 63 || c == 42 || c == 91 { return false }
        i += 1
    }
    true
}

fn pkg_git_host_ok(host: str) -> bool {
    let n = str.len(host)
    if n == 0 || str.byte_at(host, 0) == 45 { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(host, i)
        if c == 64 || c == 47 || c == 58 || c == 32 { return false }
        i += 1
    }
    true
}

fn pkg_git_port_ok(url: str, start: i64, end: i64) -> bool {
    if start >= end { return false }
    var i = start
    while i < end {
        let c = str.byte_at(url, i)
        if c < 48 || c > 57 { return false }
        i += 1
    }
    true
}

fn pkg_git_url_rest_ok(url: str, prefix: i64) -> bool {
    let n = str.len(url)
    if n <= prefix || str.contains(url, "::") { return false }
    if str.byte_at(url, prefix) == 45 { return false }
    if str.starts_with(url, "file://") {
        return str.len(str.slice(url, prefix, n)) > 0
    }
    let slash_rel = str.find(str.slice(url, prefix, n), "/")
    let auth_end = if slash_rel < 0 { n } else { prefix + slash_rel }
    if auth_end <= prefix { return false }
    let auth = str.slice(url, prefix, auth_end)
    let at_rel = str.find(auth, "@")
    var host_start = prefix
    if at_rel >= 0 {
        if at_rel == 0 { return false }
        if str.find(str.slice(auth, at_rel + 1, str.len(auth)), "@") >= 0 { return false }
        host_start = prefix + at_rel + 1
        if host_start >= auth_end { return false }
    }
    var host_end = host_start
    while host_end < auth_end && str.byte_at(url, host_end) != 58 {
        host_end += 1
    }
    if !pkg_git_host_ok(str.slice(url, host_start, host_end)) { return false }
    if host_end >= auth_end { return true }
    pkg_git_port_ok(url, host_end + 1, auth_end)
}

fn pkg_git_scp_ok(url: str) -> bool {
    if str.contains(url, "::") { return false }
    let colon = str.find(url, ":")
    if colon < 5 || colon + 1 >= str.len(url) { return false }
    if str.find(str.slice(url, 4, str.len(url)), "@") >= 0 { return false }
    if str.byte_at(url, colon + 1) == 45 || str.byte_at(url, colon + 1) == 58 { return false }
    pkg_git_host_ok(str.slice(url, 4, colon))
}

/// Allows http, https, git, ssh, and file URLs, plus git@host:path.
/// Rejects leading hyphens and every other scheme.
pub fn pkg_git_url_ok(url: str) -> bool {
    let n = str.len(url)
    if n == 0 || n > 512 { return false }
    if str.byte_at(url, 0) == 45 { return false }
    if pkg_git_forbidden_byte(url) || str.contains(url, " ") { return false }
    if str.starts_with(url, "https://") { return pkg_git_url_rest_ok(url, 8) }
    if str.starts_with(url, "http://") { return pkg_git_url_rest_ok(url, 7) }
    if str.starts_with(url, "git://") { return pkg_git_url_rest_ok(url, 6) }
    if str.starts_with(url, "ssh://") { return pkg_git_url_rest_ok(url, 6) }
    if str.starts_with(url, "file://") { return pkg_git_url_rest_ok(url, 7) }
    if str.starts_with(url, "git@") { return pkg_git_scp_ok(url) }
    false
}

fn pkg_github_owner_ok(s: str) -> bool {
    let n = str.len(s)
    if n < 1 || n > 39 { return false }
    if !pkg_is_alnum(str.byte_at(s, 0)) || !pkg_is_alnum(str.byte_at(s, n - 1)) { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if !(pkg_is_alnum(c) || c == 45) { return false }
        i += 1
    }
    true
}

fn pkg_github_repo_ok(s: str) -> bool {
    let n = str.len(s)
    if n < 1 || n > 100 { return false }
    if !pkg_is_alnum(str.byte_at(s, 0)) { return false }
    if str.contains(s, "..") { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if !(pkg_is_alnum(c) || c == 45 || c == 46 || c == 95) { return false }
        i += 1
    }
    true
}

/// `owner/repo` with one slash and no leading hyphen in either part.
pub fn pkg_github_slug_ok(slug: str) -> bool {
    let n = str.len(slug)
    if n == 0 || n > 140 { return false }
    if pkg_git_forbidden_byte(slug) || str.contains(slug, " ") { return false }
    let slash = str.find(slug, "/")
    if slash <= 0 || slash >= n - 1 { return false }
    if str.find(str.slice(slug, slash + 1, n), "/") >= 0 { return false }
    pkg_github_owner_ok(str.slice(slug, 0, slash)) && pkg_github_repo_ok(str.slice(slug, slash + 1, n))
}

/// `git clone --quiet -- <url> <dest>`. The `--` keeps the URL from being an option.
pub fn pkg_git_clone_argv(url: str, dest: str) -> StrVec {
    var cl = StrVec.with_capacity(8)
    cl.push("git")
    cl.push("clone")
    cl.push("--quiet")
    cl.push("--")
    cl.push(url)
    cl.push(dest)
    cl
}

/// `git -C <repo> checkout --quiet <ref> --`. The trailing `--` makes git read the ref as a
/// revision, never a path. `pkg_git_ref_ok` keeps it from being an option: `--end-of-options`
/// cannot, because `git checkout` in git 2.39 reads that as a path.
pub fn pkg_git_checkout_argv(repo: str, gref: str) -> StrVec {
    var co = StrVec.with_capacity(8)
    co.push("git")
    co.push("-C")
    co.push(repo)
    co.push("checkout")
    co.push("--quiet")
    co.push(gref)
    co.push("--")
    co
}

fn pk_ast_validate_dep(mut p: PkgAstParser, node: i64, alias: str) {
    if !p.ok || node < 0 { return }
    if p.kinds[node] != PKG_AST_STRUCT || !str.eq(p.texts.get(node), "Dep") {
        pk_ast_fail_at(mut p, p.lines[node], str.concat("dependency `", str.concat(alias, "` must be a `Dep { ... }` struct")))
        return
    }
    let cnt = p.kcount[node]
    var i: i64 = 0
    while i + 1 < cnt && p.ok {
        let kn = pk_p_child(p, node, i)
        let vn = pk_p_child(p, node, i + 1)
        let key = p.texts.get(kn)
        if str.eq(key, "source") {
            let vk = p.kinds[vn]
            let vt = p.texts.get(vn)
            let vs = pkg_ast_enum_short(vt)
            if vk != PKG_AST_ENUM || !(str.eq(vs, "Std") || str.eq(vs, "Path") || str.eq(vs, "Git") || str.eq(vs, "Github") || str.eq(vs, "Registry")) {
                pk_ast_fail_at(mut p, p.lines[vn], str.concat("invalid `Dep.source` value `", str.concat(vt, "`")))
                return
            }
        } else if str.eq(key, "path") {
            if p.kinds[vn] != PKG_AST_STR || str.len(p.texts.get(vn)) == 0 {
                pk_ast_fail_at(mut p, p.lines[vn], "`Dep.path` must be a non-empty string")
                return
            }
        } else if str.eq(key, "github") {
            if p.kinds[vn] != PKG_AST_STR || !pkg_github_slug_ok(p.texts.get(vn)) {
                pk_ast_fail_at(mut p, p.lines[vn], "`Dep.github` must be an `owner/repo` slug with no leading hyphen")
                return
            }
        } else if str.eq(key, "git") {
            if p.kinds[vn] != PKG_AST_STR || !pkg_git_url_ok(p.texts.get(vn)) {
                pk_ast_fail_at(mut p, p.lines[vn], "`Dep.git` must be an http, https, git, ssh, or file URL, or git@host:path, and must not start with `-`")
                return
            }
        } else if str.eq(key, "rev") || str.eq(key, "tag") || str.eq(key, "branch") {
            if p.kinds[vn] != PKG_AST_STR || !pkg_git_ref_ok(p.texts.get(vn)) {
                pk_ast_fail_at(mut p, p.lines[vn], str.concat("`Dep.", str.concat(key, "` must be a non-empty ref that does not start with `-`")))
                return
            }
        } else if str.eq(key, "caps") {
            pk_ast_validate_caps(mut p, vn, "Dep.caps")
        } else if str.eq(key, "ffi") {
            pk_ast_validate_ffi(mut p, vn)
        }
        i += 2
    }
}

fn pk_ast_validate_deps_map(mut p: PkgAstParser, node: i64, field_name: str) {
    if !p.ok || node < 0 { return }
    if p.kinds[node] != PKG_AST_STRUCT || str.len(p.texts.get(node)) != 0 {
        pk_ast_fail_at(mut p, p.lines[node], str.concat("manifest field `", str.concat(field_name, "` must be a `{ \"alias\": Dep { ... } }` map")))
        return
    }
    let cnt = p.kcount[node]
    var i: i64 = 0
    while i + 1 < cnt && p.ok {
        let kn = pk_p_child(p, node, i)
        let vn = pk_p_child(p, node, i + 1)
        let al = p.texts.get(kn)
        if str.len(al) == 0 {
            pk_ast_fail_at(mut p, p.lines[kn], str.concat("dependency alias in `", str.concat(field_name, "` must be non-empty")))
            return
        }
        pk_ast_validate_dep(mut p, vn, al)
        i += 2
    }
}

fn pk_ast_validate_grant(mut p: PkgAstParser, node: i64) {
    if !p.ok || node < 0 { return }
    if p.kinds[node] != PKG_AST_STRUCT || !str.eq(p.texts.get(node), "Grant") {
        pk_ast_fail_at(mut p, p.lines[node], "elements of `grants` must be `Grant { ... }` structs")
        return
    }
    var has_via = false
    let cnt = p.kcount[node]
    var i: i64 = 0
    while i + 1 < cnt && p.ok {
        let kn = pk_p_child(p, node, i)
        let vn = pk_p_child(p, node, i + 1)
        let key = p.texts.get(kn)
        if str.eq(key, "via") {
            has_via = true
            pk_ast_validate_str_array(mut p, vn, "Grant.via", false)
            if p.ok && p.kcount[vn] == 0 {
                pk_ast_fail_at(mut p, p.lines[vn], "`Grant.via` must contain at least one dependency alias")
                return
            }
            if p.ok {
                var gi_v: i64 = 0
                while gi_v < p.kcount[vn] {
                    let vch = pk_p_child(p, vn, gi_v)
                    let vtxt = p.texts.get(vch)
                    if str.starts_with(vtxt, "/") || str.ends_with(vtxt, "/") || str.contains(vtxt, "//") {
                        pk_ast_fail_at(mut p, p.lines[vch],
                            str.concat("`Grant.via` path `", str.concat(vtxt, "` must not contain empty segments")))
                        return
                    }
                    gi_v += 1
                }
            }
        } else if str.eq(key, "caps") {
            pk_ast_validate_caps(mut p, vn, "Grant.caps")
        } else if str.eq(key, "ffi") {
            pk_ast_validate_ffi(mut p, vn)
        }
        i += 2
    }
    if p.ok && !has_via {
        pk_ast_fail_at(mut p, p.lines[node], "`Grant` requires a `via: [...]` dependency path")
    }
}

fn pk_ast_validate_package(mut p: PkgAstParser, node: i64) {
    var has_caps = false
    var has_capabilities = false
    var has_entry = false
    var has_main = false
    let cnt = p.kcount[node]
    var i: i64 = 0
    while i + 1 < cnt && p.ok {
        let kn = pk_p_child(p, node, i)
        let vn = pk_p_child(p, node, i + 1)
        let key = p.texts.get(kn)
        if str.eq(key, "name") || str.eq(key, "version") {
            if p.kinds[vn] != PKG_AST_STR {
                pk_ast_fail_at(mut p, p.lines[vn], str.concat("manifest field `", str.concat(key, "` must be a string")))
                return
            }
        } else if str.eq(key, "entry") {
            has_entry = true
            if p.kinds[vn] != PKG_AST_STR {
                pk_ast_fail_at(mut p, p.lines[vn], "manifest field `entry` must be a string")
                return
            }
        } else if str.eq(key, "main") {
            has_main = true
            if p.kinds[vn] != PKG_AST_STR {
                pk_ast_fail_at(mut p, p.lines[vn], "manifest field `main` must be a string")
                return
            }
        } else if str.eq(key, "libs") {
            pk_ast_validate_str_array(mut p, vn, "libs", false)
        } else if str.eq(key, "caps") {
            has_caps = true
            pk_ast_validate_caps(mut p, vn, "caps")
        } else if str.eq(key, "capabilities") {
            has_capabilities = true
            pk_ast_validate_caps(mut p, vn, "capabilities")
        } else if str.eq(key, "test_caps") {
            pk_ast_validate_caps(mut p, vn, "test_caps")
        } else if str.eq(key, "ffi") {
            pk_ast_validate_ffi(mut p, vn)
        } else if str.eq(key, "arith") {
            let vt = p.texts.get(vn)
            let vs = pkg_ast_enum_short(vt)
            if p.kinds[vn] != PKG_AST_ENUM || !(str.eq(vs, "Trap") || str.eq(vs, "Wrap")) {
                pk_ast_fail_at(mut p, p.lines[vn], str.concat("invalid `arith` policy `", str.concat(vt, "`; expected `.Trap` or `.Wrap`")))
                return
            }
        } else if str.eq(key, "hash") {
            let vt = p.texts.get(vn)
            let vs = pkg_ast_enum_short(vt)
            if p.kinds[vn] != PKG_AST_ENUM || !(str.eq(vs, "Secure") || str.eq(vs, "Fast")) {
                pk_ast_fail_at(mut p, p.lines[vn], str.concat("invalid `hash` policy `", str.concat(vt, "`; expected `.Secure` or `.Fast`")))
                return
            }
        } else if str.eq(key, "backtrace") {
            let vt = p.texts.get(vn)
            let vs = pkg_ast_enum_short(vt)
            if p.kinds[vn] != PKG_AST_ENUM || !(str.eq(vs, "None") || str.eq(vs, "OnTrap")) {
                pk_ast_fail_at(mut p, p.lines[vn], str.concat("invalid `backtrace` policy `", str.concat(vt, "`; expected `.None` or `.OnTrap`")))
                return
            }
        } else if str.eq(key, "revocation") {
            let vt = p.texts.get(vn)
            let vs = pkg_ast_enum_short(vt)
            if p.kinds[vn] != PKG_AST_ENUM || !(str.eq(vs, "None") || str.eq(vs, "OCSPStapling") || str.eq(vs, "OCSPStaplingCRL")) {
                pk_ast_fail_at(mut p, p.lines[vn], str.concat("invalid `revocation` policy `", str.concat(vt, "`; expected `.None`, `.OCSPStapling`, or `.OCSPStaplingCRL`")))
                return
            }
        } else if str.eq(key, "deps") {
            pk_ast_validate_deps_map(mut p, vn, "deps")
        } else if str.eq(key, "test_deps") {
            pk_ast_validate_deps_map(mut p, vn, "test_deps")
        } else if str.eq(key, "grants") {
            if p.kinds[vn] != PKG_AST_ARRAY {
                pk_ast_fail_at(mut p, p.lines[vn], "manifest field `grants` must be an array of `Grant { ... }` structs")
                return
            }
            let gcnt = p.kcount[vn]
            var gi: i64 = 0
            while gi < gcnt && p.ok {
                pk_ast_validate_grant(mut p, pk_p_child(p, vn, gi))
                gi += 1
            }
        }
        i += 2
    }
    if p.ok && has_caps && has_capabilities {
        pk_ast_fail_at(mut p, p.lines[node], "conflicting manifest fields `caps` and `capabilities`")
    }
    if p.ok && has_entry && has_main {
        pk_ast_fail_at(mut p, p.lines[node], "conflicting manifest fields `entry` and `main`")
    }
}

fn pk_ast_validate_workspace(mut p: PkgAstParser, node: i64) {
    let cnt = p.kcount[node]
    var i: i64 = 0
    while i + 1 < cnt && p.ok {
        let kn = pk_p_child(p, node, i)
        let vn = pk_p_child(p, node, i + 1)
        let key = p.texts.get(kn)
        if str.eq(key, "name") {
            if p.kinds[vn] != PKG_AST_STR {
                pk_ast_fail_at(mut p, p.lines[vn], "workspace field `name` must be a string")
                return
            }
        } else if str.eq(key, "members") {
            pk_ast_validate_str_array(mut p, vn, "members", false)
        } else if str.eq(key, "shared_lock") {
            let vt = p.texts.get(vn)
            if p.kinds[vn] != PKG_AST_IDENT || !(str.eq(vt, "true") || str.eq(vt, "false")) {
                pk_ast_fail_at(mut p, p.lines[vn], "workspace field `shared_lock` must be `true` or `false`")
                return
            }
        }
        i += 2
    }
}

fn pk_ast_validate_root(mut p: PkgAstParser, root: i64, expected_root: str) {
    if !p.ok { return }
    if root < 0 || p.kinds[root] != PKG_AST_STRUCT {
        pk_ast_fail(mut p, "manifest root must be a `Package { ... }` or `Workspace { ... }` struct")
        return
    }
    let rt = p.texts.get(root)
    if str.len(expected_root) > 0 {
        if !str.eq(rt, expected_root) {
            pk_ast_fail_at(mut p, p.lines[root], str.concat("manifest root must be a `", str.concat(expected_root, " { ... }` struct")))
            return
        }
    } else if !str.eq(rt, "Package") && !str.eq(rt, "Workspace") {
        pk_ast_fail_at(mut p, p.lines[root], "manifest root must be a `Package { ... }` or `Workspace { ... }` struct")
        return
    }
    if str.eq(rt, "Package") {
        pk_ast_validate_package(mut p, root)
    } else {
        pk_ast_validate_workspace(mut p, root)
    }
}

/// Parses a `package.grace` (`expected_root = "Package"`), `workspace.grace`
/// (`expected_root = "Workspace"`), or either (`expected_root = ""`) into a
/// strictly validated AST. Any syntax error, unknown/duplicate/conflicting field,
/// or invalid value kind/variant leaves `ok = false`.
pub fn pkg_ast_parse_kind(take src: str, expected_root: str) -> PkgAst {
    var p = PkgAstParser {
        src: src,
        n: str.len(src),
        pos: 0,
        line: 1,
        depth: 0,
        ok: true,
        err: "",
        err_line: 1,
        kinds: Vec[i64].new(),
        texts: StrVec.new(),
        lines: Vec[i64].new(),
        kstart: Vec[i64].new(),
        kcount: Vec[i64].new(),
        kids: Vec[i64].new(),
        kid_stk: Vec[i64].new(),
    }
    pk_ast_ws(mut p)
    let root = pk_ast_value(mut p)
    pk_ast_ws(mut p)
    if p.ok && p.pos < p.n && str.byte_at(p.src, p.pos) == 59 {
        p.pos += 1
        pk_ast_ws(mut p)
    }
    if p.ok && p.pos < p.n {
        pk_ast_fail(mut p, "unexpected trailing tokens in manifest")
    }
    if p.ok {
        pk_ast_validate_root(mut p, root, expected_root)
    }
    PkgAst {
        ok: p.ok,
        err: p.err,
        err_line: p.err_line,
        root: if p.ok { root } else { -1 },
        kinds: p.kinds,
        texts: p.texts,
        lines: p.lines,
        kstart: p.kstart,
        kcount: p.kcount,
        kids: p.kids,
    }
}

/// Parses a complete `package.grace` / `workspace.grace` source into a strict AST.
/// Any syntax error, unknown field, duplicate field, or schema violation leaves `ok = false`.
pub fn pkg_ast_parse(take src: str) -> PkgAst {
    pkg_ast_parse_kind(take src, "")
}

pub fn pkg_ast_root(ast: PkgAst) -> i64 {
    if !ast.ok { return -1 }
    ast.root
}
pub fn pkg_ast_kind(ast: PkgAst, node: i64) -> i64 {
    if node < 0 || node >= ast.kinds.len() { return 0 }
    ast.kinds[node]
}
pub fn pkg_ast_text(ast: PkgAst, node: i64) -> str {
    if node < 0 || node >= ast.texts.len() { return "" }
    ast.texts.get(node)
}
pub fn pkg_ast_line(ast: PkgAst, node: i64) -> i64 {
    if node < 0 || node >= ast.lines.len() { return 0 }
    ast.lines[node]
}
pub fn pkg_ast_clen(ast: PkgAst, node: i64) -> i64 {
    if node < 0 || node >= ast.kcount.len() { return 0 }
    ast.kcount[node]
}
pub fn pkg_ast_child(ast: PkgAst, node: i64, i: i64) -> i64 {
    if node < 0 || node >= ast.kstart.len() { return -1 }
    let idx = ast.kstart[node] + i
    if i < 0 || i >= ast.kcount[node] || idx >= ast.kids.len() { return -1 }
    ast.kids[idx]
}
/// Looks up a named field inside a `PKG_AST_STRUCT` or anonymous deps map node.
pub fn pkg_ast_field(ast: PkgAst, node: i64, key: str) -> i64 {
    if pkg_ast_kind(ast, node) != PKG_AST_STRUCT { return -1 }
    let cnt = pkg_ast_clen(ast, node)
    var i: i64 = 0
    while i + 1 < cnt {
        let kn = pkg_ast_child(ast, node, i)
        if str.eq(pkg_ast_text(ast, kn), key) {
            return pkg_ast_child(ast, node, i + 1)
        }
        i += 2
    }
    -1
}
/// Strips leading `.` or `FfiGrant.` / `Cap.` qualifiers from an enum value.
pub fn pkg_ast_enum_short(text: str) -> str {
    var s = str.trim(text)
    if str.starts_with(s, ".") { return str.slice(s, 1, str.len(s)) }
    let dot = str.rfind(s, ".")
    if dot >= 0 { return str.slice(s, dot + 1, str.len(s)) }
    s
}

fn pkg_ast_caps(ast: PkgAst, node: i64, mut out: StrVec) {
    if pkg_ast_kind(ast, node) != PKG_AST_ARRAY { return }
    let cnt = pkg_ast_clen(ast, node)
    var i: i64 = 0
    while i < cnt {
        let c = pkg_ast_child(ast, node, i)
        let k = pkg_ast_kind(ast, c)
        if k == PKG_AST_ENUM || k == PKG_AST_IDENT || k == PKG_AST_STR {
            let tok = pkg_normalize_cap(pkg_ast_text(ast, c))
            if str.len(tok) > 0 { out.push(tok) }
        }
        i += 1
    }
}

fn pkg_ast_caps_csv(ast: PkgAst, node: i64) -> str {
    var parts = StrVec.new()
    pkg_ast_caps(ast, node, mut parts)
    var res = ""
    var i: i64 = 0
    while i < parts.len() {
        if str.len(res) > 0 { res = str.concat(res, ",") }
        res = str.concat(res, parts.get(i))
        i += 1
    }
    res
}

fn pkg_ast_strings_csv(ast: PkgAst, node: i64, sep: str) -> str {
    var res = ""
    if pkg_ast_kind(ast, node) != PKG_AST_ARRAY { return res }
    let cnt = pkg_ast_clen(ast, node)
    var i: i64 = 0
    while i < cnt {
        let c = pkg_ast_child(ast, node, i)
        if pkg_ast_kind(ast, c) == PKG_AST_STR {
            let val = pkg_ast_text(ast, c)
            if str.len(val) > 0 {
                if str.len(res) > 0 { res = str.concat(res, sep) }
                res = str.concat(res, val)
            }
        }
        i += 1
    }
    res
}

fn pkg_ast_strings(ast: PkgAst, node: i64, mut out: StrVec) {
    if pkg_ast_kind(ast, node) != PKG_AST_ARRAY { return }
    let cnt = pkg_ast_clen(ast, node)
    var i: i64 = 0
    while i < cnt {
        let c = pkg_ast_child(ast, node, i)
        if pkg_ast_kind(ast, c) == PKG_AST_STR {
            let val = pkg_ast_text(ast, c)
            if str.len(val) > 0 { out.push(val) }
        }
        i += 1
    }
}

struct FfiGrantSpec {
    tier: str,
    libs_csv: str,
}

fn pkg_ast_ffi_spec(ast: PkgAst, node: i64) -> FfiGrantSpec {
    let name = pkg_ast_enum_short(pkg_ast_text(ast, node))
    if str.eq(name, "TrustedNative") {
        var libs = ""
        if pkg_ast_kind(ast, node) == PKG_AST_CALL && pkg_ast_clen(ast, node) > 0 {
            libs = pkg_ast_strings_csv(ast, pkg_ast_child(ast, node, 0), ",")
        }
        return FfiGrantSpec { tier: "TrustedNative", libs_csv: libs }
    }
    if str.eq(name, "SandboxWasm") {
        return FfiGrantSpec { tier: "SandboxWasm", libs_csv: "" }
    }
    FfiGrantSpec { tier: "Deny", libs_csv: "" }
}

/// Formats a `manifest_parse` diagnostic string for an explicit manifest file path.
pub fn pkg_ast_format_path_error(mpath: str, ast: PkgAst) -> str {
    if ast.ok { return "" }
    str.concat("error[manifest_parse]: ", str.concat(mpath, str.concat(":", str.concat(
        str.from_i64(ast.err_line), str.concat(": ", ast.err)))))
}

/// Formats a `manifest_parse` diagnostic string for `<pkg_root>/package.grace`.
pub fn pkg_ast_format_error(pkg_root: str, ast: PkgAst) -> str {
    if ast.ok { return "" }
    let mpath = if str.len(pkg_root) > 0 { fs.path_join(pkg_root, "package.grace") } else { "package.grace" }
    pkg_ast_format_path_error(mpath, ast)
}

pub fn pkg_norm_slashes(p: str) -> str {
    var s = str.replace_all(p, "\\", "/")
    if str.len(s) >= 2 && str.byte_at(s, 1) == 58 {
        let b0 = str.byte_at(s, 0)
        if b0 >= 97 && b0 <= 122 {
            var sb = StringBuilder.with_capacity(str.len(s))
            sb.push_byte(b0 - 32)
            sb.push_str(str.slice(s, 1, str.len(s)))
            s = sb.finish()
        }
    }
    while str.len(s) > 1 && str.ends_with(s, "/") {
        s = str.slice(s, 0, str.len(s) - 1)
    }
    s
}

pub fn pkg_is_abs_path(p: str) -> bool {
    if str.len(p) == 0 { return false }
    let b0 = str.byte_at(p, 0)
    if b0 == 47 || b0 == 92 { return true }
    str.len(p) >= 2 && str.byte_at(p, 1) == 58
}

/// True when the real path of `path`, symlinks followed, is strictly inside directory `dir`.
pub fn pkg_real_inside(path: str, dir: str) -> bool with fs.Read {
    let rd = pkg_norm_slashes(fs.realpath(dir))
    let rp = pkg_norm_slashes(fs.realpath(path))
    if str.len(rd) == 0 || str.len(rp) == 0 || str.eq(rp, rd) { return false }
    if str.eq(rd, "/") { return str.starts_with(rp, "/") }
    str.starts_with(rp, str.concat(rd, "/"))
}

/// True when the real path of `path`, symlinks followed, equals or lies inside directory `dir`.
pub fn pkg_real_eq_or_inside(path: str, dir: str) -> bool with fs.Read {
    let rd = pkg_norm_slashes(fs.realpath(dir))
    let rp = pkg_norm_slashes(fs.realpath(path))
    if str.len(rd) == 0 || str.len(rp) == 0 { return false }
    if str.eq(rp, rd) { return true }
    if str.eq(rd, "/") { return str.starts_with(rp, "/") }
    str.starts_with(rp, str.concat(rd, "/"))
}

fn pkg_dep_file_ok(cand: str, dep_dir: str) -> bool with fs.Read {
    fs.is_file(cand) && pkg_real_inside(cand, dep_dir)
}

pub fn pkg_path_escapes_lexically(rel: str) -> bool {
    if pkg_is_abs_path(rel) { return true }
    let norm = str.replace_all(rel, "\\", "/")
    let parts = str.split(norm, "/")
    var depth: i64 = 0
    var i: i64 = 0
    while i < parts.len() {
        let seg = parts.get(i)
        if str.eq(seg, "..") {
            depth -= 1
            if depth < 0 { return true }
        } else if str.len(seg) > 0 && !str.eq(seg, ".") {
            depth += 1
        }
        i += 1
    }
    false
}

fn pkg_ast_fail_result(msg: str) -> PkgAst {
    PkgAst {
        ok: false,
        err: str.concat("", msg),
        err_line: 1,
        root: -1,
        kinds: Vec[i64].new(),
        texts: StrVec.new(),
        lines: Vec[i64].new(),
        kstart: Vec[i64].new(),
        kcount: Vec[i64].new(),
        kids: Vec[i64].new(),
    }
}

/// Loads and strictly parses `<pkg_root>/package.grace` with no mutable global state.
/// Missing manifests return an empty valid `Package {}` AST; malformed manifests
/// return `ast.ok == false` with `ast.err` and `ast.err_line` populated.
pub fn pkg_ast_load(pkg_root: str) -> PkgAst with fs.Read {
    let empty = pkg_ast_parse_kind("Package {}", "Package")
    if str.len(pkg_root) == 0 { return empty }
    let mpath = fs.path_join(pkg_root, "package.grace")
    if !fs.is_file(mpath) { return empty }
    pkg_ast_parse_kind(fs.read_text(mpath), "Package")
}

/// Loads `<pkg_root>/package.grace` for a dependency directory, rejecting any
/// manifest whose resolved realpath escapes `pkg_root` (e.g. an outward symlink).
pub fn pkg_ast_load_confined(pkg_root: str) -> PkgAst with fs.Read {
    let empty = pkg_ast_parse_kind("Package {}", "Package")
    if str.len(pkg_root) == 0 { return empty }
    let mpath = fs.path_join(pkg_root, "package.grace")
    if fs.is_symlink(mpath) || fs.exists(mpath) {
        if !pkg_real_inside(mpath, pkg_root) {
            return pkg_ast_fail_result("dependency `package.grace` resolves outside the dependency directory")
        }
        if !fs.is_file(mpath) {
            return pkg_ast_fail_result("dependency `package.grace` is not a readable file")
        }
        return pkg_ast_parse_kind(fs.read_text(mpath), "Package")
    }
    empty
}

/// Computes the BLAKE3 manifest rev tag for a path dependency directory after
/// verifying confinement (`pkg_real_inside`) before any `fs.read_text`.
/// Returns `""` if `<dir>/package.grace` escapes `dir` or is unreadable,
/// `"b3:local"` when no manifest exists, or `"b3:<16-hex>"` otherwise.
fn pkg_confined_manifest_b3_rev(dir: str) -> str with fs.Read {
    let pm = fs.path_join(dir, "package.grace")
    if !fs.is_symlink(pm) && !fs.exists(pm) {
        return "b3:local"
    }
    if !pkg_real_inside(pm, dir) || !fs.is_file(pm) {
        return ""
    }
    str.concat("b3:", str.slice(incr_blake3_str(fs.read_text(pm)), 0, 16))
}

/// Validates `<pkg_root>/package.grace` (printing `error[manifest_parse]` to stderr
/// on failure) and returns `true` iff the manifest is absent or valid.
pub fn pkg_validate_manifest(pkg_root: str) -> bool with fs.Read {
    let ast = pkg_ast_load(pkg_root)
    if !ast.ok {
        io.eprintln(pkg_ast_format_error(pkg_root, ast))
        return false
    }
    true
}

// Manifest-level production guardrails (design law 3: Zero Silent Danger).
// These are explicit, auditable contracts rather than silent global slowdowns.
pub const PKG_ARITH_UNSPECIFIED: i64 = 0
pub const PKG_ARITH_TRAP: i64       = 1
pub const PKG_ARITH_WRAP: i64       = 2
pub const PKG_HASH_UNSPECIFIED: i64 = 0
pub const PKG_HASH_SECURE: i64      = 1
pub const PKG_HASH_FAST: i64        = 2

pub fn pkg_ast_read_arith_policy(ast: PkgAst) -> i64 {
    let root = pkg_ast_root(ast)
    if root < 0 { return PKG_ARITH_UNSPECIFIED }
    let name = pkg_ast_enum_short(pkg_ast_text(ast, pkg_ast_field(ast, root, "arith")))
    if str.eq(name, "Trap") { return PKG_ARITH_TRAP }
    if str.eq(name, "Wrap") { return PKG_ARITH_WRAP }
    PKG_ARITH_UNSPECIFIED
}

pub fn pkg_read_arith_policy(pkg_root: str) -> i64 with fs.Read {
    pkg_ast_read_arith_policy(pkg_ast_load(pkg_root))
}

pub fn pkg_ast_read_hash_policy(ast: PkgAst) -> i64 {
    let root = pkg_ast_root(ast)
    if root < 0 { return PKG_HASH_UNSPECIFIED }
    let name = pkg_ast_enum_short(pkg_ast_text(ast, pkg_ast_field(ast, root, "hash")))
    if str.eq(name, "Secure") { return PKG_HASH_SECURE }
    if str.eq(name, "Fast") { return PKG_HASH_FAST }
    PKG_HASH_UNSPECIFIED
}

pub fn pkg_read_hash_policy(pkg_root: str) -> i64 with fs.Read {
    pkg_ast_read_hash_policy(pkg_ast_load(pkg_root))
}

// Compile-time opt-in for trap backtrace diagnostics (Zero Silent Cost).
pub const PKG_BACKTRACE_NONE: i64    = 0
pub const PKG_BACKTRACE_ON_TRAP: i64 = 1

pub fn pkg_ast_read_backtrace_policy(ast: PkgAst) -> i64 {
    let root = pkg_ast_root(ast)
    if root < 0 { return PKG_BACKTRACE_NONE }
    let name = pkg_ast_enum_short(pkg_ast_text(ast, pkg_ast_field(ast, root, "backtrace")))
    if str.eq(name, "OnTrap") { return PKG_BACKTRACE_ON_TRAP }
    PKG_BACKTRACE_NONE
}

// Explicit TLS certificate revocation policy (Zero Silent Cost: default `.None`).
pub const PKG_REVOCATION_NONE: i64             = 0
pub const PKG_REVOCATION_OCSP_STAPLING: i64    = 1
pub const PKG_REVOCATION_OCSP_STAPLING_CRL: i64 = 2

pub fn pkg_ast_read_revocation_policy(ast: PkgAst) -> i64 {
    let root = pkg_ast_root(ast)
    if root < 0 { return PKG_REVOCATION_NONE }
    let name = pkg_ast_enum_short(pkg_ast_text(ast, pkg_ast_field(ast, root, "revocation")))
    if str.eq(name, "OCSPStapling") { return PKG_REVOCATION_OCSP_STAPLING }
    if str.eq(name, "OCSPStaplingCRL") { return PKG_REVOCATION_OCSP_STAPLING_CRL }
    PKG_REVOCATION_NONE
}

pub fn pkg_read_revocation_policy(pkg_root: str) -> i64 with fs.Read {
    pkg_ast_read_revocation_policy(pkg_ast_load(pkg_root))
}

/// Returns the list of missing production guardrails for a parsed `package.grace`.
/// An empty list means the manifest passes `grace audit --strict-prod`.
/// When `uses_tls` is true (the audited program transitively imports `std.tls`
/// or `std.http`), an explicit `revocation: .OCSPStapling | .OCSPStaplingCRL`
/// policy is required (both omitted `revocation:` and explicit `.None` fail
/// closed). When `uses_tls` is false, omitted and explicit `.None` are treated
/// identically (zero default cost).
pub fn pkg_ast_prod_gaps_for(pkg_root: str, ast: PkgAst, uses_tls: bool) -> StrVec {
    var gaps = StrVec.new()
    if str.len(pkg_root) == 0 {
        gaps.push("no package.grace found")
        return gaps
    }
    let root = pkg_ast_root(ast)
    if root < 0 {
        gaps.push("manifest_parse failed")
        return gaps
    }
    if pkg_ast_field(ast, root, "caps") < 0 && pkg_ast_field(ast, root, "capabilities") < 0 {
        gaps.push("explicit `caps: [...]`")
    }
    let f = pkg_ast_field(ast, root, "ffi")
    if f < 0 {
        gaps.push("explicit `ffi: .Deny | .SandboxWasm | .TrustedNative([...])`")
    }
    let a = pkg_ast_enum_short(pkg_ast_text(ast, pkg_ast_field(ast, root, "arith")))
    if !str.eq(a, "Trap") {
        gaps.push("`arith: .Trap` (checked integer overflow)")
    }
    let h = pkg_ast_enum_short(pkg_ast_text(ast, pkg_ast_field(ast, root, "hash")))
    if !str.eq(h, "Secure") {
        gaps.push("`hash: .Secure` (keyed HashDoS-resistant maps)")
    }
    if uses_tls {
        let r = pkg_ast_read_revocation_policy(ast)
        if r == PKG_REVOCATION_NONE {
            gaps.push("`revocation: .OCSPStapling | .OCSPStaplingCRL` (explicit TLS certificate revocation policy)")
        }
    }
    let deps = pkg_ast_field(ast, root, "deps")
    if deps >= 0 {
        let cnt = pkg_ast_clen(ast, deps)
        var i: i64 = 0
        while i + 1 < cnt {
            let dep = pkg_ast_child(ast, deps, i + 1)
            let al = pkg_ast_text(ast, pkg_ast_child(ast, deps, i))
            let src = pkg_ast_field(ast, dep, "source")
            let is_std = src >= 0 && str.eq(pkg_ast_enum_short(pkg_ast_text(ast, src)), "Std")
            if pkg_ast_field(ast, dep, "caps") < 0 {
                gaps.push(str.concat("dep `", str.concat(al, "` explicit `caps`")))
            }
            if !is_std && pkg_ast_field(ast, dep, "ffi") < 0 {
                gaps.push(str.concat("dep `", str.concat(al, "` explicit `ffi`")))
            }
            i += 2
        }
    }
    gaps
}

pub fn pkg_ast_prod_gaps(pkg_root: str, ast: PkgAst) -> StrVec {
    pkg_ast_prod_gaps_for(pkg_root, ast, false)
}

pub fn pkg_prod_gaps(pkg_root: str) -> StrVec with fs.Read {
    if str.len(pkg_root) == 0 {
        var gaps = StrVec.new()
        gaps.push("no package.grace found")
        return gaps
    }
    pkg_ast_prod_gaps(pkg_root, pkg_ast_load(pkg_root))
}

// ---------------------------------------------------------------------------
// Manifest Discovery & Parsing (`package.grace`)
// ---------------------------------------------------------------------------
pub fn pkg_find_root(start_path: str) -> str with fs.Read {
    var dir: str = if str.len(start_path) == 0 { sys.cwd() } else { fs.abs_path(start_path) }
    if fs.is_file(dir) { dir = fs.path_parent(dir) }

    var steps: i64 = 0
    while str.len(dir) > 0 && steps < 16 {
        if fs.is_file(fs.path_join(dir, "package.grace")) {
            return dir
        }
        let parent = fs.path_parent(dir)
        if str.len(parent) == 0 || str.eq(parent, dir) { break }
        dir = parent
        steps += 1
    }
    ""
}

/// Discovers the nearest enclosing `package.grace` without climbing above `bound_dir`
/// (checked by canonical realpath). When `bound_dir` is empty, behaves like `pkg_find_root`.
pub fn pkg_find_root_bounded(start_path: str, bound_dir: str) -> str with fs.Read {
    if str.len(bound_dir) == 0 { return pkg_find_root(start_path) }
    var dir: str = if str.len(start_path) == 0 { sys.cwd() } else { fs.abs_path(start_path) }
    if fs.is_file(dir) { dir = fs.path_parent(dir) }

    var steps: i64 = 0
    while str.len(dir) > 0 && steps < 16 {
        if !pkg_real_eq_or_inside(dir, bound_dir) { break }
        let mpath = fs.path_join(dir, "package.grace")
        if fs.is_symlink(mpath) || fs.exists(mpath) {
            return dir
        }
        let parent = fs.path_parent(dir)
        if str.len(parent) == 0 || str.eq(parent, dir) { break }
        dir = parent
        steps += 1
    }
    ""
}

/// Discovers the nearest enclosing `workspace.grace` root directory (or `""`).
pub fn pkg_find_workspace_root(start_path: str) -> str with fs.Read {
    var dir: str = if str.len(start_path) == 0 { sys.cwd() } else { fs.abs_path(start_path) }
    if fs.is_file(dir) { dir = fs.path_parent(dir) }
    var steps: i64 = 0
    while str.len(dir) > 0 && steps < 16 {
        if fs.is_file(fs.path_join(dir, "workspace.grace")) { return dir }
        let parent = fs.path_parent(dir)
        if str.len(parent) == 0 || str.eq(parent, dir) { break }
        dir = parent
        steps += 1
    }
    ""
}

/// Reads `members: ["pkg_a", "pkg_b"]` from `<ws_root>/workspace.grace`.
pub fn pkg_read_workspace_members(ws_root: str) -> StrVec with fs.Read {
    var out = StrVec.new()
    if str.len(ws_root) == 0 { return out }
    let wpath = fs.path_join(ws_root, "workspace.grace")
    if !fs.is_file(wpath) { return out }
    let ast = pkg_ast_parse_kind(fs.read_text(wpath), "Workspace")
    let root = pkg_ast_root(ast)
    if root < 0 {
        io.eprintln(pkg_ast_format_path_error(wpath, ast))
        return out
    }
    let members = pkg_ast_field(ast, root, "members")
    pkg_ast_strings(ast, members, mut out)
    out
}

/// Reads top-level `ffi: .Deny | .SandboxWasm | .TrustedNative([...])` from a parsed manifest AST.
pub fn pkg_ast_read_ffi_policy(ast: PkgAst, mut trusted_libs: StrVec) -> i64 {
    let root = pkg_ast_root(ast)
    if root < 0 { return FFI_POL_UNSPECIFIED }
    let f = pkg_ast_field(ast, root, "ffi")
    if f < 0 { return FFI_POL_UNSPECIFIED }
    let spec = pkg_ast_ffi_spec(ast, f)
    if str.eq(spec.tier, "Deny") { return FFI_POL_DENY }
    if str.eq(spec.tier, "SandboxWasm") { return FFI_POL_SANDBOX_WASM }
    if str.len(spec.libs_csv) > 0 {
        let parts = str.split(spec.libs_csv, ",")
        var k: i64 = 0
        while k < parts.len() {
            let lb_nm = str.trim(parts.get(k))
            if str.len(lb_nm) > 0 { trusted_libs.push(lb_nm) }
            k += 1
        }
    }
    FFI_POL_TRUSTED_NATIVE
}

/// Reads top-level `ffi: .Deny | .SandboxWasm | .TrustedNative([...])` from `<pkg_root>/package.grace`.
pub fn pkg_read_ffi_policy(pkg_root: str, mut trusted_libs: StrVec) -> i64 with fs.Read {
    pkg_ast_read_ffi_policy(pkg_ast_load(pkg_root), mut trusted_libs)
}

/// Reads per-dependency capability & FFI grants (`Dep { ..., caps: [...], ffi: ... }`).
/// `ffi_libs_csv` holds comma-separated library names for `.TrustedNative([...])` grants.
pub fn pkg_ast_read_dep_grants(
    ast: PkgAst, mut aliases: StrVec, mut caps_csv: StrVec,
    mut ffi_tiers: StrVec, mut ffi_libs_csv: StrVec,
) {
    let root = pkg_ast_root(ast)
    if root < 0 { return }
    let deps = pkg_ast_field(ast, root, "deps")
    if pkg_ast_kind(ast, deps) != PKG_AST_STRUCT { return }
    let cnt = pkg_ast_clen(ast, deps)
    var i: i64 = 0
    while i + 1 < cnt {
        let al = pkg_ast_text(ast, pkg_ast_child(ast, deps, i))
        let body = pkg_ast_child(ast, deps, i + 1)
        // `*` means `Dep.caps` was not declared (backward compatible: no
        // dep-specific capability restriction); any explicit `caps: [...]`
        // (including `[]`) produces a comma list enforced by the checker.
        var cstr = "*"
        let c = pkg_ast_field(ast, body, "caps")
        if c >= 0 { cstr = pkg_ast_caps_csv(ast, c) }
        var spec = FfiGrantSpec { tier: "Deny", libs_csv: "" }
        let f = pkg_ast_field(ast, body, "ffi")
        if f >= 0 { spec = pkg_ast_ffi_spec(ast, f) }
        aliases.push(al)
        caps_csv.push(cstr)
        ffi_tiers.push(spec.tier)
        ffi_libs_csv.push(spec.libs_csv)
        i += 2
    }
}

pub fn pkg_read_dep_grants(
    pkg_root: str, mut aliases: StrVec, mut caps_csv: StrVec,
    mut ffi_tiers: StrVec, mut ffi_libs_csv: StrVec,
) with fs.Read {
    pkg_ast_read_dep_grants(pkg_ast_load(pkg_root), mut aliases, mut caps_csv, mut ffi_tiers, mut ffi_libs_csv)
}

/// Reads structured top-level `grants: [Grant { via: ["a", "b"], caps: [...], ffi: ... }]`.
/// `via_csv` holds slash-joined dependency paths (`"a/b"`), `caps_csv` normalized
/// comma-separated capabilities, `ffi_tiers` the grant tier, and `ffi_libs_csv`
/// TrustedNative libraries.
pub fn pkg_ast_read_grants(
    ast: PkgAst, mut via_csv: StrVec, mut caps_csv: StrVec,
    mut ffi_tiers: StrVec, mut ffi_libs_csv: StrVec,
) {
    let root = pkg_ast_root(ast)
    if root < 0 { return }
    let grants = pkg_ast_field(ast, root, "grants")
    if pkg_ast_kind(ast, grants) != PKG_AST_ARRAY { return }
    let cnt = pkg_ast_clen(ast, grants)
    var i: i64 = 0
    while i < cnt {
        let body = pkg_ast_child(ast, grants, i)
        if pkg_ast_kind(ast, body) != PKG_AST_STRUCT { i += 1; continue }
        let via_node = pkg_ast_field(ast, body, "via")
        let via = pkg_ast_strings_csv(ast, via_node, "/")
        let c = pkg_ast_field(ast, body, "caps")
        let cstr = pkg_ast_caps_csv(ast, c)
        var spec = FfiGrantSpec { tier: "Deny", libs_csv: "" }
        let f = pkg_ast_field(ast, body, "ffi")
        if f >= 0 { spec = pkg_ast_ffi_spec(ast, f) }
        if str.len(via) > 0 {
            via_csv.push(via)
            caps_csv.push(cstr)
            ffi_tiers.push(spec.tier)
            ffi_libs_csv.push(spec.libs_csv)
        }
        i += 1
    }
}

pub fn pkg_read_grants(
    pkg_root: str, mut via_csv: StrVec, mut caps_csv: StrVec,
    mut ffi_tiers: StrVec, mut ffi_libs_csv: StrVec,
) with fs.Read {
    pkg_ast_read_grants(pkg_ast_load(pkg_root), mut via_csv, mut caps_csv, mut ffi_tiers, mut ffi_libs_csv)
}

fn pkg_sanitize_alias(raw: str) -> str {
    var s = raw
    if str.ends_with(s, "/") { s = str.slice(s, 0, str.len(s) - 1) }
    // Keep only final path segment
    var last_sep: i64 = -1
    var i: i64 = 0
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        if c == 47 || c == 92 || c == 58 { last_sep = i }
        i += 1
    }
    if last_sep >= 0 && last_sep + 1 < str.len(s) {
        s = str.slice(s, last_sep + 1, str.len(s))
    }
    if str.ends_with(s, ".git") {
        s = str.slice(s, 0, str.len(s) - 4)
    }
    var sb = StringBuilder.with_capacity(str.len(s))
    i = 0
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        if (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c == 95 {
            sb.push_byte(c)
        } else if c == 45 || c == 46 {
            sb.push_byte(95)
        }
        i += 1
    }
    let out = sb.finish()
    if str.len(out) == 0 { return "pkg" }
    out
}

pub fn pkg_ast_read_entry(ast: PkgAst) -> str {
    let root = pkg_ast_root(ast)
    if root < 0 { return "" }
    var e = pkg_ast_field(ast, root, "entry")
    if e < 0 { e = pkg_ast_field(ast, root, "main") }
    if pkg_ast_kind(ast, e) == PKG_AST_STR { return pkg_ast_text(ast, e) }
    ""
}

pub fn pkg_read_entry(pkg_root: str) -> str with fs.Read {
    pkg_ast_read_entry(pkg_ast_load(pkg_root))
}

/// Parses top-level `libs: ["wayland-client", "m"]` from a parsed manifest AST.
pub fn pkg_ast_read_libs(ast: PkgAst) -> StrVec {
    var out = StrVec.new()
    let root = pkg_ast_root(ast)
    if root < 0 { return out }
    pkg_ast_strings(ast, pkg_ast_field(ast, root, "libs"), mut out)
    out
}

/// Parses top-level `libs: ["wayland-client", "m"]` from `<pkg_root>/package.grace`.
pub fn pkg_read_libs(pkg_root: str) -> StrVec with fs.Read {
    pkg_ast_read_libs(pkg_ast_load(pkg_root))
}

fn pkg_normalize_cap(raw: str) -> str {
    var s = str.trim(raw)
    let n = str.len(s)
    if n >= 2 && str.starts_with(s, "\"") && str.ends_with(s, "\"") {
        s = str.slice(s, 1, n - 1)
    } else if str.starts_with(s, "Cap.") {
        s = str.slice(s, 4, n)
    } else if str.starts_with(s, ".") {
        s = str.slice(s, 1, n)
    }
    if str.eq(s, "FsRead") || str.eq(s, "fs.Read") { return "fs.Read" }
    if str.eq(s, "FsWrite") || str.eq(s, "fs.Write") { return "fs.Write" }
    if str.eq(s, "NetListen") || str.eq(s, "net.Listen") { return "net.Listen" }
    if str.eq(s, "NetHttp") || str.eq(s, "net.Http") { return "net.Http" }
    if str.eq(s, "NetTcp") || str.eq(s, "net.Tcp") { return "net.Tcp" }
    if str.eq(s, "Clock") || str.eq(s, "time.Clock") { return "Clock" }
    if str.eq(s, "Env") || str.eq(s, "sys.Env") { return "Env" }
    if str.eq(s, "Proc") || str.eq(s, "sys.Process") { return "Process" }
    s
}

/// Parses top-level `caps: [...]` and `test_caps: [...]` from a parsed manifest AST.
/// Returns `true` iff the manifest explicitly declares a `caps:` / `capabilities:` list.
pub fn pkg_ast_read_caps(ast: PkgAst, mut out_caps: StrVec, mut out_test_caps: StrVec) -> bool {
    let root = pkg_ast_root(ast)
    if root < 0 { return false }
    var caps = pkg_ast_field(ast, root, "caps")
    if caps < 0 { caps = pkg_ast_field(ast, root, "capabilities") }
    let tcaps = pkg_ast_field(ast, root, "test_caps")
    pkg_ast_caps(ast, caps, mut out_caps)
    pkg_ast_caps(ast, tcaps, mut out_test_caps)
    caps >= 0
}

/// Parses top-level `caps: [...]` and `test_caps: [...]` from `<pkg_root>/package.grace`.
/// Returns `true` iff the manifest explicitly declares a `caps:` list.
pub fn pkg_read_caps(pkg_root: str, mut out_caps: StrVec, mut out_test_caps: StrVec) -> bool with fs.Read {
    pkg_ast_read_caps(pkg_ast_load(pkg_root), mut out_caps, mut out_test_caps)
}

pub fn pkg_resolve_default_entry(cwd: str) -> str with fs.Read {
    let root = pkg_find_root(cwd)
    if str.len(root) > 0 {
        let ast = pkg_ast_load(root)
        if !ast.ok { return "" }
        let ent = pkg_ast_read_entry(ast)
        if str.len(ent) > 0 {
            let p = fs.path_join(root, ent)
            if fs.is_file(p) { return p }
        }
        let main_p = fs.path_join(root, "src/main.grace")
        if fs.is_file(main_p) { return main_p }
    }
    if fs.is_file("src/main.grace") { return "src/main.grace" }
    ""
}

// Parses all `deps: { ... }` entries from a parsed manifest AST into parallel vectors:
// `kinds`: "std" | "path" | "git"
// `specs`: "" | local path | git URL
// `refs`:  "" | tag/branch/rev specifier
pub fn pkg_ast_read_deps(
    ast: PkgAst,
    mut aliases: StrVec,
    mut kinds: StrVec,
    mut specs: StrVec,
    mut refs: StrVec
) {
    let root = pkg_ast_root(ast)
    if root < 0 { return }
    let deps = pkg_ast_field(ast, root, "deps")
    if pkg_ast_kind(ast, deps) != PKG_AST_STRUCT { return }
    let cnt = pkg_ast_clen(ast, deps)
    var i: i64 = 0
    while i + 1 < cnt {
        let alias = pkg_ast_text(ast, pkg_ast_child(ast, deps, i))
        let body = pkg_ast_child(ast, deps, i + 1)
        let src = pkg_ast_field(ast, body, "source")
        let is_std = str.eq(pkg_ast_enum_short(pkg_ast_text(ast, src)), "Std")
        let path = pkg_ast_text(ast, pkg_ast_field(ast, body, "path"))
        let gh = pkg_ast_text(ast, pkg_ast_field(ast, body, "github"))
        let git = pkg_ast_text(ast, pkg_ast_field(ast, body, "git"))
        if is_std {
            aliases.push(alias)
            kinds.push("std")
            specs.push("")
            refs.push("")
        } else if str.len(path) > 0 {
            aliases.push(alias)
            kinds.push("path")
            specs.push(path)
            refs.push("")
        } else {
            var gurl = git
            if str.len(gh) > 0 && str.len(gurl) == 0 {
                gurl = str.concat("https://github.com/", str.concat(gh, ".git"))
            }
            if str.len(gurl) > 0 {
                var gref = pkg_ast_text(ast, pkg_ast_field(ast, body, "rev"))
                if str.len(gref) == 0 { gref = pkg_ast_text(ast, pkg_ast_field(ast, body, "tag")) }
                if str.len(gref) == 0 { gref = pkg_ast_text(ast, pkg_ast_field(ast, body, "branch")) }
                aliases.push(alias)
                kinds.push("git")
                specs.push(gurl)
                refs.push(gref)
            }
        }
        i += 2
    }
}

pub fn pkg_read_deps(
    pkg_root: str,
    mut aliases: StrVec,
    mut kinds: StrVec,
    mut specs: StrVec,
    mut refs: StrVec
) with fs.Read {
    pkg_ast_read_deps(pkg_ast_load(pkg_root), mut aliases, mut kinds, mut specs, mut refs)
}

// ---------------------------------------------------------------------------
// Lockfile (`grace.lock`) & Cache Path Helpers
// ---------------------------------------------------------------------------
fn pkg_lock_read(pkg_root: str) -> Dict with fs.Read {
    var pinned = Dict.new()
    let lpath = fs.path_join(pkg_root, "grace.lock")
    if !fs.is_file(lpath) { return pinned }
    let lines = fs.read_text(lpath).lines()
    for ln in lines {
        let tr = ln.trim()
        if str.len(tr) == 0 || str.starts_with(tr, "#") { continue }
        let parts = str.split(tr, "\t")
        if parts.len() >= 5 {
            let al = parts.get(0)
            let rev = parts.get(4)
            if str.len(al) > 0 && str.len(rev) > 0 {
                pinned.set(al, rev)
            }
        }
    }
    pinned
}

/// Slash-separated grant-hop aliases must not become nested cache directory names.
fn pkg_git_cache_alias(alias: str) -> str {
    str.replace_all(str.replace_all(alias, "/", "_"), "\\", "_")
}

fn pkg_git_cache_dir_ro(alias: str, url: str, target_ref: str) -> str {
    let key = str.concat(url, str.concat("@", target_ref))
    let h = str.slice(crypto.sha256_str(key), 0, 12)
    let pdir = fs.path_join(gmeta_cache_root_ro(), "pkgs")
    fs.path_join(pdir, str.concat(pkg_git_cache_alias(alias), str.concat("-", h)))
}

fn pkg_dep_dir_ro(pkg_root: str, alias: str, kind: str, spec: str, gref: str, locked: Dict) -> str with fs.Read {
    if str.eq(kind, "path") {
        if pkg_is_abs_path(spec) { return str.concat(spec, "") }
        return fs.abs_path(fs.path_join(pkg_root, spec))
    }
    if str.eq(kind, "git") {
        let pinned_rev = locked.get(alias)
        if str.len(pinned_rev) > 0 {
            let d1 = pkg_git_cache_dir_ro(alias, spec, pinned_rev)
            if fs.is_dir(d1) { return d1 }
            return ""
        }
        let d2 = pkg_git_cache_dir_ro(alias, spec, gref)
        if fs.is_dir(d2) { return d2 }
        return d2
    }
    ""
}

fn pkg_dep_dir_with_root_lock(
    pkg_root: str,
    head: str,
    chain_alias: str,
    kind: str,
    spec: str,
    gref: str,
    root_pkg: str,
    in_dep: bool
) -> str with fs.Read {
    if str.eq(kind, "path") {
        if pkg_is_abs_path(spec) { return str.concat(spec, "") }
        return fs.abs_path(fs.path_join(pkg_root, spec))
    }
    if str.eq(kind, "git") {
        // When compiling within a root package, ONLY the root `grace.lock` may govern
        // dependency pins; intermediate `<dep>/grace.lock` files are never consulted.
        let lock_root = if str.len(root_pkg) > 0 { root_pkg } else { pkg_root }
        let lpath = fs.path_join(lock_root, "grace.lock")
        if fs.is_file(lpath) {
            let rows = pkg_parse_lock_rows(fs.read_text(lpath))
            let ridx = pkg_lock_find(rows, chain_alias)
            if ridx >= 0 {
                if pkg_lock_count(rows, chain_alias) > 1 { return "" }
                if !str.eq(rows.kinds.get(ridx), "git") || !str.eq(rows.specs.get(ridx), spec) {
                    return ""
                }
                let pinned_rev = rows.revs.get(ridx)
                if str.len(pinned_rev) == 0 { return "" }
                let d1 = pkg_git_cache_dir_ro(chain_alias, spec, pinned_rev)
                if fs.is_dir(d1) { return d1 }
                return ""
            }
        }
        // Not pinned in root `grace.lock`: resolve from manifest ref under chain alias first,
        // then head alias, without ever reading an intermediate dependency's `grace.lock`.
        let d_chain = pkg_git_cache_dir_ro(chain_alias, spec, gref)
        if fs.is_dir(d_chain) { return d_chain }
        if !str.eq(chain_alias, head) {
            let d_head = pkg_git_cache_dir_ro(head, spec, gref)
            if fs.is_dir(d_head) { return d_head }
        }
        if !in_dep && str.len(root_pkg) == 0 {
            return pkg_dep_dir_ro(pkg_root, head, kind, spec, gref, pkg_lock_read(pkg_root))
        }
        return ""
    }
    ""
}

pub struct PkgModRes {
    pub path: str,
    pub dep_alias: str,
    pub pkg_root: str,
    // Directory of the declared dependency `path` was found in; empty when not found through `deps:`.
    pub dep_dir: str,
    pub err: str,
}

// Resolves `use <pkg>` or `use <pkg>.<submod>` using the nearest `package.grace` from `from_dir`,
// bounded to `dep_bound` (when non-empty) so a manifest-less dependency never climbs to an
// enclosing package's manifest. Enforces realpath confinement inside `dep_dir` for all `deps:`
// entrypoints, submodules, and dependency manifests.
pub fn pkg_resolve_module_with_context_bounded(
    use_path: str,
    from_dir: str,
    root_pkg: str,
    parent_chain: str,
    dep_bound: str
) -> PkgModRes with fs.Read {
    let pkg_root = pkg_find_root_bounded(from_dir, dep_bound)
    if str.len(pkg_root) == 0 { return PkgModRes { path: "", dep_alias: "", pkg_root: "", dep_dir: "", err: "" } }
    if str.len(dep_bound) > 0 && !pkg_real_eq_or_inside(pkg_root, dep_bound) {
        return PkgModRes { path: "", dep_alias: "", pkg_root: "", dep_dir: "", err: "" }
    }

    let ast = if str.len(dep_bound) > 0 { pkg_ast_load_confined(pkg_root) } else { pkg_ast_load(pkg_root) }
    if !ast.ok {
        return PkgModRes { path: "", dep_alias: "", pkg_root: pkg_root, dep_dir: "", err: pkg_ast_format_error(pkg_root, ast) }
    }

    let dot = str.find(use_path, ".")
    var head: str = use_path
    var tail: str = ""
    if dot >= 0 {
        head = str.slice(use_path, 0, dot)
        tail = str.slice(use_path, dot + 1, str.len(use_path))
    }

    // 1. Check declared dependencies in `package.grace`
    var aliases = StrVec.with_capacity(8)
    var kinds = StrVec.with_capacity(8)
    var specs = StrVec.with_capacity(8)
    var refs = StrVec.with_capacity(8)
    pkg_ast_read_deps(ast, mut aliases, mut kinds, mut specs, mut refs)

    let in_dep = str.len(dep_bound) > 0 || str.len(parent_chain) > 0 ||
        (str.len(root_pkg) > 0 && !str.eq(fs.abs_path(root_pkg), fs.abs_path(pkg_root)))
    var i: i64 = 0
    while i < aliases.len() {
        if str.eq(aliases.get(i), head) {
            let kind = kinds.get(i)
            if str.eq(kind, "std") { return PkgModRes { path: "", dep_alias: "", pkg_root: pkg_root, dep_dir: "", err: "" } }
            let chain_alias = if str.len(parent_chain) > 0 {
                str.concat(parent_chain, str.concat("/", head))
            } else {
                head
            }
            let dep_dir = pkg_dep_dir_with_root_lock(
                pkg_root, head, chain_alias, kind, specs.get(i), refs.get(i), root_pkg, in_dep
            )
            if str.len(dep_dir) == 0 || !fs.is_dir(dep_dir) {
                return PkgModRes { path: "", dep_alias: "", pkg_root: pkg_root, dep_dir: "", err: "" }
            }
            let dep_ast = pkg_ast_load_confined(dep_dir)
            if !dep_ast.ok {
                return PkgModRes { path: "", dep_alias: "", pkg_root: pkg_root, dep_dir: "", err: pkg_ast_format_error(dep_dir, dep_ast) }
            }
            if str.len(tail) == 0 {
                let dep_entry = pkg_ast_read_entry(dep_ast)
                if str.len(dep_entry) > 0 {
                    if pkg_path_escapes_lexically(dep_entry) {
                        return PkgModRes { path: "", dep_alias: "", pkg_root: pkg_root, dep_dir: "", err: "" }
                    }
                    let p0 = fs.path_join(dep_dir, dep_entry)
                    if !pkg_real_inside(p0, dep_dir) {
                        return PkgModRes { path: "", dep_alias: "", pkg_root: pkg_root, dep_dir: "", err: "" }
                    }
                    if fs.is_file(p0) {
                        return PkgModRes { path: p0, dep_alias: head, pkg_root: pkg_root, dep_dir: dep_dir, err: "" }
                    }
                }
                let p1 = fs.path_join(dep_dir, "src/lib.grace")
                if pkg_dep_file_ok(p1, dep_dir) { return PkgModRes { path: p1, dep_alias: head, pkg_root: pkg_root, dep_dir: dep_dir, err: "" } }
                let p2 = fs.path_join(dep_dir, "lib.grace")
                if pkg_dep_file_ok(p2, dep_dir) { return PkgModRes { path: p2, dep_alias: head, pkg_root: pkg_root, dep_dir: dep_dir, err: "" } }
                let p3 = fs.path_join(dep_dir, str.concat("src/", str.concat(head, ".grace")))
                if pkg_dep_file_ok(p3, dep_dir) { return PkgModRes { path: p3, dep_alias: head, pkg_root: pkg_root, dep_dir: dep_dir, err: "" } }
                let p4 = fs.path_join(dep_dir, str.concat(head, ".grace"))
                if pkg_dep_file_ok(p4, dep_dir) { return PkgModRes { path: p4, dep_alias: head, pkg_root: pkg_root, dep_dir: dep_dir, err: "" } }
                return PkgModRes { path: "", dep_alias: "", pkg_root: pkg_root, dep_dir: "", err: "" }
            }
            let rel_sl = str.replace_all(tail, ".", "/")
            let c1 = fs.path_join(dep_dir, str.concat("src/", str.concat(rel_sl, ".grace")))
            if pkg_dep_file_ok(c1, dep_dir) { return PkgModRes { path: c1, dep_alias: head, pkg_root: pkg_root, dep_dir: dep_dir, err: "" } }
            let c2 = fs.path_join(dep_dir, str.concat("src/", fs.path_join(rel_sl, "mod.grace")))
            if pkg_dep_file_ok(c2, dep_dir) { return PkgModRes { path: c2, dep_alias: head, pkg_root: pkg_root, dep_dir: dep_dir, err: "" } }
            let c3 = fs.path_join(dep_dir, str.concat(rel_sl, ".grace"))
            if pkg_dep_file_ok(c3, dep_dir) { return PkgModRes { path: c3, dep_alias: head, pkg_root: pkg_root, dep_dir: dep_dir, err: "" } }
            let c4 = fs.path_join(dep_dir, fs.path_join(rel_sl, "mod.grace"))
            if pkg_dep_file_ok(c4, dep_dir) { return PkgModRes { path: c4, dep_alias: head, pkg_root: pkg_root, dep_dir: dep_dir, err: "" } }
            return PkgModRes { path: "", dep_alias: "", pkg_root: pkg_root, dep_dir: "", err: "" }
        }
        i += 1
    }

    // 2. Fallback: project-root-relative modules (`<pkg_root>/src/<mod>.grace` or `<pkg_root>/<mod>.grace`)
    let rel = str.replace_all(use_path, ".", "/")
    let s1 = fs.path_join(pkg_root, str.concat("src/", str.concat(rel, ".grace")))
    if fs.is_file(s1) && (str.len(dep_bound) == 0 || pkg_real_inside(s1, dep_bound)) {
        return PkgModRes { path: s1, dep_alias: "", pkg_root: pkg_root, dep_dir: "", err: "" }
    }
    let s2 = fs.path_join(pkg_root, str.concat("src/", fs.path_join(rel, "mod.grace")))
    if fs.is_file(s2) && (str.len(dep_bound) == 0 || pkg_real_inside(s2, dep_bound)) {
        return PkgModRes { path: s2, dep_alias: "", pkg_root: pkg_root, dep_dir: "", err: "" }
    }
    let s3 = fs.path_join(pkg_root, str.concat(rel, ".grace"))
    if fs.is_file(s3) && (str.len(dep_bound) == 0 || pkg_real_inside(s3, dep_bound)) {
        return PkgModRes { path: s3, dep_alias: "", pkg_root: pkg_root, dep_dir: "", err: "" }
    }
    let s4 = fs.path_join(pkg_root, fs.path_join(rel, "mod.grace"))
    if fs.is_file(s4) && (str.len(dep_bound) == 0 || pkg_real_inside(s4, dep_bound)) {
        return PkgModRes { path: s4, dep_alias: "", pkg_root: pkg_root, dep_dir: "", err: "" }
    }
    PkgModRes { path: "", dep_alias: "", pkg_root: pkg_root, dep_dir: "", err: "" }
}

// Resolves `use <pkg>` or `use <pkg>.<submod>` using the nearest `package.grace` from `from_dir`,
// using `root_pkg`'s `grace.lock` and `parent_chain` (e.g. `"foreign"`) so transitive git hops
// resolve to the exact attested cache directory and ignore any intermediate `<dep>/grace.lock`.
pub fn pkg_resolve_module_with_context(
    use_path: str,
    from_dir: str,
    root_pkg: str,
    parent_chain: str
) -> PkgModRes with fs.Read {
    pkg_resolve_module_with_context_bounded(use_path, from_dir, root_pkg, parent_chain, "")
}

// Resolves `use <pkg>` or `use <pkg>.<submod>` using the nearest `package.grace` from `from_dir`,
// recording whether it resolved via a declared `deps:` alias (non-empty `dep_alias`).
pub fn pkg_resolve_module_ex(use_path: str, from_dir: str) -> PkgModRes with fs.Read {
    pkg_resolve_module_with_context(use_path, from_dir, "", "")
}

// Resolves `use <pkg>` or `use <pkg>.<submod>` using the nearest `package.grace` from `from_dir`.
// Returns full `.grace` path if resolved, else `""`.
pub fn pkg_resolve_module_path(use_path: str, from_dir: str) -> str with fs.Read {
    pkg_resolve_module_ex(use_path, from_dir).path
}

// ---------------------------------------------------------------------------
// Fetching Git Dependencies & Writing `grace.lock` / `package.grace`
// ---------------------------------------------------------------------------
pub fn pkg_fetch_git(alias: str, url: str, target_ref: str, locked_rev: str) -> str with fs.Read + fs.Write {
    let checkout_ref = if str.len(locked_rev) > 0 { locked_rev } else { target_ref }
    if !pkg_git_url_ok(url) || (str.len(checkout_ref) > 0 && !pkg_git_ref_ok(checkout_ref)) {
        io.eprintln(str.concat("error: refusing git dependency `", str.concat(alias, "`: URL or ref is not allowed")))
        return ""
    }
    let cache_dir = pkg_git_cache_dir_ro(alias, url, checkout_ref)
    let pkgs_parent = fs.path_parent(cache_dir)
    let _ = fs.mkdir_all(pkgs_parent)

    if fs.is_dir(cache_dir) && str.len(checkout_ref) == 40 {
        var rv = StrVec.with_capacity(5)
        rv.push("git")
        rv.push("-C")
        rv.push(cache_dir)
        rv.push("rev-parse")
        rv.push("HEAD")
        if sys.exec_capture(rv) != 0 || !str.starts_with(str.trim(sys.last_stdout()), checkout_ref) {
            let _ = fs.remove_all(cache_dir)
        }
    }

    if !fs.is_dir(cache_dir) {
        let cl = pkg_git_clone_argv(url, cache_dir)
        let rc = sys.exec_capture(cl)
        if rc != 0 {
            io.eprintln(str.concat("error: git clone failed for `", str.concat(url, str.concat("`:\n", sys.last_stderr()))))
            return ""
        }
    }

    if str.len(checkout_ref) > 0 {
        let co = pkg_git_checkout_argv(cache_dir, checkout_ref)
        let rc = sys.exec_capture(co)
        if rc != 0 {
            // Try fetching tags/refs first in case cache pre-existed
            var ft = StrVec.with_capacity(5)
            ft.push("git")
            ft.push("-C")
            ft.push(cache_dir)
            ft.push("fetch")
            ft.push("--all")
            let _ = sys.exec_capture(ft)
            if sys.exec_capture(co) != 0 {
                io.eprintln(str.concat("error: git checkout `", str.concat(checkout_ref, str.concat("` failed for `", str.concat(alias, "`")))))
                return ""
            }
        }
    }

    var rp = StrVec.with_capacity(5)
    rp.push("git")
    rp.push("-C")
    rp.push(cache_dir)
    rp.push("rev-parse")
    rp.push("HEAD")
    if sys.exec_capture(rp) != 0 {
        return ""
    }
    let sha = str.trim(sys.last_stdout())
    // Also link/populate canonical commit-SHA cache dir if different
    if str.len(sha) > 0 && !str.eq(checkout_ref, sha) {
        let sha_dir = pkg_git_cache_dir_ro(alias, url, sha)
        if !fs.is_dir(sha_dir) {
            if pkg_is_hex40(sha) {
                let cl2 = pkg_git_clone_argv(cache_dir, sha_dir)
                if sys.exec_capture(cl2) == 0 {
                    let co2 = pkg_git_checkout_argv(sha_dir, sha)
                    let _ = sys.exec_capture(co2)
                }
            }
        }
    }
    sha
}

/// Stable SHA-256 content digest over all `.grace` sources of a dependency.
fn pkg_dir_digest(dir: str) -> str with fs.Read {
    if !fs.is_dir(dir) { return "" }
    let files = fs.walk_dir(dir)
    var base = str.replace_all(dir, "\\", "/")
    while str.len(base) > 1 && str.ends_with(base, "/") {
        base = str.slice(base, 0, str.len(base) - 1)
    }
    let prefix = if str.ends_with(base, "/") { base } else { str.concat(base, "/") }
    var rels = StrVec.with_capacity(files.len())
    var i: i64 = 0
    while i < files.len() {
        let f = files.get(i)
        if str.ends_with(f, ".grace") {
            let nf = str.replace_all(f, "\\", "/")
            let rel = if str.starts_with(nf, prefix) {
                str.slice(nf, str.len(prefix), str.len(nf))
            } else {
                nf
            }
            rels.push(rel)
        }
        i += 1
    }
    rels.sort()
    var sb = StringBuilder.with_capacity(256)
    i = 0
    while i < rels.len() {
        let rel = rels.get(i)
        let full = fs.path_join(dir, rel)
        sb.push_str(rel)
        sb.push_byte(10)
        sb.push_str(crypto.sha256_str(fs.read_text(full)))
        sb.push_byte(10)
        i += 1
    }
    crypto.sha256_str(sb.finish())
}

fn pkg_is_hex40(s: str) -> bool {
    if str.len(s) != 40 { return false }
    var i: i64 = 0
    while i < 40 {
        let c = str.byte_at(s, i)
        let ok = (c >= 48 && c <= 57) || (c >= 97 && c <= 102) || (c >= 65 && c <= 70)
        if !ok { return false }
        i += 1
    }
    true
}

fn pkg_is_hex64(s: str) -> bool {
    if str.len(s) != 64 { return false }
    var i: i64 = 0
    while i < 64 {
        let c = str.byte_at(s, i)
        let ok = (c >= 48 && c <= 57) || (c >= 97 && c <= 102)
        if !ok { return false }
        i += 1
    }
    true
}

/// Parsed `grace.lock` rows. Chained grant-hop rows use slash-joined aliases
/// (`"foreign/trans"`), with `spec` relative to the parent hop's package root.
struct PkgLockRows {
    aliases: StrVec,
    kinds: StrVec,
    specs: StrVec,
    refs: StrVec,
    revs: StrVec,
    digests: StrVec,
}

fn pkg_parse_lock_rows(raw: str) -> PkgLockRows {
    var rows = PkgLockRows {
        aliases: StrVec.with_capacity(16),
        kinds: StrVec.with_capacity(16),
        specs: StrVec.with_capacity(16),
        refs: StrVec.with_capacity(16),
        revs: StrVec.with_capacity(16),
        digests: StrVec.with_capacity(16),
    }
    for ln in raw.lines() {
        let tr = ln.trim()
        if str.len(tr) == 0 || str.starts_with(tr, "#") { continue }
        let parts = str.split(tr, "\t")
        rows.aliases.push(if parts.len() >= 1 { str.trim(parts.get(0)) } else { "" })
        rows.kinds.push(if parts.len() >= 2 { str.trim(parts.get(1)) } else { "" })
        rows.specs.push(if parts.len() >= 3 { parts.get(2) } else { "" })
        rows.refs.push(if parts.len() >= 4 { parts.get(3) } else { "" })
        rows.revs.push(if parts.len() >= 5 { str.trim(parts.get(4)) } else { "" })
        rows.digests.push(if parts.len() >= 6 { str.trim(parts.get(5)) } else { "" })
    }
    rows
}

fn pkg_lock_find(rows: PkgLockRows, alias: str) -> i64 {
    var i: i64 = 0
    while i < rows.aliases.len() {
        if str.eq(rows.aliases.get(i), alias) { return i }
        i += 1
    }
    -1
}

fn pkg_lock_count(rows: PkgLockRows, alias: str) -> i64 {
    var hits: i64 = 0
    var i: i64 = 0
    while i < rows.aliases.len() {
        if str.eq(rows.aliases.get(i), alias) { hits += 1 }
        i += 1
    }
    hits
}

fn pkg_last_slash(s: str) -> i64 {
    var idx: i64 = -1
    var i: i64 = 0
    while i < str.len(s) {
        if str.byte_at(s, i) == 47 { idx = i }
        i += 1
    }
    idx
}

/// Exact locked install directory for one hop, with no fallback to an unlocked ref.
fn pkg_lock_dir(root: str, alias: str, kind: str, spec: str, rev: str) -> str with fs.Read {
    if str.eq(kind, "path") {
        let is_abs = str.starts_with(spec, "/") ||
            (str.len(spec) >= 2 && str.byte_at(spec, 1) == 58)
        if is_abs { str.concat(spec, "") } else { fs.abs_path(fs.path_join(root, spec)) }
    } else if str.eq(kind, "git") {
        if pkg_is_hex40(rev) { pkg_git_cache_dir_ro(alias, spec, rev) } else { "" }
    } else {
        ""
    }
}

fn pkg_lock_format_row(alias: str, kind: str, spec: str, ref: str, rev: str, digest: str) -> str {
    var sb = StringBuilder.with_capacity(160)
    sb.push_str(alias); sb.push_byte(9)
    sb.push_str(kind); sb.push_byte(9)
    sb.push_str(spec); sb.push_byte(9)
    sb.push_str(ref); sb.push_byte(9)
    sb.push_str(rev)
    if str.len(digest) > 0 {
        sb.push_byte(9)
        sb.push_str("sha256:")
        sb.push_str(digest)
    }
    sb.finish()
}

fn pkg_check_pinned_git_deps(aliases: StrVec, kinds: StrVec, refs: StrVec, mut gaps: StrVec, prefix: str) {
    var di: i64 = 0
    while di < aliases.len() {
        if str.eq(kinds.get(di), "git") && !pkg_is_hex40(refs.get(di)) {
            gaps.push(str.concat(prefix, str.concat("git dependency `", str.concat(aliases.get(di),
                str.concat("` uses non-pinned rev `", str.concat(refs.get(di),
                "`; pin a 40-character commit SHA in package.grace"))))))
        }
        di += 1
    }
}

fn pkg_gap_msg(prefix: str, a: str, mid: str, b: str, suffix: str) -> str {
    str.concat(str.concat(str.concat(str.concat(prefix, a), mid), b), suffix)
}

/// Verifies every locked dependency's content digest against `grace.lock`,
/// including per-hop rows for `Grant { via: [...] }` transitive paths.
/// Rejects duplicate alias rows and missing/invalid sha256 digests on non-std rows.
pub fn pkg_verify_lockfile(pkg_root: str) -> i64 with fs.Read {
    pkg_verify_lockfile_ex(pkg_root, false)
}

pub fn pkg_verify_lockfile_ex(pkg_root: str, strict_unused: bool) -> i64 with fs.Read {
    let lpath = fs.path_join(pkg_root, "grace.lock")
    if !fs.is_file(lpath) {
        io.eprintln("error: no grace.lock found; run `grace pkg install` first")
        return 1
    }
    let rows = pkg_parse_lock_rows(fs.read_text(lpath))
    var dirs = Dict.new()
    var seen = Dict.new()
    var checked: i64 = 0
    var i: i64 = 0
    while i < rows.aliases.len() {
        let al = rows.aliases.get(i)
        let kind = rows.kinds.get(i)
        let raw = rows.digests.get(i)
        if str.len(al) == 0 {
            io.eprintln("error: malformed grace.lock entry with empty dependency alias")
            return 1
        }
        if seen.contains(al) {
            io.eprintln(str.concat("error: duplicate grace.lock entry for `", str.concat(al, "`")))
            return 1
        }
        seen.set(al, "1")
        if str.eq(kind, "std") {
            i += 1
            continue
        }
        let slash = pkg_last_slash(al)
        let is_chain = slash >= 0
        if !str.starts_with(raw, "sha256:") {
            io.eprintln(str.concat("error: lockfile integrity mismatch for `", str.concat(al, "` (missing sha256 digest)")))
            return 1
        }
        let expect = str.slice(raw, 7, str.len(raw))
        if !pkg_is_hex64(expect) {
            io.eprintln(str.concat("error: lockfile integrity mismatch for `", str.concat(al, "` (invalid sha256 digest)")))
            return 1
        }
        let parent_root = if is_chain {
            let parent = dirs.get(str.slice(al, 0, slash))
            if str.len(parent) == 0 {
                io.eprintln(str.concat("error: lockfile integrity mismatch for `", str.concat(al, "`")))
                return 1
            }
            parent
        } else {
            pkg_root
        }
        let dir = pkg_lock_dir(parent_root, al, kind, rows.specs.get(i), rows.revs.get(i))
        if str.len(dir) == 0 || !fs.is_dir(dir) {
            io.eprintln(str.concat("error: lockfile integrity mismatch for `", str.concat(al, "`")))
            return 1
        }
        let got = pkg_dir_digest(dir)
        if !str.eq(got, expect) {
            io.eprintln(str.concat("error: lockfile integrity mismatch for `", str.concat(al, "`")))
            return 1
        }
        let dep_ast = pkg_ast_load_confined(dir)
        if !dep_ast.ok {
            io.eprintln(pkg_ast_format_error(dir, dep_ast))
            return 1
        }
        dirs.set(al, dir)
        checked += 1
        i += 1
    }
    let ggaps = pkg_ast_grant_graph_gaps_ex(pkg_ast_load(pkg_root), pkg_root, strict_unused)
    var gi: i64 = 0
    while gi < ggaps.len() {
        io.eprintln(str.concat("error[grant_graph_mismatch]: ", ggaps.get(gi)))
        gi += 1
    }
    if ggaps.len() > 0 {
        io.eprintln(str.concat("hint[grant_graph_mismatch]: Grant.via paths must match real `use` imports in `",
            str.concat(pkg_graph_norm_path(pkg_root),
                "` and its locked dependencies; remove unused grants or add missing Grant.via/imports, then re-run `grace pkg lock` and `grace pkg verify --grant-graph`")))
        return 1
    }
    println(str.concat("verified ", str.concat(str.from_i64(checked), " locked dependency(ies)")))
    0
}

/// Production attestation between `Grant { via: [...] }` and `grace.lock`:
/// **every hop** on each granted path must be declared in its parent package's
/// `package.grace`, uniquely content-pinned in `grace.lock` with matching
/// kind/spec/rev and a valid 64-hex SHA-256 digest matching the installed
/// directory, and git dependencies must pin a full 40-character commit SHA.
pub fn pkg_ast_grant_lock_gaps(ast: PkgAst, pkg_root: str) -> StrVec with fs.Read {
    var gaps = StrVec.with_capacity(8)
    var via_csv = StrVec.with_capacity(8)
    var caps_csv = StrVec.with_capacity(8)
    var ffi_tiers = StrVec.with_capacity(8)
    var ffi_libs = StrVec.with_capacity(8)
    pkg_ast_read_grants(ast, mut via_csv, mut caps_csv, mut ffi_tiers, mut ffi_libs)

    var aliases = StrVec.with_capacity(8)
    var kinds = StrVec.with_capacity(8)
    var specs = StrVec.with_capacity(8)
    var refs = StrVec.with_capacity(8)
    pkg_ast_read_deps(ast, mut aliases, mut kinds, mut specs, mut refs)
    pkg_check_pinned_git_deps(aliases, kinds, refs, mut gaps, "")

    if via_csv.len() == 0 { return gaps }
    let lpath = fs.path_join(pkg_root, "grace.lock")
    if !fs.is_file(lpath) {
        gaps.push("Grant.via present but grace.lock missing; run `grace pkg lock`")
        return gaps
    }
    let rows = pkg_parse_lock_rows(fs.read_text(lpath))

    // Reject duplicate lockfile rows for any alias (eliminates first-row vs last-row
    // parser differential against `pkg_lock_read`).
    var seen_lock_aliases = StrVec.with_capacity(16)
    var dup_lock_aliases = StrVec.with_capacity(4)
    var ri_dup: i64 = 0
    while ri_dup < rows.aliases.len() {
        let al = rows.aliases.get(ri_dup)
        if str.len(al) == 0 { ri_dup += 1; continue }
        var found_seen = false
        var si_dup: i64 = 0
        while si_dup < seen_lock_aliases.len() {
            if str.eq(seen_lock_aliases.get(si_dup), al) { found_seen = true; break }
            si_dup += 1
        }
        if found_seen {
            var already_dup = false
            var di2: i64 = 0
            while di2 < dup_lock_aliases.len() {
                if str.eq(dup_lock_aliases.get(di2), al) { already_dup = true; break }
                di2 += 1
            }
            if !already_dup {
                dup_lock_aliases.push(al)
                gaps.push(pkg_gap_msg("duplicate grace.lock entry for dependency `", al,
                    "`", "", "; run `grace pkg lock` to deduplicate"))
            }
        } else {
            seen_lock_aliases.push(al)
        }
        ri_dup += 1
    }

    var checked_git_manifests = Dict.new()
    checked_git_manifests.set(fs.abs_path(pkg_root), "1")

    var vi: i64 = 0
    while vi < via_csv.len() {
        let via = via_csv.get(vi)
        let segs = str.split(via, "/")
        var cur_ast = ast
        var cur_root = pkg_root
        var chain = ""
        var si: i64 = 0
        while si < segs.len() {
            let seg = segs.get(si)
            if str.len(seg) == 0 {
                gaps.push(pkg_gap_msg("Grant.via `", via,
                    "` contains an empty path segment", "", "; remove leading, trailing, or consecutive `/`"))
                break
            }
            let parent_chain = chain
            chain = if si == 0 { seg } else { str.concat(chain, str.concat("/", seg)) }
            let who = if si == 0 {
                str.concat("root dependency `", str.concat(seg, "`"))
            } else {
                str.concat(str.concat("hop `", str.concat(chain,
                    str.concat("` (dependency `", str.concat(seg, "`")))), ")")
            }
            var hal = StrVec.with_capacity(8)
            var hkinds = StrVec.with_capacity(8)
            var hspecs = StrVec.with_capacity(8)
            var hrefs = StrVec.with_capacity(8)
            pkg_ast_read_deps(cur_ast, mut hal, mut hkinds, mut hspecs, mut hrefs)
            if si > 0 {
                let mkey = fs.abs_path(cur_root)
                if !checked_git_manifests.contains(mkey) {
                    checked_git_manifests.set(mkey, "1")
                    pkg_check_pinned_git_deps(hal, hkinds, hrefs, mut gaps,
                        str.concat("Grant.via `", str.concat(via, "` dependency manifest: ")))
                }
            }
            var dep_idx: i64 = -1
            var dsearch: i64 = 0
            while dsearch < hal.len() {
                if str.eq(hal.get(dsearch), seg) { dep_idx = dsearch; break }
                dsearch += 1
            }
            if dep_idx < 0 {
                let parent_desc = if si == 0 {
                    "package.grace deps"
                } else {
                    str.concat("parent hop `", str.concat(parent_chain, "` package.grace deps"))
                }
                gaps.push(pkg_gap_msg("Grant.via `", via, "` ", who,
                    str.concat(" is not declared in ", str.concat(parent_desc, "; declare it or fix Grant.via"))))
                break
            }
            let dep_kind = hkinds.get(dep_idx)
            let dep_spec = hspecs.get(dep_idx)
            let dep_ref = hrefs.get(dep_idx)
            if str.eq(dep_kind, "std") || (!str.eq(dep_kind, "path") && !str.eq(dep_kind, "git")) {
                gaps.push(pkg_gap_msg("Grant.via `", via, "` ", who,
                    " cannot target std/non-external dependency; use an external path or git dependency"))
                break
            }

            let row_idx = pkg_lock_find(rows, chain)
            if row_idx < 0 {
                gaps.push(pkg_gap_msg("Grant.via `", via, "` ", who,
                    " is not present in grace.lock; run `grace pkg lock`"))
                break
            }
            if pkg_lock_count(rows, chain) > 1 {
                // Already reported by the duplicate-entry pass above.
                break
            }
            let lock_kind = rows.kinds.get(row_idx)
            let lock_spec = rows.specs.get(row_idx)
            let lock_rev = rows.revs.get(row_idx)
            if !str.eq(lock_kind, dep_kind) {
                gaps.push(pkg_gap_msg("Grant.via `", via, "` ", who,
                    " kind in grace.lock differs from package.grace; run `grace pkg lock`"))
                break
            }
            if !str.eq(lock_spec, dep_spec) {
                gaps.push(pkg_gap_msg("Grant.via `", via, "` ", who,
                    " path/source in grace.lock differs from package.grace; run `grace pkg lock`"))
                break
            }
            if str.eq(dep_kind, "git") {
                if !pkg_is_hex40(lock_rev) {
                    gaps.push(pkg_gap_msg("Grant.via `", via, "` ", who,
                        " must pin a 40-character commit SHA in grace.lock; run `grace pkg lock`"))
                    break
                }
                if str.len(dep_ref) > 0 && !str.eq(lock_rev, dep_ref) {
                    gaps.push(pkg_gap_msg("Grant.via `", via, "` ", who,
                        " rev in grace.lock differs from package.grace; run `grace pkg lock`"))
                    break
                }
            }
            let expect = rows.digests.get(row_idx)
            if !str.starts_with(expect, "sha256:") {
                gaps.push(pkg_gap_msg("Grant.via `", via, "` ", who,
                    " has no sha256 content digest in grace.lock; run `grace pkg lock`"))
                break
            }
            let expect_hex = str.slice(expect, 7, str.len(expect))
            if !pkg_is_hex64(expect_hex) {
                gaps.push(pkg_gap_msg("Grant.via `", via, "` ", who,
                    " has invalid sha256 digest in grace.lock (expected 64 lowercase hex chars); run `grace pkg lock`"))
                break
            }
            let dir = pkg_lock_dir(cur_root, chain, dep_kind, dep_spec, lock_rev)
            if !fs.is_dir(dir) {
                gaps.push(pkg_gap_msg("Grant.via `", via, "` ", who,
                    " is not installed at its locked path; run `grace pkg lock`"))
                break
            } else if !str.eq(pkg_dir_digest(dir), expect_hex) {
                gaps.push(pkg_gap_msg("Grant.via `", via, "` ", who,
                    " content digest differs from grace.lock; run `grace pkg lock`"))
                break
            }
            cur_ast = pkg_ast_load_confined(dir)
            if !cur_ast.ok {
                gaps.push(pkg_gap_msg("Grant.via `", via, "` ", who,
                    str.concat(" has a malformed package.grace (", str.concat(cur_ast.err, "); fix the dependency manifest"))))
                break
            }
            cur_root = dir
            si += 1
        }
        vi += 1
    }
    gaps
}

pub fn pkg_prod_grant_gaps(pkg_root: str) -> StrVec with fs.Read {
    pkg_ast_grant_lock_gaps(pkg_ast_load(pkg_root), pkg_root)
}

// ---------------------------------------------------------------------------
// Grant.via <-> real `use` import topology cross-check
//
// `pkg_ast_grant_lock_gaps` attests that each declared hop is content-pinned in
// `grace.lock`, but does not prove the declared chain matches the actual imports
// in source. These helpers parse real top-level `use <pkg>` statements (skipping
// comments, strings and nested blocks) across root and dependency sources, build
// the slash-chain package graph, and fail closed on both unused Grant.via hops
// and real transitive import edges with no matching Grant.via.
// ---------------------------------------------------------------------------

fn pkg_graph_ident_start(c: i64) -> bool {
    (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || c == 95 || c >= 128
}

fn pkg_graph_ident_cont(c: i64) -> bool {
    pkg_graph_ident_start(c) || (c >= 48 && c <= 57)
}

fn pkg_graph_skip_block_comment(src: str, pos: i64, n: i64) -> i64 {
    var p = pos
    var depth: i64 = 1
    while p < n && depth > 0 {
        if str.byte_at(src, p) == 47 && p + 1 < n && str.byte_at(src, p + 1) == 42 {
            depth += 1
            p += 2
        } else if str.byte_at(src, p) == 42 && p + 1 < n && str.byte_at(src, p + 1) == 47 {
            depth -= 1
            p += 2
        } else {
            p += 1
        }
    }
    p
}

fn pkg_graph_skip_trivia(src: str, pos: i64, n: i64) -> i64 {
    var p = pos
    while p < n {
        let c = str.byte_at(src, p)
        if c == 32 || c == 9 || c == 10 || c == 13 || c == 59 {
            p += 1
        } else if c == 47 && p + 1 < n && str.byte_at(src, p + 1) == 47 {
            p += 2
            while p < n && str.byte_at(src, p) != 10 { p += 1 }
        } else if c == 47 && p + 1 < n && str.byte_at(src, p + 1) == 42 {
            p = pkg_graph_skip_block_comment(src, p + 2, n)
        } else {
            break
        }
    }
    p
}

fn pkg_graph_skip_char(src: str, pos: i64, n: i64) -> i64 {
    var p = pos + 1
    while p < n {
        let c = str.byte_at(src, p)
        if c == 92 && p + 1 < n { p += 2; continue }
        if c == 39 { return p + 1 }
        if c == 10 { return p }
        p += 1
    }
    p
}

/// Scans a Grace raw string `r"..."`, `r#"..."#`, `r##"..."##` starting at `r`.
/// Returns `-1` if `pos` does not begin a raw string literal.
fn pkg_graph_try_skip_raw_string(src: str, pos: i64, n: i64) -> i64 {
    if pos >= n || str.byte_at(src, pos) != 114 { return -1 }
    var p = pos + 1
    var hashes: i64 = 0
    while p < n && str.byte_at(src, p) == 35 {
        hashes += 1
        p += 1
    }
    if p >= n || str.byte_at(src, p) != 34 { return -1 }
    p += 1
    while p < n {
        if str.byte_at(src, p) == 34 {
            var ok = true
            var h: i64 = 0
            while h < hashes {
                if p + 1 + h >= n || str.byte_at(src, p + 1 + h) != 35 {
                    ok = false
                    break
                }
                h += 1
            }
            if ok { return p + 1 + hashes }
        }
        p += 1
    }
    n
}

/// Exact keyword set from `compiler/lexer.grace` (`lex_match_kw`) so
/// `pkg_graph_binds_string_prefix` matches the real lexer token-for-token.
fn pkg_graph_is_lexer_kw(w: str) -> bool {
    let kws = ",as,become,break,catch,check,comptime,const,continue,copy,defer,dyn,effect,else,enum,errdefer,extern,false,fn,for,handle,handler,if,impl,in,is,let,loop,match,must,mut,never,pub,return,self,Self,struct,take,test,throw,throws,trait,true,try,type,union,use,var,where,while,with,"
    str.contains(kws, str.concat(",", str.concat(w, ",")))
}

/// True iff identifier `w` immediately preceding `"` binds to a prefixed or
/// tagged single-quoted string in `compiler/lexer.grace:630-683` (`b"..."`,
/// `c"..."`, or a lowercase-initial non-keyword tag of length >= 2; raw
/// `r#*"..."#*` is handled earlier by `pkg_graph_try_skip_raw_string`).
/// Keywords like `return`, `else`, `in`, `throw`, `break` do NOT bind to `"`,
/// so `return"""..."""` is lexed as `return` followed by a triple-quoted string.
fn pkg_graph_binds_string_prefix(w: str) -> bool {
    let n = str.len(w)
    if n == 1 { return str.eq(w, "b") || str.eq(w, "c") }
    if n < 2 { return false }
    let c0 = str.byte_at(w, 0)
    c0 >= 97 && c0 <= 122 && !pkg_graph_is_lexer_kw(w)
}

/// Skips a Grace string literal beginning at `"`:
/// - `allow_triple`: handles triple-quoted block strings `"""..."""` (no `\` escapes, matching `lexer.grace`).
/// - `allow_interp`: handles `${...}` interpolation with balanced braces, `$$` and `\$` escapes,
///   nested comments, char literals, raw strings, and nested strings inside `${...}` (e.g. `"${"{"}"`).
/// - `allow_interp == false`: handles non-interpolated `b"..."`, `c"..."`, `re"..."` strings.
fn pkg_graph_skip_string(src: str, pos: i64, n: i64, allow_interp: bool, allow_triple: bool) -> i64 {
    var p = pos + 1
    if allow_triple && p + 1 < n && str.byte_at(src, p) == 34 && str.byte_at(src, p + 1) == 34 {
        p += 2
        while p + 2 < n {
            if str.byte_at(src, p) == 34 && str.byte_at(src, p + 1) == 34 && str.byte_at(src, p + 2) == 34 {
                return p + 3
            }
            p += 1
        }
        return n
    }
    var brace_depth: i64 = 0
    while p < n {
        let c = str.byte_at(src, p)
        if brace_depth == 0 {
            if c == 34 { return p + 1 }
            if c == 92 {
                p += if p + 1 < n { 2 } else { 1 }
                continue
            }
            if allow_interp && c == 36 && p + 1 < n {
                let nxt = str.byte_at(src, p + 1)
                if nxt == 36 {
                    p += 2
                    continue
                }
                if nxt == 123 {
                    brace_depth = 1
                    p += 2
                    continue
                }
            }
            p += 1
            continue
        }
        // Inside `${ ... }` interpolation expression: lex Grace tokens properly.
        if c == 47 && p + 1 < n && str.byte_at(src, p + 1) == 47 {
            p += 2
            while p < n && str.byte_at(src, p) != 10 { p += 1 }
            continue
        }
        if c == 47 && p + 1 < n && str.byte_at(src, p + 1) == 42 {
            p = pkg_graph_skip_block_comment(src, p + 2, n)
            continue
        }
        if c == 34 {
            p = pkg_graph_skip_string(src, p, n, true, true)
            continue
        }
        if c == 39 {
            p = pkg_graph_skip_char(src, p, n)
            continue
        }
        if pkg_graph_ident_start(c) {
            let raw_end = pkg_graph_try_skip_raw_string(src, p, n)
            if raw_end >= 0 { p = raw_end; continue }
            if c == 98 && p + 1 < n && str.byte_at(src, p + 1) == 39 {
                p = pkg_graph_skip_char(src, p + 1, n)
                continue
            }
            let st = p
            p += 1
            while p < n && pkg_graph_ident_cont(str.byte_at(src, p)) { p += 1 }
            if p < n && str.byte_at(src, p) == 34 {
                let w = str.slice(src, st, p)
                if pkg_graph_binds_string_prefix(w) {
                    let interp = !(str.eq(w, "b") || str.eq(w, "c") || str.eq(w, "re"))
                    p = pkg_graph_skip_string(src, p, n, interp, false)
                }
            }
            continue
        }
        if c == 123 { brace_depth += 1; p += 1; continue }
        if c == 125 { brace_depth -= 1; p += 1; continue }
        p += 1
    }
    n
}

fn pkg_graph_use_head(src: str, pos: i64, n: i64) -> str {
    if pos >= n || !pkg_graph_ident_start(str.byte_at(src, pos)) { return "" }
    var p = pos
    while p < n && pkg_graph_ident_cont(str.byte_at(src, p)) { p += 1 }
    str.slice(src, pos, p)
}

/// Collects the head alias of every top-level `use <path>` statement in one
/// source file using Grace's lexical rules (line comments, nested `/* */`
/// comments, interpolated `"..."` with `${...}` / `$$` / `\$`, non-interpolated
/// `b"..."`/`c"..."`/`re"..."`, raw `r#*"..."#*`, triple-quoted `"""..."""`,
/// char literals `'...'`, and full-identifier word boundaries so `reuse`/
/// `cause`/`pause` never create bogus edges).
fn pkg_graph_source_uses(src: str, mut out: StrVec) {
    let n = str.len(src)
    var p = 0
    var depth: i64 = 0
    while p < n {
        let c = str.byte_at(src, p)
        if c == 47 && p + 1 < n && str.byte_at(src, p + 1) == 47 {
            p += 2
            while p < n && str.byte_at(src, p) != 10 { p += 1 }
            continue
        }
        if c == 47 && p + 1 < n && str.byte_at(src, p + 1) == 42 {
            p = pkg_graph_skip_block_comment(src, p + 2, n)
            continue
        }
        if c == 34 {
            p = pkg_graph_skip_string(src, p, n, true, true)
            continue
        }
        if c == 39 {
            p = pkg_graph_skip_char(src, p, n)
            continue
        }
        if c == 123 { depth += 1; p += 1; continue }
        if c == 125 { if depth > 0 { depth -= 1 }; p += 1; continue }
        if pkg_graph_ident_start(c) {
            let raw_end = pkg_graph_try_skip_raw_string(src, p, n)
            if raw_end >= 0 { p = raw_end; continue }
            if c == 98 && p + 1 < n && str.byte_at(src, p + 1) == 39 {
                p = pkg_graph_skip_char(src, p + 1, n)
                continue
            }
            let st = p
            p += 1
            while p < n && pkg_graph_ident_cont(str.byte_at(src, p)) { p += 1 }
            let wlen = p - st
            if p < n && str.byte_at(src, p) == 34 {
                let w = str.slice(src, st, p)
                if pkg_graph_binds_string_prefix(w) {
                    let interp = !(str.eq(w, "b") || str.eq(w, "c") || str.eq(w, "re"))
                    p = pkg_graph_skip_string(src, p, n, interp, false)
                    continue
                }
            }
            if depth == 0 && wlen == 3 &&
               str.byte_at(src, st) == 117 && str.byte_at(src, st + 1) == 115 && str.byte_at(src, st + 2) == 101
            {
                let q = pkg_graph_skip_trivia(src, p, n)
                let head = pkg_graph_use_head(src, q, n)
                if str.len(head) > 0 {
                    out.push(head)
                    p = q + str.len(head)
                    continue
                }
            }
            continue
        }
        p += 1
    }
}

fn pkg_graph_skip_root_dir_name(name: str) -> bool {
    str.eq(name, "build") || str.eq(name, ".grace_deps") ||
    str.eq(name, "target") || str.eq(name, "node_modules")
}

/// Source discovery for one package: walks all `.grace` files under `dir`
/// recursively (e.g. `src/`, `cmd/main.grace`, `extra/mod.grace`).
/// `.git` is skipped everywhere. Inside `src/`, no other subdirectories are
/// skipped so loadable submodules named `build`/`target`/`node_modules`/
/// `.grace_deps` or containing nested `package.grace`/`workspace.grace`
/// files cannot hide `use` edges. Outside `src/`, build/cache directories
/// are skipped only as direct children of `dir` (depth 0), nested
/// sub-packages with `package.grace` are skipped, and `workspace.grace`
/// never causes a directory to be skipped.
fn pkg_graph_source_files(dir: str) -> StrVec with fs.Read {
    var out = StrVec.with_capacity(8)
    if !fs.is_dir(dir) { return out }
    var stack = StrVec.with_capacity(8)
    var depths = Vec[i64].with_capacity(8)
    var in_srcs = Vec[i64].with_capacity(8)
    stack.push(dir)
    depths.push(0)
    in_srcs.push(0)
    var si: i64 = 0
    while si < stack.len() {
        let cur = stack.get(si)
        let depth = depths[si]
        let in_src = in_srcs[si] != 0
        si += 1
        var entries = fs.list_dir(cur)
        entries.sort()
        var ei: i64 = 0
        while ei < entries.len() {
            let name = entries.get(ei)
            ei += 1
            if str.eq(name, ".") || str.eq(name, "..") { continue }
            let full = fs.path_join(cur, name)
            if fs.is_dir(full) {
                if str.eq(name, ".git") { continue }
                let child_in_src = in_src || (depth == 0 && str.eq(name, "src"))
                if !child_in_src {
                    if depth == 0 && pkg_graph_skip_root_dir_name(name) { continue }
                    if fs.is_file(fs.path_join(full, "package.grace")) { continue }
                }
                stack.push(full)
                depths.push(depth + 1)
                in_srcs.push(if child_in_src { 1 } else { 0 })
            } else if str.ends_with(name, ".grace") {
                if depth == 0 && (str.eq(name, "package.grace") || str.eq(name, "workspace.grace")) {
                    continue
                }
                out.push(full)
            }
        }
    }
    out
}

fn pkg_graph_norm_path(p: str) -> str {
    str.replace_all(p, "\\", "/")
}

/// Resolves one dependency hop relative to its parent package directory, using
/// the root `grace.lock` for git SHAs. Empty result means the installed directory
/// is unavailable; callers skip traversal into it to avoid false positives
/// (lock attestation diagnoses the missing lock entry separately).
fn pkg_graph_dep_dir(
    parent_dir: str, child_chain: str, kind: str, spec: str, gref: str, rows: PkgLockRows
) -> str with fs.Read {
    if str.eq(kind, "path") {
        return pkg_lock_dir(parent_dir, child_chain, "path", spec, "")
    }
    if str.eq(kind, "git") {
        let ridx = pkg_lock_find(rows, child_chain)
        if ridx >= 0 {
            let rev = rows.revs.get(ridx)
            if pkg_is_hex40(rev) { return pkg_git_cache_dir_ro(child_chain, spec, rev) }
        }
        // Manifest-pinned 40-character commit SHA can be resolved before the
        // per-hop lock row exists (e.g. during `grace pkg lock`).
        if pkg_is_hex40(gref) { return pkg_git_cache_dir_ro(child_chain, spec, gref) }
    }
    ""
}

fn pkg_graph_dep_index(
    aliases: StrVec, kinds: StrVec, alias: str
) -> i64 {
    var i: i64 = 0
    while i < aliases.len() {
        if str.eq(aliases.get(i), alias) { return i }
        i += 1
    }
    -1
}

fn pkg_graph_has_index(chains: StrVec, needle: str) -> i64 {
    var i: i64 = 0
    while i < chains.len() {
        if str.eq(chains.get(i), needle) { return i }
        i += 1
    }
    -1
}

/// Checker matches transitive grants by exact slash-chain (`g_chk_grant_vias`),
/// so an edge is covered only by an exact Grant.via chain, not a descendant.
fn pkg_graph_has_exact_via(vias: StrVec, chain: str) -> bool {
    var i: i64 = 0
    while i < vias.len() {
        if str.eq(vias.get(i), chain) { return true }
        i += 1
    }
    false
}

fn pkg_graph_msg(prefix: str, mid: str, suffix: str) -> str {
    str.concat(str.concat(prefix, mid), suffix)
}

/// Full cross-check between root `Grant { via: [...] }` declarations and the
/// real `use` import graph of root + dependency sources:
///  (a) every hop of every Grant.via must be declared AND actually imported;
///  (b) every actual cross-package transitive import edge must have a matching
///      exact-chain Grant.via.
/// Empty result means manifest grants and real import topology agree.
pub fn pkg_ast_grant_graph_gaps(ast: PkgAst, pkg_root: str) -> StrVec with fs.Read {
    pkg_ast_grant_graph_gaps_ex(ast, pkg_root, true)
}

/// `strict_unused == false` keeps check (b) fail-closed while deferring unused
/// Grant.via declarations (a) to `--strict-prod` / `pkg verify --grant-graph`.
pub fn pkg_ast_grant_graph_gaps_ex(
    ast: PkgAst, pkg_root: str, strict_unused: bool
) -> StrVec with fs.Read {
    let lpath = fs.path_join(pkg_root, "grace.lock")
    let rows = pkg_parse_lock_rows(if fs.is_file(lpath) { fs.read_text(lpath) } else { "" })
    pkg_ast_grant_graph_gaps_with_rows(ast, pkg_root, strict_unused, rows)
}

fn pkg_ast_grant_graph_gaps_with_rows(
    ast: PkgAst, pkg_root: str, strict_unused: bool, rows: PkgLockRows
) -> StrVec with fs.Read {
    var gaps = StrVec.with_capacity(8)
    var vias = StrVec.with_capacity(8)
    var gcaps = StrVec.with_capacity(8)
    var gffis = StrVec.with_capacity(8)
    var gflibs = StrVec.with_capacity(8)
    pkg_ast_read_grants(ast, mut vias, mut gcaps, mut gffis, mut gflibs)
    var ral = StrVec.with_capacity(8)
    var rkinds = StrVec.with_capacity(8)
    var rspecs = StrVec.with_capacity(8)
    var rrefs = StrVec.with_capacity(8)
    pkg_ast_read_deps(ast, mut ral, mut rkinds, mut rspecs, mut rrefs)

    // Zero cost / zero false positives for default projects with no external
    // dependencies and no grants.
    var has_external = false
    var ri: i64 = 0
    while ri < rkinds.len() {
        if str.eq(rkinds.get(ri), "path") || str.eq(rkinds.get(ri), "git") { has_external = true; break }
        ri += 1
    }
    if !has_external && vias.len() == 0 { return gaps }

    // Phase 1: BFS over *declared* dependencies (root is node 0, chain "") to
    // build the installed package tree. Tracks canonical directories along the
    // active ancestor chain to break cycles (`a <-> b`) cleanly without
    // generating infinite `a/b/a/b/...` chains, and fails closed if the node
    // cap is exceeded instead of silently truncating.
    let max_nodes: i64 = 64
    var node_chains = StrVec.with_capacity(16)
    var node_dirs = StrVec.with_capacity(16)
    var node_cdirs = StrVec.with_capacity(16)
    var node_parents = Vec[i64].with_capacity(16)
    var queue = Vec[i64].with_capacity(16)
    node_chains.push("")
    node_dirs.push(pkg_root)
    node_cdirs.push(pkg_graph_norm_path(fs.abs_path(pkg_root)))
    node_parents.push(-1)
    queue.push(0)
    var qhead: i64 = 0
    var visited = Dict.new()
    visited.set("", "1")
    var truncated = false

    while qhead < queue.len() && !truncated {
        let qi = queue[qhead]
        qhead += 1
        let chain = node_chains.get(qi)
        let dir = node_dirs.get(qi)
        let cur_ast = if qi == 0 { ast } else { pkg_ast_load_confined(dir) }
        if qi > 0 && !cur_ast.ok {
            gaps.push(pkg_graph_msg("dependency `", chain,
                str.concat("` has an invalid or unconfined package.grace: ", cur_ast.err)))
            continue
        }

        var dal = StrVec.with_capacity(8)
        var dkinds = StrVec.with_capacity(8)
        var dspecs = StrVec.with_capacity(8)
        var drefs = StrVec.with_capacity(8)
        pkg_ast_read_deps(cur_ast, mut dal, mut dkinds, mut dspecs, mut drefs)

        var di: i64 = 0
        while di < dal.len() {
            let dep_kind = dkinds.get(di)
            if str.eq(dep_kind, "path") || str.eq(dep_kind, "git") {
                let dep_alias = dal.get(di)
                let child_chain = if str.len(chain) == 0 {
                    dep_alias
                } else {
                    str.concat(chain, str.concat("/", dep_alias))
                }
                let child_dir = pkg_graph_dep_dir(dir, child_chain, dep_kind, dspecs.get(di), drefs.get(di), rows)
                if str.len(child_dir) > 0 && fs.is_dir(child_dir) && !visited.contains(child_chain) {
                    let child_cdir = pkg_graph_norm_path(fs.abs_path(child_dir))
                    var is_cycle = false
                    var anc = qi
                    while anc >= 0 {
                        if str.eq(node_cdirs.get(anc), child_cdir) {
                            is_cycle = true
                            break
                        }
                        anc = node_parents[anc]
                    }
                    if is_cycle {
                        di += 1
                        continue
                    }
                    let c_ast = pkg_ast_load_confined(child_dir)
                    if c_ast.ok {
                        if node_chains.len() >= max_nodes {
                            truncated = true
                            break
                        }
                        visited.set(child_chain, "1")
                        node_chains.push(child_chain)
                        node_dirs.push(child_dir)
                        node_cdirs.push(child_cdir)
                        node_parents.push(qi)
                        queue.push(node_chains.len() - 1)
                    } else {
                        visited.set(child_chain, "1")
                        gaps.push(pkg_graph_msg("dependency `", child_chain,
                            str.concat("` has an invalid or unconfined package.grace: ", c_ast.err)))
                    }
                }
            }
            di += 1
        }
    }
    if truncated {
        gaps.push("dependency import graph exceeds traversal cap (64 packages); cannot attest Grant.via completeness (fail-closed)")
    }

    // Phase 2: scan real top-level `use` statements of every installed package
    // to build the actual cross-package import edges.
    var edge_chains = StrVec.with_capacity(16)
    var edge_aliases = StrVec.with_capacity(16)
    var edge_srcs = StrVec.with_capacity(16)
    var edge_seen = Dict.new()
    var ni: i64 = 0
    while ni < node_chains.len() {
        let chain = node_chains.get(ni)
        let dir = node_dirs.get(ni)
        let cur_ast = if ni == 0 { ast } else { pkg_ast_load_confined(dir) }
        if ni > 0 && !cur_ast.ok {
            gaps.push(pkg_graph_msg("dependency `", chain,
                str.concat("` has an invalid or unconfined package.grace: ", cur_ast.err)))
            ni += 1
            continue
        }
        var dal = StrVec.with_capacity(8)
        var dkinds = StrVec.with_capacity(8)
        var dspecs = StrVec.with_capacity(8)
        var drefs = StrVec.with_capacity(8)
        pkg_ast_read_deps(cur_ast, mut dal, mut dkinds, mut dspecs, mut drefs)
        let src_files = pkg_graph_source_files(dir)
        var sf_i: i64 = 0
        while sf_i < src_files.len() {
            let sf = src_files.get(sf_i)
            var heads = StrVec.with_capacity(8)
            pkg_graph_source_uses(fs.read_text(sf), mut heads)
            var hi: i64 = 0
            while hi < heads.len() {
                let head = heads.get(hi)
                let di = pkg_graph_dep_index(dal, dkinds, head)
                // `std.*`, project-local submodules and unknown aliases are not
                // cross-package dependency edges.
                if di < 0 || str.eq(dkinds.get(di), "std") { hi += 1; continue }
                let dep_alias = dal.get(di)
                let child_chain = if str.len(chain) == 0 {
                    dep_alias
                } else {
                    str.concat(chain, str.concat("/", dep_alias))
                }
                if !edge_seen.contains(child_chain) {
                    edge_seen.set(child_chain, "1")
                    edge_chains.push(child_chain)
                    edge_aliases.push(dep_alias)
                    edge_srcs.push(sf)
                }
                hi += 1
            }
            sf_i += 1
        }
        ni += 1
    }

    // (a) Every Grant.via hop must be declared in its parent manifest and
    // correspond to a real `use` import edge.
    var emitted = Dict.new()
    var vi: i64 = 0
    while vi < vias.len() {
        let via = vias.get(vi)
        let segs = str.split(via, "/")
        var chain = ""
        var si: i64 = 0
        var alive = true
        while si < segs.len() && alive {
            let seg = segs.get(si)
            if str.len(seg) == 0 {
                let key = str.concat("empty:", via)
                if !emitted.contains(key) {
                    emitted.set(key, "1")
                    gaps.push(pkg_graph_msg("Grant.via `", via,
                        "` contains an empty path segment; remove leading, trailing, or consecutive `/`"))
                }
                alive = false
                break
            }
            let parent_chain = chain
            chain = if si == 0 { seg } else { str.concat(chain, str.concat("/", seg)) }
            var parent_dal = ral
            var parent_dkinds = rkinds
            var parent_desc = "package.grace deps"
            if si > 0 {
                // Never fall back to root `ral` when a parent hop is missing or unreadable.
                parent_dal = StrVec.with_capacity(8)
                parent_dkinds = StrVec.with_capacity(8)
                parent_desc = str.concat("parent hop `", str.concat(parent_chain, "` package.grace deps"))
                let pidx = pkg_graph_has_index(node_chains, parent_chain)
                if pidx < 0 {
                    let key = str.concat("missing_parent:", chain)
                    if !emitted.contains(key) {
                        emitted.set(key, "1")
                        gaps.push(pkg_graph_msg("Grant.via `", via,
                            str.concat("` hop `", str.concat(chain,
                                str.concat("` cannot be verified because parent hop `",
                                    str.concat(parent_chain, "` is not installed or readable; install/lock dependencies or fix Grant.via"))))))
                    }
                    alive = false
                    break
                }
                let past = pkg_ast_load_confined(node_dirs.get(pidx))
                if !past.ok {
                    let key = str.concat("bad_parent:", chain)
                    if !emitted.contains(key) {
                        emitted.set(key, "1")
                        gaps.push(pkg_graph_msg("Grant.via `", via,
                            str.concat("` hop `", str.concat(chain,
                                str.concat("` cannot be verified because parent hop `",
                                    str.concat(parent_chain, "` has a malformed package.grace"))))))
                    }
                    alive = false
                    break
                }
                var ps = StrVec.with_capacity(8)
                var pr = StrVec.with_capacity(8)
                pkg_ast_read_deps(past, mut parent_dal, mut parent_dkinds, mut ps, mut pr)
            }
            let di = pkg_graph_dep_index(parent_dal, parent_dkinds, seg)
            if di < 0 {
                let key = str.concat("undeclared:", chain)
                if !emitted.contains(key) {
                    emitted.set(key, "1")
                    gaps.push(pkg_graph_msg("Grant.via `", via,
                        str.concat("` hop `", str.concat(chain,
                            str.concat("` is not declared in ", str.concat(parent_desc,
                                "; declare it or fix Grant.via"))))))
                }
                alive = false
                break
            }
            if strict_unused && !edge_seen.contains(chain) {
                let key = str.concat("unused:", chain)
                if !emitted.contains(key) {
                    emitted.set(key, "1")
                    var parent_src = pkg_root
                    if si > 0 {
                        let pidx = pkg_graph_has_index(node_chains, parent_chain)
                        if pidx >= 0 { parent_src = node_dirs.get(pidx) }
                    }
                    var sb = StringBuilder.with_capacity(256)
                    sb.push_str("Grant.via `")
                    sb.push_str(via)
                    sb.push_str("` hop `")
                    sb.push_str(chain)
                    sb.push_str("` (dependency `")
                    sb.push_str(seg)
                    sb.push_str("`) is declared but never imported from `")
                    sb.push_str(pkg_graph_norm_path(parent_src))
                    sb.push_str("`; remove the unused Grant.via or add `use ")
                    sb.push_str(seg)
                    sb.push_str("` in its importer")
                    gaps.push(sb.finish())
                }
                alive = false
                break
            }
            si += 1
        }
        vi += 1
    }

    // (b) Every actual transitive import edge must be covered by an exact
    // root Grant.via chain (direct root deps are governed by Dep.caps/Dep.ffi).
    var ei: i64 = 0
    while ei < edge_chains.len() {
        let chain = edge_chains.get(ei)
        if str.find(chain, "/") < 0 { ei += 1; continue }
        if !pkg_graph_has_exact_via(vias, chain) && !emitted.contains(str.concat("uncovered:", chain)) {
            emitted.set(str.concat("uncovered:", chain), "1")
            var sb = StringBuilder.with_capacity(256)
            sb.push_str("actual import of transitive dependency `")
            sb.push_str(chain)
            sb.push_str("` (alias `")
            sb.push_str(edge_aliases.get(ei))
            sb.push_str("`) in `")
            sb.push_str(pkg_graph_norm_path(edge_srcs.get(ei)))
            sb.push_str("` has no matching Grant.via; add `Grant { via: [...], ... }` in package.grace")
            gaps.push(sb.finish())
        }
        ei += 1
    }
    gaps
}

fn pkg_write_lockfile(
    pkg_root: str,
    aliases: StrVec,
    kinds: StrVec,
    specs: StrVec,
    refs: StrVec,
    revs: StrVec,
    integrities: StrVec,
    extra_rows: StrVec
) -> bool with fs.Write {
    var sb = StringBuilder.with_capacity(512)
    sb.push_str("# Grace lockfile v2 — auto-generated by `grace install` / `grace add`\n")
    var i: i64 = 0
    while i < aliases.len() {
        let k = kinds.get(i)
        if !str.eq(k, "std") {
            let digest = if i < integrities.len() { integrities.get(i) } else { "" }
            sb.push_str(pkg_lock_format_row(aliases.get(i), k, specs.get(i), refs.get(i), revs.get(i), digest))
            sb.push_byte(10)
        }
        i += 1
    }
    var ei: i64 = 0
    while ei < extra_rows.len() {
        sb.push_str(extra_rows.get(ei))
        sb.push_byte(10)
        ei += 1
    }
    fs.write_text(fs.path_join(pkg_root, "grace.lock"), sb.finish())
}

/// Generates one content-pinned lockfile row per declared dependency hop along
/// every `Grant { via: [...] }` path, resolving each hop relative to its parent
/// package's installed directory. Supports shared-prefix / diamond grants, fails
/// closed on undeclared hops or empty path segments, and always honors manifest
/// rev/spec bumps instead of sticking on stale prior lock rows.
fn pkg_perhop_lock_rows(
    pkg_root: str,
    ast: PkgAst,
    rows: PkgLockRows,
    mut out: StrVec
) -> bool with fs.Read + fs.Write {
    var vias = StrVec.with_capacity(8)
    var caps = StrVec.with_capacity(8)
    var ftiers = StrVec.with_capacity(8)
    var flibs = StrVec.with_capacity(8)
    pkg_ast_read_grants(ast, mut vias, mut caps, mut ftiers, mut flibs)
    var emitted_dirs = Dict.new()
    var vi: i64 = 0
    while vi < vias.len() {
        let via = vias.get(vi)
        let segs = str.split(via, "/")
        var cur_ast = ast
        var cur_root = pkg_root
        var chain = ""
        var si: i64 = 0
        while si < segs.len() {
            let seg = segs.get(si)
            if str.len(seg) == 0 {
                io.eprintln(str.concat("error: Grant.via `", str.concat(via, "` contains an empty path segment")))
                return false
            }
            chain = if si == 0 { seg } else { str.concat(chain, str.concat("/", seg)) }
            if emitted_dirs.contains(chain) {
                let prev_dir = emitted_dirs.get(chain)
                cur_ast = pkg_ast_load_confined(prev_dir)
                if !cur_ast.ok {
                    io.eprintln(pkg_ast_format_error(prev_dir, cur_ast))
                    return false
                }
                cur_root = prev_dir
                si += 1
                continue
            }
            var hal = StrVec.with_capacity(8)
            var hkinds = StrVec.with_capacity(8)
            var hspecs = StrVec.with_capacity(8)
            var hrefs = StrVec.with_capacity(8)
            pkg_ast_read_deps(cur_ast, mut hal, mut hkinds, mut hspecs, mut hrefs)
            var dep_idx: i64 = -1
            var dsearch: i64 = 0
            while dsearch < hal.len() {
                if str.eq(hal.get(dsearch), seg) { dep_idx = dsearch; break }
                dsearch += 1
            }
            if dep_idx < 0 {
                io.eprintln(str.concat("error: Grant.via `", str.concat(via,
                    str.concat("` hop `", str.concat(chain, "` is not declared in its parent package.grace deps")))))
                return false
            }
            let kind = hkinds.get(dep_idx)
            let spec = hspecs.get(dep_idx)
            let ref = hrefs.get(dep_idx)
            if !str.eq(kind, "path") && !str.eq(kind, "git") {
                io.eprintln(str.concat("error: Grant.via `", str.concat(via,
                    str.concat("` hop `", str.concat(chain, "` cannot target std/non-external dependency")))))
                return false
            }
            let ridx = pkg_lock_find(rows, chain)
            var rev = ""
            var dir = ""
            if str.eq(kind, "path") {
                dir = pkg_lock_dir(cur_root, chain, kind, spec, "")
            } else {
                if pkg_is_hex40(ref) {
                    rev = ref
                } else if ridx >= 0 && str.eq(rows.kinds.get(ridx), "git") &&
                          str.eq(rows.specs.get(ridx), spec) &&
                          str.eq(rows.refs.get(ridx), ref) &&
                          pkg_is_hex40(rows.revs.get(ridx))
                {
                    rev = rows.revs.get(ridx)
                }
                dir = pkg_lock_dir(cur_root, chain, kind, spec, rev)
                if str.len(dir) == 0 || !fs.is_dir(dir) {
                    let sha = pkg_fetch_git(chain, spec, ref, rev)
                    if str.len(sha) == 0 || !pkg_is_hex40(sha) {
                        io.eprintln(str.concat("error: cannot resolve pinned 40-character commit SHA for git hop `",
                            str.concat(chain, "`; pin `rev:` in package.grace")))
                        return false
                    }
                    rev = sha
                    dir = pkg_git_cache_dir_ro(chain, spec, rev)
                }
            }
            if str.len(dir) == 0 || !fs.is_dir(dir) {
                io.eprintln(str.concat("error: locked hop `", str.concat(chain,
                    str.concat("` is not installed at `", str.concat(dir, "`")))))
                return false
            }
            cur_ast = pkg_ast_load_confined(dir)
            if !cur_ast.ok {
                io.eprintln(pkg_ast_format_error(dir, cur_ast))
                return false
            }
            if str.eq(kind, "path") {
                rev = pkg_confined_manifest_b3_rev(dir)
                if str.len(rev) == 0 {
                    io.eprintln(str.concat("error[manifest_parse]: ", str.concat(
                        fs.path_join(dir, "package.grace"),
                        ":1: dependency `package.grace` resolves outside the dependency directory")))
                    return false
                }
            }
            emitted_dirs.set(chain, dir)
            // Root-hop rows are already emitted by `cmd_pkg_lock` / `cmd_pkg_install`.
            if si > 0 {
                out.push(pkg_lock_format_row(chain, kind, spec, ref, rev, pkg_dir_digest(dir)))
            }
            cur_root = dir
            si += 1
        }
        vi += 1
    }
    true
}

fn pkg_upsert_manifest_dep(pkg_root: str, alias: str, dep_line: str) -> bool with fs.Read + fs.Write {
    let mpath = fs.path_join(pkg_root, "package.grace")
    let raw = fs.read_text(mpath)
    let lines = raw.lines()
    let key_prefix = str.concat("\"", str.concat(alias, "\":"))
    var out = StringBuilder.with_capacity(str.len(raw) + 128)
    var in_deps = false
    var had_deps = false
    var replaced = false

    var i: i64 = 0
    while i < lines.len() {
        let ln = lines.get(i)
        let tr = ln.trim()
        if !in_deps && str.starts_with(tr, "deps:") && str.find(tr, "{") >= 0 {
            in_deps = true
            had_deps = true
            // Handle single-line `deps: {}`
            if str.find(tr, "}") > str.find(tr, "{") {
                out.push_str("    deps: {\n")
                out.push_str("        ")
                out.push_str(dep_line)
                out.push_str("\n    }\n")
                in_deps = false
                replaced = true
                i += 1
                continue
            }
            out.push_str(ln)
            out.push_byte(10)
            i += 1
            continue
        }
        if in_deps {
            if str.starts_with(tr, key_prefix) {
                out.push_str("        ")
                out.push_str(dep_line)
                out.push_byte(10)
                replaced = true
                i += 1
                continue
            }
            if str.starts_with(tr, "}") {
                if !replaced {
                    out.push_str("        ")
                    out.push_str(dep_line)
                    out.push_byte(10)
                    replaced = true
                }
                in_deps = false
            }
        }
        out.push_str(ln)
        out.push_byte(10)
        i += 1
    }

    if !had_deps {
        // Insert a `deps: { ... }` block before the final `}`
        let text = out.finish()
        let last_brace = str.rfind(text, "}")
        if last_brace >= 0 {
            var sb = StringBuilder.with_capacity(str.len(text) + 128)
            sb.push_str(str.slice(text, 0, last_brace))
            sb.push_str("    deps: {\n        ")
            sb.push_str(dep_line)
            sb.push_str("\n    }\n}\n")
            return fs.write_text(mpath, sb.finish())
        }
        return false
    }
    fs.write_text(mpath, out.finish())
}

fn pkg_remove_manifest_dep(pkg_root: str, alias: str) -> bool with fs.Read + fs.Write {
    let mpath = fs.path_join(pkg_root, "package.grace")
    let raw = fs.read_text(mpath)
    let lines = raw.lines()
    let key_prefix = str.concat("\"", str.concat(alias, "\":"))
    var out = StringBuilder.with_capacity(str.len(raw))
    var in_deps = false
    var removed = false

    for ln in lines {
        let tr = ln.trim()
        if !in_deps && str.starts_with(tr, "deps:") && str.find(tr, "{") >= 0 {
            in_deps = true
        } else if in_deps && str.starts_with(tr, "}") {
            in_deps = false
        } else if in_deps && str.starts_with(tr, key_prefix) {
            removed = true
            continue
        }
        out.push_str(ln)
        out.push_byte(10)
    }
    if removed {
        let _ = fs.write_text(mpath, out.finish())
    }
    removed
}

// ---------------------------------------------------------------------------
// Public CLI Handlers: `grace new`, `grace add`, `grace install`, `grace remove`, `grace pkg`
// ---------------------------------------------------------------------------
pub fn cmd_pkg_new(argc: i64) -> i64 with fs.Write {
    var name: str = ""
    var is_lib = false
    var is_ws = false
    var i: i64 = 2
    while i < argc {
        let a = sys.arg(i)
        if str.eq(a, "--lib") { is_lib = true }
        else if str.eq(a, "--workspace") { is_ws = true }
        else if !str.starts_with(a, "-") && str.len(name) == 0 { name = a }
        i += 1
    }
    if str.len(name) == 0 {
        io.eprintln("usage: grace new [--lib|--workspace] <name>")
        return 1
    }
    if is_ws {
        let app_src = fs.path_join(name, "crates/app/src")
        let lib_src = fs.path_join(name, "crates/core/src")
        if !fs.mkdir_all(app_src) || !fs.mkdir_all(lib_src) {
            io.eprintln(str.concat("error: cannot create workspace ", name))
            return 1
        }
        let ws_name = pkg_sanitize_alias(name)
        var ws_m = StringBuilder.with_capacity(256)
        ws_m.push_str("Workspace {\n")
        ws_m.push_str("    name: \""); ws_m.push_str(ws_name); ws_m.push_str("\"\n")
        ws_m.push_str("    members: [\"crates/core\", \"crates/app\"]\n")
        ws_m.push_str("    shared_lock: true\n")
        ws_m.push_str("}\n")
        let _ = fs.write_text(fs.path_join(name, "workspace.grace"), ws_m.finish())
        let _ = fs.write_text(fs.path_join(name, "crates/core/package.grace"),
            "Package {\n    name: \"core\"\n    version: \"0.1.0\"\n    entry: \"src/lib.grace\"\n    caps: []\n    ffi: .Deny\n    deps: {\n        \"std\": Dep { source: .Std, caps: [] }\n    }\n}\n")
        let _ = fs.write_text(fs.path_join(lib_src, "lib.grace"),
            "pub fn greet(who: str) -> str {\n    \"hello, \" + who\n}\n")
        let _ = fs.write_text(fs.path_join(name, "crates/app/package.grace"),
            "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    deps: {\n        \"std\": Dep { source: .Std, caps: [] },\n        \"core\": Dep { path: \"../core\", caps: [], ffi: .Deny }\n    }\n}\n")
        let _ = fs.write_text(fs.path_join(app_src, "main.grace"),
            "use core.lib.{greet}\n\nfn main() -> i64 {\n    println(greet(\"workspace\"))\n    0\n}\n")
        println(str.concat("created Grace workspace `", str.concat(name, "` (workspace.grace + crates/core + crates/app)")))
        return 0
    }
    let src_dir = fs.path_join(name, "src")
    if !fs.mkdir_all(src_dir) {
        io.eprintln(str.concat("error: cannot create directory ", src_dir))
        return 1
    }
    let pkg_name = pkg_sanitize_alias(name)
    let entry_file = if is_lib { "src/lib.grace" } else { "src/main.grace" }

    var manifest = StringBuilder.with_capacity(256)
    manifest.push_str("Package {\n")
    manifest.push_str("    name: \"")
    manifest.push_str(pkg_name)
    manifest.push_str("\"\n")
    manifest.push_str("    version: \"0.1.0\"\n")
    manifest.push_str("    entry: \"")
    manifest.push_str(entry_file)
    manifest.push_str("\"\n")
    manifest.push_str("    deps: {\n")
    manifest.push_str("        \"std\": Dep { source: .Std, caps: [] }\n")
    manifest.push_str("    }\n")
    manifest.push_str("}\n")
    let _ = fs.write_text(fs.path_join(name, "package.grace"), manifest.finish())

    if is_lib {
        let lib_src = str.concat("//! `", str.concat(pkg_name, "` library package.\n\n/// Returns `a + b`.\npub fn add(a: i64, b: i64) -> i64 {\n    a + b\n}\n\ntest \"add works\" {\n    assert add(20, 22) == 42\n}\n"))
        let _ = fs.write_text(fs.path_join(src_dir, "lib.grace"), lib_src)
        println(str.concat("created Grace library package `", str.concat(name, "` (package.grace + src/lib.grace)")))
    } else {
        let main_src = "use std.str\n\nfn main() -> i64 {\n    println(\"Hello from Grace!\")\n    0\n}\n"
        let _ = fs.write_text(fs.path_join(src_dir, "main.grace"), main_src)
        println(str.concat("created Grace project `", str.concat(name, "` (package.grace + src/main.grace)")))
    }
    0
}

pub fn cmd_pkg_install(cwd: str) -> i64 with fs.Read + fs.Write {
    let pkg_root = pkg_find_root(cwd)
    if str.len(pkg_root) == 0 {
        io.eprintln("error: no `package.grace` found in current or parent directories")
        return 1
    }
    let ast = pkg_ast_load(pkg_root)
    if !ast.ok {
        io.eprintln(pkg_ast_format_error(pkg_root, ast))
        return 1
    }
    var aliases = StrVec.with_capacity(8)
    var kinds = StrVec.with_capacity(8)
    var specs = StrVec.with_capacity(8)
    var refs = StrVec.with_capacity(8)
    pkg_ast_read_deps(ast, mut aliases, mut kinds, mut specs, mut refs)

    let existing_lock = fs.path_join(pkg_root, "grace.lock")
    var extra_lock_rows = StrVec.with_capacity(8)
    if fs.is_file(existing_lock) && str.contains(fs.read_text(existing_lock), "sha256:") {
        if pkg_verify_lockfile(pkg_root) != 0 { return 1 }
        let old_raw = fs.read_text(existing_lock)
        let old_rows = pkg_parse_lock_rows(old_raw)
        // Build set of active root external deps whose kind & spec still match the old lockfile
        // so removing or repointing a root dep prunes its orphaned `/` per-hop rows.
        var active_roots = Dict.new()
        var ai: i64 = 0
        while ai < aliases.len() {
            let ral = aliases.get(ai)
            let rk = kinds.get(ai)
            if str.eq(rk, "path") || str.eq(rk, "git") {
                let oidx = pkg_lock_find(old_rows, ral)
                if oidx >= 0 && str.eq(old_rows.kinds.get(oidx), rk) &&
                   str.eq(old_rows.specs.get(oidx), specs.get(ai))
                {
                    active_roots.set(ral, "1")
                }
            }
            ai += 1
        }
        // Keep verified per-hop `Grant.via` attestations only for active root deps.
        for ln in old_raw.lines() {
            let tr = ln.trim()
            if str.len(tr) == 0 || str.starts_with(tr, "#") { continue }
            let parts = str.split(tr, "\t")
            if parts.len() >= 6 && str.contains(parts.get(0), "/") {
                let al = str.trim(parts.get(0))
                let fslash = str.find(al, "/")
                if fslash > 0 && active_roots.contains(str.slice(al, 0, fslash)) {
                    extra_lock_rows.push(tr)
                }
            }
        }
    }

    let locked = pkg_lock_read(pkg_root)
    var revs = StrVec.with_capacity(aliases.len())
    var integrities = StrVec.with_capacity(aliases.len())
    var count: i64 = 0
    var i: i64 = 0
    while i < aliases.len() {
        let al = aliases.get(i)
        let k = kinds.get(i)
        let sp = specs.get(i)
        let rf = refs.get(i)
        if str.eq(k, "std") {
            revs.push("")
            integrities.push("")
        } else if str.eq(k, "path") {
            let pdir = pkg_dep_dir_ro(pkg_root, al, k, sp, rf, locked)
            if !fs.is_dir(pdir) {
                io.eprintln(str.concat("error: path dependency `", str.concat(al, str.concat("` not found at `", str.concat(pdir, "`")))))
                return 1
            }
            let dep_ast = pkg_ast_load_confined(pdir)
            if !dep_ast.ok {
                io.eprintln(pkg_ast_format_error(pdir, dep_ast))
                return 1
            }
            revs.push("")
            integrities.push(pkg_dir_digest(pdir))
            count += 1
            println(str.concat("  path  ", str.concat(al, str.concat(" -> ", sp))))
        } else if str.eq(k, "git") {
            let pinned = locked.get(al)
            let sha = pkg_fetch_git(al, sp, rf, pinned)
            if str.len(sha) == 0 { return 1 }
            let gdir = pkg_git_cache_dir_ro(al, sp, sha)
            let dep_ast = pkg_ast_load_confined(gdir)
            if !dep_ast.ok {
                io.eprintln(pkg_ast_format_error(gdir, dep_ast))
                return 1
            }
            revs.push(sha)
            integrities.push(pkg_dir_digest(gdir))
            count += 1
            println(str.concat("  git   ", str.concat(al, str.concat(" @ ", str.slice(sha, 0, 10)))))
        } else {
            revs.push("")
            integrities.push("")
        }
        i += 1
    }
    if count > 0 {
        let _ = pkg_write_lockfile(pkg_root, aliases, kinds, specs, refs, revs, integrities, extra_lock_rows)
    } else {
        if fs.is_file(existing_lock) { let _ = fs.remove(existing_lock) }
    }
    println(str.concat("installed ", str.concat(str.from_i64(count), " package dependency(ies)")))
    0
}

pub fn cmd_pkg_add(argc: i64, start_idx: i64) -> i64 with fs.Read + fs.Write {
    var spec: str = ""
    var alias: str = ""
    var ref_kind: str = ""
    var ref_val: str = ""

    var i: i64 = start_idx
    while i < argc {
        let a = sys.arg(i)
        if str.eq(a, "--as") {
            if i + 1 < argc { i += 1; alias = sys.arg(i) }
        } else if str.eq(a, "--tag") {
            if i + 1 < argc { i += 1; ref_kind = "tag"; ref_val = sys.arg(i) }
        } else if str.eq(a, "--branch") {
            if i + 1 < argc { i += 1; ref_kind = "branch"; ref_val = sys.arg(i) }
        } else if str.eq(a, "--rev") {
            if i + 1 < argc { i += 1; ref_kind = "rev"; ref_val = sys.arg(i) }
        } else if str.eq(a, "--path") {
            if i + 1 < argc { i += 1; spec = sys.arg(i) }
        } else if !str.starts_with(a, "-") && str.len(spec) == 0 {
            spec = a
        }
        i += 1
    }
    if str.len(spec) == 0 {
        io.eprintln("usage: grace add <path|github:owner/repo|git-url> [--as alias] [--tag v1.0 | --branch main | --rev sha]")
        return 1
    }

    let pkg_root = pkg_find_root(sys.cwd())
    if str.len(pkg_root) == 0 {
        io.eprintln("error: no `package.grace` found (run `grace new <name>` first)")
        return 1
    }
    if !pkg_validate_manifest(pkg_root) { return 1 }
    if str.len(alias) == 0 {
        alias = pkg_sanitize_alias(spec)
    }

    var dep_line: str = ""
    let is_github = str.starts_with(spec, "github:")
    let is_git_url = str.starts_with(spec, "https://") || str.starts_with(spec, "http://") ||
        str.starts_with(spec, "git://") || str.starts_with(spec, "ssh://") ||
        str.starts_with(spec, "git@") || str.starts_with(spec, "file://") || str.ends_with(spec, ".git")
    if str.len(ref_kind) > 0 && !pkg_git_ref_ok(ref_val) {
        io.eprintln("error: dependency ref must be a non-empty ref that does not start with `-`")
        return 1
    }

    if is_github {
        let repo = str.slice(spec, 7, str.len(spec))
        if !pkg_github_slug_ok(repo) {
            io.eprintln("error: `github:` dependency must be an `owner/repo` slug")
            return 1
        }
        var sb = StringBuilder.with_capacity(96)
        sb.push_str("\""); sb.push_str(alias); sb.push_str("\": Dep { github: \""); sb.push_str(repo); sb.push_str("\"")
        if str.len(ref_kind) > 0 {
            sb.push_str(", "); sb.push_str(ref_kind); sb.push_str(": \""); sb.push_str(ref_val); sb.push_str("\"")
        }
        sb.push_str(" }")
        dep_line = sb.finish()
    } else if is_git_url {
        if !pkg_git_url_ok(spec) {
            io.eprintln("error: git dependency URL is not an allowed http, https, git, ssh, or file URL, or git@host:path")
            return 1
        }
        var sb = StringBuilder.with_capacity(96)
        sb.push_str("\""); sb.push_str(alias); sb.push_str("\": Dep { git: \""); sb.push_str(spec); sb.push_str("\"")
        if str.len(ref_kind) > 0 {
            sb.push_str(", "); sb.push_str(ref_kind); sb.push_str(": \""); sb.push_str(ref_val); sb.push_str("\"")
        }
        sb.push_str(" }")
        dep_line = sb.finish()
    } else {
        let abs_p = if str.starts_with(spec, "/") { spec } else { fs.abs_path(fs.path_join(pkg_root, spec)) }
        if !fs.is_dir(abs_p) {
            io.eprintln(str.concat("error: local package path not found: `", str.concat(abs_p, "`")))
            return 1
        }
        dep_line = str.concat("\"", str.concat(alias, str.concat("\": Dep { path: \"", str.concat(spec, "\" }"))))
    }

    if !pkg_upsert_manifest_dep(pkg_root, alias, dep_line) {
        io.eprintln("error: failed to update `package.grace`")
        return 1
    }
    println(str.concat("added dependency `", str.concat(alias, "` to package.grace")))
    cmd_pkg_install(pkg_root)
}

pub fn cmd_pkg_remove(alias: str) -> i64 with fs.Read + fs.Write {
    let pkg_root = pkg_find_root(sys.cwd())
    if str.len(pkg_root) == 0 {
        io.eprintln("error: no `package.grace` found")
        return 1
    }
    if !pkg_validate_manifest(pkg_root) { return 1 }
    if !pkg_remove_manifest_dep(pkg_root, alias) {
        io.eprintln(str.concat("error: dependency `", str.concat(alias, "` not found in package.grace")))
        return 1
    }
    println(str.concat("removed dependency `", str.concat(alias, "` from package.grace")))
    cmd_pkg_install(pkg_root)
}

pub fn cmd_pkg_list() -> i64 with fs.Read {
    let pkg_root = pkg_find_root(sys.cwd())
    if str.len(pkg_root) == 0 {
        io.eprintln("error: no `package.grace` found")
        return 1
    }
    let ast = pkg_ast_load(pkg_root)
    if !ast.ok {
        io.eprintln(pkg_ast_format_error(pkg_root, ast))
        return 1
    }
    var aliases = StrVec.with_capacity(8)
    var kinds = StrVec.with_capacity(8)
    var specs = StrVec.with_capacity(8)
    var refs = StrVec.with_capacity(8)
    pkg_ast_read_deps(ast, mut aliases, mut kinds, mut specs, mut refs)
    let locked = pkg_lock_read(pkg_root)

    var i: i64 = 0
    while i < aliases.len() {
        let al = aliases.get(i)
        let k = kinds.get(i)
        let sp = specs.get(i)
        let rf = refs.get(i)
        if str.eq(k, "std") {
            println(str.concat(al, "  [std]  embedded"))
        } else if str.eq(k, "path") {
            println(str.concat(al, str.concat("  [path]  ", sp)))
        } else if str.eq(k, "git") {
            let rev = locked.get(al)
            var line = str.concat(al, str.concat("  [git]  ", sp))
            if str.len(rf) > 0 { line = str.concat(line, str.concat(" (", str.concat(rf, ")"))) }
            if str.len(rev) > 0 { line = str.concat(line, str.concat(" @ ", str.slice(rev, 0, 10))) }
            println(line)
        }
        i += 1
    }
    0
}

pub fn cmd_pkg_lock(cwd: str) -> i64 with fs.Read + fs.Write {
    cmd_pkg_lock_ex(cwd, false)
}

pub fn cmd_pkg_lock_ex(cwd: str, strict_unused: bool) -> i64 with fs.Read + fs.Write {
    let pkg_root = pkg_find_root(cwd)
    if str.len(pkg_root) == 0 {
        io.eprintln("error: no `package.grace` found")
        return 1
    }
    let ast = pkg_ast_load(pkg_root)
    if !ast.ok {
        io.eprintln(pkg_ast_format_error(pkg_root, ast))
        return 1
    }
    var aliases = StrVec.with_capacity(8)
    var kinds = StrVec.with_capacity(8)
    var specs = StrVec.with_capacity(8)
    var refs = StrVec.with_capacity(8)
    pkg_ast_read_deps(ast, mut aliases, mut kinds, mut specs, mut refs)
    let lpath = fs.path_join(pkg_root, "grace.lock")
    let prior = if fs.is_file(lpath) {
        pkg_parse_lock_rows(fs.read_text(lpath))
    } else {
        pkg_parse_lock_rows("")
    }
    let locked = pkg_lock_read(pkg_root)
    var hop_rows = StrVec.with_capacity(16)
    if !pkg_perhop_lock_rows(pkg_root, ast, prior, mut hop_rows) { return 1 }
    var sb = StringBuilder.with_capacity(256)
    sb.push_str("# grace.lock v2 (BLAKE3 content-addressed lockfile)\n")
    var i: i64 = 0
    while i < aliases.len() {
        let al = aliases.get(i)
        let k = kinds.get(i)
        let sp = specs.get(i)
        let rf = refs.get(i)
        let pidx = pkg_lock_find(prior, al)
        var rev = ""
        var digest = ""
        if str.eq(k, "path") {
            let pdir = pkg_dep_dir_ro(pkg_root, al, k, sp, rf, locked)
            if !fs.is_dir(pdir) {
                io.eprintln(str.concat("error: path dependency `", str.concat(al, str.concat("` not found at `", str.concat(pdir, "`")))))
                return 1
            }
            let dep_ast = pkg_ast_load_confined(pdir)
            if !dep_ast.ok {
                io.eprintln(pkg_ast_format_error(pdir, dep_ast))
                return 1
            }
            rev = pkg_confined_manifest_b3_rev(pdir)
            if str.len(rev) == 0 {
                io.eprintln(str.concat("error[manifest_parse]: ", str.concat(
                    fs.path_join(pdir, "package.grace"),
                    ":1: dependency `package.grace` resolves outside the dependency directory")))
                return 1
            }
            digest = pkg_dir_digest(pdir)
        } else if str.eq(k, "git") {
            if pkg_is_hex40(rf) {
                rev = rf
            } else if pidx >= 0 && str.eq(prior.kinds.get(pidx), "git") &&
                      str.eq(prior.specs.get(pidx), sp) &&
                      str.eq(prior.refs.get(pidx), rf)
            {
                rev = prior.revs.get(pidx)
            }
            let gdir = if str.len(rev) > 0 { pkg_git_cache_dir_ro(al, sp, rev) } else { pkg_git_cache_dir_ro(al, sp, rf) }
            if fs.is_dir(gdir) {
                let dep_ast = pkg_ast_load_confined(gdir)
                if !dep_ast.ok {
                    io.eprintln(pkg_ast_format_error(gdir, dep_ast))
                    return 1
                }
                digest = pkg_dir_digest(gdir)
            }
        } else if str.eq(k, "std") {
            rev = "b3:embedded-std"
        }
        sb.push_str(pkg_lock_format_row(al, k, sp, rf, rev, digest))
        sb.push_byte(10)
        i += 1
    }
    var hi: i64 = 0
    while hi < hop_rows.len() {
        sb.push_str(hop_rows.get(hi))
        sb.push_byte(10)
        hi += 1
    }
    let lock_text = sb.finish()
    let resolved_rows = pkg_parse_lock_rows(lock_text)
    let ggaps = pkg_ast_grant_graph_gaps_with_rows(ast, pkg_root, strict_unused, resolved_rows)
    var gi: i64 = 0
    while gi < ggaps.len() {
        io.eprintln(str.concat("error[grant_graph_mismatch]: ", ggaps.get(gi)))
        gi += 1
    }
    if ggaps.len() > 0 {
        io.eprintln(str.concat("hint[grant_graph_mismatch]: Grant.via paths must match real `use` imports in `",
            str.concat(pkg_graph_norm_path(pkg_root),
                "` and its locked dependencies; remove unused grants or add missing Grant.via/imports, then re-run `grace pkg lock`")))
        return 1
    }
    let _ = fs.write_text(lpath, lock_text)
    println(str.concat("locked ", str.concat(str.from_i64(aliases.len()), str.concat(" dependencies -> ", lpath))))
    0
}

pub fn cmd_pkg_why(dep_alias: str) -> i64 with fs.Read {
    let cwd = sys.cwd()
    let pkg_root = pkg_find_root(cwd)
    if str.len(pkg_root) == 0 {
        io.eprintln("error: no `package.grace` found")
        return 1
    }
    let ast = pkg_ast_load(pkg_root)
    if !ast.ok {
        io.eprintln(pkg_ast_format_error(pkg_root, ast))
        return 1
    }
    var al = StrVec.new()
    var caps = StrVec.new()
    var ffis = StrVec.new()
    var flibs = StrVec.new()
    pkg_ast_read_dep_grants(ast, mut al, mut caps, mut ffis, mut flibs)
    var i: i64 = 0
    while i < al.len() {
        if str.eq(al.get(i), dep_alias) {
            let cap_s = caps.get(i)
            let ffi_s = ffis.get(i)
            let ffi_fmt = if str.eq(ffi_s, "TrustedNative") {
                str.concat("TrustedNative([", str.concat(flibs.get(i), "])"))
            } else { ffi_s }
            println(str.concat(dep_alias, str.concat(" <- direct dependency of ", pkg_root)))
            if str.eq(cap_s, "*") { println("  caps: (unconstrained)") }
            else { println(str.concat("  caps: [", str.concat(cap_s, "]"))) }
            println(str.concat("  ffi:  ", ffi_fmt))
            return 0
        }
        i += 1
    }
    io.eprintln(str.concat("dependency `", str.concat(dep_alias, "` is not in package.grace")))
    1
}

/// Parses `grace install` / `grace pkg install [dir]` arguments from `arg_start`.
pub fn cmd_pkg_install_cli(argc: i64, arg_start: i64) -> i64 with fs.Read + fs.Write {
    let takes_dir = arg_start > 2
    var dir: str = ""
    var i = arg_start
    while i < argc {
        let a = sys.arg(i)
        if str.eq(a, "--help") || str.eq(a, "-h") {
            println(if takes_dir { "usage: grace pkg install [dir]" } else { "usage: grace install" })
            println("")
            println("Install & lock all dependencies from `package.grace`.")
            return 0
        }
        if !takes_dir || str.len(dir) > 0 || str.starts_with(a, "-") {
            io.eprintln(str.concat("error: unexpected install argument `", str.concat(a, "`")))
            return 1
        }
        dir = a
        i += 1
    }
    cmd_pkg_install(if str.len(dir) > 0 { dir } else { sys.cwd() })
}

fn pkg_print_usage() {
    println("usage: grace pkg <command> [args...]")
    println("")
    println("    add <spec> [flags]       Add a path, `github:owner/repo`, or git dependency")
    println("    install [dir]            Install & lock all dependencies from `package.grace`")
    println("    update                   Refresh dependencies and rewrite `grace.lock`")
    println("    lock [--grant-graph]     Regenerate `grace.lock` with content hashes")
    println("    verify [--grant-graph] [dir]")
    println("                             Check dependency sources against `grace.lock`")
    println("    why <alias>              Explain why a dependency is present")
    println("    remove <alias>           Remove a dependency")
    println("    list                     List declared dependencies")
}

pub fn cmd_pkg(argc: i64) -> i64 with fs.Read + fs.Write {
    if argc < 3 {
        io.eprintln("usage: grace pkg <add|install|update|lock|verify|why|remove|list> ...")
        return 1
    }
    let sub = sys.arg(2)
    if str.eq(sub, "install") { return cmd_pkg_install_cli(argc, 3) }
    // Check before dispatch: `update` deletes `grace.lock` and ignores its arguments.
    var hi: i64 = 2
    while hi < argc {
        if str.eq(sys.arg(hi), "--help") || str.eq(sys.arg(hi), "-h") {
            pkg_print_usage()
            return 0
        }
        hi += 1
    }
    if str.eq(sub, "add") { return cmd_pkg_add(argc, 3) }
    if str.eq(sub, "verify") {
        var strict_unused = false
        var dir = ""
        var vi: i64 = 3
        while vi < argc {
            let a = sys.arg(vi)
            if str.eq(a, "--grant-graph") { strict_unused = true }
            else if str.len(dir) == 0 { dir = a }
            else {
                io.eprintln(str.concat("error: unexpected verify argument `", str.concat(a, "`")))
                return 1
            }
            vi += 1
        }
        if str.len(dir) == 0 { dir = sys.cwd() }
        let pkg_root = pkg_find_root(dir)
        if str.len(pkg_root) == 0 {
            io.eprintln("error: no `package.grace` found in current or parent directories")
            return 1
        }
        return pkg_verify_lockfile_ex(pkg_root, strict_unused)
    }
    if str.eq(sub, "lock") {
        var strict_unused = false
        var li: i64 = 3
        while li < argc {
            if str.eq(sys.arg(li), "--grant-graph") { strict_unused = true }
            else {
                io.eprintln(str.concat("error: unexpected lock argument `", str.concat(sys.arg(li), "`")))
                return 1
            }
            li += 1
        }
        return cmd_pkg_lock_ex(sys.cwd(), strict_unused)
    }
    if str.eq(sub, "update") {
        let root = pkg_find_root(sys.cwd())
        if str.len(root) > 0 {
            if !pkg_validate_manifest(root) { return 1 }
            let lp = fs.path_join(root, "grace.lock")
            if fs.is_file(lp) { let _ = fs.remove(lp) }
        }
        let rc = cmd_pkg_install(sys.cwd())
        if rc != 0 { return rc }
        return cmd_pkg_lock(sys.cwd())
    }
    if str.eq(sub, "why") {
        if argc < 4 { io.eprintln("usage: grace pkg why <dep>"); return 1 }
        return cmd_pkg_why(sys.arg(3))
    }
    if str.eq(sub, "remove") || str.eq(sub, "rm") {
        if argc < 4 { io.eprintln("usage: grace pkg remove <alias>"); return 1 }
        return cmd_pkg_remove(sys.arg(3))
    }
    if str.eq(sub, "list") || str.eq(sub, "ls") { return cmd_pkg_list() }
    io.eprintln(str.concat("error: unknown pkg subcommand `", str.concat(sub, "`")))
    1
}
