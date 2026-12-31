// compiler/ctfe.grace — Bounded compile-time evaluator for user-defined
// `@tag_literal` handlers. Operates on the Grace AST and is deliberately
// restricted to pure string/integer/bool expressions with explicit step and
// allocation budgets. No host I/O, no foreign calls, no mutable global state.

use std.str
use std.collections.{StrMap}
use compiler.ast.*
use compiler.parser.{parse_file_into_ast, register_ast_defs}

const CTFE_MACRO_MAX_OUTPUT: i64 = 65536
const CTFE_MACRO_MAX_EXPANSIONS: i64 = 64

// Result kinds: 0=void/error, 1=i64, 2=bool, 3=str.
static mut g_ct_res_k: i64 = 0
static mut g_ct_res_i: i64 = 0
static mut g_ct_res_s: str = ""

static mut g_ct_kinds: StrMap = 0
static mut g_ct_ints: StrMap = 0
static mut g_ct_str_idx: StrMap = 0
static mut g_ct_strs: StrVec = 0

static mut g_ct_steps: i64 = 0
static mut g_ct_max_steps: i64 = 10000
static mut g_ct_allocs: i64 = 0
static mut g_ct_max_allocs: i64 = 256
static mut g_ct_err: str = ""
static mut g_ct_returned: i64 = 0
static mut g_ct_inited: i64 = 0
static mut g_ct_ast_root: i64 = 0
static mut g_ct_frames: Vec[i64] = 0
static mut g_ct_frame_seq: i64 = 0
static mut g_ct_depth: i64 = 0
static mut g_ct_allow_top_macro: i64 = 0

fn ctfe_init() {
    if g_ct_inited != 0 { return }
    g_ct_kinds = StrMap.with_capacity(16)
    g_ct_ints = StrMap.with_capacity(16)
    g_ct_str_idx = StrMap.with_capacity(16)
    g_ct_strs = StrVec.with_capacity(16)
    g_ct_frames = Vec[i64].with_capacity(16)
    g_ct_inited = 1
}

fn ctfe_reset(max_steps: i64, max_allocs: i64) {
    ctfe_init()
    g_ct_kinds.clear()
    g_ct_ints.clear()
    g_ct_str_idx.clear()
    g_ct_strs.clear()
    g_ct_steps = 0
    g_ct_max_steps = if max_steps > 0 { max_steps } else { 10000 }
    g_ct_allocs = 0
    g_ct_max_allocs = if max_allocs > 0 { max_allocs } else { 256 }
    g_ct_err = ""
    g_ct_returned = 0
    g_ct_res_k = 0
    g_ct_res_i = 0
    g_ct_res_s = ""
    g_ct_frames.clear()
    g_ct_frames.push(0)
    g_ct_frame_seq = 1
    g_ct_depth = 0
}

fn ctfe_cur_key(name: str) -> str {
    let fid = g_ct_frames[g_ct_frames.len() - 1]
    str.concat(str.from_i64(fid), str.concat(":", name))
}

fn ctfe_lookup(name: str) -> bool {
    var fi = g_ct_frames.len()
    while fi > 0 {
        fi -= 1
        let key = str.concat(str.from_i64(g_ct_frames[fi]), str.concat(":", name))
        let kind = g_ct_kinds.get_or(key, 0)
        if kind != 0 {
            if kind == 3 {
                ctfe_set_result(3, 0, g_ct_strs.get(g_ct_str_idx.get_or(key, -1)))
            } else {
                ctfe_set_result(kind, g_ct_ints.get_or(key, 0), "")
            }
            return true
        }
    }
    false
}

fn ctfe_step() -> bool {
    g_ct_steps += 1
    if g_ct_steps > g_ct_max_steps {
        g_ct_err = "ctfe_budget_exceeded: max_steps reached"
        return false
    }
    true
}

fn ctfe_alloc() -> bool {
    g_ct_allocs += 1
    if g_ct_allocs > g_ct_max_allocs {
        g_ct_err = "ctfe_budget_exceeded: max_allocs reached"
        return false
    }
    true
}

fn ctfe_bind(name: str, kind: i64, ival: i64, sval: str) {
    let key = ctfe_cur_key(name)
    g_ct_kinds.insert(key, kind)
    if kind == 3 {
        let idx = g_ct_str_idx.get_or(key, -1)
        if idx >= 0 { g_ct_strs.set(idx, str.concat("", sval)) }
        else {
            g_ct_str_idx.insert(key, g_ct_strs.len())
            g_ct_strs.push(str.concat("", sval))
        }
    } else {
        g_ct_ints.insert(key, ival)
    }
}

fn ctfe_set_result(kind: i64, ival: i64, sval: str) {
    g_ct_res_k = kind
    g_ct_res_i = ival
    g_ct_res_s = str.concat("", sval)
}

fn ctfe_eval_expr(e: i64) -> bool {
    if e < 0 { g_ct_err = "ctfe: empty expression"; return false }
    if !ctfe_step() { return false }
    let k = g_n_kind[e]

    if k == NK_LIT_INT || k == NK_LIT_CHAR || k == NK_LIT_BYTE {
        ctfe_set_result(1, g_n_i0[e], "")
        return true
    }
    if k == NK_LIT_BOOL {
        ctfe_set_result(2, if g_n_i0[e] != 0 { 1 } else { 0 }, "")
        return true
    }
    if k == NK_LIT_STR {
        ctfe_set_result(3, 0, ast_str0(e))
        return true
    }
    if k == NK_LIT_TAGSTR {
        g_ct_err = "ctfe: nested tagged literals are not supported"
        return false
    }
    if k == NK_PATH {
        let name = ast_str0(e)
        if !ctfe_lookup(name) {
            g_ct_err = str.concat("ctfe: undefined compile-time variable `", str.concat(name, "`"))
            return false
        }
        return true
    }
    if k == NK_UNARY {
        if !ctfe_eval_expr(g_n_i1[e]) { return false }
        if g_n_i0[e] == UOP_NOT && g_ct_res_k == 2 {
            ctfe_set_result(2, if g_ct_res_i == 0 { 1 } else { 0 }, "")
            return true
        }
        if g_n_i0[e] == UOP_NEG && g_ct_res_k == 1 {
            ctfe_set_result(1, 0 - g_ct_res_i, "")
            return true
        }
        g_ct_err = "ctfe: unsupported unary operator"
        return false
    }
    if k == NK_BINARY {
        let op = g_n_i0[e]
        if !ctfe_eval_expr(g_n_i1[e]) { return false }
        let lk = g_ct_res_k
        let li = g_ct_res_i
        let ls = g_ct_res_s
        if op == BOP_AND && lk == 2 && li == 0 {
            ctfe_set_result(2, 0, "")
            return true
        }
        if op == BOP_OR && lk == 2 && li != 0 {
            ctfe_set_result(2, 1, "")
            return true
        }
        if !ctfe_eval_expr(g_n_i2[e]) { return false }
        let rk = g_ct_res_k
        let ri = g_ct_res_i
        let rs = g_ct_res_s
        if lk != rk { g_ct_err = "ctfe: operand type mismatch"; return false }
        if lk == 1 {
            if op == BOP_ADD { ctfe_set_result(1, li + ri, ""); return true }
            if op == BOP_SUB { ctfe_set_result(1, li - ri, ""); return true }
            if op == BOP_MUL { ctfe_set_result(1, li * ri, ""); return true }
            if op == BOP_DIV && ri != 0 { ctfe_set_result(1, li / ri, ""); return true }
            if op == BOP_MOD && ri != 0 { ctfe_set_result(1, li % ri, ""); return true }
            if op == BOP_EQ { ctfe_set_result(2, if li == ri { 1 } else { 0 }, ""); return true }
            if op == BOP_NE { ctfe_set_result(2, if li != ri { 1 } else { 0 }, ""); return true }
            if op == BOP_LT { ctfe_set_result(2, if li < ri { 1 } else { 0 }, ""); return true }
            if op == BOP_LE { ctfe_set_result(2, if li <= ri { 1 } else { 0 }, ""); return true }
            if op == BOP_GT { ctfe_set_result(2, if li > ri { 1 } else { 0 }, ""); return true }
            if op == BOP_GE { ctfe_set_result(2, if li >= ri { 1 } else { 0 }, ""); return true }
        } else if lk == 2 {
            if op == BOP_EQ { ctfe_set_result(2, if li == ri { 1 } else { 0 }, ""); return true }
            if op == BOP_NE { ctfe_set_result(2, if li != ri { 1 } else { 0 }, ""); return true }
            if op == BOP_AND { ctfe_set_result(2, if li != 0 && ri != 0 { 1 } else { 0 }, ""); return true }
            if op == BOP_OR { ctfe_set_result(2, if li != 0 || ri != 0 { 1 } else { 0 }, ""); return true }
        } else if lk == 3 {
            if op == BOP_EQ { ctfe_set_result(2, if str.eq(ls, rs) { 1 } else { 0 }, ""); return true }
            if op == BOP_NE { ctfe_set_result(2, if !str.eq(ls, rs) { 1 } else { 0 }, ""); return true }
            if op == BOP_ADD {
                if !ctfe_alloc() { return false }
                ctfe_set_result(3, 0, str.concat(ls, rs))
                return true
            }
        }
        g_ct_err = "ctfe: unsupported binary operator"
        return false
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        return ctfe_eval_call(e)
    }
    g_ct_err = str.concat("ctfe: unsupported expression kind ", str.from_i64(k))
    false
}

// Returns 0 when `fname` is not a user-defined `comptime fn`, 1 on success,
// -1 on evaluation failure (`g_ct_err` is set).
fn ctfe_call_user_fn(fname: str, args: StrVec, arg_kinds: Vec[i64], arg_ints: Vec[i64], nargs: i64, st: i64, en: i64) -> i64 {
    let fn_node = ctfe_find_fn(g_ct_ast_root, fname)
    if fn_node < 0 { return 0 }
    if (g_n_i0[fn_node] & FN_COMPTIME) == 0 { return 0 }
    if g_ct_depth >= 32 {
        g_ct_err = str.concat("ctfe: recursion depth limit in `", str.concat(fname, "`"))
        diag_error("ctfe_error", g_ct_err, st, en, "")
        return -1
    }
    var parms = StrVec.new()
    let n = ast_clen(fn_node)
    var i = 0
    while i < n {
        let c = ast_child(fn_node, i)
        if g_n_kind[c] == NK_PARAM { parms.push(ast_str0(c)) }
        i += 1
    }
    if parms.len() != nargs {
        g_ct_err = str.concat("ctfe: argument count mismatch in `", str.concat(fname, "`"))
        diag_error("ctfe_error", g_ct_err, st, en, "")
        return -1
    }
    let saved_returned = g_ct_returned
    g_ct_depth += 1
    g_ct_frame_seq += 1
    g_ct_frames.push(g_ct_frame_seq)
    g_ct_returned = 0
    i = 0
    while i < nargs {
        ctfe_bind(parms.get(i), arg_kinds[i], arg_ints[i], args.get(i))
        i += 1
    }
    let ok = ctfe_exec_block(g_n_i2[fn_node])
    if ok && g_ct_res_k == 0 {
        g_ct_err = str.concat("ctfe: comptime fn `", str.concat(fname, "` must return a value"))
        diag_error("ctfe_error", g_ct_err, st, en, "")
        ctfe_set_result(0, 0, "")
        g_ct_frames.set_len(g_ct_frames.len() - 1)
        g_ct_returned = saved_returned
        g_ct_depth -= 1
        return -1
    }
    g_ct_frames.set_len(g_ct_frames.len() - 1)
    g_ct_returned = saved_returned
    g_ct_depth -= 1
    if !ok {
        diag_error("ctfe_error", str.concat(fname, str.concat(": ", g_ct_err)), st, en, "")
        return -1
    }
    1
}

fn ctfe_eval_call(e: i64) -> bool {
    let k = g_n_kind[e]
    var fname: str = ""
    var recv: str = ""
    var recv_k: i64 = 0
    var recv_i: i64 = 0
    if k == NK_CALL {
        let callee = g_n_i0[e]
        if g_n_kind[callee] != NK_PATH {
            g_ct_err = "ctfe: only named pure builtins may be called"
            return false
        }
        fname = ast_str0(callee)
    } else {
        fname = ast_str0(e)
        let recv_node = g_n_i0[e]
        if g_n_kind[recv_node] == NK_PATH && str.eq(ast_str0(recv_node), "str") &&
           g_ct_kinds.get_or("str", 0) == 0 {
            fname = str.concat("str.", fname)
        } else {
            if !ctfe_eval_expr(recv_node) { return false }
            recv_k = g_ct_res_k
            recv_i = g_ct_res_i
            recv = g_ct_res_s
        }
    }
    let nargs = ast_clen(e)
    var args = StrVec.with_capacity(nargs)
    var arg_kinds = Vec[i64].with_capacity(nargs)
    var arg_ints = Vec[i64].with_capacity(nargs)
    var ai = 0
    while ai < nargs {
        let a = ast_child(e, ai)
        if g_n_kind[a] != NK_ARG {
            g_ct_err = "ctfe: expected argument node"
            return false
        }
        if !ctfe_eval_expr(g_n_i0[a]) { return false }
        args.push(g_ct_res_s)
        arg_kinds.push(g_ct_res_k)
        arg_ints.push(g_ct_res_i)
        ai += 1
    }
    if !ctfe_step() { return false }

    // User-defined pure `comptime fn` helpers (including @tag_literal handlers).
    if k == NK_CALL && !str.starts_with(fname, "str.") {
        let ur = ctfe_call_user_fn(fname, args, arg_kinds, arg_ints, nargs, g_n_start[e], g_n_end[e])
        if ur == 1 { return true }
        if ur < 0 { return false }
    }

    // `str.<method>(...)` / `<string>.<method>(...)`
    let is_str_fn = str.starts_with(fname, "str.") ||
        (str.eq(fname, "len") || str.eq(fname, "to_upper") || str.eq(fname, "to_lower") ||
         str.eq(fname, "trim") || str.eq(fname, "contains") || str.eq(fname, "starts_with") ||
         str.eq(fname, "ends_with") || str.eq(fname, "replace_all") || str.eq(fname, "slice") ||
         str.eq(fname, "find") || str.eq(fname, "find_from") || str.eq(fname, "byte_at") ||
         str.eq(fname, "eq")) && recv_k == 3
    if !is_str_fn {
        g_ct_err = str.concat("ctfe: unsupported compile-time function `", str.concat(fname, "`"))
        return false
    }
    var base = recv
    var off = 0
    var mname = fname
    if str.starts_with(fname, "str.") {
        if nargs < 1 || arg_kinds[0] != 3 {
            g_ct_err = str.concat("ctfe: `", str.concat(fname, "` requires a str argument"))
            return false
        }
        base = args[0]
        off = 1
        mname = str.slice(fname, 4, str.len(fname))
    }
    let na = nargs - off
    var sres = ""
    var ires: i64 = 0
    var rk: i64 = 3
    if str.eq(mname, "len") { rk = 1; ires = str.len(base) }
    else if str.eq(mname, "to_upper") { sres = str.to_upper(base) }
    else if str.eq(mname, "to_lower") { sres = str.to_lower(base) }
    else if str.eq(mname, "trim") { sres = str.trim(base) }
    else if str.eq(mname, "from_i64") && off == 1 && nargs >= 1 && arg_kinds[0] == 1 {
        sres = str.from_i64(arg_ints[0])
    } else if str.eq(mname, "concat") && na >= 2 && arg_kinds[off] == 3 && arg_kinds[off + 1] == 3 {
        sres = str.concat(args[off], args[off + 1])
    } else if str.eq(mname, "slice") && na >= 2 && arg_kinds[off] == 1 && arg_kinds[off + 1] == 1 {
        sres = str.slice(base, arg_ints[off], arg_ints[off + 1])
    } else if str.eq(mname, "eq") && na >= 1 && arg_kinds[off] == 3 {
        rk = 2; ires = if str.eq(base, args[off]) { 1 } else { 0 }
    } else if str.eq(mname, "contains") && na >= 1 && arg_kinds[off] == 3 {
        rk = 2; ires = if str.contains(base, args[off]) { 1 } else { 0 }
    } else if str.eq(mname, "starts_with") && na >= 1 && arg_kinds[off] == 3 {
        rk = 2; ires = if str.starts_with(base, args[off]) { 1 } else { 0 }
    } else if str.eq(mname, "ends_with") && na >= 1 && arg_kinds[off] == 3 {
        rk = 2; ires = if str.ends_with(base, args[off]) { 1 } else { 0 }
    } else if str.eq(mname, "replace_all") && na >= 2 && arg_kinds[off] == 3 && arg_kinds[off + 1] == 3 {
        sres = str.replace_all(base, args[off], args[off + 1])
    } else if str.eq(mname, "find") && na >= 1 && arg_kinds[off] == 3 {
        rk = 1; ires = str.find(base, args[off])
    } else if str.eq(mname, "find_from") && na >= 2 && arg_kinds[off] == 3 && arg_kinds[off + 1] == 1 {
        rk = 1; ires = str.find_from(base, args[off], arg_ints[off + 1])
    } else if str.eq(mname, "byte_at") && na >= 1 && arg_kinds[off] == 1 {
        rk = 1; ires = str.byte_at(base, arg_ints[off])
    } else {
        g_ct_err = str.concat("ctfe: unsupported string method `", str.concat(mname, "`"))
        return false
    }
    if rk == 3 && !ctfe_alloc() { return false }
    ctfe_set_result(rk, ires, sres)
    true
}

fn ctfe_exec_stmt(st: i64) -> bool {
    if st < 0 { return true }
    if !ctfe_step() { return false }
    let k = g_n_kind[st]
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        if !ctfe_eval_expr(g_n_i1[st]) { return false }
        ctfe_bind(ast_str0(st), g_ct_res_k, g_ct_res_i, g_ct_res_s)
        return true
    }
    if k == NK_STMT_EXPR {
        let inner = g_n_i0[st]
        let ik = g_n_kind[inner]
        if ik == NK_WHILE || ik == NK_IF || ik == NK_BLOCK || ik == NK_ASSIGN ||
           ik == NK_RETURN || ik == NK_STMT_LET || ik == NK_STMT_VAR {
            return ctfe_exec_stmt(inner)
        }
        return ctfe_eval_expr(inner)
    }
    if k == NK_STMT_ASSERT {
        if !ctfe_eval_expr(g_n_i0[st]) { return false }
        if g_ct_res_k != 2 || g_ct_res_i == 0 {
            g_ct_err = "ctfe: assert failed"
            return false
        }
        return true
    }
    if k == NK_ASSIGN {
        let name = ast_str0(g_n_i1[st])
        let kind = g_ct_kinds.get_or(ctfe_cur_key(name), 0)
        if kind == 0 {
            g_ct_err = str.concat("ctfe: undefined compile-time variable `", str.concat(name, "`"))
            return false
        }
        if !ctfe_eval_expr(g_n_i2[st]) { return false }
        var nk = g_ct_res_k
        var ni = g_ct_res_i
        var ns = g_ct_res_s
        let aop = g_n_i0[st]
        if aop != AOP_ASSIGN {
            if !ctfe_lookup(name) { return false }
            let old_i = g_ct_res_i
            let old_s = g_ct_res_s
            if kind == 1 && nk == 1 {
                if aop == AOP_ADD { ni = old_i + ni }
                else if aop == AOP_SUB { ni = old_i - ni }
                else if aop == AOP_MUL { ni = old_i * ni }
                else if aop == AOP_DIV && ni != 0 { ni = old_i / ni }
                else if aop == AOP_MOD && ni != 0 { ni = old_i % ni }
                else { g_ct_err = "ctfe: unsupported compound assignment"; return false }
            } else if kind == 3 && nk == 3 && aop == AOP_ADD {
                if !ctfe_alloc() { return false }
                ns = str.concat(old_s, ns)
            } else {
                g_ct_err = "ctfe: unsupported compound assignment"
                return false
            }
        }
        ctfe_bind(name, nk, ni, ns)
        return true
    }
    if k == NK_IF {
        if !ctfe_eval_expr(g_n_i0[st]) { return false }
        if g_ct_res_k != 2 { g_ct_err = "ctfe: if condition must be bool"; return false }
        if g_ct_res_i != 0 { return ctfe_exec_block(g_n_i1[st]) }
        if g_n_i2[st] >= 0 { return ctfe_exec_block(g_n_i2[st]) }
        return true
    }
    if k == NK_WHILE {
        while true {
            if !ctfe_eval_expr(g_n_i0[st]) { return false }
            if g_ct_res_k != 2 { g_ct_err = "ctfe: while condition must be bool"; return false }
            if g_ct_res_i == 0 { return true }
            if !ctfe_exec_block(g_n_i1[st]) { return false }
            if g_ct_returned != 0 { return true }
        }
    }
    if k == NK_RETURN {
        if g_n_i0[st] >= 0 {
            if !ctfe_eval_expr(g_n_i0[st]) { return false }
        } else {
            ctfe_set_result(0, 0, "")
        }
        g_ct_returned = 1
        return true
    }
    g_ct_err = str.concat("ctfe: unsupported statement kind ", str.from_i64(k))
    false
}

fn ctfe_exec_block(node: i64) -> bool {
    if node < 0 { return true }
    if g_n_kind[node] == NK_IF { return ctfe_exec_stmt(node) }
    let n = ast_clen(node)
    var i = 0
    while i < n {
        if !ctfe_exec_stmt(ast_child(node, i)) { return false }
        if g_ct_returned != 0 { return true }
        i += 1
    }
    let tail = g_n_i0[node]
    if tail >= 0 && !ctfe_exec_stmt(tail) { return false }
    true
}

// Resolve a handler function by name in the current (post-merge) AST.
// Parallel parsing renumbers nodes, so node ids are not stable across parsing
// and compile-time expansion.
fn ctfe_find_fn(node: i64, fname: str) -> i64 {
    if node < 0 { return -1 }
    if g_n_kind[node] == NK_FN && str.eq(ast_str0(node), fname) { return node }
    let n = ast_clen(node)
    var i = 0
    while i < n {
        let found = ctfe_find_fn(ast_child(node, i), fname)
        if found >= 0 { return found }
        i += 1
    }
    -1
}

// Evaluates a user-defined `@tag_literal` handler on `input`.
// Returns `""` and emits `ctfe_error` / `ctfe_budget_exceeded` on failure.
pub fn ctfe_eval_tag_literal(tag: str, input: str, st: i64, en: i64) -> str {
    let tidx = g_tag_literal_tag_idx.get_or(tag, -1)
    let fn_node = if tidx >= 0 { ctfe_find_fn(g_ct_ast_root, g_tag_literal_fn_names.get(tidx)) } else { -1 }
    if fn_node < 0 {
        diag_error("unknown_tag_literal", str.concat("no @tag_literal handler for tag ", tag), st, en, "")
        return str.concat("", input)
    }
    let max_steps = g_tag_literal_steps.get_or(tag, 10000)
    let max_allocs = g_tag_literal_allocs.get_or(tag, 256)
    ctfe_reset(max_steps, max_allocs)
    let params = ast_clen(fn_node)
    var pi = 0
    while pi < params {
        let p = ast_child(fn_node, pi)
        if g_n_kind[p] == NK_PARAM {
            ctfe_bind(ast_str0(p), 3, 0, input)
            break
        }
        pi += 1
    }
    let body = g_n_i2[fn_node]
    if !ctfe_exec_block(body) || g_ct_res_k != 3 {
        if str.len(g_ct_err) == 0 { g_ct_err = "ctfe: handler must return a str" }
        diag_error("ctfe_error", str.concat(tag, str.concat(": ", g_ct_err)), st, en, "compile-time handlers are limited to pure string/integer/bool expressions")
        return str.concat("", input)
    }
    g_ct_res_s
}

// Rewrites recognized `NK_LIT_TAGSTR` nodes in-place to their compile-time
// evaluated string bodies. `NK_FN` bodies and statement/expression operand
// fields are stored in `g_n_i*` rather than `ast_clen`, so both are visited.
fn ctfe_rewrite_node(node: i64) {
    if node < 0 { return }
    let allow_top = g_ct_allow_top_macro
    g_ct_allow_top_macro = 0
    let k = g_n_kind[node]
    if k == NK_LIT_TAGSTR && g_n_i0[node] == 0 {
        let tag = ast_str1(node)
        if g_ast_macro_tag_idx.contains(tag) {
            if allow_top == 0 {
                diag_error("ast_macro_top_level_only",
                    str.concat("`@ast_macro(\"", str.concat(tag, "\")` can only be invoked at module top level")),
                    g_n_start[node], g_n_end[node], "")
            }
        } else if str.len(tag) > 0 && !str.eq(tag, "re") && !str.eq(tag, "sql") &&
           g_tag_literal_tag_idx.contains(tag) {
            let out = ctfe_eval_tag_literal(tag, ast_str0(node), g_n_start[node], g_n_end[node])
            ast_set_lit0(node, out)
            g_n_kind[node] = NK_LIT_STR
            g_n_sym1[node] = 0
        }
    }
    // Node-id fields carrying expressions, blocks or statements.
    if k == NK_TEST {
        ctfe_rewrite_node(g_n_i0[node])
    } else if k == NK_CONST {
        ctfe_rewrite_node(g_n_i1[node])
    } else if k == NK_FN {
        ctfe_rewrite_node(g_n_i2[node])
    } else if k == NK_BLOCK {
        ctfe_rewrite_node(g_n_i0[node])
    } else if k == NK_IF || k == NK_STMT_CHECK {
        ctfe_rewrite_node(g_n_i0[node])
        ctfe_rewrite_node(g_n_i1[node])
        ctfe_rewrite_node(g_n_i2[node])
    } else if k == NK_WHILE || k == NK_FOR || k == NK_LOOP {
        ctfe_rewrite_node(g_n_i0[node])
        ctfe_rewrite_node(g_n_i1[node])
    } else if k == NK_STMT_LET || k == NK_STMT_VAR || k == NK_ASSIGN {
        ctfe_rewrite_node(g_n_i1[node])
        ctfe_rewrite_node(g_n_i2[node])
    } else if k == NK_STMT_EXPR || k == NK_RETURN ||
              k == NK_STMT_ASSERT || k == NK_STMT_DEFER || k == NK_THROW ||
              k == NK_BECOME || k == NK_ARG || k == NK_UNARY || k == NK_CAST ||
              k == NK_TRY || k == NK_BREAK {
        ctfe_rewrite_node(g_n_i0[node])
        ctfe_rewrite_node(g_n_i1[node])
    } else if k == NK_BINARY || k == NK_INDEX || k == NK_FIELD_ACCESS || k == NK_RANGE {
        ctfe_rewrite_node(g_n_i0[node])
        ctfe_rewrite_node(g_n_i1[node])
        ctfe_rewrite_node(g_n_i2[node])
    } else if k == NK_CALL || k == NK_METHOD_CALL || k == NK_MATCH ||
              k == NK_WITH || k == NK_MATCH_ARM {
        ctfe_rewrite_node(g_n_i0[node])
        ctfe_rewrite_node(g_n_i1[node])
        ctfe_rewrite_node(g_n_i2[node])
    }
    let n = ast_clen(node)
    var i = 0
    while i < n {
        ctfe_rewrite_node(ast_child(node, i))
        i += 1
    }
}

pub fn ctfe_expand_tag_literals(mod_node: i64) {
    if g_ast_has_tag_literal == 0 || mod_node < 0 { return }
    g_ct_ast_root = mod_node
    let n = ast_clen(mod_node)
    var i = 0
    while i < n {
        g_ct_allow_top_macro = 1
        ctfe_rewrite_node(ast_child(mod_node, i))
        i += 1
    }
    g_ct_allow_top_macro = 0
}

// Expands top-level `@ast_macro("name")` invocations (`name"..."`) into ordinary
// module declarations. The handler is evaluated with the same bounded CTFE as
// `@tag_literal`; its string output is parsed as Grace source and spliced into
// the module AST before checking. Output size and expansion counts are capped.
pub fn ctfe_expand_ast_macros(mod_node: i64) {
    if g_ast_has_ast_macro == 0 || mod_node < 0 { return }
    g_ct_ast_root = mod_node
    let saved_mod = g_cur_parse_mod
    g_cur_parse_mod = g_n_mod[mod_node]
    var kids = Vec.with_capacity(ast_clen(mod_node) + 8)
    var expansions: i64 = 0
    let n = ast_clen(mod_node)
    var i = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let k = g_n_kind[it]
        if k == NK_LIT_TAGSTR && g_n_i0[it] == 0 {
            let tag = ast_str1(it)
            if g_ast_macro_tag_idx.contains(tag) {
                let input = ast_str0(it)
                let out = ctfe_eval_tag_literal(tag, input, g_n_start[it], g_n_end[it])
                if str.len(g_ct_err) > 0 {
                    // Handler already emitted a diagnostic; do not parse its fallback input.
                } else if expansions >= CTFE_MACRO_MAX_EXPANSIONS {
                    diag_error("ctfe_macro_limit", "@ast_macro expansion count exceeded",
                        g_n_start[it], g_n_end[it], "")
                } else if str.len(out) > CTFE_MACRO_MAX_OUTPUT {
                    diag_error("ctfe_macro_limit", "@ast_macro output exceeds 65536 bytes",
                        g_n_start[it], g_n_end[it], "")
                } else {
                    let gen = parse_file_into_ast(out, "", 0)
                    let gn = ast_clen(gen)
                    var j = 0
                    while j < gn {
                        let node = ast_child(gen, j)
                        ctfe_rewrite_node(node)
                        kids.push(node)
                        j += 1
                    }
                    expansions += 1
                }
                i += 1
                continue
            }
            diag_error("unknown_ast_macro",
                str.concat("top-level tagged literal `", str.concat(ast_str1(it), "` has no @ast_macro handler")),
                g_n_start[it], g_n_end[it], "register a handler with @ast_macro(\"name\")")
        } else {
            kids.push(it)
        }
        i += 1
    }
    ast_set_children(mod_node, kids)
    if expansions > 0 {
        register_ast_defs(g_n_mod[mod_node], mod_node)
    }
    g_cur_parse_mod = saved_mod
}
