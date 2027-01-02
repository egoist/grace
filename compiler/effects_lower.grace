// compiler/effects_lower.grace — AST Lowering Pass for User-Defined Algebraic Effects,
// Handlers (`effect`, `handler`, `handle ... with`, `with Handler`), Scoped `abort`
// Unwinding, and Blood-Style `MemFs` Service Substitution.
//
// Runs BEFORE `check_module` and `mir_lower_module`, with an O(1) fast-path exit when no
// user effects, handlers, or `MemFs` scopes are present (zero compile-time overhead).

use std.str
use std.collections.{HashMap}
use compiler.ast.*
use compiler.parser.*

// ---------------------------------------------------------------------------
// Global Lowering State
// ---------------------------------------------------------------------------
static mut g_el_inited: i64 = 0
static mut g_el_uid: i64 = 0
static mut g_el_rt_mid: i64 = -1
static mut g_el_mfs_mid: i64 = -1
static mut g_el_any_abort: i64 = 0

static mut g_el_scope_wrappers: Vec = 0
static mut g_el_extra_items: Vec = 0
static mut g_el_mod_rt_imp: HashMap = 0
static mut g_el_mod_mfs_imp: HashMap = 0
static mut g_el_mod_eff_imp: HashMap = 0

// User effects table
static mut g_eff_node: Vec = 0
static mut g_eff_mod: Vec = 0
static mut g_eff_sym: Vec = 0
static mut g_eff_auth_sym: Vec = 0
static mut g_eff_auth_src: HashMap = 0
static mut g_eff_frame_sym: Vec = 0
static mut g_eff_can_abort: Vec = 0
static mut g_eff_has_ctl: Vec = 0
static mut g_eff_op_start: Vec = 0
static mut g_eff_op_len: Vec = 0
static mut g_eff_by_key: HashMap = 0
static mut g_eff_by_sym: HashMap = 0

// Effect ops table
static mut g_op_eff: Vec = 0
static mut g_op_node: Vec = 0
static mut g_op_sym: Vec = 0
static mut g_op_field_sym: Vec = 0
static mut g_op_disp_sym: Vec = 0
static mut g_op_is_abort: Vec = 0
static mut g_op_can_abort: Vec = 0
static mut g_op_is_ctl: Vec = 0

// Named handlers table
static mut g_hnd_node: Vec = 0
static mut g_hnd_mod: Vec = 0
static mut g_hnd_sym: Vec = 0
static mut g_hnd_eff_id: Vec = 0
static mut g_hnd_mk_sym: Vec = 0
static mut g_hnd_has_abort: Vec = 0
static mut g_hnd_abort_ty: Vec = 0
static mut g_hnd_by_key: HashMap = 0
static mut g_hnd_by_sym: HashMap = 0

// Function abort propagation
static mut g_fn_abort_mask: HashMap = 0

// Lexical scope stack during traversal
static mut g_loc_sym: Vec = 0
static mut g_loc_ty: Vec = 0
static mut g_loc_mut: Vec = 0
static mut g_loc_mfs: Vec = 0

// Pre-interned helper symbols
static mut ES_EFF_PUSH: i64 = 0
static mut ES_EFF_POP: i64 = 0
static mut ES_EFF_GET: i64 = 0
static mut ES_EFF_NEXT_TOK: i64 = 0
static mut ES_EFF_SET_ABORT: i64 = 0
static mut ES_EFF_SET_ABORT_STR: i64 = 0
static mut ES_EFF_SET_ABORT_BOOL: i64 = 0
static mut ES_EFF_SET_ABORT_F64: i64 = 0
static mut ES_EFF_IS_ABORTING: i64 = 0
static mut ES_EFF_ABORT_TARGET: i64 = 0
static mut ES_EFF_TAKE_VAL: i64 = 0
static mut ES_EFF_TAKE_STR: i64 = 0
static mut ES_EFF_TAKE_BOOL: i64 = 0
static mut ES_EFF_TAKE_F64: i64 = 0
static mut ES_EFF_UNHANDLED: i64 = 0
static mut ES_EFF_SCOPE: i64 = 0
static mut ES_CTL_START: i64 = 0
static mut ES_CTL_PERFORM: i64 = 0
static mut ES_CTL_RESUME: i64 = 0
static mut ES_CTL_FINISH: i64 = 0
static mut ES_CTL_STATE: i64 = 0
static mut ES_CTL_OP: i64 = 0
static mut ES_CTL_ARG: i64 = 0
static mut ES_CTL_VAL: i64 = 0
static mut ES_CTL_RESUMED: i64 = 0
static mut ES_MFS_NEW: i64 = 0
static mut ES_MFS_SCOPED_DIR: i64 = 0
static mut ES_MFS_SCOPED_DIR_RO: i64 = 0
static mut ES_MFS_PUSH: i64 = 0
static mut ES_MFS_POP: i64 = 0
static mut ES_MFS_ACTIVE: i64 = 0
static mut ES_PREV: i64 = 0
static mut ES_VAL: i64 = 0
static mut ES_I64: i64 = 0
static mut ES_F64: i64 = 0
static mut ES_BOOL: i64 = 0
static mut ES_STR: i64 = 0

fn el_init() {
    if g_el_inited == 1 {
        g_el_uid = 0
        g_el_rt_mid = -1
        g_el_mfs_mid = -1
        g_el_any_abort = 0
        g_el_scope_wrappers.clear()
        g_el_extra_items.clear()
        g_el_mod_rt_imp.clear()
        g_el_mod_mfs_imp.clear()
        g_el_mod_eff_imp.clear()
        g_eff_node.clear()
        g_eff_mod.clear()
        g_eff_sym.clear()
        g_eff_auth_sym.clear()
        g_eff_auth_src.clear()
        g_eff_frame_sym.clear()
        g_eff_can_abort.clear()
        g_eff_has_ctl.clear()
        g_eff_op_start.clear()
        g_eff_op_len.clear()
        g_eff_by_key.clear()
        g_eff_by_sym.clear()
        g_op_eff.clear()
        g_op_node.clear()
        g_op_sym.clear()
        g_op_field_sym.clear()
        g_op_disp_sym.clear()
        g_op_is_abort.clear()
        g_op_can_abort.clear()
        g_op_is_ctl.clear()
        g_hnd_node.clear()
        g_hnd_mod.clear()
        g_hnd_sym.clear()
        g_hnd_eff_id.clear()
        g_hnd_mk_sym.clear()
        g_hnd_has_abort.clear()
        g_hnd_abort_ty.clear()
        g_hnd_by_key.clear()
        g_hnd_by_sym.clear()
        g_fn_abort_mask.clear()
        g_loc_sym.clear()
        g_loc_ty.clear()
        g_loc_mut.clear()
        g_loc_mfs.clear()
    } else {
        g_el_scope_wrappers = Vec.with_capacity(32)
        g_el_extra_items = Vec.with_capacity(64)
        g_el_mod_rt_imp = HashMap.with_capacity(16)
        g_el_mod_mfs_imp = HashMap.with_capacity(16)
        g_el_mod_eff_imp = HashMap.with_capacity(32)
        g_eff_node = Vec.with_capacity(16)
        g_eff_mod = Vec.with_capacity(16)
        g_eff_sym = Vec.with_capacity(16)
        g_eff_auth_sym = Vec.with_capacity(16)
        g_eff_auth_src = HashMap.with_capacity(16)
        g_eff_frame_sym = Vec.with_capacity(16)
        g_eff_can_abort = Vec.with_capacity(16)
        g_eff_has_ctl = Vec.with_capacity(16)
        g_eff_op_start = Vec.with_capacity(16)
        g_eff_op_len = Vec.with_capacity(16)
        g_eff_by_key = HashMap.with_capacity(32)
        g_eff_by_sym = HashMap.with_capacity(32)
        g_op_eff = Vec.with_capacity(32)
        g_op_node = Vec.with_capacity(32)
        g_op_sym = Vec.with_capacity(32)
        g_op_field_sym = Vec.with_capacity(32)
        g_op_disp_sym = Vec.with_capacity(32)
        g_op_is_abort = Vec.with_capacity(32)
        g_op_can_abort = Vec.with_capacity(32)
        g_op_is_ctl = Vec.with_capacity(32)
        g_hnd_node = Vec.with_capacity(16)
        g_hnd_mod = Vec.with_capacity(16)
        g_hnd_sym = Vec.with_capacity(16)
        g_hnd_eff_id = Vec.with_capacity(16)
        g_hnd_mk_sym = Vec.with_capacity(16)
        g_hnd_has_abort = Vec.with_capacity(16)
        g_hnd_abort_ty = Vec.with_capacity(16)
        g_hnd_by_key = HashMap.with_capacity(32)
        g_hnd_by_sym = HashMap.with_capacity(32)
        g_fn_abort_mask = HashMap.with_capacity(64)
        g_loc_sym = Vec.with_capacity(64)
        g_loc_ty = Vec.with_capacity(64)
        g_loc_mut = Vec.with_capacity(64)
        g_loc_mfs = Vec.with_capacity(64)
        g_el_inited = 1
    }

    // Re-intern symbols each run (safe across ast_init resets!)
    ES_EFF_PUSH = sym_intern_str("eff_rt_push")
    ES_EFF_POP = sym_intern_str("eff_rt_pop")
    ES_EFF_GET = sym_intern_str("eff_rt_get")
    ES_EFF_NEXT_TOK = sym_intern_str("eff_rt_next_token")
    ES_EFF_SET_ABORT = sym_intern_str("eff_rt_set_abort")
    ES_EFF_SET_ABORT_STR = sym_intern_str("eff_rt_set_abort_str")
    ES_EFF_SET_ABORT_BOOL = sym_intern_str("eff_rt_set_abort_bool")
    ES_EFF_SET_ABORT_F64 = sym_intern_str("eff_rt_set_abort_f64")
    ES_EFF_IS_ABORTING = sym_intern_str("eff_rt_is_aborting")
    ES_EFF_ABORT_TARGET = sym_intern_str("eff_rt_abort_target")
    ES_EFF_TAKE_VAL = sym_intern_str("eff_rt_take_abort_val")
    ES_EFF_TAKE_STR = sym_intern_str("eff_rt_take_abort_val_str")
    ES_EFF_TAKE_BOOL = sym_intern_str("eff_rt_take_abort_val_bool")
    ES_EFF_TAKE_F64 = sym_intern_str("eff_rt_take_abort_val_f64")
    ES_EFF_UNHANDLED = sym_intern_str("eff_rt_unhandled")
    ES_EFF_SCOPE = sym_intern_str("eff_rt_scope_marker")
    ES_CTL_START = sym_intern_str("eff_rt_ctl_start")
    ES_CTL_PERFORM = sym_intern_str("eff_rt_ctl_perform")
    ES_CTL_RESUME = sym_intern_str("eff_rt_ctl_resume")
    ES_CTL_FINISH = sym_intern_str("eff_rt_ctl_finish")
    ES_CTL_STATE = sym_intern_str("eff_rt_ctl_state")
    ES_CTL_OP = sym_intern_str("eff_rt_ctl_op")
    ES_CTL_ARG = sym_intern_str("eff_rt_ctl_arg")
    ES_CTL_VAL = sym_intern_str("eff_rt_ctl_val")
    ES_CTL_RESUMED = sym_intern_str("eff_rt_ctl_resumed")
    ES_MFS_NEW = sym_intern_str("memfs_new")
    ES_MFS_SCOPED_DIR = sym_intern_str("memfs_scoped_dir")
    ES_MFS_SCOPED_DIR_RO = sym_intern_str("memfs_scoped_dir_ro")
    ES_MFS_PUSH = sym_intern_str("memfs_push")
    ES_MFS_POP = sym_intern_str("memfs_pop")
    ES_MFS_ACTIVE = sym_intern_str("memfs_is_active")
    ES_PREV = sym_intern_str("prev")
    ES_VAL = sym_intern_str("val")
    ES_I64 = sym_intern_str("i64")
    ES_F64 = sym_intern_str("f64")
    ES_BOOL = sym_intern_str("bool")
    ES_STR = sym_intern_str("str")
}

// ---------------------------------------------------------------------------
// AST Construction Helpers
// ---------------------------------------------------------------------------
fn el_fresh_sym(prefix: str) -> i64 {
    let id = g_el_uid
    g_el_uid += 1
    sym_intern_str(str.concat(prefix, str.from_i64(id)))
}

fn el_safe_ident(s: str) -> str {
    str.replace_all(s, ".", "_")
}

fn el_mk_path(sym: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, sym, sym)
}

fn el_mk_int(val: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_LIT_INT, st, en, val, 0, 0, 0, 0, 0)
}

fn el_mk_str(s: str, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_LIT_STR, st, en, 0, 0, 0, 0, ast_lit_put(s), 0)
}

fn el_mk_ty_path(sym: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_TY_PATH, st, en, 0, 0, 0, 0, sym, sym)
}

fn el_mk_arg(val: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_ARG, st, en, val, PM_READ, 0, 0, 0, 0)
}

fn el_mk_field_arg(fsym: i64, val: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_ARG, st, en, val, PM_READ, 0, 0, fsym, 0)
}

fn el_mk_call(fn_sym: i64, args: Vec, st: i64, en: i64) -> i64 {
    let cal = el_mk_path(fn_sym, st, en)
    let id = ast_new_sym(NK_CALL, st, en, cal, 0, 0, 0, 0, 0)
    ast_set_children(id, args)
    id
}

fn el_mk_call0(fn_sym: i64, st: i64, en: i64) -> i64 {
    let cal = el_mk_path(fn_sym, st, en)
    ast_new_sym(NK_CALL, st, en, cal, 0, 0, 0, 0, 0)
}

fn el_mk_call1(fn_sym: i64, a0: i64, st: i64, en: i64) -> i64 {
    var args = Vec.with_capacity(1)
    args.push(el_mk_arg(a0, st, en))
    el_mk_call(fn_sym, args, st, en)
}

fn el_mk_call2(fn_sym: i64, a0: i64, a1: i64, st: i64, en: i64) -> i64 {
    var args = Vec.with_capacity(2)
    args.push(el_mk_arg(a0, st, en))
    args.push(el_mk_arg(a1, st, en))
    el_mk_call(fn_sym, args, st, en)
}

fn el_mk_cast(expr: i64, ty: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_CAST, st, en, expr, ty, 0, 0, 0, 0)
}

fn el_mk_let(nsym: i64, ty: i64, init: i64, is_var: bool, st: i64, en: i64) -> i64 {
    let nk = if is_var { NK_STMT_VAR } else { NK_STMT_LET }
    ast_new_sym(nk, st, en, ty, init, 0, -1, nsym, 0)
}

fn el_mk_stmt_expr(expr: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_STMT_EXPR, st, en, expr, 0, 0, 0, 0, 0)
}

fn el_mk_defer(expr: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_STMT_DEFER, st, en, expr, 0, 0, 0, 0, 0)
}

fn el_mk_block(stmts: Vec, tail: i64, st: i64, en: i64) -> i64 {
    let id = ast_new_sym(NK_BLOCK, st, en, tail, 0, 0, 0, 0, 0)
    ast_set_children(id, stmts)
    id
}

fn el_mk_field_access(base: i64, fsym: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_FIELD_ACCESS, st, en, base, 0, 0, 0, fsym, 0)
}

fn el_mk_binary(op: i64, lhs: i64, rhs: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_BINARY, st, en, op, lhs, rhs, 0, 0, 0)
}

fn el_mk_if(cond: i64, then_blk: i64, else_e: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_IF, st, en, cond, then_blk, else_e, 0, 0, 0)
}

fn el_mk_throw(val: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_THROW, st, en, val, 0, 0, 0, 0, 0)
}

fn el_mk_return(val: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_RETURN, st, en, val, 0, 0, 0, 0, 0)
}

fn el_clone_type(ty: i64, st: i64, en: i64) -> i64 {
    if ty < 0 { return -1 }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_PATH {
        if g_n_sym1[ty] == SYM_NEVER_UPPER {
            return ast_new_sym(NK_TY_NEVER, st, en, 0, 0, 0, 0, 0, 0)
        }
        let nid = ast_new_sym(NK_TY_PATH, st, en, 0, 0, 0, 0, g_n_sym0[ty], g_n_sym1[ty])
        let n = ast_clen(ty)
        if n > 0 {
            var kids = Vec.with_capacity(n)
            var i: i64 = 0
            while i < n { kids.push(el_clone_type(ast_child(ty, i), st, en)); i += 1 }
            ast_set_children(nid, kids)
        }
        ast_copy_ty_prov(ty, nid)
        return nid
    }
    if k == NK_TY_REF {
        return ast_new_sym(NK_TY_REF, st, en, g_n_i0[ty], el_clone_type(g_n_i1[ty], st, en), 0, 0, g_n_sym0[ty], 0)
    }
    if k == NK_TY_SLICE {
        return ast_new_sym(NK_TY_SLICE, st, en, el_clone_type(g_n_i0[ty], st, en), 0, 0, 0, 0, 0)
    }
    if k == NK_TY_ARRAY {
        return ast_new_sym(NK_TY_ARRAY, st, en, el_clone_type(g_n_i0[ty], st, en), g_n_i1[ty], 0, 0, 0, 0)
    }
    if k == NK_TY_OPT {
        return ast_new_sym(NK_TY_OPT, st, en, el_clone_type(g_n_i0[ty], st, en), 0, 0, 0, 0, 0)
    }
    if k == NK_TY_TUPLE {
        let nid = ast_new_sym(NK_TY_TUPLE, st, en, 0, 0, 0, 0, 0, 0)
        let n = ast_clen(ty)
        if n > 0 {
            var kids = Vec.with_capacity(n)
            var i: i64 = 0
            while i < n { kids.push(el_clone_type(ast_child(ty, i), st, en)); i += 1 }
            ast_set_children(nid, kids)
        }
        return nid
    }
    if k == NK_TY_FN {
        let nid = ast_new_sym(NK_TY_FN, st, en, el_clone_type(g_n_i0[ty], st, en), 0, 0, 0, 0, 0)
        let n = ast_clen(ty)
        if n > 0 {
            var kids = Vec.with_capacity(n)
            var i: i64 = 0
            while i < n { kids.push(el_clone_type(ast_child(ty, i), st, en)); i += 1 }
            ast_set_children(nid, kids)
        }
        return nid
    }
    if k == NK_TY_REFINED {
        return ast_new_sym(NK_TY_REFINED, st, en, el_clone_type(g_n_i0[ty], st, en), g_n_i1[ty], 0, 0, g_n_sym0[ty], 0)
    }
    if k == NK_TY_UNIT { return ast_new_sym(NK_TY_UNIT, st, en, 0, 0, 0, 0, 0, 0) }
    if k == NK_TY_NEVER { return ast_new_sym(NK_TY_NEVER, st, en, 0, 0, 0, 0, 0, 0) }
    el_mk_ty_path(ES_I64, st, en)
}

// Type kind classification for abort value packing/unpacking:
//   0 = void/never, 1 = int, 2 = str, 3 = bool, 4 = float, 5 = named/struct/container
fn el_ty_kind(ty: i64) -> i64 {
    if ty < 0 { return 0 }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_UNIT || k == NK_TY_NEVER { return 0 }
    if k == NK_TY_PATH {
        let ls: i64 = g_n_sym1[ty]
        if ls == SYM_NEVER_UPPER { return 0 }
        let fl = sym_flags(ls)
        if (fl & SYMF_PRIM_INT) != 0 { return 1 }
        if (fl & SYMF_PRIM_STR) != 0 { return 2 }
        if (fl & SYMF_PRIM_BOOL) != 0 { return 3 }
        if (fl & SYMF_PRIM_FLOAT) != 0 { return 4 }
        return 5
    }
    if k == NK_TY_REF { return el_ty_kind(g_n_i1[ty]) }
    if k == NK_TY_REFINED { return el_ty_kind(g_n_i0[ty]) }
    5
}

fn el_zero_for_ty(ty: i64, st: i64, en: i64) -> i64 {
    let tk = el_ty_kind(ty)
    if tk == 2 { return el_mk_str("", st, en) }
    if tk == 3 { return ast_new_sym(NK_LIT_BOOL, st, en, 0, 0, 0, 0, SYM_FALSE, 0) }
    if tk == 4 { return ast_new_sym(NK_LIT_FLOAT, st, en, 0, 0, 0, 0, ast_lit_put("0.0"), 0) }
    if tk == 5 { return el_mk_cast(el_mk_int(0, st, en), el_clone_type(ty, st, en), st, en) }
    el_mk_int(0, st, en)
}

// ---------------------------------------------------------------------------
// Module Import Helpers
// ---------------------------------------------------------------------------
fn el_ensure_rt_imports(mid: i64) {
    if g_el_rt_mid < 0 || mid == g_el_rt_mid { return }
    if g_el_mod_rt_imp.contains(mid) { return }
    g_el_mod_rt_imp.insert(mid, 1)
    let r = g_el_rt_mid
    mod_add_sym_import_sym(mid, ES_EFF_PUSH, r, ES_EFF_PUSH)
    mod_add_sym_import_sym(mid, ES_EFF_POP, r, ES_EFF_POP)
    mod_add_sym_import_sym(mid, ES_EFF_GET, r, ES_EFF_GET)
    mod_add_sym_import_sym(mid, ES_EFF_NEXT_TOK, r, ES_EFF_NEXT_TOK)
    mod_add_sym_import_sym(mid, ES_CTL_START, r, ES_CTL_START)
    mod_add_sym_import_sym(mid, ES_CTL_PERFORM, r, ES_CTL_PERFORM)
    mod_add_sym_import_sym(mid, ES_CTL_RESUME, r, ES_CTL_RESUME)
    mod_add_sym_import_sym(mid, ES_CTL_FINISH, r, ES_CTL_FINISH)
    mod_add_sym_import_sym(mid, ES_CTL_STATE, r, ES_CTL_STATE)
    mod_add_sym_import_sym(mid, ES_CTL_OP, r, ES_CTL_OP)
    mod_add_sym_import_sym(mid, ES_CTL_ARG, r, ES_CTL_ARG)
    mod_add_sym_import_sym(mid, ES_CTL_VAL, r, ES_CTL_VAL)
    mod_add_sym_import_sym(mid, ES_CTL_RESUMED, r, ES_CTL_RESUMED)
    mod_add_sym_import_sym(mid, ES_EFF_SET_ABORT, r, ES_EFF_SET_ABORT)
    mod_add_sym_import_sym(mid, ES_EFF_SET_ABORT_STR, r, ES_EFF_SET_ABORT_STR)
    mod_add_sym_import_sym(mid, ES_EFF_SET_ABORT_BOOL, r, ES_EFF_SET_ABORT_BOOL)
    mod_add_sym_import_sym(mid, ES_EFF_SET_ABORT_F64, r, ES_EFF_SET_ABORT_F64)
    mod_add_sym_import_sym(mid, ES_EFF_IS_ABORTING, r, ES_EFF_IS_ABORTING)
    mod_add_sym_import_sym(mid, ES_EFF_ABORT_TARGET, r, ES_EFF_ABORT_TARGET)
    mod_add_sym_import_sym(mid, ES_EFF_TAKE_VAL, r, ES_EFF_TAKE_VAL)
    mod_add_sym_import_sym(mid, ES_EFF_TAKE_STR, r, ES_EFF_TAKE_STR)
    mod_add_sym_import_sym(mid, ES_EFF_TAKE_BOOL, r, ES_EFF_TAKE_BOOL)
    mod_add_sym_import_sym(mid, ES_EFF_TAKE_F64, r, ES_EFF_TAKE_F64)
    mod_add_sym_import_sym(mid, ES_EFF_UNHANDLED, r, ES_EFF_UNHANDLED)
    mod_add_sym_import_sym(mid, ES_EFF_SCOPE, r, ES_EFF_SCOPE)
}

fn el_ensure_mfs_imports(mid: i64) {
    if g_el_mfs_mid < 0 || mid == g_el_mfs_mid { return }
    if g_el_mod_mfs_imp.contains(mid) { return }
    g_el_mod_mfs_imp.insert(mid, 1)
    let m = g_el_mfs_mid
    mod_add_sym_import_sym(mid, ES_MFS_NEW, m, ES_MFS_NEW)
    mod_add_sym_import_sym(mid, ES_MFS_SCOPED_DIR, m, ES_MFS_SCOPED_DIR)
    mod_add_sym_import_sym(mid, ES_MFS_SCOPED_DIR_RO, m, ES_MFS_SCOPED_DIR_RO)
    mod_add_sym_import_sym(mid, ES_MFS_PUSH, m, ES_MFS_PUSH)
    mod_add_sym_import_sym(mid, ES_MFS_POP, m, ES_MFS_POP)
    mod_add_sym_import_sym(mid, ES_MFS_ACTIVE, m, ES_MFS_ACTIVE)
}

fn el_ensure_eff_imports(mid: i64, eid: i64) {
    let emod: i64 = g_eff_mod[eid]
    if emod == mid { return }
    let key = (mid << 32) | (eid & 0xFFFFFFFF)
    if g_el_mod_eff_imp.contains(key) { return }
    g_el_mod_eff_imp.insert(key, 1)
    let fsym: i64 = g_eff_frame_sym[eid]
    mod_add_sym_import_sym(mid, fsym, emod, fsym)
    let ost: i64 = g_eff_op_start[eid]
    let olen: i64 = g_eff_op_len[eid]
    var i: i64 = 0
    while i < olen {
        let dsym: i64 = g_op_disp_sym[ost + i]
        mod_add_sym_import_sym(mid, dsym, emod, dsym)
        i += 1
    }
}

// ---------------------------------------------------------------------------
// Effect & Handler Resolution Helpers
// ---------------------------------------------------------------------------
fn el_resolve_local_eff_in(cur_mod: i64, eff_sym: i64) -> i64 {
    if eff_sym <= 0 { return -1 }
    let dot = sym_find_dot(eff_sym)
    if dot > 0 {
        let full = sym_str(eff_sym)
        let al = str.slice(full, 0, dot)
        let rest = str.slice(full, dot + 1, str.len(full))
        let tmod = mod_resolve_alias(cur_mod, al)
        if tmod >= 0 {
            let rsym = sym_intern_str(rest)
            let eid = g_eff_by_key.get_or((tmod << 32) | (rsym & 0xFFFFFFFF), -1)
            if eid >= 0 { return eid }
        }
    }
    let nid = mod_resolve_local_sym(cur_mod, eff_sym)
    if nid >= 0 && g_n_kind[nid] == NK_EFFECT {
        let eid = g_eff_by_key.get_or((g_res_mod << 32) | (g_res_sym & 0xFFFFFFFF), -1)
        if eid >= 0 && g_eff_node[eid] == nid { return eid }
    }
    g_eff_by_key.get_or((cur_mod << 32) | (eff_sym & 0xFFFFFFFF), -1)
}

fn el_resolve_eff_in(cur_mod: i64, eff_sym: i64) -> i64 {
    let eid = el_resolve_local_eff_in(cur_mod, eff_sym)
    if eid >= 0 { return eid }
    g_eff_by_sym.get_or(eff_sym, -1)
}

fn el_find_op(eid: i64, op_sym: i64) -> i64 {
    let ost: i64 = g_eff_op_start[eid]
    let olen: i64 = g_eff_op_len[eid]
    var i: i64 = 0
    while i < olen {
        if g_op_sym[ost + i] == op_sym { return ost + i }
        i += 1
    }
    -1
}

fn el_resolve_handler_in(cur_mod: i64, name_sym: i64) -> i64 {
    if name_sym <= 0 { return -1 }
    let own = g_hnd_by_key.get_or((cur_mod << 32) | (name_sym & 0xFFFFFFFF), -1)
    if own >= 0 { return own }
    let nid = mod_resolve_local_sym(cur_mod, name_sym)
    if nid >= 0 && g_n_kind[nid] == NK_HANDLER {
        let hid = g_hnd_by_key.get_or((g_res_mod << 32) | (g_res_sym & 0xFFFFFFFF), -1)
        if hid >= 0 { return hid }
    }
    let dot = sym_find_dot(name_sym)
    if dot > 0 {
        let full = sym_str(name_sym)
        let al = str.slice(full, 0, dot)
        let rest = str.slice(full, dot + 1, str.len(full))
        let tmod = mod_resolve_alias(cur_mod, al)
        if tmod >= 0 {
            let rsym = sym_intern_str(rest)
            let hid = g_hnd_by_key.get_or((tmod << 32) | (rsym & 0xFFFFFFFF), -1)
            if hid >= 0 { return hid }
        }
    }
    g_hnd_by_sym.get_or(name_sym, -1)
}

// ---------------------------------------------------------------------------
// Local Scope Tracking & Type Inference
// ---------------------------------------------------------------------------
fn el_loc_push(sym: i64, ty: i64, is_mut: i64, is_mfs: i64) {
    if sym <= 0 || sym == SYM_UNDERSCORE { return }
    g_loc_sym.push(sym)
    g_loc_ty.push(ty)
    g_loc_mut.push(is_mut)
    g_loc_mfs.push(is_mfs)
}

fn el_loc_truncate(mark: i64) {
    if g_loc_sym.len() > mark {
        g_loc_sym.set_len(mark)
        g_loc_ty.set_len(mark)
        g_loc_mut.set_len(mark)
        g_loc_mfs.set_len(mark)
    }
}

fn el_loc_find(sym: i64) -> i64 {
    if sym <= 0 { return -1 }
    var i: i64 = g_loc_sym.len() - 1
    while i >= 0 {
        if g_loc_sym[i] == sym { return i }
        i -= 1
    }
    -1
}

fn el_expr_is_memfs(e: i64, cur_mod: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH {
        let idx = el_loc_find(g_n_sym0[e])
        if idx >= 0 { return g_loc_mfs[idx] != 0 }
        return g_n_sym0[e] == SYM_MEMFS
    }
    if k == NK_FIELD_ACCESS {
        return g_n_sym0[e] == SYM_MEMFS
    }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[e]
        let m: i64 = g_n_sym0[e]
        if r >= 0 && g_n_kind[r] == NK_PATH {
            let rsym: i64 = g_n_sym0[r]
            if rsym == SYM_MEMFS { return true }
            if rsym == SYM_FS && (m == SYM_MEMORY || m == SYM_MEMFS || m == SYM_SCOPED_DIR) { return true }
            if mod_resolve_alias_sym(cur_mod, rsym) == g_el_mfs_mid && (m == ES_MFS_NEW || m == ES_MFS_SCOPED_DIR) { return true }
        }
        if r >= 0 && g_n_kind[r] == NK_FIELD_ACCESS && g_n_sym0[r] == SYM_MEMFS { return true }
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH && g_n_sym0[cal] == ES_MFS_NEW { return true }
    }
    false
}

fn el_ty_is_memfs(ty: i64) -> bool {
    ty >= 0 && g_n_kind[ty] == NK_TY_PATH && g_n_sym1[ty] == SYM_MEMFS
}

fn el_infer_expr_ty(e: i64, cur_mod: i64) -> i64 {
    if e < 0 { return -1 }
    let st: i64 = g_n_start[e]
    let en: i64 = g_n_end[e]
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT || k == NK_LIT_CHAR || k == NK_LIT_BYTE { return el_mk_ty_path(ES_I64, st, en) }
    if k == NK_LIT_FLOAT { return el_mk_ty_path(ES_F64, st, en) }
    if k == NK_LIT_BOOL || k == NK_IS { return el_mk_ty_path(ES_BOOL, st, en) }
    if k == NK_LIT_STR || k == NK_INTERP_STR || k == NK_LIT_CSTR || k == NK_LIT_TAGSTR {
        return el_mk_ty_path(ES_STR, st, en)
    }
    if k == NK_LIT_BSTR || k == NK_LIT_BYTES { return el_mk_ty_path(SYM_BYTES, st, en) }
    if k == NK_STRUCT_LIT { return el_mk_ty_path(g_n_sym0[e], st, en) }
    if k == NK_CAST { return el_clone_type(g_n_i1[e], st, en) }
    if k == NK_PATH {
        let idx = el_loc_find(g_n_sym0[e])
        if idx >= 0 && g_loc_ty[idx] >= 0 { return el_clone_type(g_loc_ty[idx], st, en) }
        let nid = mod_resolve_local_sym(cur_mod, g_n_sym0[e])
        if nid >= 0 && (g_n_kind[nid] == NK_STATIC || g_n_kind[nid] == NK_CONST) && g_n_i0[nid] >= 0 {
            return el_clone_type(g_n_i0[nid], st, en)
        }
        return -1
    }
    if k == NK_UNARY {
        let op: i64 = g_n_i0[e]
        if op == UOP_NOT { return el_mk_ty_path(ES_BOOL, st, en) }
        return el_infer_expr_ty(g_n_i1[e], cur_mod)
    }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        if op >= BOP_EQ && op <= BOP_OR { return el_mk_ty_path(ES_BOOL, st, en) }
        let lt = el_infer_expr_ty(g_n_i1[e], cur_mod)
        if lt >= 0 {
            let lk = el_ty_kind(lt)
            if lk == 2 || lk == 4 { return lt }
        }
        let rt = el_infer_expr_ty(g_n_i2[e], cur_mod)
        if rt >= 0 {
            let rk = el_ty_kind(rt)
            if rk == 2 || rk == 4 { return rt }
        }
        if lt >= 0 { return lt }
        return el_mk_ty_path(ES_I64, st, en)
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let nid = mod_resolve_local_sym(cur_mod, g_n_sym0[cal])
            if nid >= 0 && g_n_kind[nid] == NK_FN && g_n_i1[nid] >= 0 {
                return el_clone_type(g_n_i1[nid], st, en)
            }
        }
        return -1
    }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[e]
        let msym: i64 = g_n_sym0[e]
        if r >= 0 && g_n_kind[r] == NK_PATH {
            let rsym: i64 = g_n_sym0[r]
            if el_loc_find(rsym) < 0 {
                let tmod = mod_resolve_alias_sym(cur_mod, rsym)
                if tmod >= 0 {
                    let nid = mod_resolve_member_sym(tmod, msym)
                    if nid >= 0 && g_n_kind[nid] == NK_FN && g_n_i1[nid] >= 0 {
                        return el_clone_type(g_n_i1[nid], st, en)
                    }
                }
                let eid = el_resolve_eff_in(cur_mod, rsym)
                if eid >= 0 {
                    let oidx = el_find_op(eid, msym)
                    if oidx >= 0 {
                        let rty: i64 = g_n_i1[g_op_node[oidx]]
                        if rty >= 0 { return el_clone_type(rty, st, en) }
                    }
                }
                if msym == SYM_NEW || msym == SYM_WITH_CAPACITY || msym == SYM_ZEROED || str.eq(sym_str(msym), "from_str") {
                    return el_mk_ty_path(rsym, st, en)
                }
            }
        }
        if msym == SYM_CLONE && ast_clen(e) == 0 { return el_infer_expr_ty(r, cur_mod) }
        let mfl = sym_flags(msym)
        if (mfl & SYMF_MTH_RET_STR) != 0 { return el_mk_ty_path(ES_STR, st, en) }
        if (mfl & SYMF_MTH_RET_BOOL) != 0 { return el_mk_ty_path(ES_BOOL, st, en) }
        if (mfl & SYMF_MTH_RET_FLOAT) != 0 { return el_mk_ty_path(ES_F64, st, en) }
        if (mfl & SYMF_MTH_RET_INT) != 0 { return el_mk_ty_path(ES_I64, st, en) }
        return -1
    }
    if k == NK_BLOCK { return el_infer_expr_ty(g_n_i0[e], cur_mod) }
    if k == NK_IF {
        let t = el_infer_expr_ty(g_n_i1[e], cur_mod)
        if t >= 0 { return t }
        return el_infer_expr_ty(g_n_i2[e], cur_mod)
    }
    if k == NK_HANDLE || k == NK_WITH || k == NK_TRY || k == NK_CATCH {
        return el_infer_expr_ty(g_n_i0[e], cur_mod)
    }
    -1
}

// ---------------------------------------------------------------------------
// Abort Detection & Call-Graph Propagation
// ---------------------------------------------------------------------------
fn el_body_has_abort_call(node: i64) -> bool {
    if node < 0 { return false }
    let k: i64 = g_n_kind[node]
    if k == NK_CLOSURE || k == NK_FN || k == NK_HANDLER { return false }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[node]
        if cal >= 0 && g_n_kind[cal] == NK_PATH && g_n_sym0[cal] == SYM_ABORT {
            return true
        }
        if el_body_has_abort_call(cal) { return true }
        var i: i64 = 0
        while i < ast_clen(node) {
            if el_body_has_abort_call(g_n_i0[ast_child(node, i)]) { return true }
            i += 1
        }
        return false
    }
    if k == NK_METHOD_CALL {
        if el_body_has_abort_call(g_n_i0[node]) { return true }
        var i: i64 = 0
        while i < ast_clen(node) {
            if el_body_has_abort_call(g_n_i0[ast_child(node, i)]) { return true }
            i += 1
        }
        return false
    }
    if k == NK_BLOCK {
        var i: i64 = 0
        while i < ast_clen(node) {
            if el_body_has_abort_call(ast_child(node, i)) { return true }
            i += 1
        }
        return el_body_has_abort_call(g_n_i0[node])
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR { return el_body_has_abort_call(g_n_i1[node]) }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW ||
       k == NK_BREAK || k == NK_TRY || k == NK_COMPTIME || k == NK_LOOP ||
       k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS || k == NK_WITH
    {
        return el_body_has_abort_call(g_n_i0[node])
    }
    if k == NK_UNARY { return el_body_has_abort_call(g_n_i1[node]) }
    if k == NK_BINARY || k == NK_ASSIGN {
        return el_body_has_abort_call(g_n_i1[node]) || el_body_has_abort_call(g_n_i2[node])
    }
    if k == NK_IF {
        return el_body_has_abort_call(g_n_i0[node]) || el_body_has_abort_call(g_n_i1[node]) || el_body_has_abort_call(g_n_i2[node])
    }
    if k == NK_WHILE || k == NK_FOR || k == NK_CATCH || k == NK_INDEX || k == NK_RANGE ||
       k == NK_STMT_ASSERT || k == NK_STMT_CHECK
    {
        return el_body_has_abort_call(g_n_i0[node]) || el_body_has_abort_call(g_n_i1[node])
    }
    if k == NK_MATCH {
        if el_body_has_abort_call(g_n_i0[node]) { return true }
        var i: i64 = 0
        while i < ast_clen(node) {
            let arm = ast_child(node, i)
            if el_body_has_abort_call(g_n_i1[arm]) || el_body_has_abort_call(g_n_i2[arm]) { return true }
            i += 1
        }
        return false
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR {
        var i: i64 = 0
        while i < ast_clen(node) {
            let ch = ast_child(node, i)
            let ev = if g_n_kind[ch] == NK_ARG { g_n_i0[ch] } else { ch }
            if el_body_has_abort_call(ev) { return true }
            i += 1
        }
        return false
    }
    false
}

fn el_find_abort_arg_ty(node: i64, cur_mod: i64) -> i64 {
    if node < 0 { return -1 }
    let k: i64 = g_n_kind[node]
    if k == NK_CLOSURE || k == NK_FN || k == NK_HANDLER { return -1 }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[node]
        if cal >= 0 && g_n_kind[cal] == NK_PATH && g_n_sym0[cal] == SYM_ABORT && ast_clen(node) >= 1 {
            return el_infer_expr_ty(g_n_i0[ast_child(node, 0)], cur_mod)
        }
        var i: i64 = 0
        while i < ast_clen(node) {
            let t = el_find_abort_arg_ty(g_n_i0[ast_child(node, i)], cur_mod)
            if t >= 0 { return t }
            i += 1
        }
        return el_find_abort_arg_ty(cal, cur_mod)
    }
    if k == NK_BLOCK {
        var i: i64 = 0
        while i < ast_clen(node) {
            let t = el_find_abort_arg_ty(ast_child(node, i), cur_mod)
            if t >= 0 { return t }
            i += 1
        }
        return el_find_abort_arg_ty(g_n_i0[node], cur_mod)
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR { return el_find_abort_arg_ty(g_n_i1[node], cur_mod) }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW || k == NK_TRY || k == NK_LOOP {
        return el_find_abort_arg_ty(g_n_i0[node], cur_mod)
    }
    if k == NK_IF {
        let t0 = el_find_abort_arg_ty(g_n_i1[node], cur_mod)
        if t0 >= 0 { return t0 }
        return el_find_abort_arg_ty(g_n_i2[node], cur_mod)
    }
    if k == NK_WHILE || k == NK_FOR { return el_find_abort_arg_ty(g_n_i1[node], cur_mod) }
    if k == NK_MATCH {
        var i: i64 = 0
        while i < ast_clen(node) {
            let t = el_find_abort_arg_ty(g_n_i2[ast_child(node, i)], cur_mod)
            if t >= 0 { return t }
            i += 1
        }
    }
    -1
}

fn el_scan_handler_aborts(hnode: i64, cur_mod: i64) {
    if hnode < 0 || g_n_i2[hnode] != 0 { return }
    let eid = el_resolve_eff_in(cur_mod, g_n_sym1[hnode])
    if eid < 0 { return }
    var i: i64 = 0
    while i < ast_clen(hnode) {
        let ch = ast_child(hnode, i)
        if g_n_kind[ch] == NK_FN {
            let m_abort = (g_n_i0[ch] & FN_ABORT) != 0 || el_body_has_abort_call(g_n_i2[ch])
            if m_abort {
                g_eff_can_abort[eid] = 1
                g_el_any_abort = 1
                let oidx = el_find_op(eid, g_n_sym0[ch])
                if oidx >= 0 { g_op_can_abort[oidx] = 1 }
            }
        }
        i += 1
    }
}

fn el_prescan_node_aborts(node: i64, cur_mod: i64) {
    if node < 0 { return }
    let k: i64 = g_n_kind[node]
    if k == NK_HANDLE {
        el_prescan_node_aborts(g_n_i0[node], cur_mod)
        var i: i64 = 0
        while i < ast_clen(node) {
            let h = ast_child(node, i)
            el_scan_handler_aborts(h, cur_mod)
            var j: i64 = 0
            while j < ast_clen(h) {
                let ch = ast_child(h, j)
                if g_n_kind[ch] == NK_FN { el_prescan_node_aborts(g_n_i2[ch], cur_mod) }
                j += 1
            }
            i += 1
        }
        return
    }
    if k == NK_BLOCK {
        var i: i64 = 0
        while i < ast_clen(node) { el_prescan_node_aborts(ast_child(node, i), cur_mod); i += 1 }
        el_prescan_node_aborts(g_n_i0[node], cur_mod)
        return
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR { el_prescan_node_aborts(g_n_i1[node], cur_mod); return }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW ||
       k == NK_BREAK || k == NK_TRY || k == NK_COMPTIME || k == NK_LOOP ||
       k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS || k == NK_WITH || k == NK_CLOSURE
    {
        el_prescan_node_aborts(g_n_i0[node], cur_mod)
        return
    }
    if k == NK_UNARY { el_prescan_node_aborts(g_n_i1[node], cur_mod); return }
    if k == NK_BINARY || k == NK_ASSIGN {
        el_prescan_node_aborts(g_n_i1[node], cur_mod)
        el_prescan_node_aborts(g_n_i2[node], cur_mod)
        return
    }
    if k == NK_IF {
        el_prescan_node_aborts(g_n_i0[node], cur_mod)
        el_prescan_node_aborts(g_n_i1[node], cur_mod)
        el_prescan_node_aborts(g_n_i2[node], cur_mod)
        return
    }
    if k == NK_WHILE || k == NK_FOR || k == NK_CATCH || k == NK_INDEX || k == NK_RANGE ||
       k == NK_STMT_ASSERT || k == NK_STMT_CHECK
    {
        el_prescan_node_aborts(g_n_i0[node], cur_mod)
        el_prescan_node_aborts(g_n_i1[node], cur_mod)
        return
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        el_prescan_node_aborts(g_n_i0[node], cur_mod)
        var i: i64 = 0
        while i < ast_clen(node) { el_prescan_node_aborts(g_n_i0[ast_child(node, i)], cur_mod); i += 1 }
        return
    }
    if k == NK_MATCH {
        el_prescan_node_aborts(g_n_i0[node], cur_mod)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arm = ast_child(node, i)
            el_prescan_node_aborts(g_n_i1[arm], cur_mod)
            el_prescan_node_aborts(g_n_i2[arm], cur_mod)
            i += 1
        }
        return
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR {
        var i: i64 = 0
        while i < ast_clen(node) {
            let ch = ast_child(node, i)
            let ev = if g_n_kind[ch] == NK_ARG { g_n_i0[ch] } else { ch }
            el_prescan_node_aborts(ev, cur_mod)
            i += 1
        }
    }
}

fn el_eff_bit(eid: i64) -> i64 {
    if eid < 0 || eid >= 62 { return 1 << 62 }
    1 << eid
}

fn el_scan_body_abort_mask(node: i64, cur_mod: i64, handled_mask: i64) -> i64 {
    if node < 0 { return 0 }
    let k: i64 = g_n_kind[node]
    if k == NK_HANDLE {
        var add_m: i64 = 0
        var i: i64 = 0
        while i < ast_clen(node) {
            let h = ast_child(node, i)
            var eid: i64 = -1
            if g_n_i2[h] != 0 {
                let hid = el_resolve_handler_in(cur_mod, g_n_sym1[h])
                if hid >= 0 { eid = g_hnd_eff_id[hid] }
            } else {
                eid = el_resolve_eff_in(cur_mod, g_n_sym1[h])
            }
            if eid >= 0 { add_m = add_m | el_eff_bit(eid) }
            i += 1
        }
        return el_scan_body_abort_mask(g_n_i0[node], cur_mod, handled_mask | add_m)
    }
    if k == NK_WITH {
        var add_m: i64 = 0
        var i: i64 = 0
        while i < ast_clen(node) {
            let h = ast_child(node, i)
            let hid = el_match_named_with_expr(h, cur_mod)
            if hid >= 0 {
                add_m = add_m | el_eff_bit(g_hnd_eff_id[hid])
            }
            i += 1
        }
        return el_scan_body_abort_mask(g_n_i0[node], cur_mod, handled_mask | add_m)
    }
    if k == NK_METHOD_CALL {
        var mask: i64 = 0
        let r: i64 = g_n_i0[node]
        let msym: i64 = g_n_sym0[node]
        if r >= 0 && g_n_kind[r] == NK_PATH {
            let eid = el_resolve_eff_in(cur_mod, g_n_sym0[r])
            if eid >= 0 {
                let oidx = el_find_op(eid, msym)
                if oidx >= 0 && g_op_can_abort[oidx] != 0 {
                    let b = el_eff_bit(eid)
                    if (handled_mask & b) == 0 { mask = mask | b }
                }
            }
            let tmod = mod_resolve_alias_sym(cur_mod, g_n_sym0[r])
            if tmod >= 0 {
                let nid = mod_resolve_member_sym(tmod, msym)
                if nid >= 0 && g_n_kind[nid] == NK_FN {
                    let fm = g_fn_abort_mask.get_or(nid, 0)
                    mask = mask | (fm & ~handled_mask)
                }
            }
        } else if r >= 0 && g_n_kind[r] == NK_FIELD_ACCESS {
            let base: i64 = g_n_i0[r]
            if base >= 0 && g_n_kind[base] == NK_PATH {
                let tmod = mod_resolve_alias_sym(cur_mod, g_n_sym0[base])
                if tmod >= 0 {
                    let nid = mod_resolve_member_sym(tmod, g_n_sym0[r])
                    if nid >= 0 && g_n_kind[nid] == NK_EFFECT {
                        let eid = g_eff_by_key.get_or((tmod << 32) | (g_n_sym0[r] & 0xFFFFFFFF), -1)
                        if eid >= 0 {
                            let oidx = el_find_op(eid, msym)
                            if oidx >= 0 && g_op_can_abort[oidx] != 0 {
                                let b = el_eff_bit(eid)
                                if (handled_mask & b) == 0 { mask = mask | b }
                            }
                        }
                    }
                }
            }
        }
        mask = mask | el_scan_body_abort_mask(r, cur_mod, handled_mask)
        var i: i64 = 0
        while i < ast_clen(node) {
            mask = mask | el_scan_body_abort_mask(g_n_i0[ast_child(node, i)], cur_mod, handled_mask)
            i += 1
        }
        return mask
    }
    if k == NK_CALL {
        var mask: i64 = 0
        let cal: i64 = g_n_i0[node]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let nid = mod_resolve_local_sym(cur_mod, g_n_sym0[cal])
            if nid >= 0 && g_n_kind[nid] == NK_FN {
                let fm = g_fn_abort_mask.get_or(nid, 0)
                mask = mask | (fm & ~handled_mask)
            }
        }
        mask = mask | el_scan_body_abort_mask(cal, cur_mod, handled_mask)
        var i: i64 = 0
        while i < ast_clen(node) {
            mask = mask | el_scan_body_abort_mask(g_n_i0[ast_child(node, i)], cur_mod, handled_mask)
            i += 1
        }
        return mask
    }
    if k == NK_BLOCK {
        var mask: i64 = 0
        var i: i64 = 0
        while i < ast_clen(node) {
            mask = mask | el_scan_body_abort_mask(ast_child(node, i), cur_mod, handled_mask)
            i += 1
        }
        return mask | el_scan_body_abort_mask(g_n_i0[node], cur_mod, handled_mask)
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR { return el_scan_body_abort_mask(g_n_i1[node], cur_mod, handled_mask) }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW ||
       k == NK_BREAK || k == NK_TRY || k == NK_COMPTIME || k == NK_LOOP ||
       k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS
    {
        return el_scan_body_abort_mask(g_n_i0[node], cur_mod, handled_mask)
    }
    if k == NK_UNARY { return el_scan_body_abort_mask(g_n_i1[node], cur_mod, handled_mask) }
    if k == NK_BINARY || k == NK_ASSIGN {
        return el_scan_body_abort_mask(g_n_i1[node], cur_mod, handled_mask) |
               el_scan_body_abort_mask(g_n_i2[node], cur_mod, handled_mask)
    }
    if k == NK_IF {
        return el_scan_body_abort_mask(g_n_i0[node], cur_mod, handled_mask) |
               el_scan_body_abort_mask(g_n_i1[node], cur_mod, handled_mask) |
               el_scan_body_abort_mask(g_n_i2[node], cur_mod, handled_mask)
    }
    if k == NK_WHILE || k == NK_FOR || k == NK_CATCH || k == NK_INDEX || k == NK_RANGE ||
       k == NK_STMT_ASSERT || k == NK_STMT_CHECK
    {
        return el_scan_body_abort_mask(g_n_i0[node], cur_mod, handled_mask) |
               el_scan_body_abort_mask(g_n_i1[node], cur_mod, handled_mask)
    }
    if k == NK_MATCH {
        var mask = el_scan_body_abort_mask(g_n_i0[node], cur_mod, handled_mask)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arm = ast_child(node, i)
            mask = mask | el_scan_body_abort_mask(g_n_i1[arm], cur_mod, handled_mask)
            mask = mask | el_scan_body_abort_mask(g_n_i2[arm], cur_mod, handled_mask)
            i += 1
        }
        return mask
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR {
        var mask: i64 = 0
        var i: i64 = 0
        while i < ast_clen(node) {
            let ch = ast_child(node, i)
            let ev = if g_n_kind[ch] == NK_ARG { g_n_i0[ch] } else { ch }
            mask = mask | el_scan_body_abort_mask(ev, cur_mod, handled_mask)
            i += 1
        }
        return mask
    }
    0
}

fn el_propagate_fn_aborts(mod_node: i64) {
    if g_el_any_abort == 0 { return }
    var user_fns = Vec.with_capacity(64)
    let n = ast_clen(mod_node)
    var i: i64 = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let mid: i64 = g_n_mod[it]
        if g_mod_is_std[mid] == 0 {
            let k: i64 = g_n_kind[it]
            if k == NK_FN && g_n_i2[it] >= 0 && !(mid == 0 && g_n_sym0[it] == SYM_MAIN) {
                user_fns.push(it)
            } else if k == NK_IMPL {
                var j: i64 = 0
                while j < ast_clen(it) {
                    let mf = ast_child(it, j)
                    if g_n_kind[mf] == NK_FN && g_n_i2[mf] >= 0 { user_fns.push(mf) }
                    j += 1
                }
            }
        }
        i += 1
    }

    // Seed from `with Effect` clauses
    var all_abort_bits: i64 = 0
    var ei: i64 = 0
    while ei < g_eff_node.len() {
        if g_eff_can_abort[ei] != 0 { all_abort_bits = all_abort_bits | el_eff_bit(ei) }
        ei += 1
    }
    i = 0
    while i < user_fns.len() {
        let f: i64 = user_fns[i]
        let fmod: i64 = g_n_mod[f]
        var mask: i64 = 0
        var ci: i64 = 0
        while ci < ast_clen(f) {
            let ch = ast_child(f, ci)
            if g_n_kind[ch] == NK_CLAUSE_EFF {
                let esym: i64 = g_n_sym0[ch]
                if esym == SYM_ALL || esym == SYM_IO {
                    mask = mask | all_abort_bits
                } else {
                    let eid = el_resolve_eff_in(fmod, esym)
                    if eid >= 0 && g_eff_can_abort[eid] != 0 {
                        mask = mask | el_eff_bit(eid)
                    }
                }
            }
            ci += 1
        }
        if mask != 0 { g_fn_abort_mask.insert(f, mask) }
        i += 1
    }

    // Fixed-point call-graph propagation
    var changed = true
    var iter: i64 = 0
    while changed && iter < 16 {
        changed = false
        iter += 1
        i = 0
        while i < user_fns.len() {
            let f: i64 = user_fns[i]
            let prev = g_fn_abort_mask.get_or(f, 0)
            let next = prev | el_scan_body_abort_mask(g_n_i2[f], g_n_mod[f], 0)
            if next != prev {
                g_fn_abort_mask.insert(f, next)
                changed = true
            }
            i += 1
        }
    }

    // Mark abort-propagating functions with `throws i64` if not already throwing
    let saved_mod = g_cur_parse_mod
    i = 0
    while i < user_fns.len() {
        let f: i64 = user_fns[i]
        if g_fn_abort_mask.get_or(f, 0) != 0 && g_n_i3[f] < 0 {
            g_cur_parse_mod = g_n_mod[f]
            g_n_i3[f] = el_mk_ty_path(ES_I64, g_n_start[f], g_n_end[f])
        }
        i += 1
    }
    g_cur_parse_mod = saved_mod
}

// ---------------------------------------------------------------------------
// Generate Per-Effect Frame Struct + Scoped Dispatch Functions
// ---------------------------------------------------------------------------
fn el_build_op_fn_type(op_fn: i64, st: i64, en: i64) -> i64 {
    let rty: i64 = g_n_i1[op_fn]
    let cb_ret = if el_ty_kind(rty) == 0 {
        el_mk_ty_path(ES_I64, st, en)
    } else {
        el_clone_type(rty, st, en)
    }
    let fty = ast_new_sym(NK_TY_FN, st, en, cb_ret, 0, 0, 0, 0, 0)
    var ptys = Vec.with_capacity(4)
    var i: i64 = 0
    while i < ast_clen(op_fn) {
        let ch = ast_child(op_fn, i)
        if g_n_kind[ch] == NK_PARAM {
            let pt = g_n_i1[ch]
            if pt >= 0 { ptys.push(el_clone_type(pt, st, en)) }
            else { ptys.push(el_mk_ty_path(ES_I64, st, en)) }
        }
        i += 1
    }
    ast_set_children(fty, ptys)
    fty
}

fn el_name_is_host_spelling(n: str) -> bool {
    str.eq(n, "fs.Read") || str.eq(n, "fs.Write") || str.eq(n, "net.Listen") ||
        str.eq(n, "net.Http") || str.eq(n, "net.Tcp") || str.eq(n, "Clock") ||
        str.eq(n, "Env") || str.eq(n, "Process") || str.eq(n, "Db") ||
        str.eq(n, "IO") || str.eq(n, "All") || str.eq(n, "Stdio") ||
        str.eq(n, "Async") || str.eq(n, "Net")
}

fn el_note_eff_auth(eid: i64, esym: i64) {
    // A user effect that shares a host-capability spelling gets its own identity.
    // Handling it must not satisfy Clock.now, Env, or any other host requirement.
    if el_name_is_host_spelling(sym_str(esym)) {
        let a = sym_intern_str(str.concat("__effid_", str.from_i64(eid)))
        g_eff_auth_sym.push(a)
        g_eff_auth_src.insert(a, esym)
    } else {
        g_eff_auth_sym.push(esym)
    }
}

fn el_eff_auth_sym(eid: i64) -> i64 {
    if eid < 0 || eid >= g_eff_auth_sym.len() { return 0 }
    g_eff_auth_sym[eid]
}

// True when `sym` is the resolved identity of a declared user effect.
pub fn el_is_user_effect_auth(sym: i64) -> bool {
    if sym <= 0 || g_el_inited == 0 { return false }
    if g_eff_auth_src.get_or(sym, 0) != 0 { return true }
    var i: i64 = 0
    while i < g_eff_auth_sym.len() {
        if g_eff_auth_sym[i] == sym { return true }
        i += 1
    }
    false
}

pub fn el_effect_display_sym(sym: i64) -> i64 {
    if g_el_inited == 0 { return sym }
    let src = g_eff_auth_src.get_or(sym, 0)
    if src != 0 { return src }
    sym
}

// Function rows and call boundaries compare this identity, not the bare spelling.
// A user effect that shares a host-capability name stays distinct from that capability.
pub fn el_resolved_clause_sym(cur_mod: i64, sym: i64) -> i64 {
    if sym <= 0 || g_el_inited == 0 { return sym }
    if g_eff_auth_src.get_or(sym, 0) != 0 { return sym }
    if !el_name_is_host_spelling(sym_str(sym)) { return sym }
    let eid = el_resolve_local_eff_in(cur_mod, sym)
    if eid < 0 { return sym }
    let auth = el_eff_auth_sym(eid)
    if auth != 0 { return auth }
    sym
}

fn el_generate_effect_items(eid: i64) {
    let enode: i64 = g_eff_node[eid]
    let emod: i64 = g_eff_mod[eid]
    let esym: i64 = g_eff_sym[eid]
    let fsym: i64 = g_eff_frame_sym[eid]
    let st: i64 = g_n_start[enode]
    let en: i64 = g_n_end[enode]

    let saved_mod = g_cur_parse_mod
    g_cur_parse_mod = emod
    el_ensure_rt_imports(emod)

    // 1. Frame struct: `pub struct __EffFrame_<id>_<Name> { pub prev: i64, pub h_<op>: fn(...) -> ..., ... }`
    let ost: i64 = g_eff_op_start[eid]
    let olen: i64 = g_eff_op_len[eid]
    var fields = Vec.with_capacity(olen + 1)
    fields.push(ast_new_sym(NK_FIELD, st, en, el_mk_ty_path(ES_I64, st, en), 1, 0, 0, ES_PREV, 0))
    var oi: i64 = 0
    while oi < olen {
        let op_fn: i64 = g_op_node[ost + oi]
        let fty = el_build_op_fn_type(op_fn, st, en)
        fields.push(ast_new_sym(NK_FIELD, st, en, fty, 1, 0, 0, g_op_field_sym[ost + oi], 0))
        oi += 1
    }
    let snode = ast_new_sym(NK_STRUCT, st, en, STRUCT_PUB, 0, 0, 0, fsym, 0)
    ast_set_children(snode, fields)
    mod_register_def_sym(emod, fsym, snode, 1)
    g_el_extra_items.push(snode)

    // 2. Dispatch function per op: `pub fn __eff_disp_<id>_<op>(...) -> Ret [throws i64] with <Eff>`
    oi = 0
    while oi < olen {
        let oidx = ost + oi
        let op_fn: i64 = g_op_node[oidx]
        let op_sym: i64 = g_op_sym[oidx]
        let dsym: i64 = g_op_disp_sym[oidx]
        let f_field_sym: i64 = g_op_field_sym[oidx]
        let op_is_ab: bool = g_op_is_abort[oidx] != 0
        let op_can_ab: bool = g_op_can_abort[oidx] != 0
        let op_is_ctl: bool = g_op_is_ctl[oidx] != 0
        let orig_ret: i64 = g_n_i1[op_fn]
        let ret_k = el_ty_kind(orig_ret)

        var fn_kids = Vec.with_capacity(8)
        var call_args = Vec.with_capacity(4)
        var pi: i64 = 0
        var pnum: i64 = 0
        while pi < ast_clen(op_fn) {
            let ch = ast_child(op_fn, pi)
            if g_n_kind[ch] == NK_PARAM {
                var psym: i64 = g_n_sym0[ch]
                if psym <= 0 || psym == SYM_UNDERSCORE {
                    psym = sym_intern_str(str.concat("__eff_p", str.from_i64(pnum)))
                }
                let pty = if g_n_i1[ch] >= 0 { el_clone_type(g_n_i1[ch], st, en) } else { el_mk_ty_path(ES_I64, st, en) }
                fn_kids.push(ast_new_sym(NK_PARAM, st, en, PM_READ, pty, 0, 0, psym, 0))
                call_args.push(el_mk_arg(el_mk_path(psym, st, en), st, en))
                pnum += 1
            }
            pi += 1
        }
        // Attach `with <Eff>` clause so checker enforces effect discipline at all call sites!
        let auth = el_eff_auth_sym(eid)
        fn_kids.push(ast_new_sym(NK_CLAUSE_EFF, st, en, el_mk_ty_path(auth, st, en), 0, 0, 0, auth, 0))

        if op_is_ctl {
            // One-shot delimited continuation suspend: `eff_rt_ctl_perform(eid, oi, a0, a1, a2, a3)`
            var pargs = Vec.with_capacity(6)
            pargs.push(el_mk_arg(el_mk_int(eid, st, en), st, en))
            pargs.push(el_mk_arg(el_mk_int(oi, st, en), st, en))
            var ai: i64 = 0
            while ai < 4 {
                if ai < call_args.len() {
                    let av: i64 = g_n_i0[call_args[ai]]
                    pargs.push(el_mk_arg(el_mk_cast(av, el_mk_ty_path(ES_I64, st, en), st, en), st, en))
                } else {
                    pargs.push(el_mk_arg(el_mk_int(0, st, en), st, en))
                }
                ai += 1
            }
            let pcall = el_mk_call(ES_CTL_PERFORM, pargs, st, en)
            var cstmts = Vec.with_capacity(2)
            var ctail: i64 = -1
            var cret: i64 = -1
            if ret_k == 0 {
                cstmts.push(el_mk_let(SYM_UNDERSCORE, -1, pcall, false, st, en))
            } else {
                cret = el_clone_type(orig_ret, st, en)
                if ret_k == 1 { ctail = pcall }
                else if ret_k == 3 { ctail = el_mk_binary(BOP_NE, pcall, el_mk_int(0, st, en), st, en) }
                else { ctail = el_mk_cast(pcall, el_clone_type(orig_ret, st, en), st, en) }
            }
            let cblk = el_mk_block(cstmts, ctail, st, en)
            let cfn = ast_new_sym(NK_FN, st, en, FN_PUB | FN_CTL, cret, cblk, -1, dsym, 0)
            ast_set_children(cfn, fn_kids)
            mod_register_def_sym(emod, dsym, cfn, 1)
            g_el_extra_items.push(cfn)
            oi += 1
            continue
        }

        let raw_sym = sym_intern_str("__eff_raw")
        let fr_sym = sym_intern_str("__eff_fr")
        let cb_sym = sym_intern_str("__eff_cb")
        let res_sym = sym_intern_str("__eff_res")

        var bstmts = Vec.with_capacity(10)
        // let __eff_raw: i64 = eff_rt_get(eid)
        bstmts.push(el_mk_let(raw_sym, el_mk_ty_path(ES_I64, st, en),
            el_mk_call1(ES_EFF_GET, el_mk_int(eid, st, en), st, en), false, st, en))
        // if __eff_raw == 0 { eff_rt_unhandled("Eff.op") }
        let un_lbl = str.concat(sym_str(esym), str.concat(".", sym_str(op_sym)))
        var un_stmts = Vec.with_capacity(1)
        un_stmts.push(el_mk_stmt_expr(el_mk_call1(ES_EFF_UNHANDLED, el_mk_str(un_lbl, st, en), st, en), st, en))
        let un_if = el_mk_if(
            el_mk_binary(BOP_EQ, el_mk_path(raw_sym, st, en), el_mk_int(0, st, en), st, en),
            el_mk_block(un_stmts, -1, st, en), -1, st, en
        )
        bstmts.push(el_mk_stmt_expr(un_if, st, en))
        // let __eff_fr: __EffFrame = __eff_raw as __EffFrame
        bstmts.push(el_mk_let(fr_sym, el_mk_ty_path(fsym, st, en),
            el_mk_cast(el_mk_path(raw_sym, st, en), el_mk_ty_path(fsym, st, en), st, en), false, st, en))
        // let __eff_cb: fn(...) -> ... = __eff_fr.h_<op>
        let cb_ty = el_build_op_fn_type(op_fn, st, en)
        bstmts.push(el_mk_let(cb_sym, cb_ty,
            el_mk_field_access(el_mk_path(fr_sym, st, en), f_field_sym, st, en), false, st, en))
        // Deep-handler middleware semantics: expose enclosing `prev` while handler runs, restore on exit!
        let push_prev = el_mk_call2(ES_EFF_PUSH, el_mk_int(eid, st, en),
            el_mk_field_access(el_mk_path(fr_sym, st, en), ES_PREV, st, en), st, en)
        bstmts.push(el_mk_let(SYM_UNDERSCORE, -1, push_prev, false, st, en))
        bstmts.push(el_mk_defer(el_mk_call2(ES_EFF_POP, el_mk_int(eid, st, en), el_mk_path(raw_sym, st, en), st, en), st, en))

        let cb_call = el_mk_call(cb_sym, call_args, st, en)
        var tail: i64 = -1
        var disp_ret: i64 = -1
        var disp_throws: i64 = -1

        if op_can_ab {
            disp_throws = el_mk_ty_path(ES_I64, st, en)
        }
        if op_is_ab {
            disp_ret = if ret_k == 0 {
                ast_new_sym(NK_TY_NEVER, st, en, 0, 0, 0, 0, 0, 0)
            } else {
                el_clone_type(orig_ret, st, en)
            }
            bstmts.push(el_mk_let(SYM_UNDERSCORE, -1, cb_call, false, st, en))
            tail = el_mk_throw(el_mk_int(0, st, en), st, en)
        } else if op_can_ab {
            if ret_k == 0 {
                disp_ret = -1
                bstmts.push(el_mk_let(SYM_UNDERSCORE, -1, cb_call, false, st, en))
                var th_stmts = Vec.with_capacity(1)
                th_stmts.push(el_mk_stmt_expr(el_mk_throw(el_mk_int(0, st, en), st, en), st, en))
                let ab_if = el_mk_if(
                    el_mk_binary(BOP_NE, el_mk_call0(ES_EFF_IS_ABORTING, st, en), el_mk_int(0, st, en), st, en),
                    el_mk_block(th_stmts, -1, st, en), -1, st, en
                )
                bstmts.push(el_mk_stmt_expr(ab_if, st, en))
            } else {
                disp_ret = el_clone_type(orig_ret, st, en)
                bstmts.push(el_mk_let(res_sym, el_clone_type(orig_ret, st, en), cb_call, false, st, en))
                var th_stmts = Vec.with_capacity(1)
                th_stmts.push(el_mk_stmt_expr(el_mk_throw(el_mk_int(0, st, en), st, en), st, en))
                let ab_if = el_mk_if(
                    el_mk_binary(BOP_NE, el_mk_call0(ES_EFF_IS_ABORTING, st, en), el_mk_int(0, st, en), st, en),
                    el_mk_block(th_stmts, -1, st, en), -1, st, en
                )
                bstmts.push(el_mk_stmt_expr(ab_if, st, en))
                tail = el_mk_path(res_sym, st, en)
            }
        } else {
            if ret_k == 0 {
                disp_ret = -1
                bstmts.push(el_mk_let(SYM_UNDERSCORE, -1, cb_call, false, st, en))
            } else {
                disp_ret = el_clone_type(orig_ret, st, en)
                tail = cb_call
            }
        }

        let body = el_mk_block(bstmts, tail, st, en)
        let dfn = ast_new_sym(NK_FN, st, en, FN_PUB | (g_n_i0[op_fn] & FN_CTL), disp_ret, body, disp_throws, dsym, 0)
        ast_set_children(dfn, fn_kids)
        mod_register_def_sym(emod, dsym, dfn, 1)
        g_el_extra_items.push(dfn)
        oi += 1
    }
    g_cur_parse_mod = saved_mod
}

// ---------------------------------------------------------------------------
// Variable-to-Field Rewriter & Outer-Mutation Scanner
// ---------------------------------------------------------------------------
fn el_pat_add_shadow(pat: i64, mut sh: HashMap, mut added: Vec) {
    if pat < 0 { return }
    let pk: i64 = g_n_kind[pat]
    if pk == NK_PAT_IDENT {
        let s: i64 = g_n_sym0[pat]
        if s > 0 && s != SYM_UNDERSCORE && !sh.contains(s) {
            sh.insert(s, 1)
            added.push(s)
        }
        return
    }
    var i: i64 = 0
    while i < ast_clen(pat) {
        el_pat_add_shadow(ast_child(pat, i), mut sh, mut added)
        i += 1
    }
}

fn el_pop_shadows(mut sh: HashMap, mut added: Vec, mark: i64) {
    while added.len() > mark {
        let s: i64 = added.pop()
        let _ = sh.remove(s)
    }
}

fn el_root_ident_sym(e: i64) -> i64 {
    if e < 0 { return 0 }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH { return g_n_sym0[e] }
    if k == NK_UNARY && (g_n_i0[e] == UOP_MUT || g_n_i0[e] == UOP_TAKE) {
        return el_root_ident_sym(g_n_i1[e])
    }
    0
}

fn el_collect_assigned_syms(node: i64, mut sh: HashMap, mut added: Vec, mut out_syms: Vec, mut out_seen: HashMap) {
    if node < 0 { return }
    let k: i64 = g_n_kind[node]
    if k == NK_ASSIGN {
        let target: i64 = g_n_i1[node]
        let rs = el_root_ident_sym(target)
        if rs > 0 && !sh.contains(rs) && !out_seen.contains(rs) {
            out_seen.insert(rs, 1)
            out_syms.push(rs)
        }
        el_collect_assigned_syms(target, mut sh, mut added, mut out_syms, mut out_seen)
        el_collect_assigned_syms(g_n_i2[node], mut sh, mut added, mut out_syms, mut out_seen)
        return
    }
    if k == NK_BLOCK {
        let mark = added.len()
        var i: i64 = 0
        while i < ast_clen(node) {
            let st = ast_child(node, i)
            let sk: i64 = g_n_kind[st]
            if sk == NK_STMT_LET || sk == NK_STMT_VAR {
                el_collect_assigned_syms(g_n_i1[st], mut sh, mut added, mut out_syms, mut out_seen)
                let pat: i64 = g_n_i3[st]
                if pat >= 0 { el_pat_add_shadow(pat, mut sh, mut added) }
                else {
                    let bs: i64 = g_n_sym0[st]
                    if bs > 0 && bs != SYM_UNDERSCORE && !sh.contains(bs) {
                        sh.insert(bs, 1)
                        added.push(bs)
                    }
                }
            } else {
                el_collect_assigned_syms(st, mut sh, mut added, mut out_syms, mut out_seen)
            }
            i += 1
        }
        el_collect_assigned_syms(g_n_i0[node], mut sh, mut added, mut out_syms, mut out_seen)
        el_pop_shadows(mut sh, mut added, mark)
        return
    }
    if k == NK_FOR {
        el_collect_assigned_syms(g_n_i0[node], mut sh, mut added, mut out_syms, mut out_seen)
        let mark = added.len()
        let vs: i64 = g_n_sym0[node]
        if vs > 0 && vs != SYM_UNDERSCORE && !sh.contains(vs) { sh.insert(vs, 1); added.push(vs) }
        el_collect_assigned_syms(g_n_i1[node], mut sh, mut added, mut out_syms, mut out_seen)
        el_pop_shadows(mut sh, mut added, mark)
        return
    }
    if k == NK_CLOSURE {
        let mark = added.len()
        var i: i64 = 0
        while i < ast_clen(node) {
            let ps: i64 = g_n_sym0[ast_child(node, i)]
            if ps > 0 && ps != SYM_UNDERSCORE && !sh.contains(ps) { sh.insert(ps, 1); added.push(ps) }
            i += 1
        }
        el_collect_assigned_syms(g_n_i0[node], mut sh, mut added, mut out_syms, mut out_seen)
        el_pop_shadows(mut sh, mut added, mark)
        return
    }
    if k == NK_CATCH {
        el_collect_assigned_syms(g_n_i0[node], mut sh, mut added, mut out_syms, mut out_seen)
        let mark = added.len()
        let bs: i64 = g_n_sym0[node]
        if bs > 0 && bs != SYM_UNDERSCORE && !sh.contains(bs) { sh.insert(bs, 1); added.push(bs) }
        el_collect_assigned_syms(g_n_i1[node], mut sh, mut added, mut out_syms, mut out_seen)
        el_pop_shadows(mut sh, mut added, mark)
        return
    }
    if k == NK_MATCH {
        el_collect_assigned_syms(g_n_i0[node], mut sh, mut added, mut out_syms, mut out_seen)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arm = ast_child(node, i)
            let mark = added.len()
            el_pat_add_shadow(g_n_i0[arm], mut sh, mut added)
            el_collect_assigned_syms(g_n_i1[arm], mut sh, mut added, mut out_syms, mut out_seen)
            el_collect_assigned_syms(g_n_i2[arm], mut sh, mut added, mut out_syms, mut out_seen)
            el_pop_shadows(mut sh, mut added, mark)
            i += 1
        }
        return
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        el_collect_assigned_syms(g_n_i0[node], mut sh, mut added, mut out_syms, mut out_seen)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arg = ast_child(node, i)
            let av: i64 = g_n_i0[arg]
            if g_n_i1[arg] == PM_MUT {
                let rs = el_root_ident_sym(av)
                if rs > 0 && !sh.contains(rs) && !out_seen.contains(rs) {
                    out_seen.insert(rs, 1)
                    out_syms.push(rs)
                }
            }
            el_collect_assigned_syms(av, mut sh, mut added, mut out_syms, mut out_seen)
            i += 1
        }
        return
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW ||
       k == NK_BREAK || k == NK_TRY || k == NK_COMPTIME || k == NK_LOOP ||
       k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS || k == NK_WITH
    {
        el_collect_assigned_syms(g_n_i0[node], mut sh, mut added, mut out_syms, mut out_seen)
        return
    }
    if k == NK_HANDLE {
        el_collect_assigned_syms(g_n_i0[node], mut sh, mut added, mut out_syms, mut out_seen)
        var i: i64 = 0
        while i < ast_clen(node) {
            let h = ast_child(node, i)
            var j: i64 = 0
            while j < ast_clen(h) {
                let ch = ast_child(h, j)
                if g_n_kind[ch] == NK_FN {
                    let mark = added.len()
                    var pi: i64 = 0
                    while pi < ast_clen(ch) {
                        let p = ast_child(ch, pi)
                        if g_n_kind[p] == NK_PARAM {
                            let ps: i64 = g_n_sym0[p]
                            if ps > 0 && !sh.contains(ps) { sh.insert(ps, 1); added.push(ps) }
                        }
                        pi += 1
                    }
                    el_collect_assigned_syms(g_n_i2[ch], mut sh, mut added, mut out_syms, mut out_seen)
                    el_pop_shadows(mut sh, mut added, mark)
                }
                j += 1
            }
            i += 1
        }
        return
    }
    if k == NK_UNARY {
        if g_n_i0[node] == UOP_MUT {
            let rs = el_root_ident_sym(g_n_i1[node])
            if rs > 0 && !sh.contains(rs) && !out_seen.contains(rs) {
                out_seen.insert(rs, 1)
                out_syms.push(rs)
            }
        }
        el_collect_assigned_syms(g_n_i1[node], mut sh, mut added, mut out_syms, mut out_seen)
        return
    }
    if k == NK_BINARY {
        el_collect_assigned_syms(g_n_i1[node], mut sh, mut added, mut out_syms, mut out_seen)
        el_collect_assigned_syms(g_n_i2[node], mut sh, mut added, mut out_syms, mut out_seen)
        return
    }
    if k == NK_IF {
        el_collect_assigned_syms(g_n_i0[node], mut sh, mut added, mut out_syms, mut out_seen)
        el_collect_assigned_syms(g_n_i1[node], mut sh, mut added, mut out_syms, mut out_seen)
        el_collect_assigned_syms(g_n_i2[node], mut sh, mut added, mut out_syms, mut out_seen)
        return
    }
    if k == NK_WHILE || k == NK_INDEX || k == NK_RANGE || k == NK_STMT_ASSERT || k == NK_STMT_CHECK {
        el_collect_assigned_syms(g_n_i0[node], mut sh, mut added, mut out_syms, mut out_seen)
        el_collect_assigned_syms(g_n_i1[node], mut sh, mut added, mut out_syms, mut out_seen)
        return
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR {
        var i: i64 = 0
        while i < ast_clen(node) {
            let ch = ast_child(node, i)
            let ev = if g_n_kind[ch] == NK_ARG { g_n_i0[ch] } else { ch }
            el_collect_assigned_syms(ev, mut sh, mut added, mut out_syms, mut out_seen)
            i += 1
        }
    }
}

fn el_rewrite_syms(node: i64, base_map: HashMap, field_map: HashMap, mut sh: HashMap, mut added: Vec) -> i64 {
    if node < 0 { return -1 }
    let k: i64 = g_n_kind[node]
    if k == NK_PATH {
        let s: i64 = g_n_sym0[node]
        if s > 0 && !sh.contains(s) && base_map.contains(s) {
            let bsym = base_map.get_or(s, 0)
            let fsym = field_map.get_or(s, 0)
            let st: i64 = g_n_start[node]
            let en: i64 = g_n_end[node]
            return el_mk_field_access(el_mk_path(bsym, st, en), fsym, st, en)
        }
        return node
    }
    if k == NK_BLOCK {
        let mark = added.len()
        let cs: i64 = g_n_cstart[node]
        let n: i64 = g_n_clen[node]
        var i: i64 = 0
        while i < n {
            let st = g_ch[cs + i]
            let sk: i64 = g_n_kind[st]
            if sk == NK_STMT_LET || sk == NK_STMT_VAR {
                g_n_i1[st] = el_rewrite_syms(g_n_i1[st], base_map, field_map, mut sh, mut added)
                let pat: i64 = g_n_i3[st]
                if pat >= 0 { el_pat_add_shadow(pat, mut sh, mut added) }
                else {
                    let bs: i64 = g_n_sym0[st]
                    if bs > 0 && bs != SYM_UNDERSCORE && !sh.contains(bs) {
                        sh.insert(bs, 1)
                        added.push(bs)
                    }
                }
            } else {
                g_ch[cs + i] = el_rewrite_syms(st, base_map, field_map, mut sh, mut added)
            }
            i += 1
        }
        g_n_i0[node] = el_rewrite_syms(g_n_i0[node], base_map, field_map, mut sh, mut added)
        el_pop_shadows(mut sh, mut added, mark)
        return node
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        g_n_i1[node] = el_rewrite_syms(g_n_i1[node], base_map, field_map, mut sh, mut added)
        return node
    }
    if k == NK_FOR {
        g_n_i0[node] = el_rewrite_syms(g_n_i0[node], base_map, field_map, mut sh, mut added)
        let mark = added.len()
        let vs: i64 = g_n_sym0[node]
        if vs > 0 && vs != SYM_UNDERSCORE && !sh.contains(vs) { sh.insert(vs, 1); added.push(vs) }
        g_n_i1[node] = el_rewrite_syms(g_n_i1[node], base_map, field_map, mut sh, mut added)
        el_pop_shadows(mut sh, mut added, mark)
        return node
    }
    if k == NK_CLOSURE {
        let mark = added.len()
        var i: i64 = 0
        while i < ast_clen(node) {
            let ps: i64 = g_n_sym0[ast_child(node, i)]
            if ps > 0 && ps != SYM_UNDERSCORE && !sh.contains(ps) { sh.insert(ps, 1); added.push(ps) }
            i += 1
        }
        g_n_i0[node] = el_rewrite_syms(g_n_i0[node], base_map, field_map, mut sh, mut added)
        el_pop_shadows(mut sh, mut added, mark)
        return node
    }
    if k == NK_CATCH {
        g_n_i0[node] = el_rewrite_syms(g_n_i0[node], base_map, field_map, mut sh, mut added)
        let mark = added.len()
        let bs: i64 = g_n_sym0[node]
        if bs > 0 && bs != SYM_UNDERSCORE && !sh.contains(bs) { sh.insert(bs, 1); added.push(bs) }
        g_n_i1[node] = el_rewrite_syms(g_n_i1[node], base_map, field_map, mut sh, mut added)
        el_pop_shadows(mut sh, mut added, mark)
        return node
    }
    if k == NK_MATCH {
        g_n_i0[node] = el_rewrite_syms(g_n_i0[node], base_map, field_map, mut sh, mut added)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arm = ast_child(node, i)
            let mark = added.len()
            el_pat_add_shadow(g_n_i0[arm], mut sh, mut added)
            g_n_i1[arm] = el_rewrite_syms(g_n_i1[arm], base_map, field_map, mut sh, mut added)
            g_n_i2[arm] = el_rewrite_syms(g_n_i2[arm], base_map, field_map, mut sh, mut added)
            el_pop_shadows(mut sh, mut added, mark)
            i += 1
        }
        return node
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        g_n_i0[node] = el_rewrite_syms(g_n_i0[node], base_map, field_map, mut sh, mut added)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arg = ast_child(node, i)
            g_n_i0[arg] = el_rewrite_syms(g_n_i0[arg], base_map, field_map, mut sh, mut added)
            i += 1
        }
        return node
    }
    if k == NK_WITH {
        let cs: i64 = g_n_cstart[node]
        let n: i64 = g_n_clen[node]
        var i: i64 = 0
        while i < n {
            g_ch[cs + i] = el_rewrite_syms(g_ch[cs + i], base_map, field_map, mut sh, mut added)
            i += 1
        }
        g_n_i0[node] = el_rewrite_syms(g_n_i0[node], base_map, field_map, mut sh, mut added)
        return node
    }
    if k == NK_HANDLE {
        g_n_i0[node] = el_rewrite_syms(g_n_i0[node], base_map, field_map, mut sh, mut added)
        var i: i64 = 0
        while i < ast_clen(node) {
            let h = ast_child(node, i)
            if g_n_i2[h] != 0 {
                g_n_i1[h] = el_rewrite_syms(g_n_i1[h], base_map, field_map, mut sh, mut added)
            } else {
                var j: i64 = 0
                while j < ast_clen(h) {
                    let ch = ast_child(h, j)
                    if g_n_kind[ch] == NK_FN {
                        let mark = added.len()
                        var pi: i64 = 0
                        while pi < ast_clen(ch) {
                            let p = ast_child(ch, pi)
                            if g_n_kind[p] == NK_PARAM {
                                let ps: i64 = g_n_sym0[p]
                                if ps > 0 && !sh.contains(ps) { sh.insert(ps, 1); added.push(ps) }
                            }
                            pi += 1
                        }
                        g_n_i2[ch] = el_rewrite_syms(g_n_i2[ch], base_map, field_map, mut sh, mut added)
                        el_pop_shadows(mut sh, mut added, mark)
                    } else if g_n_kind[ch] == NK_STMT_VAR || g_n_kind[ch] == NK_STMT_LET {
                        g_n_i1[ch] = el_rewrite_syms(g_n_i1[ch], base_map, field_map, mut sh, mut added)
                    }
                    j += 1
                }
            }
            i += 1
        }
        return node
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW ||
       k == NK_BREAK || k == NK_TRY || k == NK_COMPTIME || k == NK_LOOP ||
       k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS ||
       k == NK_VATTR || k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP ||
       k == NK_VNODE_CODE || k == NK_VNODE_STMT
    {
        g_n_i0[node] = el_rewrite_syms(g_n_i0[node], base_map, field_map, mut sh, mut added)
        return node
    }
    if k == NK_UNARY {
        g_n_i1[node] = el_rewrite_syms(g_n_i1[node], base_map, field_map, mut sh, mut added)
        return node
    }
    if k == NK_BINARY || k == NK_ASSIGN {
        g_n_i1[node] = el_rewrite_syms(g_n_i1[node], base_map, field_map, mut sh, mut added)
        g_n_i2[node] = el_rewrite_syms(g_n_i2[node], base_map, field_map, mut sh, mut added)
        return node
    }
    if k == NK_IF {
        g_n_i0[node] = el_rewrite_syms(g_n_i0[node], base_map, field_map, mut sh, mut added)
        g_n_i1[node] = el_rewrite_syms(g_n_i1[node], base_map, field_map, mut sh, mut added)
        g_n_i2[node] = el_rewrite_syms(g_n_i2[node], base_map, field_map, mut sh, mut added)
        return node
    }
    if k == NK_WHILE || k == NK_INDEX || k == NK_RANGE || k == NK_STMT_ASSERT || k == NK_STMT_CHECK {
        g_n_i0[node] = el_rewrite_syms(g_n_i0[node], base_map, field_map, mut sh, mut added)
        g_n_i1[node] = el_rewrite_syms(g_n_i1[node], base_map, field_map, mut sh, mut added)
        return node
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR ||
       k == NK_VIEW || k == NK_VNODE_ELEM || k == NK_VNODE_IF || k == NK_VNODE_FOR
    {
        if k == NK_VNODE_IF || k == NK_VNODE_FOR {
            g_n_i0[node] = el_rewrite_syms(g_n_i0[node], base_map, field_map, mut sh, mut added)
        }
        let cs: i64 = g_n_cstart[node]
        let n: i64 = g_n_clen[node]
        var i: i64 = 0
        while i < n {
            let ch = g_ch[cs + i]
            if k == NK_STRUCT_LIT && g_n_kind[ch] == NK_ARG {
                g_n_i0[ch] = el_rewrite_syms(g_n_i0[ch], base_map, field_map, mut sh, mut added)
            } else {
                g_ch[cs + i] = el_rewrite_syms(ch, base_map, field_map, mut sh, mut added)
            }
            i += 1
        }
    }
    node
}

// ---------------------------------------------------------------------------
// Abort Call & Abort-Fn Body Transformation
// ---------------------------------------------------------------------------
fn el_mk_set_abort_call(tok_sym: i64, val_expr: i64, ty_code: i64, st: i64, en: i64) -> i64 {
    let tok_e = el_mk_path(tok_sym, st, en)
    if val_expr < 0 || ty_code == 0 {
        return el_mk_call2(ES_EFF_SET_ABORT, tok_e, el_mk_int(0, st, en), st, en)
    }
    if ty_code == 2 { return el_mk_call2(ES_EFF_SET_ABORT_STR, tok_e, val_expr, st, en) }
    if ty_code == 3 { return el_mk_call2(ES_EFF_SET_ABORT_BOOL, tok_e, val_expr, st, en) }
    if ty_code == 4 { return el_mk_call2(ES_EFF_SET_ABORT_F64, tok_e, val_expr, st, en) }
    if ty_code == 5 {
        return el_mk_call2(ES_EFF_SET_ABORT, tok_e, el_mk_cast(val_expr, el_mk_ty_path(ES_I64, st, en), st, en), st, en)
    }
    el_mk_call2(ES_EFF_SET_ABORT, tok_e, val_expr, st, en)
}

fn el_mk_take_abort_expr(ret_ty: i64, st: i64, en: i64) -> i64 {
    let tk = el_ty_kind(ret_ty)
    if tk == 2 { return el_mk_call0(ES_EFF_TAKE_STR, st, en) }
    if tk == 3 { return el_mk_call0(ES_EFF_TAKE_BOOL, st, en) }
    if tk == 4 { return el_mk_call0(ES_EFF_TAKE_F64, st, en) }
    if tk == 5 {
        return el_mk_cast(el_mk_call0(ES_EFF_TAKE_VAL, st, en), el_clone_type(ret_ty, st, en), st, en)
    }
    el_mk_call0(ES_EFF_TAKE_VAL, st, en)
}

fn el_rewrite_abort_stmts(node: i64, tok_sym: i64, is_abort_fn: bool, ty_code: i64, cur_mod: i64) -> i64 {
    if node < 0 { return -1 }
    let k: i64 = g_n_kind[node]
    let st: i64 = g_n_start[node]
    let en: i64 = g_n_end[node]
    if k == NK_CLOSURE || k == NK_FN || k == NK_HANDLER { return node }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[node]
        if cal >= 0 && g_n_kind[cal] == NK_PATH && g_n_sym0[cal] == SYM_ABORT {
            var aval: i64 = -1
            var atc: i64 = ty_code
            if ast_clen(node) >= 1 {
                aval = g_n_i0[ast_child(node, 0)]
                if atc == 0 {
                    let inf = el_infer_expr_ty(aval, cur_mod)
                    if inf >= 0 { atc = el_ty_kind(inf) } else { atc = 1 }
                }
            }
            var bstmts = Vec.with_capacity(2)
            bstmts.push(el_mk_stmt_expr(el_mk_set_abort_call(tok_sym, aval, atc, st, en), st, en))
            bstmts.push(el_mk_stmt_expr(el_mk_return(el_mk_int(0, st, en), st, en), st, en))
            return el_mk_block(bstmts, -1, st, en)
        }
        g_n_i0[node] = el_rewrite_abort_stmts(cal, tok_sym, is_abort_fn, ty_code, cur_mod)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arg = ast_child(node, i)
            g_n_i0[arg] = el_rewrite_abort_stmts(g_n_i0[arg], tok_sym, is_abort_fn, ty_code, cur_mod)
            i += 1
        }
        return node
    }
    if k == NK_RETURN && is_abort_fn {
        let rv: i64 = g_n_i0[node]
        var bstmts = Vec.with_capacity(2)
        bstmts.push(el_mk_stmt_expr(el_mk_set_abort_call(tok_sym, rv, ty_code, st, en), st, en))
        bstmts.push(el_mk_stmt_expr(el_mk_return(el_mk_int(0, st, en), st, en), st, en))
        return el_mk_block(bstmts, -1, st, en)
    }
    if k == NK_BLOCK {
        let cs: i64 = g_n_cstart[node]
        let n: i64 = g_n_clen[node]
        var i: i64 = 0
        while i < n {
            g_ch[cs + i] = el_rewrite_abort_stmts(g_ch[cs + i], tok_sym, is_abort_fn, ty_code, cur_mod)
            i += 1
        }
        g_n_i0[node] = el_rewrite_abort_stmts(g_n_i0[node], tok_sym, is_abort_fn, ty_code, cur_mod)
        return node
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        g_n_i1[node] = el_rewrite_abort_stmts(g_n_i1[node], tok_sym, is_abort_fn, ty_code, cur_mod)
        return node
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW ||
       k == NK_BREAK || k == NK_TRY || k == NK_COMPTIME || k == NK_LOOP ||
       k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS || k == NK_WITH
    {
        g_n_i0[node] = el_rewrite_abort_stmts(g_n_i0[node], tok_sym, is_abort_fn, ty_code, cur_mod)
        return node
    }
    if k == NK_UNARY {
        g_n_i1[node] = el_rewrite_abort_stmts(g_n_i1[node], tok_sym, is_abort_fn, ty_code, cur_mod)
        return node
    }
    if k == NK_BINARY || k == NK_ASSIGN {
        g_n_i1[node] = el_rewrite_abort_stmts(g_n_i1[node], tok_sym, is_abort_fn, ty_code, cur_mod)
        g_n_i2[node] = el_rewrite_abort_stmts(g_n_i2[node], tok_sym, is_abort_fn, ty_code, cur_mod)
        return node
    }
    if k == NK_IF {
        g_n_i0[node] = el_rewrite_abort_stmts(g_n_i0[node], tok_sym, is_abort_fn, ty_code, cur_mod)
        g_n_i1[node] = el_rewrite_abort_stmts(g_n_i1[node], tok_sym, is_abort_fn, ty_code, cur_mod)
        g_n_i2[node] = el_rewrite_abort_stmts(g_n_i2[node], tok_sym, is_abort_fn, ty_code, cur_mod)
        return node
    }
    if k == NK_WHILE || k == NK_FOR || k == NK_CATCH || k == NK_INDEX || k == NK_RANGE ||
       k == NK_STMT_ASSERT || k == NK_STMT_CHECK
    {
        g_n_i0[node] = el_rewrite_abort_stmts(g_n_i0[node], tok_sym, is_abort_fn, ty_code, cur_mod)
        g_n_i1[node] = el_rewrite_abort_stmts(g_n_i1[node], tok_sym, is_abort_fn, ty_code, cur_mod)
        return node
    }
    if k == NK_METHOD_CALL {
        g_n_i0[node] = el_rewrite_abort_stmts(g_n_i0[node], tok_sym, is_abort_fn, ty_code, cur_mod)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arg = ast_child(node, i)
            g_n_i0[arg] = el_rewrite_abort_stmts(g_n_i0[arg], tok_sym, is_abort_fn, ty_code, cur_mod)
            i += 1
        }
        return node
    }
    if k == NK_MATCH {
        g_n_i0[node] = el_rewrite_abort_stmts(g_n_i0[node], tok_sym, is_abort_fn, ty_code, cur_mod)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arm = ast_child(node, i)
            g_n_i1[arm] = el_rewrite_abort_stmts(g_n_i1[arm], tok_sym, is_abort_fn, ty_code, cur_mod)
            g_n_i2[arm] = el_rewrite_abort_stmts(g_n_i2[arm], tok_sym, is_abort_fn, ty_code, cur_mod)
            i += 1
        }
    }
    node
}

// ---------------------------------------------------------------------------
// Build Frame Struct Literal From Handler Methods (Shared by Named & Inline)
// ---------------------------------------------------------------------------
fn el_build_handler_method_closure(
    mfn: i64,
    op_fn: i64,
    op_is_abort: bool,
    tok_sym: i64,
    abort_ret_ty: i64,
    cur_mod: i64,
    st: i64,
    en: i64,
) -> i64 {
    let m_is_abort = op_is_abort || (g_n_i0[mfn] & FN_ABORT) != 0
    let m_has_abort_call = el_body_has_abort_call(g_n_i2[mfn])

    // Collect effect op param types for defaulting omitted handler param types
    var op_ptys = Vec.with_capacity(4)
    var i: i64 = 0
    while i < ast_clen(op_fn) {
        let ch = ast_child(op_fn, i)
        if g_n_kind[ch] == NK_PARAM { op_ptys.push(g_n_i1[ch]) }
        i += 1
    }

    // Build closure params and push into lexical scope for lowering body
    let loc_mark = g_loc_sym.len()
    var cparams = Vec.with_capacity(4)
    var pidx: i64 = 0
    i = 0
    while i < ast_clen(mfn) {
        let ch = ast_child(mfn, i)
        if g_n_kind[ch] == NK_PARAM {
            var pty: i64 = g_n_i1[ch]
            if pty < 0 && pidx < op_ptys.len() { pty = op_ptys[pidx] }
            let cpty = if pty >= 0 { el_clone_type(pty, st, en) } else { el_mk_ty_path(ES_I64, st, en) }
            let psym: i64 = g_n_sym0[ch]
            cparams.push(ast_new_sym(NK_PARAM, st, en, PM_READ, cpty, 0, 0, psym, 0))
            el_loc_push(psym, cpty, 0, if el_ty_is_memfs(cpty) { 1 } else { 0 })
            pidx += 1
        }
        i += 1
    }

    // Lower nested effects/handlers inside method body
    var body = el_lower_expr(g_n_i2[mfn], cur_mod)
    let is_expr_body = (g_n_i0[mfn] & FN_EXPR_BODY) != 0

    // Determine abort return type code
    var ab_ty = abort_ret_ty
    if ab_ty < 0 && m_is_abort {
        if g_n_i1[mfn] >= 0 { ab_ty = g_n_i1[mfn] }
        else { ab_ty = el_infer_expr_ty(body, cur_mod) }
    }
    var ab_tc = el_ty_kind(ab_ty)
    if m_is_abort && ab_tc == 0 {
        let inf = el_infer_expr_ty(body, cur_mod)
        if inf >= 0 { ab_tc = el_ty_kind(inf) }
    }

    if m_is_abort || m_has_abort_call {
        body = el_rewrite_abort_stmts(body, tok_sym, m_is_abort, ab_tc, cur_mod)
    }

    if m_is_abort {
        let av_sym = el_fresh_sym("__eff_av_")
        var wrap = Vec.with_capacity(2)
        if ab_tc == 0 {
            if !is_expr_body && g_n_kind[body] == NK_BLOCK && g_n_i0[body] < 0 {
                wrap.push(el_mk_stmt_expr(body, st, en))
            } else {
                wrap.push(el_mk_let(SYM_UNDERSCORE, -1, body, false, st, en))
            }
            wrap.push(el_mk_stmt_expr(el_mk_set_abort_call(tok_sym, -1, 0, st, en), st, en))
        } else {
            wrap.push(el_mk_let(av_sym, -1, body, false, st, en))
            wrap.push(el_mk_stmt_expr(el_mk_set_abort_call(tok_sym, el_mk_path(av_sym, st, en), ab_tc, st, en), st, en))
        }
        body = el_mk_block(wrap, el_mk_int(0, st, en), st, en)
    } else if el_ty_kind(g_n_i1[op_fn]) == 0 {
        // Void op: ensure closure block returns `0` cleanly
        var wrap = Vec.with_capacity(1)
        wrap.push(el_mk_stmt_expr(body, st, en))
        body = el_mk_block(wrap, el_mk_int(0, st, en), st, en)
    }

    el_loc_truncate(loc_mark)

    let cb_ret = if m_is_abort || el_ty_kind(g_n_i1[op_fn]) == 0 {
        el_mk_ty_path(ES_I64, st, en)
    } else {
        el_clone_type(g_n_i1[op_fn], st, en)
    }
    let cid = ast_new_sym(NK_CLOSURE, st, en, body, cb_ret, 0, 0, 0, 0)
    ast_set_children(cid, cparams)
    cid
}

fn el_build_fallback_op_expr(eid: i64, oidx: i64, prev_sym: i64, st: i64, en: i64) -> i64 {
    let op_fn: i64 = g_op_node[oidx]
    let fsym: i64 = g_eff_frame_sym[eid]
    let f_field: i64 = g_op_field_sym[oidx]
    let un_lbl = str.concat(sym_str(g_eff_sym[eid]), str.concat(".", sym_str(g_op_sym[oidx])))

    // Fallback closure if prev == 0: trap cleanly
    var cparams = Vec.with_capacity(4)
    var i: i64 = 0
    var pnum: i64 = 0
    while i < ast_clen(op_fn) {
        let ch = ast_child(op_fn, i)
        if g_n_kind[ch] == NK_PARAM {
            let psym = sym_intern_str(str.concat("__eff_up", str.from_i64(pnum)))
            let pty = if g_n_i1[ch] >= 0 { el_clone_type(g_n_i1[ch], st, en) } else { el_mk_ty_path(ES_I64, st, en) }
            cparams.push(ast_new_sym(NK_PARAM, st, en, PM_READ, pty, 0, 0, psym, 0))
            pnum += 1
        }
        i += 1
    }
    var trap_stmts = Vec.with_capacity(1)
    trap_stmts.push(el_mk_stmt_expr(el_mk_call1(ES_EFF_UNHANDLED, el_mk_str(un_lbl, st, en), st, en), st, en))
    let rty: i64 = g_n_i1[op_fn]
    let zval = if el_ty_kind(rty) == 0 { el_mk_int(0, st, en) } else { el_zero_for_ty(rty, st, en) }
    let trap_blk = el_mk_block(trap_stmts, zval, st, en)
    let cb_ret = if el_ty_kind(rty) == 0 { el_mk_ty_path(ES_I64, st, en) } else { el_clone_type(rty, st, en) }
    let trap_cl = ast_new_sym(NK_CLOSURE, st, en, trap_blk, cb_ret, 0, 0, 0, 0)
    ast_set_children(trap_cl, cparams)

    // if __eff_prev != 0 { (__eff_prev as __EffFrame).h_<op> } else { trap_cl }
    var then_empty = Vec.new()
    let fwd_expr = el_mk_field_access(
        el_mk_cast(el_mk_path(prev_sym, st, en), el_mk_ty_path(fsym, st, en), st, en),
        f_field, st, en
    )
    var else_empty = Vec.new()
    el_mk_if(
        el_mk_binary(BOP_NE, el_mk_path(prev_sym, st, en), el_mk_int(0, st, en), st, en),
        el_mk_block(then_empty, fwd_expr, st, en),
        el_mk_block(else_empty, trap_cl, st, en),
        st, en
    )
}

fn el_build_frame_lit(
    eid: i64,
    hnode: i64,
    tok_sym: i64,
    prev_sym: i64,
    abort_ret_ty: i64,
    cur_mod: i64,
    st: i64,
    en: i64,
) -> i64 {
    let fsym: i64 = g_eff_frame_sym[eid]
    let ost: i64 = g_eff_op_start[eid]
    let olen: i64 = g_eff_op_len[eid]

    var fargs = Vec.with_capacity(olen + 1)
    fargs.push(el_mk_field_arg(ES_PREV, el_mk_path(prev_sym, st, en), st, en))

    var oi: i64 = 0
    while oi < olen {
        let oidx = ost + oi
        let op_sym: i64 = g_op_sym[oidx]
        let op_fn: i64 = g_op_node[oidx]
        var found_m: i64 = -1
        var j: i64 = 0
        while j < ast_clen(hnode) {
            let ch = ast_child(hnode, j)
            if g_n_kind[ch] == NK_FN && g_n_sym0[ch] == op_sym {
                found_m = ch
                break
            }
            j += 1
        }
        var fval: i64 = -1
        if found_m >= 0 {
            fval = el_build_handler_method_closure(
                found_m, op_fn, g_op_is_abort[oidx] != 0, tok_sym, abort_ret_ty, cur_mod, st, en
            )
        } else {
            fval = el_build_fallback_op_expr(eid, oidx, prev_sym, st, en)
        }
        fargs.push(el_mk_field_arg(g_op_field_sym[oidx], fval, st, en))
        oi += 1
    }

    let slit = ast_new_sym(NK_STRUCT_LIT, st, en, 0, 0, 0, 0, fsym, 0)
    ast_set_children(slit, fargs)
    slit
}

fn el_handler_abort_info(hnode: i64, eid: i64, cur_mod: i64) -> i64 {
    // Returns type node (>=0) if handler has abort with known return type, -2 if abort with unknown/void type, -1 if no abort
    var has_ab = false
    var ab_ty: i64 = -1
    var i: i64 = 0
    while i < ast_clen(hnode) {
        let ch = ast_child(hnode, i)
        if g_n_kind[ch] == NK_FN {
            let oidx = el_find_op(eid, g_n_sym0[ch])
            let op_ab = oidx >= 0 && g_op_is_abort[oidx] != 0
            let m_ab = op_ab || (g_n_i0[ch] & FN_ABORT) != 0
            let c_ab = el_body_has_abort_call(g_n_i2[ch])
            if m_ab || c_ab {
                has_ab = true
                if ab_ty < 0 {
                    if m_ab && g_n_i1[ch] >= 0 && el_ty_kind(g_n_i1[ch]) != 0 {
                        ab_ty = g_n_i1[ch]
                    } else if c_ab {
                        ab_ty = el_find_abort_arg_ty(g_n_i2[ch], cur_mod)
                    } else if m_ab {
                        ab_ty = el_infer_expr_ty(g_n_i2[ch], cur_mod)
                    }
                }
            }
        }
        i += 1
    }
    if !has_ab { return -1 }
    if ab_ty >= 0 { return ab_ty }
    -2
}

// ---------------------------------------------------------------------------
// Lower Top-Level Named Handlers (`handler Name(params...) for Effect { ... }`)
// ---------------------------------------------------------------------------
fn el_generate_named_handler(hid: i64) {
    let hnode: i64 = g_hnd_node[hid]
    let hmod: i64 = g_hnd_mod[hid]
    let eid: i64 = g_hnd_eff_id[hid]
    let mk_sym: i64 = g_hnd_mk_sym[hid]
    let fsym: i64 = g_eff_frame_sym[eid]
    let st: i64 = g_n_start[hnode]
    let en: i64 = g_n_end[hnode]

    let saved_mod = g_cur_parse_mod
    g_cur_parse_mod = hmod
    el_ensure_rt_imports(hmod)
    el_ensure_eff_imports(hmod, eid)

    let tok_sym = sym_intern_str("__eff_tok")
    let prev_sym = sym_intern_str("__eff_prev")

    // Separate params, state vars (`var`/`let`), and methods (`fn`)
    var h_params = Vec.with_capacity(4)
    var h_states = Vec.with_capacity(4)
    var h_methods = Vec.with_capacity(4)
    var i: i64 = 0
    while i < ast_clen(hnode) {
        let ch = ast_child(hnode, i)
        let ck: i64 = g_n_kind[ch]
        if ck == NK_PARAM { h_params.push(ch) }
        else if ck == NK_STMT_VAR || ck == NK_STMT_LET { h_states.push(ch) }
        else if ck == NK_FN { h_methods.push(ch) }
        i += 1
    }

    // Determine which params are mutated in any method body
    var mut_syms = Vec.with_capacity(4)
    var mut_seen = HashMap.with_capacity(8)
    var sh = HashMap.with_capacity(16)
    var added = Vec.with_capacity(16)
    i = 0
    while i < h_methods.len() {
        let mf: i64 = h_methods[i]
        let mark = added.len()
        var pi: i64 = 0
        while pi < ast_clen(mf) {
            let p = ast_child(mf, pi)
            if g_n_kind[p] == NK_PARAM {
                let ps: i64 = g_n_sym0[p]
                if ps > 0 && !sh.contains(ps) { sh.insert(ps, 1); added.push(ps) }
            }
            pi += 1
        }
        el_collect_assigned_syms(g_n_i2[mf], mut sh, mut added, mut mut_syms, mut mut_seen)
        el_pop_shadows(mut sh, mut added, mark)
        i += 1
    }

    // Determine if we need a shared state struct (`__EffState_<hid>`)
    var need_state = h_states.len() > 0
    if !need_state {
        i = 0
        while i < h_params.len() {
            let p: i64 = h_params[i]
            if g_n_i0[p] == PM_MUT || mut_seen.contains(g_n_sym0[p]) {
                need_state = true
                break
            }
            i += 1
        }
    }

    // Build constructor params: `(__eff_tok: i64, __eff_prev: i64, p0: T0, ...)`
    let loc_mark = g_loc_sym.len()
    var mk_kids = Vec.with_capacity(h_params.len() + 2)
    mk_kids.push(ast_new_sym(NK_PARAM, st, en, PM_READ, el_mk_ty_path(ES_I64, st, en), 0, 0, tok_sym, 0))
    mk_kids.push(ast_new_sym(NK_PARAM, st, en, PM_READ, el_mk_ty_path(ES_I64, st, en), 0, 0, prev_sym, 0))
    el_loc_push(tok_sym, el_mk_ty_path(ES_I64, st, en), 0, 0)
    el_loc_push(prev_sym, el_mk_ty_path(ES_I64, st, en), 0, 0)

    i = 0
    while i < h_params.len() {
        let p: i64 = h_params[i]
        let psym: i64 = g_n_sym0[p]
        let pty = if g_n_i1[p] >= 0 { el_clone_type(g_n_i1[p], st, en) } else { el_mk_ty_path(ES_I64, st, en) }
        mk_kids.push(ast_new_sym(NK_PARAM, st, en, PM_READ, pty, 0, 0, psym, 0))
        el_loc_push(psym, pty, if g_n_i0[p] == PM_MUT { 1 } else { 0 }, if el_ty_is_memfs(pty) { 1 } else { 0 })
        i += 1
    }

    var mk_stmts = Vec.with_capacity(8)

    if need_state {
        let st_ty_sym = el_fresh_sym("__EffState_")
        let st_var_sym = sym_intern_str("__eff_st")
        var st_fields = Vec.with_capacity(h_params.len() + h_states.len())
        var st_init_args = Vec.with_capacity(h_params.len() + h_states.len())
        var base_map = HashMap.with_capacity(16)
        var field_map = HashMap.with_capacity(16)

        // Include mutated or all params in state struct
        i = 0
        while i < h_params.len() {
            let p: i64 = h_params[i]
            let psym: i64 = g_n_sym0[p]
            let pty = if g_n_i1[p] >= 0 { el_clone_type(g_n_i1[p], st, en) } else { el_mk_ty_path(ES_I64, st, en) }
            st_fields.push(ast_new_sym(NK_FIELD, st, en, pty, 1, 0, 0, psym, 0))
            st_init_args.push(el_mk_field_arg(psym, el_mk_path(psym, st, en), st, en))
            base_map.insert(psym, st_var_sym)
            field_map.insert(psym, psym)
            i += 1
        }
        // Evaluate handler state `var`/`let` initializers in order
        i = 0
        while i < h_states.len() {
            let sv: i64 = h_states[i]
            let ssym: i64 = g_n_sym0[sv]
            let init_e = el_lower_expr(g_n_i1[sv], hmod)
            var sty: i64 = g_n_i0[sv]
            if sty < 0 { sty = el_infer_expr_ty(init_e, hmod) }
            let fty = if sty >= 0 { el_clone_type(sty, st, en) } else { el_mk_ty_path(ES_I64, st, en) }
            let tmp_sym = el_fresh_sym("__eff_sv_")
            mk_stmts.push(el_mk_let(tmp_sym, el_clone_type(fty, st, en), init_e, false, st, en))
            // Also bind original name so subsequent state initializers can read it
            if !base_map.contains(ssym) {
                mk_stmts.push(el_mk_let(ssym, el_clone_type(fty, st, en), el_mk_path(tmp_sym, st, en), false, st, en))
            }
            el_loc_push(ssym, fty, 1, if el_ty_is_memfs(fty) { 1 } else { 0 })
            st_fields.push(ast_new_sym(NK_FIELD, st, en, fty, 1, 0, 0, ssym, 0))
            st_init_args.push(el_mk_field_arg(ssym, el_mk_path(tmp_sym, st, en), st, en))
            base_map.insert(ssym, st_var_sym)
            field_map.insert(ssym, ssym)
            i += 1
        }

        let st_struct = ast_new_sym(NK_STRUCT, st, en, STRUCT_PUB, 0, 0, 0, st_ty_sym, 0)
        ast_set_children(st_struct, st_fields)
        mod_register_def_sym(hmod, st_ty_sym, st_struct, 1)
        g_el_extra_items.push(st_struct)

        let st_lit = ast_new_sym(NK_STRUCT_LIT, st, en, 0, 0, 0, 0, st_ty_sym, 0)
        ast_set_children(st_lit, st_init_args)
        mk_stmts.push(el_mk_let(st_var_sym, el_mk_ty_path(st_ty_sym, st, en), st_lit, true, st, en))
        el_loc_push(st_var_sym, el_mk_ty_path(st_ty_sym, st, en), 1, 0)

        // Rewrite state/param accesses in all handler methods to `__eff_st.<name>`
        i = 0
        while i < h_methods.len() {
            let mf: i64 = h_methods[i]
            let mark = added.len()
            var pi: i64 = 0
            while pi < ast_clen(mf) {
                let p = ast_child(mf, pi)
                if g_n_kind[p] == NK_PARAM {
                    let ps: i64 = g_n_sym0[p]
                    if ps > 0 && !sh.contains(ps) { sh.insert(ps, 1); added.push(ps) }
                }
                pi += 1
            }
            g_n_i2[mf] = el_rewrite_syms(g_n_i2[mf], base_map, field_map, mut sh, mut added)
            el_pop_shadows(mut sh, mut added, mark)
            i += 1
        }
    }

    let ab_info = el_handler_abort_info(hnode, eid, hmod)
    if ab_info != -1 {
        g_hnd_has_abort[hid] = 1
        g_hnd_abort_ty[hid] = if ab_info >= 0 { ab_info } else { -1 }
    }
    let frame_lit = el_build_frame_lit(eid, hnode, tok_sym, prev_sym, g_hnd_abort_ty[hid], hmod, st, en)
    var fl_empty = Vec.new()
    let auth = el_eff_auth_sym(eid)
    let scoped_frame = el_wrap_scope_marker(el_mk_block(fl_empty, frame_lit, st, en), auth, st, en)
    let mk_body = el_mk_block(mk_stmts, scoped_frame, st, en)
    el_loc_truncate(loc_mark)

    // Declared `handler ... with Dep` dependencies are required at this
    // constructor and therefore at every installation. Algebraic effects attach
    // their resolved identity; host capabilities attach as-is.
    var di: i64 = 0
    while di < ast_clen(hnode) {
        let dch = ast_child(hnode, di)
        if g_n_kind[dch] == NK_CLAUSE_EFF {
            let raw_dep = g_n_sym0[dch]
            let dep = el_resolve_local_eff_in(hmod, raw_dep)
            let dsym = if dep >= 0 { el_eff_auth_sym(dep) } else { raw_dep }
            if dsym != 0 {
                mk_kids.push(ast_new_sym(NK_CLAUSE_EFF, st, en, el_mk_ty_path(dsym, st, en), 0, 0, 0, dsym, 0))
            }
        }
        di += 1
    }

    let mk_fn = ast_new_sym(NK_FN, st, en, FN_PUB, el_mk_ty_path(fsym, st, en), mk_body, -1, mk_sym, 0)
    ast_set_children(mk_fn, mk_kids)
    mod_register_def_sym(hmod, mk_sym, mk_fn, 1)
    g_el_extra_items.push(mk_fn)
    g_cur_parse_mod = saved_mod
}

// ---------------------------------------------------------------------------
// Lower `handle { body } with ...` and `with Handler { body }`
// ---------------------------------------------------------------------------
fn el_wrap_scope_marker(lowered_blk: i64, eff_sym: i64, st: i64, en: i64) -> i64 {
    // sym0 is the handled effect, not a host capability. The checker pushes only that symbol.
    let w = ast_new_sym(NK_WITH, st, en, lowered_blk, 0, 0, 0, eff_sym, 0)
    var hkids = Vec.with_capacity(1)
    hkids.push(el_mk_path(ES_EFF_SCOPE, st, en))
    ast_set_children(w, hkids)
    g_el_scope_wrappers.push(w)
    w
}

fn el_wrap_body_with_abort_catch(
    body_expr: i64,
    tok_sym: i64,
    abort_ret_ty: i64,
    cur_mod: i64,
    st: i64,
    en: i64,
) -> i64 {
    let c_sym = el_fresh_sym("__eff_c_")
    var res_ty: i64 = abort_ret_ty
    if res_ty < 0 { res_ty = el_infer_expr_ty(body_expr, cur_mod) }
    let rk = el_ty_kind(res_ty)

    var then_e: i64 = -1
    var then_stmts = Vec.with_capacity(1)
    if rk == 0 {
        then_stmts.push(el_mk_let(SYM_UNDERSCORE, -1, el_mk_call0(ES_EFF_TAKE_VAL, st, en), false, st, en))
        then_e = el_mk_block(then_stmts, -1, st, en)
    } else {
        then_e = el_mk_block(then_stmts, el_mk_take_abort_expr(res_ty, st, en), st, en)
    }

    var else_stmts = Vec.with_capacity(1)
    else_stmts.push(el_mk_stmt_expr(el_mk_throw(el_mk_path(c_sym, st, en), st, en), st, en))
    let else_e = el_mk_block(else_stmts, -1, st, en)

    let catch_body = el_mk_if(
        el_mk_binary(BOP_EQ, el_mk_call0(ES_EFF_ABORT_TARGET, st, en), el_mk_path(tok_sym, st, en), st, en),
        then_e, else_e, st, en
    )
    let catch_e = ast_new_sym(NK_CATCH, st, en, body_expr, catch_body, 0, 0, c_sym, 0)
    if rk != 0 && res_ty >= 0 {
        let rsym = el_fresh_sym("__eff_res_")
        var s = Vec.with_capacity(1)
        s.push(el_mk_let(rsym, el_clone_type(res_ty, st, en), catch_e, false, st, en))
        let tail_e = el_mk_cast(el_mk_path(rsym, st, en), el_clone_type(res_ty, st, en), st, en)
        return el_mk_block(s, tail_e, st, en)
    }
    catch_e
}

fn el_match_named_with_expr(h: i64, cur_mod: i64) -> i64 {
    if h < 0 { return -1 }
    let k: i64 = g_n_kind[h]
    if k == NK_PATH {
        if el_loc_find(g_n_sym0[h]) >= 0 { return -1 }
        return el_resolve_handler_in(cur_mod, g_n_sym0[h])
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[h]
        if cal >= 0 && g_n_kind[cal] == NK_PATH && el_loc_find(g_n_sym0[cal]) < 0 {
            return el_resolve_handler_in(cur_mod, g_n_sym0[cal])
        }
        return -1
    }
    if k == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[h]
        if base >= 0 && g_n_kind[base] == NK_PATH {
            let dot_sym = sym_concat_dot(g_n_sym0[base], g_n_sym0[h])
            let hid = el_resolve_handler_in(cur_mod, dot_sym)
            if hid >= 0 { return hid }
        }
        return -1
    }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[h]
        if r >= 0 && g_n_kind[r] == NK_PATH {
            let dot_sym = sym_concat_dot(g_n_sym0[r], g_n_sym0[h])
            let hid = el_resolve_handler_in(cur_mod, dot_sym)
            if hid >= 0 { return hid }
        }
        return -1
    }
    -1
}

fn el_lower_named_handler_wrap(hid: i64, hexpr: i64, body_expr: i64, cur_mod: i64, st: i64, en: i64) -> i64 {
    let eid: i64 = g_hnd_eff_id[hid]
    let hmod: i64 = g_hnd_mod[hid]
    let mk_sym: i64 = g_hnd_mk_sym[hid]
    el_ensure_rt_imports(cur_mod)
    el_ensure_eff_imports(cur_mod, eid)
    if hmod != cur_mod {
        mod_add_sym_import_sym(cur_mod, mk_sym, hmod, mk_sym)
    }

    let has_ab = g_hnd_has_abort[hid] != 0
    let tok_sym = el_fresh_sym("__eff_tok_")
    let prev_sym = el_fresh_sym("__eff_prev_")
    let fr_sym = el_fresh_sym("__eff_fr_")

    var stmts = Vec.with_capacity(6)
    if has_ab {
        stmts.push(el_mk_let(tok_sym, el_mk_ty_path(ES_I64, st, en), el_mk_call0(ES_EFF_NEXT_TOK, st, en), false, st, en))
    } else {
        stmts.push(el_mk_let(tok_sym, el_mk_ty_path(ES_I64, st, en), el_mk_int(0, st, en), false, st, en))
    }
    stmts.push(el_mk_let(prev_sym, el_mk_ty_path(ES_I64, st, en),
        el_mk_call1(ES_EFF_GET, el_mk_int(eid, st, en), st, en), false, st, en))

    // Collect arguments passed to parameterized handler (if NK_CALL or NK_METHOD_CALL)
    var mk_args = Vec.with_capacity(6)
    mk_args.push(el_mk_arg(el_mk_path(tok_sym, st, en), st, en))
    mk_args.push(el_mk_arg(el_mk_path(prev_sym, st, en), st, en))
    if hexpr >= 0 && (g_n_kind[hexpr] == NK_CALL || g_n_kind[hexpr] == NK_METHOD_CALL) {
        var ai: i64 = 0
        while ai < ast_clen(hexpr) {
            let arg = ast_child(hexpr, ai)
            var av: i64 = g_n_i0[arg]
            if g_n_kind[av] == NK_UNARY && g_n_i0[av] == UOP_MUT {
                av = g_n_i1[av]
            }
            av = el_lower_expr(av, cur_mod)
            mk_args.push(el_mk_arg(av, g_n_start[av], g_n_end[av]))
            ai += 1
        }
    }

    let mk_call = el_mk_call(mk_sym, mk_args, st, en)
    // The constructor runs in the surrounding scope. Its declared dependencies
    // must already be handled there; this installation does not satisfy them.
    stmts.push(el_mk_let(fr_sym, el_mk_ty_path(g_eff_frame_sym[eid], st, en), mk_call, false, st, en))
    var inner_stmts = Vec.with_capacity(2)
    inner_stmts.push(el_mk_let(SYM_UNDERSCORE, -1,
        el_mk_call2(ES_EFF_PUSH, el_mk_int(eid, st, en),
            el_mk_cast(el_mk_path(fr_sym, st, en), el_mk_ty_path(ES_I64, st, en), st, en), st, en),
        false, st, en))
    inner_stmts.push(el_mk_defer(el_mk_call2(ES_EFF_POP, el_mk_int(eid, st, en), el_mk_path(prev_sym, st, en), st, en), st, en))

    var inner = body_expr
    if has_ab {
        inner = el_wrap_body_with_abort_catch(inner, tok_sym, g_hnd_abort_ty[hid], cur_mod, st, en)
    }
    let scoped = el_wrap_scope_marker(el_mk_block(inner_stmts, inner, st, en), el_eff_auth_sym(eid), st, en)
    el_mk_block(stmts, scoped, st, en)
}

fn el_lower_memfs_wrap(hexpr: i64, body_expr: i64, cur_mod: i64, st: i64, en: i64) -> i64 {
    el_ensure_rt_imports(cur_mod)
    el_ensure_mfs_imports(cur_mod)

    let mfs_sym = el_fresh_sym("__eff_mfs_")
    let prev_sym = el_fresh_sym("__eff_mfs_prev_")

    // Determine whether `hexpr` is an existing local `MemFs` value, `scoped_dir(root, ro)`, or a fresh constructor shorthand
    var init_e: i64 = -1
    var mfs_scope_mode: i64 = 2 // 2 = fs.Read + fs.Write, 1 = fs.Read only
    if hexpr >= 0 && g_n_kind[hexpr] == NK_PATH && el_loc_find(g_n_sym0[hexpr]) >= 0 {
        init_e = el_lower_expr(hexpr, cur_mod)
    } else if hexpr >= 0 && g_n_kind[hexpr] == NK_METHOD_CALL && g_n_sym0[hexpr] == SYM_SCOPED_DIR && ast_clen(hexpr) >= 2 {
        let raw_a1 = g_n_i0[ast_child(hexpr, 1)]
        let a0 = el_lower_expr(g_n_i0[ast_child(hexpr, 0)], cur_mod)
        if raw_a1 >= 0 && g_n_kind[raw_a1] == NK_LIT_BOOL && g_n_i0[raw_a1] != 0 {
            mfs_scope_mode = 1
            init_e = el_mk_call1(ES_MFS_SCOPED_DIR_RO, a0, st, en)
        } else {
            let a1 = el_lower_expr(raw_a1, cur_mod)
            init_e = el_mk_call2(ES_MFS_SCOPED_DIR, a0, a1, st, en)
        }
    } else {
        init_e = el_mk_call0(ES_MFS_NEW, st, en)
    }

    var stmts = Vec.with_capacity(3)
    stmts.push(el_mk_let(mfs_sym, -1, init_e, false, st, en))
    stmts.push(el_mk_let(prev_sym, el_mk_ty_path(ES_I64, st, en),
        el_mk_call1(ES_MFS_PUSH, el_mk_path(mfs_sym, st, en), st, en), false, st, en))
    stmts.push(el_mk_defer(el_mk_call1(ES_MFS_POP, el_mk_path(prev_sym, st, en), st, en), st, en))

    let wrapped_body = el_wrap_scope_marker(body_expr, 0, st, en)
    g_n_i1[wrapped_body] = mfs_scope_mode
    el_mk_block(stmts, wrapped_body, st, en)
}

fn el_lower_inline_handler_wrap(hnode: i64, body_expr: i64, cur_mod: i64, st: i64, en: i64) -> i64 {
    if g_n_i2[hnode] != 0 {
        // Named handler reference in `handle { body } with ConstAsk` / `with Counter(10)`
        let hexpr: i64 = g_n_i1[hnode]
        if el_expr_is_memfs(hexpr, cur_mod) {
            return el_lower_memfs_wrap(hexpr, body_expr, cur_mod, st, en)
        }
        let hid = el_resolve_handler_in(cur_mod, g_n_sym1[hnode])
        if hid >= 0 {
            return el_lower_named_handler_wrap(hid, hexpr, body_expr, cur_mod, st, en)
        }
        return body_expr
    }

    let eid = el_resolve_eff_in(cur_mod, g_n_sym1[hnode])
    if eid < 0 { return body_expr }
    el_ensure_rt_imports(cur_mod)
    el_ensure_eff_imports(cur_mod, eid)

    // Separate handler-local state declarations and handler methods
    var h_states = Vec.with_capacity(4)
    var h_methods = Vec.with_capacity(4)
    var i: i64 = 0
    while i < ast_clen(hnode) {
        let ch = ast_child(hnode, i)
        let ck: i64 = g_n_kind[ch]
        if ck == NK_STMT_VAR || ck == NK_STMT_LET { h_states.push(ch) }
        else if ck == NK_FN { h_methods.push(ch) }
        i += 1
    }

    // 1. Collect outer `var` locals directly mutated inside any handler method
    var mut_syms = Vec.with_capacity(4)
    var mut_seen = HashMap.with_capacity(8)
    var sh = HashMap.with_capacity(16)
    var added = Vec.with_capacity(16)
    // Handler-local state vars shadow outer locals
    i = 0
    while i < h_states.len() {
        let ssym: i64 = g_n_sym0[h_states[i]]
        if ssym > 0 && !sh.contains(ssym) { sh.insert(ssym, 1); added.push(ssym) }
        i += 1
    }
    i = 0
    while i < h_methods.len() {
        let mf: i64 = h_methods[i]
        let mark = added.len()
        var pi: i64 = 0
        while pi < ast_clen(mf) {
            let p = ast_child(mf, pi)
            if g_n_kind[p] == NK_PARAM {
                let ps: i64 = g_n_sym0[p]
                if ps > 0 && !sh.contains(ps) { sh.insert(ps, 1); added.push(ps) }
            }
            pi += 1
        }
        el_collect_assigned_syms(g_n_i2[mf], mut sh, mut added, mut mut_syms, mut mut_seen)
        el_pop_shadows(mut sh, mut added, mark)
        i += 1
    }
    el_pop_shadows(mut sh, mut added, 0)

    var stmts = Vec.with_capacity(10)
    let loc_mark = g_loc_sym.len()

    // 2. Box any mutated outer `var` locals so closures & handle body share mutations in place!
    var box_base = HashMap.with_capacity(8)
    var box_field = HashMap.with_capacity(8)
    var boxed_count: i64 = 0
    i = 0
    while i < mut_syms.len() {
        let vsym: i64 = mut_syms[i]
        let lidx = el_loc_find(vsym)
        if lidx >= 0 && g_loc_mut[lidx] != 0 {
            let vty = if g_loc_ty[lidx] >= 0 { el_clone_type(g_loc_ty[lidx], st, en) } else { el_mk_ty_path(ES_I64, st, en) }
            let box_ty_sym = el_fresh_sym("__EffBox_")
            let box_var_sym = el_fresh_sym("__eff_box_")

            var bfields = Vec.with_capacity(1)
            bfields.push(ast_new_sym(NK_FIELD, st, en, vty, 1, 0, 0, ES_VAL, 0))
            let bstruct = ast_new_sym(NK_STRUCT, st, en, STRUCT_PUB, 0, 0, 0, box_ty_sym, 0)
            ast_set_children(bstruct, bfields)
            mod_register_def_sym(cur_mod, box_ty_sym, bstruct, 1)
            g_el_extra_items.push(bstruct)

            var bargs = Vec.with_capacity(1)
            bargs.push(el_mk_field_arg(ES_VAL, el_mk_path(vsym, st, en), st, en))
            let blit = ast_new_sym(NK_STRUCT_LIT, st, en, 0, 0, 0, 0, box_ty_sym, 0)
            ast_set_children(blit, bargs)

            // var __eff_box_N = __EffBox_N { val: v }
            stmts.push(el_mk_let(box_var_sym, el_mk_ty_path(box_ty_sym, st, en), blit, true, st, en))
            // defer { v = __eff_box_N.val }  (runs LAST after pop & catch!)
            let wb_assign = ast_new_sym(NK_ASSIGN, st, en, AOP_ASSIGN,
                el_mk_path(vsym, st, en),
                el_mk_field_access(el_mk_path(box_var_sym, st, en), ES_VAL, st, en), 0, 0, 0)
            stmts.push(el_mk_defer(wb_assign, st, en))
            el_loc_push(box_var_sym, el_mk_ty_path(box_ty_sym, st, en), 1, 0)

            box_base.insert(vsym, box_var_sym)
            box_field.insert(vsym, ES_VAL)
            boxed_count += 1
        }
        i += 1
    }

    var inner_body = body_expr
    if boxed_count > 0 {
        inner_body = el_rewrite_syms(inner_body, box_base, box_field, mut sh, mut added)
        el_pop_shadows(mut sh, mut added, 0)
    }

    // 3. Box handler-local `var`/`let` state declarations into `__EffHState_N`
    var hst_base = HashMap.with_capacity(8)
    var hst_field = HashMap.with_capacity(8)
    if h_states.len() > 0 {
        let hst_ty_sym = el_fresh_sym("__EffHState_")
        let hst_var_sym = el_fresh_sym("__eff_hst_")
        var sfields = Vec.with_capacity(h_states.len())
        var sargs = Vec.with_capacity(h_states.len())
        i = 0
        while i < h_states.len() {
            let sv: i64 = h_states[i]
            let ssym: i64 = g_n_sym0[sv]
            var init_e = el_lower_expr(g_n_i1[sv], cur_mod)
            if boxed_count > 0 {
                init_e = el_rewrite_syms(init_e, box_base, box_field, mut sh, mut added)
                el_pop_shadows(mut sh, mut added, 0)
            }
            var sty: i64 = g_n_i0[sv]
            if sty < 0 { sty = el_infer_expr_ty(init_e, cur_mod) }
            let fty = if sty >= 0 { el_clone_type(sty, st, en) } else { el_mk_ty_path(ES_I64, st, en) }
            let tmp_sym = el_fresh_sym("__eff_hsv_")
            stmts.push(el_mk_let(tmp_sym, el_clone_type(fty, st, en), init_e, false, st, en))
            sfields.push(ast_new_sym(NK_FIELD, st, en, fty, 1, 0, 0, ssym, 0))
            sargs.push(el_mk_field_arg(ssym, el_mk_path(tmp_sym, st, en), st, en))
            hst_base.insert(ssym, hst_var_sym)
            hst_field.insert(ssym, ssym)
            i += 1
        }
        let hstruct = ast_new_sym(NK_STRUCT, st, en, STRUCT_PUB, 0, 0, 0, hst_ty_sym, 0)
        ast_set_children(hstruct, sfields)
        mod_register_def_sym(cur_mod, hst_ty_sym, hstruct, 1)
        g_el_extra_items.push(hstruct)

        let hlit = ast_new_sym(NK_STRUCT_LIT, st, en, 0, 0, 0, 0, hst_ty_sym, 0)
        ast_set_children(hlit, sargs)
        stmts.push(el_mk_let(hst_var_sym, el_mk_ty_path(hst_ty_sym, st, en), hlit, true, st, en))
        el_loc_push(hst_var_sym, el_mk_ty_path(hst_ty_sym, st, en), 1, 0)
    }

    // Rewrite handler methods: handler-local state vars first, then outer boxed vars!
    if h_states.len() > 0 || boxed_count > 0 {
        i = 0
        while i < h_methods.len() {
            let mf: i64 = h_methods[i]
            let mark = added.len()
            var pi: i64 = 0
            while pi < ast_clen(mf) {
                let p = ast_child(mf, pi)
                if g_n_kind[p] == NK_PARAM {
                    let ps: i64 = g_n_sym0[p]
                    if ps > 0 && !sh.contains(ps) { sh.insert(ps, 1); added.push(ps) }
                }
                pi += 1
            }
            if h_states.len() > 0 {
                g_n_i2[mf] = el_rewrite_syms(g_n_i2[mf], hst_base, hst_field, mut sh, mut added)
                // Handler-local state vars shadow outer boxed vars of the same name
                var si: i64 = 0
                while si < h_states.len() {
                    let ss: i64 = g_n_sym0[h_states[si]]
                    if ss > 0 && !sh.contains(ss) { sh.insert(ss, 1); added.push(ss) }
                    si += 1
                }
            }
            if boxed_count > 0 {
                g_n_i2[mf] = el_rewrite_syms(g_n_i2[mf], box_base, box_field, mut sh, mut added)
            }
            el_pop_shadows(mut sh, mut added, mark)
            i += 1
        }
    }

    // Check if handler defines a `return x => expr` value-transform arm
    var ret_arm_fn: i64 = -1
    i = 0
    while i < h_methods.len() {
        let mf: i64 = h_methods[i]
        if g_n_sym0[mf] == SYM_RETURN_ARM {
            ret_arm_fn = mf
            break
        }
        i += 1
    }

    // One-shot delimited continuation (`ctl` / `resume`) lowering!
    if g_eff_has_ctl[eid] != 0 {
        // Static linearity check: reject sequential double-resume inside any handler arm
        i = 0
        while i < h_methods.len() {
            let mf: i64 = h_methods[i]
            if g_n_sym0[mf] != SYM_RETURN_ARM {
                let _ = el_check_resume_linear(g_n_i2[mf], false)
            }
            i += 1
        }

        // Determine return type of the `handle` expression
        var h_ret_ty: i64 = -1
        if ret_arm_fn >= 0 {
            h_ret_ty = el_infer_expr_ty(g_n_i2[ret_arm_fn], cur_mod)
        }
        if h_ret_ty < 0 { h_ret_ty = el_infer_expr_ty(inner_body, cur_mod) }
        var hi_t: i64 = 0
        while h_ret_ty < 0 && hi_t < h_methods.len() {
            let mf: i64 = h_methods[hi_t]
            if g_n_sym0[mf] != SYM_RETURN_ARM {
                if g_n_i1[mf] >= 0 && el_ty_kind(g_n_i1[mf]) != 0 { h_ret_ty = g_n_i1[mf] }
            }
            hi_t += 1
        }
        let h_rk = el_ty_kind(h_ret_ty)
        let disp_ret_ty = if h_rk == 0 { el_mk_ty_path(ES_I64, st, en) } else { el_clone_type(h_ret_ty, st, en) }
        let body_ty = el_infer_expr_ty(inner_body, cur_mod)
        let body_rk = el_ty_kind(body_ty)

        // Collect outer locals referenced by handler methods (boxed vars, handler state, read-only captures)
        var cap_syms = Vec.with_capacity(8)
        var cap_tys = Vec.with_capacity(8)
        var cap_muts = Vec.with_capacity(8)
        var cap_seen = HashMap.with_capacity(8)
        var li_c: i64 = 0
        while li_c < g_loc_sym.len() {
            let lsym: i64 = g_loc_sym[li_c]
            if lsym > 0 && !cap_seen.contains(lsym) {
                var used_in_h = false
                var mi_c: i64 = 0
                while mi_c < h_methods.len() {
                    if el_node_mentions_sym(g_n_i2[h_methods[mi_c]], lsym) { used_in_h = true; break }
                    mi_c += 1
                }
                if used_in_h {
                    cap_seen.insert(lsym, 1)
                    cap_syms.push(lsym)
                    let lty: i64 = g_loc_ty[li_c]
                    cap_tys.push(if lty >= 0 { el_clone_type(lty, st, en) } else { el_mk_ty_path(ES_I64, st, en) })
                    cap_muts.push(g_loc_mut[li_c])
                }
            }
            li_c += 1
        }

        // Build top-level recursive dispatcher: `fn __ctl_disp_N(__fr: i64, cap0: T0, ...) -> RetTy`
        let disp_sym = el_fresh_sym("__ctl_disp_")
        let fr_psym = sym_intern_str("__ctl_fr")
        let did_res_sym = sym_intern_str("__ctl_did_res")
        var disp_params = Vec.with_capacity(cap_syms.len() + 1)
        disp_params.push(ast_new_sym(NK_PARAM, st, en, PM_READ, el_mk_ty_path(ES_I64, st, en), 0, 0, fr_psym, 0))
        var ci: i64 = 0
        while ci < cap_syms.len() {
            let cmode = if cap_muts[ci] != 0 { PM_MUT } else { PM_READ }
            disp_params.push(ast_new_sym(NK_PARAM, st, en, cmode, el_clone_type(cap_tys[ci], st, en), 0, 0, cap_syms[ci], 0))
            ci += 1
        }

        var d_stmts = Vec.with_capacity(12)
        // if eff_rt_ctl_state(__ctl_fr) == 2 { let __rv = eff_rt_ctl_val(__ctl_fr); eff_rt_ctl_finish(__ctl_fr); return <return_arm or rv> }
        let rv_sym = el_fresh_sym("__ctl_rv_")
        var done_stmts = Vec.with_capacity(4)
        done_stmts.push(el_mk_let(rv_sym, el_mk_ty_path(ES_I64, st, en), el_mk_call1(ES_CTL_VAL, el_mk_path(fr_psym, st, en), st, en), false, st, en))
        done_stmts.push(el_mk_stmt_expr(el_mk_call1(ES_CTL_FINISH, el_mk_path(fr_psym, st, en), st, en), st, en))
        var done_ret_e: i64 = el_mk_path(rv_sym, st, en)
        if body_rk == 3 {
            done_ret_e = el_mk_binary(BOP_NE, done_ret_e, el_mk_int(0, st, en), st, en)
        } else if body_rk != 0 && body_rk != 1 && body_ty >= 0 {
            done_ret_e = el_mk_cast(done_ret_e, el_clone_type(body_ty, st, en), st, en)
        }
        if ret_arm_fn >= 0 {
            var r_psym = sym_intern_str("__ctl_ret_x")
            if ast_clen(ret_arm_fn) >= 1 && g_n_kind[ast_child(ret_arm_fn, 0)] == NK_PARAM {
                r_psym = g_n_sym0[ast_child(ret_arm_fn, 0)]
            }
            done_stmts.push(el_mk_let(r_psym, -1, done_ret_e, false, st, en))
            let r_body = el_lower_expr(g_n_i2[ret_arm_fn], cur_mod)
            done_stmts.push(el_mk_stmt_expr(el_mk_return(r_body, st, en), st, en))
        } else {
            if h_rk == 0 {
                done_stmts.push(el_mk_stmt_expr(el_mk_return(el_mk_int(0, st, en), st, en), st, en))
            } else {
                done_stmts.push(el_mk_stmt_expr(el_mk_return(done_ret_e, st, en), st, en))
            }
        }
        let done_if = el_mk_if(
            el_mk_binary(BOP_EQ, el_mk_call1(ES_CTL_STATE, el_mk_path(fr_psym, st, en), st, en), el_mk_int(2, st, en), st, en),
            el_mk_block(done_stmts, -1, st, en), -1, st, en
        )
        d_stmts.push(el_mk_stmt_expr(done_if, st, en))

        // var __ctl_did_res: i64 = 0
        // defer { if __ctl_did_res == 0 { eff_rt_ctl_finish(__ctl_fr) } }
        d_stmts.push(el_mk_let(did_res_sym, el_mk_ty_path(ES_I64, st, en), el_mk_int(0, st, en), true, st, en))
        var cancel_stmts = Vec.with_capacity(1)
        cancel_stmts.push(el_mk_stmt_expr(el_mk_call1(ES_CTL_FINISH, el_mk_path(fr_psym, st, en), st, en), st, en))
        let cancel_if = el_mk_if(
            el_mk_binary(BOP_EQ, el_mk_path(did_res_sym, st, en), el_mk_int(0, st, en), st, en),
            el_mk_block(cancel_stmts, -1, st, en), -1, st, en
        )
        d_stmts.push(el_mk_defer(cancel_if, st, en))

        let op_sym_v = el_fresh_sym("__ctl_op_")
        d_stmts.push(el_mk_let(op_sym_v, el_mk_ty_path(ES_I64, st, en), el_mk_call1(ES_CTL_OP, el_mk_path(fr_psym, st, en), st, en), false, st, en))

        let ost: i64 = g_eff_op_start[eid]
        let olen: i64 = g_eff_op_len[eid]
        var oi: i64 = 0
        while oi < olen {
            let op_fn: i64 = g_op_node[ost + oi]
            let op_name_sym: i64 = g_op_sym[ost + oi]
            var found_m: i64 = -1
            var mi: i64 = 0
            while mi < h_methods.len() {
                let mf: i64 = h_methods[mi]
                if g_n_sym0[mf] == op_name_sym { found_m = mf; break }
                mi += 1
            }
            if found_m >= 0 {
                var arm_stmts = Vec.with_capacity(8)
                var pi: i64 = 0
                var p_idx: i64 = 0
                while pi < ast_clen(found_m) {
                    let ch = ast_child(found_m, pi)
                    if g_n_kind[ch] == NK_PARAM {
                        let psym: i64 = g_n_sym0[ch]
                        var pty: i64 = g_n_i1[ch]
                        if pty < 0 {
                            // Fall back to effect declaration param type
                            var epi: i64 = 0
                            var ep_n: i64 = 0
                            while epi < ast_clen(op_fn) {
                                let ech = ast_child(op_fn, epi)
                                if g_n_kind[ech] == NK_PARAM {
                                    if ep_n == p_idx { pty = g_n_i1[ech]; break }
                                    ep_n += 1
                                }
                                epi += 1
                            }
                        }
                        let raw_arg = el_mk_call2(ES_CTL_ARG, el_mk_path(fr_psym, st, en), el_mk_int(p_idx, st, en), st, en)
                        let pk = el_ty_kind(pty)
                        var arg_e = raw_arg
                        if pk == 3 { arg_e = el_mk_binary(BOP_NE, raw_arg, el_mk_int(0, st, en), st, en) }
                        else if pk != 0 && pk != 1 && pty >= 0 { arg_e = el_mk_cast(raw_arg, el_clone_type(pty, st, en), st, en) }
                        arm_stmts.push(el_mk_let(psym, if pty >= 0 { el_clone_type(pty, st, en) } else { el_mk_ty_path(ES_I64, st, en) }, arg_e, false, st, en))
                        p_idx += 1
                    }
                    pi += 1
                }
                var arm_body = el_lower_expr(g_n_i2[found_m], cur_mod)
                arm_body = el_rewrite_resume_calls(arm_body, fr_psym, did_res_sym, disp_sym, cap_syms, cap_muts)
                if h_rk == 0 {
                    arm_stmts.push(el_mk_stmt_expr(arm_body, st, en))
                    arm_stmts.push(el_mk_stmt_expr(el_mk_return(el_mk_int(0, st, en), st, en), st, en))
                } else {
                    arm_stmts.push(el_mk_stmt_expr(el_mk_return(arm_body, st, en), st, en))
                }
                let arm_if = el_mk_if(
                    el_mk_binary(BOP_EQ, el_mk_path(op_sym_v, st, en), el_mk_int(oi, st, en), st, en),
                    el_mk_block(arm_stmts, -1, st, en), -1, st, en
                )
                d_stmts.push(el_mk_stmt_expr(arm_if, st, en))
            }
            oi += 1
        }
        let disp_blk = el_mk_block(d_stmts, el_zero_for_ty(disp_ret_ty, st, en), st, en)
        let disp_auth = el_eff_auth_sym(eid)
        disp_params.push(ast_new_sym(NK_CLAUSE_EFF, st, en, el_mk_ty_path(disp_auth, st, en), 0, 0, 0, disp_auth, 0))
        let disp_fn = ast_new_sym(NK_FN, st, en, FN_PUB, disp_ret_ty, disp_blk, -1, disp_sym, 0)
        ast_set_children(disp_fn, disp_params)
        let saved_m = g_cur_parse_mod
        g_cur_parse_mod = cur_mod
        mod_register_def_sym(cur_mod, disp_sym, disp_fn, 1)
        g_el_extra_items.push(disp_fn)
        g_cur_parse_mod = saved_m

        // Wrap `inner_body` in `|| -> i64 { ... }` and invoke `eff_rt_ctl_start` + `__ctl_disp_N`
        var cl_stmts = Vec.with_capacity(2)
        var cl_tail: i64 = -1
        if body_rk == 0 {
            cl_stmts.push(el_mk_stmt_expr(inner_body, st, en))
            cl_tail = el_mk_int(0, st, en)
        } else {
            cl_tail = el_mk_cast(inner_body, el_mk_ty_path(ES_I64, st, en), st, en)
        }
        let body_cl = ast_new_sym(NK_CLOSURE, st, en, el_mk_block(cl_stmts, cl_tail, st, en), 0, 0, 0, 0, 0)
        let fr_loc_sym = el_fresh_sym("__ctl_fr0_")
        stmts.push(el_mk_let(fr_loc_sym, el_mk_ty_path(ES_I64, st, en),
            el_mk_call2(ES_CTL_START, el_mk_int(eid, st, en), body_cl, st, en), false, st, en))
        var d_args = Vec.with_capacity(cap_syms.len() + 1)
        d_args.push(el_mk_arg(el_mk_path(fr_loc_sym, st, en), st, en))
        ci = 0
        while ci < cap_syms.len() {
            let cmode = if cap_muts[ci] != 0 { PM_MUT } else { PM_READ }
            d_args.push(ast_new_sym(NK_ARG, st, en, el_mk_path(cap_syms[ci], st, en), cmode, 0, 0, 0, 0))
            ci += 1
        }
        let call_disp = el_mk_call(disp_sym, d_args, st, en)
        el_loc_truncate(loc_mark)
        return el_wrap_scope_marker(el_mk_block(stmts, call_disp, st, en), el_eff_auth_sym(eid), st, en)
    }

    let ab_info = el_handler_abort_info(hnode, eid, cur_mod)
    let has_ab = ab_info != -1
    let ab_ty = if ab_info >= 0 { ab_info } else { -1 }

    let tok_sym = el_fresh_sym("__eff_tok_")
    let prev_sym = el_fresh_sym("__eff_prev_")
    let fr_sym = el_fresh_sym("__eff_fr_")

    if has_ab {
        stmts.push(el_mk_let(tok_sym, el_mk_ty_path(ES_I64, st, en), el_mk_call0(ES_EFF_NEXT_TOK, st, en), false, st, en))
    } else {
        stmts.push(el_mk_let(tok_sym, el_mk_ty_path(ES_I64, st, en), el_mk_int(0, st, en), false, st, en))
    }
    stmts.push(el_mk_let(prev_sym, el_mk_ty_path(ES_I64, st, en),
        el_mk_call1(ES_EFF_GET, el_mk_int(eid, st, en), st, en), false, st, en))
    el_loc_push(tok_sym, el_mk_ty_path(ES_I64, st, en), 0, 0)
    el_loc_push(prev_sym, el_mk_ty_path(ES_I64, st, en), 0, 0)

    let frame_lit = el_build_frame_lit(eid, hnode, tok_sym, prev_sym, ab_ty, cur_mod, st, en)
    stmts.push(el_mk_let(fr_sym, el_mk_ty_path(g_eff_frame_sym[eid], st, en), frame_lit, false, st, en))
    stmts.push(el_mk_let(SYM_UNDERSCORE, -1,
        el_mk_call2(ES_EFF_PUSH, el_mk_int(eid, st, en),
            el_mk_cast(el_mk_path(fr_sym, st, en), el_mk_ty_path(ES_I64, st, en), st, en), st, en),
        false, st, en))
    stmts.push(el_mk_defer(el_mk_call2(ES_EFF_POP, el_mk_int(eid, st, en), el_mk_path(prev_sym, st, en), st, en), st, en))

    el_loc_truncate(loc_mark)

    if has_ab {
        inner_body = el_wrap_body_with_abort_catch(inner_body, tok_sym, ab_ty, cur_mod, st, en)
    }
    if ret_arm_fn >= 0 {
        var r_psym = sym_intern_str("__eff_ret_x")
        if ast_clen(ret_arm_fn) >= 1 && g_n_kind[ast_child(ret_arm_fn, 0)] == NK_PARAM {
            r_psym = g_n_sym0[ast_child(ret_arm_fn, 0)]
        }
        var rstmts = Vec.with_capacity(1)
        rstmts.push(el_mk_let(r_psym, -1, inner_body, false, st, en))
        let rbody = el_lower_expr(g_n_i2[ret_arm_fn], cur_mod)
        inner_body = el_mk_block(rstmts, rbody, st, en)
    }
    el_wrap_scope_marker(el_mk_block(stmts, inner_body, st, en), el_eff_auth_sym(eid), st, en)
}

// Static linearity verification for `resume(...)` inside a `ctl` handler arm.
// Returns `true` if `node` definitely consumes `resume` on all non-diverging paths.
fn el_check_resume_linear(node: i64, already_used: bool) -> bool {
    if node < 0 { return already_used }
    let k: i64 = g_n_kind[node]
    if k == NK_CLOSURE || k == NK_FN || k == NK_HANDLER { return already_used }
    if k == NK_CALL {
        var used = already_used
        var i: i64 = 0
        while i < ast_clen(node) {
            used = el_check_resume_linear(g_n_i0[ast_child(node, i)], used)
            i += 1
        }
        let cal: i64 = g_n_i0[node]
        if cal >= 0 && g_n_kind[cal] == NK_PATH && g_n_sym0[cal] == SYM_RESUME {
            if used {
                diag_error(
                    "continuation_already_resumed",
                    "one-shot `ctl` continuation `resume` cannot be called more than once",
                    g_n_start[node], g_n_end[node],
                    "each `ctl` handler invocation captures a linear one-shot continuation that may be resumed at most once"
                )
            }
            return true
        }
        return el_check_resume_linear(cal, used)
    }
    if k == NK_BLOCK {
        var used = already_used
        var i: i64 = 0
        while i < ast_clen(node) {
            used = el_check_resume_linear(ast_child(node, i), used)
            i += 1
        }
        return el_check_resume_linear(g_n_i0[node], used)
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR { return el_check_resume_linear(g_n_i1[node], already_used) }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW || k == NK_TRY || k == NK_CAST {
        return el_check_resume_linear(g_n_i0[node], already_used)
    }
    if k == NK_UNARY { return el_check_resume_linear(g_n_i1[node], already_used) }
    if k == NK_BINARY || k == NK_ASSIGN {
        let u1 = el_check_resume_linear(g_n_i1[node], already_used)
        return el_check_resume_linear(g_n_i2[node], u1)
    }
    if k == NK_IF {
        let uc = el_check_resume_linear(g_n_i0[node], already_used)
        let ut = el_check_resume_linear(g_n_i1[node], uc)
        let ue = if g_n_i2[node] >= 0 { el_check_resume_linear(g_n_i2[node], uc) } else { uc }
        return ut && ue
    }
    if k == NK_MATCH {
        let us = el_check_resume_linear(g_n_i0[node], already_used)
        var all_used = ast_clen(node) > 0
        var i: i64 = 0
        while i < ast_clen(node) {
            let arm = ast_child(node, i)
            let ua = el_check_resume_linear(g_n_i2[arm], us)
            if !ua { all_used = false }
            i += 1
        }
        return all_used
    }
    if k == NK_WHILE || k == NK_FOR {
        let u0 = el_check_resume_linear(g_n_i0[node], already_used)
        let _ = el_check_resume_linear(g_n_i1[node], u0)
        return u0
    }
    already_used
}

fn el_node_mentions_sym(node: i64, target: i64) -> bool {
    if node < 0 { return false }
    let k: i64 = g_n_kind[node]
    if k == NK_PATH { return g_n_sym0[node] == target }
    if k == NK_BLOCK {
        var i: i64 = 0
        while i < ast_clen(node) {
            if el_node_mentions_sym(ast_child(node, i), target) { return true }
            i += 1
        }
        return el_node_mentions_sym(g_n_i0[node], target)
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR { return el_node_mentions_sym(g_n_i1[node], target) }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW ||
       k == NK_BREAK || k == NK_TRY || k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS ||
       k == NK_LOOP || k == NK_CLOSURE
    {
        return el_node_mentions_sym(g_n_i0[node], target)
    }
    if k == NK_UNARY { return el_node_mentions_sym(g_n_i1[node], target) }
    if k == NK_BINARY || k == NK_ASSIGN {
        return el_node_mentions_sym(g_n_i1[node], target) || el_node_mentions_sym(g_n_i2[node], target)
    }
    if k == NK_IF {
        return el_node_mentions_sym(g_n_i0[node], target) || el_node_mentions_sym(g_n_i1[node], target) || el_node_mentions_sym(g_n_i2[node], target)
    }
    if k == NK_WHILE || k == NK_FOR || k == NK_INDEX || k == NK_RANGE || k == NK_CATCH || k == NK_STMT_ASSERT || k == NK_STMT_CHECK {
        return el_node_mentions_sym(g_n_i0[node], target) || el_node_mentions_sym(g_n_i1[node], target)
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        if el_node_mentions_sym(g_n_i0[node], target) { return true }
        var i: i64 = 0
        while i < ast_clen(node) {
            if el_node_mentions_sym(g_n_i0[ast_child(node, i)], target) { return true }
            i += 1
        }
        return false
    }
    if k == NK_MATCH {
        if el_node_mentions_sym(g_n_i0[node], target) { return true }
        var i: i64 = 0
        while i < ast_clen(node) {
            let arm = ast_child(node, i)
            if el_node_mentions_sym(g_n_i1[arm], target) || el_node_mentions_sym(g_n_i2[arm], target) { return true }
            i += 1
        }
        return false
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR {
        var i: i64 = 0
        while i < ast_clen(node) {
            let ch = ast_child(node, i)
            let ev = if g_n_kind[ch] == NK_ARG { g_n_i0[ch] } else { ch }
            if el_node_mentions_sym(ev, target) { return true }
            i += 1
        }
    }
    false
}

fn el_rewrite_resume_calls(node: i64, fr_sym: i64, did_res_sym: i64, disp_sym: i64, cap_syms: Vec, cap_muts: Vec) -> i64 {
    if node < 0 { return -1 }
    let k: i64 = g_n_kind[node]
    let st: i64 = g_n_start[node]
    let en: i64 = g_n_end[node]
    if k == NK_FN || k == NK_HANDLER { return node }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[node]
        if cal >= 0 && g_n_kind[cal] == NK_PATH && g_n_sym0[cal] == SYM_RESUME {
            var val_e = el_mk_int(0, st, en)
            if ast_clen(node) >= 1 {
                val_e = el_rewrite_resume_calls(g_n_i0[ast_child(node, 0)], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
                val_e = el_mk_cast(val_e, el_mk_ty_path(ES_I64, st, en), st, en)
            }
            var rstmts = Vec.with_capacity(2)
            let set_res = ast_new_sym(NK_ASSIGN, st, en, AOP_ASSIGN, el_mk_path(did_res_sym, st, en), el_mk_int(1, st, en), 0, 0, 0)
            rstmts.push(el_mk_stmt_expr(set_res, st, en))
            rstmts.push(el_mk_let(SYM_UNDERSCORE, -1, el_mk_call2(ES_CTL_RESUME, el_mk_path(fr_sym, st, en), val_e, st, en), false, st, en))
            var dargs = Vec.with_capacity(cap_syms.len() + 1)
            dargs.push(el_mk_arg(el_mk_path(fr_sym, st, en), st, en))
            var ci: i64 = 0
            while ci < cap_syms.len() {
                let cmode = if cap_muts[ci] != 0 { PM_MUT } else { PM_READ }
                dargs.push(ast_new_sym(NK_ARG, st, en, el_mk_path(cap_syms[ci], st, en), cmode, 0, 0, 0, 0))
                ci += 1
            }
            return el_mk_block(rstmts, el_mk_call(disp_sym, dargs, st, en), st, en)
        }
        g_n_i0[node] = el_rewrite_resume_calls(cal, fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arg = ast_child(node, i)
            g_n_i0[arg] = el_rewrite_resume_calls(g_n_i0[arg], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
            i += 1
        }
        return node
    }
    if k == NK_METHOD_CALL {
        g_n_i0[node] = el_rewrite_resume_calls(g_n_i0[node], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arg = ast_child(node, i)
            g_n_i0[arg] = el_rewrite_resume_calls(g_n_i0[arg], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
            i += 1
        }
        return node
    }
    if k == NK_BLOCK {
        let cs: i64 = g_n_cstart[node]
        let n: i64 = g_n_clen[node]
        var i: i64 = 0
        while i < n {
            g_ch[cs + i] = el_rewrite_resume_calls(g_ch[cs + i], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
            i += 1
        }
        g_n_i0[node] = el_rewrite_resume_calls(g_n_i0[node], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
        return node
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        g_n_i1[node] = el_rewrite_resume_calls(g_n_i1[node], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
        return node
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW ||
       k == NK_BREAK || k == NK_TRY || k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS ||
       k == NK_LOOP || k == NK_CLOSURE
    {
        g_n_i0[node] = el_rewrite_resume_calls(g_n_i0[node], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
        return node
    }
    if k == NK_UNARY {
        g_n_i1[node] = el_rewrite_resume_calls(g_n_i1[node], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
        return node
    }
    if k == NK_BINARY || k == NK_ASSIGN {
        g_n_i1[node] = el_rewrite_resume_calls(g_n_i1[node], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
        g_n_i2[node] = el_rewrite_resume_calls(g_n_i2[node], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
        return node
    }
    if k == NK_IF {
        g_n_i0[node] = el_rewrite_resume_calls(g_n_i0[node], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
        g_n_i1[node] = el_rewrite_resume_calls(g_n_i1[node], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
        g_n_i2[node] = el_rewrite_resume_calls(g_n_i2[node], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
        return node
    }
    if k == NK_WHILE || k == NK_FOR || k == NK_INDEX || k == NK_RANGE || k == NK_CATCH || k == NK_STMT_ASSERT || k == NK_STMT_CHECK {
        g_n_i0[node] = el_rewrite_resume_calls(g_n_i0[node], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
        g_n_i1[node] = el_rewrite_resume_calls(g_n_i1[node], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
        return node
    }
    if k == NK_MATCH {
        g_n_i0[node] = el_rewrite_resume_calls(g_n_i0[node], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arm = ast_child(node, i)
            g_n_i1[arm] = el_rewrite_resume_calls(g_n_i1[arm], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
            g_n_i2[arm] = el_rewrite_resume_calls(g_n_i2[arm], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
            i += 1
        }
        return node
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR {
        let cs: i64 = g_n_cstart[node]
        let n: i64 = g_n_clen[node]
        var i: i64 = 0
        while i < n {
            let ch = g_ch[cs + i]
            if k == NK_STRUCT_LIT && g_n_kind[ch] == NK_ARG {
                g_n_i0[ch] = el_rewrite_resume_calls(g_n_i0[ch], fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
            } else {
                g_ch[cs + i] = el_rewrite_resume_calls(ch, fr_sym, did_res_sym, disp_sym, cap_syms, cap_muts)
            }
            i += 1
        }
    }
    node
}

fn el_handler_depends_on_eff(hid: i64, target_eid: i64) -> bool {
    if hid < 0 || target_eid < 0 { return false }
    if g_hnd_eff_id[hid] == target_eid { return false }
    let hnode: i64 = g_hnd_node[hid]
    let target_esym: i64 = g_eff_sym[target_eid]
    let target_auth = el_eff_auth_sym(target_eid)
    var i: i64 = 0
    while i < ast_clen(hnode) {
        let ch = ast_child(hnode, i)
        if g_n_kind[ch] == NK_CLAUSE_EFF {
            let declared = el_resolve_local_eff_in(g_hnd_mod[hid], g_n_sym0[ch])
            if declared == target_eid { return true }
            if target_auth != 0 && g_n_sym0[ch] == target_auth { return true }
        }
        if g_n_kind[ch] == NK_FN {
            if el_node_mentions_sym(g_n_i2[ch], target_esym) { return true }
            let ost: i64 = g_eff_op_start[target_eid]
            let olen: i64 = g_eff_op_len[target_eid]
            var oi: i64 = 0
            while oi < olen {
                if el_node_mentions_sym(g_n_i2[ch], g_op_disp_sym[ost + oi]) { return true }
                oi += 1
            }
        }
        i += 1
    }
    false
}

fn el_is_builtin_with_h(h: i64) -> bool {
    if h < 0 || g_n_kind[h] != NK_METHOD_CALL { return false }
    let r: i64 = g_n_i0[h]
    if r < 0 || g_n_kind[r] != NK_PATH { return false }
    let rsym: i64 = g_n_sym0[r]
    if rsym == SYM_ARENA || rsym == SYM_SIM { return true }
    if rsym == SYM_TASK && (g_n_sym0[h] == SYM_DETERMINISTIC || g_n_sym0[h] == SYM_MULTI_THREAD) { return true }
    let rn = sym_str(rsym)
    let mn = sym_str(g_n_sym0[h])
    if (str.eq(rn, "env") && str.eq(mn, "allow_keys")) ||
       (str.eq(rn, "proc") && str.eq(mn, "allow_bins")) ||
       (str.eq(rn, "net") && str.eq(mn, "allow_hosts"))
    {
        return true
    }
    false
}

// ---------------------------------------------------------------------------
// Recursive Expression & Statement Lowerer
// ---------------------------------------------------------------------------
fn el_lower_expr(node: i64, cur_mod: i64) -> i64 {
    if node < 0 { return -1 }
    let k: i64 = g_n_kind[node]
    let st: i64 = g_n_start[node]
    let en: i64 = g_n_end[node]

    // Effect operation call: `Eff.op(args...)` or `mod_alias.Eff.op(args...)`
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[node]
        let msym: i64 = g_n_sym0[node]
        var eid: i64 = -1
        if r >= 0 && g_n_kind[r] == NK_PATH && el_loc_find(g_n_sym0[r]) < 0 {
            eid = el_resolve_eff_in(cur_mod, g_n_sym0[r])
        } else if r >= 0 && g_n_kind[r] == NK_FIELD_ACCESS {
            let base: i64 = g_n_i0[r]
            if base >= 0 && g_n_kind[base] == NK_PATH && el_loc_find(g_n_sym0[base]) < 0 {
                let tmod = mod_resolve_alias_sym(cur_mod, g_n_sym0[base])
                if tmod >= 0 {
                    eid = g_eff_by_key.get_or((tmod << 32) | (g_n_sym0[r] & 0xFFFFFFFF), -1)
                }
            }
        }
        if eid >= 0 {
            let oidx = el_find_op(eid, msym)
            if oidx >= 0 {
                el_ensure_eff_imports(cur_mod, eid)
                var args = Vec.with_capacity(ast_clen(node))
                var i: i64 = 0
                while i < ast_clen(node) {
                    let arg = ast_child(node, i)
                    let av = el_lower_expr(g_n_i0[arg], cur_mod)
                    args.push(el_mk_arg(av, g_n_start[arg], g_n_end[arg]))
                    i += 1
                }
                return el_mk_call(g_op_disp_sym[oidx], args, st, en)
            }
        }
        g_n_i0[node] = el_lower_expr(r, cur_mod)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arg = ast_child(node, i)
            g_n_i0[arg] = el_lower_expr(g_n_i0[arg], cur_mod)
            i += 1
        }
        return node
    }

    // Inline `handle { body } with Eff1 { ... } [with Eff2 { ... }]`
    if k == NK_HANDLE {
        var cur = el_lower_expr(g_n_i0[node], cur_mod)
        let nh = ast_clen(node)
        var hi: i64 = nh - 1
        while hi >= 0 {
            let h = ast_child(node, hi)
            cur = el_lower_inline_handler_wrap(h, cur, cur_mod, st, en)
            hi -= 1
        }
        return cur
    }

    // `with H1, H2, ... { body }` (keeps built-in Arena/Sim/task.deterministic intact!)
    if k == NK_WITH {
        let nh = ast_clen(node)
        var builtin_hs = Vec.with_capacity(nh)
        var user_hs = Vec.with_capacity(nh)
        var i: i64 = 0
        while i < nh {
            let h = ast_child(node, i)
            if el_is_builtin_with_h(h) {
                builtin_hs.push(h)
            } else {
                user_hs.push(h)
            }
            i += 1
        }
        var cur = el_lower_expr(g_n_i0[node], cur_mod)
        if user_hs.len() == 0 {
            // Pure built-in `with Arena.new()` / `with Sim.new(...)` — preserve untouched!
            i = 0
            while i < builtin_hs.len() {
                let bh: i64 = builtin_hs[i]
                var ai: i64 = 0
                while ai < ast_clen(bh) {
                    let arg = ast_child(bh, ai)
                    g_n_i0[arg] = el_lower_expr(g_n_i0[arg], cur_mod)
                    ai += 1
                }
                i += 1
            }
            g_n_i0[node] = cur
            return node
        }

        // Topological dependency ordering for distinct-effect named handlers in `with H1, H2`:
        // If `H_i` depends on effect `Eff_j` handled by `H_j` (`Eff_i != Eff_j`), install `H_j`
        // outer to `H_i` while preserving left-to-right stacking for same-effect middleware!
        if user_hs.len() >= 2 {
            var pass: i64 = 0
            while pass < user_hs.len() {
                var swapped = false
                var si: i64 = 0
                while si + 1 < user_hs.len() {
                    let h_a: i64 = user_hs[si]
                    let h_b: i64 = user_hs[si + 1]
                    let hid_a = el_match_named_with_expr(h_a, cur_mod)
                    let hid_b = el_match_named_with_expr(h_b, cur_mod)
                    if hid_a >= 0 && hid_b >= 0 && g_hnd_eff_id[hid_a] != g_hnd_eff_id[hid_b] {
                        if el_handler_depends_on_eff(hid_a, g_hnd_eff_id[hid_b]) &&
                           !el_handler_depends_on_eff(hid_b, g_hnd_eff_id[hid_a])
                        {
                            user_hs[si] = h_b
                            user_hs[si + 1] = h_a
                            swapped = true
                        }
                    }
                    si += 1
                }
                if !swapped { break }
                pass += 1
            }
        }

        // Stack user handlers left-to-right (rightmost is innermost!)
        var ui: i64 = user_hs.len() - 1
        while ui >= 0 {
            let uh: i64 = user_hs[ui]
            if el_expr_is_memfs(uh, cur_mod) {
                cur = el_lower_memfs_wrap(uh, cur, cur_mod, st, en)
            } else {
                let hid = el_match_named_with_expr(uh, cur_mod)
                if hid >= 0 {
                    cur = el_lower_named_handler_wrap(hid, uh, cur, cur_mod, st, en)
                }
            }
            ui -= 1
        }

        if builtin_hs.len() > 0 {
            let bw = ast_new_sym(NK_WITH, st, en, cur, 0, 0, 0, 0, 0)
            ast_set_children(bw, builtin_hs)
            return bw
        }
        return cur
    }

    // User `catch` inside a program with abortable effects must rethrow active aborts!
    if k == NK_CATCH {
        g_n_i0[node] = el_lower_expr(g_n_i0[node], cur_mod)
        let mark = g_loc_sym.len()
        var bsym: i64 = g_n_sym0[node]
        if bsym <= 0 || bsym == SYM_UNDERSCORE {
            if g_el_any_abort != 0 {
                bsym = el_fresh_sym("__eff_uc_")
                ast_set_sym0(node, bsym)
            }
        }
        if bsym > 0 && bsym != SYM_UNDERSCORE { el_loc_push(bsym, -1, 0, 0) }
        g_n_i1[node] = el_lower_expr(g_n_i1[node], cur_mod)
        el_loc_truncate(mark)
        if g_el_any_abort != 0 {
            el_ensure_rt_imports(cur_mod)
            var re_stmts = Vec.with_capacity(1)
            re_stmts.push(el_mk_stmt_expr(el_mk_throw(el_mk_path(bsym, st, en), st, en), st, en))
            let re_blk = el_mk_block(re_stmts, -1, st, en)
            var orig_empty = Vec.new()
            let orig_blk = if g_n_kind[g_n_i1[node]] == NK_BLOCK { g_n_i1[node] } else { el_mk_block(orig_empty, g_n_i1[node], st, en) }
            g_n_i1[node] = el_mk_if(
                el_mk_binary(BOP_NE, el_mk_call0(ES_EFF_IS_ABORTING, st, en), el_mk_int(0, st, en), st, en),
                re_blk, orig_blk, st, en
            )
        }
        return node
    }

    if k == NK_BLOCK {
        let mark = g_loc_sym.len()
        let cs: i64 = g_n_cstart[node]
        let n: i64 = g_n_clen[node]
        var i: i64 = 0
        while i < n {
            let s = g_ch[cs + i]
            let sk: i64 = g_n_kind[s]
            if sk == NK_STMT_LET || sk == NK_STMT_VAR {
                g_n_i1[s] = el_lower_expr(g_n_i1[s], cur_mod)
                let bsym: i64 = g_n_sym0[s]
                var bty: i64 = g_n_i0[s]
                if bty < 0 { bty = el_infer_expr_ty(g_n_i1[s], cur_mod) }
                let is_mfs = if el_ty_is_memfs(bty) || el_expr_is_memfs(g_n_i1[s], cur_mod) { 1 } else { 0 }
                el_loc_push(bsym, bty, if sk == NK_STMT_VAR { 1 } else { 0 }, is_mfs)
            } else {
                g_ch[cs + i] = el_lower_expr(s, cur_mod)
            }
            i += 1
        }
        g_n_i0[node] = el_lower_expr(g_n_i0[node], cur_mod)
        el_loc_truncate(mark)
        return node
    }

    if k == NK_STMT_LET || k == NK_STMT_VAR {
        g_n_i1[node] = el_lower_expr(g_n_i1[node], cur_mod)
        return node
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW ||
       k == NK_BREAK || k == NK_BECOME || k == NK_TRY || k == NK_COMPTIME || k == NK_LOOP ||
       k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS ||
       k == NK_VATTR || k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP ||
       k == NK_VNODE_CODE || k == NK_VNODE_STMT
    {
        g_n_i0[node] = el_lower_expr(g_n_i0[node], cur_mod)
        return node
    }
    if k == NK_UNARY {
        g_n_i1[node] = el_lower_expr(g_n_i1[node], cur_mod)
        return node
    }
    if k == NK_BINARY || k == NK_ASSIGN {
        g_n_i1[node] = el_lower_expr(g_n_i1[node], cur_mod)
        g_n_i2[node] = el_lower_expr(g_n_i2[node], cur_mod)
        return node
    }
    if k == NK_IF {
        g_n_i0[node] = el_lower_expr(g_n_i0[node], cur_mod)
        g_n_i1[node] = el_lower_expr(g_n_i1[node], cur_mod)
        g_n_i2[node] = el_lower_expr(g_n_i2[node], cur_mod)
        return node
    }
    if k == NK_WHILE || k == NK_INDEX || k == NK_RANGE || k == NK_STMT_ASSERT || k == NK_STMT_CHECK {
        g_n_i0[node] = el_lower_expr(g_n_i0[node], cur_mod)
        g_n_i1[node] = el_lower_expr(g_n_i1[node], cur_mod)
        return node
    }
    if k == NK_FOR {
        g_n_i0[node] = el_lower_expr(g_n_i0[node], cur_mod)
        let mark = g_loc_sym.len()
        el_loc_push(g_n_sym0[node], -1, 0, 0)
        g_n_i1[node] = el_lower_expr(g_n_i1[node], cur_mod)
        el_loc_truncate(mark)
        return node
    }
    if k == NK_CLOSURE {
        let mark = g_loc_sym.len()
        var i: i64 = 0
        while i < ast_clen(node) {
            let p = ast_child(node, i)
            let pty: i64 = g_n_i1[p]
            el_loc_push(g_n_sym0[p], pty, if g_n_i0[p] == PM_MUT { 1 } else { 0 }, if el_ty_is_memfs(pty) { 1 } else { 0 })
            i += 1
        }
        g_n_i0[node] = el_lower_expr(g_n_i0[node], cur_mod)
        el_loc_truncate(mark)
        return node
    }
    if k == NK_CALL {
        g_n_i0[node] = el_lower_expr(g_n_i0[node], cur_mod)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arg = ast_child(node, i)
            g_n_i0[arg] = el_lower_expr(g_n_i0[arg], cur_mod)
            i += 1
        }
        return node
    }
    if k == NK_MATCH {
        g_n_i0[node] = el_lower_expr(g_n_i0[node], cur_mod)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arm = ast_child(node, i)
            g_n_i1[arm] = el_lower_expr(g_n_i1[arm], cur_mod)
            g_n_i2[arm] = el_lower_expr(g_n_i2[arm], cur_mod)
            i += 1
        }
        return node
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR ||
       k == NK_VIEW || k == NK_VNODE_ELEM || k == NK_VNODE_IF || k == NK_VNODE_FOR
    {
        if k == NK_VNODE_IF || k == NK_VNODE_FOR {
            g_n_i0[node] = el_lower_expr(g_n_i0[node], cur_mod)
        }
        let cs: i64 = g_n_cstart[node]
        let n: i64 = g_n_clen[node]
        var i: i64 = 0
        while i < n {
            let ch = g_ch[cs + i]
            if k == NK_STRUCT_LIT && g_n_kind[ch] == NK_ARG {
                g_n_i0[ch] = el_lower_expr(g_n_i0[ch], cur_mod)
            } else {
                g_ch[cs + i] = el_lower_expr(ch, cur_mod)
            }
            i += 1
        }
    }
    node
}

fn el_lower_fn(f: i64) {
    let body: i64 = g_n_i2[f]
    if body < 0 { return }
    let fmod: i64 = g_n_mod[f]
    let saved_mod = g_cur_parse_mod
    g_cur_parse_mod = fmod
    let mark = g_loc_sym.len()
    var i: i64 = 0
    while i < ast_clen(f) {
        let ch = ast_child(f, i)
        if g_n_kind[ch] == NK_PARAM {
            let pty: i64 = g_n_i1[ch]
            el_loc_push(g_n_sym0[ch], pty, if g_n_i0[ch] == PM_MUT { 1 } else { 0 }, if el_ty_is_memfs(pty) { 1 } else { 0 })
        }
        i += 1
    }
    g_n_i2[f] = el_lower_expr(body, fmod)
    el_loc_truncate(mark)
    g_cur_parse_mod = saved_mod
}

// ---------------------------------------------------------------------------
// Blood-Style `MemFs` Service Substitution Hook for `std.fs`
// ---------------------------------------------------------------------------
fn el_memfs_hook_name(fn_name: str) -> str {
    if str.eq(fn_name, "read_text")   { return "memfs_read_text" }
    if str.eq(fn_name, "write_text")  { return "memfs_write_text" }
    if str.eq(fn_name, "append_text") { return "memfs_append_text" }
    if str.eq(fn_name, "exists")      { return "memfs_exists" }
    if str.eq(fn_name, "is_file")     { return "memfs_is_file" }
    if str.eq(fn_name, "is_dir")      { return "memfs_is_dir" }
    if str.eq(fn_name, "file_size")   { return "memfs_file_size" }
    if str.eq(fn_name, "remove")      { return "memfs_remove" }
    if str.eq(fn_name, "remove_all")  { return "memfs_remove_all" }
    if str.eq(fn_name, "mkdir_all")   { return "memfs_mkdir_all" }
    if str.eq(fn_name, "read_lines")  { return "memfs_read_lines" }
    if str.eq(fn_name, "read_bytes")  { return "memfs_read_bytes" }
    if str.eq(fn_name, "read_head")   { return "memfs_read_head" }
    if str.eq(fn_name, "write_bytes") { return "memfs_write_bytes" }
    if str.eq(fn_name, "copy_file")   { return "memfs_copy_file" }
    if str.eq(fn_name, "rename")      { return "memfs_rename" }
    if str.eq(fn_name, "list_dir")    { return "memfs_list_dir" }
    if str.eq(fn_name, "walk_dir")    { return "memfs_walk_dir" }
    ""
}

fn el_instrument_std_fs(mod_node: i64) {
    if g_el_mfs_mid < 0 { return }
    let fs_mid = g_mod_by_key.get_or("std.fs", -1)
    if fs_mid < 0 { return }

    let saved_mod = g_cur_parse_mod
    g_cur_parse_mod = fs_mid
    mod_add_sym_import_sym(fs_mid, ES_MFS_ACTIVE, g_el_mfs_mid, ES_MFS_ACTIVE)

    let n = ast_clen(mod_node)
    var i: i64 = 0
    while i < n {
        let it = ast_child(mod_node, i)
        if g_n_kind[it] == NK_FN && g_n_mod[it] == fs_mid && g_n_i2[it] >= 0 {
            let fn_name = sym_str(g_n_sym0[it])
            let hook = el_memfs_hook_name(fn_name)
            if str.len(hook) > 0 {
                let hsym = sym_intern_str(hook)
                mod_add_sym_import_sym(fs_mid, hsym, g_el_mfs_mid, hsym)
                let body: i64 = g_n_i2[it]
                let st: i64 = g_n_start[it]
                let en: i64 = g_n_end[it]

                // Collect parameter paths to forward to `memfs_<op>(...)`
                var hargs = Vec.with_capacity(2)
                var pi: i64 = 0
                while pi < ast_clen(it) {
                    let ch = ast_child(it, pi)
                    if g_n_kind[ch] == NK_PARAM {
                        hargs.push(el_mk_arg(el_mk_path(g_n_sym0[ch], st, en), st, en))
                    }
                    pi += 1
                }
                let hcall = el_mk_call(hsym, hargs, st, en)
                var ret_stmts = Vec.with_capacity(1)
                ret_stmts.push(el_mk_stmt_expr(el_mk_return(hcall, st, en), st, en))
                let guard_if = el_mk_if(
                    el_mk_call0(ES_MFS_ACTIVE, st, en),
                    el_mk_block(ret_stmts, -1, st, en), -1, st, en
                )

                var new_stmts = Vec.with_capacity(ast_clen(body) + 1)
                new_stmts.push(el_mk_stmt_expr(guard_if, st, en))
                if g_n_kind[body] == NK_BLOCK {
                    var bi: i64 = 0
                    while bi < ast_clen(body) {
                        new_stmts.push(ast_child(body, bi))
                        bi += 1
                    }
                    g_n_i2[it] = el_mk_block(new_stmts, g_n_i0[body], st, en)
                } else {
                    g_n_i2[it] = el_mk_block(new_stmts, body, st, en)
                }
            }
        }
        i += 1
    }
    g_cur_parse_mod = saved_mod
}

// ---------------------------------------------------------------------------
// Public Entry Points
// ---------------------------------------------------------------------------

/// Lowers all user-defined algebraic effects, named & inline handlers, `abort`
/// early-exit unwinding, and `MemFs` service overrides in `mod_node` before
/// semantic checking and MIR/Wasm lowering.
/// O(1) fast-path exit when no user effects/handlers/MemFs exist in the program.
pub fn effects_lower_module(mod_node: i64) {
    if g_el_inited == 1 { g_el_scope_wrappers.clear() }
    if mod_node < 0 { return }
    if g_p_has_user_effects == 0 && g_p_has_memfs == 0 { return }

    el_init()
    g_el_rt_mid = g_mod_by_key.get_or("std.effects_rt", -1)
    g_el_mfs_mid = g_mod_by_key.get_or("std.memfs", -1)

    let n = ast_clen(mod_node)

    // Pass 1: Register all non-std `NK_EFFECT` declarations with operations
    var i: i64 = 0
    while i < n {
        let it = ast_child(mod_node, i)
        if g_n_kind[it] == NK_EFFECT && g_mod_is_std[g_n_mod[it]] == 0 && ast_clen(it) > 0 {
            let eid = g_eff_node.len()
            let mid: i64 = g_n_mod[it]
            let esym: i64 = g_n_sym0[it]
            let fsym = sym_intern_str(str.concat("__EffFrame_", str.concat(str.from_i64(eid), str.concat("_", el_safe_ident(sym_str(esym))))))
            let ost = g_op_node.len()
            var has_ab: i64 = 0
            var has_ctl: i64 = 0
            var oi: i64 = 0
            while oi < ast_clen(it) {
                let op = ast_child(it, oi)
                if g_n_kind[op] == NK_FN {
                    let osym: i64 = g_n_sym0[op]
                    let is_ab = if (g_n_i0[op] & FN_ABORT) != 0 { 1 } else { 0 }
                    let is_ctl = if (g_n_i0[op] & FN_CTL) != 0 { 1 } else { 0 }
                    if is_ab != 0 { has_ab = 1; g_el_any_abort = 1 }
                    if is_ctl != 0 { has_ctl = 1 }
                    g_op_eff.push(eid)
                    g_op_node.push(op)
                    g_op_sym.push(osym)
                    g_op_field_sym.push(sym_intern_str(str.concat("h_", sym_str(osym))))
                    g_op_disp_sym.push(sym_intern_str(str.concat("__eff_disp_", str.concat(str.from_i64(eid), str.concat("_", sym_str(osym))))))
                    g_op_is_abort.push(is_ab)
                    g_op_can_abort.push(is_ab)
                    g_op_is_ctl.push(is_ctl)
                }
                oi += 1
            }
            let olen = g_op_node.len() - ost
            if olen > 0 {
                g_eff_node.push(it)
                g_eff_mod.push(mid)
                g_eff_sym.push(esym)
                el_note_eff_auth(eid, esym)
                g_eff_frame_sym.push(fsym)
                g_eff_can_abort.push(has_ab)
                g_eff_has_ctl.push(has_ctl)
                g_eff_op_start.push(ost)
                g_eff_op_len.push(olen)
                g_eff_by_key.insert((mid << 32) | (esym & 0xFFFFFFFF), eid)
                if !g_eff_by_sym.contains(esym) { g_eff_by_sym.insert(esym, eid) }
            }
        }
        i += 1
    }

    // Pass 2: Register all top-level `NK_HANDLER` items & prescan abort usages
    i = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let k: i64 = g_n_kind[it]
        let mid: i64 = g_n_mod[it]
        if k == NK_HANDLER && g_mod_is_std[mid] == 0 {
            let eid = el_resolve_eff_in(mid, g_n_sym1[it])
            if eid >= 0 {
                let hid = g_hnd_node.len()
                let hsym: i64 = g_n_sym0[it]
                let mk_sym = sym_intern_str(str.concat("__eff_mk_", str.concat(str.from_i64(hid), str.concat("_", el_safe_ident(sym_str(hsym))))))
                g_hnd_node.push(it)
                g_hnd_mod.push(mid)
                g_hnd_sym.push(hsym)
                g_hnd_eff_id.push(eid)
                g_hnd_mk_sym.push(mk_sym)
                g_hnd_has_abort.push(0)
                g_hnd_abort_ty.push(-1)
                g_hnd_by_key.insert((mid << 32) | (hsym & 0xFFFFFFFF), hid)
                if !g_hnd_by_sym.contains(hsym) { g_hnd_by_sym.insert(hsym, hid) }
                el_scan_handler_aborts(it, mid)
            }
        } else if g_mod_is_std[mid] == 0 {
            if k == NK_FN { el_prescan_node_aborts(g_n_i2[it], mid) }
            else if k == NK_TEST { el_prescan_node_aborts(g_n_i0[it], mid) }
            else if k == NK_IMPL {
                var j: i64 = 0
                while j < ast_clen(it) {
                    let mf = ast_child(it, j)
                    if g_n_kind[mf] == NK_FN { el_prescan_node_aborts(g_n_i2[mf], mid) }
                    j += 1
                }
            }
        }
        i += 1
    }

    // Pass 3: Generate frame structs & dispatch functions for all user effects
    var ei: i64 = 0
    while ei < g_eff_node.len() {
        el_generate_effect_items(ei)
        ei += 1
    }

    // Pass 4: Propagate `throws` across call graph for abortable effects
    el_propagate_fn_aborts(mod_node)

    // Pass 5: Generate constructor functions & state structs for top-level named handlers
    var hi: i64 = 0
    while hi < g_hnd_node.len() {
        el_generate_named_handler(hi)
        hi += 1
    }

    // Pass 6: Lower all user function bodies, impl methods, and tests
    i = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let mid: i64 = g_n_mod[it]
        if g_mod_is_std[mid] == 0 {
            let k: i64 = g_n_kind[it]
            if k == NK_FN {
                el_lower_fn(it)
            } else if k == NK_IMPL {
                var j: i64 = 0
                while j < ast_clen(it) {
                    let mf = ast_child(it, j)
                    if g_n_kind[mf] == NK_FN { el_lower_fn(mf) }
                    j += 1
                }
            } else if k == NK_TEST {
                let saved_mod = g_cur_parse_mod
                g_cur_parse_mod = mid
                g_n_i0[it] = el_lower_expr(g_n_i0[it], mid)
                g_cur_parse_mod = saved_mod
            }
        }
        i += 1
    }

    // Pass 7: Instrument `std.fs` ONLY when `MemFs` is actually used in the program!
    if g_p_has_memfs != 0 || g_el_mfs_mid >= 0 {
        el_instrument_std_fs(mod_node)
    }

    // Pass 8: Append generated structs/functions to `mod_node` (dropping lowered `NK_HANDLER` items)
    if g_el_extra_items.len() > 0 || g_hnd_node.len() > 0 {
        var new_items = Vec.with_capacity(n + g_el_extra_items.len())
        i = 0
        while i < n {
            let it = ast_child(mod_node, i)
            if !(g_n_kind[it] == NK_HANDLER && g_mod_is_std[g_n_mod[it]] == 0) {
                new_items.push(it)
            }
            i += 1
        }
        i = 0
        while i < g_el_extra_items.len() {
            new_items.push(g_el_extra_items[i])
            i += 1
        }
        ast_set_children(mod_node, new_items)
    }
}

/// Converts synthetic effect-scope `NK_WITH` wrappers (used by `check_module`)
/// into zero-cost `NK_BLOCK` nodes, so that `mir_lower_module` can
/// preserve exact expression kinds, struct types, and ownership inference.
pub fn effects_finalize_for_codegen() {
    if g_el_inited == 0 || g_el_scope_wrappers.len() == 0 { return }
    var i: i64 = 0
    while i < g_el_scope_wrappers.len() {
        let w: i64 = g_el_scope_wrappers[i]
        g_n_kind[w] = NK_BLOCK
        g_n_clen[w] = 0
        g_n_sym0[w] = 0
        i += 1
    }
    g_el_scope_wrappers.clear()
}
