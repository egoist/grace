// compiler/derive.grace — Compile-Time `@derive(...)` AST Codegen and
// `comptime for` Struct-Field Reflection Expansion Pass.
//
// Runs directly on the unified AST immediately after parsing/linking and before
// `check_module` / `mir_lower_module`, expanding `@derive(Eq, Clone, Debug, Default, Json)`
// into ordinary `impl` blocks and unrolling `comptime for` field loops into concrete
// AST statements and `NK_FIELD_ACCESS` nodes.
//
// Fast-path O(1) exit when no `@derive` and no `comptime for` appear in the program.

use std.str
use std.collections.{HashMap, HashSet}
use compiler.ast.*

// ---------------------------------------------------------------------------
// Derive Trait Bitmasks
// ---------------------------------------------------------------------------
const DRV_EQ: i64      = 1
const DRV_CLONE: i64   = 2
const DRV_DEBUG: i64   = 4
const DRV_DEFAULT: i64 = 8
const DRV_JSON: i64    = 16
const DRV_ORD: i64     = 32
const DRV_HASH: i64    = 64
const DRV_DISPLAY: i64 = 128
const DRV_PACK: i64    = 256
const DRV_ABI_C: i64   = 512
const DRV_SOA: i64     = 1024

// Field type classification tags
const FTK_INT: i64     = 1
const FTK_FLOAT: i64   = 2
const FTK_BOOL: i64    = 3
const FTK_STR: i64     = 4
const FTK_STRUCT: i64  = 5
const FTK_ENUM: i64    = 6
const FTK_VEC: i64     = 7
const FTK_STRVEC: i64  = 8
const FTK_BYTES: i64   = 9
const FTK_CONT: i64    = 10
const FTK_OTHER: i64   = 11

// ---------------------------------------------------------------------------
// Cached Symbols & Per-Expansion State (lazily initialized on first use)
// ---------------------------------------------------------------------------
static mut g_drv_inited: i64 = 0

static mut DS_EQ_TRAIT: i64      = 0
static mut DS_CLONE_TRAIT: i64   = 0
static mut DS_DEBUG_TRAIT: i64   = 0
static mut DS_DEFAULT_TRAIT: i64 = 0
static mut DS_JSON_TRAIT: i64    = 0
static mut DS_ORD_TRAIT: i64     = 0
static mut DS_HASH_TRAIT: i64    = 0
static mut DS_DISPLAY_TRAIT: i64 = 0
static mut DS_PACK_TRAIT: i64    = 0
static mut DS_ABI_C_TRAIT: i64   = 0
static mut DS_SOA_TRAIT: i64     = 0

static mut DS_EQ: i64            = 0
static mut DS_CMP: i64           = 0
static mut DS_HASH: i64          = 0
static mut DS_U64_TY: i64        = 0
static mut DS_CLONE: i64         = 0
static mut DS_DEBUG: i64         = 0
static mut DS_TO_STR: i64        = 0
static mut DS_DEFAULT: i64       = 0
static mut DS_TO_JSON: i64       = 0
static mut DS_FROM_JSON: i64     = 0

static mut DS_OTHER: i64         = 0
static mut DS_RAW: i64           = 0
static mut DS_SB_VAR: i64        = 0
static mut DS_JB_VAR: i64        = 0
static mut DS_DOC_VAR: i64       = 0
static mut DS_TRIM_VAR: i64      = 0
static mut DS_SELF_ARG: i64      = 0
static mut DS_GRACE_JSON: i64    = 0
static mut DS_JSON_BUILDER: i64  = 0

static mut DS_BOOL_TY: i64       = 0
static mut DS_I64_TY: i64        = 0
static mut DS_PUSH_STR: i64      = 0
static mut DS_PUSH_BYTE: i64     = 0
static mut DS_PUSH_I64: i64      = 0
static mut DS_PUSH_F64: i64      = 0
static mut DS_PUSH_BOOL: i64     = 0
static mut DS_BEGIN_OBJ: i64     = 0
static mut DS_END_OBJ: i64       = 0
static mut DS_BEGIN_ARR: i64     = 0
static mut DS_END_ARR: i64       = 0
static mut DS_KV_I64: i64        = 0
static mut DS_KV_F64: i64        = 0
static mut DS_KV_BOOL: i64       = 0
static mut DS_KV_STR: i64        = 0
static mut DS_KV_RAW: i64        = 0
static mut DS_KV_NULL: i64       = 0
static mut DS_GET_I64: i64       = 0
static mut DS_GET_PATH_I64: i64  = 0
static mut DS_GET_PATH_F64: i64  = 0
static mut DS_GET_PATH_BOOL: i64 = 0
static mut DS_HAS_PATH: i64      = 0
static mut DS_PATH_LEN: i64      = 0
static mut DS_PATH_KIND: i64     = 0

// Reflection symbols
static mut DS_FIELDS: i64        = 0
static mut DS_TYPE_NS: i64       = 0
static mut DS_NAME: i64          = 0
static mut DS_TYPE_NAME: i64     = 0
static mut DS_TY: i64            = 0
static mut DS_INDEX: i64         = 0
static mut DS_IDX: i64           = 0
static mut DS_IS_PUB: i64        = 0

// Per-run tables
static mut g_drv_masks: HashMap       = 0 // node_id -> DRV_* bitmask
static mut g_drv_user_mths: HashSet   = 0 // packed(mid, pair(type_sym, mth_sym)) -> exists
static mut g_drv_enum_helpers: HashMap = 0 // packed(en_node, mth_sym) -> helper fn SymId
static mut g_drv_has_enum: i64        = 0
static mut g_drv_tmp_seq: i64         = 0

// Comptime-for substitution stack
static mut g_cf_idx_sym: Vec    = 0
static mut g_cf_idx_val: Vec    = 0
static mut g_cf_fld_sym: Vec    = 0
static mut g_cf_fld_nsym: Vec   = 0
static mut g_cf_fld_name: StrVec = 0
static mut g_cf_fld_tstr: StrVec = 0
static mut g_cf_fld_pub: Vec    = 0
static mut g_cf_cur_mod: i64    = 0

// Enum-method rewrite local scope stack
static mut g_er_var_sym: Vec    = 0
static mut g_er_en_node: Vec    = 0
static mut g_er_st_node: Vec    = 0
static mut g_er_cur_mod: i64    = 0
static mut g_er_cur_owner: i64  = 0

// Last classified field type metadata
static mut g_ft_kind: i64 = 0
static mut g_ft_node: i64 = -1
static mut g_ft_mod: i64  = -1
static mut g_ft_ty: i64   = -1

fn drv_init() {
    if g_drv_inited == 1 {
        g_drv_masks.clear()
        g_drv_user_mths.clear()
        g_drv_enum_helpers.clear()
        g_drv_has_enum = 0
        g_drv_tmp_seq = 0
        g_cf_idx_sym.clear()
        g_cf_idx_val.clear()
        g_cf_fld_sym.clear()
        g_cf_fld_nsym.clear()
        g_cf_fld_name.clear()
        g_cf_fld_tstr.clear()
        g_cf_fld_pub.clear()
        g_er_var_sym.clear()
        g_er_en_node.clear()
        g_er_st_node.clear()
        return
    }
    DS_EQ_TRAIT      = sym_intern_str("Eq")
    DS_CLONE_TRAIT   = sym_intern_str("Clone")
    DS_DEBUG_TRAIT   = sym_intern_str("Debug")
    DS_DEFAULT_TRAIT = sym_intern_str("Default")
    DS_JSON_TRAIT    = sym_intern_str("Json")
    DS_ORD_TRAIT     = sym_intern_str("Ord")
    DS_HASH_TRAIT    = sym_intern_str("Hash")
    DS_DISPLAY_TRAIT = sym_intern_str("Display")
    DS_PACK_TRAIT    = sym_intern_str("Pack")
    DS_ABI_C_TRAIT   = sym_intern_str("Abi.C")
    DS_SOA_TRAIT     = sym_intern_str("SoA")

    DS_EQ            = SYM_EQ
    DS_CMP           = sym_intern_str("cmp")
    DS_HASH          = sym_intern_str("hash")
    DS_U64_TY        = sym_intern_str("u64")
    DS_CLONE         = sym_intern_str("clone")
    DS_DEBUG         = sym_intern_str("debug")
    DS_TO_STR        = SYM_TO_STR
    DS_DEFAULT       = sym_intern_str("default")
    DS_TO_JSON       = SYM_TO_JSON
    DS_FROM_JSON     = sym_intern_str("from_json")

    DS_OTHER         = sym_intern_str("other")
    DS_RAW           = sym_intern_str("raw")
    DS_SB_VAR        = sym_intern_str("__drv_sb")
    DS_JB_VAR        = sym_intern_str("__drv_jb")
    DS_DOC_VAR       = sym_intern_str("__drv_doc")
    DS_TRIM_VAR      = sym_intern_str("__drv_raw")
    DS_SELF_ARG      = sym_intern_str("__drv_self")
    DS_GRACE_JSON    = sym_intern_str("__grace_json")
    DS_JSON_BUILDER  = sym_intern_str("JsonBuilder")

    DS_BOOL_TY       = sym_intern_str("bool")
    DS_I64_TY        = sym_intern_str("i64")
    DS_PUSH_STR      = sym_intern_str("push_str")
    DS_PUSH_BYTE     = sym_intern_str("push_byte")
    DS_PUSH_I64      = sym_intern_str("push_i64")
    DS_PUSH_F64      = sym_intern_str("push_f64")
    DS_PUSH_BOOL     = sym_intern_str("push_bool")
    DS_BEGIN_OBJ     = sym_intern_str("begin_obj")
    DS_END_OBJ       = sym_intern_str("end_obj")
    DS_BEGIN_ARR     = sym_intern_str("begin_arr")
    DS_END_ARR       = sym_intern_str("end_arr")
    DS_KV_I64        = sym_intern_str("kv_i64")
    DS_KV_F64        = sym_intern_str("kv_f64")
    DS_KV_BOOL       = sym_intern_str("kv_bool")
    DS_KV_STR        = sym_intern_str("kv_str")
    DS_KV_RAW        = sym_intern_str("kv_raw")
    DS_KV_NULL       = sym_intern_str("kv_null")
    DS_GET_I64       = sym_intern_str("get_i64")
    DS_GET_PATH_I64  = sym_intern_str("get_path_i64")
    DS_GET_PATH_F64  = sym_intern_str("get_path_f64")
    DS_GET_PATH_BOOL = sym_intern_str("get_path_bool")
    DS_HAS_PATH      = sym_intern_str("has_path")
    DS_PATH_LEN      = sym_intern_str("path_len")
    DS_PATH_KIND     = sym_intern_str("path_kind")

    DS_FIELDS        = sym_intern_str("fields")
    DS_TYPE_NS       = sym_intern_str("Type")
    DS_NAME          = sym_intern_str("name")
    DS_TYPE_NAME     = sym_intern_str("type_name")
    DS_TY            = sym_intern_str("ty")
    DS_INDEX         = sym_intern_str("index")
    DS_IDX           = sym_intern_str("idx")
    DS_IS_PUB        = sym_intern_str("is_pub")

    g_drv_masks        = HashMap.with_capacity(32)
    g_drv_user_mths    = HashSet.with_capacity(64)
    g_drv_enum_helpers = HashMap.with_capacity(32)
    g_drv_has_enum     = 0
    g_drv_tmp_seq      = 0

    g_cf_idx_sym  = Vec.with_capacity(8)
    g_cf_idx_val  = Vec.with_capacity(8)
    g_cf_fld_sym  = Vec.with_capacity(8)
    g_cf_fld_nsym = Vec.with_capacity(8)
    g_cf_fld_name = StrVec.with_capacity(8)
    g_cf_fld_tstr = StrVec.with_capacity(8)
    g_cf_fld_pub  = Vec.with_capacity(8)

    g_er_var_sym  = Vec.with_capacity(32)
    g_er_en_node  = Vec.with_capacity(32)
    g_er_st_node  = Vec.with_capacity(32)
    g_drv_inited  = 1
}

// ---------------------------------------------------------------------------
// Low-Level AST Builder Helpers
// ---------------------------------------------------------------------------

fn d_pack2(a: i64, b: i64) -> i64 {
    (a << 32) | (b & 0xFFFFFFFF)
}

fn d_fresh_sym(prefix: str) -> i64 {
    g_drv_tmp_seq += 1
    sym_intern_str(str.concat(prefix, str.from_i64(g_drv_tmp_seq)))
}

fn d_path(sym: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, sym, sym)
}

fn d_lit_int(v: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_LIT_INT, st, en, v, 0, 0, 0, 0, 0)
}

fn d_lit_float0(st: i64, en: i64) -> i64 {
    ast_new_sym(NK_LIT_FLOAT, st, en, 0, 0, 0, 0, ast_lit_put("0.0"), 0)
}

fn d_lit_bool(v: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_LIT_BOOL, st, en, if v != 0 { 1 } else { 0 }, 0, 0, 0, if v != 0 { SYM_TRUE } else { SYM_FALSE }, 0)
}

fn d_lit_str(s: str, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_LIT_STR, st, en, 0, 0, 0, 0, ast_lit_put(s), 0)
}

fn d_ty_path(full_sym: i64, last_sym: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_TY_PATH, st, en, 0, 0, 0, 0, full_sym, last_sym)
}

fn d_field(base: i64, fsym: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_FIELD_ACCESS, st, en, base, 0, 0, 0, fsym, 0)
}

fn d_unary(op: i64, inner: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_UNARY, st, en, op, inner, 0, 0, 0, 0)
}

fn d_bin(op: i64, lhs: i64, rhs: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_BINARY, st, en, op, lhs, rhs, 0, 0, 0)
}

fn d_arg(val: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_ARG, st, en, val, PM_READ, 0, 0, 0, 0)
}

fn d_named_arg(fsym: i64, val: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_ARG, st, en, val, PM_READ, 0, 0, fsym, 0)
}

fn d_call_vec(callee: i64, args: Vec, st: i64, en: i64) -> i64 {
    let id = ast_new_sym(NK_CALL, st, en, callee, 0, 0, 0, 0, 0)
    ast_set_children(id, args)
    id
}

fn d_mcall_vec(recv: i64, msym: i64, args: Vec, st: i64, en: i64) -> i64 {
    let id = ast_new_sym(NK_METHOD_CALL, st, en, recv, 0, 0, 0, msym, 0)
    ast_set_children(id, args)
    id
}

fn d_mcall0(recv: i64, msym: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_METHOD_CALL, st, en, recv, 0, 0, 0, msym, 0)
}

fn d_mcall1(recv: i64, msym: i64, a0: i64, st: i64, en: i64) -> i64 {
    var args = Vec.with_capacity(1)
    args.push(d_arg(a0, st, en))
    d_mcall_vec(recv, msym, args, st, en)
}

fn d_mcall2(recv: i64, msym: i64, a0: i64, a1: i64, st: i64, en: i64) -> i64 {
    var args = Vec.with_capacity(2)
    args.push(d_arg(a0, st, en))
    args.push(d_arg(a1, st, en))
    d_mcall_vec(recv, msym, args, st, en)
}

fn d_stmt_expr(e: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_STMT_EXPR, st, en, e, 0, 0, 0, 0, 0)
}

fn d_stmt_let(bsym: i64, ty: i64, init: i64, is_var: bool, st: i64, en: i64) -> i64 {
    let pat = ast_new_sym(NK_PAT_IDENT, st, en, 0, 0, 0, 0, bsym, 0)
    let sk = if is_var { NK_STMT_VAR } else { NK_STMT_LET }
    ast_new_sym(sk, st, en, ty, init, 0, pat, bsym, 0)
}

fn d_return(val: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_RETURN, st, en, val, 0, 0, 0, 0, 0)
}

fn d_if(cond: i64, then_b: i64, else_e: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_IF, st, en, cond, then_b, else_e, 0, 0, 0)
}

fn d_block(stmts: Vec, tail: i64, st: i64, en: i64) -> i64 {
    let id = ast_new_sym(NK_BLOCK, st, en, tail, 0, 0, 0, 0, 0)
    ast_set_children(id, stmts)
    id
}

fn d_param(psym: i64, ty: i64, is_self: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_PARAM, st, en, PM_READ, ty, is_self, 0, psym, 0)
}

fn d_fn(name_sym: i64, owner_sym: i64, params: Vec, ret_ty: i64, body: i64, st: i64, en: i64) -> i64 {
    let id = ast_new_sym(NK_FN, st, en, FN_PUB, ret_ty, body, -1, name_sym, owner_sym)
    ast_set_children(id, params)
    id
}

// Converts a type node `Sub` or `mod.Sub` into a receiver expression `Sub` or `mod.Sub`.
fn d_type_recv_expr(ty: i64, st: i64, en: i64) -> i64 {
    let full_sym: i64 = g_n_sym0[ty]
    let last_sym: i64 = g_n_sym1[ty]
    if full_sym != last_sym && full_sym > 0 {
        let dot = sym_find_dot(full_sym)
        if dot > 0 {
            let pfx = sym_prefix_sym(full_sym, dot)
            return d_field(d_path(pfx, st, en), last_sym, st, en)
        }
    }
    d_path(last_sym, st, en)
}

// Builds a `NK_STRUCT_LIT` matching the type path `Sub` or `mod.Sub`.
fn d_struct_lit(ty: i64, fields: Vec, st: i64, en: i64) -> i64 {
    let full_sym: i64 = g_n_sym0[ty]
    let last_sym: i64 = g_n_sym1[ty]
    var mod_sym: i64 = 0
    if full_sym != last_sym && full_sym > 0 {
        let dot = sym_find_dot(full_sym)
        if dot > 0 { mod_sym = sym_prefix_sym(full_sym, dot) }
    }
    let id = ast_new_sym(NK_STRUCT_LIT, st, en, 0, 0, 0, 0, last_sym, mod_sym)
    ast_set_children(id, fields)
    id
}

// ---------------------------------------------------------------------------
// Type Resolution, Formatting, and Classification
// ---------------------------------------------------------------------------

fn drv_type_node_to_str(ty: i64) -> str {
    if ty < 0 { return "unknown" }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_PATH {
        let base = ast_str0(ty)
        let n = ast_clen(ty)
        if n == 0 { return base }
        var sb = StringBuilder.with_capacity(str.len(base) + 16)
        sb.push_str(base)
        sb.push_byte(91) // '['
        var i: i64 = 0
        while i < n {
            if i > 0 { sb.push_str(", ") }
            sb.push_str(drv_type_node_to_str(ast_child(ty, i)))
            i += 1
        }
        sb.push_byte(93) // ']'
        return sb.finish()
    }
    if k == NK_TY_REF {
        let inner = drv_type_node_to_str(g_n_i1[ty])
        if g_n_i0[ty] != 0 { return str.concat("&mut ", inner) }
        return str.concat("&", inner)
    }
    if k == NK_TY_SLICE {
        return str.concat("[", str.concat(drv_type_node_to_str(g_n_i0[ty]), "]"))
    }
    if k == NK_TY_ARRAY {
        return str.concat("[", str.concat(drv_type_node_to_str(g_n_i0[ty]), "; N]"))
    }
    if k == NK_TY_OPT {
        return str.concat(drv_type_node_to_str(g_n_i0[ty]), "?")
    }
    if k == NK_TY_TUPLE {
        let n = ast_clen(ty)
        var sb = StringBuilder.with_capacity(24)
        sb.push_byte(40)
        var i: i64 = 0
        while i < n {
            if i > 0 { sb.push_str(", ") }
            sb.push_str(drv_type_node_to_str(ast_child(ty, i)))
            i += 1
        }
        sb.push_byte(41)
        return sb.finish()
    }
    if k == NK_TY_UNIT { return "()" }
    if k == NK_TY_NEVER { return "never" }
    if k == NK_TY_FN { return "fn" }
    if k == NK_TY_REFINED { return drv_type_node_to_str(g_n_i0[ty]) }
    "unknown"
}

fn drv_resolve_type_item(ty: i64, mid: i64, depth: i64) -> i64 {
    if ty < 0 || depth > 8 { return -1 }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_REF { return drv_resolve_type_item(g_n_i1[ty], mid, depth + 1) }
    if k == NK_TY_REFINED { return drv_resolve_type_item(g_n_i0[ty], mid, depth + 1) }
    if k != NK_TY_PATH { return -1 }
    let full_sym: i64 = g_n_sym0[ty]
    let last_sym: i64 = g_n_sym1[ty]
    var nid: i64 = -1
    var nmid: i64 = mid
    if full_sym != last_sym && full_sym > 0 {
        let dot = sym_find_dot(full_sym)
        if dot > 0 {
            let tmod = mod_resolve_alias_sym(mid, sym_prefix_sym(full_sym, dot))
            if tmod >= 0 {
                nid = mod_resolve_member_sym(tmod, last_sym)
                nmid = tmod
            }
        }
    } else {
        nid = mod_resolve_local_sym(mid, last_sym)
        if nid >= 0 { nmid = g_res_mod }
    }
    if nid >= 0 && g_n_kind[nid] == NK_TYPE_ALIAS {
        return drv_resolve_type_item(g_n_i0[nid], nmid, depth + 1)
    }
    if nid >= 0 {
        g_ft_mod = nmid
    }
    nid
}

fn drv_classify_type(ty: i64, mid: i64, depth: i64) {
    g_ft_kind = FTK_OTHER
    g_ft_node = -1
    g_ft_mod = -1
    g_ft_ty = ty
    if ty < 0 || depth > 8 { return }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_REF { drv_classify_type(g_n_i1[ty], mid, depth + 1); return }
    if k == NK_TY_REFINED { drv_classify_type(g_n_i0[ty], mid, depth + 1); return }
    if k != NK_TY_PATH { return }

    let last_sym: i64 = g_n_sym1[ty]
    let fl = sym_flags(last_sym)
    if (fl & SYMF_PRIM_INT) != 0 { g_ft_kind = FTK_INT; return }
    if (fl & SYMF_PRIM_FLOAT) != 0 { g_ft_kind = FTK_FLOAT; return }
    if (fl & SYMF_PRIM_BOOL) != 0 { g_ft_kind = FTK_BOOL; return }
    if (fl & SYMF_PRIM_STR) != 0 { g_ft_kind = FTK_STR; return }
    if last_sym == SYM_VEC { g_ft_kind = FTK_VEC; return }
    if last_sym == SYM_STRVEC { g_ft_kind = FTK_STRVEC; return }
    if last_sym == SYM_BYTES { g_ft_kind = FTK_BYTES; return }
    if last_sym == SYM_SB { g_ft_kind = FTK_CONT; return }

    let nid = drv_resolve_type_item(ty, mid, depth)
    if nid >= 0 {
        let nk: i64 = g_n_kind[nid]
        if nk == NK_STRUCT {
            // Treat stdlib handle structs like HashMap/HashSet/StrMap/Dict as containers
            if (sym_flags(last_sym) & SYMF_MOD_OWNED_RT) != 0 && ast_clen(nid) == 0 {
                g_ft_kind = FTK_CONT
                g_ft_node = nid
                return
            }
            g_ft_kind = FTK_STRUCT
            g_ft_node = nid
            return
        }
        if nk == NK_ENUM {
            g_ft_kind = FTK_ENUM
            g_ft_node = nid
            return
        }
    }
    let tn = sym_str(last_sym)
    if str.eq(tn, "HashMap") || str.eq(tn, "HashSet") || str.eq(tn, "StrMap") ||
       str.eq(tn, "Dict") || str.eq(tn, "Deque") || str.eq(tn, "BinaryHeap") ||
       str.eq(tn, "BitSet")
    {
        g_ft_kind = FTK_CONT
    }
}

fn drv_has_user_mth(mid: i64, type_sym: i64, mth_sym: i64) -> bool {
    let pair = sym_concat_dot(type_sym, mth_sym)
    g_drv_user_mths.contains(d_pack2(mid, pair))
}

fn drv_type_has_method(nid: i64, trait_bit: i64, mth_sym: i64) -> bool {
    if nid < 0 { return false }
    if (g_drv_masks.get_or(nid, 0) & trait_bit) != 0 { return true }
    drv_has_user_mth(g_n_mod[nid], g_n_sym0[nid], mth_sym)
}

fn drv_enum_helper_sym(en_node: i64, mth_sym: i64) -> i64 {
    g_drv_enum_helpers.get_or(d_pack2(en_node, mth_sym), 0)
}

// Ensures helper function for `en_node` is callable from `cur_mid`, returning its SymId.
fn drv_enum_helper_in_mod(en_node: i64, mth_sym: i64, cur_mid: i64) -> i64 {
    let hsym = drv_enum_helper_sym(en_node, mth_sym)
    if hsym <= 0 { return 0 }
    let en_mid: i64 = g_n_mod[en_node]
    if en_mid != cur_mid {
        mod_add_sym_import_sym(cur_mid, hsym, en_mid, hsym)
    }
    hsym
}

// Builds a call to a derived/impl method on a struct or enum value.
fn drv_call_type_method1(ty: i64, nid: i64, is_enum: bool, mth_sym: i64, a0: i64, cur_mid: i64, st: i64, en: i64) -> i64 {
    if is_enum {
        let hsym = drv_enum_helper_in_mod(nid, mth_sym, cur_mid)
        if hsym > 0 {
            var args = Vec.with_capacity(1)
            args.push(d_arg(a0, st, en))
            return d_call_vec(d_path(hsym, st, en), args, st, en)
        }
    }
    d_mcall1(d_type_recv_expr(ty, st, en), mth_sym, a0, st, en)
}

fn drv_call_type_method2(ty: i64, nid: i64, is_enum: bool, mth_sym: i64, a0: i64, a1: i64, cur_mid: i64, st: i64, en: i64) -> i64 {
    if is_enum {
        let hsym = drv_enum_helper_in_mod(nid, mth_sym, cur_mid)
        if hsym > 0 {
            var args = Vec.with_capacity(2)
            args.push(d_arg(a0, st, en))
            args.push(d_arg(a1, st, en))
            return d_call_vec(d_path(hsym, st, en), args, st, en)
        }
    }
    d_mcall2(d_type_recv_expr(ty, st, en), mth_sym, a0, a1, st, en)
}

fn drv_call_type_method0(ty: i64, nid: i64, is_enum: bool, mth_sym: i64, cur_mid: i64, st: i64, en: i64) -> i64 {
    if is_enum {
        let hsym = drv_enum_helper_in_mod(nid, mth_sym, cur_mid)
        if hsym > 0 {
            var args = Vec.new()
            return d_call_vec(d_path(hsym, st, en), args, st, en)
        }
    }
    d_mcall0(d_type_recv_expr(ty, st, en), mth_sym, st, en)
}

// ---------------------------------------------------------------------------
// Section 1: `comptime for` Struct-Field Reflection & AST Cloner
// ---------------------------------------------------------------------------

fn cf_find_idx_val(sym: i64) -> i64 {
    var i = g_cf_idx_sym.len() - 1
    while i >= 0 {
        if g_cf_idx_sym[i] == sym { return g_cf_idx_val[i] }
        i -= 1
    }
    -1
}

fn cf_find_fld_frame(sym: i64) -> i64 {
    var i = g_cf_fld_sym.len() - 1
    while i >= 0 {
        if g_cf_fld_sym[i] == sym { return i }
        i -= 1
    }
    -1
}

// Resolves `Point.fields` / `mod.Point.fields` / `Type.fields(Point)` / `Type.fields(mod.Point)`.
// Returns the `NK_STRUCT` node ID, or -1 if not a struct-fields reflection iterator.
// Sets `g_cf_err_tname` if it looks like `.fields` / `Type.fields(...)` on a non-struct.
static mut g_cf_err_tname: str = ""
static mut g_cf_is_fields_iter: i64 = 0

fn cf_resolve_type_expr(e: i64, mid: i64) -> i64 {
    if e < 0 { return -1 }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        g_cf_err_tname = sym_str(sym)
        let dot = sym_find_dot(sym)
        if dot > 0 {
            let tmod = mod_resolve_alias_sym(mid, sym_prefix_sym(sym, dot))
            if tmod < 0 { return -1 }
            let nid = mod_resolve_member_sym(tmod, g_n_sym1[e])
            if nid >= 0 && g_n_kind[nid] == NK_TYPE_ALIAS {
                return drv_resolve_type_item(g_n_i0[nid], tmod, 0)
            }
            return nid
        }
        let nid = mod_resolve_local_sym(mid, sym)
        if nid >= 0 && g_n_kind[nid] == NK_TYPE_ALIAS {
            return drv_resolve_type_item(g_n_i0[nid], g_res_mod, 0)
        }
        return nid
    }
    if k == NK_FIELD_ACCESS && g_n_kind[g_n_i0[e]] == NK_PATH {
        let bsym: i64 = g_n_sym0[g_n_i0[e]]
        let fsym: i64 = g_n_sym0[e]
        g_cf_err_tname = str.concat(sym_str(bsym), str.concat(".", sym_str(fsym)))
        let tmod = mod_resolve_alias_sym(mid, bsym)
        if tmod >= 0 {
            let nid = mod_resolve_member_sym(tmod, fsym)
            if nid >= 0 && g_n_kind[nid] == NK_TYPE_ALIAS {
                return drv_resolve_type_item(g_n_i0[nid], tmod, 0)
            }
            return nid
        }
    }
    -1
}

fn cf_resolve_fields_iter(iter: i64, mid: i64) -> i64 {
    g_cf_is_fields_iter = 0
    g_cf_err_tname = ""
    if iter < 0 { return -1 }
    let k: i64 = g_n_kind[iter]
    // Form 1: `TypeName.fields` or `mod.TypeName.fields`
    if k == NK_FIELD_ACCESS && g_n_sym0[iter] == DS_FIELDS {
        g_cf_is_fields_iter = 1
        let nid = cf_resolve_type_expr(g_n_i0[iter], mid)
        if nid >= 0 && g_n_kind[nid] == NK_STRUCT { return nid }
        return -1
    }
    // Form 2: `Type.fields(TypeName)` or `Type.fields(mod.TypeName)`
    if k == NK_METHOD_CALL && g_n_sym0[iter] == DS_FIELDS && ast_clen(iter) == 1 {
        let recv: i64 = g_n_i0[iter]
        if recv >= 0 && g_n_kind[recv] == NK_PATH && g_n_sym0[recv] == DS_TYPE_NS {
            g_cf_is_fields_iter = 1
            let arg = ast_child(iter, 0)
            let nid = cf_resolve_type_expr(g_n_i0[arg], mid)
            if nid >= 0 && g_n_kind[nid] == NK_STRUCT { return nid }
            return -1
        }
    }
    -1
}

// Constant-evaluates a simple expression inside `comptime if` (after substitution).
// Returns: kind via g_ce_res_k (0=fail, 1=int, 2=bool, 3=str), int/bool in g_ce_res_i, str in g_ce_res_s.
static mut g_ce_res_k: i64 = 0
static mut g_ce_res_i: i64 = 0
static mut g_ce_res_s: str = ""

fn cf_eval_const(e: i64) {
    g_ce_res_k = 0
    g_ce_res_i = 0
    g_ce_res_s = ""
    if e < 0 { return }
    let k: i64 = g_n_kind[e]
    if k == NK_COMPTIME { cf_eval_const(g_n_i0[e]); return }
    if k == NK_LIT_INT || k == NK_LIT_CHAR || k == NK_LIT_BYTE {
        g_ce_res_k = 1
        g_ce_res_i = g_n_i0[e]
        return
    }
    if k == NK_LIT_BOOL {
        g_ce_res_k = 2
        g_ce_res_i = if g_n_i0[e] != 0 { 1 } else { 0 }
        return
    }
    if k == NK_LIT_STR {
        g_ce_res_k = 3
        g_ce_res_s = ast_str0(e)
        return
    }
    if k == NK_UNARY {
        let op: i64 = g_n_i0[e]
        cf_eval_const(g_n_i1[e])
        if op == UOP_NOT && g_ce_res_k == 2 {
            g_ce_res_i = if g_ce_res_i == 0 { 1 } else { 0 }
            return
        }
        if op == UOP_NEG && g_ce_res_k == 1 {
            g_ce_res_i = 0 - g_ce_res_i
            return
        }
        g_ce_res_k = 0
        return
    }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        cf_eval_const(g_n_i1[e])
        let lk = g_ce_res_k
        let li = g_ce_res_i
        let ls = g_ce_res_s
        if lk == 0 { return }
        if op == BOP_AND && lk == 2 && li == 0 {
            g_ce_res_k = 2
            g_ce_res_i = 0
            return
        }
        if op == BOP_OR && lk == 2 && li != 0 {
            g_ce_res_k = 2
            g_ce_res_i = 1
            return
        }
        cf_eval_const(g_n_i2[e])
        let rk = g_ce_res_k
        let ri = g_ce_res_i
        let rs = g_ce_res_s
        if rk == 0 || lk != rk { g_ce_res_k = 0; return }
        if lk == 1 {
            if op == BOP_ADD { g_ce_res_k = 1; g_ce_res_i = li + ri; return }
            if op == BOP_SUB { g_ce_res_k = 1; g_ce_res_i = li - ri; return }
            if op == BOP_MUL { g_ce_res_k = 1; g_ce_res_i = li * ri; return }
            if op == BOP_DIV && ri != 0 { g_ce_res_k = 1; g_ce_res_i = li / ri; return }
            if op == BOP_MOD && ri != 0 { g_ce_res_k = 1; g_ce_res_i = li % ri; return }
            if op == BOP_EQ { g_ce_res_k = 2; g_ce_res_i = if li == ri { 1 } else { 0 }; return }
            if op == BOP_NE { g_ce_res_k = 2; g_ce_res_i = if li != ri { 1 } else { 0 }; return }
            if op == BOP_LT { g_ce_res_k = 2; g_ce_res_i = if li < ri { 1 } else { 0 }; return }
            if op == BOP_LE { g_ce_res_k = 2; g_ce_res_i = if li <= ri { 1 } else { 0 }; return }
            if op == BOP_GT { g_ce_res_k = 2; g_ce_res_i = if li > ri { 1 } else { 0 }; return }
            if op == BOP_GE { g_ce_res_k = 2; g_ce_res_i = if li >= ri { 1 } else { 0 }; return }
        } else if lk == 2 {
            if op == BOP_EQ { g_ce_res_k = 2; g_ce_res_i = if li == ri { 1 } else { 0 }; return }
            if op == BOP_NE { g_ce_res_k = 2; g_ce_res_i = if li != ri { 1 } else { 0 }; return }
            if op == BOP_AND { g_ce_res_k = 2; g_ce_res_i = if li != 0 && ri != 0 { 1 } else { 0 }; return }
            if op == BOP_OR { g_ce_res_k = 2; g_ce_res_i = if li != 0 || ri != 0 { 1 } else { 0 }; return }
        } else if lk == 3 {
            if op == BOP_EQ { g_ce_res_k = 2; g_ce_res_i = if str.eq(ls, rs) { 1 } else { 0 }; return }
            if op == BOP_NE { g_ce_res_k = 2; g_ce_res_i = if !str.eq(ls, rs) { 1 } else { 0 }; return }
            if op == BOP_ADD { g_ce_res_k = 3; g_ce_res_s = str.concat(ls, rs); return }
        }
        g_ce_res_k = 0
        return
    }
}

// Evaluates a `comptime if` (`NK_IF` node) in statement position, appending resulting statements into `out`.
fn cf_eval_comptime_if_into(if_node: i64, mut out: Vec) {
    if if_node < 0 { return }
    let cond = cf_clone_node(g_n_i0[if_node])
    cf_eval_const(cond)
    if g_ce_res_k == 2 {
        if g_ce_res_i != 0 {
            let tb: i64 = g_n_i1[if_node]
            if tb >= 0 && g_n_kind[tb] == NK_BLOCK {
                cf_clone_block_stmts_into(tb, mut out)
            } else if tb >= 0 {
                let ce = cf_clone_node(tb)
                out.push(d_stmt_expr(ce, g_n_start[tb], g_n_end[tb]))
            }
        } else {
            let ee: i64 = g_n_i2[if_node]
            if ee >= 0 {
                if g_n_kind[ee] == NK_IF {
                    cf_eval_comptime_if_into(ee, mut out)
                } else if g_n_kind[ee] == NK_BLOCK {
                    cf_clone_block_stmts_into(ee, mut out)
                } else {
                    let ce = cf_clone_node(ee)
                    out.push(d_stmt_expr(ce, g_n_start[ee], g_n_end[ee]))
                }
            }
        }
        return
    }
    // Non-constant condition: fall back to emitting runtime `if`
    let cl = cf_clone_node(if_node)
    out.push(d_stmt_expr(cl, g_n_start[if_node], g_n_end[if_node]))
}

// Evaluates a `comptime if` (`NK_IF` node) in expression position.
fn cf_eval_comptime_if_expr(if_node: i64) -> i64 {
    let st: i64 = g_n_start[if_node]
    let en: i64 = g_n_end[if_node]
    let cond = cf_clone_node(g_n_i0[if_node])
    cf_eval_const(cond)
    if g_ce_res_k == 2 {
        if g_ce_res_i != 0 {
            let tb: i64 = g_n_i1[if_node]
            let cl = cf_clone_node(tb)
            if cl >= 0 && g_n_kind[cl] == NK_BLOCK && ast_clen(cl) == 0 && g_n_i0[cl] >= 0 {
                return g_n_i0[cl]
            }
            return cl
        } else {
            let ee: i64 = g_n_i2[if_node]
            if ee < 0 { return d_block(Vec.new(), -1, st, en) }
            if g_n_kind[ee] == NK_IF { return cf_eval_comptime_if_expr(ee) }
            let cl = cf_clone_node(ee)
            if cl >= 0 && g_n_kind[cl] == NK_BLOCK && ast_clen(cl) == 0 && g_n_i0[cl] >= 0 {
                return g_n_i0[cl]
            }
            return cl
        }
    }
    cf_clone_node(if_node)
}

// Unrolls a `NK_COMPTIME(NK_FOR(...))` node into `out` statements.
fn cf_unroll_for_into(for_node: i64, mut out: Vec) {
    let st: i64 = g_n_start[for_node]
    let en: i64 = g_n_end[for_node]
    let iter: i64 = g_n_i0[for_node]
    let body: i64 = g_n_i1[for_node]
    let snode = cf_resolve_fields_iter(iter, g_cf_cur_mod)
    if snode < 0 {
        if g_cf_is_fields_iter != 0 {
            diag_error(
                "comptime_reflect_error",
                str.concat("cannot reflect fields of `", str.concat(g_cf_err_tname, "` (expected a struct type)")),
                g_n_start[iter], g_n_end[iter],
                "use `StructName.fields` or `Type.fields(StructName)` on a struct"
            )
        } else {
            diag_error(
                "comptime_reflect_error",
                "unsupported `comptime for` iterator",
                g_n_start[iter], g_n_end[iter],
                "use `comptime for field in StructName.fields` or `comptime for i, field in Type.fields(StructName)`"
            )
        }
        return
    }

    var idx_sym: i64 = 0
    var fld_sym: i64 = g_n_sym0[for_node]
    if g_n_sym1[for_node] > 0 {
        idx_sym = g_n_sym0[for_node]
        fld_sym = g_n_sym1[for_node]
    }

    let nf = ast_clen(snode)
    var fi: i64 = 0
    while fi < nf {
        let f = ast_child(snode, fi)
        let fnsym: i64 = g_n_sym0[f]
        let fname = sym_str(fnsym)
        let ftstr = drv_type_node_to_str(g_n_i0[f])
        let fpub: i64 = if g_n_i1[f] != 0 { 1 } else { 0 }

        g_cf_idx_sym.push(idx_sym)
        g_cf_idx_val.push(fi)
        g_cf_fld_sym.push(fld_sym)
        g_cf_fld_nsym.push(fnsym)
        g_cf_fld_name.push(fname)
        g_cf_fld_tstr.push(ftstr)
        g_cf_fld_pub.push(fpub)

        var iter_stmts = Vec.with_capacity(8)
        if body >= 0 && g_n_kind[body] == NK_BLOCK {
            cf_clone_block_stmts_into(body, mut iter_stmts)
        } else if body >= 0 {
            let ce = cf_clone_node(body)
            iter_stmts.push(d_stmt_expr(ce, st, en))
        }

        let _ = g_cf_idx_sym.pop()
        let _ = g_cf_idx_val.pop()
        let _ = g_cf_fld_sym.pop()
        let _ = g_cf_fld_nsym.pop()
        let _ = g_cf_fld_name.pop()
        let _ = g_cf_fld_tstr.pop()
        let _ = g_cf_fld_pub.pop()

        if iter_stmts.len() > 0 {
            let blk = d_block(iter_stmts, -1, st, en)
            out.push(d_stmt_expr(blk, st, en))
        }
        fi += 1
    }
}

// Clones every statement (and tail expression as statement) of block `blk` into `out`,
// expanding nested `comptime for` and `comptime if` inline.
fn cf_clone_block_stmts_into(blk: i64, mut out: Vec) {
    let n = ast_clen(blk)
    var i: i64 = 0
    while i < n {
        let s = ast_child(blk, i)
        if g_n_kind[s] == NK_STMT_EXPR {
            let inner: i64 = g_n_i0[s]
            if inner >= 0 && g_n_kind[inner] == NK_COMPTIME {
                let ci: i64 = g_n_i0[inner]
                if ci >= 0 && g_n_kind[ci] == NK_FOR {
                    cf_unroll_for_into(ci, mut out)
                    i += 1
                    continue
                }
                if ci >= 0 && g_n_kind[ci] == NK_IF {
                    cf_eval_comptime_if_into(ci, mut out)
                    i += 1
                    continue
                }
            }
        }
        out.push(cf_clone_node(s))
        i += 1
    }
    let tail: i64 = g_n_i0[blk]
    if tail >= 0 {
        if g_n_kind[tail] == NK_COMPTIME {
            let ci: i64 = g_n_i0[tail]
            if ci >= 0 && g_n_kind[ci] == NK_FOR {
                cf_unroll_for_into(ci, mut out)
                return
            }
            if ci >= 0 && g_n_kind[ci] == NK_IF {
                cf_eval_comptime_if_into(ci, mut out)
                return
            }
        }
        let ct = cf_clone_node(tail)
        out.push(d_stmt_expr(ct, g_n_start[tail], g_n_end[tail]))
    }
}

// Deep-clones AST node `id` under the active `comptime for` substitution environment.
fn cf_clone_node(id: i64) -> i64 {
    if id < 0 { return -1 }
    let k: i64 = g_n_kind[id]
    let st: i64 = g_n_start[id]
    let en: i64 = g_n_end[id]
    let i0: i64 = g_n_i0[id]
    let i1: i64 = g_n_i1[id]
    let i2: i64 = g_n_i2[id]
    let i3: i64 = g_n_i3[id]
    let s0: i64 = g_n_sym0[id]
    let s1: i64 = g_n_sym1[id]

    // 1. Substitute index variable `i` -> integer literal
    if k == NK_PATH {
        let iv = cf_find_idx_val(s0)
        if iv >= 0 { return d_lit_int(iv, st, en) }
        return ast_new_sym(NK_PATH, st, en, i0, i1, i2, i3, s0, s1)
    }

    // 2. Substitute `field.name`, `field.type_name`, `field.ty`, `field.index`, `field.is_pub`,
    //    and dynamic field access `val.(field)` / `val.(field.name)`!
    if k == NK_FIELD_ACCESS {
        if s0 == SYM_DYN_FIELD {
            let base_cl = cf_clone_node(i0)
            var fsym: i64 = 0
            if i1 >= 0 && g_n_kind[i1] == NK_PATH {
                let fi = cf_find_fld_frame(g_n_sym0[i1])
                if fi >= 0 { fsym = g_cf_fld_nsym[fi] }
            }
            if fsym <= 0 && i1 >= 0 {
                let fe_cl = cf_clone_node(i1)
                cf_eval_const(fe_cl)
                if g_ce_res_k == 3 && str.len(g_ce_res_s) > 0 {
                    fsym = sym_intern_str(g_ce_res_s)
                }
            }
            if fsym > 0 {
                return ast_new_sym(NK_FIELD_ACCESS, st, en, base_cl, 0, 0, 0, fsym, 0)
            }
            diag_error(
                "comptime_reflect_error",
                "cannot resolve dynamic field access `.()` at compile time",
                st, en,
                "use `val.(field)` or `val.(field.name)` inside a `comptime for` loop"
            )
            return ast_new_sym(NK_FIELD_ACCESS, st, en, base_cl, 0, 0, 0, SYM_DYN_FIELD, 0)
        }
        if i0 >= 0 && g_n_kind[i0] == NK_PATH {
            let fi = cf_find_fld_frame(g_n_sym0[i0])
            if fi >= 0 {
                if s0 == DS_NAME { return d_lit_str(g_cf_fld_name.get(fi), st, en) }
                if s0 == DS_TYPE_NAME || s0 == DS_TY { return d_lit_str(g_cf_fld_tstr.get(fi), st, en) }
                if s0 == DS_INDEX || s0 == DS_IDX { return d_lit_int(g_cf_idx_val[fi], st, en) }
                if s0 == DS_IS_PUB { return d_lit_bool(g_cf_fld_pub[fi], st, en) }
            }
        }
        return ast_new_sym(NK_FIELD_ACCESS, st, en, cf_clone_node(i0), 0, 0, 0, s0, s1)
    }

    // 3. Fold a resolved `fields` iterator `.len()` -> integer literal when
    //    reached during comptime expansion (`Type.fields(...)` is only a
    //    `comptime for` iterator, not a general expression).
    if k == NK_METHOD_CALL && s0 == SYM_LEN && ast_clen(id) == 0 {
        let sn = cf_resolve_fields_iter(i0, g_cf_cur_mod)
        if sn >= 0 { return d_lit_int(ast_clen(sn), st, en) }
    }

    // 4. Comptime expression: unroll `comptime for`, fold `comptime if`, fold `comptime "..."`
    if k == NK_COMPTIME {
        if i0 >= 0 && g_n_kind[i0] == NK_FOR {
            var stmts = Vec.with_capacity(8)
            cf_unroll_for_into(i0, mut stmts)
            return d_block(stmts, -1, st, en)
        }
        if i0 >= 0 && g_n_kind[i0] == NK_IF {
            return cf_eval_comptime_if_expr(i0)
        }
        let cl_in = cf_clone_node(i0)
        if cl_in >= 0 {
            let ck: i64 = g_n_kind[cl_in]
            if ck == NK_LIT_STR || ck == NK_LIT_INT || ck == NK_LIT_BOOL { return cl_in }
        }
        return ast_new_sym(NK_COMPTIME, st, en, cl_in, 0, 0, 0, 0, 0)
    }

    // 5. Interpolated string: fold to a single NK_LIT_STR if every segment is now a literal string!
    if k == NK_INTERP_STR {
        let n = ast_clen(id)
        var kids = Vec.with_capacity(n)
        var all_str = true
        var i: i64 = 0
        while i < n {
            let c = cf_clone_node(ast_child(id, i))
            kids.push(c)
            if c < 0 || g_n_kind[c] != NK_LIT_STR { all_str = false }
            i += 1
        }
        if all_str {
            var sb = StringBuilder.with_capacity(32)
            i = 0
            while i < n { sb.push_str(ast_str0(kids[i])); i += 1 }
            return d_lit_str(sb.finish(), st, en)
        }
        let nid = ast_new_sym(NK_INTERP_STR, st, en, 0, 0, 0, 0, 0, 0)
        ast_set_children(nid, kids)
        return nid
    }

    // 6. Block: splice nested `comptime for` and `comptime if` cleanly
    if k == NK_BLOCK {
        var stmts = Vec.with_capacity(ast_clen(id) + 4)
        let n = ast_clen(id)
        var i: i64 = 0
        while i < n {
            let s = ast_child(id, i)
            if g_n_kind[s] == NK_STMT_EXPR {
                let inner: i64 = g_n_i0[s]
                if inner >= 0 && g_n_kind[inner] == NK_COMPTIME {
                    let ci: i64 = g_n_i0[inner]
                    if ci >= 0 && g_n_kind[ci] == NK_FOR {
                        cf_unroll_for_into(ci, mut stmts)
                        i += 1
                        continue
                    }
                    if ci >= 0 && g_n_kind[ci] == NK_IF {
                        cf_eval_comptime_if_into(ci, mut stmts)
                        i += 1
                        continue
                    }
                }
            }
            stmts.push(cf_clone_node(s))
            i += 1
        }
        var tail_cl: i64 = -1
        if i0 >= 0 {
            if g_n_kind[i0] == NK_COMPTIME && g_n_i0[i0] >= 0 && g_n_kind[g_n_i0[i0]] == NK_FOR {
                cf_unroll_for_into(g_n_i0[i0], mut stmts)
            } else {
                tail_cl = cf_clone_node(i0)
            }
        }
        return d_block(stmts, tail_cl, st, en)
    }

    // 7. Generic recursive clone for all remaining AST node kinds
    var ni0: i64 = i0
    var ni1: i64 = i1
    var ni2: i64 = i2
    var ni3: i64 = i3
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        ni0 = cf_clone_node(i0)
        ni1 = cf_clone_node(i1)
        ni3 = cf_clone_node(i3)
    } else if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_CALL || k == NK_METHOD_CALL ||
              k == NK_ARG || k == NK_TRY || k == NK_LOOP || k == NK_BREAK || k == NK_RETURN ||
              k == NK_THROW || k == NK_BECOME || k == NK_MATCH || k == NK_WITH || k == NK_HANDLE ||
              k == NK_TY_SLICE || k == NK_TY_OPT || k == NK_TY_FN || k == NK_PAT_LIT ||
              k == NK_VATTR || k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP ||
              k == NK_VNODE_IF || k == NK_VNODE_STMT || k == NK_VNODE_CODE
    {
        ni0 = cf_clone_node(i0)
    } else if k == NK_STMT_CHECK || k == NK_STMT_ASSERT || k == NK_INDEX || k == NK_CAST ||
              k == NK_IS || k == NK_CATCH || k == NK_WHILE || k == NK_CLOSURE ||
              k == NK_TY_ARRAY || k == NK_TY_REFINED || k == NK_VNODE_FOR
    {
        ni0 = cf_clone_node(i0)
        ni1 = cf_clone_node(i1)
    } else if k == NK_UNARY || k == NK_TY_REF || k == NK_PARAM || k == NK_VNODE_ELEM {
        ni1 = cf_clone_node(i1)
    } else if k == NK_BINARY || k == NK_ASSIGN {
        ni1 = cf_clone_node(i1)
        ni2 = cf_clone_node(i2)
    } else if k == NK_RANGE || k == NK_PAT_RANGE {
        ni0 = cf_clone_node(i0)
        ni1 = cf_clone_node(i1)
    } else if k == NK_IF || k == NK_MATCH_ARM {
        ni0 = cf_clone_node(i0)
        ni1 = cf_clone_node(i1)
        ni2 = cf_clone_node(i2)
    } else if k == NK_FOR {
        ni0 = cf_clone_node(i0)
        ni1 = cf_clone_node(i1)
        ni2 = cf_clone_node(i2)
        ni3 = cf_clone_node(i3)
    }

    let nid = ast_new_sym(k, st, en, ni0, ni1, ni2, ni3, s0, s1)
    let cl = ast_clen(id)
    if cl > 0 {
        var kids = Vec.with_capacity(cl)
        var i: i64 = 0
        while i < cl {
            kids.push(cf_clone_node(ast_child(id, i)))
            i += 1
        }
        ast_set_children(nid, kids)
    }
    nid
}

// Walks an AST subtree in-place (outside any active `comptime for`), expanding any
// `comptime for` loops found inside blocks or expressions.
fn cf_expand_in_place(id: i64) -> i64 {
    if id < 0 { return -1 }
    let k: i64 = g_n_kind[id]

    if k == NK_COMPTIME {
        let inner: i64 = g_n_i0[id]
        if inner >= 0 && g_n_kind[inner] == NK_FOR {
            var stmts = Vec.with_capacity(8)
            cf_unroll_for_into(inner, mut stmts)
            return d_block(stmts, -1, g_n_start[id], g_n_end[id])
        }
        g_n_i0[id] = cf_expand_in_place(inner)
        return id
    }

    if k == NK_BLOCK {
        let n = ast_clen(id)
        var changed = false
        var i: i64 = 0
        while i < n {
            let s = ast_child(id, i)
            if g_n_kind[s] == NK_STMT_EXPR {
                let inner: i64 = g_n_i0[s]
                if inner >= 0 && g_n_kind[inner] == NK_COMPTIME && g_n_i0[inner] >= 0 && g_n_kind[g_n_i0[inner]] == NK_FOR {
                    changed = true
                    break
                }
            }
            i += 1
        }
        let tail: i64 = g_n_i0[id]
        if !changed && tail >= 0 && g_n_kind[tail] == NK_COMPTIME && g_n_i0[tail] >= 0 && g_n_kind[g_n_i0[tail]] == NK_FOR {
            changed = true
        }
        if !changed {
            i = 0
            while i < n {
                let _ = cf_expand_in_place(ast_child(id, i))
                i += 1
            }
            if tail >= 0 { g_n_i0[id] = cf_expand_in_place(tail) }
            return id
        }
        var new_stmts = Vec.with_capacity(n + 8)
        i = 0
        while i < n {
            let s = ast_child(id, i)
            if g_n_kind[s] == NK_STMT_EXPR {
                let inner: i64 = g_n_i0[s]
                if inner >= 0 && g_n_kind[inner] == NK_COMPTIME && g_n_i0[inner] >= 0 && g_n_kind[g_n_i0[inner]] == NK_FOR {
                    cf_unroll_for_into(g_n_i0[inner], mut new_stmts)
                    i += 1
                    continue
                }
            }
            new_stmts.push(cf_expand_in_place(s))
            i += 1
        }
        if tail >= 0 {
            if g_n_kind[tail] == NK_COMPTIME && g_n_i0[tail] >= 0 && g_n_kind[g_n_i0[tail]] == NK_FOR {
                cf_unroll_for_into(g_n_i0[tail], mut new_stmts)
                g_n_i0[id] = -1
            } else {
                g_n_i0[id] = cf_expand_in_place(tail)
            }
        }
        ast_set_children(id, new_stmts)
        return id
    }

    if k == NK_LIT_TAGSTR && g_tag_literal_fns.len() > 0 {
        let tag_s = sym_str(g_n_sym1[id])
        let fn_node = g_tag_literal_fns.get_or(tag_s, -1)
        if fn_node >= 0 && g_n_kind[fn_node] == NK_FN {
            let st: i64 = g_n_start[id]
            let en: i64 = g_n_end[id]
            let fn_sym: i64 = g_n_sym0[fn_node]
            let fn_mid: i64 = g_n_mod[fn_node]
            if fn_mid != g_cf_cur_mod {
                mod_add_sym_import_sym(g_cf_cur_mod, fn_sym, fn_mid, fn_sym)
            }
            var args = Vec.with_capacity(1)
            args.push(d_arg(ast_new_sym(NK_LIT_STR, st, en, 0, 0, 0, 0, g_n_sym0[id], 0), st, en))
            return d_call_vec(d_path(fn_sym, st, en), args, st, en)
        }
    }

    if k == NK_METHOD_CALL && g_n_sym0[id] == SYM_LEN && ast_clen(id) == 0 {
        let sn = cf_resolve_fields_iter(g_n_i0[id], g_cf_cur_mod)
        if sn >= 0 { return d_lit_int(ast_clen(sn), g_n_start[id], g_n_end[id]) }
    }

    // Recurse into child slots
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        g_n_i1[id] = cf_expand_in_place(g_n_i1[id])
    } else if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_CALL || k == NK_METHOD_CALL ||
              k == NK_ARG || k == NK_TRY || k == NK_LOOP || k == NK_BREAK || k == NK_RETURN ||
              k == NK_THROW || k == NK_BECOME || k == NK_MATCH || k == NK_WITH || k == NK_HANDLE ||
              k == NK_FIELD_ACCESS || k == NK_VATTR || k == NK_VNODE_TEXT || k == NK_VNODE_RAW ||
              k == NK_VNODE_COMP || k == NK_VNODE_IF || k == NK_VNODE_STMT || k == NK_VNODE_CODE
    {
        g_n_i0[id] = cf_expand_in_place(g_n_i0[id])
    } else if k == NK_STMT_CHECK || k == NK_STMT_ASSERT || k == NK_INDEX || k == NK_CAST ||
              k == NK_IS || k == NK_CATCH || k == NK_WHILE || k == NK_CLOSURE || k == NK_FOR ||
              k == NK_RANGE || k == NK_VNODE_FOR
    {
        g_n_i0[id] = cf_expand_in_place(g_n_i0[id])
        g_n_i1[id] = cf_expand_in_place(g_n_i1[id])
    } else if k == NK_UNARY {
        g_n_i1[id] = cf_expand_in_place(g_n_i1[id])
    } else if k == NK_BINARY || k == NK_ASSIGN {
        g_n_i1[id] = cf_expand_in_place(g_n_i1[id])
        g_n_i2[id] = cf_expand_in_place(g_n_i2[id])
    } else if k == NK_IF {
        g_n_i0[id] = cf_expand_in_place(g_n_i0[id])
        g_n_i1[id] = cf_expand_in_place(g_n_i1[id])
        g_n_i2[id] = cf_expand_in_place(g_n_i2[id])
    } else if k == NK_MATCH_ARM {
        g_n_i1[id] = cf_expand_in_place(g_n_i1[id])
        g_n_i2[id] = cf_expand_in_place(g_n_i2[id])
    }

    let cl = ast_clen(id)
    if cl > 0 {
        let base: i64 = g_n_cstart[id]
        var i: i64 = 0
        while i < cl {
            let old_c: i64 = g_ch[base + i]
            let new_c = cf_expand_in_place(old_c)
            if new_c != old_c { g_ch[base + i] = new_c }
            i += 1
        }
    }
    id
}

fn cf_expand_module(mod_node: i64, skip_generic: bool) {
    let saved_mod = g_cur_parse_mod
    let n = ast_clen(mod_node)
    var i: i64 = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let k: i64 = g_n_kind[it]
        let mid: i64 = g_n_mod[it]
        if k == NK_FN {
            if g_n_i2[it] >= 0 && (!skip_generic || ast_gparam_count(it) == 0) {
                g_cur_parse_mod = mid
                g_cf_cur_mod = mid
                g_n_i2[it] = cf_expand_in_place(g_n_i2[it])
            }
        } else if k == NK_IMPL {
            if !skip_generic || ast_gparam_count(it) == 0 {
                g_cur_parse_mod = mid
                g_cf_cur_mod = mid
                let mn = ast_clen(it)
                var j: i64 = 0
                while j < mn {
                    let mf = ast_child(it, j)
                    if g_n_i2[mf] >= 0 && (!skip_generic || ast_gparam_count(mf) == 0) {
                        g_n_i2[mf] = cf_expand_in_place(g_n_i2[mf])
                    }
                    j += 1
                }
            }
        } else if k == NK_TEST {
            if g_n_i0[it] >= 0 {
                g_cur_parse_mod = mid
                g_cf_cur_mod = mid
                g_n_i0[it] = cf_expand_in_place(g_n_i0[it])
            }
        } else if k == NK_CONST || k == NK_STATIC {
            if g_n_i1[it] >= 0 {
                g_cur_parse_mod = mid
                g_cf_cur_mod = mid
                g_n_i1[it] = cf_expand_in_place(g_n_i1[it])
            }
        }
        i += 1
    }
    g_cur_parse_mod = saved_mod
}

// ---------------------------------------------------------------------------
// Section 2: `@derive(...)` Code Generation for Structs & Enums
// ---------------------------------------------------------------------------

// Emits a field-equality boolean expression for two expressions `lhs`, `rhs` of type `ty`.
fn drv_eq_expr(lhs: i64, rhs: i64, ty: i64, mid: i64, st: i64, en: i64) -> i64 {
    drv_classify_type(ty, mid, 0)
    let fk = g_ft_kind
    let fnid = g_ft_node
    let fty = g_ft_ty
    if fk == FTK_INT || fk == FTK_FLOAT || fk == FTK_BOOL || fk == FTK_STR {
        return d_bin(BOP_EQ, lhs, rhs, st, en)
    }
    if fk == FTK_STRUCT && drv_type_has_method(fnid, DRV_EQ, DS_EQ) {
        return drv_call_type_method2(fty, fnid, false, DS_EQ, lhs, rhs, mid, st, en)
    }
    if fk == FTK_ENUM && drv_type_has_method(fnid, DRV_EQ, DS_EQ) {
        return drv_call_type_method2(fty, fnid, true, DS_EQ, lhs, rhs, mid, st, en)
    }
    if fk == FTK_BYTES {
        return d_mcall1(lhs, DS_EQ, rhs, st, en)
    }
    d_bin(BOP_EQ, lhs, rhs, st, en)
}

// Emits a clone expression for value `val` of type `ty`. Everything but numbers and references is cloned.
fn drv_clone_expr(val: i64, ty: i64, mid: i64, st: i64, en: i64) -> i64 {
    drv_classify_type(ty, mid, 0)
    let fk = g_ft_kind
    if fk == FTK_INT || fk == FTK_FLOAT || fk == FTK_BOOL || (ty >= 0 && (g_n_kind[ty] == NK_TY_REF || g_n_kind[ty] == NK_TY_FN)) { return val }
    d_mcall0(val, DS_CLONE, st, en)
}

// Appends statements to `stmts` that format `val` of type `ty` into StringBuilder `sb_sym`.
fn drv_emit_debug_val(mut stmts: Vec, sb_sym: i64, val: i64, ty: i64, mid: i64, st: i64, en: i64) {
    drv_classify_type(ty, mid, 0)
    let fk = g_ft_kind
    let fnid = g_ft_node
    let fty = g_ft_ty
    if fk == FTK_INT {
        stmts.push(d_stmt_expr(d_mcall1(d_path(sb_sym, st, en), DS_PUSH_I64, val, st, en), st, en))
        return
    }
    if fk == FTK_FLOAT {
        stmts.push(d_stmt_expr(d_mcall1(d_path(sb_sym, st, en), DS_PUSH_F64, val, st, en), st, en))
        return
    }
    if fk == FTK_BOOL {
        var t_s = Vec.with_capacity(1)
        t_s.push(d_stmt_expr(d_mcall1(d_path(sb_sym, st, en), DS_PUSH_STR, d_lit_str("true", st, en), st, en), st, en))
        var e_s = Vec.with_capacity(1)
        e_s.push(d_stmt_expr(d_mcall1(d_path(sb_sym, st, en), DS_PUSH_STR, d_lit_str("false", st, en), st, en), st, en))
        stmts.push(d_stmt_expr(d_if(val, d_block(t_s, -1, st, en), d_block(e_s, -1, st, en), st, en), st, en))
        return
    }
    if fk == FTK_STR {
        stmts.push(d_stmt_expr(d_mcall1(d_path(sb_sym, st, en), DS_PUSH_BYTE, d_lit_int(34, st, en), st, en), st, en))
        stmts.push(d_stmt_expr(d_mcall1(d_path(sb_sym, st, en), DS_PUSH_STR, val, st, en), st, en))
        stmts.push(d_stmt_expr(d_mcall1(d_path(sb_sym, st, en), DS_PUSH_BYTE, d_lit_int(34, st, en), st, en), st, en))
        return
    }
    if fk == FTK_STRUCT || fk == FTK_ENUM {
        let is_en = fk == FTK_ENUM
        if drv_type_has_method(fnid, DRV_DEBUG, DS_DEBUG) {
            let tmp = d_fresh_sym("__drv_dbg_")
            let call = drv_call_type_method1(fty, fnid, is_en, DS_DEBUG, val, mid, st, en)
            stmts.push(d_stmt_let(tmp, -1, call, false, st, en))
            stmts.push(d_stmt_expr(d_mcall1(d_path(sb_sym, st, en), DS_PUSH_STR, d_path(tmp, st, en), st, en), st, en))
            return
        }
        if drv_type_has_method(fnid, 0, DS_TO_STR) {
            let tmp = d_fresh_sym("__drv_dbg_")
            let call = drv_call_type_method1(fty, fnid, is_en, DS_TO_STR, val, mid, st, en)
            stmts.push(d_stmt_let(tmp, -1, call, false, st, en))
            stmts.push(d_stmt_expr(d_mcall1(d_path(sb_sym, st, en), DS_PUSH_STR, d_path(tmp, st, en), st, en), st, en))
            return
        }
        stmts.push(d_stmt_expr(d_mcall1(d_path(sb_sym, st, en), DS_PUSH_STR, d_lit_str(drv_type_node_to_str(fty), st, en), st, en), st, en))
        return
    }
    if fk == FTK_VEC || fk == FTK_STRVEC || fk == FTK_BYTES {
        stmts.push(d_stmt_expr(d_mcall1(d_path(sb_sym, st, en), DS_PUSH_STR, d_lit_str("[len=", st, en), st, en), st, en))
        stmts.push(d_stmt_expr(d_mcall1(d_path(sb_sym, st, en), DS_PUSH_I64, d_mcall0(val, SYM_LEN, st, en), st, en), st, en))
        stmts.push(d_stmt_expr(d_mcall1(d_path(sb_sym, st, en), DS_PUSH_BYTE, d_lit_int(93, st, en), st, en), st, en))
        return
    }
    stmts.push(d_stmt_expr(d_mcall1(d_path(sb_sym, st, en), DS_PUSH_STR, d_lit_str("?", st, en), st, en), st, en))
}

// Emits a default value expression for type `ty`.
fn drv_default_expr(ty: i64, mid: i64, st: i64, en: i64) -> i64 {
    drv_classify_type(ty, mid, 0)
    let fk = g_ft_kind
    let fnid = g_ft_node
    let fty = g_ft_ty
    if fk == FTK_INT { return d_lit_int(0, st, en) }
    if fk == FTK_FLOAT { return d_lit_float0(st, en) }
    if fk == FTK_BOOL { return d_lit_bool(0, st, en) }
    if fk == FTK_STR { return d_lit_str("", st, en) }
    if fk == FTK_VEC {
        if fty >= 0 && ast_clen(fty) > 0 {
            let elem_cl = cf_clone_node(ast_child(fty, 0))
            let recv = ast_new_sym(NK_INDEX, st, en, d_path(SYM_VEC, st, en), elem_cl, 0, 0, 0, 0)
            return d_mcall0(recv, SYM_NEW, st, en)
        }
        return d_mcall0(d_path(SYM_VEC, st, en), SYM_NEW, st, en)
    }
    if fk == FTK_STRVEC { return d_mcall0(d_path(SYM_STRVEC, st, en), SYM_NEW, st, en) }
    if fk == FTK_BYTES { return d_mcall0(d_path(SYM_BYTES, st, en), SYM_NEW, st, en) }
    if fk == FTK_CONT {
        return d_mcall0(d_type_recv_expr(fty, st, en), SYM_NEW, st, en)
    }
    if fk == FTK_STRUCT {
        return drv_call_type_method0(fty, fnid, false, DS_DEFAULT, mid, st, en)
    }
    if fk == FTK_ENUM {
        return drv_call_type_method0(fty, fnid, true, DS_DEFAULT, mid, st, en)
    }
    d_lit_int(0, st, en)
}

// Emits a `JsonBuilder` kv_* serialization statement for struct field `key_str` of type `ty`.
fn drv_emit_json_kv(mut stmts: Vec, jb_sym: i64, key_str: str, val: i64, ty: i64, mid: i64, st: i64, en: i64) {
    drv_classify_type(ty, mid, 0)
    let fk = g_ft_kind
    let fnid = g_ft_node
    let fty = g_ft_ty
    let key_lit = d_lit_str(key_str, st, en)
    if fk == FTK_INT {
        stmts.push(d_stmt_expr(d_mcall2(d_path(jb_sym, st, en), DS_KV_I64, key_lit, val, st, en), st, en))
        return
    }
    if fk == FTK_FLOAT {
        stmts.push(d_stmt_expr(d_mcall2(d_path(jb_sym, st, en), DS_KV_F64, key_lit, val, st, en), st, en))
        return
    }
    if fk == FTK_BOOL {
        stmts.push(d_stmt_expr(d_mcall2(d_path(jb_sym, st, en), DS_KV_BOOL, key_lit, val, st, en), st, en))
        return
    }
    if fk == FTK_STR {
        stmts.push(d_stmt_expr(d_mcall2(d_path(jb_sym, st, en), DS_KV_STR, key_lit, val, st, en), st, en))
        return
    }
    if fk == FTK_STRUCT || fk == FTK_ENUM {
        let is_en = fk == FTK_ENUM
        if drv_type_has_method(fnid, DRV_JSON, DS_TO_JSON) {
            let tmp = d_fresh_sym("__drv_js_")
            let call = drv_call_type_method1(fty, fnid, is_en, DS_TO_JSON, val, mid, st, en)
            stmts.push(d_stmt_let(tmp, -1, call, false, st, en))
            stmts.push(d_stmt_expr(d_mcall2(d_path(jb_sym, st, en), DS_KV_RAW, key_lit, d_path(tmp, st, en), st, en), st, en))
            return
        }
        if drv_type_has_method(fnid, DRV_DEBUG, DS_DEBUG) {
            let tmp = d_fresh_sym("__drv_js_")
            let call = drv_call_type_method1(fty, fnid, is_en, DS_DEBUG, val, mid, st, en)
            stmts.push(d_stmt_let(tmp, -1, call, false, st, en))
            stmts.push(d_stmt_expr(d_mcall2(d_path(jb_sym, st, en), DS_KV_STR, key_lit, d_path(tmp, st, en), st, en), st, en))
            return
        }
    }
    if fk == FTK_VEC || fk == FTK_STRVEC {
        stmts.push(d_stmt_expr(d_mcall1(d_path(jb_sym, st, en), SYM_KEY, key_lit, st, en), st, en))
        stmts.push(d_stmt_expr(d_mcall0(d_path(jb_sym, st, en), DS_BEGIN_ARR, st, en), st, en))
        let iv = d_fresh_sym("__drv_i_")
        stmts.push(d_stmt_let(iv, d_ty_path(DS_I64_TY, DS_I64_TY, st, en), d_lit_int(0, st, en), true, st, en))
        let cond = d_bin(BOP_LT, d_path(iv, st, en), d_mcall0(val, SYM_LEN, st, en), st, en)
        var loop_s = Vec.with_capacity(2)
        if fk == FTK_STRVEC {
            let elem = d_mcall1(val, SYM_GET, d_path(iv, st, en), st, en)
            loop_s.push(d_stmt_expr(d_mcall1(d_path(jb_sym, st, en), DS_PUSH_STR, elem, st, en), st, en))
        } else {
            let elem = ast_new_sym(NK_INDEX, st, en, val, d_path(iv, st, en), 0, 0, 0, 0)
            var push_m = DS_PUSH_I64
            if fty >= 0 && ast_clen(fty) > 0 {
                drv_classify_type(ast_child(fty, 0), mid, 0)
                if g_ft_kind == FTK_FLOAT { push_m = DS_PUSH_F64 }
                else if g_ft_kind == FTK_BOOL { push_m = DS_PUSH_BOOL }
                else if g_ft_kind == FTK_STR { push_m = DS_PUSH_STR }
            }
            loop_s.push(d_stmt_expr(d_mcall1(d_path(jb_sym, st, en), push_m, elem, st, en), st, en))
        }
        loop_s.push(d_stmt_expr(ast_new_sym(NK_ASSIGN, st, en, AOP_ADD, d_path(iv, st, en), d_lit_int(1, st, en), 0, 0, 0), st, en))
        let wh = ast_new_sym(NK_WHILE, st, en, cond, d_block(loop_s, -1, st, en), 0, 0, 0, 0)
        stmts.push(d_stmt_expr(wh, st, en))
        stmts.push(d_stmt_expr(d_mcall0(d_path(jb_sym, st, en), DS_END_ARR, st, en), st, en))
        return
    }
    stmts.push(d_stmt_expr(d_mcall1(d_path(jb_sym, st, en), DS_KV_NULL, key_lit, st, en), st, en))
}

// Emits a `JsonBuilder` array element push statement for value `val` of type `ty`.
fn drv_emit_json_push_val(mut stmts: Vec, jb_sym: i64, val: i64, ty: i64, mid: i64, st: i64, en: i64) {
    drv_classify_type(ty, mid, 0)
    let fk = g_ft_kind
    let fnid = g_ft_node
    let fty = g_ft_ty
    if fk == FTK_INT {
        stmts.push(d_stmt_expr(d_mcall1(d_path(jb_sym, st, en), DS_PUSH_I64, val, st, en), st, en))
    } else if fk == FTK_FLOAT {
        stmts.push(d_stmt_expr(d_mcall1(d_path(jb_sym, st, en), DS_PUSH_F64, val, st, en), st, en))
    } else if fk == FTK_BOOL {
        stmts.push(d_stmt_expr(d_mcall1(d_path(jb_sym, st, en), DS_PUSH_BOOL, val, st, en), st, en))
    } else if fk == FTK_STR {
        stmts.push(d_stmt_expr(d_mcall1(d_path(jb_sym, st, en), DS_PUSH_STR, val, st, en), st, en))
    } else if (fk == FTK_STRUCT || fk == FTK_ENUM) && drv_type_has_method(fnid, DRV_JSON, DS_TO_JSON) {
        let tmp = d_fresh_sym("__drv_js_")
        let call = drv_call_type_method1(fty, fnid, fk == FTK_ENUM, DS_TO_JSON, val, mid, st, en)
        stmts.push(d_stmt_let(tmp, -1, call, false, st, en))
        stmts.push(d_stmt_expr(d_mcall1(d_path(jb_sym, st, en), sym_intern_str("push_raw"), d_path(tmp, st, en), st, en), st, en))
    } else {
        stmts.push(d_stmt_expr(d_mcall0(d_path(jb_sym, st, en), sym_intern_str("push_null"), st, en), st, en))
    }
}

fn drv_enum_is_all_unit(en_node: i64) -> bool {
    let nv = ast_clen(en_node)
    var i: i64 = 0
    while i < nv {
        if g_n_i0[ast_child(en_node, i)] > 0 { return false }
        i += 1
    }
    true
}

// Emits a `JsonDoc` field extraction expression at JSON path `path` (root key when `nested == false`).
fn drv_json_read_expr(doc_sym: i64, path: str, nested: bool, ty: i64, mid: i64, st: i64, en: i64, depth: i64) -> i64 {
    if depth > 12 { return drv_default_expr(ty, mid, st, en) }
    drv_classify_type(ty, mid, 0)
    let fk = g_ft_kind
    let fnid = g_ft_node
    let fmid = g_ft_mod
    let fty = g_ft_ty
    let plit = d_lit_str(path, st, en)
    if fk == FTK_INT {
        let mth = if nested { DS_GET_PATH_I64 } else { DS_GET_I64 }
        return d_mcall1(d_path(doc_sym, st, en), mth, plit, st, en)
    }
    if fk == FTK_FLOAT {
        let mth = if nested { DS_GET_PATH_F64 } else { SYM_GET_F64 }
        return d_mcall1(d_path(doc_sym, st, en), mth, plit, st, en)
    }
    if fk == FTK_BOOL {
        let mth = if nested { DS_GET_PATH_BOOL } else { SYM_GET_BOOL }
        return d_mcall1(d_path(doc_sym, st, en), mth, plit, st, en)
    }
    if fk == FTK_STR {
        let mth = if nested { SYM_GET_PATH } else { SYM_GET_STR }
        return d_mcall1(d_path(doc_sym, st, en), mth, plit, st, en)
    }
    if fk == FTK_STRUCT && fnid >= 0 {
        let nf = ast_clen(fnid)
        var fargs = Vec.with_capacity(nf)
        let sub_pfx = str.concat(path, ".")
        var i: i64 = 0
        while i < nf {
            let f = ast_child(fnid, i)
            let fsym: i64 = g_n_sym0[f]
            let fpath = str.concat(sub_pfx, sym_str(fsym))
            let val = drv_json_read_expr(doc_sym, fpath, true, g_n_i0[f], fmid, st, en, depth + 1)
            fargs.push(d_named_arg(fsym, val, st, en))
            i += 1
        }
        return d_struct_lit(fty, fargs, st, en)
    }
    if fk == FTK_ENUM && fnid >= 0 && drv_type_has_method(fnid, DRV_JSON, DS_FROM_JSON) {
        if drv_enum_is_all_unit(fnid) {
            let raw_mth = if nested { SYM_GET_PATH } else { SYM_GET_STR }
            let raw_val = d_mcall1(d_path(doc_sym, st, en), raw_mth, plit, st, en)
            return drv_call_type_method1(fty, fnid, true, DS_FROM_JSON, raw_val, mid, st, en)
        }
        // Payload enum nested at `path`: check unit string or `<path>.<Variant>`
        let esym: i64 = g_n_sym0[fnid]
        let erecv = d_type_recv_expr(fty, st, en)
        let nv = ast_clen(fnid)
        var chain: i64 = drv_enum_default_expr(fnid, fty, fmid, st, en)
        var vi = nv - 1
        while vi >= 0 {
            let v = ast_child(fnid, vi)
            let vsym: i64 = g_n_sym0[v]
            let vname = sym_str(vsym)
            let arity: i64 = g_n_i0[v]
            if arity == 0 {
                let pk = d_mcall1(d_path(doc_sym, st, en), DS_PATH_KIND, d_lit_str(path, st, en), st, en)
                let is_str = d_bin(BOP_EQ, pk, d_lit_int(4, st, en), st, en)
                let sv = d_mcall1(d_path(doc_sym, st, en), SYM_GET_PATH, d_lit_str(path, st, en), st, en)
                let eq_v = d_bin(BOP_EQ, sv, d_lit_str(vname, st, en), st, en)
                let cond = d_bin(BOP_AND, is_str, eq_v, st, en)
                let val = d_field(erecv, vsym, st, en)
                chain = d_if(cond, d_block(Vec.new(), val, st, en), d_block(Vec.new(), chain, st, en), st, en)
            } else {
                let vpath = str.concat(path, str.concat(".", vname))
                let cond = d_mcall1(d_path(doc_sym, st, en), DS_HAS_PATH, d_lit_str(vpath, st, en), st, en)
                let val = drv_json_read_variant_args(doc_sym, v, vpath, erecv, fmid, st, en, depth + 1)
                chain = d_if(cond, d_block(Vec.new(), val, st, en), d_block(Vec.new(), chain, st, en), st, en)
            }
            vi -= 1
        }
        return chain
    }
    if fk == FTK_VEC || fk == FTK_STRVEC {
        let vv = d_fresh_sym("__drv_vec_")
        let nv = d_fresh_sym("__drv_n_")
        let iv = d_fresh_sym("__drv_i_")
        let ps = d_fresh_sym("__drv_ps_")
        var stmts = Vec.with_capacity(6)
        let vec_init = drv_default_expr(fty, mid, st, en)
        stmts.push(d_stmt_let(vv, -1, vec_init, true, st, en))
        stmts.push(d_stmt_let(nv, d_ty_path(DS_I64_TY, DS_I64_TY, st, en), d_mcall1(d_path(doc_sym, st, en), DS_PATH_LEN, plit, st, en), false, st, en))
        stmts.push(d_stmt_let(iv, d_ty_path(DS_I64_TY, DS_I64_TY, st, en), d_lit_int(0, st, en), true, st, en))
        var ls = Vec.with_capacity(6)
        ls.push(d_stmt_let(ps, -1, d_mcall1(d_path(SYM_SB, st, en), SYM_WITH_CAPACITY, d_lit_int(str.len(path) + 8, st, en), st, en), true, st, en))
        ls.push(d_stmt_expr(d_mcall1(d_path(ps, st, en), DS_PUSH_STR, d_lit_str(str.concat(path, "."), st, en), st, en), st, en))
        ls.push(d_stmt_expr(d_mcall1(d_path(ps, st, en), DS_PUSH_I64, d_path(iv, st, en), st, en), st, en))
        var get_m = DS_GET_PATH_I64
        if fk == FTK_STRVEC {
            get_m = SYM_GET_PATH
        } else if fty >= 0 && ast_clen(fty) > 0 {
            drv_classify_type(ast_child(fty, 0), mid, 0)
            if g_ft_kind == FTK_FLOAT { get_m = DS_GET_PATH_F64 }
            else if g_ft_kind == FTK_BOOL { get_m = DS_GET_PATH_BOOL }
            else if g_ft_kind == FTK_STR { get_m = SYM_GET_PATH }
        }
        let p_fin = d_mcall0(d_path(ps, st, en), SYM_FINISH, st, en)
        let ev = d_mcall1(d_path(doc_sym, st, en), get_m, p_fin, st, en)
        ls.push(d_stmt_expr(d_mcall1(d_path(vv, st, en), SYM_PUSH, ev, st, en), st, en))
        ls.push(d_stmt_expr(ast_new_sym(NK_ASSIGN, st, en, AOP_ADD, d_path(iv, st, en), d_lit_int(1, st, en), 0, 0, 0), st, en))
        let cond = d_bin(BOP_LT, d_path(iv, st, en), d_path(nv, st, en), st, en)
        stmts.push(d_stmt_expr(ast_new_sym(NK_WHILE, st, en, cond, d_block(ls, -1, st, en), 0, 0, 0, 0), st, en))
        return d_block(stmts, d_path(vv, st, en), st, en)
    }
    drv_default_expr(ty, mid, st, en)
}

fn drv_variant_is_named(v: i64) -> bool {
    let arity: i64 = g_n_i0[v]
    if arity <= 0 { return false }
    let f0 = ast_child(v, 0)
    sym_parse_tuple_idx(g_n_sym0[f0]) < 0
}

fn drv_json_read_variant_args(doc_sym: i64, v: i64, vpath: str, erecv: i64, mid: i64, st: i64, en: i64, depth: i64) -> i64 {
    let vsym: i64 = g_n_sym0[v]
    let arity: i64 = g_n_i0[v]
    let is_named = drv_variant_is_named(v)
    var args = Vec.with_capacity(arity)
    if arity == 1 && !is_named {
        let f0 = ast_child(v, 0)
        let is_nested = str.find(vpath, ".") >= 0
        args.push(d_arg(drv_json_read_expr(doc_sym, vpath, is_nested, g_n_i0[f0], mid, st, en, depth + 1), st, en))
    } else {
        var fi: i64 = 0
        while fi < arity {
            let f = ast_child(v, fi)
            let seg = if is_named { sym_str(g_n_sym0[f]) } else { str.from_i64(fi) }
            let fpath = str.concat(vpath, str.concat(".", seg))
            args.push(d_arg(drv_json_read_expr(doc_sym, fpath, true, g_n_i0[f], mid, st, en, depth + 1), st, en))
            fi += 1
        }
    }
    d_mcall_vec(erecv, vsym, args, st, en)
}

// ---------------------------------------------------------------------------
// Struct `@derive(...)` Method Generators
// ---------------------------------------------------------------------------

fn drv_gen_struct_eq(snode: i64, mid: i64) -> i64 {
    let st: i64 = g_n_start[snode]
    let en: i64 = g_n_end[snode]
    let ssym: i64 = g_n_sym0[snode]
    var params = Vec.with_capacity(2)
    params.push(d_param(SYM_SELF, -1, 1, st, en))
    params.push(d_param(DS_OTHER, d_ty_path(ssym, ssym, st, en), 0, st, en))

    let nf = ast_clen(snode)
    var stmts = Vec.with_capacity(nf)
    var i: i64 = 0
    while i < nf {
        let f = ast_child(snode, i)
        let fsym: i64 = g_n_sym0[f]
        let fty: i64 = g_n_i0[f]
        let lhs = d_field(d_path(SYM_SELF, st, en), fsym, st, en)
        let rhs = d_field(d_path(DS_OTHER, st, en), fsym, st, en)
        let cmp = drv_eq_expr(lhs, rhs, fty, mid, st, en)
        var ret_f = Vec.with_capacity(1)
        ret_f.push(d_stmt_expr(d_return(d_lit_bool(0, st, en), st, en), st, en))
        stmts.push(d_stmt_expr(d_if(d_unary(UOP_NOT, cmp, st, en), d_block(ret_f, -1, st, en), -1, st, en), st, en))
        i += 1
    }
    let body = d_block(stmts, d_lit_bool(1, st, en), st, en)
    d_fn(DS_EQ, ssym, params, d_ty_path(DS_BOOL_TY, DS_BOOL_TY, st, en), body, st, en)
}

fn drv_gen_struct_ord(snode: i64, mid: i64) -> i64 {
    let st: i64 = g_n_start[snode]
    let en: i64 = g_n_end[snode]
    let ssym: i64 = g_n_sym0[snode]
    var params = Vec.with_capacity(2)
    params.push(d_param(SYM_SELF, -1, 1, st, en))
    params.push(d_param(DS_OTHER, d_ty_path(ssym, ssym, st, en), 0, st, en))
    let nf = ast_clen(snode)
    var stmts = Vec.with_capacity(nf * 2 + 1)
    let str_mod_sym = sym_intern_str("__drv_str")
    let str_mid = g_mod_by_key.get_or("std.str", -1)
    var i: i64 = 0
    while i < nf {
        let f = ast_child(snode, i)
        let fsym: i64 = g_n_sym0[f]
        let fty: i64 = g_n_i0[f]
        drv_classify_type(fty, mid, 0)
        let fk = g_ft_kind
        let lhs = d_field(d_path(SYM_SELF, st, en), fsym, st, en)
        let rhs = d_field(d_path(DS_OTHER, st, en), fsym, st, en)
        if fk == FTK_STR && str_mid >= 0 {
            mod_add_alias_sym(mid, str_mod_sym, str_mid)
            let cvar = d_fresh_sym("__drv_oc_")
            let sc = d_mcall2(d_path(str_mod_sym, st, en), DS_CMP, lhs, rhs, st, en)
            stmts.push(d_stmt_let(cvar, -1, sc, false, st, en))
            var rb = Vec.with_capacity(1)
            rb.push(d_stmt_expr(d_return(d_path(cvar, st, en), st, en), st, en))
            stmts.push(d_stmt_expr(d_if(d_bin(BOP_NE, d_path(cvar, st, en), d_lit_int(0, st, en), st, en), d_block(rb, -1, st, en), -1, st, en), st, en))
        } else if fk == FTK_STRUCT && drv_type_has_method(g_ft_node, DRV_ORD, DS_CMP) {
            let cvar = d_fresh_sym("__drv_oc_")
            let sc = d_mcall1(lhs, DS_CMP, rhs, st, en)
            stmts.push(d_stmt_let(cvar, -1, sc, false, st, en))
            var rb = Vec.with_capacity(1)
            rb.push(d_stmt_expr(d_return(d_path(cvar, st, en), st, en), st, en))
            stmts.push(d_stmt_expr(d_if(d_bin(BOP_NE, d_path(cvar, st, en), d_lit_int(0, st, en), st, en), d_block(rb, -1, st, en), -1, st, en), st, en))
        } else {
            var r_lt = Vec.with_capacity(1)
            r_lt.push(d_stmt_expr(d_return(d_lit_int(-1, st, en), st, en), st, en))
            stmts.push(d_stmt_expr(d_if(d_bin(BOP_LT, lhs, rhs, st, en), d_block(r_lt, -1, st, en), -1, st, en), st, en))
            var r_gt = Vec.with_capacity(1)
            r_gt.push(d_stmt_expr(d_return(d_lit_int(1, st, en), st, en), st, en))
            stmts.push(d_stmt_expr(d_if(d_bin(BOP_GT, d_field(d_path(SYM_SELF, st, en), fsym, st, en), d_field(d_path(DS_OTHER, st, en), fsym, st, en), st, en), d_block(r_gt, -1, st, en), -1, st, en), st, en))
        }
        i += 1
    }
    let body = d_block(stmts, d_lit_int(0, st, en), st, en)
    d_fn(DS_CMP, ssym, params, d_ty_path(DS_I64_TY, DS_I64_TY, st, en), body, st, en)
}

fn drv_gen_struct_hash(snode: i64, mid: i64) -> i64 {
    let st: i64 = g_n_start[snode]
    let en: i64 = g_n_end[snode]
    let ssym: i64 = g_n_sym0[snode]
    var params = Vec.with_capacity(1)
    params.push(d_param(SYM_SELF, -1, 1, st, en))
    let hsym = d_fresh_sym("__drv_h_")
    let nf = ast_clen(snode)
    var stmts = Vec.with_capacity(nf * 2 + 2)
    // FNV-1a 64-bit offset basis
    stmts.push(d_stmt_let(hsym, d_ty_path(DS_U64_TY, DS_U64_TY, st, en), d_lit_int(1469598103934665603, st, en), true, st, en))
    let prime = 1099511628211
    var i: i64 = 0
    while i < nf {
        let f = ast_child(snode, i)
        let fsym: i64 = g_n_sym0[f]
        let fty: i64 = g_n_i0[f]
        drv_classify_type(fty, mid, 0)
        let fk = g_ft_kind
        let fval = d_field(d_path(SYM_SELF, st, en), fsym, st, en)
        var fv_u64: i64 = d_lit_int(0, st, en)
        if fk == FTK_INT {
            fv_u64 = ast_new_sym(NK_CAST, st, en, fval, d_ty_path(DS_U64_TY, DS_U64_TY, st, en), 0, 0, 0, 0)
        } else if fk == FTK_BOOL {
            fv_u64 = d_if(fval, d_lit_int(1, st, en), d_lit_int(0, st, en), st, en)
            fv_u64 = ast_new_sym(NK_CAST, st, en, fv_u64, d_ty_path(DS_U64_TY, DS_U64_TY, st, en), 0, 0, 0, 0)
        } else if fk == FTK_FLOAT {
            fv_u64 = d_mcall0(fval, sym_intern_str("bitcast"), st, en)
            let ta_st = g_targ_nodes.len()
            g_targ_nodes.push(d_ty_path(DS_U64_TY, DS_U64_TY, st, en))
            ast_set_targs(fv_u64, ta_st, 1)
        } else if fk == FTK_STR {
            let bs = d_mcall1(d_path(SYM_BYTES, st, en), sym_intern_str("from_str"), fval, st, en)
            let bhash = d_mcall0(bs, sym_intern_str("hash"), st, en)
            fv_u64 = ast_new_sym(NK_CAST, st, en, bhash, d_ty_path(DS_U64_TY, DS_U64_TY, st, en), 0, 0, 0, 0)
        } else if fk == FTK_STRUCT && drv_type_has_method(g_ft_node, DRV_HASH, DS_HASH) {
            fv_u64 = d_mcall0(fval, DS_HASH, st, en)
        } else {
            fv_u64 = ast_new_sym(NK_CAST, st, en, d_lit_int(i + 1, st, en), d_ty_path(DS_U64_TY, DS_U64_TY, st, en), 0, 0, 0, 0)
        }
        let xored = d_bin(BOP_BITXOR, d_path(hsym, st, en), fv_u64, st, en)
        let mul = d_mcall1(xored, sym_intern_str("wrapping_mul"), ast_new_sym(NK_CAST, st, en, d_lit_int(prime, st, en), d_ty_path(DS_U64_TY, DS_U64_TY, st, en), 0, 0, 0, 0), st, en)
        stmts.push(d_stmt_expr(ast_new_sym(NK_ASSIGN, st, en, AOP_ASSIGN, d_path(hsym, st, en), mul, 0, 0, 0), st, en))
        i += 1
    }
    let body = d_block(stmts, d_path(hsym, st, en), st, en)
    d_fn(DS_HASH, ssym, params, d_ty_path(DS_U64_TY, DS_U64_TY, st, en), body, st, en)
}

fn drv_gen_struct_soa(snode: i64, mid: i64, mut new_items: Vec) {
    let st: i64 = g_n_start[snode]
    let en: i64 = g_n_end[snode]
    let ssym: i64 = g_n_sym0[snode]
    let soa_sym = sym_intern_str(str.concat(sym_str(ssym), "SoA"))
    let nf = ast_clen(snode)
    var sfkids = Vec.with_capacity(nf)
    var new_fargs = Vec.with_capacity(nf)
    var cap_fargs = Vec.with_capacity(nf)
    var push_stmts = Vec.with_capacity(nf)
    var get_fargs = Vec.with_capacity(nf)
    let item_sym = sym_intern_str("item")
    let cap_sym = sym_intern_str("cap")
    let idx_sym = sym_intern_str("idx")
    let push_sym = SYM_PUSH
    let get_sym = sym_intern_str("get")
    var i: i64 = 0
    while i < nf {
        let f = ast_child(snode, i)
        let fsym: i64 = g_n_sym0[f]
        let fty: i64 = g_n_i0[f]
        drv_classify_type(fty, mid, 0)
        let fk = g_ft_kind
        var col_ty: i64 = -1
        var col_new: i64 = -1
        var col_cap: i64 = -1
        var col_get: i64 = -1
        if fk == FTK_STR {
            col_ty = d_ty_path(SYM_STRVEC, SYM_STRVEC, st, en)
            col_new = d_mcall0(d_path(SYM_STRVEC, st, en), SYM_NEW, st, en)
            col_cap = d_mcall1(d_path(SYM_STRVEC, st, en), SYM_WITH_CAPACITY, d_path(cap_sym, st, en), st, en)
            col_get = d_mcall1(d_field(d_path(SYM_SELF, st, en), fsym, st, en), get_sym, d_path(idx_sym, st, en), st, en)
        } else {
            let vty = d_ty_path(SYM_VEC, SYM_VEC, st, en)
            var vk = Vec.with_capacity(1)
            vk.push(fty)
            ast_set_children(vty, vk)
            col_ty = vty
            let vrecv_n = ast_new_sym(NK_INDEX, st, en, d_path(SYM_VEC, st, en), fty, 0, 0, 0, 0)
            col_new = d_mcall0(vrecv_n, SYM_NEW, st, en)
            let vrecv_c = ast_new_sym(NK_INDEX, st, en, d_path(SYM_VEC, st, en), fty, 0, 0, 0, 0)
            col_cap = d_mcall1(vrecv_c, SYM_WITH_CAPACITY, d_path(cap_sym, st, en), st, en)
            col_get = ast_new_sym(NK_INDEX, st, en, d_field(d_path(SYM_SELF, st, en), fsym, st, en), d_path(idx_sym, st, en), 0, 0, 0, 0)
        }
        sfkids.push(ast_new_sym(NK_FIELD, st, en, col_ty, FIELD_PUB, 0, 0, fsym, 0))
        new_fargs.push(d_named_arg(fsym, col_new, st, en))
        cap_fargs.push(d_named_arg(fsym, col_cap, st, en))
        let push_call = d_mcall1(d_field(d_path(SYM_SELF, st, en), fsym, st, en), push_sym, d_field(d_path(item_sym, st, en), fsym, st, en), st, en)
        push_stmts.push(d_stmt_expr(push_call, st, en))
        get_fargs.push(d_named_arg(fsym, col_get, st, en))
        i += 1
    }
    let soa_s = ast_new_sym(NK_STRUCT, st, en, STRUCT_PUB, 0, 0, 0, soa_sym, 0)
    ast_set_children(soa_s, sfkids)
    mod_register_def_sym(mid, soa_sym, soa_s, 1)
    new_items.push(soa_s)

    var mths = Vec.with_capacity(5)
    // new()
    let slit_new = ast_new_sym(NK_STRUCT_LIT, st, en, 0, 0, 0, 0, soa_sym, 0)
    ast_set_children(slit_new, new_fargs)
    mths.push(d_fn(SYM_NEW, soa_sym, Vec.new(), d_ty_path(soa_sym, soa_sym, st, en), d_block(Vec.new(), slit_new, st, en), st, en))
    // with_capacity(cap: i64)
    var p_cap = Vec.with_capacity(1)
    p_cap.push(d_param(cap_sym, d_ty_path(DS_I64_TY, DS_I64_TY, st, en), 0, st, en))
    let slit_cap = ast_new_sym(NK_STRUCT_LIT, st, en, 0, 0, 0, 0, soa_sym, 0)
    ast_set_children(slit_cap, cap_fargs)
    mths.push(d_fn(SYM_WITH_CAPACITY, soa_sym, p_cap, d_ty_path(soa_sym, soa_sym, st, en), d_block(Vec.new(), slit_cap, st, en), st, en))
    // len(self)
    var p_len = Vec.with_capacity(1)
    p_len.push(d_param(SYM_SELF, -1, 1, st, en))
    let len_expr = if nf > 0 { d_mcall0(d_field(d_path(SYM_SELF, st, en), g_n_sym0[ast_child(snode, 0)], st, en), SYM_LEN, st, en) } else { d_lit_int(0, st, en) }
    mths.push(d_fn(SYM_LEN, soa_sym, p_len, d_ty_path(DS_I64_TY, DS_I64_TY, st, en), d_block(Vec.new(), len_expr, st, en), st, en))
    // push(mut self, item: S)
    var p_push = Vec.with_capacity(2)
    p_push.push(ast_new_sym(NK_PARAM, st, en, PM_MUT, -1, 1, 0, SYM_SELF, 0))
    p_push.push(d_param(item_sym, d_ty_path(ssym, ssym, st, en), 0, st, en))
    mths.push(d_fn(push_sym, soa_sym, p_push, -1, d_block(push_stmts, -1, st, en), st, en))
    // get(self, idx: i64) -> S
    var p_get = Vec.with_capacity(2)
    p_get.push(d_param(SYM_SELF, -1, 1, st, en))
    p_get.push(d_param(idx_sym, d_ty_path(DS_I64_TY, DS_I64_TY, st, en), 0, st, en))
    let slit_get = ast_new_sym(NK_STRUCT_LIT, st, en, 0, 0, 0, 0, ssym, 0)
    ast_set_children(slit_get, get_fargs)
    mths.push(d_fn(get_sym, soa_sym, p_get, d_ty_path(ssym, ssym, st, en), d_block(Vec.new(), slit_get, st, en), st, en))

    let imp = ast_new_sym(NK_IMPL, st, en, 0, 0, 0, 0, soa_sym, 0)
    ast_set_children(imp, mths)
    new_items.push(imp)
}

fn drv_gen_struct_clone(snode: i64, mid: i64) -> i64 {
    let st: i64 = g_n_start[snode]
    let en: i64 = g_n_end[snode]
    let ssym: i64 = g_n_sym0[snode]
    var params = Vec.with_capacity(1)
    params.push(d_param(SYM_SELF, -1, 1, st, en))

    let nf = ast_clen(snode)
    var fargs = Vec.with_capacity(nf)
    var i: i64 = 0
    while i < nf {
        let f = ast_child(snode, i)
        let fsym: i64 = g_n_sym0[f]
        let fst: i64 = g_n_start[f]
        let fen: i64 = g_n_end[f]
        let fval = drv_clone_expr(d_field(d_path(SYM_SELF, fst, fen), fsym, fst, fen), g_n_i0[f], mid, fst, fen)
        fargs.push(d_named_arg(fsym, fval, st, en))
        i += 1
    }
    let slit = ast_new_sym(NK_STRUCT_LIT, st, en, 0, 0, 0, 0, ssym, 0)
    ast_set_children(slit, fargs)
    drv_set_targs(slit, snode)
    let body = d_block(Vec.new(), slit, st, en)
    d_fn(DS_CLONE, ssym, params, drv_self_ty(snode), body, st, en)
}

// The type that struct or enum `node` declares, with its type parameters: `Box[T]`
fn drv_self_ty(node: i64) -> i64 {
    let st: i64 = g_n_start[node]
    let en: i64 = g_n_end[node]
    let ty = d_ty_path(g_n_sym0[node], g_n_sym0[node], st, en)
    let n = ast_gparam_count(node)
    var kids = Vec.with_capacity(n)
    for i in 0..n { let t: i64 = g_gp_name[ast_gparam_start(node) + i]; kids.push(d_ty_path(t, t, st, en)) }
    if n > 0 { ast_set_children(ty, kids) }
    ty
}

// Gives expression `e` the type parameters of `node` as type arguments
fn drv_set_targs(e: i64, node: i64) {
    let n = ast_gparam_count(node)
    if n == 0 { return }
    let at = g_targ_nodes.len()
    let ty = drv_self_ty(node)
    for i in 0..n { g_targ_nodes.push(ast_child(ty, i)) }
    ast_set_targs(e, at, n)
}

// `impl[T] Box[T] { fn clone(self) -> Box[T] }` for a generic type
fn drv_gen_generic_clone(node: i64, mid: i64) -> i64 {
    let st: i64 = g_n_start[node]
    let en: i64 = g_n_end[node]
    let sym: i64 = g_n_sym0[node]
    var mths = Vec.with_capacity(1)
    if g_n_kind[node] == NK_STRUCT { mths.push(drv_gen_struct_clone(node, mid)) } else {
        var params = Vec.with_capacity(1)
        params.push(d_param(SYM_SELF, -1, 1, st, en))
        mths.push(d_fn(DS_CLONE, sym, params, drv_self_ty(node), drv_gen_enum_clone_body(node, SYM_SELF, mid), st, en))
    }
    let imp = ast_new_sym(NK_IMPL, st, en, 0, 0, 0, 0, sym, 0)
    ast_set_children(imp, mths)
    ast_set_gparams(imp, ast_gparam_start(node), ast_gparam_count(node))
    g_impl_target_ty.insert(imp, drv_self_ty(node))
    imp
}

fn drv_gen_struct_debug(snode: i64, mid: i64) -> i64 {
    let st: i64 = g_n_start[snode]
    let en: i64 = g_n_end[snode]
    let ssym: i64 = g_n_sym0[snode]
    let sname = sym_str(ssym)
    var params = Vec.with_capacity(1)
    params.push(d_param(SYM_SELF, -1, 1, st, en))

    let nf = ast_clen(snode)
    var stmts = Vec.with_capacity(nf * 4 + 4)
    let sb_init = d_mcall1(d_path(SYM_SB, st, en), SYM_WITH_CAPACITY, d_lit_int(64, st, en), st, en)
    stmts.push(d_stmt_let(DS_SB_VAR, -1, sb_init, true, st, en))
    if nf == 0 {
        stmts.push(d_stmt_expr(d_mcall1(d_path(DS_SB_VAR, st, en), DS_PUSH_STR, d_lit_str(str.concat(sname, " {}"), st, en), st, en), st, en))
    } else {
        stmts.push(d_stmt_expr(d_mcall1(d_path(DS_SB_VAR, st, en), DS_PUSH_STR, d_lit_str(str.concat(sname, " { "), st, en), st, en), st, en))
        var i: i64 = 0
        while i < nf {
            let f = ast_child(snode, i)
            let fsym: i64 = g_n_sym0[f]
            let pfx = if i > 0 { str.concat(", ", str.concat(sym_str(fsym), ": ")) } else { str.concat(sym_str(fsym), ": ") }
            stmts.push(d_stmt_expr(d_mcall1(d_path(DS_SB_VAR, st, en), DS_PUSH_STR, d_lit_str(pfx, st, en), st, en), st, en))
            drv_emit_debug_val(mut stmts, DS_SB_VAR, d_field(d_path(SYM_SELF, st, en), fsym, st, en), g_n_i0[f], mid, st, en)
            i += 1
        }
        stmts.push(d_stmt_expr(d_mcall1(d_path(DS_SB_VAR, st, en), DS_PUSH_STR, d_lit_str(" }", st, en), st, en), st, en))
    }
    let body = d_block(stmts, d_mcall0(d_path(DS_SB_VAR, st, en), SYM_FINISH, st, en), st, en)
    d_fn(DS_DEBUG, ssym, params, d_ty_path(SYM_STR, SYM_STR, st, en), body, st, en)
}

fn drv_gen_struct_to_str(snode: i64) -> i64 {
    let st: i64 = g_n_start[snode]
    let en: i64 = g_n_end[snode]
    let ssym: i64 = g_n_sym0[snode]
    var params = Vec.with_capacity(1)
    params.push(d_param(SYM_SELF, -1, 1, st, en))
    let body = d_block(Vec.new(), d_mcall0(d_path(SYM_SELF, st, en), DS_DEBUG, st, en), st, en)
    d_fn(DS_TO_STR, ssym, params, d_ty_path(SYM_STR, SYM_STR, st, en), body, st, en)
}

fn drv_gen_struct_default(snode: i64, mid: i64) -> i64 {
    let st: i64 = g_n_start[snode]
    let en: i64 = g_n_end[snode]
    let ssym: i64 = g_n_sym0[snode]
    let nf = ast_clen(snode)
    var fargs = Vec.with_capacity(nf)
    var i: i64 = 0
    while i < nf {
        let f = ast_child(snode, i)
        let fsym: i64 = g_n_sym0[f]
        let fval = drv_default_expr(g_n_i0[f], mid, st, en)
        fargs.push(d_named_arg(fsym, fval, st, en))
        i += 1
    }
    let slit = ast_new_sym(NK_STRUCT_LIT, st, en, 0, 0, 0, 0, ssym, 0)
    ast_set_children(slit, fargs)
    let body = d_block(Vec.new(), slit, st, en)
    d_fn(DS_DEFAULT, ssym, Vec.new(), d_ty_path(ssym, ssym, st, en), body, st, en)
}

fn drv_gen_struct_to_json(snode: i64, mid: i64) -> i64 {
    let st: i64 = g_n_start[snode]
    let en: i64 = g_n_end[snode]
    let ssym: i64 = g_n_sym0[snode]
    var params = Vec.with_capacity(1)
    params.push(d_param(SYM_SELF, -1, 1, st, en))

    let nf = ast_clen(snode)
    var stmts = Vec.with_capacity(nf * 2 + 4)
    let jb_recv = d_field(d_path(DS_GRACE_JSON, st, en), DS_JSON_BUILDER, st, en)
    let jb_init = d_mcall1(jb_recv, SYM_WITH_CAPACITY, d_lit_int(64, st, en), st, en)
    stmts.push(d_stmt_let(DS_JB_VAR, -1, jb_init, true, st, en))
    stmts.push(d_stmt_expr(d_mcall0(d_path(DS_JB_VAR, st, en), DS_BEGIN_OBJ, st, en), st, en))
    var i: i64 = 0
    while i < nf {
        let f = ast_child(snode, i)
        let fsym: i64 = g_n_sym0[f]
        drv_emit_json_kv(mut stmts, DS_JB_VAR, sym_str(fsym), d_field(d_path(SYM_SELF, st, en), fsym, st, en), g_n_i0[f], mid, st, en)
        i += 1
    }
    stmts.push(d_stmt_expr(d_mcall0(d_path(DS_JB_VAR, st, en), DS_END_OBJ, st, en), st, en))
    let body = d_block(stmts, d_mcall0(d_path(DS_JB_VAR, st, en), SYM_FINISH, st, en), st, en)
    d_fn(DS_TO_JSON, ssym, params, d_ty_path(SYM_STR, SYM_STR, st, en), body, st, en)
}

fn drv_gen_struct_from_json(snode: i64, mid: i64) -> i64 {
    let st: i64 = g_n_start[snode]
    let en: i64 = g_n_end[snode]
    let ssym: i64 = g_n_sym0[snode]
    var params = Vec.with_capacity(1)
    params.push(d_param(DS_RAW, d_ty_path(SYM_STR, SYM_STR, st, en), 0, st, en))

    var stmts = Vec.with_capacity(2)
    let doc_recv = d_field(d_path(DS_GRACE_JSON, st, en), SYM_JSONDOC, st, en)
    let doc_init = d_mcall1(doc_recv, SYM_PARSE, d_path(DS_RAW, st, en), st, en)
    stmts.push(d_stmt_let(DS_DOC_VAR, -1, doc_init, false, st, en))

    let nf = ast_clen(snode)
    var fargs = Vec.with_capacity(nf)
    var i: i64 = 0
    while i < nf {
        let f = ast_child(snode, i)
        let fsym: i64 = g_n_sym0[f]
        let fval = drv_json_read_expr(DS_DOC_VAR, sym_str(fsym), false, g_n_i0[f], mid, st, en, 0)
        fargs.push(d_named_arg(fsym, fval, st, en))
        i += 1
    }
    let slit = ast_new_sym(NK_STRUCT_LIT, st, en, 0, 0, 0, 0, ssym, 0)
    ast_set_children(slit, fargs)
    let body = d_block(stmts, slit, st, en)
    d_fn(DS_FROM_JSON, ssym, params, d_ty_path(ssym, ssym, st, en), body, st, en)
}

// ---------------------------------------------------------------------------
// Enum `@derive(...)` Method Generators
// ---------------------------------------------------------------------------
// Each derived enum emits both top-level `__derive_<E>_<mth>` helpers (which
// carry exact return types/ownership in `mir_lower.grace`) and `impl E` wrappers.

fn drv_enum_default_expr(enode: i64, ety: i64, mid: i64, st: i64, en: i64) -> i64 {
    let nv = ast_clen(enode)
    if nv == 0 { return d_lit_int(0, st, en) }
    let erecv = d_type_recv_expr(ety, st, en)
    // Prefer first unit variant; otherwise use variant 0 with default payload values.
    var i: i64 = 0
    while i < nv {
        let v = ast_child(enode, i)
        if g_n_i0[v] == 0 {
            return d_field(erecv, g_n_sym0[v], st, en)
        }
        i += 1
    }
    let v0 = ast_child(enode, 0)
    let arity: i64 = g_n_i0[v0]
    var args = Vec.with_capacity(arity)
    var fi: i64 = 0
    while fi < arity {
        let f = ast_child(v0, fi)
        args.push(d_arg(drv_default_expr(g_n_i0[f], mid, st, en), st, en))
        fi += 1
    }
    d_mcall_vec(erecv, g_n_sym0[v0], args, st, en)
}

fn drv_pat_variant(esym: i64, vsym: i64, bind_pfx: str, arity: i64, st: i64, en: i64) -> i64 {
    let full = sym_concat_dot(esym, vsym)
    let pat = ast_new_sym(NK_PAT_VARIANT, st, en, 0, 0, 0, 0, vsym, full)
    if arity > 0 {
        var sub = Vec.with_capacity(arity)
        var i: i64 = 0
        while i < arity {
            let bsym = sym_intern_str(str.concat(bind_pfx, str.from_i64(i)))
            sub.push(ast_new_sym(NK_PAT_IDENT, st, en, 0, 0, 0, 0, bsym, 0))
            i += 1
        }
        ast_set_children(pat, sub)
    }
    pat
}

fn drv_pat_wild(st: i64, en: i64) -> i64 {
    ast_new_sym(NK_PAT_WILD, st, en, 0, 0, 0, 0, SYM_UNDERSCORE, 0)
}

fn drv_match_arm(pat: i64, body: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_MATCH_ARM, st, en, pat, -1, body, 0, 0, 0)
}

fn drv_gen_enum_eq_body(enode: i64, self_sym: i64, other_sym: i64, mid: i64) -> i64 {
    let st: i64 = g_n_start[enode]
    let en: i64 = g_n_end[enode]
    let esym: i64 = g_n_sym0[enode]
    let nv = ast_clen(enode)
    var outer_arms = Vec.with_capacity(nv + 1)
    var vi: i64 = 0
    while vi < nv {
        let v = ast_child(enode, vi)
        let vsym: i64 = g_n_sym0[v]
        let arity: i64 = g_n_i0[v]
        let pat_a = drv_pat_variant(esym, vsym, "__ea_", arity, st, en)
        let pat_b = drv_pat_variant(esym, vsym, "__eb_", arity, st, en)
        var eq_body: i64 = d_lit_bool(1, st, en)
        var fi: i64 = 0
        while fi < arity {
            let f = ast_child(v, fi)
            let asym = sym_intern_str(str.concat("__ea_", str.from_i64(fi)))
            let bsym = sym_intern_str(str.concat("__eb_", str.from_i64(fi)))
            let cmp = drv_eq_expr(d_path(asym, st, en), d_path(bsym, st, en), g_n_i0[f], mid, st, en)
            if fi == 0 { eq_body = cmp }
            else { eq_body = d_bin(BOP_AND, eq_body, cmp, st, en) }
            fi += 1
        }
        var inner_arms = Vec.with_capacity(2)
        inner_arms.push(drv_match_arm(pat_b, eq_body, st, en))
        inner_arms.push(drv_match_arm(drv_pat_wild(st, en), d_lit_bool(0, st, en), st, en))
        let inner_m = ast_new_sym(NK_MATCH, st, en, d_path(other_sym, st, en), 0, 0, 0, 0, 0)
        ast_set_children(inner_m, inner_arms)
        outer_arms.push(drv_match_arm(pat_a, inner_m, st, en))
        vi += 1
    }
    outer_arms.push(drv_match_arm(drv_pat_wild(st, en), d_lit_bool(0, st, en), st, en))
    let m = ast_new_sym(NK_MATCH, st, en, d_path(self_sym, st, en), 0, 0, 0, 0, 0)
    ast_set_children(m, outer_arms)
    d_block(Vec.new(), m, st, en)
}

fn drv_gen_enum_clone_body(enode: i64, self_sym: i64, mid: i64) -> i64 {
    let st: i64 = g_n_start[enode]
    let en: i64 = g_n_end[enode]
    let esym: i64 = g_n_sym0[enode]
    let nv = ast_clen(enode)
    var arms = Vec.with_capacity(nv + 1)
    var vi: i64 = 0
    while vi < nv {
        let v = ast_child(enode, vi)
        let vsym: i64 = g_n_sym0[v]
        let arity: i64 = g_n_i0[v]
        let pat = drv_pat_variant(esym, vsym, "__ca_", arity, st, en)
        let generic = ast_gparam_count(enode) > 0
        if generic { g_n_sym1[pat] = vsym }
        var ctor: i64 = -1
        if arity == 0 {
            let base = d_path(esym, st, en)
            drv_set_targs(base, enode)
            ctor = d_field(base, vsym, st, en)
        } else {
            var args = Vec.with_capacity(arity)
            var fi: i64 = 0
            while fi < arity {
                let f = ast_child(v, fi)
                let bsym = sym_intern_str(str.concat("__ca_", str.from_i64(fi)))
                let fst: i64 = g_n_start[f]
                let fen: i64 = g_n_end[f]
                args.push(d_arg(drv_clone_expr(d_path(bsym, fst, fen), g_n_i0[f], mid, fst, fen), fst, fen))
                fi += 1
            }
            let base = d_path(esym, st, en)
            drv_set_targs(base, enode)
            ctor = d_mcall_vec(base, vsym, args, st, en)
        }
        arms.push(drv_match_arm(pat, ctor, st, en))
        vi += 1
    }
    if nv == 0 {
        arms.push(drv_match_arm(drv_pat_wild(st, en), d_path(self_sym, st, en), st, en))
    }
    let m = ast_new_sym(NK_MATCH, st, en, d_path(self_sym, st, en), 0, 0, 0, 0, 0)
    ast_set_children(m, arms)
    d_block(Vec.new(), m, st, en)
}

fn drv_gen_enum_debug_body(enode: i64, self_sym: i64, mid: i64) -> i64 {
    let st: i64 = g_n_start[enode]
    let en: i64 = g_n_end[enode]
    let esym: i64 = g_n_sym0[enode]
    let ename = sym_str(esym)
    let nv = ast_clen(enode)

    var stmts = Vec.with_capacity(3)
    let sb_init = d_mcall1(d_path(SYM_SB, st, en), SYM_WITH_CAPACITY, d_lit_int(48, st, en), st, en)
    stmts.push(d_stmt_let(DS_SB_VAR, -1, sb_init, true, st, en))

    var arms = Vec.with_capacity(nv + 1)
    var vi: i64 = 0
    while vi < nv {
        let v = ast_child(enode, vi)
        let vsym: i64 = g_n_sym0[v]
        let vname = sym_str(vsym)
        let arity: i64 = g_n_i0[v]
        let pat = drv_pat_variant(esym, vsym, "__da_", arity, st, en)
        let hdr = str.concat(ename, str.concat(".", vname))
        var arm_s = Vec.with_capacity(arity * 3 + 3)
        if arity == 0 {
            arm_s.push(d_stmt_expr(d_mcall1(d_path(DS_SB_VAR, st, en), DS_PUSH_STR, d_lit_str(hdr, st, en), st, en), st, en))
        } else if drv_variant_is_named(v) {
            arm_s.push(d_stmt_expr(d_mcall1(d_path(DS_SB_VAR, st, en), DS_PUSH_STR, d_lit_str(str.concat(hdr, " { "), st, en), st, en), st, en))
            var fi: i64 = 0
            while fi < arity {
                let f = ast_child(v, fi)
                let fn_s = sym_str(g_n_sym0[f])
                let pfx = if fi > 0 { str.concat(", ", str.concat(fn_s, ": ")) } else { str.concat(fn_s, ": ") }
                arm_s.push(d_stmt_expr(d_mcall1(d_path(DS_SB_VAR, st, en), DS_PUSH_STR, d_lit_str(pfx, st, en), st, en), st, en))
                let bsym = sym_intern_str(str.concat("__da_", str.from_i64(fi)))
                drv_emit_debug_val(mut arm_s, DS_SB_VAR, d_path(bsym, st, en), g_n_i0[f], mid, st, en)
                fi += 1
            }
            arm_s.push(d_stmt_expr(d_mcall1(d_path(DS_SB_VAR, st, en), DS_PUSH_STR, d_lit_str(" }", st, en), st, en), st, en))
        } else {
            arm_s.push(d_stmt_expr(d_mcall1(d_path(DS_SB_VAR, st, en), DS_PUSH_STR, d_lit_str(str.concat(hdr, "("), st, en), st, en), st, en))
            var fi: i64 = 0
            while fi < arity {
                if fi > 0 {
                    arm_s.push(d_stmt_expr(d_mcall1(d_path(DS_SB_VAR, st, en), DS_PUSH_STR, d_lit_str(", ", st, en), st, en), st, en))
                }
                let f = ast_child(v, fi)
                let bsym = sym_intern_str(str.concat("__da_", str.from_i64(fi)))
                drv_emit_debug_val(mut arm_s, DS_SB_VAR, d_path(bsym, st, en), g_n_i0[f], mid, st, en)
                fi += 1
            }
            arm_s.push(d_stmt_expr(d_mcall1(d_path(DS_SB_VAR, st, en), DS_PUSH_BYTE, d_lit_int(41, st, en), st, en), st, en))
        }
        arms.push(drv_match_arm(pat, d_block(arm_s, -1, st, en), st, en))
        vi += 1
    }
    arms.push(drv_match_arm(drv_pat_wild(st, en), d_block(Vec.new(), -1, st, en), st, en))
    let m = ast_new_sym(NK_MATCH, st, en, d_path(self_sym, st, en), 0, 0, 0, 0, 0)
    ast_set_children(m, arms)
    stmts.push(d_stmt_expr(m, st, en))
    d_block(stmts, d_mcall0(d_path(DS_SB_VAR, st, en), SYM_FINISH, st, en), st, en)
}

fn drv_gen_enum_to_json_body(enode: i64, self_sym: i64, mid: i64) -> i64 {
    let st: i64 = g_n_start[enode]
    let en: i64 = g_n_end[enode]
    let esym: i64 = g_n_sym0[enode]
    let nv = ast_clen(enode)

    var stmts = Vec.with_capacity(3)
    let jb_recv = d_field(d_path(DS_GRACE_JSON, st, en), DS_JSON_BUILDER, st, en)
    stmts.push(d_stmt_let(DS_JB_VAR, -1, d_mcall1(jb_recv, SYM_WITH_CAPACITY, d_lit_int(48, st, en), st, en), true, st, en))

    var arms = Vec.with_capacity(nv + 1)
    var vi: i64 = 0
    while vi < nv {
        let v = ast_child(enode, vi)
        let vsym: i64 = g_n_sym0[v]
        let vname = sym_str(vsym)
        let arity: i64 = g_n_i0[v]
        let pat = drv_pat_variant(esym, vsym, "__ja_", arity, st, en)
        var arm_s = Vec.with_capacity(arity * 2 + 5)
        if arity == 0 {
            arm_s.push(d_stmt_expr(d_mcall1(d_path(DS_JB_VAR, st, en), DS_PUSH_STR, d_lit_str(vname, st, en), st, en), st, en))
        } else if arity == 1 && !drv_variant_is_named(v) {
            let f0 = ast_child(v, 0)
            let b0 = sym_intern_str("__ja_0")
            arm_s.push(d_stmt_expr(d_mcall0(d_path(DS_JB_VAR, st, en), DS_BEGIN_OBJ, st, en), st, en))
            drv_emit_json_kv(mut arm_s, DS_JB_VAR, vname, d_path(b0, st, en), g_n_i0[f0], mid, st, en)
            arm_s.push(d_stmt_expr(d_mcall0(d_path(DS_JB_VAR, st, en), DS_END_OBJ, st, en), st, en))
        } else if drv_variant_is_named(v) {
            arm_s.push(d_stmt_expr(d_mcall0(d_path(DS_JB_VAR, st, en), DS_BEGIN_OBJ, st, en), st, en))
            arm_s.push(d_stmt_expr(d_mcall1(d_path(DS_JB_VAR, st, en), SYM_KEY, d_lit_str(vname, st, en), st, en), st, en))
            arm_s.push(d_stmt_expr(d_mcall0(d_path(DS_JB_VAR, st, en), DS_BEGIN_OBJ, st, en), st, en))
            var fi: i64 = 0
            while fi < arity {
                let f = ast_child(v, fi)
                let bsym = sym_intern_str(str.concat("__ja_", str.from_i64(fi)))
                drv_emit_json_kv(mut arm_s, DS_JB_VAR, sym_str(g_n_sym0[f]), d_path(bsym, st, en), g_n_i0[f], mid, st, en)
                fi += 1
            }
            arm_s.push(d_stmt_expr(d_mcall0(d_path(DS_JB_VAR, st, en), DS_END_OBJ, st, en), st, en))
            arm_s.push(d_stmt_expr(d_mcall0(d_path(DS_JB_VAR, st, en), DS_END_OBJ, st, en), st, en))
        } else {
            arm_s.push(d_stmt_expr(d_mcall0(d_path(DS_JB_VAR, st, en), DS_BEGIN_OBJ, st, en), st, en))
            arm_s.push(d_stmt_expr(d_mcall1(d_path(DS_JB_VAR, st, en), SYM_KEY, d_lit_str(vname, st, en), st, en), st, en))
            arm_s.push(d_stmt_expr(d_mcall0(d_path(DS_JB_VAR, st, en), DS_BEGIN_ARR, st, en), st, en))
            var fi: i64 = 0
            while fi < arity {
                let f = ast_child(v, fi)
                let bsym = sym_intern_str(str.concat("__ja_", str.from_i64(fi)))
                drv_emit_json_push_val(mut arm_s, DS_JB_VAR, d_path(bsym, st, en), g_n_i0[f], mid, st, en)
                fi += 1
            }
            arm_s.push(d_stmt_expr(d_mcall0(d_path(DS_JB_VAR, st, en), DS_END_ARR, st, en), st, en))
            arm_s.push(d_stmt_expr(d_mcall0(d_path(DS_JB_VAR, st, en), DS_END_OBJ, st, en), st, en))
        }
        arms.push(drv_match_arm(pat, d_block(arm_s, -1, st, en), st, en))
        vi += 1
    }
    arms.push(drv_match_arm(drv_pat_wild(st, en), d_block(Vec.new(), -1, st, en), st, en))
    let m = ast_new_sym(NK_MATCH, st, en, d_path(self_sym, st, en), 0, 0, 0, 0, 0)
    ast_set_children(m, arms)
    stmts.push(d_stmt_expr(m, st, en))
    d_block(stmts, d_mcall0(d_path(DS_JB_VAR, st, en), SYM_FINISH, st, en), st, en)
}

fn drv_gen_enum_from_json_body(enode: i64, mid: i64) -> i64 {
    let st: i64 = g_n_start[enode]
    let en: i64 = g_n_end[enode]
    let esym: i64 = g_n_sym0[enode]
    let ety = d_ty_path(esym, esym, st, en)
    let nv = ast_clen(enode)
    let all_unit = drv_enum_is_all_unit(enode)

    var stmts = Vec.with_capacity(nv + 3)
    stmts.push(d_stmt_let(DS_TRIM_VAR, -1, d_mcall0(d_path(DS_RAW, st, en), SYM_TRIM, st, en), false, st, en))
    if !all_unit {
        let doc_recv = d_field(d_path(DS_GRACE_JSON, st, en), SYM_JSONDOC, st, en)
        stmts.push(d_stmt_let(DS_DOC_VAR, -1, d_mcall1(doc_recv, SYM_PARSE, d_path(DS_TRIM_VAR, st, en), st, en), false, st, en))
    }

    var vi: i64 = 0
    while vi < nv {
        let v = ast_child(enode, vi)
        let vsym: i64 = g_n_sym0[v]
        let vname = sym_str(vsym)
        let arity: i64 = g_n_i0[v]
        if arity == 0 {
            let quoted = str.concat("\"", str.concat(vname, "\""))
            let c1 = d_bin(BOP_EQ, d_path(DS_TRIM_VAR, st, en), d_lit_str(quoted, st, en), st, en)
            let c2 = d_bin(BOP_EQ, d_path(DS_TRIM_VAR, st, en), d_lit_str(vname, st, en), st, en)
            let cond = d_bin(BOP_OR, c1, c2, st, en)
            var ret_s = Vec.with_capacity(1)
            ret_s.push(d_stmt_expr(d_return(d_field(d_path(esym, st, en), vsym, st, en), st, en), st, en))
            stmts.push(d_stmt_expr(d_if(cond, d_block(ret_s, -1, st, en), -1, st, en), st, en))
        } else {
            let cond = d_mcall1(d_path(DS_DOC_VAR, st, en), SYM_HAS_KEY, d_lit_str(vname, st, en), st, en)
            let val = drv_json_read_variant_args(DS_DOC_VAR, v, vname, d_path(esym, st, en), mid, st, en, 0)
            var ret_s = Vec.with_capacity(1)
            ret_s.push(d_stmt_expr(d_return(val, st, en), st, en))
            stmts.push(d_stmt_expr(d_if(cond, d_block(ret_s, -1, st, en), -1, st, en), st, en))
        }
        vi += 1
    }
    d_block(stmts, drv_enum_default_expr(enode, ety, mid, st, en), st, en)
}

fn drv_reg_enum_helper_sym(enode: i64, mth_sym: i64) -> i64 {
    let ename = sym_str(g_n_sym0[enode])
    let hsym = sym_intern_str(str.concat("__derive_", str.concat(ename, str.concat("_", sym_str(mth_sym)))))
    g_drv_enum_helpers.insert(d_pack2(enode, mth_sym), hsym)
    hsym
}

// Emits a top-level helper fn + `impl E` forwarding method for a derived enum.
fn drv_emit_enum_method(
    enode: i64, mid: i64, mth_sym: i64,
    has_self: bool, extra_p_sym: i64, extra_p_ty: i64,
    ret_ty: i64, helper_body: i64,
    mut impl_mths: Vec, mut new_items: Vec,
) {
    let st: i64 = g_n_start[enode]
    let en: i64 = g_n_end[enode]
    let esym: i64 = g_n_sym0[enode]
    let hsym = drv_enum_helper_sym(enode, mth_sym)

    var hparams = Vec.with_capacity(2)
    if has_self { hparams.push(d_param(DS_SELF_ARG, d_ty_path(esym, esym, st, en), 0, st, en)) }
    if extra_p_sym > 0 { hparams.push(d_param(extra_p_sym, cf_clone_node(extra_p_ty), 0, st, en)) }
    let hfn = d_fn(hsym, 0, hparams, cf_clone_node(ret_ty), helper_body, st, en)
    mod_register_def_sym(mid, hsym, hfn, 1)
    new_items.push(hfn)

    // Matching `impl E` method delegating to the helper
    var mparams = Vec.with_capacity(2)
    var call_args = Vec.with_capacity(2)
    if has_self {
        mparams.push(d_param(SYM_SELF, -1, 1, st, en))
        call_args.push(d_arg(d_path(SYM_SELF, st, en), st, en))
    }
    if extra_p_sym > 0 {
        mparams.push(d_param(extra_p_sym, extra_p_ty, 0, st, en))
        call_args.push(d_arg(d_path(extra_p_sym, st, en), st, en))
    }
    let mbody = d_block(Vec.new(), d_call_vec(d_path(hsym, st, en), call_args, st, en), st, en)
    impl_mths.push(d_fn(mth_sym, esym, mparams, ret_ty, mbody, st, en))
}

// ---------------------------------------------------------------------------
// Section 3: Enum Instance/Static Method Call Rewrite Pass
// ---------------------------------------------------------------------------
// Rewrites calls like `c.eq(d)`, `c.debug()`, `Color.Red.debug()`, `Color.debug(c)`
// to direct calls to the generated `__derive_<Enum>_<mth>` helpers so `mir_lower`
// sees exact return kinds (`LK_OWNED_STR`, `LK_BOOL`, etc.) and works seamlessly
// for both instance and static call syntax without modifying `mir_lower.grace`.

fn er_is_derived_mth(msym: i64) -> bool {
    msym == DS_EQ || msym == DS_CLONE || msym == DS_DEBUG || msym == DS_TO_STR ||
        msym == DS_DEFAULT || msym == DS_TO_JSON || msym == DS_FROM_JSON
}

fn er_find_var_enum(sym: i64) -> i64 {
    var i = g_er_var_sym.len() - 1
    while i >= 0 {
        if g_er_var_sym[i] == sym { return g_er_en_node[i] }
        i -= 1
    }
    -1
}

fn er_find_var_struct(sym: i64) -> i64 {
    var i = g_er_var_sym.len() - 1
    while i >= 0 {
        if g_er_var_sym[i] == sym { return g_er_st_node[i] }
        i -= 1
    }
    -1
}

fn er_push_var(sym: i64, en_node: i64, st_node: i64) {
    if sym <= 0 || sym == SYM_UNDERSCORE { return }
    g_er_var_sym.push(sym)
    g_er_en_node.push(en_node)
    g_er_st_node.push(st_node)
}

fn er_trunc(mark: i64) {
    g_er_var_sym.set_len(mark)
    g_er_en_node.set_len(mark)
    g_er_st_node.set_len(mark)
}

fn er_infer_struct_node(e: i64, mid: i64) -> i64 {
    if e < 0 { return -1 }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        let sn = er_find_var_struct(sym)
        if sn >= 0 { return sn }
        if sym == SYM_SELF && g_er_cur_owner > 0 {
            let nid = mod_resolve_local_sym(mid, g_er_cur_owner)
            if nid >= 0 && g_n_kind[nid] == NK_STRUCT { return nid }
        }
        return -1
    }
    if k == NK_STRUCT_LIT {
        let ssym: i64 = g_n_sym0[e]
        let msym: i64 = g_n_sym1[e]
        if msym > 0 {
            let tm = mod_resolve_alias_sym(mid, msym)
            if tm >= 0 {
                let nid = mod_resolve_member_sym(tm, ssym)
                if nid >= 0 && g_n_kind[nid] == NK_STRUCT { return nid }
            }
        }
        let nid = mod_resolve_local_sym(mid, ssym)
        if nid >= 0 && g_n_kind[nid] == NK_STRUCT { return nid }
        return -1
    }
    if k == NK_FIELD_ACCESS {
        let bs = er_infer_struct_node(g_n_i0[e], mid)
        if bs >= 0 {
            let fsym: i64 = g_n_sym0[e]
            let nf = ast_clen(bs)
            var i: i64 = 0
            while i < nf {
                let f = ast_child(bs, i)
                if g_n_sym0[f] == fsym {
                    let nid = drv_resolve_type_item(g_n_i0[f], g_n_mod[bs], 0)
                    if nid >= 0 && g_n_kind[nid] == NK_STRUCT { return nid }
                    return -1
                }
                i += 1
            }
        }
        return -1
    }
    if k == NK_BLOCK { return er_infer_struct_node(g_n_i0[e], mid) }
    -1
}

fn er_infer_enum_node(e: i64, mid: i64) -> i64 {
    if e < 0 { return -1 }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        let en = er_find_var_enum(sym)
        if en >= 0 { return en }
        if sym == SYM_SELF && g_er_cur_owner > 0 {
            let nid = mod_resolve_local_sym(mid, g_er_cur_owner)
            if nid >= 0 && g_n_kind[nid] == NK_ENUM && g_drv_masks.contains(nid) { return nid }
        }
        // Static / const / type / fn definitions shadow bare enum variant names!
        let nid = mod_resolve_local_sym(mid, sym)
        if nid >= 0 {
            if g_n_kind[nid] == NK_CONST || g_n_kind[nid] == NK_STATIC {
                let tnid = drv_resolve_type_item(g_n_i0[nid], g_res_mod, 0)
                if tnid >= 0 && g_n_kind[tnid] == NK_ENUM && g_drv_masks.contains(tnid) { return tnid }
            }
            return -1
        }
        // Bare enum variant identifier (only when not shadowed by a local def)
        let ven = mod_resolve_variant_sym(mid, sym)
        if ven >= 0 && g_drv_masks.contains(ven) { return ven }
        return -1
    }
    if k == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[e]
        let fsym: i64 = g_n_sym0[e]
        if base >= 0 && g_n_kind[base] == NK_PATH && er_find_var_enum(g_n_sym0[base]) < 0 && er_find_var_struct(g_n_sym0[base]) < 0 {
            let nid = mod_resolve_local_sym(mid, g_n_sym0[base])
            if nid >= 0 && g_n_kind[nid] == NK_ENUM && g_drv_masks.contains(nid) { return nid }
        }
        if base >= 0 && g_n_kind[base] == NK_FIELD_ACCESS && g_n_kind[g_n_i0[base]] == NK_PATH {
            let tmod = mod_resolve_alias_sym(mid, g_n_sym0[g_n_i0[base]])
            if tmod >= 0 {
                let nid = mod_resolve_member_sym(tmod, g_n_sym0[base])
                if nid >= 0 && g_n_kind[nid] == NK_ENUM && g_drv_masks.contains(nid) { return nid }
            }
        }
        // Struct field whose type is a derived enum
        let bs = er_infer_struct_node(base, mid)
        if bs >= 0 {
            let nf = ast_clen(bs)
            var i: i64 = 0
            while i < nf {
                let f = ast_child(bs, i)
                if g_n_sym0[f] == fsym {
                    let nid = drv_resolve_type_item(g_n_i0[f], g_n_mod[bs], 0)
                    if nid >= 0 && g_n_kind[nid] == NK_ENUM && g_drv_masks.contains(nid) { return nid }
                    return -1
                }
                i += 1
            }
        }
        return -1
    }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[e]
        let msym: i64 = g_n_sym0[e]
        if r >= 0 && g_n_kind[r] == NK_PATH && er_find_var_enum(g_n_sym0[r]) < 0 && er_find_var_struct(g_n_sym0[r]) < 0 {
            let nid = mod_resolve_local_sym(mid, g_n_sym0[r])
            if nid >= 0 && g_n_kind[nid] == NK_ENUM && g_drv_masks.contains(nid) {
                if msym == DS_DEFAULT || msym == DS_FROM_JSON || msym == DS_CLONE { return nid }
                // Variant constructor `Shape.Circle(3.5)`
                let nv = ast_clen(nid)
                var vi: i64 = 0
                while vi < nv {
                    if g_n_sym0[ast_child(nid, vi)] == msym { return nid }
                    vi += 1
                }
            }
        }
        if r >= 0 && g_n_kind[r] == NK_FIELD_ACCESS && g_n_kind[g_n_i0[r]] == NK_PATH {
            let tmod = mod_resolve_alias_sym(mid, g_n_sym0[g_n_i0[r]])
            if tmod >= 0 {
                let nid = mod_resolve_member_sym(tmod, g_n_sym0[r])
                if nid >= 0 && g_n_kind[nid] == NK_ENUM && g_drv_masks.contains(nid) {
                    if msym == DS_DEFAULT || msym == DS_FROM_JSON || msym == DS_CLONE { return nid }
                    let nv = ast_clen(nid)
                    var vi: i64 = 0
                    while vi < nv {
                        if g_n_sym0[ast_child(nid, vi)] == msym { return nid }
                        vi += 1
                    }
                }
            }
        }
        if msym == DS_CLONE { return er_infer_enum_node(r, mid) }
        return -1
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let csym: i64 = g_n_sym0[cal]
            let nid = mod_resolve_local_sym(mid, csym)
            if nid >= 0 && g_n_kind[nid] == NK_FN {
                let tnid = drv_resolve_type_item(g_n_i1[nid], g_res_mod, 0)
                if tnid >= 0 && g_n_kind[tnid] == NK_ENUM && g_drv_masks.contains(tnid) { return tnid }
            }
            let ven = mod_resolve_variant_sym(mid, csym)
            if ven >= 0 && g_drv_masks.contains(ven) { return ven }
        }
        return -1
    }
    if k == NK_BLOCK { return er_infer_enum_node(g_n_i0[e], mid) }
    if k == NK_IF && g_n_i1[e] >= 0 { return er_infer_enum_node(g_n_i1[e], mid) }
    if k == NK_MATCH && ast_clen(e) > 0 { return er_infer_enum_node(g_n_i2[ast_child(e, 0)], mid) }
    if k == NK_COMPTIME || k == NK_TRY { return er_infer_enum_node(g_n_i0[e], mid) }
    -1
}

fn er_rewrite_node(id: i64) -> i64 {
    if id < 0 { return -1 }
    let k: i64 = g_n_kind[id]
    let st: i64 = g_n_start[id]
    let en: i64 = g_n_end[id]

    if k == NK_BLOCK {
        let mark = g_er_var_sym.len()
        let n = ast_clen(id)
        let base: i64 = g_n_cstart[id]
        var i: i64 = 0
        while i < n {
            let s = g_ch[base + i]
            let ns = er_rewrite_node(s)
            if ns != s { g_ch[base + i] = ns }
            let sk: i64 = g_n_kind[ns]
            if sk == NK_STMT_LET || sk == NK_STMT_VAR {
                let bsym: i64 = g_n_sym0[ns]
                let ty: i64 = g_n_i0[ns]
                let init: i64 = g_n_i1[ns]
                var en_n: i64 = -1
                var st_n: i64 = -1
                if ty >= 0 {
                    let tnid = drv_resolve_type_item(ty, g_er_cur_mod, 0)
                    if tnid >= 0 && g_n_kind[tnid] == NK_ENUM && g_drv_masks.contains(tnid) { en_n = tnid }
                    else if tnid >= 0 && g_n_kind[tnid] == NK_STRUCT { st_n = tnid }
                }
                if en_n < 0 && st_n < 0 && init >= 0 {
                    en_n = er_infer_enum_node(init, g_er_cur_mod)
                    if en_n < 0 { st_n = er_infer_struct_node(init, g_er_cur_mod) }
                }
                er_push_var(bsym, en_n, st_n)
            }
            i += 1
        }
        if g_n_i0[id] >= 0 { g_n_i0[id] = er_rewrite_node(g_n_i0[id]) }
        er_trunc(mark)
        return id
    }

    if k == NK_METHOD_CALL {
        // Rewrite receiver and arguments first!
        g_n_i0[id] = er_rewrite_node(g_n_i0[id])
        let n = ast_clen(id)
        let base: i64 = g_n_cstart[id]
        var i: i64 = 0
        while i < n {
            let arg = g_ch[base + i]
            g_n_i0[arg] = er_rewrite_node(g_n_i0[arg])
            i += 1
        }
        let msym: i64 = g_n_sym0[id]
        if !er_is_derived_mth(msym) { return id }
        let recv: i64 = g_n_i0[id]

        // Case 1: Static call `EnumName.mth(...)` or `mod.EnumName.mth(...)`
        var static_en: i64 = -1
        if recv >= 0 && g_n_kind[recv] == NK_PATH && er_find_var_enum(g_n_sym0[recv]) < 0 && er_find_var_struct(g_n_sym0[recv]) < 0 {
            let nid = mod_resolve_local_sym(g_er_cur_mod, g_n_sym0[recv])
            if nid >= 0 && g_n_kind[nid] == NK_ENUM && g_drv_masks.contains(nid) { static_en = nid }
        } else if recv >= 0 && g_n_kind[recv] == NK_FIELD_ACCESS && g_n_kind[g_n_i0[recv]] == NK_PATH {
            let tmod = mod_resolve_alias_sym(g_er_cur_mod, g_n_sym0[g_n_i0[recv]])
            if tmod >= 0 {
                let nid = mod_resolve_member_sym(tmod, g_n_sym0[recv])
                if nid >= 0 && g_n_kind[nid] == NK_ENUM && g_drv_masks.contains(nid) { static_en = nid }
            }
        }
        if static_en >= 0 {
            let hsym = drv_enum_helper_in_mod(static_en, msym, g_er_cur_mod)
            if hsym > 0 {
                var args = Vec.with_capacity(n)
                i = 0
                while i < n { args.push(g_ch[base + i]); i += 1 }
                return d_call_vec(d_path(hsym, st, en), args, st, en)
            }
            return id
        }

        // Case 2: Instance call `enum_val.mth(args...)` -> `__derive_<Enum>_<mth>(enum_val, args...)`
        if msym != DS_DEFAULT && msym != DS_FROM_JSON {
            let inst_en = er_infer_enum_node(recv, g_er_cur_mod)
            if inst_en >= 0 {
                let hsym = drv_enum_helper_in_mod(inst_en, msym, g_er_cur_mod)
                if hsym > 0 {
                    var args = Vec.with_capacity(n + 1)
                    args.push(d_arg(recv, g_n_start[recv], g_n_end[recv]))
                    i = 0
                    while i < n { args.push(g_ch[base + i]); i += 1 }
                    return d_call_vec(d_path(hsym, st, en), args, st, en)
                }
            }
        }
        return id
    }

    // Recurse into all other expression/statement nodes
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        g_n_i1[id] = er_rewrite_node(g_n_i1[id])
    } else if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_CALL || k == NK_ARG ||
              k == NK_TRY || k == NK_LOOP || k == NK_BREAK || k == NK_RETURN ||
              k == NK_THROW || k == NK_BECOME || k == NK_MATCH || k == NK_WITH || k == NK_HANDLE ||
              k == NK_COMPTIME || k == NK_FIELD_ACCESS || k == NK_VATTR ||
              k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP ||
              k == NK_VNODE_IF || k == NK_VNODE_STMT || k == NK_VNODE_CODE
    {
        g_n_i0[id] = er_rewrite_node(g_n_i0[id])
    } else if k == NK_STMT_CHECK || k == NK_STMT_ASSERT || k == NK_INDEX || k == NK_CAST ||
              k == NK_IS || k == NK_CATCH || k == NK_WHILE || k == NK_CLOSURE || k == NK_FOR ||
              k == NK_RANGE || k == NK_VNODE_FOR
    {
        g_n_i0[id] = er_rewrite_node(g_n_i0[id])
        g_n_i1[id] = er_rewrite_node(g_n_i1[id])
    } else if k == NK_UNARY {
        g_n_i1[id] = er_rewrite_node(g_n_i1[id])
    } else if k == NK_BINARY || k == NK_ASSIGN {
        g_n_i1[id] = er_rewrite_node(g_n_i1[id])
        g_n_i2[id] = er_rewrite_node(g_n_i2[id])
    } else if k == NK_IF {
        g_n_i0[id] = er_rewrite_node(g_n_i0[id])
        g_n_i1[id] = er_rewrite_node(g_n_i1[id])
        g_n_i2[id] = er_rewrite_node(g_n_i2[id])
    } else if k == NK_MATCH_ARM {
        g_n_i1[id] = er_rewrite_node(g_n_i1[id])
        g_n_i2[id] = er_rewrite_node(g_n_i2[id])
    }

    let cl = ast_clen(id)
    if cl > 0 {
        let base: i64 = g_n_cstart[id]
        var i: i64 = 0
        while i < cl {
            let old_c: i64 = g_ch[base + i]
            let new_c = er_rewrite_node(old_c)
            if new_c != old_c { g_ch[base + i] = new_c }
            i += 1
        }
    }
    id
}

fn er_rewrite_fn(fn_node: i64, owner_sym: i64) {
    let body: i64 = g_n_i2[fn_node]
    if body < 0 { return }
    let mid: i64 = g_n_mod[fn_node]
    g_cur_parse_mod = mid
    g_er_cur_mod = mid
    g_er_cur_owner = owner_sym
    let mark = g_er_var_sym.len()
    let cl = ast_clen(fn_node)
    var i: i64 = 0
    while i < cl {
        let p = ast_child(fn_node, i)
        if g_n_kind[p] == NK_PARAM {
            let psym: i64 = g_n_sym0[p]
            let pty: i64 = g_n_i1[p]
            var en_n: i64 = -1
            var st_n: i64 = -1
            if g_n_i2[p] != 0 && owner_sym > 0 {
                let onid = mod_resolve_local_sym(mid, owner_sym)
                if onid >= 0 && g_n_kind[onid] == NK_ENUM && g_drv_masks.contains(onid) { en_n = onid }
                else if onid >= 0 && g_n_kind[onid] == NK_STRUCT { st_n = onid }
            } else if pty >= 0 {
                let tnid = drv_resolve_type_item(pty, mid, 0)
                if tnid >= 0 && g_n_kind[tnid] == NK_ENUM && g_drv_masks.contains(tnid) { en_n = tnid }
                else if tnid >= 0 && g_n_kind[tnid] == NK_STRUCT { st_n = tnid }
            }
            er_push_var(psym, en_n, st_n)
        }
        i += 1
    }
    g_n_i2[fn_node] = er_rewrite_node(body)
    er_trunc(mark)
}

fn er_rewrite_module(mod_node: i64) {
    let saved_mod = g_cur_parse_mod
    let n = ast_clen(mod_node)
    var i: i64 = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let k: i64 = g_n_kind[it]
        if k == NK_FN {
            er_rewrite_fn(it, 0)
        } else if k == NK_IMPL {
            let target_sym: i64 = g_n_sym0[it]
            let mn = ast_clen(it)
            var j: i64 = 0
            while j < mn {
                er_rewrite_fn(ast_child(it, j), target_sym)
                j += 1
            }
        } else if k == NK_TEST {
            if g_n_i0[it] >= 0 {
                let mid: i64 = g_n_mod[it]
                g_cur_parse_mod = mid
                g_er_cur_mod = mid
                g_er_cur_owner = 0
                g_n_i0[it] = er_rewrite_node(g_n_i0[it])
            }
        }
        i += 1
    }
    g_cur_parse_mod = saved_mod
}

// ---------------------------------------------------------------------------
// Public Entry Point
// ---------------------------------------------------------------------------

pub fn expand_comptime_for_post_mono(mod_node: i64) {
    if g_ast_has_comptime_for == 0 && g_ast_has_tag_lit == 0 { return }
    if mod_node < 0 { return }
    drv_init()
    cf_expand_module(mod_node, false)
}

pub fn expand_derives_and_comptime(mod_node: i64) {
    // Fast-path O(1) exit: zero compile-time overhead when unused!
    if g_ast_has_derive == 0 && g_ast_has_comptime_for == 0 && g_ast_has_tag_lit == 0 { return }
    if mod_node < 0 { return }
    drv_init()

    // 1. Expand `comptime for` struct-field reflection & `@tag_literal` across concrete items
    //    (generic templates are expanded after monomorphization in `expand_comptime_for_post_mono`)
    if g_ast_has_comptime_for != 0 || g_ast_has_tag_lit != 0 {
        cf_expand_module(mod_node, true)
    }

    if g_ast_has_derive == 0 { return }

    let saved_mod = g_cur_parse_mod
    let n = ast_clen(mod_node)

    // 2. Record manually-defined impl methods so derives never collide (e.g. `to_str`)
    var i: i64 = 0
    while i < n {
        let it = ast_child(mod_node, i)
        if g_n_kind[it] == NK_IMPL {
            let mid: i64 = g_n_mod[it]
            let target_sym: i64 = g_n_sym0[it]
            let mn = ast_clen(it)
            var j: i64 = 0
            while j < mn {
                let mf = ast_child(it, j)
                let pair = sym_concat_dot(target_sym, g_n_sym0[mf])
                g_drv_user_mths.insert(d_pack2(mid, pair))
                j += 1
            }
        }
        i += 1
    }

    // 3. Validate derive trait lists & precompute masks + enum helper symbol names
    //    before generating any bodies (supports forward/mutual type references).
    var drv_items = Vec.with_capacity(16)
    var drv_generic = Vec.with_capacity(4)
    let jmid = g_mod_by_key.get_or("std.json", -1)
    i = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let k: i64 = g_n_kind[it]
        if (k == NK_STRUCT || k == NK_ENUM) && g_derive_map.contains(it) {
            let st_idx = g_derive_map.get_or(it, 0)
            let cnt = g_derive_len.get_or(it, 0)
            var mask: i64 = 0
            var di: i64 = 0
            while di < cnt {
                let dsym: i64 = g_derive_syms[st_idx + di]
                if dsym == DS_EQ_TRAIT { mask = mask | DRV_EQ }
                else if dsym == DS_CLONE_TRAIT { mask = mask | DRV_CLONE }
                else if dsym == DS_DEBUG_TRAIT { mask = mask | DRV_DEBUG }
                else if dsym == DS_DEFAULT_TRAIT { mask = mask | DRV_DEFAULT }
                else if dsym == DS_JSON_TRAIT { mask = mask | DRV_JSON }
                else if dsym == DS_ORD_TRAIT { mask = mask | DRV_ORD }
                else if dsym == DS_HASH_TRAIT { mask = mask | DRV_HASH }
                else if dsym == DS_DISPLAY_TRAIT { mask = mask | DRV_DISPLAY }
                else if dsym == DS_PACK_TRAIT { mask = mask | DRV_PACK; g_n_i0[it] = g_n_i0[it] | STRUCT_PACKED }
                else if dsym == DS_ABI_C_TRAIT { mask = mask | DRV_ABI_C; g_n_i0[it] = g_n_i0[it] | STRUCT_VALUE }
                else if dsym == DS_SOA_TRAIT { mask = mask | DRV_SOA }
                else {
                    diag_error(
                        "unknown_derive",
                        str.concat("unknown derive trait `", str.concat(sym_str(dsym), "`")),
                        g_derive_st[st_idx + di], g_derive_en[st_idx + di],
                        "supported derives: Eq, Ord, Hash, Clone, Debug, Display, Default, Json, Pack, SoA, Abi.C"
                    )
                }
                di += 1
            }
            if (mask & DRV_CLONE) != 0 && ast_gparam_count(it) > 0 {
                // Its `clone` is generic as well
                mask = mask & ~DRV_CLONE
                if !drv_has_user_mth(g_n_mod[it], g_n_sym0[it], DS_CLONE) { drv_generic.push(it) }
            }
            if mask != 0 {
                let mid: i64 = g_n_mod[it]
                g_drv_masks.insert(it, mask)
                drv_items.push(it)
                if (mask & DRV_JSON) != 0 && jmid >= 0 {
                    mod_add_alias_sym(mid, DS_GRACE_JSON, jmid)
                }
                if k == NK_ENUM {
                    g_drv_has_enum = 1
                    let esym: i64 = g_n_sym0[it]
                    if (mask & DRV_EQ) != 0 && !drv_has_user_mth(mid, esym, DS_EQ) {
                        let _ = drv_reg_enum_helper_sym(it, DS_EQ)
                    }
                    if (mask & DRV_CLONE) != 0 && !drv_has_user_mth(mid, esym, DS_CLONE) {
                        let _ = drv_reg_enum_helper_sym(it, DS_CLONE)
                    }
                    if (mask & DRV_DEBUG) != 0 && !drv_has_user_mth(mid, esym, DS_DEBUG) {
                        let _ = drv_reg_enum_helper_sym(it, DS_DEBUG)
                        if !drv_has_user_mth(mid, esym, DS_TO_STR) {
                            let _ = drv_reg_enum_helper_sym(it, DS_TO_STR)
                        }
                    }
                    if (mask & DRV_DEFAULT) != 0 && !drv_has_user_mth(mid, esym, DS_DEFAULT) {
                        let _ = drv_reg_enum_helper_sym(it, DS_DEFAULT)
                    }
                    if (mask & DRV_JSON) != 0 {
                        if !drv_has_user_mth(mid, esym, DS_TO_JSON) {
                            let _ = drv_reg_enum_helper_sym(it, DS_TO_JSON)
                        }
                        if !drv_has_user_mth(mid, esym, DS_FROM_JSON) {
                            let _ = drv_reg_enum_helper_sym(it, DS_FROM_JSON)
                        }
                    }
                }
            }
        }
        i += 1
    }

    // 4. Generate concrete `impl TypeName { ... }` blocks (and enum helpers)
    var new_items = Vec.with_capacity(drv_items.len() * 2)
    for it in drv_generic {
        g_cur_parse_mod = g_n_mod[it]
        new_items.push(drv_gen_generic_clone(it, g_n_mod[it]))
    }
    i = 0
    while i < drv_items.len() {
        let it: i64 = drv_items[i]
        let k: i64 = g_n_kind[it]
        let mid: i64 = g_n_mod[it]
        let tsym: i64 = g_n_sym0[it]
        let st: i64 = g_n_start[it]
        let en: i64 = g_n_end[it]
        let mask = g_drv_masks.get_or(it, 0)
        g_cur_parse_mod = mid

        var mths = Vec.with_capacity(8)
        if k == NK_STRUCT {
            if (mask & DRV_EQ) != 0 && !drv_has_user_mth(mid, tsym, DS_EQ) {
                mths.push(drv_gen_struct_eq(it, mid))
            }
            if (mask & DRV_ORD) != 0 && !drv_has_user_mth(mid, tsym, DS_CMP) {
                mths.push(drv_gen_struct_ord(it, mid))
            }
            if (mask & DRV_HASH) != 0 && !drv_has_user_mth(mid, tsym, DS_HASH) {
                mths.push(drv_gen_struct_hash(it, mid))
            }
            if (mask & DRV_CLONE) != 0 && !drv_has_user_mth(mid, tsym, DS_CLONE) {
                mths.push(drv_gen_struct_clone(it, mid))
            }
            if (mask & DRV_DEBUG) != 0 && !drv_has_user_mth(mid, tsym, DS_DEBUG) {
                mths.push(drv_gen_struct_debug(it, mid))
                if !drv_has_user_mth(mid, tsym, DS_TO_STR) {
                    mths.push(drv_gen_struct_to_str(it))
                }
            } else if (mask & DRV_DISPLAY) != 0 && !drv_has_user_mth(mid, tsym, DS_TO_STR) {
                let dfn = drv_gen_struct_debug(it, mid)
                g_n_sym0[dfn] = DS_TO_STR
                mths.push(dfn)
            }
            if (mask & DRV_SOA) != 0 {
                drv_gen_struct_soa(it, mid, mut new_items)
            }
            if (mask & DRV_DEFAULT) != 0 && !drv_has_user_mth(mid, tsym, DS_DEFAULT) {
                mths.push(drv_gen_struct_default(it, mid))
            }
            if (mask & DRV_JSON) != 0 {
                if !drv_has_user_mth(mid, tsym, DS_TO_JSON) {
                    mths.push(drv_gen_struct_to_json(it, mid))
                }
                if !drv_has_user_mth(mid, tsym, DS_FROM_JSON) {
                    mths.push(drv_gen_struct_from_json(it, mid))
                }
            }
        } else if k == NK_ENUM {
            if (mask & DRV_EQ) != 0 && !drv_has_user_mth(mid, tsym, DS_EQ) {
                let body = drv_gen_enum_eq_body(it, DS_SELF_ARG, DS_OTHER, mid)
                drv_emit_enum_method(it, mid, DS_EQ, true, DS_OTHER, d_ty_path(tsym, tsym, st, en), d_ty_path(DS_BOOL_TY, DS_BOOL_TY, st, en), body, mut mths, mut new_items)
            }
            if (mask & DRV_CLONE) != 0 && !drv_has_user_mth(mid, tsym, DS_CLONE) {
                let body = drv_gen_enum_clone_body(it, DS_SELF_ARG, mid)
                drv_emit_enum_method(it, mid, DS_CLONE, true, 0, -1, d_ty_path(tsym, tsym, st, en), body, mut mths, mut new_items)
            }
            if (mask & DRV_DEBUG) != 0 && !drv_has_user_mth(mid, tsym, DS_DEBUG) {
                let body = drv_gen_enum_debug_body(it, DS_SELF_ARG, mid)
                drv_emit_enum_method(it, mid, DS_DEBUG, true, 0, -1, d_ty_path(SYM_STR, SYM_STR, st, en), body, mut mths, mut new_items)
                if !drv_has_user_mth(mid, tsym, DS_TO_STR) {
                    let dbg_h = drv_enum_helper_sym(it, DS_DEBUG)
                    var a = Vec.with_capacity(1)
                    a.push(d_arg(d_path(DS_SELF_ARG, st, en), st, en))
                    let ts_body = d_block(Vec.new(), d_call_vec(d_path(dbg_h, st, en), a, st, en), st, en)
                    drv_emit_enum_method(it, mid, DS_TO_STR, true, 0, -1, d_ty_path(SYM_STR, SYM_STR, st, en), ts_body, mut mths, mut new_items)
                }
            }
            if (mask & DRV_DEFAULT) != 0 && !drv_has_user_mth(mid, tsym, DS_DEFAULT) {
                let body = d_block(Vec.new(), drv_enum_default_expr(it, d_ty_path(tsym, tsym, st, en), mid, st, en), st, en)
                drv_emit_enum_method(it, mid, DS_DEFAULT, false, 0, -1, d_ty_path(tsym, tsym, st, en), body, mut mths, mut new_items)
            }
            if (mask & DRV_JSON) != 0 {
                if !drv_has_user_mth(mid, tsym, DS_TO_JSON) {
                    let body = drv_gen_enum_to_json_body(it, DS_SELF_ARG, mid)
                    drv_emit_enum_method(it, mid, DS_TO_JSON, true, 0, -1, d_ty_path(SYM_STR, SYM_STR, st, en), body, mut mths, mut new_items)
                }
                if !drv_has_user_mth(mid, tsym, DS_FROM_JSON) {
                    let body = drv_gen_enum_from_json_body(it, mid)
                    drv_emit_enum_method(it, mid, DS_FROM_JSON, false, DS_RAW, d_ty_path(SYM_STR, SYM_STR, st, en), d_ty_path(tsym, tsym, st, en), body, mut mths, mut new_items)
                }
            }
        }

        if mths.len() > 0 {
            let imp = ast_new_sym(NK_IMPL, st, en, 0, 0, 0, 0, tsym, 0)
            ast_set_children(imp, mths)
            new_items.push(imp)
        }
        i += 1
    }

    if new_items.len() > 0 {
        var all = Vec.with_capacity(n + new_items.len())
        i = 0
        while i < n { all.push(ast_child(mod_node, i)); i += 1 }
        i = 0
        while i < new_items.len() { all.push(new_items[i]); i += 1 }
        ast_set_children(mod_node, all)
    }

    // 5. Rewrite instance/static calls on derived enums to direct helper calls
    if g_drv_has_enum != 0 {
        er_rewrite_module(mod_node)
    }

    g_cur_parse_mod = saved_mod
}
