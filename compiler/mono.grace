// compiler/mono.grace — AST Monomorphization, Trait Bounds, Default Trait Methods,
// and `dyn Trait` Dynamic Dispatch Pass.
//
// Runs directly after parsing and before `check_module` / `mir_lower_module`.
// Fast-path O(1) exit when the program has no user generic declarations,
// no traits, and no `dyn Trait` types (zero overhead on non-generic programs).
//
// All generic functions, structs, enums, `impl[T]` blocks, generic methods,
// default trait methods, and `dyn Trait` fat-pointer/tagged dispatch structs
// are lowered into plain concrete AST nodes so both typechecking (`checker.grace`)
// and all codegen backends (x86-64, ARM64, Wasm32) work automatically.

use std.str
use std.collections.{StrMap, HashMap, HashSet}
use compiler.ast.*

const MONO_MAX_DEPTH: i64 = 48
const MONO_MAX_MANGLE_LEN: i64 = 512

// Worklist item kinds
const MW_FN_BODY: i64           = 1
const MW_IMPL_MTH_BODY: i64     = 2
const MW_STRUCT_IMPLS: i64      = 3
const MW_ENUM_IMPLS: i64        = 4
const MW_NONSTRUCT_MTH_BODY: i64 = 5

// ---------------------------------------------------------------------------
// Global Pass State (reused across runs, cleared on every `mono_module` call)
// ---------------------------------------------------------------------------
static mut g_m_inited: i64 = 0

// Cached singleton AST type nodes (created fresh per `mono_module` call)
static mut g_m_ty_i64: i64    = -1
static mut g_m_ty_f64: i64    = -1
static mut g_m_ty_f32: i64    = -1
static mut g_m_ty_bool: i64   = -1
static mut g_m_ty_str: i64    = -1
static mut g_m_ty_u8: i64     = -1
static mut g_m_ty_char: i64   = -1
static mut g_m_ty_bytes: i64  = -1
static mut g_m_ty_strvec: i64 = -1
static mut g_m_ty_sb: i64     = -1
static mut g_m_ty_vec: i64    = -1
static mut g_m_ty_unit: i64   = -1

// Well-known symbols
static mut MSYM_I64: i64      = 0
static mut MSYM_F64: i64      = 0
static mut MSYM_F32: i64      = 0
static mut MSYM_BOOL: i64     = 0
static mut MSYM_U8: i64       = 0
static mut MSYM_CHAR: i64     = 0
static mut MSYM_TAG_F: i64    = 0
static mut MSYM_DATA_F: i64   = 0
static mut MSYM_BOX_V: i64    = 0
static mut MSYM_SELF_TMP: i64 = 0
static mut MSYM_VAL_ARG: i64  = 0
static mut MSYM_BOX_TMP: i64  = 0

// Template registries
static mut g_m_gen_structs: HashMap   = 0 // decl_key(mid, sym) -> NK_STRUCT
static mut g_m_gen_enums: HashMap     = 0 // decl_key(mid, sym) -> NK_ENUM
static mut g_m_gen_fns: HashMap       = 0 // decl_key(mid, sym) -> NK_FN
static mut g_m_gen_aliases: HashMap   = 0 // decl_key(mid, sym) -> NK_TYPE_ALIAS
static mut g_m_conc_aliases: HashMap  = 0 // decl_key(mid, sym) -> NK_TYPE_ALIAS
static mut g_m_gen_impls: Vec         = 0 // generic NK_IMPL node IDs
static mut g_m_traits: HashMap        = 0 // decl_key(mid, sym) -> NK_TRAIT
static mut g_m_trait_impls: StrMap    = 0 // "<tkey>|<cmangle>" -> NK_IMPL
static mut g_m_trait_impl_done: StrMap = 0
static mut g_m_is_gen_tmpl: HashSet   = 0 // template nodes omitted from final module
static mut g_m_nonstruct_impls: HashSet = 0 // non-struct NK_IMPL nodes lowered to free fns

// Generic methods attached to concrete structs (inherent or from impl[T])
static mut g_m_gm_owner: Vec      = 0 // concrete owner struct SymId
static mut g_m_gm_name: Vec       = 0 // method name SymId
static mut g_m_gm_fn: Vec         = 0 // template NK_FN node ID
static mut g_m_gm_mod: Vec        = 0 // defining module ID
static mut g_m_gm_sub_st: Vec     = 0 // pre-bound subst start (from enclosing impl[T])
static mut g_m_gm_sub_len: Vec    = 0 // pre-bound subst len

// Non-struct impl methods (e.g. `impl Display for i64`, `impl[T] Maybe[T]`)
static mut g_m_ns_mth_sym: StrMap  = 0 // "<cmangle>.<mname>" -> free fn SymId
static mut g_m_ns_mth_node: StrMap = 0 // "<cmangle>.<mname>" -> free fn AST node ID

// Concrete struct method lookup (owner struct node ID + method sym -> NK_FN)
static mut g_m_conc_impl_mth: HashMap = 0 // (owner_sym << 32) | msym -> NK_FN
static mut g_m_conc_impl_vec: HashMap = 0 // owner_sym -> NK_IMPL node ID for extra generated methods

// Monomorphization caches & reverse origin tracking
static mut g_m_mono_structs: StrMap    = 0 // "S:<tmpl>:<args>" -> concrete struct SymId
static mut g_m_mono_enums: StrMap      = 0 // "E:<tmpl>:<args>" -> concrete enum SymId
static mut g_m_mono_fns: StrMap        = 0 // "F:<tmpl>:<args>" -> concrete fn SymId
static mut g_m_mono_mths: StrMap       = 0 // "M:<owner>:<fn>:<args>" -> concrete method SymId
static mut g_m_mono_impl_done: StrMap  = 0 // "I:<impl>:<conc>" -> 1
static mut g_m_origin_tmpl: HashMap    = 0 // concrete SymId -> template node ID
static mut g_m_origin_ast: HashMap     = 0 // concrete SymId -> start in g_m_origin_args
static mut g_m_origin_alen: HashMap    = 0 // concrete SymId -> count in g_m_origin_args
static mut g_m_origin_args: Vec        = 0 // concrete type AST node IDs
static mut g_m_enum_var_map: HashMap   = 0 // (conc_enum_sym << 32) | orig_var_sym -> mangled_var_sym
static mut g_m_enum_by_sym: HashMap    = 0 // conc_enum_sym -> concrete NK_ENUM node ID
static mut g_m_struct_by_sym: HashMap  = 0 // conc_struct_sym -> concrete NK_STRUCT node ID
static mut g_m_fn_by_sym: HashMap      = 0 // conc_fn_sym -> concrete NK_FN node ID
static mut g_m_generated_items: Vec    = 0 // generated concrete top-level AST nodes

// Flat substitution pool for worklist & generic methods
static mut g_m_sub_names: Vec = 0
static mut g_m_sub_tys: Vec   = 0

// Fixed-point worklist
static mut g_m_wk_kind: Vec    = 0
static mut g_m_wk_tmpl: Vec    = 0
static mut g_m_wk_target: Vec  = 0
static mut g_m_wk_owner: Vec   = 0
static mut g_m_wk_mod: Vec     = 0
static mut g_m_wk_sub_st: Vec  = 0
static mut g_m_wk_sub_len: Vec = 0
static mut g_m_wk_depth: Vec   = 0

// `dyn Trait` dispatch tables
static mut g_m_dyn_struct_sym: HashMap   = 0 // trait_key -> __dyn_<Trait> SymId
static mut g_m_dyn_trait_of_sym: HashMap = 0 // __dyn_<Trait> SymId -> NK_TRAIT node ID
static mut g_m_dyn_traits_list: Vec      = 0 // NK_TRAIT node IDs needing dispatch impl
static mut g_m_dyn_tag_map: StrMap       = 0 // "<tkey>|<cmangle>" -> tag (0, 1, ...)
static mut g_m_dyn_tag_cnt: HashMap      = 0 // trait_key -> next tag id
static mut g_m_dyn_conv_fn: StrMap       = 0 // "<tkey>|<cmangle>" -> converter fn SymId
static mut g_m_dyn_ent_trait: Vec        = 0 // parallel entry list for Pass 5 dispatch generation
static mut g_m_dyn_ent_tag: Vec          = 0
static mut g_m_dyn_ent_ty: Vec           = 0
static mut g_m_dyn_ent_mangle: StrVec    = 0
static mut g_m_dyn_box_f64_sym: i64      = 0
static mut g_m_dyn_box_f32_sym: i64      = 0

// Scoped local variable type environment & traversal cursor
static mut g_m_loc_sym: Vec      = 0
static mut g_m_loc_ty: Vec       = 0
static mut g_m_cur_mod: i64      = 0
static mut g_m_cur_ret_ty: i64   = -1
static mut g_m_cur_depth: i64    = 0
static mut g_m_tmp_id: i64       = 0
static mut g_m_bound_depth: i64  = 0
static mut g_m_has_self_sym: i64 = 0

// Per-match-arm temporary binding wrap buffers (cleared before each pattern rewrite)
static mut g_m_wrap_bsym: Vec = 0
static mut g_m_wrap_tsym: Vec = 0
static mut g_m_wrap_ty: Vec   = 0

fn mono_init() {
    if g_m_inited == 1 {
        g_m_gen_structs.clear()
        g_m_gen_enums.clear()
        g_m_gen_fns.clear()
        g_m_gen_aliases.clear()
        g_m_conc_aliases.clear()
        g_m_gen_impls.clear()
        g_m_traits.clear()
        g_m_trait_impls.clear()
        g_m_trait_impl_done.clear()
        g_m_is_gen_tmpl.clear()
        g_m_nonstruct_impls.clear()
        g_m_gm_owner.clear()
        g_m_gm_name.clear()
        g_m_gm_fn.clear()
        g_m_gm_mod.clear()
        g_m_gm_sub_st.clear()
        g_m_gm_sub_len.clear()
        g_m_ns_mth_sym.clear()
        g_m_ns_mth_node.clear()
        g_m_conc_impl_mth.clear()
        g_m_conc_impl_vec.clear()
        g_m_mono_structs.clear()
        g_m_mono_enums.clear()
        g_m_mono_fns.clear()
        g_m_mono_mths.clear()
        g_m_mono_impl_done.clear()
        g_m_origin_tmpl.clear()
        g_m_origin_ast.clear()
        g_m_origin_alen.clear()
        g_m_origin_args.clear()
        g_m_enum_var_map.clear()
        g_m_enum_by_sym.clear()
        g_m_struct_by_sym.clear()
        g_m_fn_by_sym.clear()
        g_m_generated_items.clear()
        g_m_sub_names.clear()
        g_m_sub_tys.clear()
        g_m_wk_kind.clear()
        g_m_wk_tmpl.clear()
        g_m_wk_target.clear()
        g_m_wk_owner.clear()
        g_m_wk_mod.clear()
        g_m_wk_sub_st.clear()
        g_m_wk_sub_len.clear()
        g_m_wk_depth.clear()
        g_m_dyn_struct_sym.clear()
        g_m_dyn_trait_of_sym.clear()
        g_m_dyn_traits_list.clear()
        g_m_dyn_tag_map.clear()
        g_m_dyn_tag_cnt.clear()
        g_m_dyn_conv_fn.clear()
        g_m_dyn_ent_trait.clear()
        g_m_dyn_ent_tag.clear()
        g_m_dyn_ent_ty.clear()
        g_m_dyn_ent_mangle.clear()
        g_m_loc_sym.clear()
        g_m_loc_ty.clear()
        g_m_wrap_bsym.clear()
        g_m_wrap_tsym.clear()
        g_m_wrap_ty.clear()
    } else {
        g_m_gen_structs     = HashMap.with_capacity(32)
        g_m_gen_enums       = HashMap.with_capacity(16)
        g_m_gen_fns         = HashMap.with_capacity(32)
        g_m_gen_aliases     = HashMap.with_capacity(8)
        g_m_conc_aliases    = HashMap.with_capacity(8)
        g_m_gen_impls       = Vec.with_capacity(16)
        g_m_traits          = HashMap.with_capacity(16)
        g_m_trait_impls     = StrMap.with_capacity(32)
        g_m_trait_impl_done = StrMap.with_capacity(32)
        g_m_is_gen_tmpl     = HashSet.with_capacity(64)
        g_m_nonstruct_impls = HashSet.with_capacity(16)
        g_m_gm_owner        = Vec.with_capacity(16)
        g_m_gm_name         = Vec.with_capacity(16)
        g_m_gm_fn           = Vec.with_capacity(16)
        g_m_gm_mod          = Vec.with_capacity(16)
        g_m_gm_sub_st       = Vec.with_capacity(16)
        g_m_gm_sub_len      = Vec.with_capacity(16)
        g_m_ns_mth_sym      = StrMap.with_capacity(32)
        g_m_ns_mth_node     = StrMap.with_capacity(32)
        g_m_conc_impl_mth   = HashMap.with_capacity(64)
        g_m_conc_impl_vec   = HashMap.with_capacity(32)
        g_m_mono_structs    = StrMap.with_capacity(64)
        g_m_mono_enums      = StrMap.with_capacity(32)
        g_m_mono_fns        = StrMap.with_capacity(64)
        g_m_mono_mths       = StrMap.with_capacity(32)
        g_m_mono_impl_done  = StrMap.with_capacity(32)
        g_m_origin_tmpl     = HashMap.with_capacity(64)
        g_m_origin_ast      = HashMap.with_capacity(64)
        g_m_origin_alen     = HashMap.with_capacity(64)
        g_m_origin_args     = Vec.with_capacity(128)
        g_m_enum_var_map    = HashMap.with_capacity(64)
        g_m_enum_by_sym     = HashMap.with_capacity(32)
        g_m_struct_by_sym   = HashMap.with_capacity(64)
        g_m_fn_by_sym       = HashMap.with_capacity(64)
        g_m_generated_items = Vec.with_capacity(128)
        g_m_sub_names       = Vec.with_capacity(128)
        g_m_sub_tys         = Vec.with_capacity(128)
        g_m_wk_kind         = Vec.with_capacity(64)
        g_m_wk_tmpl         = Vec.with_capacity(64)
        g_m_wk_target       = Vec.with_capacity(64)
        g_m_wk_owner        = Vec.with_capacity(64)
        g_m_wk_mod          = Vec.with_capacity(64)
        g_m_wk_sub_st       = Vec.with_capacity(64)
        g_m_wk_sub_len      = Vec.with_capacity(64)
        g_m_wk_depth        = Vec.with_capacity(64)
        g_m_dyn_struct_sym  = HashMap.with_capacity(16)
        g_m_dyn_trait_of_sym = HashMap.with_capacity(16)
        g_m_dyn_traits_list = Vec.with_capacity(16)
        g_m_dyn_tag_map     = StrMap.with_capacity(32)
        g_m_dyn_tag_cnt     = HashMap.with_capacity(16)
        g_m_dyn_conv_fn     = StrMap.with_capacity(32)
        g_m_dyn_ent_trait   = Vec.with_capacity(32)
        g_m_dyn_ent_tag     = Vec.with_capacity(32)
        g_m_dyn_ent_ty      = Vec.with_capacity(32)
        g_m_dyn_ent_mangle  = StrVec.with_capacity(32)
        g_m_loc_sym         = Vec.with_capacity(64)
        g_m_loc_ty          = Vec.with_capacity(64)
        g_m_wrap_bsym       = Vec.with_capacity(8)
        g_m_wrap_tsym       = Vec.with_capacity(8)
        g_m_wrap_ty         = Vec.with_capacity(8)
        g_m_inited = 1
    }

    MSYM_I64      = sym_intern_str("i64")
    MSYM_F64      = sym_intern_str("f64")
    MSYM_F32      = sym_intern_str("f32")
    MSYM_BOOL     = sym_intern_str("bool")
    MSYM_U8       = sym_intern_str("u8")
    MSYM_CHAR     = sym_intern_str("char")
    MSYM_TAG_F    = sym_intern_str("__tag")
    MSYM_DATA_F   = sym_intern_str("__data")
    MSYM_BOX_V    = sym_intern_str("__val")
    MSYM_SELF_TMP = sym_intern_str("__dself")
    MSYM_VAL_ARG  = sym_intern_str("__dval")
    MSYM_BOX_TMP  = sym_intern_str("__dbox")

    g_m_dyn_box_f64_sym = 0
    g_m_dyn_box_f32_sym = 0
    g_m_cur_mod = 0
    g_m_cur_ret_ty = -1
    g_m_cur_depth = 0
    g_m_tmp_id = 0
    g_m_bound_depth = 0

    let saved_mod = g_cur_parse_mod
    g_cur_parse_mod = 0
    g_m_ty_i64    = ast_new_sym(NK_TY_PATH, 0, 0, 0, 0, 0, 0, MSYM_I64, MSYM_I64)
    g_m_ty_f64    = ast_new_sym(NK_TY_PATH, 0, 0, 0, 0, 0, 0, MSYM_F64, MSYM_F64)
    g_m_ty_f32    = ast_new_sym(NK_TY_PATH, 0, 0, 0, 0, 0, 0, MSYM_F32, MSYM_F32)
    g_m_ty_bool   = ast_new_sym(NK_TY_PATH, 0, 0, 0, 0, 0, 0, MSYM_BOOL, MSYM_BOOL)
    g_m_ty_str    = ast_new_sym(NK_TY_PATH, 0, 0, 0, 0, 0, 0, SYM_STR, SYM_STR)
    g_m_ty_u8     = ast_new_sym(NK_TY_PATH, 0, 0, 0, 0, 0, 0, MSYM_U8, MSYM_U8)
    g_m_ty_char   = ast_new_sym(NK_TY_PATH, 0, 0, 0, 0, 0, 0, MSYM_CHAR, MSYM_CHAR)
    g_m_ty_bytes  = ast_new_sym(NK_TY_PATH, 0, 0, 0, 0, 0, 0, SYM_BYTES, SYM_BYTES)
    g_m_ty_strvec = ast_new_sym(NK_TY_PATH, 0, 0, 0, 0, 0, 0, SYM_STRVEC, SYM_STRVEC)
    g_m_ty_sb     = ast_new_sym(NK_TY_PATH, 0, 0, 0, 0, 0, 0, SYM_SB, SYM_SB)
    g_m_ty_vec    = ast_new_sym(NK_TY_PATH, 0, 0, 0, 0, 0, 0, SYM_VEC, SYM_VEC)
    g_m_ty_unit   = ast_new_sym(NK_TY_UNIT, 0, 0, 0, 0, 0, 0, 0, 0)
    g_cur_parse_mod = saved_mod
}

// ---------------------------------------------------------------------------
// Core Helpers
// ---------------------------------------------------------------------------
@inline
fn mono_key(a: i64, b: i64) -> i64 {
    (a << 32) | (b & 0xFFFFFFFF)
}

fn mono_fresh_sym(prefix: str) -> i64 {
    let id = g_m_tmp_id
    g_m_tmp_id += 1
    sym_intern_str(str.concat(prefix, str.from_i64(id)))
}

fn mono_loc_push(sym: i64, ty: i64) {
    if sym <= 0 || sym == SYM_UNDERSCORE { return }
    g_m_loc_sym.push(sym)
    g_m_loc_ty.push(ty)
}

fn mono_loc_find(sym: i64) -> i64 {
    var i: i64 = g_m_loc_sym.len() - 1
    while i >= 0 {
        if g_m_loc_sym[i] == sym { return g_m_loc_ty[i] }
        i -= 1
    }
    -1
}

fn mono_loc_truncate(mark: i64) {
    g_m_loc_sym.set_len(mark)
    g_m_loc_ty.set_len(mark)
}

fn mono_make_ty_path(sym: i64, st: i64, en: i64) -> i64 {
    ast_new_sym(NK_TY_PATH, st, en, 0, 0, 0, 0, sym, sym)
}

fn mono_register_generated_sym(def_mod: i64, sym: i64, nid: i64) {
    mod_register_def_sym(def_mod, sym, nid, 1)
    var m: i64 = 0
    while m < g_mod_count {
        if m != def_mod {
            mod_add_sym_import_sym(m, sym, def_mod, sym)
        }
        m += 1
    }
}

fn mono_register_generated_var(vsym: i64, enum_node: i64) {
    var m: i64 = 0
    while m < g_mod_count {
        mod_register_var_sym(m, vsym, enum_node)
        m += 1
    }
}

fn mono_resolve_decl_in(cur_mod: i64, full_sym: i64, last_sym: i64) -> i64 {
    if last_sym <= 0 { return -1 }
    if full_sym != last_sym && full_sym > 0 {
        let dot = sym_find_dot(full_sym)
        if dot > 0 {
            let tmod = mod_resolve_alias_sym(cur_mod, sym_prefix_sym(full_sym, dot))
            if tmod >= 0 {
                return mod_resolve_member_sym(tmod, last_sym)
            }
        }
    }
    mod_resolve_local_sym(cur_mod, last_sym)
}

fn mono_resolve_trait_in(cur_mod: i64, bsym: i64) -> i64 {
    if bsym <= 0 { return -1 }
    let dot = sym_find_dot(bsym)
    if dot > 0 {
        let s = sym_str(bsym)
        let tmod = mod_resolve_alias_sym(cur_mod, sym_prefix_sym(bsym, dot))
        let last = sym_intern_str(str.slice(s, dot + 1, str.len(s)))
        if tmod >= 0 {
            let nid = mod_resolve_member_sym(tmod, last)
            if nid >= 0 && g_n_kind[nid] == NK_TRAIT { return nid }
        }
        return -1
    }
    let nid = mod_resolve_local_sym(cur_mod, bsym)
    if nid >= 0 && g_n_kind[nid] == NK_TRAIT { return nid }
    -1
}

fn mono_trait_key_str(trait_node: i64) -> str {
    let mid: i64 = g_n_mod[trait_node]
    let nm = sym_str(g_n_sym0[trait_node])
    if mid <= 0 || g_mod_pfx_empty[mid] != 0 { return nm }
    mod_mangle(mid, nm)
}

fn mono_is_struct_ty(ty: i64, cur_mod: i64) -> i64 {
    if ty < 0 { return -1 }
    var t = ty
    if g_n_kind[t] == NK_TY_REF { t = g_n_i1[t] }
    if t < 0 || g_n_kind[t] != NK_TY_PATH || ast_clen(t) > 0 { return -1 }
    let last_sym: i64 = g_n_sym1[t]
    if (sym_flags(last_sym) & (SYMF_PRIM_ANY | SYMF_SIMD | SYMF_BUILTIN_NS)) != 0 { return -1 }
    let by_s = g_m_struct_by_sym.get_or(last_sym, -1)
    if by_s >= 0 { return by_s }
    let nid = mono_resolve_decl_in(cur_mod, g_n_sym0[t], last_sym)
    if nid >= 0 && g_n_kind[nid] == NK_STRUCT && !g_m_is_gen_tmpl.contains(nid) {
        if ast_clen(nid) == 0 && (sym_flags(g_n_sym0[nid]) & (SYMF_BUILTIN_NS | SYMF_MOD_OWNED_RT)) != 0 {
            return -1
        }
        return nid
    }
    -1
}

fn mono_is_enum_ty(ty: i64, cur_mod: i64) -> i64 {
    if ty < 0 { return -1 }
    var t = ty
    if g_n_kind[t] == NK_TY_REF { t = g_n_i1[t] }
    if t < 0 || g_n_kind[t] != NK_TY_PATH || ast_clen(t) > 0 { return -1 }
    let last_sym: i64 = g_n_sym1[t]
    let by_e = g_m_enum_by_sym.get_or(last_sym, -1)
    if by_e >= 0 { return by_e }
    let nid = mono_resolve_decl_in(cur_mod, g_n_sym0[t], last_sym)
    if nid >= 0 && g_n_kind[nid] == NK_ENUM && !g_m_is_gen_tmpl.contains(nid) {
        return nid
    }
    -1
}

fn mono_is_float_ty(ty: i64) -> i64 {
    if ty < 0 || g_n_kind[ty] != NK_TY_PATH { return 0 }
    let s: i64 = g_n_sym1[ty]
    if s == MSYM_F64 { return 64 }
    if s == MSYM_F32 { return 32 }
    0
}

// Canonical mangled identifier string for any concrete type node.
fn mono_mangle_ty(ty: i64, cur_mod: i64) -> str {
    if ty < 0 { return "any" }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_UNIT { return "unit" }
    if k == NK_TY_NEVER { return "never" }
    if k == NK_TY_REF {
        let pfx = if g_n_i0[ty] != 0 { "rmut_" } else { "ref_" }
        return str.concat(pfx, mono_mangle_ty(g_n_i1[ty], cur_mod))
    }
    if k == NK_TY_REFINED { return mono_mangle_ty(g_n_i0[ty], cur_mod) }
    if k == NK_TY_OPT { return str.concat("opt_", mono_mangle_ty(g_n_i0[ty], cur_mod)) }
    if k == NK_TY_SLICE { return str.concat("sl_", mono_mangle_ty(g_n_i0[ty], cur_mod)) }
    if k == NK_TY_ARRAY { return str.concat("arr_", mono_mangle_ty(g_n_i0[ty], cur_mod)) }
    if k == NK_TY_TUPLE {
        let n = ast_clen(ty)
        var sb = StringBuilder.with_capacity(32)
        sb.push_str("tup")
        sb.push_i64(n)
        var i: i64 = 0
        while i < n {
            sb.push_str("_")
            sb.push_str(mono_mangle_ty(ast_child(ty, i), cur_mod))
            i += 1
        }
        sb.push_str("_et")
        return sb.finish()
    }
    if k == NK_TY_FN {
        let n = ast_clen(ty)
        var sb = StringBuilder.with_capacity(32)
        sb.push_str("fn")
        sb.push_i64(n)
        var i: i64 = 0
        while i < n {
            sb.push_str("_")
            sb.push_str(mono_mangle_ty(ast_child(ty, i), cur_mod))
            i += 1
        }
        sb.push_str("_r_")
        sb.push_str(mono_mangle_ty(g_n_i0[ty], cur_mod))
        sb.push_str("_ef")
        return sb.finish()
    }
    if k == NK_TY_PATH {
        let last_sym: i64 = g_n_sym1[ty]
        let full_sym: i64 = g_n_sym0[ty]
        var base = sym_str(last_sym)
        if ast_is_dyn_ty(ty) {
            let tn = mono_resolve_trait_in(cur_mod, full_sym)
            if tn >= 0 {
                return str.concat("__dyn_", mono_trait_key_str(tn))
            }
            return str.concat("__dyn_", base)
        }
        let nid = mono_resolve_decl_in(cur_mod, full_sym, last_sym)
        if nid >= 0 && g_n_mod[nid] > 0 && g_mod_pfx_empty[g_n_mod[nid]] == 0 {
            let b = sym_str(g_n_sym0[nid])
            if !str.starts_with(b, "__mono_") && !str.starts_with(b, "__dyn_") {
                base = mod_mangle(g_n_mod[nid], b)
            } else {
                base = b
            }
        }
        let n = ast_clen(ty)
        if n == 0 { return base }
        var sb = StringBuilder.with_capacity(str.len(base) + 24)
        sb.push_str(base)
        sb.push_str("_A")
        var i: i64 = 0
        while i < n {
            sb.push_str("_")
            sb.push_str(mono_mangle_ty(ast_child(ty, i), cur_mod))
            i += 1
        }
        sb.push_str("_Z")
        return sb.finish()
    }
    "any"
}

fn mono_mangle_args(args: Vec, cur_mod: i64) -> str {
    let n = args.len()
    var sb = StringBuilder.with_capacity(n * 12 + 8)
    var i: i64 = 0
    while i < n {
        if i > 0 { sb.push_str("__") }
        sb.push_str(mono_mangle_ty(args[i], cur_mod))
        i += 1
    }
    sb.finish()
}

fn mono_human_ty(ty: i64) -> str {
    if ty < 0 { return "?" }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_PATH {
        let s = sym_str(g_n_sym1[ty])
        if ast_is_dyn_ty(ty) { return str.concat("dyn ", s) }
        return s
    }
    if k == NK_TY_UNIT { return "()" }
    if k == NK_TY_REF { return str.concat("&", mono_human_ty(g_n_i1[ty])) }
    if k == NK_TY_TUPLE { return "(...)" }
    if k == NK_TY_FN { return "fn(...)" }
    "?"
}

// Check if type node contains any type variable from `sub_names` (or unbound `Self` / generic param).
fn mono_ty_has_param(ty: i64, pnames: Vec) -> bool {
    if ty < 0 { return false }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_PATH {
        if ast_clen(ty) == 0 && g_n_sym0[ty] == g_n_sym1[ty] {
            let s: i64 = g_n_sym0[ty]
            var i: i64 = 0
            while i < pnames.len() {
                if pnames[i] == s { return true }
                i += 1
            }
            return false
        }
        var i: i64 = 0
        while i < ast_clen(ty) {
            if mono_ty_has_param(ast_child(ty, i), pnames) { return true }
            i += 1
        }
        return false
    }
    if k == NK_TY_REF { return mono_ty_has_param(g_n_i1[ty], pnames) }
    if k == NK_TY_OPT || k == NK_TY_SLICE || k == NK_TY_ARRAY || k == NK_TY_REFINED {
        return mono_ty_has_param(g_n_i0[ty], pnames)
    }
    if k == NK_TY_TUPLE {
        var i: i64 = 0
        while i < ast_clen(ty) {
            if mono_ty_has_param(ast_child(ty, i), pnames) { return true }
            i += 1
        }
        return false
    }
    if k == NK_TY_FN {
        var i: i64 = 0
        while i < ast_clen(ty) {
            if mono_ty_has_param(ast_child(ty, i), pnames) { return true }
            i += 1
        }
        return mono_ty_has_param(g_n_i0[ty], pnames)
    }
    false
}

fn mono_ty_has_self_upper(ty: i64) -> bool {
    if ty < 0 { return false }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_PATH {
        if g_n_sym1[ty] == SYM_SELF_UPPER { return true }
        var i: i64 = 0
        while i < ast_clen(ty) {
            if mono_ty_has_self_upper(ast_child(ty, i)) { return true }
            i += 1
        }
        return false
    }
    if k == NK_TY_REF { return mono_ty_has_self_upper(g_n_i1[ty]) }
    if k == NK_TY_OPT || k == NK_TY_SLICE || k == NK_TY_ARRAY || k == NK_TY_REFINED {
        return mono_ty_has_self_upper(g_n_i0[ty])
    }
    if k == NK_TY_TUPLE || k == NK_TY_FN {
        var i: i64 = 0
        while i < ast_clen(ty) {
            if mono_ty_has_self_upper(ast_child(ty, i)) { return true }
            i += 1
        }
        if k == NK_TY_FN { return mono_ty_has_self_upper(g_n_i0[ty]) }
    }
    false
}

fn mono_sub_lookup(sym: i64, snames: Vec, stys: Vec) -> i64 {
    var i: i64 = snames.len() - 1
    while i >= 0 {
        if snames[i] == sym { return stys[i] }
        i -= 1
    }
    -1
}

fn mono_save_subst(snames: Vec, stys: Vec) -> i64 {
    let st = g_m_sub_names.len()
    var i: i64 = 0
    while i < snames.len() {
        g_m_sub_names.push(snames[i])
        g_m_sub_tys.push(stys[i])
        i += 1
    }
    st
}

fn mono_clone_ty_exact(ty: i64) -> i64 {
    let res = mono_clone_ty_exact_inner(ty)
    ast_copy_ty_prov(ty, res)
    res
}

fn mono_clone_ty_exact_inner(ty: i64) -> i64 {
    if ty < 0 { return -1 }
    let k: i64 = g_n_kind[ty]
    let st: i64 = g_n_start[ty]
    let en: i64 = g_n_end[ty]
    if k == NK_TY_PATH {
        let id = ast_new_sym(NK_TY_PATH, st, en, 0, 0, 0, 0, g_n_sym0[ty], g_n_sym1[ty])
        let n = ast_clen(ty)
        if n > 0 {
            var kids = Vec.with_capacity(n)
            var i: i64 = 0
            while i < n { kids.push(mono_clone_ty_exact(ast_child(ty, i))); i += 1 }
            ast_set_children(id, kids)
        }
        if ast_is_dyn_ty(ty) { ast_mark_dyn_ty(id) }
        ast_copy_ty_prov(ty, id)
        return id
    }
    if k == NK_TY_REF {
        return ast_new_sym(NK_TY_REF, st, en, g_n_i0[ty], mono_clone_ty_exact(g_n_i1[ty]), 0, 0, g_n_sym0[ty], 0)
    }
    if k == NK_TY_OPT || k == NK_TY_SLICE {
        return ast_new_sym(k, st, en, mono_clone_ty_exact(g_n_i0[ty]), 0, 0, 0, 0, 0)
    }
    if k == NK_TY_ARRAY {
        return ast_new_sym(NK_TY_ARRAY, st, en, mono_clone_ty_exact(g_n_i0[ty]), g_n_i1[ty], 0, 0, 0, 0)
    }
    if k == NK_TY_TUPLE {
        let id = ast_new_sym(NK_TY_TUPLE, st, en, 0, 0, 0, 0, 0, 0)
        let n = ast_clen(ty)
        var kids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n { kids.push(mono_clone_ty_exact(ast_child(ty, i))); i += 1 }
        ast_set_children(id, kids)
        return id
    }
    if k == NK_TY_FN {
        let id = ast_new_sym(NK_TY_FN, st, en, mono_clone_ty_exact(g_n_i0[ty]), 0, 0, 0, 0, 0)
        let n = ast_clen(ty)
        var kids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n { kids.push(mono_clone_ty_exact(ast_child(ty, i))); i += 1 }
        ast_set_children(id, kids)
        return id
    }
    if k == NK_TY_REFINED {
        return ast_new_sym(NK_TY_REFINED, st, en, mono_clone_ty_exact(g_n_i0[ty]), g_n_i1[ty], 0, 0, g_n_sym0[ty], 0)
    }
    ast_new_sym(k, st, en, g_n_i0[ty], g_n_i1[ty], g_n_i2[ty], g_n_i3[ty], g_n_sym0[ty], g_n_sym1[ty])
}

// ---------------------------------------------------------------------------
// Type Unification (for call-site inference, struct lit inference, impl matching)
// ---------------------------------------------------------------------------
fn mono_unify_ty(pat_ty: i64, conc_ty: i64, pat_mod: i64, conc_mod: i64, pnames: Vec, mut bound: Vec) -> bool {
    if pat_ty < 0 || conc_ty < 0 { return true }
    var pt = pat_ty
    var ct = conc_ty
    if g_n_kind[pt] == NK_TY_REFINED { pt = g_n_i0[pt] }
    if g_n_kind[ct] == NK_TY_REFINED { ct = g_n_i0[ct] }
    if g_n_kind[pt] == NK_TY_REF {
        pt = g_n_i1[pt]
        if g_n_kind[ct] == NK_TY_REF { ct = g_n_i1[ct] }
    } else if g_n_kind[ct] == NK_TY_REF {
        ct = g_n_i1[ct]
    }
    if pt < 0 || ct < 0 { return true }
    let pk: i64 = g_n_kind[pt]
    let ck: i64 = g_n_kind[ct]

    if pk == NK_TY_PATH {
        let pn = ast_clen(pt)
        let ps0: i64 = g_n_sym0[pt]
        let ps1: i64 = g_n_sym1[pt]
        if pn == 0 && ps0 == ps1 {
            var pi: i64 = 0
            while pi < pnames.len() {
                if pnames[pi] == ps0 {
                    if bound[pi] < 0 {
                        bound[pi] = ct
                        return true
                    }
                    return str.eq(mono_mangle_ty(bound[pi], conc_mod), mono_mangle_ty(ct, conc_mod))
                }
                pi += 1
            }
        }
        if ck != NK_TY_PATH { return false }
        let cn = ast_clen(ct)
        let cs1: i64 = g_n_sym1[ct]
        // Same generic container (e.g. Vec[T] vs Vec[i64])
        if pn > 0 && cn == pn && ps1 == cs1 {
            var i: i64 = 0
            while i < pn {
                if !mono_unify_ty(ast_child(pt, i), ast_child(ct, i), pat_mod, conc_mod, pnames, mut bound) {
                    return false
                }
                i += 1
            }
            return true
        }
        // Generic pattern Box[T] vs already-monomorphized concrete __mono_Box__i64
        if pn > 0 && cn == 0 {
            let orig_tmpl = g_m_origin_tmpl.get_or(cs1, -1)
            if orig_tmpl >= 0 {
                let pdecl = mono_resolve_decl_in(pat_mod, ps0, ps1)
                if pdecl == orig_tmpl {
                    let ost = g_m_origin_ast.get_or(cs1, 0)
                    let olen = g_m_origin_alen.get_or(cs1, 0)
                    if olen == pn {
                        var i: i64 = 0
                        while i < pn {
                            if !mono_unify_ty(ast_child(pt, i), g_m_origin_args[ost + i], pat_mod, conc_mod, pnames, mut bound) {
                                return false
                            }
                            i += 1
                        }
                        return true
                    }
                }
            }
            return false
        }
        if pn == 0 && cn == 0 {
            return str.eq(mono_mangle_ty(pt, pat_mod), mono_mangle_ty(ct, conc_mod))
        }
        return false
    }
    if pk == NK_TY_TUPLE && ck == NK_TY_TUPLE {
        let pn = ast_clen(pt)
        if ast_clen(ct) != pn { return false }
        var i: i64 = 0
        while i < pn {
            if !mono_unify_ty(ast_child(pt, i), ast_child(ct, i), pat_mod, conc_mod, pnames, mut bound) {
                return false
            }
            i += 1
        }
        return true
    }
    if pk == NK_TY_FN && ck == NK_TY_FN {
        let pn = ast_clen(pt)
        if ast_clen(ct) != pn { return false }
        var i: i64 = 0
        while i < pn {
            if !mono_unify_ty(ast_child(pt, i), ast_child(ct, i), pat_mod, conc_mod, pnames, mut bound) {
                return false
            }
            i += 1
        }
        return mono_unify_ty(g_n_i0[pt], g_n_i0[ct], pat_mod, conc_mod, pnames, mut bound)
    }
    if (pk == NK_TY_SLICE && ck == NK_TY_SLICE) || (pk == NK_TY_ARRAY && ck == NK_TY_ARRAY) || (pk == NK_TY_OPT && ck == NK_TY_OPT) {
        return mono_unify_ty(g_n_i0[pt], g_n_i0[ct], pat_mod, conc_mod, pnames, mut bound)
    }
    pk == ck
}

// ---------------------------------------------------------------------------
// `dyn Trait` Struct & Converter Generation
// ---------------------------------------------------------------------------
fn mono_ensure_dyn_struct(trait_node: i64) -> i64 {
    let tmid: i64 = g_n_mod[trait_node]
    let tsym: i64 = g_n_sym0[trait_node]
    let tkey = mono_key(tmid, tsym)
    let ex = g_m_dyn_struct_sym.get_or(tkey, 0)
    if ex > 0 { return ex }

    let dname = str.concat("__dyn_", mono_trait_key_str(trait_node))
    let dsym = sym_intern_str(dname)
    let saved_mod = g_cur_parse_mod
    g_cur_parse_mod = tmid
    let st: i64 = g_n_start[trait_node]
    let en: i64 = g_n_end[trait_node]
    let snode = ast_new_sym(NK_STRUCT, st, en, STRUCT_PUB, 0, 0, 0, dsym, 0)
    let f_tag = ast_new_sym(NK_FIELD, st, en, mono_make_ty_path(MSYM_I64, st, en), 1, 0, 0, MSYM_TAG_F, 0)
    let f_data = ast_new_sym(NK_FIELD, st, en, mono_make_ty_path(MSYM_I64, st, en), 1, 0, 0, MSYM_DATA_F, 0)
    var fkids = Vec.with_capacity(2)
    fkids.push(f_tag)
    fkids.push(f_data)
    ast_set_children(snode, fkids)
    g_cur_parse_mod = saved_mod

    g_m_dyn_struct_sym.insert(tkey, dsym)
    g_m_dyn_trait_of_sym.insert(dsym, trait_node)
    g_m_dyn_traits_list.push(trait_node)
    g_m_struct_by_sym.insert(dsym, snode)
    g_m_generated_items.push(snode)
    mono_register_generated_sym(tmid, dsym, snode)
    dsym
}

fn mono_ensure_dyn_float_box(is_f32: bool) -> i64 {
    if is_f32 {
        if g_m_dyn_box_f32_sym > 0 { return g_m_dyn_box_f32_sym }
        let bsym = sym_intern_str("__dyn_box_f32")
        let saved = g_cur_parse_mod
        g_cur_parse_mod = 0
        let sn = ast_new_sym(NK_STRUCT, 0, 0, STRUCT_PUB, 0, 0, 0, bsym, 0)
        var kids = Vec.with_capacity(1)
        kids.push(ast_new_sym(NK_FIELD, 0, 0, mono_make_ty_path(MSYM_F32, 0, 0), 1, 0, 0, MSYM_BOX_V, 0))
        ast_set_children(sn, kids)
        g_cur_parse_mod = saved
        g_m_dyn_box_f32_sym = bsym
        g_m_struct_by_sym.insert(bsym, sn)
        g_m_generated_items.push(sn)
        mono_register_generated_sym(0, bsym, sn)
        return bsym
    }
    if g_m_dyn_box_f64_sym > 0 { return g_m_dyn_box_f64_sym }
    let bsym = sym_intern_str("__dyn_box_f64")
    let saved = g_cur_parse_mod
    g_cur_parse_mod = 0
    let sn = ast_new_sym(NK_STRUCT, 0, 0, STRUCT_PUB, 0, 0, 0, bsym, 0)
    var kids = Vec.with_capacity(1)
    kids.push(ast_new_sym(NK_FIELD, 0, 0, mono_make_ty_path(MSYM_F64, 0, 0), 1, 0, 0, MSYM_BOX_V, 0))
    ast_set_children(sn, kids)
    g_cur_parse_mod = saved
    g_m_dyn_box_f64_sym = bsym
    g_m_struct_by_sym.insert(bsym, sn)
    g_m_generated_items.push(sn)
    mono_register_generated_sym(0, bsym, sn)
    bsym
}

// Ensures converter `__dyn_<Trait>_from_<Concrete>(__dval: Concrete) -> __dyn_<Trait>` exists.
fn mono_ensure_dyn_converter(trait_node: i64, conc_ty: i64, cur_mod: i64, st: i64, en: i64) -> i64 {
    let dsym = mono_ensure_dyn_struct(trait_node)
    let tmid: i64 = g_n_mod[trait_node]
    let tsym: i64 = g_n_sym0[trait_node]
    let tkey = mono_key(tmid, tsym)
    let tk_str = mono_trait_key_str(trait_node)
    let cmangle = mono_mangle_ty(conc_ty, cur_mod)
    let ck = str.concat(tk_str, str.concat("|", cmangle))
    let ex = g_m_dyn_conv_fn.get_or(ck, 0)
    if ex > 0 { return ex }

    // Verify trait implementation!
    if !mono_type_implements_trait(conc_ty, trait_node, cur_mod) {
        diag_error(
            "trait_bound",
            str.concat("type `", str.concat(mono_human_ty(conc_ty), str.concat("` does not implement trait `", str.concat(sym_str(tsym), "`")))),
            st, en,
            str.concat("add `impl ", str.concat(sym_str(tsym), str.concat(" for ", str.concat(mono_human_ty(conc_ty), " { ... }`"))))
        )
        return 0
    }

    let tag = g_m_dyn_tag_cnt.get_or(tkey, 0)
    g_m_dyn_tag_cnt.insert(tkey, tag + 1)
    g_m_dyn_tag_map.insert(ck, tag)

    let fn_sym = sym_intern_str(str.concat("__dyn_", str.concat(tk_str, str.concat("_from_", cmangle))))
    g_m_dyn_conv_fn.insert(ck, fn_sym)
    g_m_dyn_ent_trait.push(trait_node)
    g_m_dyn_ent_tag.push(tag)
    g_m_dyn_ent_ty.push(mono_clone_ty_exact(conc_ty))
    g_m_dyn_ent_mangle.push(cmangle)

    // Emit: fn __dyn_<T>_from_<C>(__dval: C) -> __dyn_<T> { __dyn_<T> { __tag: tag, __data: ... } }
    let saved = g_cur_parse_mod
    g_cur_parse_mod = cur_mod
    let p_ty = mono_clone_ty_exact(conc_ty)
    let r_ty = mono_make_ty_path(dsym, st, en)
    let param = ast_new_sym(NK_PARAM, st, en, PM_READ, p_ty, 0, 0, MSYM_VAL_ARG, 0)

    let flt = mono_is_float_ty(conc_ty)
    var data_expr: i64 = -1
    if flt != 0 {
        let bsym = mono_ensure_dyn_float_box(flt == 32)
        let pv = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, MSYM_VAL_ARG, MSYM_VAL_ARG)
        let bf = ast_new_sym(NK_ARG, st, en, pv, 0, 0, 0, MSYM_BOX_V, 0)
        let blit = ast_new_sym(NK_STRUCT_LIT, st, en, 0, 0, 0, 0, bsym, 0)
        var bkids = Vec.with_capacity(1)
        bkids.push(bf)
        ast_set_children(blit, bkids)
        data_expr = ast_new_sym(NK_CAST, st, en, blit, mono_make_ty_path(MSYM_I64, st, en), 0, 0, 0, 0)
    } else {
        let pv = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, MSYM_VAL_ARG, MSYM_VAL_ARG)
        data_expr = ast_new_sym(NK_CAST, st, en, pv, mono_make_ty_path(MSYM_I64, st, en), 0, 0, 0, 0)
    }

    let tag_lit = ast_new_sym(NK_LIT_INT, st, en, tag, 0, 0, 0, 0, 0)
    let a_tag = ast_new_sym(NK_ARG, st, en, tag_lit, 0, 0, 0, MSYM_TAG_F, 0)
    let a_data = ast_new_sym(NK_ARG, st, en, data_expr, 0, 0, 0, MSYM_DATA_F, 0)
    let slit = ast_new_sym(NK_STRUCT_LIT, st, en, 0, 0, 0, 0, dsym, 0)
    var skids = Vec.with_capacity(2)
    skids.push(a_tag)
    skids.push(a_data)
    ast_set_children(slit, skids)
    let blk = ast_new_sym(NK_BLOCK, st, en, slit, 0, 0, 0, 0, 0)

    let fn_node = ast_new_sym(NK_FN, st, en, FN_PUB, r_ty, blk, -1, fn_sym, 0)
    var pkids = Vec.with_capacity(1)
    pkids.push(param)
    ast_set_children(fn_node, pkids)
    g_cur_parse_mod = saved

    g_m_fn_by_sym.insert(fn_sym, fn_node)
    g_m_generated_items.push(fn_node)
    mono_register_generated_sym(cur_mod, fn_sym, fn_node)
    fn_sym
}

// If `expected_ty` is `__dyn_<Trait>` and `expr` has concrete type `C != __dyn_<Trait>`, wrap in converter!
fn mono_maybe_coerce_dyn(expr: i64, expected_ty: i64, cur_mod: i64) -> i64 {
    if expr < 0 || expected_ty < 0 { return expr }
    var et = expected_ty
    if g_n_kind[et] == NK_TY_REF { et = g_n_i1[et] }
    if et < 0 || g_n_kind[et] != NK_TY_PATH { return expr }
    let esym: i64 = g_n_sym1[et]
    let trait_node = g_m_dyn_trait_of_sym.get_or(esym, -1)
    if trait_node < 0 { return expr }

    let actual_ty = mono_infer_expr_ty(expr, cur_mod)
    if actual_ty < 0 { return expr }
    var at = actual_ty
    if g_n_kind[at] == NK_TY_REF { at = g_n_i1[at] }
    if at >= 0 && g_n_kind[at] == NK_TY_PATH && g_n_sym1[at] == esym {
        return expr // already __dyn_<Trait>
    }
    let st: i64 = g_n_start[expr]
    let en: i64 = g_n_end[expr]
    let conv_sym = mono_ensure_dyn_converter(trait_node, at, cur_mod, st, en)
    if conv_sym <= 0 { return expr }
    let saved = g_cur_parse_mod
    g_cur_parse_mod = cur_mod
    let cal = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, conv_sym, conv_sym)
    let arg = ast_new_sym(NK_ARG, st, en, expr, PM_READ, 0, 0, 0, 0)
    let call = ast_new_sym(NK_CALL, st, en, cal, 0, 0, 0, 0, 0)
    var kids = Vec.with_capacity(1)
    kids.push(arg)
    ast_set_children(call, kids)
    g_cur_parse_mod = saved
    call
}

// ---------------------------------------------------------------------------
// Trait Bounds Checking & Default Trait Method Injection
// ---------------------------------------------------------------------------
fn mono_type_implements_trait(conc_ty: i64, trait_node: i64, cur_mod: i64) -> bool {
    if conc_ty < 0 || trait_node < 0 { return false }
    let tk_str = mono_trait_key_str(trait_node)
    let cmangle = mono_mangle_ty(conc_ty, cur_mod)
    let key = str.concat(tk_str, str.concat("|", cmangle))
    if g_m_trait_impls.contains(key) { return true }

    // Check generic trait impls: `impl[T: ...] Trait for Box[T]`
    if g_m_bound_depth >= 16 { return false }
    g_m_bound_depth += 1
    var i: i64 = 0
    while i < g_m_gen_impls.len() {
        let imp = g_m_gen_impls[i]
        let tr_ty = g_impl_trait_ty.get_or(imp, -1)
        if tr_ty >= 0 {
            let imp_mod: i64 = g_n_mod[imp]
            let imp_tr = mono_resolve_trait_in(imp_mod, g_n_sym0[tr_ty])
            if imp_tr == trait_node {
                let tgt_ty = g_impl_target_ty.get_or(imp, -1)
                if tgt_ty >= 0 {
                    let gp_cnt = ast_gparam_count(imp)
                    let gp_st = ast_gparam_start(imp)
                    var pnames = Vec.with_capacity(gp_cnt)
                    var bound = Vec.with_capacity(gp_cnt)
                    var gi: i64 = 0
                    while gi < gp_cnt {
                        pnames.push(g_gp_name[gp_st + gi])
                        bound.push(-1)
                        gi += 1
                    }
                    if mono_unify_ty(tgt_ty, conc_ty, imp_mod, cur_mod, pnames, mut bound) {
                        var all_ok = true
                        gi = 0
                        while gi < gp_cnt {
                            if bound[gi] < 0 { all_ok = false; break }
                            let bst: i64 = g_gp_bstart[gp_st + gi]
                            let blen: i64 = g_gp_blen[gp_st + gi]
                            var bi: i64 = 0
                            while bi < blen {
                                let btr = mono_resolve_trait_in(imp_mod, g_gp_bounds[bst + bi])
                                if btr >= 0 && !mono_type_implements_trait(bound[gi], btr, cur_mod) {
                                    all_ok = false
                                    break
                                }
                                bi += 1
                            }
                            if !all_ok { break }
                            gi += 1
                        }
                        if all_ok {
                            // Instantiate this generic trait impl for conc_ty!
                            mono_instantiate_one_impl(imp, conc_ty, cur_mod, pnames, bound)
                            g_m_bound_depth -= 1
                            return true
                        }
                    }
                }
            }
        }
        i += 1
    }
    g_m_bound_depth -= 1
    false
}

// Instantiate any generic/blanket trait impls whose bounds are satisfied by
// `conc_ty`, so their methods become available to ordinary method calls.
fn mono_ensure_blanket_impls_for_ty(conc_ty: i64, cur_mod: i64) {
    if g_m_bound_depth >= 16 || conc_ty < 0 { return }
    var i = 0
    while i < g_m_gen_impls.len() {
        let imp = g_m_gen_impls[i]
        let tr_ty = g_impl_trait_ty.get_or(imp, -1)
        if tr_ty >= 0 {
            let imp_mod = g_n_mod[imp]
            let tr_node = mono_resolve_trait_in(imp_mod, g_n_sym0[tr_ty])
            if tr_node >= 0 {
                let _ = mono_type_implements_trait(conc_ty, tr_node, cur_mod)
            }
        }
        i += 1
    }
}

fn mono_check_bounds(tmpl_node: i64, conc_args: Vec, owner_label: str, use_mod: i64, st: i64, en: i64) -> bool {
    let gp_cnt = ast_gparam_count(tmpl_node)
    let gp_st = ast_gparam_start(tmpl_node)
    let tmod: i64 = g_n_mod[tmpl_node]
    var ok = true
    var gi: i64 = 0
    while gi < gp_cnt && gi < conc_args.len() {
        let bst: i64 = g_gp_bstart[gp_st + gi]
        let blen: i64 = g_gp_blen[gp_st + gi]
        var bi: i64 = 0
        while bi < blen {
            let bsym: i64 = g_gp_bounds[bst + bi]
            let trait_node = mono_resolve_trait_in(tmod, bsym)
            if trait_node < 0 {
                diag_error(
                    "trait_bound",
                    str.concat("unknown trait `", str.concat(sym_str(bsym), str.concat("` in bound on `", str.concat(owner_label, "`")))),
                    st, en, ""
                )
                ok = false
            } else if !mono_type_implements_trait(conc_args[gi], trait_node, use_mod) {
                let tn = mono_human_ty(conc_args[gi])
                let trn = sym_str(g_n_sym0[trait_node])
                diag_error(
                    "trait_bound",
                    str.concat("type `", str.concat(tn, str.concat("` does not satisfy trait bound `", str.concat(trn, str.concat("` required by `", str.concat(owner_label, "`")))))),
                    st, en,
                    str.concat("add `impl ", str.concat(trn, str.concat(" for ", str.concat(tn, " { ... }`"))))
                )
                ok = false
            }
            bi += 1
        }
        gi += 1
    }
    ok
}

// Injects unoverridden default trait methods into concrete `impl_node` (targeting `target_ty`).
fn mono_inject_default_trait_methods(impl_node: i64, trait_node: i64, target_ty: i64, target_sym: i64, queue_body: bool) {
    if impl_node < 0 || trait_node < 0 { return }
    let dkey = str.concat(str.from_i64(impl_node), str.concat(":", str.from_i64(trait_node)))
    if g_m_trait_impl_done.contains(dkey) { return }
    g_m_trait_impl_done.insert(dkey, 1)

    let imp_mod: i64 = g_n_mod[impl_node]
    let nm = ast_clen(impl_node)
    var defined = HashSet.with_capacity(nm + 4)
    var kids = Vec.with_capacity(nm + ast_clen(trait_node))
    var i: i64 = 0
    while i < nm {
        let mf = ast_child(impl_node, i)
        defined.insert(g_n_sym0[mf])
        kids.push(mf)
        i += 1
    }

    var snames = Vec.with_capacity(1)
    var stys = Vec.with_capacity(1)
    snames.push(SYM_SELF_UPPER)
    stys.push(target_ty)
    let sub_st = mono_save_subst(snames, stys)

    var added = false
    let tn = ast_clen(trait_node)
    i = 0
    while i < tn {
        let tm = ast_child(trait_node, i)
        if g_n_kind[tm] == NK_FN && g_n_i2[tm] >= 0 {
            let msym: i64 = g_n_sym0[tm]
            if !defined.contains(msym) {
                let cloned = mono_clone_fn_header(tm, msym, target_sym, imp_mod, snames, stys)
                if queue_body {
                    g_m_wk_kind.push(MW_IMPL_MTH_BODY)
                    g_m_wk_tmpl.push(tm)
                    g_m_wk_target.push(cloned)
                    g_m_wk_owner.push(target_sym)
                    g_m_wk_mod.push(imp_mod)
                    g_m_wk_sub_st.push(sub_st)
                    g_m_wk_sub_len.push(1)
                    g_m_wk_depth.push(g_m_cur_depth + 1)
                } else {
                    g_n_i2[cloned] = g_n_i2[tm]
                }
                kids.push(cloned)
                if mono_is_struct_ty(target_ty, imp_mod) >= 0 {
                    g_m_conc_impl_mth.insert(mono_key(target_sym, msym), cloned)
                }
                added = true
            }
        }
        i += 1
    }
    if added {
        ast_set_children(impl_node, kids)
    }
}

// Lowers methods of a non-struct `impl` (e.g. `impl Display for i64` or `impl __mono_Maybe__i64`)
// into standalone functions `__mono_impl_<mangle>__<method>(__dself: T, ...)`.
fn mono_lower_nonstruct_impl(impl_node: i64, target_ty: i64, cur_mod: i64) {
    let cmangle = mono_mangle_ty(target_ty, cur_mod)
    let imp_mod: i64 = g_n_mod[impl_node]
    let nm = ast_clen(impl_node)
    var i: i64 = 0
    while i < nm {
        let mf = ast_child(impl_node, i)
        if g_n_kind[mf] == NK_FN && g_n_i2[mf] >= 0 && ast_gparam_count(mf) == 0 {
            let msym: i64 = g_n_sym0[mf]
            let mkey = str.concat(cmangle, str.concat(".", sym_str(msym)))
            if !g_m_ns_mth_sym.contains(mkey) {
                let fn_sym = sym_intern_str(str.concat("__mono_impl_", str.concat(cmangle, str.concat("__", sym_str(msym)))))
                let saved = g_cur_parse_mod
                g_cur_parse_mod = imp_mod
                let st: i64 = g_n_start[mf]
                let en: i64 = g_n_end[mf]
                var snames = Vec.with_capacity(1)
                var stys = Vec.with_capacity(1)
                snames.push(SYM_SELF_UPPER)
                stys.push(target_ty)
                let new_rty = mono_subst_ty(g_n_i1[mf], imp_mod, snames, stys)
                let new_tty = mono_subst_ty(g_n_i3[mf], imp_mod, snames, stys)
                let nch = ast_clen(mf)
                var pkids = Vec.with_capacity(nch)
                var has_self = false
                var ci: i64 = 0
                while ci < nch {
                    let ch = ast_child(mf, ci)
                    let ck: i64 = g_n_kind[ch]
                    if ck == NK_PARAM {
                        if g_n_i2[ch] != 0 {
                            has_self = true
                            pkids.push(ast_new_sym(NK_PARAM, g_n_start[ch], g_n_end[ch], g_n_i0[ch], mono_clone_ty_exact(target_ty), 0, 0, MSYM_SELF_TMP, 0))
                        } else {
                            let pt = mono_subst_ty(g_n_i1[ch], imp_mod, snames, stys)
                            pkids.push(ast_new_sym(NK_PARAM, g_n_start[ch], g_n_end[ch], g_n_i0[ch], pt, 0, 0, g_n_sym0[ch], 0))
                        }
                    } else if ck == NK_CLAUSE_EFF {
                        pkids.push(ast_new_sym(NK_CLAUSE_EFF, g_n_start[ch], g_n_end[ch], g_n_i0[ch], 0, 0, 0, g_n_sym0[ch], 0))
                    } else if ck == NK_CLAUSE_REQ || ck == NK_CLAUSE_ENS {
                        pkids.push(ast_new_sym(ck, g_n_start[ch], g_n_end[ch], g_n_i0[ch], 0, 0, 0, 0, 0))
                    }
                    ci += 1
                }
                if has_self { mono_rewrite_prov_self(new_rty) }
                let new_fn = ast_new_sym(NK_FN, st, en, g_n_i0[mf] | FN_PUB, new_rty, -1, new_tty, fn_sym, 0)
                ast_set_children(new_fn, pkids)
                if g_ast_tail_fns.contains(mf) { g_ast_tail_fns.insert(new_fn, 1) }
                g_cur_parse_mod = saved

                g_m_ns_mth_sym.insert(mkey, fn_sym)
                g_m_ns_mth_node.insert(mkey, new_fn)
                g_m_fn_by_sym.insert(fn_sym, new_fn)
                g_m_generated_items.push(new_fn)
                mono_register_generated_sym(imp_mod, fn_sym, new_fn)

                // Queue body lowering (replacing `self` -> `__dself` when has_self)
                let sub_st = mono_save_subst(snames, stys)
                g_m_wk_kind.push(MW_NONSTRUCT_MTH_BODY)
                g_m_wk_tmpl.push(mf)
                g_m_wk_target.push(new_fn)
                g_m_wk_owner.push(if has_self { 1 } else { 0 })
                g_m_wk_mod.push(imp_mod)
                g_m_wk_sub_st.push(sub_st)
                g_m_wk_sub_len.push(snames.len())
                g_m_wk_depth.push(g_m_cur_depth + 1)
            }
        }
        i += 1
    }
    g_m_nonstruct_impls.insert(impl_node)
}

fn mono_rewrite_prov_self(rty: i64) {
    let psym = ast_ty_prov_sym(rty)
    if psym <= 0 { return }
    let parts = str.split(sym_str(psym), ",")
    var sb = StringBuilder.new()
    var changed = false
    var i: i64 = 0
    while i < parts.len() {
        let p = str.trim(parts.get(i))
        if i > 0 { sb.push_byte(44) }
        if str.eq(p, "self") { sb.push_str("__dself"); changed = true }
        else { sb.push_str(p) }
        i += 1
    }
    if changed { ast_set_ty_prov(rty, sym_intern_str(sb.finish())) }
}

// ---------------------------------------------------------------------------
// Type Substitution & On-Demand Monomorphization of Structs / Enums
// ---------------------------------------------------------------------------
fn mono_subst_ty(ty: i64, cur_mod: i64, snames: Vec, stys: Vec) -> i64 {
    let res = mono_subst_ty_inner(ty, cur_mod, snames, stys)
    ast_copy_ty_prov(ty, res)
    res
}

fn mono_subst_ty_inner(ty: i64, cur_mod: i64, snames: Vec, stys: Vec) -> i64 {
    if ty < 0 { return -1 }
    let k: i64 = g_n_kind[ty]
    let st: i64 = g_n_start[ty]
    let en: i64 = g_n_end[ty]

    if k == NK_TY_PATH {
        let full_sym: i64 = g_n_sym0[ty]
        let last_sym: i64 = g_n_sym1[ty]
        let n = ast_clen(ty)

        // 1. Type parameter substitution (`T`, `U`, `Self`, ...)
        if n == 0 && full_sym == last_sym {
            let sub = mono_sub_lookup(full_sym, snames, stys)
            if sub >= 0 {
                return mono_clone_ty_exact(sub)
            }
        }

        // 2. `dyn Trait` -> concrete `__dyn_<Trait>` struct type
        if ast_is_dyn_ty(ty) {
            let tn = mono_resolve_trait_in(cur_mod, full_sym)
            if tn >= 0 {
                let dsym = mono_ensure_dyn_struct(tn)
                return mono_make_ty_path(dsym, st, en)
            }
            diag_error(
                "undefined_trait",
                str.concat("unknown trait `", str.concat(sym_str(full_sym), "` in `dyn` type")),
                st, en, ""
            )
            return mono_clone_ty_exact(ty)
        }

        // 3. Builtin `Vec[T]` — NEVER hijack Vec, only substitute its inner element type!
        if last_sym == SYM_VEC {
            let id = ast_new_sym(NK_TY_PATH, st, en, 0, 0, 0, 0, full_sym, last_sym)
            if n > 0 {
                var kids = Vec.with_capacity(n)
                var i: i64 = 0
                while i < n { kids.push(mono_subst_ty(ast_child(ty, i), cur_mod, snames, stys)); i += 1 }
                ast_set_children(id, kids)
            }
            return id
        }

        // 4. Generic type instantiation (`Box[T]`, `Pair[A, B]`, `Maybe[T]`, generic alias)
        let decl = mono_resolve_decl_in(cur_mod, full_sym, last_sym)
        if decl >= 0 {
            let dk: i64 = g_n_kind[decl]
            let dmid: i64 = g_n_mod[decl]
            let dkey = mono_key(dmid, g_n_sym0[decl])

            if dk == NK_TYPE_ALIAS && g_m_gen_aliases.contains(dkey) && n > 0 {
                var cargs = Vec.with_capacity(n)
                var i: i64 = 0
                while i < n { cargs.push(mono_subst_ty(ast_child(ty, i), cur_mod, snames, stys)); i += 1 }
                let gp_cnt = ast_gparam_count(decl)
                let gp_st = ast_gparam_start(decl)
                var anames = Vec.with_capacity(gp_cnt)
                var atys = Vec.with_capacity(gp_cnt)
                i = 0
                while i < gp_cnt && i < cargs.len() {
                    anames.push(g_gp_name[gp_st + i])
                    atys.push(cargs[i])
                    i += 1
                }
                return mono_subst_ty(g_n_i0[decl], dmid, anames, atys)
            }
            if dk == NK_TYPE_ALIAS && g_m_conc_aliases.contains(dkey) && n == 0 {
                return mono_subst_ty(g_n_i0[decl], dmid, Vec.new(), Vec.new())
            }
            if dk == NK_STRUCT && g_m_gen_structs.contains(dkey) && n > 0 {
                var cargs = Vec.with_capacity(n)
                var i: i64 = 0
                while i < n { cargs.push(mono_subst_ty(ast_child(ty, i), cur_mod, snames, stys)); i += 1 }
                let csym = mono_instantiate_struct(decl, cargs, cur_mod, st, en)
                return mono_make_ty_path(csym, st, en)
            }
            if dk == NK_ENUM && g_m_gen_enums.contains(dkey) && n > 0 {
                var cargs = Vec.with_capacity(n)
                var i: i64 = 0
                while i < n { cargs.push(mono_subst_ty(ast_child(ty, i), cur_mod, snames, stys)); i += 1 }
                let csym = mono_instantiate_enum(decl, cargs, cur_mod, st, en)
                return mono_make_ty_path(csym, st, en)
            }
        }

        // Plain concrete type path
        let id = ast_new_sym(NK_TY_PATH, st, en, 0, 0, 0, 0, full_sym, last_sym)
        if n > 0 {
            var kids = Vec.with_capacity(n)
            var i: i64 = 0
            while i < n { kids.push(mono_subst_ty(ast_child(ty, i), cur_mod, snames, stys)); i += 1 }
            ast_set_children(id, kids)
        }
        ast_copy_ty_prov(ty, id)
        return id
    }

    if k == NK_TY_REF {
        let inner_raw: i64 = g_n_i1[ty]
        // `&dyn Trait` -> `__dyn_<Trait>` directly (fat-pointer struct is already a handle)
        if inner_raw >= 0 && ast_is_dyn_ty(inner_raw) {
            return mono_subst_ty(inner_raw, cur_mod, snames, stys)
        }
        let inner = mono_subst_ty(inner_raw, cur_mod, snames, stys)
        return ast_new_sym(NK_TY_REF, st, en, g_n_i0[ty], inner, 0, 0, g_n_sym0[ty], 0)
    }
    if k == NK_TY_OPT || k == NK_TY_SLICE {
        return ast_new_sym(k, st, en, mono_subst_ty(g_n_i0[ty], cur_mod, snames, stys), 0, 0, 0, 0, 0)
    }
    if k == NK_TY_ARRAY {
        return ast_new_sym(NK_TY_ARRAY, st, en, mono_subst_ty(g_n_i0[ty], cur_mod, snames, stys), g_n_i1[ty], 0, 0, 0, 0)
    }
    if k == NK_TY_TUPLE {
        let n = ast_clen(ty)
        let id = ast_new_sym(NK_TY_TUPLE, st, en, 0, 0, 0, 0, 0, 0)
        var kids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n { kids.push(mono_subst_ty(ast_child(ty, i), cur_mod, snames, stys)); i += 1 }
        ast_set_children(id, kids)
        return id
    }
    if k == NK_TY_FN {
        let n = ast_clen(ty)
        let rty = mono_subst_ty(g_n_i0[ty], cur_mod, snames, stys)
        let id = ast_new_sym(NK_TY_FN, st, en, rty, 0, 0, 0, 0, 0)
        var kids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n { kids.push(mono_subst_ty(ast_child(ty, i), cur_mod, snames, stys)); i += 1 }
        ast_set_children(id, kids)
        return id
    }
    if k == NK_TY_REFINED {
        return ast_new_sym(NK_TY_REFINED, st, en, mono_subst_ty(g_n_i0[ty], cur_mod, snames, stys), g_n_i1[ty], 0, 0, g_n_sym0[ty], 0)
    }
    mono_clone_ty_exact(ty)
}

// ---------------------------------------------------------------------------
// Instantiating Generic Structs, Enums, Impls, Functions, and Methods
// ---------------------------------------------------------------------------
fn mono_record_origin(csym: i64, tmpl_id: i64, cargs: Vec) {
    let st = g_m_origin_args.len()
    var i: i64 = 0
    while i < cargs.len() {
        g_m_origin_args.push(mono_clone_ty_exact(cargs[i]))
        i += 1
    }
    g_m_origin_tmpl.insert(csym, tmpl_id)
    g_m_origin_ast.insert(csym, st)
    g_m_origin_alen.insert(csym, cargs.len())
}

fn mono_instantiate_struct(tmpl_id: i64, cargs: Vec, use_mod: i64, st: i64, en: i64) -> i64 {
    let gp_cnt = ast_gparam_count(tmpl_id)
    let gp_st = ast_gparam_start(tmpl_id)
    let tmod: i64 = g_n_mod[tmpl_id]
    let tname = sym_str(g_n_sym0[tmpl_id])
    if cargs.len() != gp_cnt {
        diag_error(
            "type_arg_arity",
            str.concat("generic struct `", str.concat(tname, str.concat("` expects ", str.concat(str.from_i64(gp_cnt), str.concat(" type argument(s), got ", str.from_i64(cargs.len())))))),
            st, en, ""
        )
        return g_n_sym0[tmpl_id]
    }
    let amangle = mono_mangle_args(cargs, use_mod)
    let mkey = str.concat("S:", str.concat(str.from_i64(tmpl_id), str.concat(":", amangle)))
    let ex = g_m_mono_structs.get_or(mkey, 0)
    if ex > 0 { return ex }

    if g_m_cur_depth >= MONO_MAX_DEPTH || str.len(amangle) > MONO_MAX_MANGLE_LEN {
        diag_error("mono_recursion_limit", str.concat("monomorphization recursion limit exceeded while instantiating `", str.concat(tname, "`")), st, en, "")
        return g_n_sym0[tmpl_id]
    }

    let _ = mono_check_bounds(tmpl_id, cargs, tname, use_mod, st, en)

    let pfx = if tmod > 0 && g_mod_pfx_empty[tmod] == 0 { str.concat(mod_mangle(tmod, tname), "__") } else { str.concat(tname, "__") }
    let csym = sym_intern_str(str.concat("__mono_", str.concat(pfx, amangle)))
    g_m_mono_structs.insert(mkey, csym)
    mono_record_origin(csym, tmpl_id, cargs)

    // Build substitution `[T0 -> arg0, ..., Self -> csym]`
    var snames = Vec.with_capacity(gp_cnt + 1)
    var stys = Vec.with_capacity(gp_cnt + 1)
    var i: i64 = 0
    while i < gp_cnt {
        snames.push(g_gp_name[gp_st + i])
        stys.push(cargs[i])
        i += 1
    }
    let saved_mod = g_cur_parse_mod
    let saved_depth = g_m_cur_depth
    g_m_cur_depth = saved_depth + 1
    g_cur_parse_mod = tmod

    let self_ty = mono_make_ty_path(csym, g_n_start[tmpl_id], g_n_end[tmpl_id])
    snames.push(SYM_SELF_UPPER)
    stys.push(self_ty)

    // Create concrete NK_STRUCT shell & register IMMEDIATELY (allows recursive structs!)
    let snode = ast_new_sym(NK_STRUCT, g_n_start[tmpl_id], g_n_end[tmpl_id], g_n_i0[tmpl_id] | STRUCT_PUB, 0, 0, 0, csym, 0)
    g_m_struct_by_sym.insert(csym, snode)
    mono_register_generated_sym(tmod, csym, snode)

    let nf = ast_clen(tmpl_id)
    var fkids = Vec.with_capacity(nf)
    i = 0
    while i < nf {
        let f = ast_child(tmpl_id, i)
        let fty = mono_subst_ty(g_n_i0[f], tmod, snames, stys)
        fkids.push(ast_new_sym(NK_FIELD, g_n_start[f], g_n_end[f], fty, g_n_i1[f], 0, 0, g_n_sym0[f], 0))
        i += 1
    }
    ast_set_children(snode, fkids)
    g_m_generated_items.push(snode)
    g_cur_parse_mod = saved_mod

    // Instantiate matching impl[T] headers synchronously so method return types & signatures
    // are immediately available to callers during rewriting, while method bodies go on worklist!
    mono_instantiate_impls_for_type(self_ty, tmod, true)
    g_m_cur_depth = saved_depth
    csym
}

fn mono_instantiate_enum(tmpl_id: i64, cargs: Vec, use_mod: i64, st: i64, en: i64) -> i64 {
    let gp_cnt = ast_gparam_count(tmpl_id)
    let gp_st = ast_gparam_start(tmpl_id)
    let tmod: i64 = g_n_mod[tmpl_id]
    let tname = sym_str(g_n_sym0[tmpl_id])
    if cargs.len() != gp_cnt {
        diag_error(
            "type_arg_arity",
            str.concat("generic enum `", str.concat(tname, str.concat("` expects ", str.concat(str.from_i64(gp_cnt), str.concat(" type argument(s), got ", str.from_i64(cargs.len())))))),
            st, en, ""
        )
        return g_n_sym0[tmpl_id]
    }
    let amangle = mono_mangle_args(cargs, use_mod)
    let mkey = str.concat("E:", str.concat(str.from_i64(tmpl_id), str.concat(":", amangle)))
    let ex = g_m_mono_enums.get_or(mkey, 0)
    if ex > 0 { return ex }

    if g_m_cur_depth >= MONO_MAX_DEPTH || str.len(amangle) > MONO_MAX_MANGLE_LEN {
        diag_error("mono_recursion_limit", str.concat("monomorphization recursion limit exceeded while instantiating `", str.concat(tname, "`")), st, en, "")
        return g_n_sym0[tmpl_id]
    }

    let _ = mono_check_bounds(tmpl_id, cargs, tname, use_mod, st, en)

    let pfx = if tmod > 0 && g_mod_pfx_empty[tmod] == 0 { str.concat(mod_mangle(tmod, tname), "__") } else { str.concat(tname, "__") }
    let cname = str.concat("__mono_", str.concat(pfx, amangle))
    let csym = sym_intern_str(cname)
    g_m_mono_enums.insert(mkey, csym)
    mono_record_origin(csym, tmpl_id, cargs)

    var snames = Vec.with_capacity(gp_cnt + 1)
    var stys = Vec.with_capacity(gp_cnt + 1)
    var i: i64 = 0
    while i < gp_cnt {
        snames.push(g_gp_name[gp_st + i])
        stys.push(cargs[i])
        i += 1
    }
    let saved_mod = g_cur_parse_mod
    let saved_depth = g_m_cur_depth
    g_m_cur_depth = saved_depth + 1
    g_cur_parse_mod = tmod

    let self_ty = mono_make_ty_path(csym, g_n_start[tmpl_id], g_n_end[tmpl_id])
    snames.push(SYM_SELF_UPPER)
    stys.push(self_ty)

    // Create concrete NK_ENUM & register IMMEDIATELY (allows recursive generic enums!)
    let enode = ast_new_sym(NK_ENUM, g_n_start[tmpl_id], g_n_end[tmpl_id], g_n_i0[tmpl_id] | 1, 0, 0, 0, csym, 0)
    g_m_enum_by_sym.insert(csym, enode)
    mono_register_generated_sym(tmod, csym, enode)

    let nv = ast_clen(tmpl_id)
    var vkids = Vec.with_capacity(nv)
    i = 0
    while i < nv {
        let v = ast_child(tmpl_id, i)
        let orig_vsym: i64 = g_n_sym0[v]
        // Unique variant name per concrete monomorphization so mir_lower variant lookup NEVER collides!
        let mvar_sym = sym_intern_str(str.concat(cname, str.concat("__", sym_str(orig_vsym))))
        g_m_enum_var_map.insert(mono_key(csym, orig_vsym), mvar_sym)
        mono_register_generated_var(mvar_sym, enode)

        let arity: i64 = g_n_i0[v]
        let nf = ast_clen(v)
        var fkids = Vec.with_capacity(nf)
        var fi: i64 = 0
        while fi < nf {
            let f = ast_child(v, fi)
            let fty = mono_subst_ty(g_n_i0[f], tmod, snames, stys)
            fkids.push(ast_new_sym(NK_FIELD, g_n_start[f], g_n_end[f], fty, g_n_i1[f], 0, 0, g_n_sym0[f], 0))
            fi += 1
        }
        let new_v = ast_new_sym(NK_VARIANT, g_n_start[v], g_n_end[v], arity, 0, 0, 0, mvar_sym, 0)
        ast_set_children(new_v, fkids)
        vkids.push(new_v)
        i += 1
    }
    ast_set_children(enode, vkids)
    g_m_generated_items.push(enode)
    g_cur_parse_mod = saved_mod

    // Also instantiate any `impl[T] Maybe[T]` blocks (lowered to free fns since enums aren't structs)
    mono_instantiate_impls_for_type(self_ty, tmod, false)
    g_m_cur_depth = saved_depth
    csym
}

fn mono_clone_fn_header(tmpl_fn: i64, new_name_sym: i64, new_owner_sym: i64, def_mod: i64, snames: Vec, stys: Vec) -> i64 {
    let saved = g_cur_parse_mod
    g_cur_parse_mod = def_mod
    let new_rty = mono_subst_ty(g_n_i1[tmpl_fn], def_mod, snames, stys)
    let new_tty = mono_subst_ty(g_n_i3[tmpl_fn], def_mod, snames, stys)
    let nch = ast_clen(tmpl_fn)
    var kids = Vec.with_capacity(nch)
    var i: i64 = 0
    while i < nch {
        let ch = ast_child(tmpl_fn, i)
        let ck: i64 = g_n_kind[ch]
        if ck == NK_PARAM {
            let pty = mono_subst_ty(g_n_i1[ch], def_mod, snames, stys)
            kids.push(ast_new_sym(NK_PARAM, g_n_start[ch], g_n_end[ch], g_n_i0[ch], pty, g_n_i2[ch], 0, g_n_sym0[ch], 0))
        } else if ck == NK_CLAUSE_EFF {
            kids.push(ast_new_sym(NK_CLAUSE_EFF, g_n_start[ch], g_n_end[ch], g_n_i0[ch], 0, 0, 0, g_n_sym0[ch], 0))
        } else if ck == NK_CLAUSE_REQ || ck == NK_CLAUSE_ENS {
            // Defer cloning contract expr until body expansion so locals/params match
            kids.push(ast_new_sym(ck, g_n_start[ch], g_n_end[ch], g_n_i0[ch], 0, 0, 0, 0, 0))
        }
        i += 1
    }
    let fn_node = ast_new_sym(NK_FN, g_n_start[tmpl_fn], g_n_end[tmpl_fn], g_n_i0[tmpl_fn] | FN_PUB, new_rty, -1, new_tty, new_name_sym, new_owner_sym)
    ast_set_children(fn_node, kids)
    if g_ast_tail_fns.contains(tmpl_fn) { g_ast_tail_fns.insert(fn_node, 1) }
    g_cur_parse_mod = saved
    fn_node
}

fn mono_instantiate_one_impl(imp: i64, conc_ty: i64, use_mod: i64, pnames: Vec, bound: Vec) {
    let cmangle = mono_mangle_ty(conc_ty, use_mod)
    let ikey = str.concat("I:", str.concat(str.from_i64(imp), str.concat(":", cmangle)))
    if g_m_mono_impl_done.contains(ikey) { return }
    g_m_mono_impl_done.insert(ikey, 1)

    let imp_mod: i64 = g_n_mod[imp]
    let tr_ty = g_impl_trait_ty.get_or(imp, -1)
    var trait_node: i64 = -1
    var tr_sym: i64 = 0
    if tr_ty >= 0 {
        trait_node = mono_resolve_trait_in(imp_mod, g_n_sym0[tr_ty])
        if trait_node >= 0 { tr_sym = g_n_sym0[trait_node] }
    }

    let csym: i64 = if g_n_kind[conc_ty] == NK_TY_PATH { g_n_sym1[conc_ty] } else { sym_intern_str(cmangle) }
    let is_struct = mono_is_struct_ty(conc_ty, use_mod) >= 0

    var snames = Vec.with_capacity(pnames.len() + 1)
    var stys = Vec.with_capacity(bound.len() + 1)
    var i: i64 = 0
    while i < pnames.len() {
        snames.push(pnames[i])
        stys.push(bound[i])
        i += 1
    }
    snames.push(SYM_SELF_UPPER)
    stys.push(conc_ty)
    let sub_st = mono_save_subst(snames, stys)
    let sub_len = snames.len()

    let saved = g_cur_parse_mod
    g_cur_parse_mod = imp_mod
    let new_imp = ast_new_sym(NK_IMPL, g_n_start[imp], g_n_end[imp], 0, 0, 0, 0, csym, tr_sym)
    let nm = ast_clen(imp)
    var mkids = Vec.with_capacity(nm)
    i = 0
    while i < nm {
        let mf = ast_child(imp, i)
        if g_n_kind[mf] == NK_FN {
            if ast_gparam_count(mf) > 0 {
                // Generic method inside `impl[T] Box[T]`, e.g. `fn map_val[U](...)`
                g_m_gm_owner.push(csym)
                g_m_gm_name.push(g_n_sym0[mf])
                g_m_gm_fn.push(mf)
                g_m_gm_mod.push(imp_mod)
                g_m_gm_sub_st.push(sub_st)
                g_m_gm_sub_len.push(sub_len)
            } else {
                let msym: i64 = g_n_sym0[mf]
                let new_mf = mono_clone_fn_header(mf, msym, csym, imp_mod, snames, stys)
                mkids.push(new_mf)
                if is_struct {
                    g_m_conc_impl_mth.insert(mono_key(csym, msym), new_mf)
                    if g_n_i2[mf] >= 0 {
                        g_m_wk_kind.push(MW_IMPL_MTH_BODY)
                        g_m_wk_tmpl.push(mf)
                        g_m_wk_target.push(new_mf)
                        g_m_wk_owner.push(csym)
                        g_m_wk_mod.push(imp_mod)
                        g_m_wk_sub_st.push(sub_st)
                        g_m_wk_sub_len.push(sub_len)
                        g_m_wk_depth.push(g_m_cur_depth + 1)
                    }
                } else if g_n_i2[mf] >= 0 {
                    // For enums/primitives, set body tentatively so mono_lower_nonstruct_impl sees body >= 0
                    g_n_i2[new_mf] = g_n_i2[mf]
                }
            }
        }
        i += 1
    }
    ast_set_children(new_imp, mkids)
    g_cur_parse_mod = saved

    if trait_node >= 0 {
        let tkey = str.concat(mono_trait_key_str(trait_node), str.concat("|", cmangle))
        g_m_trait_impls.insert(tkey, new_imp)
        // Inject default trait methods for this instantiated trait impl!
        mono_inject_default_trait_methods(new_imp, trait_node, conc_ty, csym, is_struct)
    }

    if is_struct {
        g_m_generated_items.push(new_imp)
    } else {
        // Non-struct generic impl (e.g. `impl[T] Maybe[T]`) -> lower methods to free functions!
        // Note: bodies of original methods need `snames/stys` substitution too!
        let cnm = ast_clen(new_imp)
        var ci: i64 = 0
        while ci < cnm {
            let mf = ast_child(new_imp, ci)
            if g_n_kind[mf] == NK_FN && g_n_i2[mf] >= 0 {
                let msym: i64 = g_n_sym0[mf]
                let mkey = str.concat(cmangle, str.concat(".", sym_str(msym)))
                if !g_m_ns_mth_sym.contains(mkey) {
                    let fn_sym = sym_intern_str(str.concat("__mono_impl_", str.concat(cmangle, str.concat("__", sym_str(msym)))))
                    let saved2 = g_cur_parse_mod
                    g_cur_parse_mod = imp_mod
                    let nch = ast_clen(mf)
                    var pkids = Vec.with_capacity(nch)
                    var has_self = false
                    var pi: i64 = 0
                    while pi < nch {
                        let ch = ast_child(mf, pi)
                        if g_n_kind[ch] == NK_PARAM && g_n_i2[ch] != 0 {
                            has_self = true
                            pkids.push(ast_new_sym(NK_PARAM, g_n_start[ch], g_n_end[ch], g_n_i0[ch], mono_clone_ty_exact(conc_ty), 0, 0, MSYM_SELF_TMP, 0))
                        } else {
                            pkids.push(ch)
                        }
                        pi += 1
                    }
                    let free_rty = mono_clone_ty_exact(g_n_i1[mf])
                    if has_self { mono_rewrite_prov_self(free_rty) }
                    let free_fn = ast_new_sym(NK_FN, g_n_start[mf], g_n_end[mf], g_n_i0[mf] | FN_PUB, free_rty, -1, g_n_i3[mf], fn_sym, 0)
                    ast_set_children(free_fn, pkids)
                    g_cur_parse_mod = saved2

                    g_m_ns_mth_sym.insert(mkey, fn_sym)
                    g_m_ns_mth_node.insert(mkey, free_fn)
                    g_m_fn_by_sym.insert(fn_sym, free_fn)
                    g_m_generated_items.push(free_fn)
                    mono_register_generated_sym(imp_mod, fn_sym, free_fn)

                    g_m_wk_kind.push(MW_NONSTRUCT_MTH_BODY)
                    g_m_wk_tmpl.push(mf)
                    g_m_wk_target.push(free_fn)
                    g_m_wk_owner.push(if has_self { 1 } else { 0 })
                    g_m_wk_mod.push(imp_mod)
                    g_m_wk_sub_st.push(sub_st)
                    g_m_wk_sub_len.push(sub_len)
                    g_m_wk_depth.push(g_m_cur_depth + 1)
                }
            }
            ci += 1
        }
    }
}

fn mono_instantiate_impls_for_type(conc_ty: i64, use_mod: i64, is_struct: bool) {
    let _ = is_struct
    var i: i64 = 0
    while i < g_m_gen_impls.len() {
        let imp = g_m_gen_impls[i]
        let imp_mod: i64 = g_n_mod[imp]
        let tgt_ty = g_impl_target_ty.get_or(imp, -1)
        if tgt_ty >= 0 {
            let gp_cnt = ast_gparam_count(imp)
            let gp_st = ast_gparam_start(imp)
            var pnames = Vec.with_capacity(gp_cnt)
            var bound = Vec.with_capacity(gp_cnt)
            var gi: i64 = 0
            while gi < gp_cnt {
                pnames.push(g_gp_name[gp_st + gi])
                bound.push(-1)
                gi += 1
            }
            if mono_unify_ty(tgt_ty, conc_ty, imp_mod, use_mod, pnames, mut bound) {
                var all_bound = true
                var bounds_ok = true
                gi = 0
                while gi < gp_cnt {
                    if bound[gi] < 0 { all_bound = false; break }
                    let bst: i64 = g_gp_bstart[gp_st + gi]
                    let blen: i64 = g_gp_blen[gp_st + gi]
                    var bi: i64 = 0
                    while bi < blen {
                        let btr = mono_resolve_trait_in(imp_mod, g_gp_bounds[bst + bi])
                        if btr >= 0 && !mono_type_implements_trait(bound[gi], btr, use_mod) {
                            bounds_ok = false
                            break
                        }
                        bi += 1
                    }
                    if !bounds_ok { break }
                    gi += 1
                }
                if all_bound && bounds_ok {
                    mono_instantiate_one_impl(imp, conc_ty, use_mod, pnames, bound)
                }
            }
        }
        i += 1
    }
}

fn mono_instantiate_fn(tmpl_fn: i64, cargs: Vec, use_mod: i64, st: i64, en: i64) -> i64 {
    let gp_cnt = ast_gparam_count(tmpl_fn)
    let gp_st = ast_gparam_start(tmpl_fn)
    let tmod: i64 = g_n_mod[tmpl_fn]
    let tname = sym_str(g_n_sym0[tmpl_fn])
    if cargs.len() != gp_cnt {
        diag_error(
            "type_arg_arity",
            str.concat("generic function `", str.concat(tname, str.concat("` expects ", str.concat(str.from_i64(gp_cnt), str.concat(" type argument(s), got ", str.from_i64(cargs.len())))))),
            st, en, ""
        )
        return g_n_sym0[tmpl_fn]
    }
    let amangle = mono_mangle_args(cargs, use_mod)
    let mkey = str.concat("F:", str.concat(str.from_i64(tmpl_fn), str.concat(":", amangle)))
    let ex = g_m_mono_fns.get_or(mkey, 0)
    if ex > 0 { return ex }

    if g_m_cur_depth >= MONO_MAX_DEPTH || str.len(amangle) > MONO_MAX_MANGLE_LEN {
        diag_error("mono_recursion_limit", str.concat("monomorphization recursion limit exceeded while instantiating `", str.concat(tname, "`")), st, en, "")
        return g_n_sym0[tmpl_fn]
    }

    if !mono_check_bounds(tmpl_fn, cargs, tname, use_mod, st, en) {
        return g_n_sym0[tmpl_fn]
    }

    let pfx = if tmod > 0 && g_mod_pfx_empty[tmod] == 0 { str.concat(mod_mangle(tmod, tname), "__") } else { str.concat(tname, "__") }
    let csym = sym_intern_str(str.concat("__mono_", str.concat(pfx, amangle)))
    g_m_mono_fns.insert(mkey, csym)

    var snames = Vec.with_capacity(gp_cnt)
    var stys = Vec.with_capacity(gp_cnt)
    var i: i64 = 0
    while i < gp_cnt {
        snames.push(g_gp_name[gp_st + i])
        stys.push(cargs[i])
        i += 1
    }

    let saved_depth = g_m_cur_depth
    g_m_cur_depth = saved_depth + 1
    let new_fn = mono_clone_fn_header(tmpl_fn, csym, 0, tmod, snames, stys)
    g_m_cur_depth = saved_depth

    g_m_fn_by_sym.insert(csym, new_fn)
    g_m_generated_items.push(new_fn)
    mono_register_generated_sym(tmod, csym, new_fn)

    if g_n_i2[tmpl_fn] >= 0 {
        let sub_st = mono_save_subst(snames, stys)
        g_m_wk_kind.push(MW_FN_BODY)
        g_m_wk_tmpl.push(tmpl_fn)
        g_m_wk_target.push(new_fn)
        g_m_wk_owner.push(0)
        g_m_wk_mod.push(tmod)
        g_m_wk_sub_st.push(sub_st)
        g_m_wk_sub_len.push(snames.len())
        g_m_wk_depth.push(g_m_cur_depth + 1)
    }
    csym
}

// Instantiate a generic method on a concrete struct (`b.map_val[U](...)`)
fn mono_instantiate_gen_method(gm_idx: i64, cargs: Vec, use_mod: i64, st: i64, en: i64) -> i64 {
    let owner_sym: i64 = g_m_gm_owner[gm_idx]
    let tmpl_fn: i64 = g_m_gm_fn[gm_idx]
    let mmod: i64 = g_m_gm_mod[gm_idx]
    let gp_cnt = ast_gparam_count(tmpl_fn)
    let gp_st = ast_gparam_start(tmpl_fn)
    let mname = sym_str(g_n_sym0[tmpl_fn])
    if cargs.len() != gp_cnt {
        diag_error(
            "type_arg_arity",
            str.concat("generic method `", str.concat(mname, str.concat("` expects ", str.concat(str.from_i64(gp_cnt), str.concat(" type argument(s), got ", str.from_i64(cargs.len())))))),
            st, en, ""
        )
        return g_n_sym0[tmpl_fn]
    }
    let amangle = mono_mangle_args(cargs, use_mod)
    let mkey = str.concat("M:", str.concat(str.from_i64(owner_sym), str.concat(":", str.concat(str.from_i64(tmpl_fn), str.concat(":", amangle)))))
    let ex = g_m_mono_mths.get_or(mkey, 0)
    if ex > 0 { return ex }

    if g_m_cur_depth >= MONO_MAX_DEPTH || str.len(amangle) > MONO_MAX_MANGLE_LEN {
        diag_error("mono_recursion_limit", str.concat("monomorphization recursion limit exceeded while instantiating method `", str.concat(mname, "`")), st, en, "")
        return g_n_sym0[tmpl_fn]
    }

    if !mono_check_bounds(tmpl_fn, cargs, mname, use_mod, st, en) {
        return g_n_sym0[tmpl_fn]
    }

    let cmth_sym = sym_intern_str(str.concat("__mono_mth_", str.concat(mname, str.concat("__", amangle))))
    g_m_mono_mths.insert(mkey, cmth_sym)

    // Combine enclosing impl[T] subst with method [U] subst
    let base_st: i64 = g_m_gm_sub_st[gm_idx]
    let base_len: i64 = g_m_gm_sub_len[gm_idx]
    var snames = Vec.with_capacity(base_len + gp_cnt)
    var stys = Vec.with_capacity(base_len + gp_cnt)
    var i: i64 = 0
    while i < base_len {
        snames.push(g_m_sub_names[base_st + i])
        stys.push(g_m_sub_tys[base_st + i])
        i += 1
    }
    i = 0
    while i < gp_cnt {
        snames.push(g_gp_name[gp_st + i])
        stys.push(cargs[i])
        i += 1
    }

    let saved_depth = g_m_cur_depth
    g_m_cur_depth = saved_depth + 1
    let new_mf = mono_clone_fn_header(tmpl_fn, cmth_sym, owner_sym, mmod, snames, stys)
    g_m_cur_depth = saved_depth

    g_m_conc_impl_mth.insert(mono_key(owner_sym, cmth_sym), new_mf)

    // Add to an NK_IMPL for `owner_sym`
    let saved = g_cur_parse_mod
    g_cur_parse_mod = mmod
    let imp = ast_new_sym(NK_IMPL, g_n_start[tmpl_fn], g_n_end[tmpl_fn], 0, 0, 0, 0, owner_sym, 0)
    var mkids = Vec.with_capacity(1)
    mkids.push(new_mf)
    ast_set_children(imp, mkids)
    g_cur_parse_mod = saved
    g_m_generated_items.push(imp)

    if g_n_i2[tmpl_fn] >= 0 {
        let sub_st = mono_save_subst(snames, stys)
        g_m_wk_kind.push(MW_IMPL_MTH_BODY)
        g_m_wk_tmpl.push(tmpl_fn)
        g_m_wk_target.push(new_mf)
        g_m_wk_owner.push(owner_sym)
        g_m_wk_mod.push(mmod)
        g_m_wk_sub_st.push(sub_st)
        g_m_wk_sub_len.push(snames.len())
        g_m_wk_depth.push(g_m_cur_depth + 1)
    }
    cmth_sym
}

fn mono_find_gen_method(owner_sym: i64, msym: i64) -> i64 {
    var i: i64 = 0
    while i < g_m_gm_owner.len() {
        if g_m_gm_owner[i] == owner_sym && g_m_gm_name[i] == msym { return i }
        i += 1
    }
    -1
}

// ---------------------------------------------------------------------------
// Expression Type Inference (using concrete AST + local type scope)
// ---------------------------------------------------------------------------
fn mono_fn_to_ty_node(fn_node: i64) -> i64 {
    if fn_node < 0 || g_n_kind[fn_node] != NK_FN { return -1 }
    let rty: i64 = g_n_i1[fn_node]
    let id = ast_new_sym(NK_TY_FN, g_n_start[fn_node], g_n_end[fn_node], if rty >= 0 { mono_clone_ty_exact(rty) } else { g_m_ty_unit }, 0, 0, 0, 0, 0)
    var pkids = Vec.with_capacity(ast_clen(fn_node))
    var i: i64 = 0
    while i < ast_clen(fn_node) {
        let ch = ast_child(fn_node, i)
        if g_n_kind[ch] == NK_PARAM {
            pkids.push(if g_n_i1[ch] >= 0 { mono_clone_ty_exact(g_n_i1[ch]) } else { g_m_ty_i64 })
        }
        i += 1
    }
    ast_set_children(id, pkids)
    id
}

fn mono_find_struct_field_ty(snode: i64, fsym: i64) -> i64 {
    if snode < 0 || g_n_kind[snode] != NK_STRUCT { return -1 }
    var i: i64 = 0
    while i < ast_clen(snode) {
        let f = ast_child(snode, i)
        if g_n_kind[f] == NK_FIELD && g_n_sym0[f] == fsym { return g_n_i0[f] }
        i += 1
    }
    -1
}

fn mono_infer_expr_ty(e: i64, cur_mod: i64) -> i64 {
    if e < 0 { return -1 }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT {
        let sf: i64 = g_n_sym1[e]
        if sf > 0 { return mono_make_ty_path(sf, g_n_start[e], g_n_end[e]) }
        return g_m_ty_i64
    }
    if k == NK_LIT_FLOAT {
        let sf: i64 = g_n_sym1[e]
        if sf == MSYM_F32 { return g_m_ty_f32 }
        return g_m_ty_f64
    }
    if k == NK_LIT_BOOL { return g_m_ty_bool }
    if k == NK_LIT_CHAR { return g_m_ty_char }
    if k == NK_LIT_BYTE { return g_m_ty_u8 }
    if k == NK_LIT_STR || k == NK_LIT_CSTR || k == NK_INTERP_STR || k == NK_LIT_TAGSTR { return g_m_ty_str }
    if k == NK_LIT_BSTR { return g_m_ty_bytes }

    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        let lty = mono_loc_find(sym)
        if lty >= 0 { return lty }
        let nid = mod_resolve_local_sym(cur_mod, sym)
        if nid >= 0 {
            let nk: i64 = g_n_kind[nid]
            if nk == NK_CONST || nk == NK_STATIC {
                if g_n_i0[nid] >= 0 { return g_n_i0[nid] }
                return mono_infer_expr_ty(g_n_i1[nid], g_n_mod[nid])
            }
            if nk == NK_FN { return mono_fn_to_ty_node(nid) }
        }
        let fn_by = g_m_fn_by_sym.get_or(sym, -1)
        if fn_by >= 0 { return mono_fn_to_ty_node(fn_by) }
        let ven = mod_resolve_variant_sym(cur_mod, sym)
        if ven >= 0 { return mono_make_ty_path(g_n_sym0[ven], g_n_start[e], g_n_end[e]) }
        return -1
    }

    if k == NK_STRUCT_LIT {
        let ssym: i64 = g_n_sym0[e]
        let msym: i64 = g_n_sym1[e]
        if msym > 0 {
            let full = sym_concat_dot(msym, ssym)
            return ast_new_sym(NK_TY_PATH, g_n_start[e], g_n_end[e], 0, 0, 0, 0, full, ssym)
        }
        return mono_make_ty_path(ssym, g_n_start[e], g_n_end[e])
    }

    if k == NK_TUPLE {
        let n = ast_clen(e)
        if n == 0 { return g_m_ty_unit }
        let id = ast_new_sym(NK_TY_TUPLE, g_n_start[e], g_n_end[e], 0, 0, 0, 0, 0, 0)
        var kids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n {
            let et = mono_infer_expr_ty(ast_child(e, i), cur_mod)
            kids.push(if et >= 0 { mono_clone_ty_exact(et) } else { g_m_ty_i64 })
            i += 1
        }
        ast_set_children(id, kids)
        return id
    }

    if k == NK_UNARY {
        if g_n_i0[e] == UOP_NOT { return g_m_ty_bool }
        return mono_infer_expr_ty(g_n_i1[e], cur_mod)
    }

    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        if op >= BOP_EQ && op <= BOP_OR { return g_m_ty_bool }
        let lt = mono_infer_expr_ty(g_n_i1[e], cur_mod)
        if op == BOP_COALESCE { return lt }
        let rt = mono_infer_expr_ty(g_n_i2[e], cur_mod)
        if mono_is_float_ty(lt) != 0 { return lt }
        if mono_is_float_ty(rt) != 0 { return rt }
        if op == BOP_ADD {
            if (lt >= 0 && g_n_kind[lt] == NK_TY_PATH && g_n_sym1[lt] == SYM_STR) ||
                (rt >= 0 && g_n_kind[rt] == NK_TY_PATH && g_n_sym1[rt] == SYM_STR)
            {
                return g_m_ty_str
            }
        }
        if lt >= 0 { return lt }
        if rt >= 0 { return rt }
        return g_m_ty_i64
    }

    if k == NK_CAST { return g_n_i1[e] }
    if k == NK_IS { return g_m_ty_bool }
    if k == NK_TRY || k == NK_CATCH || k == NK_COMPTIME { return mono_infer_expr_ty(g_n_i0[e], cur_mod) }

    if k == NK_BLOCK { return mono_infer_expr_ty(g_n_i0[e], cur_mod) }
    if k == NK_IF {
        let tt = mono_infer_expr_ty(g_n_i1[e], cur_mod)
        if tt >= 0 { return tt }
        return mono_infer_expr_ty(g_n_i2[e], cur_mod)
    }
    if k == NK_MATCH {
        var i: i64 = 0
        while i < ast_clen(e) {
            let at = mono_infer_expr_ty(g_n_i2[ast_child(e, i)], cur_mod)
            if at >= 0 { return at }
            i += 1
        }
        return -1
    }

    if k == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[e]
        let fsym: i64 = g_n_sym0[e]
        if base >= 0 && g_n_kind[base] == NK_PATH {
            let bsym: i64 = g_n_sym0[base]
            if mono_loc_find(bsym) < 0 {
                let tmod = mod_resolve_alias_sym(cur_mod, bsym)
                if tmod >= 0 {
                    let nid = mod_resolve_member_sym(tmod, fsym)
                    if nid >= 0 {
                        let nk: i64 = g_n_kind[nid]
                        if nk == NK_CONST || nk == NK_STATIC { return g_n_i0[nid] }
                        if nk == NK_FN { return mono_fn_to_ty_node(nid) }
                    }
                    return -1
                }
                let en_by = g_m_enum_by_sym.get_or(bsym, -1)
                if en_by >= 0 { return mono_make_ty_path(bsym, g_n_start[e], g_n_end[e]) }
                let nid = mod_resolve_local_sym(cur_mod, bsym)
                if nid >= 0 && g_n_kind[nid] == NK_ENUM {
                    return mono_make_ty_path(bsym, g_n_start[e], g_n_end[e])
                }
            }
        }
        let bty = mono_infer_expr_ty(base, cur_mod)
        if bty >= 0 {
            var bt = bty
            if g_n_kind[bt] == NK_TY_REF { bt = g_n_i1[bt] }
            if bt >= 0 && g_n_kind[bt] == NK_TY_TUPLE {
                let idx = sym_parse_tuple_idx(fsym)
                if idx >= 0 && idx < ast_clen(bt) { return ast_child(bt, idx) }
            }
            let sn = mono_is_struct_ty(bt, cur_mod)
            if sn >= 0 {
                let ft = mono_find_struct_field_ty(sn, fsym)
                if ft >= 0 { return ft }
            }
        }
        return -1
    }

    if k == NK_INDEX {
        let bty = mono_infer_expr_ty(g_n_i0[e], cur_mod)
        if bty >= 0 {
            var bt = bty
            if g_n_kind[bt] == NK_TY_REF { bt = g_n_i1[bt] }
            if bt >= 0 {
                let bk: i64 = g_n_kind[bt]
                if bk == NK_TY_SLICE || bk == NK_TY_ARRAY { return g_n_i0[bt] }
                if bk == NK_TY_PATH {
                    let ls: i64 = g_n_sym1[bt]
                    if ls == SYM_VEC && ast_clen(bt) > 0 { return ast_child(bt, 0) }
                    if ls == SYM_VEC { return g_m_ty_i64 }
                    if ls == SYM_STRVEC { return g_m_ty_str }
                    if ls == SYM_BYTES { return g_m_ty_i64 }
                }
            }
        }
        return -1
    }

    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let csym: i64 = g_n_sym0[cal]
            if csym == SYM_SIZEOF || csym == SYM_ALIGNOF { return g_m_ty_i64 }
            let lty = mono_loc_find(csym)
            if lty >= 0 {
                if g_n_kind[lty] == NK_TY_FN { return g_n_i0[lty] }
                return -1
            }
            let fn_by = g_m_fn_by_sym.get_or(csym, -1)
            if fn_by >= 0 { return g_n_i1[fn_by] }
            let nid = mod_resolve_local_sym(cur_mod, csym)
            if nid >= 0 && g_n_kind[nid] == NK_FN { return g_n_i1[nid] }
            let ven = mod_resolve_variant_sym(cur_mod, csym)
            if ven >= 0 { return mono_make_ty_path(g_n_sym0[ven], g_n_start[e], g_n_end[e]) }
            return -1
        }
        let cty = mono_infer_expr_ty(cal, cur_mod)
        if cty >= 0 && g_n_kind[cty] == NK_TY_FN { return g_n_i0[cty] }
        return -1
    }

    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[e]
        let msym: i64 = g_n_sym0[e]
        // `Vec[T].new()` / `with_capacity` / `zeroed`
        if r >= 0 && g_n_kind[r] == NK_INDEX {
            let rb: i64 = g_n_i0[r]
            let ri: i64 = g_n_i1[r]
            if rb >= 0 && g_n_kind[rb] == NK_PATH && g_n_sym0[rb] == SYM_VEC {
                if ri >= 0 && g_n_kind[ri] >= NK_TY_PATH && g_n_kind[ri] <= NK_TY_REFINED {
                    let vt = ast_new_sym(NK_TY_PATH, g_n_start[e], g_n_end[e], 0, 0, 0, 0, SYM_VEC, SYM_VEC)
                    var vkids = Vec.with_capacity(1)
                    vkids.push(mono_clone_ty_exact(ri))
                    ast_set_children(vt, vkids)
                    return vt
                }
                return g_m_ty_vec
            }
        }
        if r >= 0 && g_n_kind[r] == NK_PATH {
            let rsym: i64 = g_n_sym0[r]
            if mono_loc_find(rsym) < 0 {
                if rsym == SYM_VEC { return g_m_ty_vec }
                if rsym == SYM_BYTES { return g_m_ty_bytes }
                if rsym == SYM_STRVEC { return g_m_ty_strvec }
                if rsym == SYM_SB { return g_m_ty_sb }
                let tmod = mod_resolve_alias_sym(cur_mod, rsym)
                if tmod >= 0 {
                    let nid = mod_resolve_member_sym(tmod, msym)
                    if nid >= 0 && g_n_kind[nid] == NK_FN { return g_n_i1[nid] }
                    return -1
                }
                let en_by = g_m_enum_by_sym.get_or(rsym, -1)
                if en_by >= 0 { return mono_make_ty_path(rsym, g_n_start[e], g_n_end[e]) }
                let nid = mod_resolve_local_sym(cur_mod, rsym)
                if nid >= 0 && g_n_kind[nid] == NK_ENUM {
                    return mono_make_ty_path(rsym, g_n_start[e], g_n_end[e])
                }
                // Static method on concrete struct `S.new(...)`
                let smf = g_m_conc_impl_mth.get_or(mono_key(rsym, msym), -1)
                if smf >= 0 { return g_n_i1[smf] }
            }
        }
        let rty = mono_infer_expr_ty(r, cur_mod)
        if rty >= 0 {
            var rt = rty
            if g_n_kind[rt] == NK_TY_REF { rt = g_n_i1[rt] }
            if rt >= 0 && g_n_kind[rt] == NK_TY_PATH {
                let rs: i64 = g_n_sym1[rt]
                let mf = g_m_conc_impl_mth.get_or(mono_key(rs, msym), -1)
                if mf >= 0 { return g_n_i1[mf] }
                if rs == SYM_VEC && msym == SYM_POP && ast_clen(rt) > 0 { return ast_child(rt, 0) }
                if rs == SYM_STRVEC && (msym == SYM_GET || msym == SYM_POP) { return g_m_ty_str }
            }
            let cm = mono_mangle_ty(rty, cur_mod)
            let nsf = g_m_ns_mth_node.get_or(str.concat(cm, str.concat(".", sym_str(msym))), -1)
            if nsf >= 0 { return g_n_i1[nsf] }
        }
        // Standard method return hints
        let mfl = sym_flags(msym)
        if (mfl & SYMF_MTH_RET_INT) != 0 { return g_m_ty_i64 }
        if (mfl & SYMF_MTH_RET_BOOL) != 0 { return g_m_ty_bool }
        if (mfl & SYMF_MTH_RET_STR) != 0 { return g_m_ty_str }
        if (mfl & SYMF_MTH_RET_FLOAT) != 0 { return g_m_ty_f64 }
        return -1
    }

    if k == NK_CLOSURE {
        let n = ast_clen(e)
        var rty: i64 = g_n_i1[e]
        if rty < 0 {
            let mark = g_m_loc_sym.len()
            var i: i64 = 0
            while i < n {
                let p = ast_child(e, i)
                mono_loc_push(g_n_sym0[p], g_n_i1[p])
                i += 1
            }
            rty = mono_infer_expr_ty(g_n_i0[e], cur_mod)
            mono_loc_truncate(mark)
        }
        let id = ast_new_sym(NK_TY_FN, g_n_start[e], g_n_end[e], if rty >= 0 { mono_clone_ty_exact(rty) } else { g_m_ty_i64 }, 0, 0, 0, 0, 0)
        var pkids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n {
            let pt: i64 = g_n_i1[ast_child(e, i)]
            pkids.push(if pt >= 0 { mono_clone_ty_exact(pt) } else { g_m_ty_i64 })
            i += 1
        }
        ast_set_children(id, pkids)
        return id
    }
    -1
}

// ---------------------------------------------------------------------------
// Pattern Rewriting (for monomorphized enums & local type binding)
// ---------------------------------------------------------------------------
fn mono_bind_pat_types(pat: i64, ty: i64) {
    if pat < 0 { return }
    let pk: i64 = g_n_kind[pat]
    if pk == NK_PAT_IDENT {
        mono_loc_push(g_n_sym0[pat], ty)
        return
    }
    if pk == NK_PAT_TUPLE && ty >= 0 && g_n_kind[ty] == NK_TY_TUPLE {
        var i: i64 = 0
        while i < ast_clen(pat) && i < ast_clen(ty) {
            mono_bind_pat_types(ast_child(pat, i), ast_child(ty, i))
            i += 1
        }
    }
}

fn mono_find_enum_variant_node(enode: i64, mvar_sym: i64) -> i64 {
    if enode < 0 { return -1 }
    var i: i64 = 0
    while i < ast_clen(enode) {
        let v = ast_child(enode, i)
        if g_n_sym0[v] == mvar_sym { return v }
        i += 1
    }
    -1
}

// Clones & rewrites a pattern against `scr_ty`, populating `g_m_loc_*` and `g_m_wrap_*`.
fn mono_clone_pattern(pat: i64, scr_ty: i64, cur_mod: i64, snames: Vec, stys: Vec) -> i64 {
    if pat < 0 { return -1 }
    let pk: i64 = g_n_kind[pat]
    let st: i64 = g_n_start[pat]
    let en: i64 = g_n_end[pat]

    if pk == NK_PAT_WILD {
        return ast_new_sym(NK_PAT_WILD, st, en, 0, 0, 0, 0, SYM_UNDERSCORE, 0)
    }
    if pk == NK_PAT_LIT {
        let le = mono_clone_expr(g_n_i0[pat], cur_mod, snames, stys, -1)
        return ast_new_sym(NK_PAT_LIT, st, en, le, 0, 0, 0, 0, 0)
    }
    if pk == NK_PAT_RANGE {
        let lo = mono_clone_expr(g_n_i0[pat], cur_mod, snames, stys, -1)
        let hi = mono_clone_expr(g_n_i1[pat], cur_mod, snames, stys, -1)
        return ast_new_sym(NK_PAT_RANGE, st, en, lo, hi, g_n_i2[pat], 0, 0, 0)
    }
    if pk == NK_PAT_OR {
        let n = ast_clen(pat)
        let id = ast_new_sym(NK_PAT_OR, st, en, 0, 0, 0, 0, 0, 0)
        var kids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n { kids.push(mono_clone_pattern(ast_child(pat, i), scr_ty, cur_mod, snames, stys)); i += 1 }
        ast_set_children(id, kids)
        return id
    }
    if pk == NK_PAT_TUPLE {
        let n = ast_clen(pat)
        let id = ast_new_sym(NK_PAT_TUPLE, st, en, 0, 0, 0, 0, 0, 0)
        var kids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n {
            let ety = if scr_ty >= 0 && g_n_kind[scr_ty] == NK_TY_TUPLE && i < ast_clen(scr_ty) { ast_child(scr_ty, i) } else { -1 }
            kids.push(mono_clone_pattern(ast_child(pat, i), ety, cur_mod, snames, stys))
            i += 1
        }
        ast_set_children(id, kids)
        return id
    }

    if pk == NK_PAT_VARIANT || pk == NK_PAT_IDENT {
        let vsym: i64 = g_n_sym0[pat]
        let full_sym: i64 = if pk == NK_PAT_VARIANT { g_n_sym1[pat] } else { vsym }

        // Resolve target monomorphized enum from explicit pattern type args (`Maybe[i64].Some(v)`) OR from `scr_ty`
        var enum_sym: i64 = 0
        let pt_cnt = ast_targ_count(pat)
        if pk == NK_PAT_VARIANT && pt_cnt > 0 {
            let fs = sym_str(full_sym)
            let dot = str.find(fs, ".")
            if dot > 0 {
                let head_sym = sym_intern_str(str.slice(fs, 0, dot))
                var decl = mod_resolve_local_sym(cur_mod, head_sym)
                if decl < 0 {
                    // Handle `mod.Opt[T].Some(v)`
                    let tmod = mod_resolve_alias_sym(cur_mod, head_sym)
                    if tmod >= 0 {
                        let rest = str.slice(fs, dot + 1, str.len(fs))
                        let dot2 = str.find(rest, ".")
                        if dot2 > 0 {
                            decl = mod_resolve_member(tmod, str.slice(rest, 0, dot2))
                        }
                    }
                }
                if decl >= 0 && g_n_kind[decl] == NK_ENUM && g_m_gen_enums.contains(mono_key(g_n_mod[decl], g_n_sym0[decl])) {
                    var cargs = Vec.with_capacity(pt_cnt)
                    var ti: i64 = 0
                    while ti < pt_cnt {
                        cargs.push(mono_subst_ty(ast_targ_at(pat, ti), cur_mod, snames, stys))
                        ti += 1
                    }
                    enum_sym = mono_instantiate_enum(decl, cargs, cur_mod, st, en)
                }
            }
        }
        if enum_sym == 0 && scr_ty >= 0 {
            var st_ty = scr_ty
            if g_n_kind[st_ty] == NK_TY_REF { st_ty = g_n_i1[st_ty] }
            if st_ty >= 0 && g_n_kind[st_ty] == NK_TY_PATH {
                let cand: i64 = g_n_sym1[st_ty]
                if g_m_enum_by_sym.contains(cand) { enum_sym = cand }
            }
        }

        if enum_sym > 0 {
            let mvar_sym = g_m_enum_var_map.get_or(mono_key(enum_sym, vsym), 0)
            if mvar_sym > 0 {
                let enode = g_m_enum_by_sym.get_or(enum_sym, -1)
                let vnode = mono_find_enum_variant_node(enode, mvar_sym)
                let n = ast_clen(pat)
                let id = ast_new_sym(NK_PAT_VARIANT, st, en, 0, 0, 0, 0, mvar_sym, sym_concat_dot(enum_sym, mvar_sym))
                var kids = Vec.with_capacity(n)
                var i: i64 = 0
                while i < n {
                    let sub = ast_child(pat, i)
                    let fty = if vnode >= 0 && i < ast_clen(vnode) { g_n_i0[ast_child(vnode, i)] } else { -1 }
                    if g_n_kind[sub] == NK_PAT_IDENT && fty >= 0 && mono_is_struct_ty(fty, cur_mod) >= 0 {
                        // Wrap struct payload binding in `let v: S = __mbind_k` so checker & mir_lower keep `stype`!
                        let bsym: i64 = g_n_sym0[sub]
                        let tsym = mono_fresh_sym("__mbind_")
                        kids.push(ast_new_sym(NK_PAT_IDENT, g_n_start[sub], g_n_end[sub], g_n_i0[sub], 0, 0, 0, tsym, 0))
                        g_m_wrap_bsym.push(bsym)
                        g_m_wrap_tsym.push(tsym)
                        g_m_wrap_ty.push(mono_clone_ty_exact(fty))
                        mono_loc_push(bsym, fty)
                    } else {
                        kids.push(mono_clone_pattern(sub, fty, cur_mod, snames, stys))
                    }
                    i += 1
                }
                ast_set_children(id, kids)
                return id
            }
        }

        if pk == NK_PAT_IDENT {
            mono_loc_push(vsym, scr_ty)
            return ast_new_sym(NK_PAT_IDENT, st, en, g_n_i0[pat], 0, 0, 0, vsym, 0)
        }
        // Non-generic enum variant pattern: still bind payload types if known!
        let enode = mono_is_enum_ty(scr_ty, cur_mod)
        var vnode: i64 = -1
        if enode >= 0 { vnode = mono_find_enum_variant_node(enode, vsym) }
        let n = ast_clen(pat)
        let id = ast_new_sym(NK_PAT_VARIANT, st, en, 0, 0, 0, 0, vsym, full_sym)
        var kids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n {
            let fty = if vnode >= 0 && i < ast_clen(vnode) { g_n_i0[ast_child(vnode, i)] } else { -1 }
            kids.push(mono_clone_pattern(ast_child(pat, i), fty, cur_mod, snames, stys))
            i += 1
        }
        ast_set_children(id, kids)
        return id
    }
    ast_new_sym(pk, st, en, g_n_i0[pat], g_n_i1[pat], g_n_i2[pat], g_n_i3[pat], g_n_sym0[pat], g_n_sym1[pat])
}

fn mono_wrap_body_with_bindings(body: i64, wstart: i64, cur_mod: i64) -> i64 {
    let wend = g_m_wrap_bsym.len()
    if wend <= wstart { return body }
    let saved = g_cur_parse_mod
    g_cur_parse_mod = cur_mod
    let st: i64 = g_n_start[body]
    let en: i64 = g_n_end[body]
    var stmts = Vec.with_capacity(wend - wstart)
    var i: i64 = wstart
    while i < wend {
        let bsym: i64 = g_m_wrap_bsym[i]
        let tsym: i64 = g_m_wrap_tsym[i]
        let bty: i64 = g_m_wrap_ty[i]
        let pat = ast_new_sym(NK_PAT_IDENT, st, en, 0, 0, 0, 0, bsym, 0)
        let init_e = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, tsym, tsym)
        let let_s = ast_new_sym(NK_STMT_LET, st, en, bty, init_e, 0, pat, bsym, 0)
        stmts.push(let_s)
        i += 1
    }
    let blk = ast_new_sym(NK_BLOCK, st, en, body, 0, 0, 0, 0, 0)
    ast_set_children(blk, stmts)
    g_cur_parse_mod = saved
    blk
}

// ---------------------------------------------------------------------------
// Generic Call / Method Call Inference & Rewriting Helpers
// ---------------------------------------------------------------------------
fn mono_get_fn_param_ty(fn_node: i64, pidx: i64, skip_self: bool) -> i64 {
    var seen: i64 = 0
    var i: i64 = 0
    while i < ast_clen(fn_node) {
        let ch = ast_child(fn_node, i)
        if g_n_kind[ch] == NK_PARAM {
            if skip_self && g_n_i2[ch] != 0 { i += 1; continue }
            if seen == pidx { return g_n_i1[ch] }
            seen += 1
        }
        i += 1
    }
    -1
}

// Rewrite a generic function call `f[...](args...)` or `mod.f[...](args...)`.
fn mono_rewrite_gen_fn_call(
    e: i64, tmpl_fn: i64, explicit_holder: i64, cur_mod: i64, snames: Vec, stys: Vec, expected_ty: i64
) -> i64 {
    let st: i64 = g_n_start[e]
    let en: i64 = g_n_end[e]
    let tmod: i64 = g_n_mod[tmpl_fn]
    let gp_cnt = ast_gparam_count(tmpl_fn)
    let gp_st = ast_gparam_start(tmpl_fn)
    var pnames = Vec.with_capacity(gp_cnt)
    var bound = Vec.with_capacity(gp_cnt)
    var i: i64 = 0
    while i < gp_cnt {
        pnames.push(g_gp_name[gp_st + i])
        bound.push(-1)
        i += 1
    }

    // 1. Explicit type args if provided
    let et_cnt = if explicit_holder >= 0 { ast_targ_count(explicit_holder) } else { 0 }
    if et_cnt > 0 {
        i = 0
        while i < et_cnt && i < gp_cnt {
            bound[i] = mono_subst_ty(ast_targ_at(explicit_holder, i), cur_mod, snames, stys)
            i += 1
        }
    }

    // 2. Rewrite non-closure arguments first and unify with param types
    let nargs = ast_clen(e)
    var new_arg_vals = Vec.with_capacity(nargs)
    var new_arg_modes = Vec.with_capacity(nargs)
    var new_arg_labels = Vec.with_capacity(nargs)
    var arg_is_cl = Vec.with_capacity(nargs)
    i = 0
    while i < nargs {
        let arg = ast_child(e, i)
        let av: i64 = g_n_i0[arg]
        new_arg_modes.push(g_n_i1[arg])
        new_arg_labels.push(g_n_sym0[arg])
        if av >= 0 && g_n_kind[av] == NK_CLOSURE {
            new_arg_vals.push(-1)
            arg_is_cl.push(1)
        } else {
            let pty = mono_get_fn_param_ty(tmpl_fn, i, false)
            var exp_a: i64 = -1
            if pty >= 0 {
                if et_cnt == gp_cnt {
                    exp_a = mono_subst_ty(pty, tmod, pnames, bound)
                } else if !mono_ty_has_param(pty, pnames) {
                    exp_a = mono_subst_ty(pty, tmod, Vec.new(), Vec.new())
                }
            }
            let nav = mono_clone_expr(av, cur_mod, snames, stys, exp_a)
            new_arg_vals.push(nav)
            arg_is_cl.push(0)
            if pty >= 0 {
                let aty = mono_infer_expr_ty(nav, cur_mod)
                if aty >= 0 {
                    let _ = mono_unify_ty(pty, aty, tmod, cur_mod, pnames, mut bound)
                }
            }
        }
        i += 1
    }

    // 3. Rewrite closure arguments with already-known param types, then unify closure return type!
    i = 0
    while i < nargs {
        if arg_is_cl[i] != 0 {
            let av: i64 = g_n_i0[ast_child(e, i)]
            let pty = mono_get_fn_param_ty(tmpl_fn, i, false)
            var exp_cl: i64 = -1
            if pty >= 0 && g_n_kind[pty] == NK_TY_FN {
                // Build partial subst from already-bound params
                var kn = Vec.with_capacity(gp_cnt)
                var kt = Vec.with_capacity(gp_cnt)
                var gi: i64 = 0
                while gi < gp_cnt {
                    if bound[gi] >= 0 { kn.push(pnames[gi]); kt.push(bound[gi]) }
                    gi += 1
                }
                let np = ast_clen(pty)
                let cty = ast_new_sym(NK_TY_FN, st, en, -1, 0, 0, 0, 0, 0)
                var ckids = Vec.with_capacity(np)
                var pi: i64 = 0
                while pi < np {
                    let cp = ast_child(pty, pi)
                    if !mono_ty_has_param(cp, pnames) || kn.len() > 0 {
                        let sub_cp = mono_subst_ty(cp, tmod, kn, kt)
                        ckids.push(if !mono_ty_has_param(sub_cp, pnames) { sub_cp } else { -1 })
                    } else {
                        ckids.push(-1)
                    }
                    pi += 1
                }
                ast_set_children(cty, ckids)
                exp_cl = cty
            }
            let nav = mono_clone_expr(av, cur_mod, snames, stys, exp_cl)
            new_arg_vals[i] = nav
            if pty >= 0 {
                let aty = mono_infer_expr_ty(nav, cur_mod)
                if aty >= 0 {
                    let _ = mono_unify_ty(pty, aty, tmod, cur_mod, pnames, mut bound)
                }
            }
        }
        i += 1
    }

    // 4. Unify return type against `expected_ty` for any remaining unbound type param
    if expected_ty >= 0 && g_n_i1[tmpl_fn] >= 0 {
        let _ = mono_unify_ty(g_n_i1[tmpl_fn], expected_ty, tmod, cur_mod, pnames, mut bound)
    }

    // 5. Verify all type params inferred
    var all_ok = true
    i = 0
    while i < gp_cnt {
        if bound[i] < 0 {
            diag_error(
                "type_inference",
                str.concat("cannot infer type parameter `", str.concat(sym_str(pnames[i]), str.concat("` for `", str.concat(sym_str(g_n_sym0[tmpl_fn]), "`")))),
                st, en,
                "specify explicit type arguments like `f[i64](...)`"
            )
            all_ok = false
        }
        i += 1
    }
    if !all_ok { return ast_new_sym(NK_LIT_INT, st, en, 0, 0, 0, 0, 0, 0) }

    // 6. Instantiate concrete function
    let cfn_sym = mono_instantiate_fn(tmpl_fn, bound, cur_mod, st, en)
    let cfn_node = g_m_fn_by_sym.get_or(cfn_sym, -1)

    // 7. Build concrete NK_CALL (applying `dyn Trait` coercion to args if needed)
    let saved = g_cur_parse_mod
    g_cur_parse_mod = cur_mod
    let cal = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, cfn_sym, cfn_sym)
    var akids = Vec.with_capacity(nargs)
    i = 0
    while i < nargs {
        var av: i64 = new_arg_vals[i]
        if cfn_node >= 0 {
            let cpt = mono_get_fn_param_ty(cfn_node, i, false)
            av = mono_maybe_coerce_dyn(av, cpt, cur_mod)
        }
        akids.push(ast_new_sym(NK_ARG, g_n_start[av], g_n_end[av], av, new_arg_modes[i], 0, 0, new_arg_labels[i], 0))
        i += 1
    }
    let call = ast_new_sym(NK_CALL, st, en, cal, 0, 0, 0, 0, 0)
    ast_set_children(call, akids)
    g_cur_parse_mod = saved
    call
}

// Rewrite a generic method call on a concrete struct receiver (`b.map_val[U](f)`).
fn mono_rewrite_gen_method_call(
    e: i64, new_recv: i64, gm_idx: i64, cur_mod: i64, snames: Vec, stys: Vec, expected_ty: i64
) -> i64 {
    let st: i64 = g_n_start[e]
    let en: i64 = g_n_end[e]
    let tmpl_fn: i64 = g_m_gm_fn[gm_idx]
    let mmod: i64 = g_m_gm_mod[gm_idx]
    let owner_sym: i64 = g_m_gm_owner[gm_idx]
    let base_st: i64 = g_m_gm_sub_st[gm_idx]
    let base_len: i64 = g_m_gm_sub_len[gm_idx]

    let gp_cnt = ast_gparam_count(tmpl_fn)
    let gp_st = ast_gparam_start(tmpl_fn)
    var pnames = Vec.with_capacity(gp_cnt)
    var bound = Vec.with_capacity(gp_cnt)
    var i: i64 = 0
    while i < gp_cnt {
        pnames.push(g_gp_name[gp_st + i])
        bound.push(-1)
        i += 1
    }

    // Pre-bound enclosing `impl[T]` substitutions
    var enc_names = Vec.with_capacity(base_len)
    var enc_tys = Vec.with_capacity(base_len)
    i = 0
    while i < base_len {
        enc_names.push(g_m_sub_names[base_st + i])
        enc_tys.push(g_m_sub_tys[base_st + i])
        i += 1
    }

    // 1. Explicit type args on method call (`b.map_val[str](...)`)
    let et_cnt = ast_targ_count(e)
    if et_cnt > 0 {
        i = 0
        while i < et_cnt && i < gp_cnt {
            bound[i] = mono_subst_ty(ast_targ_at(e, i), cur_mod, snames, stys)
            i += 1
        }
    }

    let nargs = ast_clen(e)
    var new_arg_vals = Vec.with_capacity(nargs)
    var new_arg_modes = Vec.with_capacity(nargs)
    var new_arg_labels = Vec.with_capacity(nargs)
    var arg_is_cl = Vec.with_capacity(nargs)

    // 2. Non-closure args
    i = 0
    while i < nargs {
        let arg = ast_child(e, i)
        let av: i64 = g_n_i0[arg]
        new_arg_modes.push(g_n_i1[arg])
        new_arg_labels.push(g_n_sym0[arg])
        if av >= 0 && g_n_kind[av] == NK_CLOSURE {
            new_arg_vals.push(-1)
            arg_is_cl.push(1)
        } else {
            let raw_pty = mono_get_fn_param_ty(tmpl_fn, i, true)
            let pty = if raw_pty >= 0 { mono_subst_ty(raw_pty, mmod, enc_names, enc_tys) } else { -1 }
            let nav = mono_clone_expr(av, cur_mod, snames, stys, -1)
            new_arg_vals.push(nav)
            arg_is_cl.push(0)
            if pty >= 0 {
                let aty = mono_infer_expr_ty(nav, cur_mod)
                if aty >= 0 {
                    let _ = mono_unify_ty(pty, aty, mmod, cur_mod, pnames, mut bound)
                }
            }
        }
        i += 1
    }

    // 3. Closure args with enclosing `T` + known `U` propagated into closure params!
    i = 0
    while i < nargs {
        if arg_is_cl[i] != 0 {
            let av: i64 = g_n_i0[ast_child(e, i)]
            let raw_pty = mono_get_fn_param_ty(tmpl_fn, i, true)
            var exp_cl: i64 = -1
            if raw_pty >= 0 && g_n_kind[raw_pty] == NK_TY_FN {
                var kn = Vec.with_capacity(base_len + gp_cnt)
                var kt = Vec.with_capacity(base_len + gp_cnt)
                var gi: i64 = 0
                while gi < base_len { kn.push(enc_names[gi]); kt.push(enc_tys[gi]); gi += 1 }
                gi = 0
                while gi < gp_cnt {
                    if bound[gi] >= 0 { kn.push(pnames[gi]); kt.push(bound[gi]) }
                    gi += 1
                }
                let np = ast_clen(raw_pty)
                let cty = ast_new_sym(NK_TY_FN, st, en, -1, 0, 0, 0, 0, 0)
                var ckids = Vec.with_capacity(np)
                var pi: i64 = 0
                while pi < np {
                    let sub_cp = mono_subst_ty(ast_child(raw_pty, pi), mmod, kn, kt)
                    ckids.push(if !mono_ty_has_param(sub_cp, pnames) { sub_cp } else { -1 })
                    pi += 1
                }
                ast_set_children(cty, ckids)
                exp_cl = cty
            }
            let nav = mono_clone_expr(av, cur_mod, snames, stys, exp_cl)
            new_arg_vals[i] = nav
            if raw_pty >= 0 {
                let pty = mono_subst_ty(raw_pty, mmod, enc_names, enc_tys)
                let aty = mono_infer_expr_ty(nav, cur_mod)
                if aty >= 0 {
                    let _ = mono_unify_ty(pty, aty, mmod, cur_mod, pnames, mut bound)
                }
            }
        }
        i += 1
    }

    // 4. Unify return type against `expected_ty` if needed
    if expected_ty >= 0 && g_n_i1[tmpl_fn] >= 0 {
        let _ = mono_unify_ty(g_n_i1[tmpl_fn], expected_ty, mmod, cur_mod, pnames, mut bound)
    }

    var all_ok = true
    i = 0
    while i < gp_cnt {
        if bound[i] < 0 {
            diag_error(
                "type_inference",
                str.concat("cannot infer type parameter `", str.concat(sym_str(pnames[i]), str.concat("` for method `", str.concat(sym_str(g_n_sym0[tmpl_fn]), "`")))),
                st, en,
                "specify explicit type arguments like `.method[i64](...)`"
            )
            all_ok = false
        }
        i += 1
    }
    if !all_ok { return ast_new_sym(NK_LIT_INT, st, en, 0, 0, 0, 0, 0, 0) }

    let cmth_sym = mono_instantiate_gen_method(gm_idx, bound, cur_mod, st, en)
    let cmf = g_m_conc_impl_mth.get_or(mono_key(owner_sym, cmth_sym), -1)

    let saved = g_cur_parse_mod
    g_cur_parse_mod = cur_mod
    var akids = Vec.with_capacity(nargs)
    i = 0
    while i < nargs {
        var av: i64 = new_arg_vals[i]
        if cmf >= 0 {
            let cpt = mono_get_fn_param_ty(cmf, i, true)
            av = mono_maybe_coerce_dyn(av, cpt, cur_mod)
        }
        akids.push(ast_new_sym(NK_ARG, g_n_start[av], g_n_end[av], av, new_arg_modes[i], 0, 0, new_arg_labels[i], 0))
        i += 1
    }
    let mc = ast_new_sym(NK_METHOD_CALL, st, en, new_recv, 0, 0, 0, cmth_sym, 0)
    ast_set_children(mc, akids)
    g_cur_parse_mod = saved
    mc
}

// ---------------------------------------------------------------------------
// Deep AST Cloning & Rewriting (Statements, Blocks, Expressions, Views)
// ---------------------------------------------------------------------------
fn mono_clone_view_node(vn: i64, cur_mod: i64, snames: Vec, stys: Vec) -> i64 {
    if vn < 0 { return -1 }
    let k: i64 = g_n_kind[vn]
    let st: i64 = g_n_start[vn]
    let en: i64 = g_n_end[vn]
    if k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP || k == NK_VNODE_CODE {
        return ast_new_sym(k, st, en, mono_clone_expr(g_n_i0[vn], cur_mod, snames, stys, -1), 0, 0, 0, 0, 0)
    }
    if k == NK_VNODE_STMT {
        var dummy_extra = Vec.with_capacity(1)
        let ns = mono_clone_stmt(g_n_i0[vn], cur_mod, snames, stys, mut dummy_extra)
        return ast_new_sym(NK_VNODE_STMT, st, en, ns, 0, 0, 0, 0, 0)
    }
    if k == NK_VATTR {
        let av: i64 = g_n_i0[vn]
        let nav = if av >= 0 { mono_clone_expr(av, cur_mod, snames, stys, -1) } else { -1 }
        return ast_new_sym(NK_VATTR, st, en, nav, 0, 0, 0, g_n_sym0[vn], 0)
    }
    if k == NK_VNODE_ELEM {
        let cls: i64 = g_n_i1[vn]
        let ncls = if cls >= 0 { mono_clone_expr(cls, cur_mod, snames, stys, -1) } else { -1 }
        let id = ast_new_sym(NK_VNODE_ELEM, st, en, g_n_i0[vn], ncls, 0, 0, g_n_sym0[vn], g_n_sym1[vn])
        let n = ast_clen(vn)
        var kids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n { kids.push(mono_clone_view_node(ast_child(vn, i), cur_mod, snames, stys)); i += 1 }
        ast_set_children(id, kids)
        return id
    }
    if k == NK_VNODE_IF {
        let cond = mono_clone_expr(g_n_i0[vn], cur_mod, snames, stys, -1)
        let id = ast_new_sym(NK_VNODE_IF, st, en, cond, g_n_i1[vn], 0, 0, 0, 0)
        let n = ast_clen(vn)
        var kids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n { kids.push(mono_clone_view_node(ast_child(vn, i), cur_mod, snames, stys)); i += 1 }
        ast_set_children(id, kids)
        return id
    }
    if k == NK_VNODE_FOR {
        let iter = mono_clone_expr(g_n_i0[vn], cur_mod, snames, stys, -1)
        let mark = g_m_loc_sym.len()
        mono_loc_push(g_n_sym0[vn], -1)
        let id = ast_new_sym(NK_VNODE_FOR, st, en, iter, g_n_i1[vn], 0, 0, g_n_sym0[vn], 0)
        let n = ast_clen(vn)
        var kids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n { kids.push(mono_clone_view_node(ast_child(vn, i), cur_mod, snames, stys)); i += 1 }
        ast_set_children(id, kids)
        mono_loc_truncate(mark)
        return id
    }
    ast_new_sym(k, st, en, g_n_i0[vn], g_n_i1[vn], g_n_i2[vn], g_n_i3[vn], g_n_sym0[vn], g_n_sym1[vn])
}

fn mono_tuple_has_struct_elem(ty: i64, cur_mod: i64) -> bool {
    if ty < 0 || g_n_kind[ty] != NK_TY_TUPLE { return false }
    var i: i64 = 0
    while i < ast_clen(ty) {
        if mono_is_struct_ty(ast_child(ty, i), cur_mod) >= 0 { return true }
        i += 1
    }
    false
}

fn mono_clone_stmt(s: i64, cur_mod: i64, snames: Vec, stys: Vec, mut extra_stmts: Vec) -> i64 {
    if s < 0 { return -1 }
    let k: i64 = g_n_kind[s]
    let st: i64 = g_n_start[s]
    let en: i64 = g_n_end[s]

    if k == NK_STMT_LET || k == NK_STMT_VAR {
        let orig_ty: i64 = g_n_i0[s]
        let new_ty = if orig_ty >= 0 { mono_subst_ty(orig_ty, cur_mod, snames, stys) } else { -1 }
        let orig_init: i64 = g_n_i1[s]
        var new_init: i64 = -1
        if orig_init >= 0 {
            new_init = mono_clone_expr(orig_init, cur_mod, snames, stys, new_ty)
            new_init = mono_maybe_coerce_dyn(new_init, new_ty, cur_mod)
        }
        let var_ty = if new_ty >= 0 { new_ty } else { mono_infer_expr_ty(new_init, cur_mod) }
        let pat: i64 = g_n_i3[s]
        let bsym: i64 = g_n_sym0[s]

        // Tuple destructuring with a struct element: expand to `let __mtup = init; let a: T0 = __mtup.0; ...`
        // so `mir_lower` preserves `stype` on destructured struct locals!
        if pat >= 0 && g_n_kind[pat] == NK_PAT_TUPLE && var_ty >= 0 && mono_tuple_has_struct_elem(var_ty, cur_mod) {
            var all_ident = true
            var pi: i64 = 0
            while pi < ast_clen(pat) {
                let sp = ast_child(pat, pi)
                if g_n_kind[sp] != NK_PAT_IDENT && g_n_kind[sp] != NK_PAT_WILD { all_ident = false; break }
                pi += 1
            }
            if all_ident && ast_clen(pat) == ast_clen(var_ty) {
                let tsym = mono_fresh_sym("__mtup_")
                let tpat = ast_new_sym(NK_PAT_IDENT, st, en, 0, 0, 0, 0, tsym, 0)
                let first_s = ast_new_sym(NK_STMT_LET, st, en, mono_clone_ty_exact(var_ty), new_init, 0, tpat, tsym, 0)
                pi = 0
                while pi < ast_clen(pat) {
                    let sp = ast_child(pat, pi)
                    let ety = ast_child(var_ty, pi)
                    if g_n_kind[sp] == NK_PAT_IDENT {
                        let esym: i64 = g_n_sym0[sp]
                        let is_mut_p: i64 = g_n_i0[sp]
                        let sk = if k == NK_STMT_VAR || is_mut_p != 0 { NK_STMT_VAR } else { NK_STMT_LET }
                        let base_p = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, tsym, tsym)
                        let fa = ast_new_sym(NK_FIELD_ACCESS, st, en, base_p, 0, 0, 0, sym_intern_str(str.from_i64(pi)), 0)
                        let npat = ast_new_sym(NK_PAT_IDENT, g_n_start[sp], g_n_end[sp], is_mut_p, 0, 0, 0, esym, 0)
                        extra_stmts.push(ast_new_sym(sk, g_n_start[sp], g_n_end[sp], mono_clone_ty_exact(ety), fa, 0, npat, esym, 0))
                        mono_loc_push(esym, ety)
                    }
                    pi += 1
                }
                return first_s
            }
        }

        let new_pat = if pat >= 0 { mono_clone_pattern(pat, var_ty, cur_mod, snames, stys) } else { -1 }
        if pat < 0 && bsym > 0 { mono_loc_push(bsym, var_ty) }
        return ast_new_sym(k, st, en, new_ty, new_init, g_n_i2[s], new_pat, bsym, 0)
    }

    if k == NK_STMT_EXPR {
        return ast_new_sym(NK_STMT_EXPR, st, en, mono_clone_expr(g_n_i0[s], cur_mod, snames, stys, -1), 0, 0, 0, 0, 0)
    }
    if k == NK_STMT_DEFER {
        return ast_new_sym(NK_STMT_DEFER, st, en, mono_clone_expr(g_n_i0[s], cur_mod, snames, stys, -1), g_n_i1[s], 0, 0, 0, 0)
    }
    if k == NK_STMT_CHECK || k == NK_STMT_ASSERT {
        let c = mono_clone_expr(g_n_i0[s], cur_mod, snames, stys, -1)
        let e2: i64 = g_n_i1[s]
        let ne2 = if e2 >= 0 { mono_clone_expr(e2, cur_mod, snames, stys, -1) } else { -1 }
        return ast_new_sym(k, st, en, c, ne2, 0, 0, 0, 0)
    }
    ast_new_sym(k, st, en, g_n_i0[s], g_n_i1[s], g_n_i2[s], g_n_i3[s], g_n_sym0[s], g_n_sym1[s])
}

fn mono_clone_block(blk: i64, cur_mod: i64, snames: Vec, stys: Vec, expected_ty: i64) -> i64 {
    if blk < 0 { return -1 }
    let mark = g_m_loc_sym.len()
    let n = ast_clen(blk)
    var skids = Vec.with_capacity(n + 2)
    var i: i64 = 0
    while i < n {
        var extra = Vec.with_capacity(2)
        let ns = mono_clone_stmt(ast_child(blk, i), cur_mod, snames, stys, mut extra)
        skids.push(ns)
        var ei: i64 = 0
        while ei < extra.len() { skids.push(extra[ei]); ei += 1 }
        i += 1
    }
    let tail: i64 = g_n_i0[blk]
    var ntail: i64 = -1
    if tail >= 0 {
        ntail = mono_clone_expr(tail, cur_mod, snames, stys, expected_ty)
        ntail = mono_maybe_coerce_dyn(ntail, expected_ty, cur_mod)
    }
    mono_loc_truncate(mark)
    let id = ast_new_sym(NK_BLOCK, g_n_start[blk], g_n_end[blk], ntail, 0, 0, 0, 0, 0)
    ast_set_children(id, skids)
    id
}

fn mono_clone_expr(e: i64, cur_mod: i64, snames: Vec, stys: Vec, expected_ty: i64) -> i64 {
    if e < 0 { return -1 }
    let k: i64 = g_n_kind[e]
    let st: i64 = g_n_start[e]
    let en: i64 = g_n_end[e]

    // Literals (fast path)
    if k >= NK_LIT_INT && k <= NK_LIT_TAGSTR {
        return ast_new_sym(k, st, en, g_n_i0[e], g_n_i1[e], g_n_i2[e], g_n_i3[e], g_n_sym0[e], g_n_sym1[e])
    }

    if k == NK_INTERP_STR {
        let n = ast_clen(e)
        let id = ast_new_sym(NK_INTERP_STR, st, en, 0, 0, 0, 0, 0, 0)
        var kids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n { kids.push(mono_clone_expr(ast_child(e, i), cur_mod, snames, stys, -1)); i += 1 }
        ast_set_children(id, kids)
        return id
    }

    if k == NK_PATH {
        var sym: i64 = g_n_sym0[e]
        // Inside non-struct `impl` lowered to free fn, rewrite `self` -> `__dself`
        if g_m_has_self_sym != 0 && sym == SYM_SELF {
            return ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, MSYM_SELF_TMP, MSYM_SELF_TMP)
        }
        // `Self` path in expression (e.g. `Self.new()`)
        if sym == SYM_SELF_UPPER {
            let sub = mono_sub_lookup(SYM_SELF_UPPER, snames, stys)
            if sub >= 0 && g_n_kind[sub] == NK_TY_PATH {
                let ss: i64 = g_n_sym1[sub]
                return ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, ss, ss)
            }
        }
        // Shorthand nullary variant `.None` when `expected_ty` is a monomorphized enum!
        if expected_ty >= 0 && g_n_kind[expected_ty] == NK_TY_PATH && mono_loc_find(sym) < 0 {
            let esym: i64 = g_n_sym1[expected_ty]
            let mvar = g_m_enum_var_map.get_or(mono_key(esym, sym), 0)
            if mvar > 0 {
                let b = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, esym, esym)
                return ast_new_sym(NK_FIELD_ACCESS, st, en, b, 0, 0, 0, mvar, 0)
            }
        }
        return ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, sym, g_n_sym1[e])
    }

    if k == NK_BLOCK { return mono_clone_block(e, cur_mod, snames, stys, expected_ty) }

    if k == NK_UNARY {
        let inner = mono_clone_expr(g_n_i1[e], cur_mod, snames, stys, -1)
        return ast_new_sym(NK_UNARY, st, en, g_n_i0[e], inner, 0, 0, 0, 0)
    }

    if k == NK_BINARY {
        let l = mono_clone_expr(g_n_i1[e], cur_mod, snames, stys, -1)
        let r = mono_clone_expr(g_n_i2[e], cur_mod, snames, stys, -1)
        return ast_new_sym(NK_BINARY, st, en, g_n_i0[e], l, r, 0, 0, 0)
    }

    if k == NK_ASSIGN {
        let tgt = mono_clone_expr(g_n_i1[e], cur_mod, snames, stys, -1)
        let tgt_ty = mono_infer_expr_ty(tgt, cur_mod)
        var val = mono_clone_expr(g_n_i2[e], cur_mod, snames, stys, tgt_ty)
        if g_n_i0[e] == AOP_ASSIGN { val = mono_maybe_coerce_dyn(val, tgt_ty, cur_mod) }
        return ast_new_sym(NK_ASSIGN, st, en, g_n_i0[e], tgt, val, 0, 0, 0)
    }

    if k == NK_RANGE {
        let a = if g_n_i0[e] >= 0 { mono_clone_expr(g_n_i0[e], cur_mod, snames, stys, -1) } else { -1 }
        let b = if g_n_i1[e] >= 0 { mono_clone_expr(g_n_i1[e], cur_mod, snames, stys, -1) } else { -1 }
        return ast_new_sym(NK_RANGE, st, en, a, b, g_n_i2[e], 0, 0, 0)
    }

    if k == NK_CAST {
        let orig_ty: i64 = g_n_i1[e]
        let inner = mono_clone_expr(g_n_i0[e], cur_mod, snames, stys, -1)
        // Explicit `expr as dyn Trait`!
        if orig_ty >= 0 && ast_is_dyn_ty(orig_ty) {
            let tn = mono_resolve_trait_in(cur_mod, g_n_sym0[orig_ty])
            if tn >= 0 {
                let dsym = mono_ensure_dyn_struct(tn)
                let dty = mono_make_ty_path(dsym, st, en)
                let coerced = mono_maybe_coerce_dyn(inner, dty, cur_mod)
                return coerced
            }
        }
        let nty = mono_subst_ty(orig_ty, cur_mod, snames, stys)
        return ast_new_sym(NK_CAST, st, en, inner, nty, 0, 0, 0, 0)
    }

    if k == NK_INDEX {
        let base = mono_clone_expr(g_n_i0[e], cur_mod, snames, stys, -1)
        let idx: i64 = g_n_i1[e]
        // `Vec[T].new()` stores `NK_TY_*` directly in `g_n_i1[e]`!
        if idx >= 0 && g_n_kind[idx] >= NK_TY_PATH && g_n_kind[idx] <= NK_TY_REFINED {
            let nty = mono_subst_ty(idx, cur_mod, snames, stys)
            return ast_new_sym(NK_INDEX, st, en, base, nty, 0, 0, 0, 0)
        }
        let nidx = mono_clone_expr(idx, cur_mod, snames, stys, -1)
        return ast_new_sym(NK_INDEX, st, en, base, nidx, 0, 0, 0, 0)
    }

    if k == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[e]
        let fsym: i64 = g_n_sym0[e]
        // Generic enum nullary variant: `Maybe[i64].None` or `Maybe.None` or `mod.Maybe[i64].None`
        if base >= 0 && (g_n_kind[base] == NK_PATH || g_n_kind[base] == NK_FIELD_ACCESS) {
            var decl: i64 = -1
            if g_n_kind[base] == NK_PATH && mono_loc_find(g_n_sym0[base]) < 0 {
                decl = mod_resolve_local_sym(cur_mod, g_n_sym0[base])
            } else if g_n_kind[base] == NK_FIELD_ACCESS && g_n_kind[g_n_i0[base]] == NK_PATH {
                let tmod = mod_resolve_alias_sym(cur_mod, g_n_sym0[g_n_i0[base]])
                if tmod >= 0 { decl = mod_resolve_member_sym(tmod, g_n_sym0[base]) }
            }
            if decl >= 0 && g_n_kind[decl] == NK_ENUM && g_m_gen_enums.contains(mono_key(g_n_mod[decl], g_n_sym0[decl])) {
                let gp_cnt = ast_gparam_count(decl)
                let gp_st = ast_gparam_start(decl)
                var cargs = Vec.with_capacity(gp_cnt)
                let et_cnt = ast_targ_count(base)
                if et_cnt > 0 {
                    var ti: i64 = 0
                    while ti < et_cnt {
                        cargs.push(mono_subst_ty(ast_targ_at(base, ti), cur_mod, snames, stys))
                        ti += 1
                    }
                } else if expected_ty >= 0 {
                    var pnames = Vec.with_capacity(gp_cnt)
                    var bound = Vec.with_capacity(gp_cnt)
                    var gi: i64 = 0
                    while gi < gp_cnt { pnames.push(g_gp_name[gp_st + gi]); bound.push(-1); gi += 1 }
                    let pat_e = ast_new_sym(NK_TY_PATH, st, en, 0, 0, 0, 0, g_n_sym0[decl], g_n_sym0[decl])
                    var pk = Vec.with_capacity(gp_cnt)
                    gi = 0
                    while gi < gp_cnt { pk.push(mono_make_ty_path(pnames[gi], st, en)); gi += 1 }
                    ast_set_children(pat_e, pk)
                    let _ = mono_unify_ty(pat_e, expected_ty, g_n_mod[decl], cur_mod, pnames, mut bound)
                    gi = 0
                    while gi < gp_cnt { if bound[gi] >= 0 { cargs.push(bound[gi]) }; gi += 1 }
                }
                if cargs.len() == gp_cnt {
                    let csym = mono_instantiate_enum(decl, cargs, cur_mod, st, en)
                    let mvar = g_m_enum_var_map.get_or(mono_key(csym, fsym), fsym)
                    let nb = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, csym, csym)
                    return ast_new_sym(NK_FIELD_ACCESS, st, en, nb, 0, 0, 0, mvar, 0)
                }
                diag_error(
                    "type_inference",
                    str.concat("cannot infer type arguments for generic enum `", str.concat(sym_str(g_n_sym0[decl]), "`")),
                    st, en,
                    "specify explicit type arguments like `Maybe[i64].None`"
                )
            }
        }
        let nbase = mono_clone_expr(base, cur_mod, snames, stys, -1)
        return ast_new_sym(NK_FIELD_ACCESS, st, en, nbase, 0, 0, 0, fsym, 0)
    }

    if k == NK_STRUCT_LIT {
        var ssym: i64 = g_n_sym0[e]
        let msym: i64 = g_n_sym1[e]
        // `Self { ... }` inside generic `impl` or default trait method
        if ssym == SYM_SELF_UPPER && msym == 0 {
            let sub = mono_sub_lookup(SYM_SELF_UPPER, snames, stys)
            if sub >= 0 && g_n_kind[sub] == NK_TY_PATH {
                ssym = g_n_sym1[sub]
            }
        }
        var decl: i64 = -1
        if msym > 0 {
            let tmod = mod_resolve_alias_sym(cur_mod, msym)
            if tmod >= 0 { decl = mod_resolve_member_sym(tmod, ssym) }
        } else {
            decl = mod_resolve_local_sym(cur_mod, ssym)
        }

        // Generic struct literal: `Box[i64] { val: 42 }` OR inferred `Box { val: 42 }`!
        if decl >= 0 && g_n_kind[decl] == NK_STRUCT && g_m_gen_structs.contains(mono_key(g_n_mod[decl], g_n_sym0[decl])) {
            let tmod: i64 = g_n_mod[decl]
            let gp_cnt = ast_gparam_count(decl)
            let gp_st = ast_gparam_start(decl)
            var pnames = Vec.with_capacity(gp_cnt)
            var bound = Vec.with_capacity(gp_cnt)
            var i: i64 = 0
            while i < gp_cnt { pnames.push(g_gp_name[gp_st + i]); bound.push(-1); i += 1 }

            let et_cnt = ast_targ_count(e)
            if et_cnt > 0 {
                i = 0
                while i < et_cnt && i < gp_cnt {
                    bound[i] = mono_subst_ty(ast_targ_at(e, i), cur_mod, snames, stys)
                    i += 1
                }
            } else if expected_ty >= 0 {
                let pat_s = ast_new_sym(NK_TY_PATH, st, en, 0, 0, 0, 0, g_n_sym0[decl], g_n_sym0[decl])
                var pk = Vec.with_capacity(gp_cnt)
                i = 0
                while i < gp_cnt { pk.push(mono_make_ty_path(pnames[i], st, en)); i += 1 }
                ast_set_children(pat_s, pk)
                let _ = mono_unify_ty(pat_s, expected_ty, tmod, cur_mod, pnames, mut bound)
            }

            let nf = ast_clen(e)
            var fvals = Vec.with_capacity(nf)
            var fsyms = Vec.with_capacity(nf)
            i = 0
            while i < nf {
                let ch = ast_child(e, i)
                let fsym: i64 = g_n_sym0[ch]
                fsyms.push(fsym)
                let raw_fty = mono_find_struct_field_ty(decl, fsym)
                var exp_f: i64 = -1
                if raw_fty >= 0 && et_cnt == gp_cnt {
                    exp_f = mono_subst_ty(raw_fty, tmod, pnames, bound)
                }
                let nv = mono_clone_expr(g_n_i0[ch], cur_mod, snames, stys, exp_f)
                fvals.push(nv)
                if raw_fty >= 0 {
                    let vty = mono_infer_expr_ty(nv, cur_mod)
                    if vty >= 0 {
                        let _ = mono_unify_ty(raw_fty, vty, tmod, cur_mod, pnames, mut bound)
                    }
                }
                i += 1
            }

            var all_ok = true
            i = 0
            while i < gp_cnt {
                if bound[i] < 0 {
                    diag_error(
                        "type_inference",
                        str.concat("cannot infer type parameter `", str.concat(sym_str(pnames[i]), str.concat("` for struct `", str.concat(sym_str(g_n_sym0[decl]), "`")))),
                        st, en,
                        "specify explicit type arguments like `Box[i64] { ... }`"
                    )
                    all_ok = false
                }
                i += 1
            }
            if !all_ok { return ast_new_sym(NK_LIT_INT, st, en, 0, 0, 0, 0, 0, 0) }

            let csym = mono_instantiate_struct(decl, bound, cur_mod, st, en)
            let cnode = g_m_struct_by_sym.get_or(csym, -1)
            let id = ast_new_sym(NK_STRUCT_LIT, st, en, 0, 0, 0, 0, csym, 0)
            var kids = Vec.with_capacity(nf)
            i = 0
            while i < nf {
                var fv: i64 = fvals[i]
                if cnode >= 0 {
                    let cfty = mono_find_struct_field_ty(cnode, fsyms[i])
                    fv = mono_maybe_coerce_dyn(fv, cfty, cur_mod)
                }
                let orig_ch = ast_child(e, i)
                kids.push(ast_new_sym(NK_ARG, g_n_start[orig_ch], g_n_end[orig_ch], fv, 0, 0, 0, fsyms[i], 0))
                i += 1
            }
            ast_set_children(id, kids)
            return id
        }

        // Concrete struct literal (still propagate field expected types for `dyn Trait` / `Maybe.None`!)
        let snode = if decl >= 0 && g_n_kind[decl] == NK_STRUCT { decl } else { g_m_struct_by_sym.get_or(ssym, -1) }
        let nf = ast_clen(e)
        let id = ast_new_sym(NK_STRUCT_LIT, st, en, 0, 0, 0, 0, ssym, msym)
        var kids = Vec.with_capacity(nf)
        var i: i64 = 0
        while i < nf {
            let ch = ast_child(e, i)
            let fsym: i64 = g_n_sym0[ch]
            let fty = if snode >= 0 { mono_find_struct_field_ty(snode, fsym) } else { -1 }
            var fv = mono_clone_expr(g_n_i0[ch], cur_mod, snames, stys, fty)
            fv = mono_maybe_coerce_dyn(fv, fty, cur_mod)
            kids.push(ast_new_sym(NK_ARG, g_n_start[ch], g_n_end[ch], fv, g_n_i1[ch], 0, 0, fsym, 0))
            i += 1
        }
        ast_set_children(id, kids)
        return id
    }

    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        let nargs = ast_clen(e)

        // `sizeof(T)` / `alignof(T)` inside generic function!
        if cal >= 0 && g_n_kind[cal] == NK_PATH && (g_n_sym0[cal] == SYM_SIZEOF || g_n_sym0[cal] == SYM_ALIGNOF) && nargs == 1 {
            let a0: i64 = g_n_i0[ast_child(e, 0)]
            if a0 >= 0 && g_n_kind[a0] == NK_PATH {
                let sub = mono_sub_lookup(g_n_sym0[a0], snames, stys)
                if sub >= 0 && g_n_kind[sub] == NK_TY_PATH {
                    let ss: i64 = g_n_sym1[sub]
                    let ncal = ast_new_sym(NK_PATH, g_n_start[cal], g_n_end[cal], 0, 0, 0, 0, g_n_sym0[cal], g_n_sym0[cal])
                    let na = ast_new_sym(NK_PATH, g_n_start[a0], g_n_end[a0], 0, 0, 0, 0, ss, ss)
                    let arg = ast_new_sym(NK_ARG, g_n_start[a0], g_n_end[a0], na, 0, 0, 0, 0, 0)
                    let id = ast_new_sym(NK_CALL, st, en, ncal, 0, 0, 0, 0, 0)
                    var kids = Vec.with_capacity(1)
                    kids.push(arg)
                    ast_set_children(id, kids)
                    return id
                }
            }
        }

        // Generic function call: `id(42)` or `id[f64](3.5)`!
        if cal >= 0 && g_n_kind[cal] == NK_PATH && mono_loc_find(g_n_sym0[cal]) < 0 {
            let csym: i64 = g_n_sym0[cal]
            let decl = mod_resolve_local_sym(cur_mod, csym)
            if decl >= 0 && g_n_kind[decl] == NK_FN && g_m_gen_fns.contains(mono_key(g_n_mod[decl], g_n_sym0[decl])) {
                return mono_rewrite_gen_fn_call(e, decl, cal, cur_mod, snames, stys, expected_ty)
            }
            // Shorthand enum payload variant `.Some(10)` when `expected_ty` is a monomorphized enum!
            if expected_ty >= 0 && g_n_kind[expected_ty] == NK_TY_PATH {
                let esym: i64 = g_n_sym1[expected_ty]
                let mvar = g_m_enum_var_map.get_or(mono_key(esym, csym), 0)
                if mvar > 0 {
                    let enode = g_m_enum_by_sym.get_or(esym, -1)
                    let vnode = mono_find_enum_variant_node(enode, mvar)
                    let r = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, esym, esym)
                    var akids = Vec.with_capacity(nargs)
                    var i: i64 = 0
                    while i < nargs {
                        let arg = ast_child(e, i)
                        let fty = if vnode >= 0 && i < ast_clen(vnode) { g_n_i0[ast_child(vnode, i)] } else { -1 }
                        var av = mono_clone_expr(g_n_i0[arg], cur_mod, snames, stys, fty)
                        av = mono_maybe_coerce_dyn(av, fty, cur_mod)
                        akids.push(ast_new_sym(NK_ARG, g_n_start[arg], g_n_end[arg], av, g_n_i1[arg], 0, 0, g_n_sym0[arg], 0))
                        i += 1
                    }
                    let mc = ast_new_sym(NK_METHOD_CALL, st, en, r, 0, 0, 0, mvar, 0)
                    ast_set_children(mc, akids)
                    return mc
                }
            }
        }

        // Concrete function call (still propagate expected param types for `dyn Trait` / closures / `Maybe.None`!)
        let ncal = mono_clone_expr(cal, cur_mod, snames, stys, -1)
        var target_fn: i64 = -1
        var fn_ty_node: i64 = -1
        if ncal >= 0 && g_n_kind[ncal] == NK_PATH {
            let cs: i64 = g_n_sym0[ncal]
            let lty = mono_loc_find(cs)
            if lty >= 0 && g_n_kind[lty] == NK_TY_FN {
                fn_ty_node = lty
            } else {
                target_fn = g_m_fn_by_sym.get_or(cs, -1)
                if target_fn < 0 {
                    let d = mod_resolve_local_sym(cur_mod, cs)
                    if d >= 0 && g_n_kind[d] == NK_FN { target_fn = d }
                }
            }
        }
        let id = ast_new_sym(NK_CALL, st, en, ncal, 0, 0, 0, 0, 0)
        var kids = Vec.with_capacity(nargs)
        var i: i64 = 0
        while i < nargs {
            let arg = ast_child(e, i)
            var pty: i64 = -1
            if target_fn >= 0 { pty = mono_get_fn_param_ty(target_fn, i, false) }
            else if fn_ty_node >= 0 && i < ast_clen(fn_ty_node) { pty = ast_child(fn_ty_node, i) }
            var av = mono_clone_expr(g_n_i0[arg], cur_mod, snames, stys, pty)
            av = mono_maybe_coerce_dyn(av, pty, cur_mod)
            kids.push(ast_new_sym(NK_ARG, g_n_start[arg], g_n_end[arg], av, g_n_i1[arg], 0, 0, g_n_sym0[arg], 0))
            i += 1
        }
        ast_set_children(id, kids)
        return id
    }

    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[e]
        let msym: i64 = g_n_sym0[e]
        let nargs = ast_clen(e)

        // Check static/module calls on `NK_PATH` (`Maybe[T].Some`, `Box[T].new`, `mod.id`)
        // OR module-qualified `NK_FIELD_ACCESS` (`mod.Maybe[T].Some`, `mod.Box[T].new`)
        var static_decl: i64 = -1
        if r >= 0 && g_n_kind[r] == NK_PATH && mono_loc_find(g_n_sym0[r]) < 0 {
            let rsym: i64 = g_n_sym0[r]
            // 1. Module-qualified generic function call: `mod.id[f64](3.5)` or `mod.id(42)`
            let tmod = mod_resolve_alias_sym(cur_mod, rsym)
            if tmod >= 0 {
                let mdecl = mod_resolve_member_sym(tmod, msym)
                if mdecl >= 0 && g_n_kind[mdecl] == NK_FN && g_m_gen_fns.contains(mono_key(tmod, g_n_sym0[mdecl])) {
                    return mono_rewrite_gen_fn_call(e, mdecl, e, cur_mod, snames, stys, expected_ty)
                }
            }
            static_decl = mod_resolve_local_sym(cur_mod, rsym)
        } else if r >= 0 && g_n_kind[r] == NK_FIELD_ACCESS && g_n_kind[g_n_i0[r]] == NK_PATH && mono_loc_find(g_n_sym0[g_n_i0[r]]) < 0 {
            let tmod = mod_resolve_alias_sym(cur_mod, g_n_sym0[g_n_i0[r]])
            if tmod >= 0 {
                static_decl = mod_resolve_member_sym(tmod, g_n_sym0[r])
            }
        }
        if static_decl >= 0 {
            let decl = static_decl
            // 2. Generic enum variant constructor: `Maybe[i64].Some(7)` or `mod.Maybe[i64].Some(7)`!
            if g_n_kind[decl] == NK_ENUM && g_m_gen_enums.contains(mono_key(g_n_mod[decl], g_n_sym0[decl])) {
                let emod: i64 = g_n_mod[decl]
                let gp_cnt = ast_gparam_count(decl)
                let gp_st = ast_gparam_start(decl)
                var pnames = Vec.with_capacity(gp_cnt)
                var bound = Vec.with_capacity(gp_cnt)
                var i: i64 = 0
                while i < gp_cnt { pnames.push(g_gp_name[gp_st + i]); bound.push(-1); i += 1 }

                let et_cnt = ast_targ_count(r)
                if et_cnt > 0 {
                    i = 0
                    while i < et_cnt && i < gp_cnt {
                        bound[i] = mono_subst_ty(ast_targ_at(r, i), cur_mod, snames, stys)
                        i += 1
                    }
                } else if expected_ty >= 0 {
                    let pat_e = ast_new_sym(NK_TY_PATH, st, en, 0, 0, 0, 0, g_n_sym0[decl], g_n_sym0[decl])
                    var pk = Vec.with_capacity(gp_cnt)
                    i = 0
                    while i < gp_cnt { pk.push(mono_make_ty_path(pnames[i], st, en)); i += 1 }
                    ast_set_children(pat_e, pk)
                    let _ = mono_unify_ty(pat_e, expected_ty, emod, cur_mod, pnames, mut bound)
                }

                let vnode = mono_find_enum_variant_node(decl, msym)
                var arg_vals = Vec.with_capacity(nargs)
                var arg_modes = Vec.with_capacity(nargs)
                i = 0
                while i < nargs {
                    let arg = ast_child(e, i)
                    arg_modes.push(g_n_i1[arg])
                    let raw_fty = if vnode >= 0 && i < ast_clen(vnode) { g_n_i0[ast_child(vnode, i)] } else { -1 }
                    var exp_a: i64 = -1
                    if raw_fty >= 0 && et_cnt == gp_cnt { exp_a = mono_subst_ty(raw_fty, emod, pnames, bound) }
                    let av = mono_clone_expr(g_n_i0[arg], cur_mod, snames, stys, exp_a)
                    arg_vals.push(av)
                    if raw_fty >= 0 {
                        let aty = mono_infer_expr_ty(av, cur_mod)
                        if aty >= 0 { let _ = mono_unify_ty(raw_fty, aty, emod, cur_mod, pnames, mut bound) }
                    }
                    i += 1
                }

                var all_ok = true
                i = 0
                while i < gp_cnt {
                    if bound[i] < 0 {
                        diag_error(
                            "type_inference",
                            str.concat("cannot infer type parameter `", str.concat(sym_str(pnames[i]), str.concat("` for enum `", str.concat(sym_str(g_n_sym0[decl]), "`")))),
                            st, en,
                            "specify explicit type arguments like `Maybe[i64].Some(...)`"
                        )
                        all_ok = false
                    }
                    i += 1
                }
                if !all_ok { return ast_new_sym(NK_LIT_INT, st, en, 0, 0, 0, 0, 0, 0) }

                let csym = mono_instantiate_enum(decl, bound, cur_mod, st, en)
                let mvar = g_m_enum_var_map.get_or(mono_key(csym, msym), 0)
                if mvar > 0 {
                    // Variant constructor!
                    let cenode = g_m_enum_by_sym.get_or(csym, -1)
                    let cvnode = mono_find_enum_variant_node(cenode, mvar)
                    let nr = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, csym, csym)
                    var akids = Vec.with_capacity(nargs)
                    i = 0
                    while i < nargs {
                        var av: i64 = arg_vals[i]
                        if cvnode >= 0 && i < ast_clen(cvnode) {
                            av = mono_maybe_coerce_dyn(av, g_n_i0[ast_child(cvnode, i)], cur_mod)
                        }
                        akids.push(ast_new_sym(NK_ARG, g_n_start[av], g_n_end[av], av, arg_modes[i], 0, 0, 0, 0))
                        i += 1
                    }
                    let mc = ast_new_sym(NK_METHOD_CALL, st, en, nr, 0, 0, 0, mvar, 0)
                    ast_set_children(mc, akids)
                    return mc
                }
                // Static method on generic enum `Maybe[i64].from(...)`
                let nsf_sym = g_m_ns_mth_sym.get_or(str.concat(sym_str(csym), str.concat(".", sym_str(msym))), 0)
                if nsf_sym > 0 {
                    let cal = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, nsf_sym, nsf_sym)
                    var akids = Vec.with_capacity(nargs)
                    i = 0
                    while i < nargs {
                        let av: i64 = arg_vals[i]
                        akids.push(ast_new_sym(NK_ARG, g_n_start[av], g_n_end[av], av, arg_modes[i], 0, 0, 0, 0))
                        i += 1
                    }
                    let call = ast_new_sym(NK_CALL, st, en, cal, 0, 0, 0, 0, 0)
                    ast_set_children(call, akids)
                    return call
                }
            }

            // 3. Static method on generic struct: `Box[i64].new(42)` or `mod.Box[i64].new(42)`!
            if g_n_kind[decl] == NK_STRUCT && g_m_gen_structs.contains(mono_key(g_n_mod[decl], g_n_sym0[decl])) {
                let smod: i64 = g_n_mod[decl]
                let gp_cnt = ast_gparam_count(decl)
                let gp_st = ast_gparam_start(decl)
                var pnames = Vec.with_capacity(gp_cnt)
                var bound = Vec.with_capacity(gp_cnt)
                var i: i64 = 0
                while i < gp_cnt { pnames.push(g_gp_name[gp_st + i]); bound.push(-1); i += 1 }

                let et_cnt = ast_targ_count(r)
                if et_cnt > 0 {
                    i = 0
                    while i < et_cnt && i < gp_cnt {
                        bound[i] = mono_subst_ty(ast_targ_at(r, i), cur_mod, snames, stys)
                        i += 1
                    }
                } else if expected_ty >= 0 {
                    let pat_s = ast_new_sym(NK_TY_PATH, st, en, 0, 0, 0, 0, g_n_sym0[decl], g_n_sym0[decl])
                    var pk = Vec.with_capacity(gp_cnt)
                    i = 0
                    while i < gp_cnt { pk.push(mono_make_ty_path(pnames[i], st, en)); i += 1 }
                    ast_set_children(pat_s, pk)
                    let _ = mono_unify_ty(pat_s, expected_ty, smod, cur_mod, pnames, mut bound)
                }

                // Rewrite args & try inferring from static method signature in generic `impl[T] Box[T]`
                var arg_vals = Vec.with_capacity(nargs)
                var arg_modes = Vec.with_capacity(nargs)
                i = 0
                while i < nargs {
                    let arg = ast_child(e, i)
                    arg_modes.push(g_n_i1[arg])
                    arg_vals.push(mono_clone_expr(g_n_i0[arg], cur_mod, snames, stys, -1))
                    i += 1
                }
                if et_cnt == 0 {
                    // Find matching static method in generic impls for `decl`
                    var gi: i64 = 0
                    while gi < g_m_gen_impls.len() {
                        let imp = g_m_gen_impls[gi]
                        let tgt_ty = g_impl_target_ty.get_or(imp, -1)
                        if tgt_ty >= 0 && g_n_kind[tgt_ty] == NK_TY_PATH && mono_resolve_decl_in(g_n_mod[imp], g_n_sym0[tgt_ty], g_n_sym1[tgt_ty]) == decl {
                            var mi: i64 = 0
                            while mi < ast_clen(imp) {
                                let mf = ast_child(imp, mi)
                                if g_n_kind[mf] == NK_FN && g_n_sym0[mf] == msym {
                                    let imp_gp_cnt = ast_gparam_count(imp)
                                    let imp_gp_st = ast_gparam_start(imp)
                                    var ipn = Vec.with_capacity(imp_gp_cnt)
                                    var ib = Vec.with_capacity(imp_gp_cnt)
                                    var k2: i64 = 0
                                    while k2 < imp_gp_cnt { ipn.push(g_gp_name[imp_gp_st + k2]); ib.push(-1); k2 += 1 }
                                    k2 = 0
                                    while k2 < nargs {
                                        let pty = mono_get_fn_param_ty(mf, k2, false)
                                        let aty = mono_infer_expr_ty(arg_vals[k2], cur_mod)
                                        if pty >= 0 && aty >= 0 {
                                            let _ = mono_unify_ty(pty, aty, g_n_mod[imp], cur_mod, ipn, mut ib)
                                        }
                                        k2 += 1
                                    }
                                    // Map `tgt_ty` args through `ib` into `bound`
                                    k2 = 0
                                    while k2 < ast_clen(tgt_ty) && k2 < gp_cnt {
                                        if bound[k2] < 0 {
                                            let st_arg = mono_subst_ty(ast_child(tgt_ty, k2), g_n_mod[imp], ipn, ib)
                                            if !mono_ty_has_param(st_arg, ipn) { bound[k2] = st_arg }
                                        }
                                        k2 += 1
                                    }
                                }
                                mi += 1
                            }
                        }
                        gi += 1
                    }
                }
                var all_ok = true
                i = 0
                while i < gp_cnt {
                    if bound[i] < 0 {
                        diag_error(
                            "type_inference",
                            str.concat("cannot infer type parameter `", str.concat(sym_str(pnames[i]), str.concat("` for `", str.concat(sym_str(g_n_sym0[decl]), "`")))),
                            st, en,
                            "specify explicit type arguments like `Box[i64].new(...)`"
                        )
                        all_ok = false
                    }
                    i += 1
                }
                if !all_ok { return ast_new_sym(NK_LIT_INT, st, en, 0, 0, 0, 0, 0, 0) }

                let csym = mono_instantiate_struct(decl, bound, cur_mod, st, en)
                let nr = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, csym, csym)
                let gm_idx = mono_find_gen_method(csym, msym)
                if gm_idx >= 0 {
                    return mono_rewrite_gen_method_call(e, nr, gm_idx, cur_mod, snames, stys, expected_ty)
                }
                let smf = g_m_conc_impl_mth.get_or(mono_key(csym, msym), -1)
                var akids = Vec.with_capacity(nargs)
                i = 0
                while i < nargs {
                    var av: i64 = arg_vals[i]
                    if smf >= 0 { av = mono_maybe_coerce_dyn(av, mono_get_fn_param_ty(smf, i, false), cur_mod) }
                    akids.push(ast_new_sym(NK_ARG, g_n_start[av], g_n_end[av], av, arg_modes[i], 0, 0, 0, 0))
                    i += 1
                }
                let mc = ast_new_sym(NK_METHOD_CALL, st, en, nr, 0, 0, 0, msym, 0)
                ast_set_children(mc, akids)
                return mc
            }
        }

        // Instance / concrete receiver method call
        let new_r = mono_clone_expr(r, cur_mod, snames, stys, -1)
        let rty = mono_infer_expr_ty(new_r, cur_mod)

        // Check generic method on concrete struct (`b.map_val[U](...)`)
        if rty >= 0 {
            var rt = rty
            if g_n_kind[rt] == NK_TY_REF { rt = g_n_i1[rt] }
            if rt >= 0 && g_n_kind[rt] == NK_TY_PATH {
                let owner_sym: i64 = g_n_sym1[rt]
                let gm_idx = mono_find_gen_method(owner_sym, msym)
                if gm_idx >= 0 {
                    return mono_rewrite_gen_method_call(e, new_r, gm_idx, cur_mod, snames, stys, expected_ty)
                }
            }
            // Check non-struct impl method (`x.fmt()` on `i64` / `str` / `f64` / `Maybe[i64]`)!
            let cm = mono_mangle_ty(rty, cur_mod)
            let mkey = str.concat(cm, str.concat(".", sym_str(msym)))
            let nsf_sym = g_m_ns_mth_sym.get_or(mkey, 0)
            if nsf_sym > 0 {
                let nsf_node = g_m_ns_mth_node.get_or(mkey, -1)
                let cal = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, nsf_sym, nsf_sym)
                var akids = Vec.with_capacity(nargs + 1)
                akids.push(ast_new_sym(NK_ARG, g_n_start[new_r], g_n_end[new_r], new_r, PM_READ, 0, 0, 0, 0))
                var i: i64 = 0
                while i < nargs {
                    let arg = ast_child(e, i)
                    let pty = if nsf_node >= 0 { mono_get_fn_param_ty(nsf_node, i + 1, false) } else { -1 }
                    var av = mono_clone_expr(g_n_i0[arg], cur_mod, snames, stys, pty)
                    av = mono_maybe_coerce_dyn(av, pty, cur_mod)
                    akids.push(ast_new_sym(NK_ARG, g_n_start[arg], g_n_end[arg], av, g_n_i1[arg], 0, 0, g_n_sym0[arg], 0))
                    i += 1
                }
                let call = ast_new_sym(NK_CALL, st, en, cal, 0, 0, 0, 0, 0)
                ast_set_children(call, akids)
                return call
            }
        }

        // Standard concrete method call (propagate param types for `dyn Trait` / `Vec[dyn Trait].push(d)`!)
        var target_mf: i64 = -1
        var vec_push_elem: i64 = -1
        var skip_self = true
        if new_r >= 0 && g_n_kind[new_r] == NK_PATH && mono_loc_find(g_n_sym0[new_r]) < 0 {
            let rs: i64 = g_n_sym0[new_r]
            let tmod = mod_resolve_alias_sym(cur_mod, rs)
            if tmod >= 0 {
                let d = mod_resolve_member_sym(tmod, msym)
                if d >= 0 && g_n_kind[d] == NK_FN { target_mf = d; skip_self = false }
            } else {
                let smf = g_m_conc_impl_mth.get_or(mono_key(rs, msym), -1)
                if smf >= 0 { target_mf = smf; skip_self = false }
            }
        }
        if target_mf < 0 && rty >= 0 {
            var rt = rty
            if g_n_kind[rt] == NK_TY_REF { rt = g_n_i1[rt] }
            if rt >= 0 && g_n_kind[rt] == NK_TY_PATH {
                let rs: i64 = g_n_sym1[rt]
                if rs == SYM_VEC && msym == SYM_PUSH && ast_clen(rt) > 0 {
                    vec_push_elem = ast_child(rt, 0)
                } else {
                    target_mf = g_m_conc_impl_mth.get_or(mono_key(rs, msym), -1)
                    if target_mf < 0 {
                        // Try generic/blanket trait impls for this receiver type.
                        mono_ensure_blanket_impls_for_ty(rt, cur_mod)
                        target_mf = g_m_conc_impl_mth.get_or(mono_key(rs, msym), -1)
                    }
                    if target_mf < 0 {
                        // Also check `dyn Trait` method signature from `NK_TRAIT` (before Pass 5 generates `impl __dyn_Trait`)!
                        let tr_node = g_m_dyn_trait_of_sym.get_or(rs, -1)
                        if tr_node >= 0 {
                            var ti: i64 = 0
                            while ti < ast_clen(tr_node) {
                                let tm = ast_child(tr_node, ti)
                                if g_n_kind[tm] == NK_FN && g_n_sym0[tm] == msym { target_mf = tm; break }
                                ti += 1
                            }
                        }
                    }
                }
            }
        }

        let id = ast_new_sym(NK_METHOD_CALL, st, en, new_r, 0, 0, 0, msym, 0)
        var kids = Vec.with_capacity(nargs)
        var i: i64 = 0
        while i < nargs {
            let arg = ast_child(e, i)
            var pty: i64 = -1
            if vec_push_elem >= 0 && i == 0 { pty = vec_push_elem }
            else if target_mf >= 0 { pty = mono_get_fn_param_ty(target_mf, i, skip_self) }
            var av = mono_clone_expr(g_n_i0[arg], cur_mod, snames, stys, pty)
            av = mono_maybe_coerce_dyn(av, pty, cur_mod)
            kids.push(ast_new_sym(NK_ARG, g_n_start[arg], g_n_end[arg], av, g_n_i1[arg], 0, 0, g_n_sym0[arg], 0))
            i += 1
        }
        ast_set_children(id, kids)
        return id
    }

    if k == NK_IF {
        let cond = mono_clone_expr(g_n_i0[e], cur_mod, snames, stys, -1)
        let mark = g_m_loc_sym.len()
        // If `cond` is `expr is pat`, pattern locals are already bound in `mono_clone_expr` for NK_IS?
        // Re-bind pattern vars from `NK_IS` condition in `then` branch scope!
        let c0: i64 = cond
        if c0 >= 0 && g_n_kind[c0] == NK_IS {
            let st_ty = mono_infer_expr_ty(g_n_i0[c0], cur_mod)
            mono_bind_pat_types(g_n_i1[c0], st_ty)
        }
        var then_b = mono_clone_block(g_n_i1[e], cur_mod, snames, stys, expected_ty)
        mono_loc_truncate(mark)
        let orig_else: i64 = g_n_i2[e]
        var else_e: i64 = -1
        if orig_else >= 0 {
            else_e = mono_clone_expr(orig_else, cur_mod, snames, stys, expected_ty)
            else_e = mono_maybe_coerce_dyn(else_e, expected_ty, cur_mod)
        }
        return ast_new_sym(NK_IF, st, en, cond, then_b, else_e, 0, 0, 0)
    }

    if k == NK_IS {
        let scr = mono_clone_expr(g_n_i0[e], cur_mod, snames, stys, -1)
        let scr_ty = mono_infer_expr_ty(scr, cur_mod)
        let wmark = g_m_wrap_bsym.len()
        let mark = g_m_loc_sym.len()
        let npat = mono_clone_pattern(g_n_i1[e], scr_ty, cur_mod, snames, stys)
        mono_loc_truncate(mark)
        g_m_wrap_bsym.set_len(wmark)
        g_m_wrap_tsym.set_len(wmark)
        g_m_wrap_ty.set_len(wmark)
        return ast_new_sym(NK_IS, st, en, scr, npat, 0, 0, 0, 0)
    }

    if k == NK_MATCH {
        let scr = mono_clone_expr(g_n_i0[e], cur_mod, snames, stys, -1)
        let scr_ty = mono_infer_expr_ty(scr, cur_mod)
        let n = ast_clen(e)
        var arms = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n {
            let arm = ast_child(e, i)
            let mark = g_m_loc_sym.len()
            let wmark = g_m_wrap_bsym.len()
            let npat = mono_clone_pattern(g_n_i0[arm], scr_ty, cur_mod, snames, stys)
            let gd: i64 = g_n_i1[arm]
            var ngd: i64 = -1
            if gd >= 0 {
                ngd = mono_clone_expr(gd, cur_mod, snames, stys, -1)
                ngd = mono_wrap_body_with_bindings(ngd, wmark, cur_mod)
            }
            var nbody = mono_clone_expr(g_n_i2[arm], cur_mod, snames, stys, expected_ty)
            nbody = mono_maybe_coerce_dyn(nbody, expected_ty, cur_mod)
            nbody = mono_wrap_body_with_bindings(nbody, wmark, cur_mod)
            g_m_wrap_bsym.set_len(wmark)
            g_m_wrap_tsym.set_len(wmark)
            g_m_wrap_ty.set_len(wmark)
            mono_loc_truncate(mark)
            arms.push(ast_new_sym(NK_MATCH_ARM, g_n_start[arm], g_n_end[arm], npat, ngd, nbody, 0, 0, 0))
            i += 1
        }
        let id = ast_new_sym(NK_MATCH, st, en, scr, 0, 0, 0, 0, 0)
        ast_set_children(id, arms)
        return id
    }

    if k == NK_WHILE {
        let cond = mono_clone_expr(g_n_i0[e], cur_mod, snames, stys, -1)
        let body = mono_clone_block(g_n_i1[e], cur_mod, snames, stys, -1)
        return ast_new_sym(NK_WHILE, st, en, cond, body, 0, 0, 0, 0)
    }

    if k == NK_LOOP {
        return ast_new_sym(NK_LOOP, st, en, mono_clone_block(g_n_i0[e], cur_mod, snames, stys, -1), 0, 0, 0, 0, 0)
    }

    if k == NK_FOR {
        let iter = mono_clone_expr(g_n_i0[e], cur_mod, snames, stys, -1)
        let it_ty = mono_infer_expr_ty(iter, cur_mod)
        var elem_ty: i64 = g_m_ty_i64
        if iter >= 0 && g_n_kind[iter] == NK_RANGE {
            elem_ty = g_m_ty_i64
        } else if it_ty >= 0 {
            let ik: i64 = g_n_kind[it_ty]
            if ik == NK_TY_SLICE || ik == NK_TY_ARRAY { elem_ty = g_n_i0[it_ty] }
            else if ik == NK_TY_PATH {
                let ls: i64 = g_n_sym1[it_ty]
                if ls == SYM_VEC && ast_clen(it_ty) > 0 { elem_ty = ast_child(it_ty, 0) }
                else if ls == SYM_STRVEC { elem_ty = g_m_ty_str }
            }
        }
        let mark = g_m_loc_sym.len()
        let vsym: i64 = g_n_sym0[e]
        let pat: i64 = g_n_i2[e]
        let npat = if pat >= 0 { mono_clone_pattern(pat, elem_ty, cur_mod, snames, stys) } else { -1 }
        if pat < 0 { mono_loc_push(vsym, elem_ty) }
        let body = mono_clone_block(g_n_i1[e], cur_mod, snames, stys, -1)
        mono_loc_truncate(mark)
        return ast_new_sym(NK_FOR, st, en, iter, body, npat, 0, vsym, 0)
    }

    if k == NK_RETURN {
        let rv: i64 = g_n_i0[e]
        var nrv: i64 = -1
        if rv >= 0 {
            nrv = mono_clone_expr(rv, cur_mod, snames, stys, g_m_cur_ret_ty)
            nrv = mono_maybe_coerce_dyn(nrv, g_m_cur_ret_ty, cur_mod)
        }
        return ast_new_sym(NK_RETURN, st, en, nrv, 0, 0, 0, 0, 0)
    }

    if k == NK_BREAK {
        let bv: i64 = g_n_i0[e]
        let nbv = if bv >= 0 { mono_clone_expr(bv, cur_mod, snames, stys, -1) } else { -1 }
        return ast_new_sym(NK_BREAK, st, en, nbv, 0, 0, 0, 0, 0)
    }
    if k == NK_CONTINUE { return ast_new_sym(NK_CONTINUE, st, en, 0, 0, 0, 0, 0, 0) }
    if k == NK_THROW || k == NK_TRY || k == NK_BECOME || k == NK_COMPTIME || k == NK_HANDLE {
        return ast_new_sym(k, st, en, mono_clone_expr(g_n_i0[e], cur_mod, snames, stys, -1), 0, 0, 0, 0, 0)
    }
    if k == NK_CATCH {
        let a = mono_clone_expr(g_n_i0[e], cur_mod, snames, stys, expected_ty)
        let mark = g_m_loc_sym.len()
        if g_n_sym0[e] > 0 { mono_loc_push(g_n_sym0[e], -1) }
        let b = mono_clone_expr(g_n_i1[e], cur_mod, snames, stys, expected_ty)
        mono_loc_truncate(mark)
        return ast_new_sym(NK_CATCH, st, en, a, b, 0, 0, g_n_sym0[e], 0)
    }

    if k == NK_ARRAY_LIT || k == NK_TUPLE {
        let n = ast_clen(e)
        let id = ast_new_sym(k, st, en, 0, 0, 0, 0, 0, 0)
        var kids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n {
            var exp_el: i64 = -1
            if k == NK_TUPLE && expected_ty >= 0 && g_n_kind[expected_ty] == NK_TY_TUPLE && i < ast_clen(expected_ty) {
                exp_el = ast_child(expected_ty, i)
            } else if k == NK_ARRAY_LIT && expected_ty >= 0 && (g_n_kind[expected_ty] == NK_TY_SLICE || g_n_kind[expected_ty] == NK_TY_ARRAY) {
                exp_el = g_n_i0[expected_ty]
            }
            var el = mono_clone_expr(ast_child(e, i), cur_mod, snames, stys, exp_el)
            el = mono_maybe_coerce_dyn(el, exp_el, cur_mod)
            kids.push(el)
            i += 1
        }
        ast_set_children(id, kids)
        return id
    }

    if k == NK_CLOSURE {
        let n = ast_clen(e)
        let mark = g_m_loc_sym.len()
        var pkids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n {
            let p = ast_child(e, i)
            var pty: i64 = g_n_i1[p]
            if pty >= 0 {
                pty = mono_subst_ty(pty, cur_mod, snames, stys)
            } else if expected_ty >= 0 && g_n_kind[expected_ty] == NK_TY_FN && i < ast_clen(expected_ty) {
                let hty = ast_child(expected_ty, i)
                if hty >= 0 { pty = mono_clone_ty_exact(hty) }
            }
            pkids.push(ast_new_sym(NK_PARAM, g_n_start[p], g_n_end[p], g_n_i0[p], pty, g_n_i2[p], 0, g_n_sym0[p], 0))
            mono_loc_push(g_n_sym0[p], pty)
            i += 1
        }
        var rty: i64 = g_n_i1[e]
        if rty >= 0 { rty = mono_subst_ty(rty, cur_mod, snames, stys) }
        var exp_ret: i64 = rty
        if exp_ret < 0 && expected_ty >= 0 && g_n_kind[expected_ty] == NK_TY_FN { exp_ret = g_n_i0[expected_ty] }
        let saved_ret = g_m_cur_ret_ty
        g_m_cur_ret_ty = exp_ret
        let nbody = mono_clone_expr(g_n_i0[e], cur_mod, snames, stys, exp_ret)
        g_m_cur_ret_ty = saved_ret
        mono_loc_truncate(mark)
        let id = ast_new_sym(NK_CLOSURE, st, en, nbody, rty, 0, 0, 0, 0)
        ast_set_children(id, pkids)
        return id
    }

    if k == NK_WITH {
        let n = ast_clen(e)
        var kids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n { kids.push(mono_clone_expr(ast_child(e, i), cur_mod, snames, stys, -1)); i += 1 }
        let body = mono_clone_block(g_n_i0[e], cur_mod, snames, stys, expected_ty)
        let id = ast_new_sym(NK_WITH, st, en, body, 0, 0, 0, 0, 0)
        ast_set_children(id, kids)
        return id
    }

    if k == NK_VIEW {
        let n = ast_clen(e)
        let id = ast_new_sym(NK_VIEW, st, en, g_n_i0[e], 0, 0, 0, 0, 0)
        var kids = Vec.with_capacity(n)
        var i: i64 = 0
        while i < n { kids.push(mono_clone_view_node(ast_child(e, i), cur_mod, snames, stys)); i += 1 }
        ast_set_children(id, kids)
        return id
    }

    ast_new_sym(k, st, en, g_n_i0[e], g_n_i1[e], g_n_i2[e], g_n_i3[e], g_n_sym0[e], g_n_sym1[e])
}

// ---------------------------------------------------------------------------
// Expanding Function / Method Bodies (for concrete items & worklist items)
// ---------------------------------------------------------------------------
fn mono_expand_fn_body(tmpl_fn: i64, target_fn: i64, owner_sym: i64, cur_mod: i64, snames: Vec, stys: Vec, is_nonstruct_self: bool) {
    let orig_body: i64 = g_n_i2[tmpl_fn]
    if orig_body < 0 { return }

    let saved_mod = g_cur_parse_mod
    let saved_ret = g_m_cur_ret_ty
    let saved_self = g_m_has_self_sym
    g_cur_parse_mod = cur_mod
    g_m_cur_ret_ty = g_n_i1[target_fn]
    g_m_has_self_sym = if is_nonstruct_self { 1 } else { 0 }

    let mark = g_m_loc_sym.len()
    let nch = ast_clen(target_fn)
    var i: i64 = 0
    while i < nch {
        let ch = ast_child(target_fn, i)
        let ck: i64 = g_n_kind[ch]
        if ck == NK_PARAM {
            if g_n_i2[ch] != 0 && owner_sym > 0 {
                mono_loc_push(SYM_SELF, mono_make_ty_path(owner_sym, g_n_start[ch], g_n_end[ch]))
            } else {
                mono_loc_push(g_n_sym0[ch], g_n_i1[ch])
            }
        }
        i += 1
    }
    // Clone contract clauses (`requires` / `ensures`) if any
    i = 0
    while i < nch {
        let ch = ast_child(target_fn, i)
        let ck: i64 = g_n_kind[ch]
        if (ck == NK_CLAUSE_REQ || ck == NK_CLAUSE_ENS) && g_n_i0[ch] >= 0 {
            g_n_i0[ch] = mono_clone_expr(g_n_i0[ch], cur_mod, snames, stys, -1)
        }
        i += 1
    }

    let new_body = mono_clone_expr(orig_body, cur_mod, snames, stys, g_m_cur_ret_ty)
    g_n_i2[target_fn] = new_body

    mono_loc_truncate(mark)
    g_cur_parse_mod = saved_mod
    g_m_cur_ret_ty = saved_ret
    g_m_has_self_sym = saved_self
}

// ---------------------------------------------------------------------------
// Pass 5: Generate `impl __dyn_<Trait>` Dispatch Methods
// ---------------------------------------------------------------------------
fn mono_make_dummy_ret(rty: i64, st: i64, en: i64) -> i64 {
    if rty >= 0 && g_n_kind[rty] == NK_TY_PATH {
        let s: i64 = g_n_sym1[rty]
        if s == SYM_STR { return ast_new_sym(NK_LIT_STR, st, en, 0, 0, 0, 0, ast_lit_put(""), 0) }
        if s == MSYM_BOOL { return ast_new_sym(NK_LIT_BOOL, st, en, 0, 0, 0, 0, SYM_FALSE, 0) }
        if s == MSYM_F64 || s == MSYM_F32 { return ast_new_sym(NK_LIT_FLOAT, st, en, 0, 0, 0, 0, ast_lit_put("0.0"), 0) }
    }
    ast_new_sym(NK_LIT_INT, st, en, 0, 0, 0, 0, 0, 0)
}

fn mono_build_dyn_dispatch_branch(
    conc_ty: i64, cmangle: str, tm: i64, msym: i64, has_ret: bool, cur_mod: i64, st: i64, en: i64
) -> i64 {
    let self_p = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, SYM_SELF, SYM_SELF)
    let data_fa = ast_new_sym(NK_FIELD_ACCESS, st, en, self_p, 0, 0, 0, MSYM_DATA_F, 0)

    // Collect forwarded argument expressions (skipping `self`)
    var fwd_args = Vec.with_capacity(ast_clen(tm))
    var i: i64 = 0
    while i < ast_clen(tm) {
        let ch = ast_child(tm, i)
        if g_n_kind[ch] == NK_PARAM && g_n_i2[ch] == 0 {
            let psym: i64 = g_n_sym0[ch]
            let p_expr = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, psym, psym)
            fwd_args.push(ast_new_sym(NK_ARG, st, en, p_expr, g_n_i0[ch], 0, 0, 0, 0))
        }
        i += 1
    }

    var stmts = Vec.with_capacity(3)
    var call_expr: i64 = -1

    let is_struct = mono_is_struct_ty(conc_ty, cur_mod) >= 0
    let nsf_sym = g_m_ns_mth_sym.get_or(str.concat(cmangle, str.concat(".", sym_str(msym))), 0)

    if !is_struct && nsf_sym > 0 {
        // Non-struct implementor (e.g. i64, f64, str, bool, enum) -> call `__mono_impl_<cmangle>__<m>(unboxed, args...)`
        let flt = mono_is_float_ty(conc_ty)
        var recv_e: i64 = -1
        if flt != 0 {
            let bsym = mono_ensure_dyn_float_box(flt == 32)
            let bty = mono_make_ty_path(bsym, st, en)
            let cast_b = ast_new_sym(NK_CAST, st, en, data_fa, mono_clone_ty_exact(bty), 0, 0, 0, 0)
            let bpat = ast_new_sym(NK_PAT_IDENT, st, en, 0, 0, 0, 0, MSYM_BOX_TMP, 0)
            stmts.push(ast_new_sym(NK_STMT_LET, st, en, bty, cast_b, 0, bpat, MSYM_BOX_TMP, 0))
            let bp = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, MSYM_BOX_TMP, MSYM_BOX_TMP)
            recv_e = ast_new_sym(NK_FIELD_ACCESS, st, en, bp, 0, 0, 0, MSYM_BOX_V, 0)
        } else {
            recv_e = ast_new_sym(NK_CAST, st, en, data_fa, mono_clone_ty_exact(conc_ty), 0, 0, 0, 0)
        }
        let cal = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, nsf_sym, nsf_sym)
        var all_args = Vec.with_capacity(fwd_args.len() + 1)
        all_args.push(ast_new_sym(NK_ARG, st, en, recv_e, PM_READ, 0, 0, 0, 0))
        i = 0
        while i < fwd_args.len() { all_args.push(fwd_args[i]); i += 1 }
        call_expr = ast_new_sym(NK_CALL, st, en, cal, 0, 0, 0, 0, 0)
        ast_set_children(call_expr, all_args)
    } else {
        // Struct implementor: `var __dself: ConcreteStruct = self.__data as ConcreteStruct; __dself.method(args...)`
        let cty = mono_clone_ty_exact(conc_ty)
        let cast_e = ast_new_sym(NK_CAST, st, en, data_fa, mono_clone_ty_exact(conc_ty), 0, 0, 0, 0)
        let pat = ast_new_sym(NK_PAT_IDENT, st, en, 1, 0, 0, 0, MSYM_SELF_TMP, 0)
        stmts.push(ast_new_sym(NK_STMT_VAR, st, en, cty, cast_e, 0, pat, MSYM_SELF_TMP, 0))
        let sp = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, MSYM_SELF_TMP, MSYM_SELF_TMP)
        call_expr = ast_new_sym(NK_METHOD_CALL, st, en, sp, 0, 0, 0, msym, 0)
        ast_set_children(call_expr, fwd_args)
    }

    if has_ret {
        let ret_e = ast_new_sym(NK_RETURN, st, en, call_expr, 0, 0, 0, 0, 0)
        stmts.push(ast_new_sym(NK_STMT_EXPR, st, en, ret_e, 0, 0, 0, 0, 0))
    } else {
        stmts.push(ast_new_sym(NK_STMT_EXPR, st, en, call_expr, 0, 0, 0, 0, 0))
        let ret_v = ast_new_sym(NK_RETURN, st, en, -1, 0, 0, 0, 0, 0)
        stmts.push(ast_new_sym(NK_STMT_EXPR, st, en, ret_v, 0, 0, 0, 0, 0))
    }
    let blk = ast_new_sym(NK_BLOCK, st, en, -1, 0, 0, 0, 0, 0)
    ast_set_children(blk, stmts)
    blk
}

fn mono_emit_dyn_dispatch_impls() {
    var ti: i64 = 0
    while ti < g_m_dyn_traits_list.len() {
        let trait_node: i64 = g_m_dyn_traits_list[ti]
        let tmid: i64 = g_n_mod[trait_node]
        let dsym = mono_ensure_dyn_struct(trait_node)
        let st: i64 = g_n_start[trait_node]
        let en: i64 = g_n_end[trait_node]

        // Collect all concrete implementors coerced to `dyn Trait` (sorted by tag 0..k-1)
        var ent_idxs = Vec.with_capacity(8)
        var ei: i64 = 0
        while ei < g_m_dyn_ent_trait.len() {
            if g_m_dyn_ent_trait[ei] == trait_node { ent_idxs.push(ei) }
            ei += 1
        }
        let nimp = ent_idxs.len()

        let saved = g_cur_parse_mod
        g_cur_parse_mod = tmid
        let imp = ast_new_sym(NK_IMPL, st, en, 0, 0, 0, 0, dsym, 0)
        let nm = ast_clen(trait_node)
        var mkids = Vec.with_capacity(nm)

        var mi: i64 = 0
        while mi < nm {
            let tm = ast_child(trait_node, mi)
            if g_n_kind[tm] == NK_FN {
                // Skip non-object-safe methods (no `self`, generic method, or `Self` in signature)
                var has_self = false
                var obj_safe = ast_gparam_count(tm) == 0 && !mono_ty_has_self_upper(g_n_i1[tm])
                var pi: i64 = 0
                while pi < ast_clen(tm) {
                    let ch = ast_child(tm, pi)
                    if g_n_kind[ch] == NK_PARAM {
                        if g_n_i2[ch] != 0 { has_self = true }
                        else if mono_ty_has_self_upper(g_n_i1[ch]) { obj_safe = false }
                    }
                    pi += 1
                }
                if has_self && obj_safe {
                    let msym: i64 = g_n_sym0[tm]
                    let rty = mono_subst_ty(g_n_i1[tm], tmid, Vec.new(), Vec.new())
                    let has_ret = rty >= 0 && g_n_kind[rty] != NK_TY_UNIT
                    let tty = mono_subst_ty(g_n_i3[tm], tmid, Vec.new(), Vec.new())
                    var pkids = Vec.with_capacity(ast_clen(tm))
                    pi = 0
                    while pi < ast_clen(tm) {
                        let ch = ast_child(tm, pi)
                        let ck: i64 = g_n_kind[ch]
                        if ck == NK_PARAM {
                            let pt = if g_n_i2[ch] != 0 { -1 } else { mono_subst_ty(g_n_i1[ch], tmid, Vec.new(), Vec.new()) }
                            pkids.push(ast_new_sym(NK_PARAM, g_n_start[ch], g_n_end[ch], g_n_i0[ch], pt, g_n_i2[ch], 0, g_n_sym0[ch], 0))
                        } else if ck == NK_CLAUSE_EFF {
                            pkids.push(ast_new_sym(NK_CLAUSE_EFF, g_n_start[ch], g_n_end[ch], g_n_i0[ch], 0, 0, 0, g_n_sym0[ch], 0))
                        }
                        pi += 1
                    }

                    // Build dispatch body: chain `if self.__tag == 0 { ... } else if ... else { ... }`
                    var body_blk: i64 = -1
                    if nimp == 0 {
                        if has_ret {
                            let dr = mono_make_dummy_ret(rty, st, en)
                            body_blk = ast_new_sym(NK_BLOCK, st, en, dr, 0, 0, 0, 0, 0)
                        } else {
                            body_blk = ast_new_sym(NK_BLOCK, st, en, -1, 0, 0, 0, 0, 0)
                        }
                    } else if nimp == 1 {
                        let idx0: i64 = ent_idxs[0]
                        body_blk = mono_build_dyn_dispatch_branch(
                            g_m_dyn_ent_ty[idx0], g_m_dyn_ent_mangle.get(idx0), tm, msym, has_ret, tmid, st, en
                        )
                    } else {
                        var chain: i64 = -1
                        var bi: i64 = nimp - 1
                        while bi >= 0 {
                            let idx: i64 = ent_idxs[bi]
                            let br = mono_build_dyn_dispatch_branch(
                                g_m_dyn_ent_ty[idx], g_m_dyn_ent_mangle.get(idx), tm, msym, has_ret, tmid, st, en
                            )
                            if bi == nimp - 1 {
                                chain = br
                            } else {
                                let sp = ast_new_sym(NK_PATH, st, en, 0, 0, 0, 0, SYM_SELF, SYM_SELF)
                                let tfa = ast_new_sym(NK_FIELD_ACCESS, st, en, sp, 0, 0, 0, MSYM_TAG_F, 0)
                                let tlit = ast_new_sym(NK_LIT_INT, st, en, g_m_dyn_ent_tag[idx], 0, 0, 0, 0, 0)
                                let cond = ast_new_sym(NK_BINARY, st, en, BOP_EQ, tfa, tlit, 0, 0, 0)
                                chain = ast_new_sym(NK_IF, st, en, cond, br, chain, 0, 0, 0)
                            }
                            bi -= 1
                        }
                        var bstmts = Vec.with_capacity(1)
                        bstmts.push(ast_new_sym(NK_STMT_EXPR, st, en, chain, 0, 0, 0, 0, 0))
                        body_blk = ast_new_sym(NK_BLOCK, st, en, -1, 0, 0, 0, 0, 0)
                        ast_set_children(body_blk, bstmts)
                    }

                    let dfn = ast_new_sym(NK_FN, st, en, FN_PUB, rty, body_blk, tty, msym, dsym)
                    ast_set_children(dfn, pkids)
                    mkids.push(dfn)
                    g_m_conc_impl_mth.insert(mono_key(dsym, msym), dfn)
                }
            }
            mi += 1
        }
        ast_set_children(imp, mkids)
        g_cur_parse_mod = saved
        g_m_generated_items.push(imp)
        ti += 1
    }
}

// ---------------------------------------------------------------------------
// Main Entry Point: `mono_module(mod_node)`
// ---------------------------------------------------------------------------
// Returns the number of NEW diagnostics emitted by monomorphization.
pub fn mono_module(mod_node: i64) -> i64 {
    // O(1) fast path: zero overhead on non-generic programs (including compiler/main.grace)!
    if mod_node < 0 || (g_ast_has_generic == 0 && g_ast_has_trait == 0 && g_dyn_ty_set.len() == 0) {
        return 0
    }

    let err_before = diag_error_count()
    mono_init()

    let n = ast_clen(mod_node)
    var conc_structs = Vec.with_capacity(32)
    var conc_enums   = Vec.with_capacity(16)
    var conc_fns     = Vec.with_capacity(64)
    var conc_impls   = Vec.with_capacity(32)
    var conc_globals = Vec.with_capacity(32)
    var conc_tests   = Vec.with_capacity(16)

    // =========================================================================
    // Pass 1: Catalog all templates, traits, trait impls, and concrete items
    // =========================================================================
    var i: i64 = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let k: i64 = g_n_kind[it]
        let mid: i64 = g_n_mod[it]
        let sym: i64 = g_n_sym0[it]

        if k == NK_STRUCT {
            if ast_gparam_count(it) > 0 && sym != SYM_VEC {
                g_m_gen_structs.insert(mono_key(mid, sym), it)
                g_m_is_gen_tmpl.insert(it)
            } else {
                conc_structs.push(it)
                g_m_struct_by_sym.insert(sym, it)
            }
        } else if k == NK_ENUM {
            if ast_gparam_count(it) > 0 {
                g_m_gen_enums.insert(mono_key(mid, sym), it)
                g_m_is_gen_tmpl.insert(it)
            } else {
                conc_enums.push(it)
                g_m_enum_by_sym.insert(sym, it)
            }
        } else if k == NK_FN {
            if ast_gparam_count(it) > 0 {
                g_m_gen_fns.insert(mono_key(mid, sym), it)
                g_m_is_gen_tmpl.insert(it)
            } else {
                conc_fns.push(it)
                g_m_fn_by_sym.insert(sym, it)
            }
        } else if k == NK_TYPE_ALIAS {
            if ast_gparam_count(it) > 0 {
                g_m_gen_aliases.insert(mono_key(mid, sym), it)
                g_m_is_gen_tmpl.insert(it)
            } else {
                g_m_conc_aliases.insert(mono_key(mid, sym), it)
            }
        } else if k == NK_TRAIT {
            g_m_traits.insert(mono_key(mid, sym), it)
        } else if k == NK_IMPL {
            let tgt_ty = g_impl_target_ty.get_or(it, -1)
            var is_gen_impl = ast_gparam_count(it) > 0
            if !is_gen_impl && tgt_ty >= 0 && g_n_kind[tgt_ty] == NK_TY_PATH && ast_clen(tgt_ty) > 0 {
                is_gen_impl = true
            }
            if !is_gen_impl {
                let d = mod_resolve_local_sym(mid, sym)
                if d >= 0 && g_m_is_gen_tmpl.contains(d) { is_gen_impl = true }
            }
            if is_gen_impl {
                g_m_gen_impls.push(it)
                g_m_is_gen_tmpl.insert(it)
            } else {
                conc_impls.push(it)
                // Check for generic methods inside a non-generic `impl Foo { fn m[U](...) }`
                let nm = ast_clen(it)
                var has_gm = false
                var mi: i64 = 0
                while mi < nm {
                    let mf = ast_child(it, mi)
                    if g_n_kind[mf] == NK_FN && ast_gparam_count(mf) > 0 {
                        has_gm = true
                        g_m_gm_owner.push(sym)
                        g_m_gm_name.push(g_n_sym0[mf])
                        g_m_gm_fn.push(mf)
                        g_m_gm_mod.push(mid)
                        g_m_gm_sub_st.push(0)
                        g_m_gm_sub_len.push(0)
                    } else if g_n_kind[mf] == NK_FN {
                        g_m_conc_impl_mth.insert(mono_key(sym, g_n_sym0[mf]), mf)
                    }
                    mi += 1
                }
                if has_gm {
                    var kept = Vec.with_capacity(nm)
                    mi = 0
                    while mi < nm {
                        let mf = ast_child(it, mi)
                        if !(g_n_kind[mf] == NK_FN && ast_gparam_count(mf) > 0) { kept.push(mf) }
                        mi += 1
                    }
                    ast_set_children(it, kept)
                }
                // Record concrete trait impl `impl Trait for ConcreteType`
                let tr_ty = g_impl_trait_ty.get_or(it, -1)
                if tr_ty >= 0 {
                    let tn = mono_resolve_trait_in(mid, g_n_sym0[tr_ty])
                    if tn >= 0 {
                        let cty = if tgt_ty >= 0 { tgt_ty } else { mono_make_ty_path(sym, g_n_start[it], g_n_end[it]) }
                        let tkey = str.concat(mono_trait_key_str(tn), str.concat("|", mono_mangle_ty(cty, mid)))
                        g_m_trait_impls.insert(tkey, it)
                    }
                }
            }
        } else if k == NK_CONST || k == NK_STATIC {
            conc_globals.push(it)
        } else if k == NK_TEST {
            conc_tests.push(it)
        }
        i += 1
    }

    // =========================================================================
    // Pass 2: Inject default trait methods into concrete trait impls &
    //         lower non-struct impls (primitives / enums) to free functions
    // =========================================================================
    i = 0
    while i < conc_impls.len() {
        let imp = conc_impls[i]
        let mid: i64 = g_n_mod[imp]
        let target_sym: i64 = g_n_sym0[imp]
        let tgt_ty_raw = g_impl_target_ty.get_or(imp, -1)
        let tgt_ty = if tgt_ty_raw >= 0 { tgt_ty_raw } else { mono_make_ty_path(target_sym, g_n_start[imp], g_n_end[imp]) }
        let is_nonstruct_user = g_mod_is_std[mid] == 0 && mono_is_struct_ty(tgt_ty, mid) < 0 &&
            (sym_flags(target_sym) & (SYMF_SIMD | SYMF_BUILTIN_NS | SYMF_MOD_OWNED_RT)) == 0
        let tr_ty = g_impl_trait_ty.get_or(imp, -1)
        if tr_ty >= 0 {
            let tn = mono_resolve_trait_in(mid, g_n_sym0[tr_ty])
            if tn >= 0 {
                mono_inject_default_trait_methods(imp, tn, tgt_ty, target_sym, !is_nonstruct_user)
            }
        }
        // Lower user non-struct impls (primitives/enums, NOT stdlib builtin stubs like Vec/Bytes/u8x16)
        if is_nonstruct_user {
            mono_lower_nonstruct_impl(imp, tgt_ty, mid)
        }
        i += 1
    }

    // =========================================================================
    // Pass 3: Rewrite type signatures of all concrete items
    // =========================================================================
    let empty_n = Vec.new()
    let empty_t = Vec.new()

    i = 0
    while i < conc_structs.len() {
        let sn = conc_structs[i]
        let mid: i64 = g_n_mod[sn]
        g_cur_parse_mod = mid
        var fi: i64 = 0
        while fi < ast_clen(sn) {
            let f = ast_child(sn, fi)
            if g_n_kind[f] == NK_FIELD && g_n_i0[f] >= 0 {
                g_n_i0[f] = mono_subst_ty(g_n_i0[f], mid, empty_n, empty_t)
            }
            fi += 1
        }
        i += 1
    }
    i = 0
    while i < conc_enums.len() {
        let en = conc_enums[i]
        let mid: i64 = g_n_mod[en]
        g_cur_parse_mod = mid
        var vi: i64 = 0
        while vi < ast_clen(en) {
            let v = ast_child(en, vi)
            var fi: i64 = 0
            while fi < ast_clen(v) {
                let f = ast_child(v, fi)
                if g_n_kind[f] == NK_FIELD && g_n_i0[f] >= 0 {
                    g_n_i0[f] = mono_subst_ty(g_n_i0[f], mid, empty_n, empty_t)
                }
                fi += 1
            }
            vi += 1
        }
        i += 1
    }
    i = 0
    while i < conc_fns.len() {
        let f = conc_fns[i]
        let mid: i64 = g_n_mod[f]
        g_cur_parse_mod = mid
        if g_n_i1[f] >= 0 { g_n_i1[f] = mono_subst_ty(g_n_i1[f], mid, empty_n, empty_t) }
        if g_n_i3[f] >= 0 { g_n_i3[f] = mono_subst_ty(g_n_i3[f], mid, empty_n, empty_t) }
        var pi: i64 = 0
        while pi < ast_clen(f) {
            let ch = ast_child(f, pi)
            if g_n_kind[ch] == NK_PARAM && g_n_i1[ch] >= 0 {
                g_n_i1[ch] = mono_subst_ty(g_n_i1[ch], mid, empty_n, empty_t)
            }
            pi += 1
        }
        i += 1
    }
    i = 0
    while i < conc_impls.len() {
        let imp = conc_impls[i]
        if !g_m_nonstruct_impls.contains(imp) {
            let mid: i64 = g_n_mod[imp]
            g_cur_parse_mod = mid
            var mi: i64 = 0
            while mi < ast_clen(imp) {
                let mf = ast_child(imp, mi)
                if g_n_kind[mf] == NK_FN {
                    if g_n_i1[mf] >= 0 { g_n_i1[mf] = mono_subst_ty(g_n_i1[mf], mid, empty_n, empty_t) }
                    if g_n_i3[mf] >= 0 { g_n_i3[mf] = mono_subst_ty(g_n_i3[mf], mid, empty_n, empty_t) }
                    var pi: i64 = 0
                    while pi < ast_clen(mf) {
                        let ch = ast_child(mf, pi)
                        if g_n_kind[ch] == NK_PARAM && g_n_i1[ch] >= 0 {
                            g_n_i1[ch] = mono_subst_ty(g_n_i1[ch], mid, empty_n, empty_t)
                        }
                        pi += 1
                    }
                }
                mi += 1
            }
        }
        i += 1
    }
    i = 0
    while i < conc_globals.len() {
        let g = conc_globals[i]
        let mid: i64 = g_n_mod[g]
        g_cur_parse_mod = mid
        if g_n_i0[g] >= 0 { g_n_i0[g] = mono_subst_ty(g_n_i0[g], mid, empty_n, empty_t) }
        i += 1
    }

    // =========================================================================
    // Pass 4: Rewrite concrete bodies & drain fixed-point monomorph worklist
    // =========================================================================
    i = 0
    while i < conc_globals.len() {
        let g = conc_globals[i]
        let mid: i64 = g_n_mod[g]
        if g_n_i1[g] >= 0 && g_mod_is_std[mid] == 0 {
            g_cur_parse_mod = mid
            g_n_i1[g] = mono_clone_expr(g_n_i1[g], mid, empty_n, empty_t, g_n_i0[g])
        }
        i += 1
    }
    i = 0
    while i < conc_fns.len() {
        let f = conc_fns[i]
        let mid: i64 = g_n_mod[f]
        if g_n_i2[f] >= 0 && g_mod_is_std[mid] == 0 {
            mono_expand_fn_body(f, f, 0, mid, empty_n, empty_t, false)
        }
        i += 1
    }
    i = 0
    while i < conc_impls.len() {
        let imp = conc_impls[i]
        let mid: i64 = g_n_mod[imp]
        if !g_m_nonstruct_impls.contains(imp) && g_mod_is_std[mid] == 0 {
            let osym: i64 = g_n_sym0[imp]
            var mi: i64 = 0
            while mi < ast_clen(imp) {
                let mf = ast_child(imp, mi)
                if g_n_kind[mf] == NK_FN && g_n_i2[mf] >= 0 {
                    mono_expand_fn_body(mf, mf, osym, mid, empty_n, empty_t, false)
                }
                mi += 1
            }
        }
        i += 1
    }
    i = 0
    while i < conc_tests.len() {
        let t = conc_tests[i]
        let mid: i64 = g_n_mod[t]
        if g_n_i0[t] >= 0 {
            g_cur_parse_mod = mid
            g_m_cur_ret_ty = -1
            g_n_i0[t] = mono_clone_block(g_n_i0[t], mid, empty_n, empty_t, -1)
        }
        i += 1
    }

    // Drain fixed-point worklist (transitive generics, nested generics, generic impl methods)
    var wi: i64 = 0
    while wi < g_m_wk_kind.len() {
        let wk: i64 = g_m_wk_kind[wi]
        let tmpl: i64 = g_m_wk_tmpl[wi]
        let tgt: i64 = g_m_wk_target[wi]
        let owner: i64 = g_m_wk_owner[wi]
        let wmod: i64 = g_m_wk_mod[wi]
        let sst: i64 = g_m_wk_sub_st[wi]
        let slen: i64 = g_m_wk_sub_len[wi]
        let wdepth: i64 = g_m_wk_depth[wi]
        wi += 1

        var snames = Vec.with_capacity(slen)
        var stys = Vec.with_capacity(slen)
        var si: i64 = 0
        while si < slen {
            snames.push(g_m_sub_names[sst + si])
            stys.push(g_m_sub_tys[sst + si])
            si += 1
        }
        let saved_d = g_m_cur_depth
        g_m_cur_depth = wdepth
        if wk == MW_FN_BODY {
            mono_expand_fn_body(tmpl, tgt, 0, wmod, snames, stys, false)
        } else if wk == MW_IMPL_MTH_BODY {
            mono_expand_fn_body(tmpl, tgt, owner, wmod, snames, stys, false)
        } else if wk == MW_NONSTRUCT_MTH_BODY {
            mono_expand_fn_body(tmpl, tgt, 0, wmod, snames, stys, owner != 0)
        }
        g_m_cur_depth = saved_d
    }

    // =========================================================================
    // Pass 5: Generate `impl __dyn_<Trait>` dynamic dispatch methods
    // =========================================================================
    mono_emit_dyn_dispatch_impls()

    // Drain any worklist items triggered while lowering `dyn Trait` signatures
    while wi < g_m_wk_kind.len() {
        let wk: i64 = g_m_wk_kind[wi]
        let tmpl: i64 = g_m_wk_tmpl[wi]
        let tgt: i64 = g_m_wk_target[wi]
        let owner: i64 = g_m_wk_owner[wi]
        let wmod: i64 = g_m_wk_mod[wi]
        let sst: i64 = g_m_wk_sub_st[wi]
        let slen: i64 = g_m_wk_sub_len[wi]
        let wdepth: i64 = g_m_wk_depth[wi]
        wi += 1

        var snames = Vec.with_capacity(slen)
        var stys = Vec.with_capacity(slen)
        var si: i64 = 0
        while si < slen {
            snames.push(g_m_sub_names[sst + si])
            stys.push(g_m_sub_tys[sst + si])
            si += 1
        }
        let saved_d = g_m_cur_depth
        g_m_cur_depth = wdepth
        if wk == MW_FN_BODY {
            mono_expand_fn_body(tmpl, tgt, 0, wmod, snames, stys, false)
        } else if wk == MW_IMPL_MTH_BODY {
            mono_expand_fn_body(tmpl, tgt, owner, wmod, snames, stys, false)
        } else if wk == MW_NONSTRUCT_MTH_BODY {
            mono_expand_fn_body(tmpl, tgt, 0, wmod, snames, stys, owner != 0)
        }
        g_m_cur_depth = saved_d
    }

    // =========================================================================
    // Pass 6: Rebuild unified NK_MODULE children (concrete + generated items)
    // =========================================================================
    var final_items = Vec.with_capacity(n + g_m_generated_items.len())
    i = 0
    while i < n {
        let it = ast_child(mod_node, i)
        if !g_m_is_gen_tmpl.contains(it) && !g_m_nonstruct_impls.contains(it) {
            final_items.push(it)
        }
        i += 1
    }
    i = 0
    while i < g_m_generated_items.len() {
        final_items.push(g_m_generated_items[i])
        i += 1
    }
    ast_set_children(mod_node, final_items)
    g_cur_parse_mod = 0

    diag_error_count() - err_before
}
