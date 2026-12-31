// Lower the linked Grace AST into the native backend's typed MIR.
// Function signatures and layouts are indexed before lowering. A worklist
// visits only reachable bodies, including generated closures, runtime helpers
// and tests. Entry-block stack slots are promoted by the MIR optimizer.

use std.str
use std.math
use std.bits
use std.collections.{HashMap, StrMap}
use std.sync.AtomicI64
use std.time
use std.io
use std.sys
use compiler.par.*
use compiler.ast.*
use compiler.mir.*
use compiler.mir_rpc.{mir_rpc_call, mir_rpc_register}
use compiler.native_std.*
use compiler.native_target.{NATIVE_WEB}
use compiler.parser.{g_link_platform}
use compiler.view_dsl.*
use compiler.value_kinds.{
    LK_SCALAR, LK_BOOL, LK_STR, LK_OWNED_STR, LK_VEC, LK_STACK_VEC,
    LK_BYTES, LK_STACK_BYTES, LK_ARENA, LK_HASHMAP, LK_HASHSET,
    LK_STRMAP, LK_BITSET, LK_DEQUE, LK_HEAP, LK_SB, LK_STRVEC,
    LK_HTML, LK_UINODE, LK_HTTP, LK_JSON, LK_RNG, LK_ATOMIC, LK_FLOAT,
    LK_JSON_BUILDER, LK_DICT, LK_REGEX, LK_CLI, LK_HTTP_REQ, LK_HTTP_RESP,
    LK_HTTP_CLIENT_RESP, LK_FN, LK_TUPLE, LK_FLAT_VEC, LK_STACK_FLAT_VEC,
    LK_EVENT_LOOP, LK_STRUCT_DROP, LK_CFN, LK_ENUM_DROP,
    LK_U8X16, LK_U8X32, LK_I32X4, LK_I32X8, LK_I32X16, LK_I64X2, LK_I64X4,
    LK_F32X4, LK_F32X8, LK_F32X16, LK_F64X2, LK_F64X4,
    LK_M8X16, LK_M8X32, LK_M32X4, LK_M32X8, LK_M32X16, LK_M64X2, LK_M64X4,
    LK_UI_APP, LK_UI_WINDOW, LK_UI_SIGNAL, LK_UI_STR_SIGNAL, LK_UI_CANVAS,
    LK_UI_EVENT, LK_UI_COLOR, LK_UI_STYLE, LK_UI_ROUTER, LK_UI_ROUTE, LK_UI_ROUTE_CTX,
    lk_is_bytes, lk_is_vec, lk_is_flat_vec, lk_is_any_vec, lk_is_str,
    lk_is_simd_vec, lk_is_simd_mask, lk_is_simd, lk_is_simd_float, lk_is_simd_unsigned,
    lk_simd_lanes, lk_simd_elem_bytes, lk_simd_byte_width, lk_simd_mask_of,
    lk_simd_from_name, lk_from_type_name, rt_static_ctor_kind, rt_return_kind,
    simd_method_ret_kind, str_owned_method,
}

// ===========================================================================
// 1. Field Storage Tags
// ===========================================================================

const FT_I64: i64  = 0
const FT_U8: i64   = 1
const FT_I8: i64   = 2
const FT_U16: i64  = 3
const FT_I16: i64  = 4
const FT_U32: i64  = 5
const FT_I32: i64  = 6
const FT_U64: i64  = 7
const FT_F32: i64  = 8
const FT_F64: i64  = 9
const FT_BOOL: i64 = 10

// ===========================================================================
// 2. Global Frontend Lowering State Tables (100% Symbol-Driven & Integer-Keyed)
// ===========================================================================

static mut g_ml_inited: i64        = 0
static mut g_ml_syms_inited: i64   = 0
static mut g_ml_checked_arith: i64 = 0
static mut g_ml_elided_bounds: i64 = 0
static mut g_ml_elided_div0: i64   = 0
static mut g_ml_helper_id: i64     = 0
static mut g_ml_has_server_fn: i64 = 0

// Pre-interned runtime & method SymIds (populated once per process)
static mut ML_RT_STR_FREE: i64 = 0
static mut ML_RT_STR_DUP: i64 = 0
static mut ML_RT_FREE: i64 = 0
static mut ML_RT_VEC_FREE: i64 = 0
static mut ML_RT_VEC_DROP_BUF: i64 = 0
static mut ML_RT_BYTES_FREE: i64 = 0
static mut ML_RT_BYTES_DROP_BUF: i64 = 0
static mut ML_RT_ARENA_FREE: i64 = 0
static mut ML_RT_MAP_FREE: i64 = 0
static mut ML_RT_SET_FREE: i64 = 0
static mut ML_RT_STRMAP_FREE: i64 = 0
static mut ML_RT_BITSET_FREE: i64 = 0
static mut ML_RT_DEQUE_FREE: i64 = 0
static mut ML_RT_HEAP_FREE: i64 = 0
static mut ML_RT_SB_FREE: i64 = 0
static mut ML_RT_STRVEC_FREE: i64 = 0
static mut ML_RT_HTML_FREE: i64 = 0
static mut ML_RT_UI_FREE: i64 = 0
static mut ML_RT_HTTP_FREE: i64 = 0
static mut ML_RT_JSON_FREE: i64 = 0
static mut ML_RT_RNG_FREE: i64 = 0
static mut ML_RT_ATOMIC_FREE: i64 = 0
static mut ML_RT_JB_FREE: i64 = 0
static mut ML_RT_DICT_FREE: i64 = 0
static mut ML_RT_REGEX_FREE: i64 = 0
static mut ML_RT_CLI_FREE: i64 = 0
static mut ML_RT_HTTP_RESP_FREE: i64 = 0
static mut ML_RT_HTTP_CRESP_FREE: i64 = 0
static mut ML_RT_EVLOOP_FREE: i64 = 0
static mut ML_RT_TRAP: i64 = 0
static mut ML_RT_ALLOC_STRUCT_SLOW: i64 = 0
static mut ML_RT_ALLOC: i64 = 0
static mut ML_RT_ARENA_PUSH: i64 = 0
static mut ML_RT_ARENA_POP: i64 = 0
static mut ML_RT_SIM_ENTER: i64 = 0
static mut ML_RT_SIM_LEAVE: i64 = 0
static mut ML_RT_MT_ENTER: i64 = 0
static mut ML_RT_MT_LEAVE: i64 = 0
static mut ML_RT_SIM_RACE2: i64 = 0
static mut ML_RT_SIM_ALL2: i64 = 0
static mut ML_RT_SIM_TIMEOUT: i64 = 0
static mut ML_RT_STR_HASH: i64 = 0
static mut ML_RT_VEC_GROW: i64 = 0
static mut ML_RT_VEC_POP: i64 = 0
static mut ML_RT_VEC_CLEAR: i64 = 0
static mut ML_RT_BYTES_GROW: i64 = 0
static mut ML_RT_BYTES_NEW: i64 = 0
static mut ML_RT_BYTES_WITH_CAP: i64 = 0
static mut ML_RT_BYTES_INIT: i64 = 0
static mut ML_RT_BYTES_INIT_CAP: i64 = 0
static mut ML_RT_BYTES_INIT_ZEROED: i64 = 0
static mut ML_RT_VEC_INIT: i64 = 0
static mut ML_RT_VEC_INIT_CAP: i64 = 0
static mut ML_RT_VEC_INIT_ZEROED: i64 = 0
static mut ML_RT_BUF_GROW: i64 = 0
static mut ML_RT_BUF_RESERVE: i64 = 0
static mut ML_RT_BUF_RESIZE_ZEROED: i64 = 0
static mut ML_RT_BUF_INIT_CAP: i64 = 0
static mut ML_RT_BUF_INIT_ZEROED: i64 = 0
static mut ML_RT_STR_LEN: i64 = 0
static mut ML_RT_STR_EQ: i64 = 0
static mut ML_RT_STR_CMP: i64 = 0
static mut ML_RT_STR_CONCAT: i64 = 0
static mut ML_RT_STR_BYTE_AT: i64 = 0
static mut ML_RT_STR_FIND: i64 = 0
static mut ML_RT_STR_FROM_F64: i64 = 0
static mut ML_RT_STR_FROM_U64: i64 = 0
static mut ML_RT_STR_PARSE_I64_OR: i64 = 0
static mut ML_RT_STR_PARSE_U64_OR: i64 = 0
static mut ML_RT_STR_PARSE_F64_OR: i64 = 0
static mut ML_RT_SB_WITH_CAP: i64 = 0
static mut ML_RT_SB_PUSH_STR: i64 = 0
static mut ML_RT_SB_PUSH_I64: i64 = 0
static mut ML_RT_SB_PUSH_U64: i64 = 0
static mut ML_RT_SB_PUSH_F64: i64 = 0
static mut ML_RT_SB_FINISH: i64 = 0
static mut ML_RT_SB_LEN: i64 = 0
static mut ML_RT_SB_CAP: i64 = 0
static mut ML_RT_VEC_WITH_CAP: i64 = 0
static mut ML_RT_VEC_PUSH: i64 = 0
static mut ML_RT_STRVEC_WITH_CAP: i64 = 0
static mut ML_RT_STRVEC_PUSH: i64 = 0
static mut ML_RT_STRVEC_GET: i64 = 0
static mut ML_RT_STRVEC_SET: i64 = 0
static mut ML_RT_STRVEC_LEN: i64 = 0
static mut ML_RT_MAP_GET_OR: i64 = 0
static mut ML_RT_MAP_INSERT: i64 = 0
static mut ML_RT_MAP_LEN: i64 = 0
static mut ML_RT_STRMAP_GET_OR: i64 = 0
static mut ML_RT_STRMAP_INSERT: i64 = 0
static mut ML_RT_DICT_GET: i64 = 0
static mut ML_RT_DICT_SET: i64 = 0
static mut ML_RT_JSON_PARSE_OWNED: i64 = 0
static mut ML_RT_PRINTLN_STR: i64 = 0
static mut ML_RT_RT_INIT: i64 = 0
static mut ML_RT_UI_ELEM: i64 = 0
static mut ML_RT_UI_BEGIN_CHILD: i64 = 0
static mut ML_RT_UI_END_CHILD: i64 = 0
static mut ML_RT_UI_SET_PROP_BOOL: i64 = 0
static mut ML_RT_UI_SET_PROP_STR: i64 = 0
static mut ML_RT_UI_SET_PROP_F64: i64 = 0
static mut ML_RT_UI_SET_PROP_I64: i64 = 0
static mut ML_RT_UI_SET_PROP_FN: i64 = 0
static mut ML_RT_UI_SET_STYLE: i64 = 0
static mut ML_RT_UI_APPEND_CHILD: i64 = 0
static mut ML_RT_UI_APPEND_TEXT: i64 = 0
static mut ML_RT_UI_APPEND_BOOL: i64 = 0
static mut ML_RT_UI_APPEND_I64: i64 = 0
static mut ML_RT_UI_FRAGMENT: i64 = 0
static mut ML_RT_UI_PROP_F64: i64 = 0
static mut ML_RT_HTML_WITH_CAP: i64 = 0
static mut ML_RT_HTML_RAW_LEN: i64 = 0
static mut ML_RT_HTML_RAW: i64 = 0
static mut ML_RT_HTML_TEXT: i64 = 0
static mut ML_RT_HTML_BOOL: i64 = 0
static mut ML_RT_HTML_I64: i64 = 0
static mut ML_RT_HTML_CODE_GRACE: i64 = 0
static mut ML_RT_HTML_FINISH: i64 = 0

// Frequently compared SymIds in mir_lower
static mut MS_U8: i64 = 0
static mut MS_I8: i64 = 0
static mut MS_U16: i64 = 0
static mut MS_I16: i64 = 0
static mut MS_U32: i64 = 0
static mut MS_I32: i64 = 0
static mut MS_U64: i64 = 0
static mut MS_I64: i64 = 0
static mut MS_ISIZE: i64 = 0
static mut MS_USIZE: i64 = 0
static mut MS_CHAR: i64 = 0
static mut MS_F32: i64 = 0
static mut MS_F64: i64 = 0
static mut MS_BOOL: i64 = 0
static mut MS_NAMED: i64 = 0
static mut MS_CAP: i64 = 0
static mut MS_RESERVE: i64 = 0
static mut MS_RESIZE_ZEROED: i64 = 0
static mut MS_PUSH_ZEROED: i64 = 0
static mut MS_PUSH_BYTE: i64 = 0
static mut MS_INSERT: i64 = 0
static mut MS_FROM_STR: i64 = 0
static mut MS_PARSE_I64: i64 = 0
static mut MS_PARSE_I64_OR: i64 = 0
static mut MS_PARSE_U64: i64 = 0
static mut MS_PARSE_U64_OR: i64 = 0
static mut MS_RESULT: i64 = 0
static mut MS_BATCH: i64 = 0
static mut MS_SPAWN: i64 = 0
static mut MS_TP_SUBMIT: i64 = 0
static mut MS_TP_TRY_SUBMIT: i64 = 0
static mut MS_ONCE_CALL: i64 = 0
static mut MS_PURE_STYLE: i64 = 0
static mut MS_MOD_UI_PURE: i64 = 0
static mut MS_MOD_THREAD: i64 = 0
static mut MS_MOD_SYNC: i64 = 0
static mut MS_TRUE_STR: i64 = 0
static mut MS_FALSE_STR: i64 = 0
static mut MS_HTTP_SERVER: i64 = 0

// Direct-indexed fast tables for built-in type/method SymIds (0..g_ml_fast_sym_lim-1)
static mut g_ml_fast_sym_lim: i64 = 0
static mut g_ml_fast_type_lk: Vec[i64] = 0
static mut g_ml_fast_simd_lk: Vec[i64] = 0
static mut g_ml_fast_ftag: Vec[i64] = 0
static mut g_ml_fast_mth_fl: Vec[i64] = 0

const MF_OWNED_STR_MTH: i64   = 1   // finish, get_str, at_str, get_path, to_str, tag, id, class, text, prop, to_json, to_html, join
const MF_BOOL_MTH: i64        = 2   // is_empty, contains, starts_with, ends_with, has_prop, is_valid, is_match, has_key, has, ok, get_bool, test
const MF_STR_OWNED_MTH: i64   = 4   // trim, to_ascii_lower, to_ascii_upper, to_lower, to_upper, slice, replace, replace_all, repeat, strip_prefix, strip_suffix, pad_left, pad_right
const MF_NLL_SAFE_MOD: i64    = 8   // std.enc, std.crypto, std.crypto_pure, std.hash, std.fs, std.str, std.json, std.json_pure, std.bits, std.io, std.sort
const MF_NLL_BORROW_RECV: i64 = 16  // json, data_ptr, as_ptr, ptr, raw_ptr, as_bytes, as_str, view, iter
const MF_NLL_PRINT_FN: i64    = 32  // println, print, eprintln, eprint, assert
const MF_STR_CMP_MTH: i64     = 64  // eq, cmp, find, rfind, find_from, starts_with, ends_with, count_byte, is_valid_utf8, parse_i64_or
const MF_BYTES_I64_MTH: i64   = 128 // slice_eq, slice_eq_str, eq, slice_hash, slice_parse_i64, find_byte, count_byte

// Module-level symbol & type metadata (100% integer HashMaps keyed by SymId or packed (a<<32)|b)
const CE_ERR: i64   = 0
const CE_INT: i64   = 1
const CE_BOOL: i64  = 2
const CE_FLOAT: i64 = 3
const CE_STR: i64   = 4
const CE_ARR: i64   = 5
const CE_BYTES: i64 = 6

static mut g_ml_const_i64: HashMap      = 0 // const_sym -> i64 (or bool 0/1 or f64 bits)
static mut g_ml_const_kind: HashMap     = 0 // const_sym -> CE_*
static mut g_ml_const_str_sym: HashMap  = 0 // const_sym -> ast lit node
static mut g_ml_const_bytes_bid: HashMap = 0 // const_sym -> ast_blit id for `include_bytes`
static mut g_ml_const_str_idx: HashMap  = 0 // const_sym -> index into g_ml_const_str_pool
static mut g_ml_const_str_pool: StrVec  = 0 // evaluated const/static strings
static mut g_ml_const_decl: HashMap     = 0 // const_sym -> NK_CONST ast node
static mut g_ml_const_visiting: HashMap = 0 // const_sym -> 1 (cycle guard)
static mut g_ml_const_list: Vec[i64]    = 0 // NK_CONST nodes deferred until prescan registers fns/structs
static mut g_ml_const_ftag: HashMap     = 0 // const_sym -> FT_*
static mut g_ml_const_arr_data: Bytes   = 0 // packed little-endian bytes for const arrays & byte blobs
static mut g_ml_const_arr_off: HashMap  = 0 // const_sym -> byte offset in g_ml_const_arr_data
static mut g_ml_const_arr_len: HashMap  = 0 // const_sym -> element count
static mut g_ml_const_arr_ftag: HashMap = 0 // const_sym -> element FT_*
static mut g_ml_const_failed: HashMap   = 0 // const_sym -> 1 (const_eval already reported error)
static mut g_ml_static_kind: HashMap    = 0 // sym -> LK_*
static mut g_ml_static_mty: HashMap     = 0 // sym -> MT_*
static mut g_ml_static_ftag: HashMap    = 0 // sym -> FT_*
static mut g_ml_static_decl: HashMap    = 0 // sym -> ast_node
static mut g_ml_static_stype: HashMap   = 0 // sym -> st_sym
static mut g_ml_static_velem: HashMap   = 0 // sym -> ve_id
static mut g_ml_static_gid: HashMap     = 0 // sym -> MirMod gid

static mut g_ml_ui_methods: HashMap     = 0 // ui_rt_sym -> ast_node
static mut g_ml_ui_owned: HashMap       = 0 // fn_sym -> 1
static mut g_ml_exports: Vec[i64]       = 0 // fn_sym
static mut g_ml_link_libs: StrVec       = 0 // @link("...") libraries from NK_EXTERN blocks
static mut g_ml_fn_ret_kind: HashMap    = 0 // fn_sym -> LK_*
static mut g_ml_fn_ret_mtys: HashMap    = 0 // fn_sym -> MT_*
static mut g_ml_fn_ret_ftag: HashMap    = 0 // fn_sym -> FT_*
static mut g_ml_fn_ret_stype: HashMap   = 0 // fn_sym -> st_sym
static mut g_ml_fn_ret_tkinds: HashMap  = 0 // fn_sym -> tk_sym
static mut g_ml_fn_ret_velem: HashMap   = 0 // fn_sym -> ve_id
static mut g_ml_fn_pmty_off: HashMap    = 0 // fn_sym -> offset in g_ml_pmty_pool (-1 if none)
static mut g_ml_pmty_pool: Vec[i64]     = 0 // flat pool of param MT_* types
static mut g_ml_fn_param_count: HashMap = 0 // fn_sym -> np
static mut g_ml_fn_ref_mask: HashMap    = 0 // fn_sym -> mask
static mut g_ml_fn_cfn_mask: HashMap    = 0 // fn_sym -> bitmask of `extern "C" fn` params
static mut g_ml_ext_variadic: HashMap   = 0 // fn_sym -> 1 if FN_VARIADIC
static mut g_ml_cabi_fn_syms: Vec[i64]  = 0 // prescanned FN_EXTERN | FN_C_ABI fn_syms
static mut g_ml_cabi_fn_asts: Vec[i64]  = 0 // parallel AST nodes for C-ABI signature pass
static mut g_ml_fn_cabi_ret_sz: HashMap = 0 // fn_sym -> 1..16 if C-ABI integer struct return by value
static mut g_ml_fn_cabi_pinfo_off: HashMap = 0 // fn_sym -> offset in g_ml_cabi_pinfo_pool
static mut g_ml_cabi_pinfo_pool: Vec[i64]  = 0 // per AST param: 0 or 1..16 C-ABI by-value struct byte size
static mut g_ml_fn_cabi_mir_np: HashMap = 0 // fn_sym -> expanded MIR param count for C-ABI struct params
static mut g_ml_fn_ret_is_ref: HashMap  = 0 // fn_sym -> 1 (scalar ref slot-pointer mode)
static mut g_ml_fn_ret_borrowed: HashMap = 0 // fn_sym -> 1 (any NK_TY_REF return: non-owning)
static mut g_ml_fn_take_mask: HashMap   = 0 // fn_sym -> bitmask of PM_TAKE params
static mut g_ml_fn_take_str_mask: HashMap = 0 // fn_sym -> bitmask of PM_TAKE str params
static mut g_ml_take_self_mths: HashMap = 0 // raw method sym -> 1 if any impl has `take self`
static mut g_ml_struct_is_copy: HashMap = 0 // st_sym -> 1 for `copy struct`
static mut g_ml_fn_thunk_gid: HashMap   = 0 // fn_sym -> gid
static mut g_ml_fn_thunk_fid: HashMap   = 0 // fn_sym -> tfid
static mut g_ml_throwing_fns: HashMap   = 0 // fn_sym -> 1
static mut g_ml_defined_fns: HashMap    = 0 // fn_sym -> ast_node
static mut g_ml_ext_fn_ret_lk: HashMap  = 0 // fn_sym -> LK_*
static mut g_ml_impl_mth: HashMap       = 0 // (st_sym<<32)|mth_sym -> fn_sym
static mut g_ml_struct_drop_fn: HashMap = 0 // st_sym -> drop_fn_sym
static mut g_ml_runtime: HashMap        = 0 // raw_sym -> mangled_fn_sym
static mut g_ml_runtime_short: HashMap  = 0 // short_sym (without "grace_") -> mangled_fn_sym
static mut g_ml_str_fns: Vec[i64]       = 0 // fn_sym
static mut g_ml_owner: HashMap          = 0 // fn_sym -> owner_st_sym

// Fast per-fid & runtime resolution caches (avoid StrMap/Dict on every call!)
static mut g_ml_sym_to_fid: HashMap     = 0 // fn_sym -> fid
static mut g_ml_fid_sym: Vec[i64]       = 0 // fid -> fn_sym
static mut g_ml_fid_ast: Vec[i64]       = 0 // fid -> ast_node (-1 if synthetic)
static mut g_ml_fid_pmty_off: Vec[i64]  = 0 // fid -> offset in g_ml_pmty_pool (-1 if none)
static mut g_ml_fid_pcount: Vec[i64]    = 0 // fid -> declared param count
static mut g_ml_fid_flags: Vec[i64]     = 0 // bit0=throws, bit1=ret_is_ref, bit2=ret_is_pair

// Struct layout tables (keyed by st_sym or (st_sym<<32)|field_sym)
static mut g_ml_struct_fidx: HashMap    = 0
static mut g_ml_struct_foff: HashMap    = 0
static mut g_ml_struct_ftag: HashMap    = 0
static mut g_ml_struct_fkind: HashMap   = 0
static mut g_ml_struct_fstype: HashMap  = 0 // -> field st_sym
static mut g_ml_struct_fvelem: HashMap  = 0 // -> ve_id
static mut g_ml_struct_flen: HashMap    = 0
static mut g_ml_struct_size: HashMap    = 0
static mut g_ml_struct_align: HashMap   = 0
static mut g_ml_struct_decl: HashMap    = 0 // st_sym -> NK_STRUCT node
static mut g_ml_struct_is_c: HashMap    = 0 // st_sym -> 1 for extern/@repr(C)/@packed
static mut g_ml_struct_has_inline: HashMap = 0 // st_sym -> 1 if any inline struct/array field
static mut g_ml_struct_visiting: HashMap = 0 // st_sym -> 1 cycle guard during layout
static mut g_ml_struct_list: Vec[i64]   = 0 // st_syms discovered in prescan
static mut g_ml_struct_f_inline_st: HashMap = 0 // (st_sym<<32)|fsym -> nested C st_sym
static mut g_ml_struct_f_arr_len: HashMap   = 0 // (st_sym<<32)|fsym -> N
static mut g_ml_struct_f_arr_ftag: HashMap  = 0 // (st_sym<<32)|fsym -> FT_* (>=0) or -est (<0)
static mut g_ml_struct_f_arr_lk: HashMap    = 0 // (st_sym<<32)|fsym -> elem LK_*
static mut g_ml_struct_ftkinds: HashMap     = 0 // (st_sym<<32)|fsym -> encoded fn/tuple tkinds
static mut g_ml_struct_fref: HashMap        = 0 // (st_sym<<32)|fsym -> 1 if field type is `ref T`
static mut g_ml_synth_drop_st: HashMap      = 0 // synthetic drop fn_sym -> st_sym
static mut g_ml_struct_no_autodrop: HashMap = 0 // st_sym -> 1 if unsafe to auto-synthesize __drop

// Enum metadata tables (keyed by en_sym or (en_sym<<32)|var_sym)
static mut g_ml_enum_decl: HashMap      = 0 // en_sym -> NK_ENUM node
static mut g_ml_enum_list: Vec[i64]     = 0 // en_syms discovered in prescan
static mut g_ml_enum_niche: HashMap     = 0 // en_sym -> 1 (boxed 2-var) | 2 (direct non-null ptr niche)
static mut g_ml_enum_drop_fn: HashMap   = 0 // en_sym -> drop_fn_sym
static mut g_ml_synth_drop_en: HashMap  = 0 // synthetic drop fn_sym -> en_sym
static mut g_ml_var_tag: HashMap        = 0 // (en_sym<<32)|v_sym -> tag
static mut g_ml_var_arity: HashMap      = 0 // (en_sym<<32)|v_sym -> arity
static mut g_ml_var_fb_enum: HashMap    = 0 // v_sym -> en_sym

static mut g_ml_prescan_non_i64_field: i64 = 0
static mut g_ml_prescan_int_flat_vec: i64 = 0
pub fn mir_lower_elided_bounds() -> i64 { g_ml_elided_bounds }
pub fn mir_lower_elided_div0() -> i64 { g_ml_elided_div0 }

fn ml_pack2(a: i64, b: i64) -> i64 {
    (a << 32) | (b & 0xFFFFFFFF)
}

fn ml_fast_set(mut v: Vec[i64], id: i64, val: i64) {
    while v.len() <= id { v.push(0) }
    v[id] = val
}

fn ml_fast_or(mut v: Vec[i64], id: i64, fl: i64) {
    while v.len() <= id { v.push(0) }
    v[id] = v[id] | fl
}

fn ml_reg_type_lk(name: str, lk: i64) {
    ml_fast_set(mut g_ml_fast_type_lk, sym_intern_str(name), lk)
}

fn ml_reg_simd_lk(name: str, lk: i64) {
    let id = sym_intern_str(name)
    ml_fast_set(mut g_ml_fast_type_lk, id, lk)
    ml_fast_set(mut g_ml_fast_simd_lk, id, lk)
}

fn ml_reg_ftag(name: str, ft: i64) {
    ml_fast_set(mut g_ml_fast_ftag, sym_intern_str(name), ft)
}

fn ml_reg_mfl(name: str, fl: i64) {
    ml_fast_or(mut g_ml_fast_mth_fl, sym_intern_str(name), fl)
}

fn ml_init_syms() {
    if g_ml_syms_inited != 0 { return }
    sym_init()
    ML_RT_STR_FREE = sym_intern_str("grace_str_free")
    ML_RT_STR_DUP = sym_intern_str("grace_str_dup")
    ML_RT_FREE = sym_intern_str("grace_free")
    ML_RT_VEC_FREE = sym_intern_str("grace_vec_free")
    ML_RT_VEC_DROP_BUF = sym_intern_str("grace_vec_drop_buf")
    ML_RT_BYTES_FREE = sym_intern_str("grace_bytes_free")
    ML_RT_BYTES_DROP_BUF = sym_intern_str("grace_bytes_drop_buf")
    ML_RT_ARENA_FREE = sym_intern_str("grace_arena_free")
    ML_RT_MAP_FREE = sym_intern_str("grace_map_free")
    ML_RT_SET_FREE = sym_intern_str("grace_set_free")
    ML_RT_STRMAP_FREE = sym_intern_str("grace_strmap_free")
    ML_RT_BITSET_FREE = sym_intern_str("grace_bitset_free")
    ML_RT_DEQUE_FREE = sym_intern_str("grace_deque_free")
    ML_RT_HEAP_FREE = sym_intern_str("grace_heap_free")
    ML_RT_SB_FREE = sym_intern_str("grace_sb_free")
    ML_RT_STRVEC_FREE = sym_intern_str("grace_strvec_free")
    ML_RT_HTML_FREE = sym_intern_str("grace_html_free")
    ML_RT_UI_FREE = sym_intern_str("grace_ui_free")
    ML_RT_HTTP_FREE = sym_intern_str("grace_http_free")
    ML_RT_JSON_FREE = sym_intern_str("grace_json_free")
    ML_RT_RNG_FREE = sym_intern_str("grace_rng_free")
    ML_RT_ATOMIC_FREE = sym_intern_str("grace_atomic_free")
    ML_RT_JB_FREE = sym_intern_str("grace_jb_free")
    ML_RT_DICT_FREE = sym_intern_str("grace_dict_free")
    ML_RT_REGEX_FREE = sym_intern_str("grace_regex_free")
    ML_RT_CLI_FREE = sym_intern_str("grace_cli_free")
    ML_RT_HTTP_RESP_FREE = sym_intern_str("grace_http_resp_free")
    ML_RT_HTTP_CRESP_FREE = sym_intern_str("grace_http_cresp_free")
    ML_RT_EVLOOP_FREE = sym_intern_str("grace_evloop_free")
    ML_RT_TRAP = sym_intern_str("grace_trap")
    ML_RT_ALLOC_STRUCT_SLOW = sym_intern_str("grace_alloc_struct_slow")
    ML_RT_ALLOC = sym_intern_str("grace_alloc")
    ML_RT_ARENA_PUSH = sym_intern_str("grace_arena_push")
    ML_RT_ARENA_POP = sym_intern_str("grace_arena_pop")
    ML_RT_SIM_ENTER = sym_intern_str("grace_sim_enter")
    ML_RT_SIM_LEAVE = sym_intern_str("grace_sim_leave")
    ML_RT_MT_ENTER = sym_intern_str("grace_mt_enter")
    ML_RT_MT_LEAVE = sym_intern_str("grace_mt_leave")
    ML_RT_SIM_RACE2 = sym_intern_str("grace_sim_race2")
    ML_RT_SIM_ALL2 = sym_intern_str("grace_sim_all2")
    ML_RT_SIM_TIMEOUT = sym_intern_str("grace_sim_timeout")
    ML_RT_STR_HASH = sym_intern_str("grace_str_hash")
    ML_RT_VEC_GROW = sym_intern_str("grace_vec_grow")
    ML_RT_VEC_POP = sym_intern_str("grace_vec_pop")
    ML_RT_VEC_CLEAR = sym_intern_str("grace_vec_clear")
    ML_RT_BYTES_GROW = sym_intern_str("grace_bytes_grow")
    ML_RT_BYTES_NEW = sym_intern_str("grace_bytes_new")
    ML_RT_BYTES_WITH_CAP = sym_intern_str("grace_bytes_with_capacity")
    ML_RT_BYTES_INIT = sym_intern_str("grace_bytes_init")
    ML_RT_BYTES_INIT_CAP = sym_intern_str("grace_bytes_init_cap")
    ML_RT_BYTES_INIT_ZEROED = sym_intern_str("grace_bytes_init_zeroed")
    ML_RT_VEC_INIT = sym_intern_str("grace_vec_init")
    ML_RT_VEC_INIT_CAP = sym_intern_str("grace_vec_init_cap")
    ML_RT_VEC_INIT_ZEROED = sym_intern_str("grace_vec_init_zeroed")
    ML_RT_BUF_GROW = sym_intern_str("grace_buf_grow")
    ML_RT_BUF_RESERVE = sym_intern_str("grace_buf_reserve")
    ML_RT_BUF_RESIZE_ZEROED = sym_intern_str("grace_buf_resize_zeroed")
    ML_RT_BUF_INIT_CAP = sym_intern_str("grace_buf_init_cap")
    ML_RT_BUF_INIT_ZEROED = sym_intern_str("grace_buf_init_zeroed")
    ML_RT_STR_LEN = sym_intern_str("grace_str_len")
    ML_RT_STR_EQ = sym_intern_str("grace_str_eq")
    ML_RT_STR_CMP = sym_intern_str("grace_str_cmp")
    ML_RT_STR_CONCAT = sym_intern_str("grace_str_concat")
    ML_RT_STR_BYTE_AT = sym_intern_str("grace_str_byte_at")
    ML_RT_STR_FIND = sym_intern_str("grace_str_find")
    ML_RT_STR_FROM_F64 = sym_intern_str("grace_str_from_f64")
    ML_RT_STR_FROM_U64 = sym_intern_str("grace_str_from_u64")
    ML_RT_STR_PARSE_I64_OR = sym_intern_str("grace_str_parse_i64_or")
    ML_RT_STR_PARSE_U64_OR = sym_intern_str("grace_str_parse_u64_or")
    ML_RT_STR_PARSE_F64_OR = sym_intern_str("grace_str_parse_f64_or")
    ML_RT_SB_WITH_CAP = sym_intern_str("grace_sb_with_capacity")
    ML_RT_SB_PUSH_STR = sym_intern_str("grace_sb_push_str")
    ML_RT_SB_PUSH_I64 = sym_intern_str("grace_sb_push_i64")
    ML_RT_SB_PUSH_U64 = sym_intern_str("grace_sb_push_u64")
    ML_RT_SB_PUSH_F64 = sym_intern_str("grace_sb_push_f64")
    ML_RT_SB_FINISH = sym_intern_str("grace_sb_finish")
    ML_RT_SB_LEN = sym_intern_str("grace_sb_len")
    ML_RT_SB_CAP = sym_intern_str("grace_sb_capacity")
    ML_RT_VEC_WITH_CAP = sym_intern_str("grace_vec_with_capacity")
    ML_RT_VEC_PUSH = sym_intern_str("grace_vec_push")
    ML_RT_STRVEC_WITH_CAP = sym_intern_str("grace_strvec_with_capacity")
    ML_RT_STRVEC_PUSH = sym_intern_str("grace_strvec_push")
    ML_RT_STRVEC_GET = sym_intern_str("grace_strvec_get")
    ML_RT_STRVEC_SET = sym_intern_str("grace_strvec_set")
    ML_RT_STRVEC_LEN = sym_intern_str("grace_strvec_len")
    ML_RT_MAP_GET_OR = sym_intern_str("grace_map_get_or")
    ML_RT_MAP_INSERT = sym_intern_str("grace_map_insert")
    ML_RT_MAP_LEN = sym_intern_str("grace_map_len")
    ML_RT_STRMAP_GET_OR = sym_intern_str("grace_strmap_get_or")
    ML_RT_STRMAP_INSERT = sym_intern_str("grace_strmap_insert")
    ML_RT_DICT_GET = sym_intern_str("grace_dict_get")
    ML_RT_DICT_SET = sym_intern_str("grace_dict_set")
    ML_RT_JSON_PARSE_OWNED = sym_intern_str("grace_json___parse_owned")
    ML_RT_PRINTLN_STR = sym_intern_str("grace_println_str")
    ML_RT_RT_INIT = sym_intern_str("grace_rt_init")
    ML_RT_UI_ELEM = sym_intern_str("grace_ui_elem")
    ML_RT_UI_BEGIN_CHILD = sym_intern_str("grace_ui_begin_child")
    ML_RT_UI_END_CHILD = sym_intern_str("grace_ui_end_child")
    ML_RT_UI_SET_PROP_BOOL = sym_intern_str("grace_ui_set_prop_bool")
    ML_RT_UI_SET_PROP_STR = sym_intern_str("grace_ui_set_prop_str")
    ML_RT_UI_SET_PROP_F64 = sym_intern_str("grace_ui_set_prop_f64")
    ML_RT_UI_SET_PROP_I64 = sym_intern_str("grace_ui_set_prop_i64")
    ML_RT_UI_SET_PROP_FN = sym_intern_str("grace_ui_set_prop_fn")
    ML_RT_UI_SET_STYLE = sym_intern_str("grace_ui_set_style")
    ML_RT_UI_APPEND_CHILD = sym_intern_str("grace_ui_append_child")
    ML_RT_UI_APPEND_TEXT = sym_intern_str("grace_ui_append_text")
    ML_RT_UI_APPEND_BOOL = sym_intern_str("grace_ui_append_bool")
    ML_RT_UI_APPEND_I64 = sym_intern_str("grace_ui_append_i64")
    ML_RT_UI_FRAGMENT = sym_intern_str("grace_ui_fragment")
    ML_RT_UI_PROP_F64 = sym_intern_str("grace_ui_prop_f64")
    ML_RT_HTML_WITH_CAP = sym_intern_str("grace_html_with_capacity")
    ML_RT_HTML_RAW_LEN = sym_intern_str("grace_html_raw_len")
    ML_RT_HTML_RAW = sym_intern_str("grace_html_raw")
    ML_RT_HTML_TEXT = sym_intern_str("grace_html_text")
    ML_RT_HTML_BOOL = sym_intern_str("grace_html_bool")
    ML_RT_HTML_I64 = sym_intern_str("grace_html_i64")
    ML_RT_HTML_CODE_GRACE = sym_intern_str("grace_html_code_grace")
    ML_RT_HTML_FINISH = sym_intern_str("grace_html_finish")

    MS_U8 = sym_intern_str("u8")
    MS_I8 = sym_intern_str("i8")
    MS_U16 = sym_intern_str("u16")
    MS_I16 = sym_intern_str("i16")
    MS_U32 = sym_intern_str("u32")
    MS_I32 = sym_intern_str("i32")
    MS_U64 = sym_intern_str("u64")
    MS_I64 = sym_intern_str("i64")
    MS_ISIZE = sym_intern_str("isize")
    MS_USIZE = sym_intern_str("usize")
    MS_CHAR = sym_intern_str("char")
    MS_F32 = sym_intern_str("f32")
    MS_F64 = sym_intern_str("f64")
    MS_BOOL = sym_intern_str("bool")
    MS_NAMED = sym_intern_str("__named")
    MS_CAP = sym_intern_str("cap")
    MS_RESERVE = sym_intern_str("reserve")
    MS_RESIZE_ZEROED = sym_intern_str("resize_zeroed")
    MS_PUSH_ZEROED = sym_intern_str("push_zeroed")
    MS_PUSH_BYTE = sym_intern_str("push_byte")
    MS_INSERT = sym_intern_str("insert")
    MS_FROM_STR = sym_intern_str("from_str")
    MS_PARSE_I64 = sym_intern_str("parse_i64")
    MS_PARSE_I64_OR = sym_intern_str("parse_i64_or")
    MS_PARSE_U64 = sym_intern_str("parse_u64")
    MS_PARSE_U64_OR = sym_intern_str("parse_u64_or")
    MS_RESULT = sym_intern_str("result")
    MS_BATCH = sym_intern_str("batch")
    MS_SPAWN = sym_intern_str("spawn")
    MS_TP_SUBMIT = sym_intern_str("ThreadPool_submit")
    MS_TP_TRY_SUBMIT = sym_intern_str("ThreadPool_try_submit")
    MS_ONCE_CALL = sym_intern_str("Once_call_once")
    MS_PURE_STYLE = sym_intern_str("PureStyle")
    MS_MOD_UI_PURE = sym_intern_str("std.ui_pure")
    MS_MOD_THREAD = sym_intern_str("std.thread")
    MS_MOD_SYNC = sym_intern_str("std.sync")
    MS_TRUE_STR = sym_intern_str("true")
    MS_FALSE_STR = sym_intern_str("false")
    MS_HTTP_SERVER = sym_intern_str("HttpServer")

    g_ml_fast_type_lk = Vec[i64].with_capacity(512)
    g_ml_fast_simd_lk = Vec[i64].with_capacity(512)
    g_ml_fast_ftag    = Vec[i64].with_capacity(512)
    g_ml_fast_mth_fl  = Vec[i64].with_capacity(512)

    ml_reg_type_lk("bool", LK_BOOL)
    ml_reg_type_lk("f64", LK_FLOAT)
    ml_reg_type_lk("f32", LK_FLOAT)
    ml_reg_type_lk("str", LK_STR)
    ml_reg_type_lk("Bytes", LK_BYTES)
    ml_reg_type_lk("Vec", LK_VEC)
    ml_reg_type_lk("Arena", LK_ARENA)
    ml_reg_type_lk("HashMap", LK_HASHMAP)
    ml_reg_type_lk("SecureMap", LK_HASHMAP)
    ml_reg_type_lk("HashSet", LK_HASHSET)
    ml_reg_type_lk("StrMap", LK_STRMAP)
    ml_reg_type_lk("BitSet", LK_BITSET)
    ml_reg_type_lk("Deque", LK_DEQUE)
    ml_reg_type_lk("BinaryHeap", LK_HEAP)
    ml_reg_type_lk("StringBuilder", LK_SB)
    ml_reg_type_lk("StrVec", LK_STRVEC)
    ml_reg_type_lk("Html", LK_HTML)
    ml_reg_type_lk("UiNode", LK_UINODE)
    ml_reg_type_lk("App", LK_UI_APP)
    ml_reg_type_lk("Window", LK_UI_WINDOW)
    ml_reg_type_lk("Signal", LK_UI_SIGNAL)
    ml_reg_type_lk("StrSignal", LK_UI_STR_SIGNAL)
    ml_reg_type_lk("UiCanvas", LK_UI_CANVAS)
    ml_reg_type_lk("UiEvent", LK_UI_EVENT)
    ml_reg_type_lk("Color", LK_UI_COLOR)
    ml_reg_type_lk("Style", LK_UI_STYLE)
    ml_reg_type_lk("Router", LK_UI_ROUTER)
    ml_reg_type_lk("Route", LK_UI_ROUTE)
    ml_reg_type_lk("RouteCtx", LK_UI_ROUTE_CTX)
    ml_reg_type_lk("HttpServer", LK_HTTP)
    ml_reg_type_lk("JsonDoc", LK_JSON)
    ml_reg_type_lk("Rng", LK_RNG)
    ml_reg_type_lk("AtomicI64", LK_ATOMIC)
    ml_reg_type_lk("JsonBuilder", LK_JSON_BUILDER)
    ml_reg_type_lk("Dict", LK_DICT)
    ml_reg_type_lk("Regex", LK_REGEX)
    ml_reg_type_lk("Cli", LK_CLI)
    ml_reg_type_lk("Request", LK_HTTP_REQ)
    ml_reg_type_lk("Response", LK_HTTP_RESP)
    ml_reg_type_lk("HttpResp", LK_HTTP_CLIENT_RESP)
    ml_reg_type_lk("EventLoop", LK_EVENT_LOOP)

    ml_reg_simd_lk("u8x16", LK_U8X16)
    ml_reg_simd_lk("u8x32", LK_U8X32)
    ml_reg_simd_lk("i32x4", LK_I32X4)
    ml_reg_simd_lk("i32x8", LK_I32X8)
    ml_reg_simd_lk("i32x16", LK_I32X16)
    ml_reg_simd_lk("i64x2", LK_I64X2)
    ml_reg_simd_lk("i64x4", LK_I64X4)
    ml_reg_simd_lk("f32x4", LK_F32X4)
    ml_reg_simd_lk("f32x8", LK_F32X8)
    ml_reg_simd_lk("f32x16", LK_F32X16)
    ml_reg_simd_lk("f64x2", LK_F64X2)
    ml_reg_simd_lk("f64x4", LK_F64X4)
    ml_reg_simd_lk("m8x16", LK_M8X16)
    ml_reg_simd_lk("m8x32", LK_M8X32)
    ml_reg_simd_lk("m32x4", LK_M32X4)
    ml_reg_simd_lk("m32x8", LK_M32X8)
    ml_reg_simd_lk("m32x16", LK_M32X16)
    ml_reg_simd_lk("m64x2", LK_M64X2)
    ml_reg_simd_lk("m64x4", LK_M64X4)

    ml_reg_ftag("u8", FT_U8)
    ml_reg_ftag("i8", FT_I8)
    ml_reg_ftag("u16", FT_U16)
    ml_reg_ftag("i16", FT_I16)
    ml_reg_ftag("u32", FT_U32)
    ml_reg_ftag("char", FT_U32)
    ml_reg_ftag("i32", FT_I32)
    ml_reg_ftag("u64", FT_U64)
    ml_reg_ftag("usize", FT_U64)
    ml_reg_ftag("f32", FT_F32)
    ml_reg_ftag("f64", FT_F64)
    ml_reg_ftag("bool", FT_BOOL)

    ml_reg_mfl("finish", MF_OWNED_STR_MTH)
    ml_reg_mfl("get_str", MF_OWNED_STR_MTH)
    ml_reg_mfl("at_str", MF_OWNED_STR_MTH)
    ml_reg_mfl("node_str", MF_OWNED_STR_MTH)
    ml_reg_mfl("obj_get_str", MF_OWNED_STR_MTH)
    ml_reg_mfl("get_path", MF_OWNED_STR_MTH)
    ml_reg_mfl("to_str", MF_OWNED_STR_MTH)
    ml_reg_mfl("tag", MF_OWNED_STR_MTH)
    ml_reg_mfl("id", MF_OWNED_STR_MTH)
    ml_reg_mfl("class", MF_OWNED_STR_MTH)
    ml_reg_mfl("text", MF_OWNED_STR_MTH)
    ml_reg_mfl("prop", MF_OWNED_STR_MTH)
    ml_reg_mfl("to_json", MF_OWNED_STR_MTH)
    ml_reg_mfl("to_html", MF_OWNED_STR_MTH)
    ml_reg_mfl("join", MF_OWNED_STR_MTH)

    ml_reg_mfl("is_empty", MF_BOOL_MTH)
    ml_reg_mfl("contains", MF_BOOL_MTH)
    ml_reg_mfl("starts_with", MF_BOOL_MTH)
    ml_reg_mfl("ends_with", MF_BOOL_MTH)
    ml_reg_mfl("has_prop", MF_BOOL_MTH)
    ml_reg_mfl("is_valid", MF_BOOL_MTH)
    ml_reg_mfl("is_match", MF_BOOL_MTH)
    ml_reg_mfl("has_key", MF_BOOL_MTH)
    ml_reg_mfl("has", MF_BOOL_MTH)
    ml_reg_mfl("ok", MF_BOOL_MTH)
    ml_reg_mfl("get_bool", MF_BOOL_MTH)
    ml_reg_mfl("node_bool", MF_BOOL_MTH)
    ml_reg_mfl("obj_get_bool", MF_BOOL_MTH)
    ml_reg_mfl("test", MF_BOOL_MTH)

    ml_reg_mfl("to_lower", MF_STR_OWNED_MTH)
    ml_reg_mfl("to_upper", MF_STR_OWNED_MTH)
    ml_reg_mfl("replace", MF_STR_OWNED_MTH)
    ml_reg_mfl("trim", MF_STR_OWNED_MTH)
    ml_reg_mfl("to_ascii_lower", MF_STR_OWNED_MTH)
    ml_reg_mfl("to_ascii_upper", MF_STR_OWNED_MTH)
    ml_reg_mfl("slice", MF_STR_OWNED_MTH)
    ml_reg_mfl("replace_all", MF_STR_OWNED_MTH)
    ml_reg_mfl("repeat", MF_STR_OWNED_MTH)
    ml_reg_mfl("strip_prefix", MF_STR_OWNED_MTH)
    ml_reg_mfl("strip_suffix", MF_STR_OWNED_MTH)
    ml_reg_mfl("pad_left", MF_STR_OWNED_MTH)
    ml_reg_mfl("pad_right", MF_STR_OWNED_MTH)

    ml_reg_mfl("std.enc", MF_NLL_SAFE_MOD)
    ml_reg_mfl("std.crypto", MF_NLL_SAFE_MOD)
    ml_reg_mfl("std.crypto_pure", MF_NLL_SAFE_MOD)
    ml_reg_mfl("std.hash", MF_NLL_SAFE_MOD)
    ml_reg_mfl("std.fs", MF_NLL_SAFE_MOD)
    ml_reg_mfl("std.str", MF_NLL_SAFE_MOD)
    ml_reg_mfl("std.json", MF_NLL_SAFE_MOD)
    ml_reg_mfl("std.json_pure", MF_NLL_SAFE_MOD)
    ml_reg_mfl("std.bits", MF_NLL_SAFE_MOD)
    ml_reg_mfl("std.io", MF_NLL_SAFE_MOD)
    ml_reg_mfl("std.sort", MF_NLL_SAFE_MOD)

    ml_reg_mfl("json", MF_NLL_BORROW_RECV)
    ml_reg_mfl("data_ptr", MF_NLL_BORROW_RECV)
    ml_reg_mfl("as_ptr", MF_NLL_BORROW_RECV)
    ml_reg_mfl("ptr", MF_NLL_BORROW_RECV)
    ml_reg_mfl("raw_ptr", MF_NLL_BORROW_RECV)
    ml_reg_mfl("as_bytes", MF_NLL_BORROW_RECV)
    ml_reg_mfl("as_str", MF_NLL_BORROW_RECV)
    ml_reg_mfl("view", MF_NLL_BORROW_RECV)
    ml_reg_mfl("iter", MF_NLL_BORROW_RECV)

    ml_reg_mfl("println", MF_NLL_PRINT_FN)
    ml_reg_mfl("print", MF_NLL_PRINT_FN)
    ml_reg_mfl("eprintln", MF_NLL_PRINT_FN)
    ml_reg_mfl("eprint", MF_NLL_PRINT_FN)
    ml_reg_mfl("assert", MF_NLL_PRINT_FN)

    ml_reg_mfl("eq", MF_STR_CMP_MTH | MF_BYTES_I64_MTH)
    ml_reg_mfl("cmp", MF_STR_CMP_MTH)
    ml_reg_mfl("find", MF_STR_CMP_MTH)
    ml_reg_mfl("rfind", MF_STR_CMP_MTH)
    ml_reg_mfl("find_from", MF_STR_CMP_MTH)
    ml_reg_mfl("starts_with", MF_STR_CMP_MTH)
    ml_reg_mfl("ends_with", MF_STR_CMP_MTH)
    ml_reg_mfl("count_byte", MF_STR_CMP_MTH | MF_BYTES_I64_MTH)
    ml_reg_mfl("is_valid_utf8", MF_STR_CMP_MTH)
    ml_reg_mfl("parse_i64_or", MF_STR_CMP_MTH)
    ml_reg_mfl("slice_eq", MF_BYTES_I64_MTH)
    ml_reg_mfl("slice_eq_str", MF_BYTES_I64_MTH)
    ml_reg_mfl("slice_hash", MF_BYTES_I64_MTH)
    ml_reg_mfl("slice_parse_i64", MF_BYTES_I64_MTH)
    ml_reg_mfl("find_byte", MF_BYTES_I64_MTH)

    let lim = sym_count()
    while g_ml_fast_type_lk.len() < lim { g_ml_fast_type_lk.push(0) }
    while g_ml_fast_simd_lk.len() < lim { g_ml_fast_simd_lk.push(0) }
    while g_ml_fast_ftag.len() < lim { g_ml_fast_ftag.push(0) }
    while g_ml_fast_mth_fl.len() < lim { g_ml_fast_mth_fl.push(0) }
    g_ml_fast_sym_lim = lim
    g_ml_syms_inited = 1
}

fn ml_lk_from_sym(sym: i64) -> i64 {
    if sym > 0 && sym < g_ml_fast_sym_lim { return g_ml_fast_type_lk[sym] }
    LK_SCALAR
}

fn ml_simd_lk_from_sym(sym: i64) -> i64 {
    if sym > 0 && sym < g_ml_fast_sym_lim { return g_ml_fast_simd_lk[sym] }
    0
}

fn ml_ftag_from_sym(sym: i64) -> i64 {
    if sym > 0 && sym < g_ml_fast_sym_lim { return g_ml_fast_ftag[sym] }
    FT_I64
}

fn ml_mth_fl(sym: i64) -> i64 {
    if sym > 0 && sym < g_ml_fast_sym_lim { return g_ml_fast_mth_fl[sym] }
    0
}


const ML_NO_THROW: i64 = -2
static mut g_ml_fn_raw_syms: Bytes = 0

// Tag offsets for parallel wave-deferred cross-function/global/ext references
const ML_EXTRA_SYM_BIT: i64 = 536870912 // 1 << 29
const ML_TAG_FN: i64        = 1000000   // -(ML_TAG_FN + idx)
const ML_TAG_SYNTH: i64     = 2000000   // -(ML_TAG_SYNTH + idx)
const ML_TAG_GLOB: i64      = 3000000   // -(ML_TAG_GLOB + idx)
const ML_TAG_EXT: i64       = 4000000   // -(ML_TAG_EXT + idx)

const PSYNTH_CLOS: i64  = 1
const PSYNTH_THUNK: i64 = 2

const PGLOB_STATIC: i64 = 1
const PGLOB_THUNK: i64  = 2
const PGLOB_CLOS: i64   = 3

pub struct MlCtx {
    pub is_par: i64,
    pub cur_sid: i64,
    pub cur_global_fid: i64,
    pub cur_pfn_seq: i64,
    pub cur_synth_seq: i64,
    pub cur_glob_seq: i64,
    pub cur_ext_seq: i64,

    pub cur_mod: i64,
    pub elided_bounds: i64,
    pub elided_div0: i64,
    pub overflow_mode: i64,
    pub budget_steps_slot: i64,
    pub budget_steps_limit: i64,

    // Const-eval state
    ce_kind: i64,
    ce_val: i64,
    ce_ftag: i64,
    ce_steps: i64,
    ce_ret: i64,
    ce_brk: i64,
    ce_err_msg: str,
    ce_var_sym: Vec[i64],
    ce_var_kind: Vec[i64],
    ce_var_val: Vec[i64],
    ce_var_ftag: Vec[i64],
    ce_str_pool: StrVec,

    // Worker-local caches (zero shared writes)
    ui_sym_cache: HashMap,
    rt_resolve_fid: HashMap,
    rt_resolve_rel: HashMap,
    lit_ro: HashMap,
    const_arr_ro: HashMap,
    inst_rt_cache: HashMap,
    static_rt_cache: HashMap,

    // Current function cursor
    pub fid: i64,
    pub entry_bb: i64,
    pub cur_bb: i64,
    alloca_anchor: i64,
    terminated: i64,
    has_call: i64,
    fn_throws: i64,
    fn_ret_lk: i64,
    fn_ret_mty: i64,
    fn_ret_ftag_cur: i64,
    fn_ret_is_ref_cur: i64,
    fn_cabi_ret_sz: i64,
    want_raw_ref: i64,
    want_raw_fn: i64,
    in_extern_arg: i64,
    fn_sym: i64,
    fn_ast: i64,
    fn_has_ens: i64,
    in_ens: i64,
    cur_fn_body: i64,
    last_block_node: i64,
    last_block_ftag: i64,
    fn_has_non_i64_loc: i64,
    any_non_i64_field: i64,
    any_int_flat_vec: i64,
    arena_depth: i64,
    hint_p0: i64,
    hint_p1: i64,
    hint_s0_sym: i64,
    hint_s1_sym: i64,

    // Local variable, drop, defer, loop, catch, NLL stacks
    sym_to_loc: Vec[i64],
    loc_sym: Vec[i64],
    loc_prev: Vec[i64],
    loc_slot: Vec[i64],
    loc_kind: Vec[i64],
    loc_mty: Vec[i64],
    loc_vsub: Vec[i64],
    loc_stype: Vec[i64],
    loc_tkinds: Vec[i64],
    loc_velem: Vec[i64],
    loc_is_ptr: Vec[i64],
    loc_ftag: Vec[i64],
    loc_ref_ty: Vec[i64],
    loc_base: i64,

    drop_sym: Vec[i64],
    drop_kind: Vec[i64],
    drop_slot: Vec[i64],
    drop_sfn: Vec[i64],
    drop_lu: Vec[i64],
    drop_pin: Vec[i64],
    drop_base: i64,

    defer_expr: Vec[i64],
    defer_is_err: Vec[i64],
    defer_base: i64,

    loop_cont: Vec[i64],
    loop_exit: Vec[i64],
    loop_rslot: Vec[i64],
    loop_rmty: Vec[i64],
    loop_broke: Vec[i64],
    loop_cont_hit: Vec[i64],
    loop_dmark: Vec[i64],
    loop_defmark: Vec[i64],

    catch_bb: Vec[i64],
    catch_eslot: Vec[i64],
    catch_dmark: Vec[i64],
    catch_defmark: Vec[i64],
    catch_type: Vec[i64],

    ret_gen: Vec[i64],
    no_unbox_gen: Vec[i64],
    cur_ret_gen: i64,

    nll_slot: Vec[i64],
    nll_sym: Vec[i64],
    nll_lu: Vec[i64],
    nll_pin: Vec[i64],

    ro_oob_k: i64,
    ro_oob_m: i64,
    ro_ovf_k: i64,
    ro_ovf_m: i64,
    ro_div_k: i64,
    ro_div_m: i64,

    coerced_args: Vec[i64],
    tmp_args: Vec[i64],
    call_args: Vec[i64],
    arg_stk: Vec[i64],
    phi_bbs: Vec[i64],
    phi_vals: Vec[i64],
    empty_args: Vec[i64],

    infer_owned: i64,
    idx_is_byte: i64,
    su_kind: i64,
    su_velem: i64,

    // Pure module resolution scratch
    res_mod: i64,
    res_sym: i64,
    res_pub: i64,

    // Worker-local extra symbols (tuple tkinds, etc.)
    extra_syms: StrVec,
    extra_ht: StrMap,

    // Per-wave deferred cross-shard queues (cleared each wave)
    pend_fn_sym: Vec[i64],
    pend_fn_caller: Vec[i64],
    pend_fn_seq: Vec[i64],
    pend_fn_map: HashMap,

    pend_synth_kind: Vec[i64],
    pend_synth_lfid: Vec[i64],
    pend_synth_sid: Vec[i64],
    pend_synth_caller: Vec[i64],
    pend_synth_seq: Vec[i64],
    pend_synth_ms: Vec[i64],
    pend_synth_nparams: Vec[i64],
    local_thunk_sidx: HashMap,
    local_thunk_gtag: HashMap,

    pend_glob_kind: Vec[i64],
    pend_glob_sym: Vec[i64],
    pend_glob_caller: Vec[i64],
    pend_glob_seq: Vec[i64],
    pend_glob_map: HashMap,

    pend_ext_name: StrVec,
    pend_ext_caller: Vec[i64],
    pend_ext_seq: Vec[i64],
    pend_ext_map: StrMap,

    // All MOP_CONST_STR instructions emitted into this worker's shard (for fast deterministic rodata merge)
    ro_inst_iid: Vec[i64],
    ro_inst_caller: Vec[i64],
    ro_inst_sid: Vec[i64],

    // Worker-local diagnostics
    diag_fid: Vec[i64],
    diag_st: Vec[i64],
    diag_en: Vec[i64],
    diag_code: StrVec,
    diag_msg: StrVec,
    diag_help: StrVec,
}

fn ml_ctx_new(is_par: i64) -> MlCtx {
    var pb = Vec[i64].with_capacity(2)
    pb.push(0); pb.push(0)
    var pv = Vec[i64].with_capacity(2)
    pv.push(0); pv.push(0)
    MlCtx {
        is_par: is_par,
        cur_sid: 0,
        cur_global_fid: 0,
        cur_pfn_seq: 0,
        cur_synth_seq: 0,
        cur_glob_seq: 0,
        cur_ext_seq: 0,
        cur_mod: 0,
        elided_bounds: 0,
        elided_div0: 0,
        overflow_mode: 0,
        budget_steps_slot: -1,
        budget_steps_limit: 0,
        ce_kind: 0,
        ce_val: 0,
        ce_ftag: FT_I64,
        ce_steps: 0,
        ce_ret: 0,
        ce_brk: 0,
        ce_err_msg: "",
        ce_var_sym: Vec[i64].new(),
        ce_var_kind: Vec[i64].new(),
        ce_var_val: Vec[i64].new(),
        ce_var_ftag: Vec[i64].new(),
        ce_str_pool: StrVec.new(),
        ui_sym_cache: HashMap.with_capacity(16),
        rt_resolve_fid: HashMap.with_capacity(128),
        rt_resolve_rel: HashMap.with_capacity(16),
        lit_ro: HashMap.with_capacity(128),
        const_arr_ro: HashMap.with_capacity(8),
        inst_rt_cache: HashMap.with_capacity(64),
        static_rt_cache: HashMap.with_capacity(32),
        fid: -1,
        entry_bb: -1,
        cur_bb: -1,
        alloca_anchor: -1,
        terminated: 0,
        has_call: 0,
        fn_throws: 0,
        fn_ret_lk: LK_SCALAR,
        fn_ret_mty: MT_I64,
        fn_ret_ftag_cur: FT_I64,
        fn_ret_is_ref_cur: 0,
        fn_cabi_ret_sz: 0,
        want_raw_ref: 0,
        want_raw_fn: 0,
        in_extern_arg: 0,
        fn_sym: 0,
        fn_ast: -1,
        fn_has_ens: 0,
        in_ens: 0,
        cur_fn_body: -1,
        last_block_node: -1,
        last_block_ftag: FT_I64,
        fn_has_non_i64_loc: 0,
        any_non_i64_field: g_ml_prescan_non_i64_field,
        any_int_flat_vec: g_ml_prescan_int_flat_vec,
        arena_depth: 0,
        hint_p0: 0,
        hint_p1: 0,
        hint_s0_sym: 0,
        hint_s1_sym: 0,
        sym_to_loc: Vec[i64].new(),
        loc_sym: Vec[i64].with_capacity(64),
        loc_prev: Vec[i64].with_capacity(64),
        loc_slot: Vec[i64].with_capacity(64),
        loc_kind: Vec[i64].with_capacity(64),
        loc_mty: Vec[i64].with_capacity(64),
        loc_vsub: Vec[i64].with_capacity(64),
        loc_stype: Vec[i64].with_capacity(64),
        loc_tkinds: Vec[i64].with_capacity(64),
        loc_velem: Vec[i64].with_capacity(64),
        loc_is_ptr: Vec[i64].with_capacity(64),
        loc_ftag: Vec[i64].with_capacity(64),
        loc_ref_ty: Vec[i64].with_capacity(64),
        loc_base: 0,
        drop_sym: Vec[i64].with_capacity(64),
        drop_kind: Vec[i64].with_capacity(64),
        drop_slot: Vec[i64].with_capacity(64),
        drop_sfn: Vec[i64].with_capacity(64),
        drop_lu: Vec[i64].with_capacity(64),
        drop_pin: Vec[i64].with_capacity(64),
        drop_base: 0,
        defer_expr: Vec[i64].with_capacity(16),
        defer_is_err: Vec[i64].with_capacity(16),
        defer_base: 0,
        loop_cont: Vec[i64].with_capacity(8),
        loop_exit: Vec[i64].with_capacity(8),
        loop_rslot: Vec[i64].with_capacity(8),
        loop_rmty: Vec[i64].with_capacity(8),
        loop_broke: Vec[i64].with_capacity(8),
        loop_cont_hit: Vec[i64].with_capacity(8),
        loop_dmark: Vec[i64].with_capacity(8),
        loop_defmark: Vec[i64].with_capacity(8),
        catch_bb: Vec[i64].with_capacity(8),
        catch_eslot: Vec[i64].with_capacity(8),
        catch_dmark: Vec[i64].with_capacity(8),
        catch_defmark: Vec[i64].with_capacity(8),
        catch_type: Vec[i64].with_capacity(8),
        ret_gen: Vec[i64].new(),
        no_unbox_gen: Vec[i64].new(),
        cur_ret_gen: 1,
        nll_slot: Vec[i64].new(),
        nll_sym: Vec[i64].with_capacity(64),
        nll_lu: Vec[i64].with_capacity(64),
        nll_pin: Vec[i64].with_capacity(64),
        ro_oob_k: -1,
        ro_oob_m: -1,
        ro_ovf_k: -1,
        ro_ovf_m: -1,
        ro_div_k: -1,
        ro_div_m: -1,
        coerced_args: Vec[i64].with_capacity(16),
        tmp_args: Vec[i64].with_capacity(16),
        call_args: Vec[i64].with_capacity(16),
        arg_stk: Vec[i64].with_capacity(64),
        phi_bbs: take pb,
        phi_vals: take pv,
        empty_args: Vec[i64].new(),
        infer_owned: 0,
        idx_is_byte: 0,
        su_kind: 0,
        su_velem: 0,
        res_mod: -1,
        res_sym: 0,
        res_pub: 0,
        extra_syms: StrVec.new(),
        extra_ht: StrMap.with_capacity(8),
        pend_fn_sym: Vec[i64].new(),
        pend_fn_caller: Vec[i64].new(),
        pend_fn_seq: Vec[i64].new(),
        pend_fn_map: HashMap.with_capacity(32),
        pend_synth_kind: Vec[i64].new(),
        pend_synth_lfid: Vec[i64].new(),
        pend_synth_sid: Vec[i64].new(),
        pend_synth_caller: Vec[i64].new(),
        pend_synth_seq: Vec[i64].new(),
        pend_synth_ms: Vec[i64].new(),
        pend_synth_nparams: Vec[i64].new(),
        local_thunk_sidx: HashMap.with_capacity(8),
        local_thunk_gtag: HashMap.with_capacity(8),
        pend_glob_kind: Vec[i64].new(),
        pend_glob_sym: Vec[i64].new(),
        pend_glob_caller: Vec[i64].new(),
        pend_glob_seq: Vec[i64].new(),
        pend_glob_map: HashMap.with_capacity(32),
        pend_ext_name: StrVec.new(),
        pend_ext_caller: Vec[i64].new(),
        pend_ext_seq: Vec[i64].new(),
        pend_ext_map: StrMap.with_capacity(8),
        ro_inst_iid: Vec[i64].with_capacity(128),
        ro_inst_caller: Vec[i64].with_capacity(128),
        ro_inst_sid: Vec[i64].with_capacity(128),
        diag_fid: Vec[i64].new(),
        diag_st: Vec[i64].new(),
        diag_en: Vec[i64].new(),
        diag_code: StrVec.new(),
        diag_msg: StrVec.new(),
        diag_help: StrVec.new(),
    }
}

fn ml_ctx_stub() -> MlCtx {
    MlCtx {
        is_par: 1,
        cur_sid: 0,
        cur_global_fid: 0,
        cur_pfn_seq: 0,
        cur_synth_seq: 0,
        cur_glob_seq: 0,
        cur_ext_seq: 0,
        cur_mod: 0,
        elided_bounds: 0,
        elided_div0: 0,
        overflow_mode: 0,
        budget_steps_slot: -1,
        budget_steps_limit: 0,
        ce_kind: 0,
        ce_val: 0,
        ce_ftag: FT_I64,
        ce_steps: 0,
        ce_ret: 0,
        ce_brk: 0,
        ce_err_msg: "",
        ce_var_sym: Vec[i64].new(),
        ce_var_kind: Vec[i64].new(),
        ce_var_val: Vec[i64].new(),
        ce_var_ftag: Vec[i64].new(),
        ce_str_pool: StrVec.new(),
        ui_sym_cache: HashMap.new(),
        rt_resolve_fid: HashMap.new(),
        rt_resolve_rel: HashMap.new(),
        lit_ro: HashMap.new(),
        const_arr_ro: HashMap.new(),
        inst_rt_cache: HashMap.new(),
        static_rt_cache: HashMap.new(),
        fid: -1,
        entry_bb: -1,
        cur_bb: -1,
        alloca_anchor: -1,
        terminated: 0,
        has_call: 0,
        fn_throws: 0,
        fn_ret_lk: LK_SCALAR,
        fn_ret_mty: MT_I64,
        fn_ret_ftag_cur: FT_I64,
        fn_ret_is_ref_cur: 0,
        fn_cabi_ret_sz: 0,
        want_raw_ref: 0,
        want_raw_fn: 0,
        in_extern_arg: 0,
        fn_sym: 0,
        fn_ast: -1,
        fn_has_ens: 0,
        in_ens: 0,
        cur_fn_body: -1,
        last_block_node: -1,
        last_block_ftag: FT_I64,
        fn_has_non_i64_loc: 0,
        any_non_i64_field: 0,
        any_int_flat_vec: 0,
        arena_depth: 0,
        hint_p0: 0,
        hint_p1: 0,
        hint_s0_sym: 0,
        hint_s1_sym: 0,
        sym_to_loc: Vec[i64].new(),
        loc_sym: Vec[i64].new(),
        loc_prev: Vec[i64].new(),
        loc_slot: Vec[i64].new(),
        loc_kind: Vec[i64].new(),
        loc_mty: Vec[i64].new(),
        loc_vsub: Vec[i64].new(),
        loc_stype: Vec[i64].new(),
        loc_tkinds: Vec[i64].new(),
        loc_velem: Vec[i64].new(),
        loc_is_ptr: Vec[i64].new(),
        loc_ftag: Vec[i64].new(),
        loc_ref_ty: Vec[i64].new(),
        loc_base: 0,
        drop_sym: Vec[i64].new(),
        drop_kind: Vec[i64].new(),
        drop_slot: Vec[i64].new(),
        drop_sfn: Vec[i64].new(),
        drop_lu: Vec[i64].new(),
        drop_pin: Vec[i64].new(),
        drop_base: 0,
        defer_expr: Vec[i64].new(),
        defer_is_err: Vec[i64].new(),
        defer_base: 0,
        loop_cont: Vec[i64].new(),
        loop_exit: Vec[i64].new(),
        loop_rslot: Vec[i64].new(),
        loop_rmty: Vec[i64].new(),
        loop_broke: Vec[i64].new(),
        loop_cont_hit: Vec[i64].new(),
        loop_dmark: Vec[i64].new(),
        loop_defmark: Vec[i64].new(),
        catch_bb: Vec[i64].new(),
        catch_eslot: Vec[i64].new(),
        catch_dmark: Vec[i64].new(),
        catch_defmark: Vec[i64].new(),
        catch_type: Vec[i64].new(),
        ret_gen: Vec[i64].new(),
        no_unbox_gen: Vec[i64].new(),
        cur_ret_gen: 1,
        nll_slot: Vec[i64].new(),
        nll_sym: Vec[i64].new(),
        nll_lu: Vec[i64].new(),
        nll_pin: Vec[i64].new(),
        ro_oob_k: -1,
        ro_oob_m: -1,
        ro_ovf_k: -1,
        ro_ovf_m: -1,
        ro_div_k: -1,
        ro_div_m: -1,
        coerced_args: Vec[i64].new(),
        tmp_args: Vec[i64].new(),
        call_args: Vec[i64].new(),
        arg_stk: Vec[i64].new(),
        phi_bbs: Vec[i64].new(),
        phi_vals: Vec[i64].new(),
        empty_args: Vec[i64].new(),
        infer_owned: 0,
        idx_is_byte: 0,
        su_kind: 0,
        su_velem: 0,
        res_mod: -1,
        res_sym: 0,
        res_pub: 0,
        extra_syms: StrVec.new(),
        extra_ht: StrMap.new(),
        pend_fn_sym: Vec[i64].new(),
        pend_fn_caller: Vec[i64].new(),
        pend_fn_seq: Vec[i64].new(),
        pend_fn_map: HashMap.new(),
        pend_synth_kind: Vec[i64].new(),
        pend_synth_lfid: Vec[i64].new(),
        pend_synth_sid: Vec[i64].new(),
        pend_synth_caller: Vec[i64].new(),
        pend_synth_seq: Vec[i64].new(),
        pend_synth_ms: Vec[i64].new(),
        pend_synth_nparams: Vec[i64].new(),
        local_thunk_sidx: HashMap.new(),
        local_thunk_gtag: HashMap.new(),
        pend_glob_kind: Vec[i64].new(),
        pend_glob_sym: Vec[i64].new(),
        pend_glob_caller: Vec[i64].new(),
        pend_glob_seq: Vec[i64].new(),
        pend_glob_map: HashMap.new(),
        pend_ext_name: StrVec.new(),
        pend_ext_caller: Vec[i64].new(),
        pend_ext_seq: Vec[i64].new(),
        pend_ext_map: StrMap.new(),
        ro_inst_iid: Vec[i64].new(),
        ro_inst_caller: Vec[i64].new(),
        ro_inst_sid: Vec[i64].new(),
        diag_fid: Vec[i64].new(),
        diag_st: Vec[i64].new(),
        diag_en: Vec[i64].new(),
        diag_code: StrVec.new(),
        diag_msg: StrVec.new(),
        diag_help: StrVec.new(),
    }
}

fn ml_ctx_init_sym_arrays(mut ml: MlCtx, n_syms: i64) {
    let cur = ml.sym_to_loc.len()
    if cur == 0 {
        ml.sym_to_loc = Vec[i64].zeroed(n_syms)
        ml.ret_gen = Vec[i64].zeroed(n_syms)
        ml.no_unbox_gen = Vec[i64].zeroed(n_syms)
        ml.nll_slot = Vec[i64].zeroed(n_syms)
    } else if cur < n_syms {
        let extra = n_syms - cur
        ml.sym_to_loc.reserve(extra)
        ml.ret_gen.reserve(extra)
        ml.no_unbox_gen.reserve(extra)
        ml.nll_slot.reserve(extra)
        var i = cur
        while i < n_syms {
            ml.sym_to_loc.push(0)
            ml.ret_gen.push(0)
            ml.no_unbox_gen.push(0)
            ml.nll_slot.push(0)
            i += 1
        }
    }
}

fn ml_ctx_clear_wave_queues(mut ml: MlCtx) {
    ml.pend_fn_sym.clear()
    ml.pend_fn_caller.clear()
    ml.pend_fn_seq.clear()
    ml.pend_fn_map.clear()
    ml.rt_resolve_fid.clear()
    ml.rt_resolve_rel.clear()
    ml.pend_synth_kind.clear()
    ml.pend_synth_lfid.clear()
    ml.pend_synth_sid.clear()
    ml.pend_synth_caller.clear()
    ml.pend_synth_seq.clear()
    ml.pend_synth_ms.clear()
    ml.pend_synth_nparams.clear()
    ml.local_thunk_sidx.clear()
    ml.local_thunk_gtag.clear()
    ml.pend_glob_kind.clear()
    ml.pend_glob_sym.clear()
    ml.pend_glob_caller.clear()
    ml.pend_glob_seq.clear()
    ml.pend_glob_map.clear()
    ml.pend_ext_name.clear()
    ml.pend_ext_caller.clear()
    ml.pend_ext_seq.clear()
    ml.pend_ext_map.clear()
}

fn ml_ctx_begin_shard(mut ml: MlCtx, sid: i64) {
    ml.cur_sid = sid
    ml.lit_ro.clear()
    ml.const_arr_ro.clear()
    ml.local_thunk_sidx.clear()
    ml.local_thunk_gtag.clear()
    ml.any_non_i64_field = g_ml_prescan_non_i64_field
    ml.any_int_flat_vec = g_ml_prescan_int_flat_vec
    ml.ro_oob_k = -1
    ml.ro_oob_m = -1
    ml.ro_ovf_k = -1
    ml.ro_ovf_m = -1
    ml.ro_div_k = -1
    ml.ro_div_m = -1
}

@inline
fn ml_resolve_local_sym(mut ml: MlCtx, cur_mod: i64, sym: i64) -> i64 {
    let r = mod_resolve_local_pure(cur_mod, sym)
    ml.res_mod = r.rmod
    ml.res_sym = r.rsym
    ml.res_pub = r.rpub
    r.nid
}

@inline
fn ml_resolve_member_sym(mut ml: MlCtx, target_mod: i64, mem_sym: i64) -> i64 {
    let r = mod_resolve_member_pure(target_mod, mem_sym)
    ml.res_mod = r.rmod
    ml.res_sym = r.rsym
    ml.res_pub = r.rpub
    r.nid
}

fn ml_intern_local(mut ml: MlCtx, s: str) -> i64 {
    if str.len(s) == 0 { return 0 }
    if ml.is_par == 0 { return sym_intern_str(s) }
    let ex = sym_lookup_str_ro(s)
    if ex >= 0 { return ex }
    let lex = ml.extra_ht.get_or(s, -1)
    if lex >= 0 { return ML_EXTRA_SYM_BIT | lex }
    let idx = ml.extra_syms.len()
    ml.extra_syms.push(s)
    ml.extra_ht.insert(s, idx)
    ML_EXTRA_SYM_BIT | idx
}

@inline
fn ml_sym_str(ml: MlCtx, id: i64) -> str {
    if id >= ML_EXTRA_SYM_BIT { return ml.extra_syms.get(id & (ML_EXTRA_SYM_BIT - 1)) }
    sym_str(id)
}

@inline
fn ml_sym_first(ml: MlCtx, id: i64) -> i64 {
    if id >= ML_EXTRA_SYM_BIT {
        let s = ml.extra_syms.get(id & (ML_EXTRA_SYM_BIT - 1))
        if str.len(s) > 0 { return str.byte_at(s, 0) }
        return 0
    }
    sym_first(id)
}

@inline
fn ml_sym_flags(ml: MlCtx, id: i64) -> i64 {
    if id >= ML_EXTRA_SYM_BIT { return 0 }
    sym_flags(id)
}

@inline
fn ml_sym_find_dot(ml: MlCtx, id: i64) -> i64 {
    if id >= ML_EXTRA_SYM_BIT { return str.find(ml.extra_syms.get(id & (ML_EXTRA_SYM_BIT - 1)), ".") }
    sym_find_dot(id)
}

fn ml_sym_prefix(mut ml: MlCtx, id: i64, len: i64) -> i64 {
    if id <= 0 || len <= 0 { return 0 }
    if ml.is_par == 0 { return sym_prefix_sym(id, len) }
    if id >= ML_EXTRA_SYM_BIT {
        return ml_intern_local(mut ml, str.slice(ml.extra_syms.get(id & (ML_EXTRA_SYM_BIT - 1)), 0, len))
    }
    let ex = sym_prefix_lookup_ro(id, len)
    if ex > 0 { return ex }
    ml_intern_local(mut ml, str.slice(sym_str(id), 0, len))
}

fn ml_mod_mangle_sym(mut ml: MlCtx, mid: i64, name_sym: i64) -> i64 {
    if mid <= 0 || g_mod_pfx_empty[mid] != 0 { return name_sym }
    if ml.is_par == 0 { return mod_mangle_sym(mid, name_sym) }
    if name_sym < ML_EXTRA_SYM_BIT {
        let ex = mod_mangle_sym_ro(mid, name_sym)
        if ex > 0 { return ex }
    }
    let pfx = g_mod_prefix.get(mid)
    let nm = ml_sym_str(ml, name_sym)
    let full = str.concat(pfx, str.concat("__", nm))
    let r = sym_lookup_str_ro(full)
    if r >= 0 { return r }
    ml_intern_local(mut ml, full)
}

fn ml_sym_concat_dot(mut ml: MlCtx, a: i64, b: i64) -> i64 {
    if a <= 0 { return b }
    if b <= 0 { return a }
    if ml.is_par == 0 { return sym_concat_dot(a, b) }
    if a < ML_EXTRA_SYM_BIT && b < ML_EXTRA_SYM_BIT {
        let ex = sym_concat_dot_ro(a, b)
        if ex > 0 { return ex }
    }
    ml_intern_local(mut ml, str.concat(ml_sym_str(ml, a), str.concat(".", ml_sym_str(ml, b))))
}

fn ml_sym_concat_und(mut ml: MlCtx, a: i64, b: i64) -> i64 {
    if a <= 0 { return b }
    if b <= 0 { return a }
    if ml.is_par == 0 { return sym_concat_und(a, b) }
    if a < ML_EXTRA_SYM_BIT && b < ML_EXTRA_SYM_BIT {
        let ex = sym_concat_und_ro(a, b)
        if ex > 0 { return ex }
    }
    ml_intern_local(mut ml, str.concat(ml_sym_str(ml, a), str.concat("_", ml_sym_str(ml, b))))
}

@inline
fn ml_ce_str_get(ml: MlCtx, id: i64) -> str {
    if id < 0 { return ml.ce_str_pool.get(0 - id - 1) }
    g_ml_const_str_pool.get(id)
}

fn ml_diag_error(mut ml: MlCtx, code: str, msg: str, start: i64, end_pos: i64, help: str) {
    if ml.is_par == 0 {
        diag_error(code, msg, start, end_pos, help)
        return
    }
    ml.diag_fid.push(ml.cur_global_fid)
    ml.diag_st.push(start)
    ml.diag_en.push(end_pos)
    ml.diag_code.push(code)
    ml.diag_msg.push(msg)
    ml.diag_help.push(help)
}

fn ml_add_ext_sym(mut ml: MlCtx, mut m: MirMod, name: str) -> i64 {
    if ml.is_par == 0 { return mir_add_ext_sym(mut m, name) }
    let seq = ml.cur_ext_seq
    ml.cur_ext_seq = seq + 1
    let ex = ml.pend_ext_map.get_or(name, -1)
    if ex != -1 {
        let idx = (0 - ex) - ML_TAG_EXT
        let oc = ml.pend_ext_caller[idx]
        if ml.cur_global_fid < oc || (ml.cur_global_fid == oc && seq < ml.pend_ext_seq[idx]) {
            ml.pend_ext_caller[idx] = ml.cur_global_fid
            ml.pend_ext_seq[idx] = seq
        }
        return ex
    }
    let idx = ml.pend_ext_name.len()
    ml.pend_ext_name.push(name)
    ml.pend_ext_caller.push(ml.cur_global_fid)
    ml.pend_ext_seq.push(seq)
    let tag = 0 - (ML_TAG_EXT + idx)
    ml.pend_ext_map.insert(name, tag)
    tag
}

@inline
fn ml_emit_const_str_ro(mut ml: MlCtx, mut m: MirMod, ro: i64) -> i64 {
    let v = mir_new_vreg(mut m, MT_PTR)
    let iid = mir_emit(mut m, ml.cur_bb, MOP_CONST_STR, MT_PTR, 0, v, -1, -1, -1, ro)
    if ml.is_par != 0 {
        ml.ro_inst_iid.push(iid)
        ml.ro_inst_caller.push(ml.cur_global_fid)
        ml.ro_inst_sid.push(ml.cur_sid)
    }
    v
}

fn ml_init() {
    ml_init_syms()
    g_ml_fn_raw_syms = Bytes.zeroed(sym_count() + 64)
    g_ml_elided_bounds = 0
    g_ml_elided_div0 = 0
    g_ml_helper_id = 0
    g_ml_has_server_fn = 0
    g_ml_prescan_non_i64_field = 0
    g_ml_prescan_int_flat_vec = 0

    if g_ml_inited == 1 {
        g_ml_const_i64.clear()
        g_ml_const_kind.clear()
        g_ml_const_str_sym.clear()
        g_ml_const_bytes_bid.clear()
        g_ml_const_str_idx.clear()
        g_ml_const_str_pool.clear()
        g_ml_const_decl.clear()
        g_ml_const_visiting.clear()
        g_ml_const_list.clear()
        g_ml_const_ftag.clear()
        g_ml_const_arr_data.clear()
        g_ml_const_arr_off.clear()
        g_ml_const_arr_len.clear()
        g_ml_const_arr_ftag.clear()
        g_ml_const_failed.clear()
        g_ml_static_kind.clear()
        g_ml_static_mty.clear()
        g_ml_static_ftag.clear()
        g_ml_static_decl.clear()
        g_ml_static_stype.clear()
        g_ml_static_velem.clear()
        g_ml_static_gid.clear()
        g_ml_ui_methods.clear()
        g_ml_ui_owned.clear()
        g_ml_exports.clear()
        g_ml_link_libs.clear()
        g_ml_fn_ret_kind.clear()
        g_ml_fn_ret_mtys.clear()
        g_ml_fn_ret_ftag.clear()
        g_ml_fn_ret_stype.clear()
        g_ml_fn_ret_tkinds.clear()
        g_ml_fn_ret_velem.clear()
        g_ml_fn_pmty_off.clear()
        g_ml_pmty_pool.clear()
        g_ml_fn_param_count.clear()
        g_ml_fn_ref_mask.clear()
        g_ml_fn_cfn_mask.clear()
        g_ml_ext_variadic.clear()
        g_ml_cabi_fn_syms.clear()
        g_ml_cabi_fn_asts.clear()
        g_ml_fn_cabi_ret_sz.clear()
        g_ml_fn_cabi_pinfo_off.clear()
        g_ml_cabi_pinfo_pool.clear()
        g_ml_fn_cabi_mir_np.clear()
        g_ml_fn_ret_is_ref.clear()
        g_ml_fn_ret_borrowed.clear()
        g_ml_fn_take_mask.clear()
        g_ml_fn_take_str_mask.clear()
        g_ml_take_self_mths.clear()
        g_ml_struct_is_copy.clear()
        g_ml_fn_thunk_gid.clear()
        g_ml_fn_thunk_fid.clear()
        g_ml_throwing_fns.clear()
        g_ml_defined_fns.clear()
        g_ml_ext_fn_ret_lk.clear()
        g_ml_impl_mth.clear()
        g_ml_struct_drop_fn.clear()
        g_ml_runtime.clear()
        g_ml_runtime_short.clear()
        g_ml_str_fns.clear()
        g_ml_owner.clear()
        g_ml_sym_to_fid.clear()
        g_ml_fid_sym.clear()
        g_ml_fid_ast.clear()
        g_ml_fid_pmty_off.clear()
        g_ml_fid_pcount.clear()
        g_ml_fid_flags.clear()
        g_ml_struct_fidx.clear()
        g_ml_struct_foff.clear()
        g_ml_struct_ftag.clear()
        g_ml_struct_fkind.clear()
        g_ml_struct_fstype.clear()
        g_ml_struct_fvelem.clear()
        g_ml_struct_flen.clear()
        g_ml_struct_size.clear()
        g_ml_struct_align.clear()
        g_ml_struct_decl.clear()
        g_ml_struct_is_c.clear()
        g_ml_struct_has_inline.clear()
        g_ml_struct_visiting.clear()
        g_ml_struct_list.clear()
        g_ml_struct_f_inline_st.clear()
        g_ml_struct_f_arr_len.clear()
        g_ml_struct_f_arr_ftag.clear()
        g_ml_struct_f_arr_lk.clear()
        g_ml_struct_ftkinds.clear()
        g_ml_struct_fref.clear()
        g_ml_synth_drop_st.clear()
        g_ml_struct_no_autodrop.clear()
        g_ml_enum_decl.clear()
        g_ml_enum_list.clear()
        g_ml_enum_niche.clear()
        g_ml_enum_drop_fn.clear()
        g_ml_synth_drop_en.clear()
        g_ml_var_tag.clear()
        g_ml_var_arity.clear()
        g_ml_var_fb_enum.clear()
        return
    }

    g_ml_const_i64       = HashMap.with_capacity(256)
    g_ml_const_kind      = HashMap.with_capacity(256)
    g_ml_const_str_sym   = HashMap.with_capacity(32)
    g_ml_const_bytes_bid = HashMap.with_capacity(16)
    g_ml_const_str_idx   = HashMap.with_capacity(16)
    g_ml_const_str_pool  = StrVec.with_capacity(16)
    g_ml_const_decl      = HashMap.with_capacity(16)
    g_ml_const_visiting  = HashMap.with_capacity(8)
    g_ml_const_list      = Vec[i64].with_capacity(16)
    g_ml_const_ftag      = HashMap.with_capacity(8)
    g_ml_const_arr_data  = Bytes.with_capacity(64)
    g_ml_const_arr_off   = HashMap.with_capacity(16)
    g_ml_const_arr_len   = HashMap.with_capacity(16)
    g_ml_const_arr_ftag  = HashMap.with_capacity(16)
    g_ml_const_failed    = HashMap.with_capacity(8)
    g_ml_static_kind     = HashMap.with_capacity(256)
    g_ml_static_mty      = HashMap.with_capacity(256)
    g_ml_static_ftag     = HashMap.with_capacity(8)
    g_ml_static_decl     = HashMap.with_capacity(256)
    g_ml_static_stype    = HashMap.with_capacity(64)
    g_ml_static_velem    = HashMap.with_capacity(64)
    g_ml_static_gid      = HashMap.with_capacity(256)
    g_ml_ui_methods      = HashMap.with_capacity(32)
    g_ml_ui_owned        = HashMap.with_capacity(32)
    g_ml_exports         = Vec[i64].with_capacity(16)
    g_ml_link_libs       = StrVec.with_capacity(8)
    g_ml_fn_ret_kind     = HashMap.with_capacity(1024)
    g_ml_fn_ret_mtys     = HashMap.with_capacity(1024)
    g_ml_fn_ret_ftag     = HashMap.with_capacity(8)
    g_ml_fn_ret_stype    = HashMap.with_capacity(128)
    g_ml_fn_ret_tkinds   = HashMap.with_capacity(64)
    g_ml_fn_ret_velem    = HashMap.with_capacity(64)
    g_ml_fn_pmty_off     = HashMap.with_capacity(1024)
    g_ml_pmty_pool       = Vec[i64].with_capacity(4096)
    g_ml_fn_param_count  = HashMap.with_capacity(1024)
    g_ml_fn_ref_mask     = HashMap.with_capacity(128)
    g_ml_fn_cfn_mask     = HashMap.with_capacity(32)
    g_ml_ext_variadic    = HashMap.with_capacity(16)
    g_ml_cabi_fn_syms    = Vec[i64].with_capacity(32)
    g_ml_cabi_fn_asts    = Vec[i64].with_capacity(32)
    g_ml_fn_cabi_ret_sz  = HashMap.with_capacity(16)
    g_ml_fn_cabi_pinfo_off = HashMap.with_capacity(16)
    g_ml_cabi_pinfo_pool = Vec[i64].with_capacity(64)
    g_ml_fn_cabi_mir_np  = HashMap.with_capacity(16)
    g_ml_fn_ret_is_ref   = HashMap.with_capacity(32)
    g_ml_fn_ret_borrowed = HashMap.with_capacity(64)
    g_ml_fn_take_mask    = HashMap.with_capacity(64)
    g_ml_fn_take_str_mask = HashMap.with_capacity(32)
    g_ml_take_self_mths  = HashMap.with_capacity(32)
    g_ml_struct_is_copy  = HashMap.with_capacity(16)
    g_ml_fn_thunk_gid    = HashMap.with_capacity(64)
    g_ml_fn_thunk_fid    = HashMap.with_capacity(64)
    g_ml_throwing_fns    = HashMap.with_capacity(64)
    g_ml_defined_fns     = HashMap.with_capacity(1024)
    g_ml_ext_fn_ret_lk   = HashMap.with_capacity(64)
    g_ml_impl_mth        = HashMap.with_capacity(256)
    g_ml_struct_drop_fn  = HashMap.with_capacity(32)
    g_ml_runtime         = HashMap.with_capacity(512)
    g_ml_runtime_short   = HashMap.with_capacity(512)
    g_ml_str_fns         = Vec[i64].with_capacity(128)
    g_ml_owner           = HashMap.with_capacity(128)
    g_ml_sym_to_fid      = HashMap.with_capacity(1024)
    g_ml_fid_sym         = Vec[i64].with_capacity(512)
    g_ml_fid_ast         = Vec[i64].with_capacity(512)
    g_ml_fid_pmty_off    = Vec[i64].with_capacity(512)
    g_ml_fid_pcount      = Vec[i64].with_capacity(512)
    g_ml_fid_flags       = Vec[i64].with_capacity(512)
    g_ml_struct_fidx     = HashMap.with_capacity(256)
    g_ml_struct_foff     = HashMap.with_capacity(256)
    g_ml_struct_ftag     = HashMap.with_capacity(256)
    g_ml_struct_fkind    = HashMap.with_capacity(256)
    g_ml_struct_fstype   = HashMap.with_capacity(64)
    g_ml_struct_fvelem   = HashMap.with_capacity(64)
    g_ml_struct_flen     = HashMap.with_capacity(64)
    g_ml_struct_size     = HashMap.with_capacity(64)
    g_ml_struct_align    = HashMap.with_capacity(64)
    g_ml_struct_decl     = HashMap.with_capacity(64)
    g_ml_struct_is_c     = HashMap.with_capacity(32)
    g_ml_struct_has_inline = HashMap.with_capacity(32)
    g_ml_struct_visiting = HashMap.with_capacity(16)
    g_ml_struct_list     = Vec[i64].with_capacity(64)
    g_ml_struct_f_inline_st = HashMap.with_capacity(32)
    g_ml_struct_f_arr_len   = HashMap.with_capacity(32)
    g_ml_struct_f_arr_ftag  = HashMap.with_capacity(32)
    g_ml_struct_f_arr_lk    = HashMap.with_capacity(32)
    g_ml_struct_ftkinds     = HashMap.with_capacity(32)
    g_ml_struct_fref        = HashMap.with_capacity(32)
    g_ml_synth_drop_st      = HashMap.with_capacity(32)
    g_ml_struct_no_autodrop = HashMap.with_capacity(32)
    g_ml_enum_decl       = HashMap.with_capacity(32)
    g_ml_enum_list       = Vec[i64].with_capacity(32)
    g_ml_enum_niche      = HashMap.with_capacity(32)
    g_ml_enum_drop_fn    = HashMap.with_capacity(32)
    g_ml_synth_drop_en   = HashMap.with_capacity(32)
    g_ml_var_tag         = HashMap.with_capacity(64)
    g_ml_var_arity       = HashMap.with_capacity(64)
    g_ml_var_fb_enum     = HashMap.with_capacity(64)
    g_ml_inited          = 1
}

// ===========================================================================
// 3. MIR Type, SIMD Sub-Kind, Drop & Width Mapping Helpers
// ===========================================================================

fn ml_lk_to_vsub(lk: i64) -> i64 {
    if ml_is_pair(lk) { return ML_PAIR }
    if lk == LK_U8X16 || lk == LK_M8X16 { return VSUB_U8X16 }
    if lk == LK_U8X32 || lk == LK_M8X32 { return VSUB_U8X32 }
    if lk == LK_I32X4 || lk == LK_M32X4 { return VSUB_I32X4 }
    if lk == LK_I32X8 || lk == LK_M32X8 || lk == LK_I32X16 || lk == LK_M32X16 { return VSUB_I32X8 }
    if lk == LK_I64X2 || lk == LK_M64X2 { return VSUB_I64X2 }
    if lk == LK_I64X4 || lk == LK_M64X4 { return VSUB_I64X4 }
    if lk == LK_F32X4 { return VSUB_F32X4 }
    if lk == LK_F32X8 || lk == LK_F32X16 { return VSUB_F32X8 }
    if lk == LK_F64X2 { return VSUB_F64X2 }
    if lk == LK_F64X4 { return VSUB_F64X4 }
    VSUB_I64X2
}

fn ml_lk_to_mty(lk: i64) -> i64 {
    if ml_is_pair(lk) { return MT_PTR }
    if lk == LK_FLOAT { return MT_F64 }
    if lk == LK_BOOL { return MT_BOOL }
    if lk == LK_U8X16 || lk == LK_I32X4 || lk == LK_I64X2 || lk == LK_F32X4 || lk == LK_F64X2 ||
        lk == LK_M8X16 || lk == LK_M32X4 || lk == LK_M64X2
    {
        return MT_V128
    }
    if lk == LK_U8X32 || lk == LK_I32X8 || lk == LK_I32X16 || lk == LK_I64X4 ||
        lk == LK_F32X8 || lk == LK_F32X16 || lk == LK_F64X4 ||
        lk == LK_M8X32 || lk == LK_M32X8 || lk == LK_M32X16 || lk == LK_M64X4
    {
        return MT_V256
    }
    if lk == LK_STR || lk == LK_OWNED_STR || lk_is_any_vec(lk) || lk_is_bytes(lk) ||
        lk == LK_ARENA || lk == LK_HASHMAP || lk == LK_HASHSET || lk == LK_STRMAP ||
        lk == LK_BITSET || lk == LK_DEQUE || lk == LK_HEAP || lk == LK_SB ||
        lk == LK_STRVEC || lk == LK_HTML || lk == LK_UINODE || lk == LK_HTTP ||
        lk == LK_JSON || lk == LK_RNG || lk == LK_ATOMIC ||
        lk == LK_JSON_BUILDER || lk == LK_DICT || lk == LK_REGEX || lk == LK_CLI ||
        lk == LK_HTTP_REQ || lk == LK_HTTP_RESP || lk == LK_HTTP_CLIENT_RESP ||
        lk == LK_FN || lk == LK_CFN || lk == LK_TUPLE || lk == LK_EVENT_LOOP ||
        (lk >= LK_UI_APP && lk <= LK_UI_ROUTE_CTX)
    {
        return MT_PTR
    }
    MT_I64
}

fn ml_type_node_to_mty(mut ml: MlCtx, ty: i64) -> i64 {
    if ty < 0 { return MT_VOID }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_UNIT || k == NK_TY_NEVER { return MT_VOID }
    if k == NK_TY_REF { return MT_PTR }
    if k == NK_TY_FN || k == NK_TY_TUPLE || k == NK_TY_SLICE { return MT_PTR }
    if k == NK_TY_REFINED { return ml_type_node_to_mty(mut ml, g_n_i0[ty]) }
    if k == NK_TY_PATH {
        let lsym: i64 = g_n_sym1[ty]
        if lsym == MS_F64 { return MT_F64 }
        if lsym == MS_F32 { return MT_F32 }
        if lsym == MS_BOOL { return MT_BOOL }
        let lk = ml_lk_from_sym(lsym)
        if lk != LK_SCALAR { return ml_lk_to_mty(lk) }
        if (ml_sym_flags(ml, lsym) & SYMF_PRIM_ANY) != 0 { return MT_I64 }
        let st = ml_resolve_type_struct_in(mut ml, ty, ml.cur_mod)
        if st > 0 { return MT_PTR }
    }
    MT_I64
}

fn ml_mty_to_mw(mty: i64) -> i64 {
    if mty == MT_F64 { return MW_F64 }
    if mty == MT_F32 { return MW_F32 }
    if mty == MT_V128 { return MW_V128 }
    if mty == MT_V256 { return MW_V256 }
    MW_I64
}

fn ml_ftag_to_mw(ft: i64) -> i64 {
    if ft == FT_U8 || ft == FT_BOOL { return MW_U8 }
    if ft == FT_I8 { return MW_I8 }
    if ft == FT_U16 { return MW_U16 }
    if ft == FT_I16 { return MW_I16 }
    if ft == FT_U32 { return MW_U32 }
    if ft == FT_I32 { return MW_I32 }
    if ft == FT_F32 { return MW_F32 }
    if ft == FT_F64 { return MW_F64 }
    MW_I64
}

fn ml_drop_sym_id(k: i64) -> i64 {
    if k == LK_OWNED_STR        { return ML_RT_STR_FREE }
    if k == LK_VEC              { return ML_RT_VEC_FREE }
    if k == LK_STACK_VEC        { return ML_RT_VEC_DROP_BUF }
    if k == LK_FLAT_VEC         { return ML_RT_BYTES_FREE }
    if k == LK_STACK_FLAT_VEC   { return ML_RT_BYTES_DROP_BUF }
    if k == LK_BYTES            { return ML_RT_BYTES_FREE }
    if k == LK_STACK_BYTES      { return ML_RT_BYTES_DROP_BUF }
    if k == LK_ARENA            { return ML_RT_ARENA_FREE }
    if k == LK_HASHMAP          { return ML_RT_MAP_FREE }
    if k == LK_HASHSET          { return ML_RT_SET_FREE }
    if k == LK_STRMAP           { return ML_RT_STRMAP_FREE }
    if k == LK_BITSET           { return ML_RT_BITSET_FREE }
    if k == LK_DEQUE            { return ML_RT_DEQUE_FREE }
    if k == LK_HEAP             { return ML_RT_HEAP_FREE }
    if k == LK_SB               { return ML_RT_SB_FREE }
    if k == LK_STRVEC           { return ML_RT_STRVEC_FREE }
    if k == LK_HTML             { return ML_RT_HTML_FREE }
    if k == LK_UINODE           { return ML_RT_UI_FREE }
    if k == LK_HTTP             { return ML_RT_HTTP_FREE }
    if k == LK_JSON             { return ML_RT_JSON_FREE }
    if k == LK_RNG              { return ML_RT_RNG_FREE }
    if k == LK_ATOMIC           { return ML_RT_ATOMIC_FREE }
    if k == LK_JSON_BUILDER     { return ML_RT_JB_FREE }
    if k == LK_DICT             { return ML_RT_DICT_FREE }
    if k == LK_REGEX            { return ML_RT_REGEX_FREE }
    if k == LK_CLI              { return ML_RT_CLI_FREE }
    if k == LK_HTTP_RESP        { return ML_RT_HTTP_RESP_FREE }
    if k == LK_HTTP_CLIENT_RESP { return ML_RT_HTTP_CRESP_FREE }
    if k == LK_EVENT_LOOP       { return ML_RT_EVLOOP_FREE }
    0
}

// ===========================================================================
// 4. Low-Level MIR Emission, Entry-Block Allocas & Type Coercion Helpers
// ===========================================================================

fn ml_switch_bb(mut ml: MlCtx, bb: i64) {
    ml.cur_bb = bb
    ml.terminated = 0
}

pub fn ml_const_i64(mut ml: MlCtx, mut m: MirMod, val: i64) -> i64 {
    let v = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_CONST_I64, MT_I64, 0, v, -1, -1, -1, val)
    v
}

fn ml_const_bool(mut ml: MlCtx, mut m: MirMod, val: i64) -> i64 {
    let v = mir_new_vreg(mut m, MT_BOOL)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_CONST_I64, MT_BOOL, 0, v, -1, -1, -1, if val != 0 { 1 } else { 0 })
    v
}

fn ml_const_f64_bits(mut ml: MlCtx, mut m: MirMod, bits: i64) -> i64 {
    let v = mir_new_vreg(mut m, MT_F64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_CONST_F64, MT_F64, 0, v, -1, -1, -1, bits)
    v
}

pub fn ml_const_str(mut ml: MlCtx, mut m: MirMod, s: str) -> i64 {
    let ro = mir_intern_str(mut m, s)
    ml_emit_const_str_ro(mut ml, mut m, ro)
}

fn ml_const_arr_ro(mut ml: MlCtx, mut m: MirMod, sym: i64) -> i64 {
    var ro = ml.const_arr_ro.get_or(sym, -1)
    if ro < 0 {
        let off = g_ml_const_arr_off.get_or(sym, 0)
        let n = g_ml_const_arr_len.get_or(sym, 0)
        let ft = g_ml_const_arr_ftag.get_or(sym, FT_I64)
        let esz = ml_ftag_size(ft)
        let blen = n * esz
        var b = Bytes.with_capacity(blen + 1)
        if blen > 0 { b.push_bytes_slice(g_ml_const_arr_data, off, blen) }
        // Pad with a trailing NUL so ro_offs[ro] < rodata.len() even for empty arrays
        // and byte blobs are safely NUL-terminated for C FFI.
        b.push(0)
        ro = mir_intern_bytes(mut m, b)
        m.ro_lens[ro] = blen
        ml.const_arr_ro.insert(sym, ro)
    }
    ro
}

fn ml_emit_const_arr_ptr(mut ml: MlCtx, mut m: MirMod, sym: i64) -> i64 {
    let ro = ml_const_arr_ro(mut ml, mut m, sym)
    ml_emit_const_str_ro(mut ml, mut m, ro)
}

fn ml_resolve_const_arr_sym(mut ml: MlCtx, e: i64) -> i64 {
    if e < 0 || g_ml_const_arr_len.len() == 0 { return 0 }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        if ml_loc_find_sym(mut ml, sym) >= 0 { return 0 }
        let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, sym)
        if nid >= 0 && g_n_kind[nid] == NK_CONST {
            let ms = ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
            if g_ml_const_arr_len.contains(ms) { return ms }
        }
        return 0
    }
    if k == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[e]
        if base >= 0 && g_n_kind[base] == NK_PATH && ml_loc_find_sym(mut ml, g_n_sym0[base]) < 0 {
            let tmod = mod_resolve_alias_sym(ml.cur_mod, g_n_sym0[base])
            if tmod >= 0 {
                let fsym: i64 = g_n_sym0[e]
                let nid = ml_resolve_member_sym(mut ml, tmod, fsym)
                if nid >= 0 && g_n_kind[nid] == NK_CONST {
                    let ms = ml_mod_mangle_sym(mut ml, tmod, fsym)
                    if g_ml_const_arr_len.contains(ms) { return ms }
                }
            }
        }
    }
    0
}

fn ml_ftag_to_lk(ft: i64) -> i64 {
    if ft == FT_F64 || ft == FT_F32 { return LK_FLOAT }
    if ft == FT_BOOL { return LK_BOOL }
    LK_SCALAR
}

fn ml_const_sym_str(mut ml: MlCtx, mut m: MirMod, sid: i64) -> i64 {
    var ro = ml.lit_ro.get_or(sid, -1)
    if ro < 0 {
        ro = mir_intern_str(mut m, ast_sym_or_lit(sid))
        ml.lit_ro.insert(sid, ro)
    }
    ml_emit_const_str_ro(mut ml, mut m, ro)
}

fn ml_const_ast_str0(mut ml: MlCtx, mut m: MirMod, node: i64) -> i64 {
    let sid: i64 = g_n_sym0[node]
    var ro = ml.lit_ro.get_or(sid, -1)
    if ro < 0 {
        ro = mir_intern_str(mut m, ast_str0(node))
        ml.lit_ro.insert(sid, ro)
    }
    ml_emit_const_str_ro(mut ml, mut m, ro)
}

fn ml_const_ast_str1(mut ml: MlCtx, mut m: MirMod, node: i64) -> i64 {
    let sid: i64 = g_n_sym1[node]
    var ro = ml.lit_ro.get_or(sid, -1)
    if ro < 0 {
        ro = mir_intern_str(mut m, ast_str1(node))
        ml.lit_ro.insert(sid, ro)
    }
    ml_emit_const_str_ro(mut ml, mut m, ro)
}

// Only materialize a static and its initializer when emitting a reference.
// In particular a server-only global cannot put its bytes into a web image.
fn ml_static_id_sym(mut ml: MlCtx, mut m: MirMod, sym: i64) -> i64 {
    let cached = g_ml_static_gid.get_or(sym, -1)
    if cached >= 0 { return cached }
    let decl = g_ml_static_decl.get_or(sym, -1)
    if decl < 0 { return -1 }
    if ml.is_par != 0 {
        let seq = ml.cur_glob_seq
        ml.cur_glob_seq = seq + 1
        let ex = ml.pend_glob_map.get_or(sym, -1)
        if ex != -1 {
            let idx = (0 - ex) - ML_TAG_GLOB
            let oc = ml.pend_glob_caller[idx]
            if ml.cur_global_fid < oc || (ml.cur_global_fid == oc && seq < ml.pend_glob_seq[idx]) {
                ml.pend_glob_caller[idx] = ml.cur_global_fid
                ml.pend_glob_seq[idx] = seq
            }
            return ex
        }
        let idx = ml.pend_glob_kind.len()
        ml.pend_glob_kind.push(PGLOB_STATIC)
        ml.pend_glob_sym.push(sym)
        ml.pend_glob_caller.push(ml.cur_global_fid)
        ml.pend_glob_seq.push(seq)
        let tag = 0 - (ML_TAG_GLOB + idx)
        ml.pend_glob_map.insert(sym, tag)
        return tag
    }
    let sname = ml_sym_str(ml, sym)
    let init = g_n_i1[decl]
    var gid: i64 = -1
    if init >= 0 && (g_n_kind[init] == NK_LIT_STR || g_n_kind[init] == NK_LIT_CSTR) {
        let sid: i64 = g_n_sym0[init]
        var ro = ml.lit_ro.get_or(sid, -1)
        if ro < 0 {
            ro = mir_intern_str(mut m, ast_str0(init))
            ml.lit_ro.insert(sid, ro)
        }
        gid = mir_add_global_ro(mut m, sname, 8, ro)
    } else {
        let saved = ml.cur_mod
        ml.cur_mod = g_n_mod[decl]
        ml_ce_eval_top(mut ml, init)
        let ck = ml.ce_kind
        var value = ml.ce_val
        let err_msg = ml.ce_err_msg
        ml.cur_mod = saved
        if ck == CE_ERR {
            ml_diag_error(mut ml,
                "const_eval",
                str.concat("cannot evaluate static initializer for `", str.concat(ast_str0(decl), str.concat("`: ", err_msg))),
                g_n_start[decl], g_n_end[decl],
                "use a compile-time constant expression"
            )
            gid = mir_add_global(mut m, sname, 8, 0)
        } else if ck == CE_STR {
            let ro = mir_intern_str(mut m, ml_ce_str_get(ml, value))
            gid = mir_add_global_ro(mut m, sname, 8, ro)
        } else {
            let decl_ty = g_n_i0[decl]
            let decl_lk = g_ml_static_kind.get_or(sym, LK_SCALAR)
            if decl_lk == LK_SCALAR && ck == CE_INT {
                value = ml_ce_narrow(value, ml_ftag_from_type_node(mut ml, decl_ty))
            }
            gid = mir_add_global(mut m, sname, 8, value)
        }
    }
    g_ml_static_gid.insert(sym, gid)
    gid
}

fn ml_const_global(mut ml: MlCtx, mut m: MirMod, gid: i64) -> i64 {
    let v = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_CONST_GLOBAL, MT_PTR, 0, v, -1, -1, -1, gid)
    v
}

pub fn ml_const_fn(mut ml: MlCtx, mut m: MirMod, fid: i64) -> i64 {
    let v = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_CONST_FN, MT_PTR, 0, v, -1, -1, -1, fid)
    v
}

/// Allocates a stack slot hoisted into `ml.entry_bb` (immediately after `MOP_ARG`s
/// and prior allocas) so it dominates every block and `mir_mem2reg` promotes it cleanly.
fn ml_alloc_slot(mut ml: MlCtx, mut m: MirMod, size: i64, align: i64) -> i64 {
    let v = mir_new_vreg(mut m, MT_PTR)
    var iid: i64 = -1
    if ml.alloca_anchor >= 0 {
        iid = mir_emit_after(mut m, ml.alloca_anchor, MOP_ALLOCA, MT_PTR, align, v, -1, -1, -1, size)
    } else if m.bb_first[ml.entry_bb] >= 0 {
        iid = mir_emit_before(mut m, m.bb_first[ml.entry_bb], MOP_ALLOCA, MT_PTR, align, v, -1, -1, -1, size)
    } else {
        iid = mir_emit(mut m, ml.entry_bb, MOP_ALLOCA, MT_PTR, align, v, -1, -1, -1, size)
    }
    ml.alloca_anchor = iid
    v
}

fn ml_alloc_typed_slot(mut ml: MlCtx, mut m: MirMod, mty: i64) -> i64 {
    if mty == MT_V256 { return ml_alloc_slot(mut ml, mut m, 32, 32) }
    if mty == MT_V128 { return ml_alloc_slot(mut ml, mut m, 16, 16) }
    if mty == MT_F32 { return ml_alloc_slot(mut ml, mut m, 4, 4) }
    ml_alloc_slot(mut ml, mut m, 8, 8)
}

fn ml_zero_val(mut ml: MlCtx, mut m: MirMod, mty: i64, vsub: i64) -> i64 {
    if mty == MT_F64 { return ml_const_f64_bits(mut ml, mut m, 0) }
    if mty == MT_F32 {
        let z = ml_const_i64(mut ml, mut m, 0)
        let r = mir_new_vreg(mut m, MT_F32)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_BITS_TO_F32, MT_F32, 0, r, z, -1, -1, 0)
        return r
    }
    if mty == MT_V128 || mty == MT_V256 {
        let is_f = vsub == VSUB_F32X4 || vsub == VSUB_F32X8 || vsub == VSUB_F64X2 || vsub == VSUB_F64X4
        var sc: i64 = -1
        if vsub == VSUB_F32X4 || vsub == VSUB_F32X8 {
            let zi = ml_const_i64(mut ml, mut m, 0)
            sc = mir_new_vreg(mut m, MT_F32)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_BITS_TO_F32, MT_F32, 0, sc, zi, -1, -1, 0)
        } else if is_f {
            sc = ml_const_f64_bits(mut ml, mut m, 0)
        } else {
            sc = ml_const_i64(mut ml, mut m, 0)
        }
        let r = mir_new_vreg(mut m, mty)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VSPLAT, mty, vsub, r, sc, -1, -1, 0)
        return r
    }
    if mty == MT_BOOL { return ml_const_bool(mut ml, mut m, 0) }
    if mty == MT_PTR {
        let v = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_CONST_I64, MT_PTR, 0, v, -1, -1, -1, 0)
        return v
    }
    ml_const_i64(mut ml, mut m, 0)
}

/// Coerces SSA value `v` to the requested MIR type `want_ty` with exact bitcasts/conversions.
pub fn ml_ensure_ty(mut ml: MlCtx, mut m: MirMod, v: i64, want_ty: i64) -> i64 {
    if want_ty == MT_VOID { return -1 }
    if v < 0 { return ml_zero_val(mut ml, mut m, want_ty, VSUB_I64X2) }
    let got = m.vreg_ty[v]
    if got == want_ty { return v }
    if got == MT_F64 && want_ty == MT_I64 {
        let r = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F64_TO_BITS, MT_I64, 0, r, v, -1, -1, 0)
        return r
    }
    if got == MT_I64 && want_ty == MT_F64 {
        let r = mir_new_vreg(mut m, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_BITS_TO_F64, MT_F64, 0, r, v, -1, -1, 0)
        return r
    }
    if got == MT_F32 && want_ty == MT_F64 {
        let r = mir_new_vreg(mut m, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F32_TO_F64, MT_F64, 0, r, v, -1, -1, 0)
        return r
    }
    if got == MT_F64 && want_ty == MT_F32 {
        let r = mir_new_vreg(mut m, MT_F32)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F64_TO_F32, MT_F32, 0, r, v, -1, -1, 0)
        return r
    }
    if got == MT_F32 && want_ty == MT_I64 {
        let r = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F32_TO_BITS, MT_I64, 0, r, v, -1, -1, 0)
        return r
    }
    if got == MT_I64 && want_ty == MT_F32 {
        let r = mir_new_vreg(mut m, MT_F32)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_BITS_TO_F32, MT_F32, 0, r, v, -1, -1, 0)
        return r
    }
    if got == MT_F64 && want_ty == MT_PTR {
        let b = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F64_TO_BITS, MT_I64, 0, b, v, -1, -1, 0)
        let r = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_COPY, MT_PTR, 0, r, b, -1, -1, 0)
        return r
    }
    if mir_ty_is_int(got) && want_ty == MT_BOOL {
        let z = ml_const_i64(mut ml, mut m, 0)
        let r = mir_new_vreg(mut m, MT_BOOL)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_NE, r, v, z, -1, 0)
        return r
    }
    if mir_ty_is_int(got) && mir_ty_is_int(want_ty) {
        let r = mir_new_vreg(mut m, want_ty)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_COPY, want_ty, 0, r, v, -1, -1, 0)
        return r
    }
    v
}

fn ml_to_bool(mut ml: MlCtx, mut m: MirMod, v: i64) -> i64 {
    if v < 0 { return ml_const_bool(mut ml, mut m, 0) }
    if m.vreg_ty[v] == MT_BOOL { return v }
    let iv = ml_ensure_ty(mut ml, mut m, v, MT_I64)
    let z = ml_const_i64(mut ml, mut m, 0)
    let b = mir_new_vreg(mut m, MT_BOOL)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_NE, b, iv, z, -1, 0)
    b
}

pub fn ml_to_f64_numeric(mut ml: MlCtx, mut m: MirMod, v: i64, lk: i64) -> i64 {
    if v < 0 { return ml_const_f64_bits(mut ml, mut m, 0) }
    let gt = m.vreg_ty[v]
    if gt == MT_F64 { return v }
    if gt == MT_F32 {
        let r = mir_new_vreg(mut m, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F32_TO_F64, MT_F64, 0, r, v, -1, -1, 0)
        return r
    }
    if lk == LK_FLOAT {
        return ml_ensure_ty(mut ml, mut m, v, MT_F64)
    }
    let iv = ml_ensure_ty(mut ml, mut m, v, MT_I64)
    let r = mir_new_vreg(mut m, MT_F64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_I64_TO_F64, MT_F64, 0, r, iv, -1, -1, 0)
    r
}

/// Converts unsigned 64-bit integer `v0` (`0..=2^64-1`) to IEEE-754 `f64`
/// with exact round-to-nearest-even using backend-independent MIR ops.
fn ml_emit_u64_to_f64(mut ml: MlCtx, mut m: MirMod, v0: i64) -> i64 {
    let iv = ml_ensure_ty(mut ml, mut m, v0, MT_I64)
    let slot = ml_alloc_typed_slot(mut ml, mut m, MT_F64)
    let pos_bb = mir_add_bb(mut m, ml.fid)
    let neg_bb = mir_add_bb(mut m, ml.fid)
    let done_bb = mir_add_bb(mut m, ml.fid)
    ml_emit_br_icmp(mut ml, mut m, CC_SLT, iv, ml_const_i64(mut ml, mut m, 0), neg_bb, pos_bb)

    ml_switch_bb(mut ml, pos_bb)
    let r_pos = mir_new_vreg(mut m, MT_F64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_I64_TO_F64, MT_F64, 0, r_pos, iv, -1, -1, 0)
    ml_store_slot(mut ml, mut m, slot, MT_F64, 0, r_pos)
    ml_emit_jmp(mut ml, mut m, done_bb)

    ml_switch_bb(mut ml, neg_bb)
    let shr = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LSHR, MT_I64, 0, shr, iv, ml_const_i64(mut ml, mut m, 1), -1, 0)
    let lobit = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_AND, MT_I64, 0, lobit, iv, ml_const_i64(mut ml, mut m, 1), -1, 0)
    let half = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_OR, MT_I64, 0, half, shr, lobit, -1, 0)
    let fh = mir_new_vreg(mut m, MT_F64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_I64_TO_F64, MT_F64, 0, fh, half, -1, -1, 0)
    let r_neg = mir_new_vreg(mut m, MT_F64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_FADD, MT_F64, 0, r_neg, fh, fh, -1, 0)
    ml_store_slot(mut ml, mut m, slot, MT_F64, 0, r_neg)
    ml_emit_jmp(mut ml, mut m, done_bb)

    ml_switch_bb(mut ml, done_bb)
    ml_load_slot(mut ml, mut m, slot, MT_F64, 0)
}

/// Converts IEEE-754 `f64`/`f32` `v0` to unsigned 64-bit integer (`u64` in `MT_I64`)
/// using backend-independent MIR ops (handles values `>= 2^63` without signed overflow).
fn ml_emit_f64_to_u64(mut ml: MlCtx, mut m: MirMod, v0: i64) -> i64 {
    let fv = ml_ensure_ty(mut ml, mut m, v0, MT_F64)
    let two63 = ml_const_f64_bits(mut ml, mut m, 0x43E0000000000000)
    let is_hi = mir_new_vreg(mut m, MT_BOOL)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_FCMP, MT_BOOL, CC_SGE, is_hi, fv, two63, -1, 0)
    let slot = ml_alloc_typed_slot(mut ml, mut m, MT_I64)
    let hi_bb = mir_add_bb(mut m, ml.fid)
    let lo_bb = mir_add_bb(mut m, ml.fid)
    let done_bb = mir_add_bb(mut m, ml.fid)
    ml_emit_br(mut ml, mut m, is_hi, hi_bb, lo_bb)

    ml_switch_bb(mut ml, hi_bb)
    let adj = mir_new_vreg(mut m, MT_F64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_FSUB, MT_F64, 0, adj, fv, two63, -1, 0)
    let iv_hi = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_F64_TO_I64, MT_I64, 0, iv_hi, adj, -1, -1, 0)
    let r_hi = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_OR, MT_I64, 0, r_hi, iv_hi, ml_const_i64(mut ml, mut m, -9223372036854775807 - 1), -1, 0)
    ml_store_slot(mut ml, mut m, slot, MT_I64, 0, r_hi)
    ml_emit_jmp(mut ml, mut m, done_bb)

    ml_switch_bb(mut ml, lo_bb)
    let iv_lo = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_F64_TO_I64, MT_I64, 0, iv_lo, fv, -1, -1, 0)
    ml_store_slot(mut ml, mut m, slot, MT_I64, 0, iv_lo)
    ml_emit_jmp(mut ml, mut m, done_bb)

    ml_switch_bb(mut ml, done_bb)
    ml_load_slot(mut ml, mut m, slot, MT_I64, 0)
}

fn ml_store_slot(mut ml: MlCtx, mut m: MirMod, slot: i64, mty: i64, vsub: i64, val: i64) {
    if ml.terminated != 0 { return }
    if vsub == ML_PAIR { ml_pair_copy(mut ml, mut m, slot, val); return }
    if mty == MT_V128 || mty == MT_V256 {
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VSTORE, MT_VOID, vsub, -1, slot, val, -1, 0)
        return
    }
    let cv = ml_ensure_ty(mut ml, mut m, val, mty)
    let mw = ml_mty_to_mw(mty)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, mw, -1, slot, cv, -1, 0)
}

fn ml_load_slot(mut ml: MlCtx, mut m: MirMod, slot: i64, mty: i64, vsub: i64) -> i64 {
    if vsub == ML_PAIR { return slot }
    if mty == MT_V128 || mty == MT_V256 {
        let r = mir_new_vreg(mut m, mty)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VLOAD, mty, vsub, r, slot, -1, -1, 0)
        return r
    }
    let mw = ml_mty_to_mw(mty)
    let r = mir_new_vreg(mut m, mty)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, mty, mw, r, slot, -1, -1, 0)
    r
}

fn ml_emit_jmp(mut ml: MlCtx, mut m: MirMod, target_bb: i64) {
    if ml.terminated != 0 { return }
    let _ = mir_emit(mut m, ml.cur_bb, MOP_JMP, MT_VOID, 0, -1, -1, -1, -1, target_bb)
    ml.terminated = 1
}

fn ml_emit_br(mut ml: MlCtx, mut m: MirMod, cond: i64, true_bb: i64, false_bb: i64) {
    if ml.terminated != 0 { return }
    let cb = ml_to_bool(mut ml, mut m, cond)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_BR, MT_VOID, 0, -1, cb, true_bb, false_bb, 0)
    ml.terminated = 1
}

fn ml_emit_br_icmp(mut ml: MlCtx, mut m: MirMod, cc: i64, lhs: i64, rhs: i64, true_bb: i64, false_bb: i64) {
    if ml.terminated != 0 { return }
    let _ = mir_emit(mut m, ml.cur_bb, MOP_BR_ICMP, MT_VOID, cc, -1, lhs, rhs, -1, mir_pack_bb_pair(true_bb, false_bb))
    ml.terminated = 1
}

fn ml_emit_trap_ro(mut ml: MlCtx, mut m: MirMod, kro: i64, mro: i64) {
    if ml.terminated != 0 { return }
    let kv = ml_emit_const_str_ro(mut ml, mut m, kro)
    let mv = ml_emit_const_str_ro(mut ml, mut m, mro)
    let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_TRAP, MT_VOID, kv, mv)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_UNREACHABLE, MT_VOID, 0, -1, -1, -1, -1, 0)
    ml.terminated = 1
}

fn ml_emit_trap_oob(mut ml: MlCtx, mut m: MirMod) {
    if ml.terminated != 0 { return }
    if ml.ro_oob_k < 0 {
        ml.ro_oob_k = mir_intern_str(mut m, "index_oob")
        ml.ro_oob_m = mir_intern_str(mut m, "index out of bounds")
    }
    ml_emit_trap_ro(mut ml, mut m, ml.ro_oob_k, ml.ro_oob_m)
}

fn ml_emit_trap_ovf(mut ml: MlCtx, mut m: MirMod) {
    if ml.terminated != 0 { return }
    if ml.ro_ovf_k < 0 {
        ml.ro_ovf_k = mir_intern_str(mut m, "overflow")
        ml.ro_ovf_m = mir_intern_str(mut m, "integer overflow")
    }
    ml_emit_trap_ro(mut ml, mut m, ml.ro_ovf_k, ml.ro_ovf_m)
}

fn ml_emit_trap_div0(mut ml: MlCtx, mut m: MirMod) {
    if ml.terminated != 0 { return }
    if ml.ro_div_k < 0 {
        ml.ro_div_k = mir_intern_str(mut m, "div_by_zero")
        ml.ro_div_m = mir_intern_str(mut m, "division by zero")
    }
    ml_emit_trap_ro(mut ml, mut m, ml.ro_div_k, ml.ro_div_m)
}

fn ml_emit_trap(mut ml: MlCtx, mut m: MirMod, kind: str, msg: str) {
    if ml.terminated != 0 { return }
    let kv = ml_const_str(mut ml, mut m, kind)
    let mv = ml_const_str(mut ml, mut m, msg)
    let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_TRAP, MT_VOID, kv, mv)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_UNREACHABLE, MT_VOID, 0, -1, -1, -1, -1, 0)
    ml.terminated = 1
}

// std.rt_alloc installs one block of state per Linux thread. Keep these
// offsets in sync with its arena and error fields.
fn ml_thread_ptr(mut ml: MlCtx, mut m: MirMod) -> i64 {
    let ptr = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_THREAD_PTR, MT_PTR, 0, ptr, -1, -1, -1, 0)
    ptr
}

pub fn ml_error_flag(mut ml: MlCtx, mut m: MirMod) -> i64 {
    let tls = ml_thread_ptr(mut ml, mut m)
    let addr = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, addr, tls, -1, 1, 24)
    addr
}

fn ml_emit_rt_call_sym(mut ml: MlCtx, mut m: MirMod, sym_id: i64, ret_ty: i64, args: Vec[i64]) -> i64 {
    ml.has_call = 1
    var fid: i64 = -1
    var release_struct = false
    if ml.rt_resolve_fid.contains(sym_id) {
        fid = ml.rt_resolve_fid.get_or(sym_id, -1)
        release_struct = ml.rt_resolve_rel.get_or(sym_id, 0) != 0
        if ml.is_par != 0 && fid <= (0 - ML_TAG_FN) {
            let idx = (0 - fid) - ML_TAG_FN
            let seq = ml.cur_pfn_seq
            ml.cur_pfn_seq = seq + 1
            let oc = ml.pend_fn_caller[idx]
            if ml.cur_global_fid < oc || (ml.cur_global_fid == oc && seq < ml.pend_fn_seq[idx]) {
                ml.pend_fn_caller[idx] = ml.cur_global_fid
                ml.pend_fn_seq[idx] = seq
            }
        }
    } else {
        fid = ml_queue_fn_sym(mut ml, mut m, sym_id)
        if fid == -1 {
            let target = native_std_symbol(ml_sym_str(ml, sym_id))
            if str.len(target) > 0 {
                let tsym = ml_intern_local(mut ml, target)
                fid = ml_queue_fn_sym(mut ml, mut m, tsym)
                release_struct = str.ends_with(target, "___drop")
            }
        }
        if fid != -1 {
            ml.rt_resolve_fid.insert(sym_id, fid)
            if release_struct { ml.rt_resolve_rel.insert(sym_id, 1) }
        }
    }
    if fid != -1 {
        var actual_ret: i64 = MT_VOID
        var poff: i64 = -1
        var pcnt: i64 = 0
        if fid >= 0 {
            actual_ret = m.fn_ret_ty[fid]
            if fid < g_ml_fid_pmty_off.len() {
                poff = g_ml_fid_pmty_off[fid]
                pcnt = g_ml_fid_pcount[fid]
            }
        } else {
            let psym = ml.pend_fn_sym[(0 - fid) - ML_TAG_FN]
            actual_ret = g_ml_fn_ret_mtys.get_or(psym, MT_VOID)
            poff = g_ml_fn_pmty_off.get_or(psym, -1)
            pcnt = g_ml_fn_param_count.get_or(psym, 0)
        }
        var dst: i64 = -1
        if actual_ret != MT_VOID { dst = mir_new_vreg(mut m, actual_ret) }
        let nargs = args.len()
        var need_coerce = false
        var i: i64 = 0
        while i < nargs {
            let pty = if poff >= 0 && i < pcnt { g_ml_pmty_pool[poff + i] } else { MT_I64 }
            let av: i64 = args[i]
            if av < 0 || m.vreg_ty[av] != pty { need_coerce = true; break }
            i += 1
        }
        if !need_coerce {
            let _ = mir_emit_call(mut m, ml.cur_bb, MOP_CALL, actual_ret, dst, -1, fid, args)
        } else {
            ml.coerced_args.clear()
            i = 0
            while i < nargs {
                let pty = if poff >= 0 && i < pcnt { g_ml_pmty_pool[poff + i] } else { MT_I64 }
                let _cv = ml_ensure_ty(mut ml, mut m, args[i], pty)
                ml.coerced_args.push(_cv)
                i += 1
            }
            let _ = mir_emit_call(mut m, ml.cur_bb, MOP_CALL, actual_ret, dst, -1, fid, ml.coerced_args)
        }
        if release_struct { let _ = ml_emit_rt_call_sym(mut ml, mut m, ML_RT_FREE, MT_VOID, args) }
        if ret_ty == MT_VOID { return -1 }
        if dst < 0 { return ml_zero_val(mut ml, mut m, ret_ty, VSUB_I64X2) }
        if (actual_ret == MT_F64 || actual_ret == MT_F32) && ret_ty == MT_I64 { return dst }
        return ml_ensure_ty(mut ml, mut m, dst, ret_ty)
    }
    let f = g_ml_defined_fns.get_or(ml.fn_sym, -1)
    let at = if f < 0 { 0 } else { g_n_start[f] }
    ml_diag_error(mut ml, "native_runtime", str.concat("missing Grace runtime function ", ml_sym_str(ml, sym_id)), at, at, "")
    ml_zero_val(mut ml, mut m, ret_ty, VSUB_I64X2)
}

fn ml_emit_rt_call0(mut ml: MlCtx, mut m: MirMod, sym_id: i64, ret_ty: i64) -> i64 {
    ml_emit_rt_call_sym(mut ml, mut m, sym_id, ret_ty, ml.empty_args)
}

fn ml_emit_rt_call1(mut ml: MlCtx, mut m: MirMod, sym_id: i64, ret_ty: i64, a0: i64) -> i64 {
    ml.tmp_args.clear()
    ml.tmp_args.push(a0)
    ml_emit_rt_call_sym(mut ml, mut m, sym_id, ret_ty, ml.tmp_args)
}

fn ml_emit_rt_call2(mut ml: MlCtx, mut m: MirMod, sym_id: i64, ret_ty: i64, a0: i64, a1: i64) -> i64 {
    ml.tmp_args.clear()
    ml.tmp_args.push(a0)
    ml.tmp_args.push(a1)
    ml_emit_rt_call_sym(mut ml, mut m, sym_id, ret_ty, ml.tmp_args)
}

fn ml_emit_rt_call3(mut ml: MlCtx, mut m: MirMod, sym_id: i64, ret_ty: i64, a0: i64, a1: i64, a2: i64) -> i64 {
    ml.tmp_args.clear()
    ml.tmp_args.push(a0)
    ml.tmp_args.push(a1)
    ml.tmp_args.push(a2)
    ml_emit_rt_call_sym(mut ml, mut m, sym_id, ret_ty, ml.tmp_args)
}

fn ml_emit_rt_call4(mut ml: MlCtx, mut m: MirMod, sym_id: i64, ret_ty: i64, a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {
    ml.tmp_args.clear()
    ml.tmp_args.push(a0)
    ml.tmp_args.push(a1)
    ml.tmp_args.push(a2)
    ml.tmp_args.push(a3)
    ml_emit_rt_call_sym(mut ml, mut m, sym_id, ret_ty, ml.tmp_args)
}

/// Resolve a runtime operation to a Grace function before emitting a call.
pub fn ml_emit_rt_call(mut ml: MlCtx, mut m: MirMod, sym: str, ret_ty: i64, args: Vec[i64]) -> i64 {
    ml_emit_rt_call_sym(mut ml, mut m, ml_intern_local(mut ml, sym), ret_ty, args)
}

fn ml_emit_phi2(mut ml: MlCtx, mut m: MirMod, bb: i64, ty: i64, dst: i64, b0: i64, v0: i64, b1: i64, v1: i64) {
    ml.phi_bbs[0] = b0
    ml.phi_bbs[1] = b1
    ml.phi_vals[0] = v0
    ml.phi_vals[1] = v1
    let _ = mir_emit_phi(mut m, bb, ty, dst, ml.phi_bbs, ml.phi_vals)
}

/// Inline 3-instruction Arena bump allocator fast-path with slow-path fallback.
fn ml_emit_alloc_struct(mut ml: MlCtx, mut m: MirMod, bytes: i64) -> i64 {
    var sz = bytes
    if sz < 8 { sz = 8 }
    sz = (sz + 7) & -8
    let tls = ml_thread_ptr(mut ml, mut m)

    let cur = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, cur, tls, -1, -1, 8)
    let endp = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, endp, tls, -1, -1, 16)
    let nxt = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, nxt, cur, -1, 1, sz)

    let fast_bb = mir_add_bb(mut m, ml.fid)
    let slow_bb = mir_add_bb(mut m, ml.fid)
    let done_bb = mir_add_bb(mut m, ml.fid)
    ml_emit_br_icmp(mut ml, mut m, CC_ULE, nxt, endp, fast_bb, slow_bb)

    ml_switch_bb(mut ml, fast_bb)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, tls, nxt, -1, 8)
    ml_emit_jmp(mut ml, mut m, done_bb)

    ml_switch_bb(mut ml, slow_bb)
    let sp = ml_emit_rt_call1(mut ml, mut m, ML_RT_ALLOC_STRUCT_SLOW, MT_PTR, ml_const_i64(mut ml, mut m, sz))
    ml_emit_jmp(mut ml, mut m, done_bb)

    ml_switch_bb(mut ml, done_bb)
    let res = mir_new_vreg(mut m, MT_PTR)
    ml_emit_phi2(mut ml, mut m, ml.cur_bb, MT_PTR, res, fast_bb, cur, slow_bb, sp)
    res
}

// ===========================================================================
// 5. Lexical Local, Drop, Defer, Loop & Catch Stack Management (O(1) Symbol-Driven)
// ===========================================================================

fn ml_loc_push_all_sym(mut ml: MlCtx, sym: i64, slot: i64, kind: i64, mty: i64, vsub: i64, stype: i64, tkinds: i64, velem: i64, is_ptr: i64) {
    let idx = ml.loc_kind.len()
    let prev = if sym > 0 && sym < ml.sym_to_loc.len() { ml.sym_to_loc[sym] - 1 } else { -1 }
    ml.loc_sym.push(sym)
    ml.loc_prev.push(prev)
    ml.loc_slot.push(slot)
    ml.loc_kind.push(kind)
    ml.loc_mty.push(mty)
    ml.loc_vsub.push(vsub)
    ml.loc_stype.push(stype)
    ml.loc_tkinds.push(tkinds)
    ml.loc_velem.push(velem)
    ml.loc_is_ptr.push(is_ptr)
    ml.loc_ftag.push(FT_I64)
    ml.loc_ref_ty.push(-1)
    if sym > 0 {
        ml.sym_to_loc[sym] = idx + 1
    }
}

fn ml_loc_push_sym(mut ml: MlCtx, sym: i64, slot: i64, kind: i64, stype: i64) {
    let mty = ml_lk_to_mty(kind)
    let vsub = ml_lk_to_vsub(kind)
    ml_loc_push_all_sym(mut ml, sym, slot, kind, mty, vsub, stype, 0, 0, 0)
}

fn ml_loc_truncate(mut ml: MlCtx, mark: i64) {
    let cur = ml.loc_kind.len()
    if cur <= mark { return }
    var i: i64 = cur - 1
    while i >= mark {
        let sym: i64 = ml.loc_sym[i]
        if sym > 0 && sym < ml.sym_to_loc.len() { ml.sym_to_loc[sym] = ml.loc_prev[i] + 1 }
        i -= 1
    }
    ml.loc_sym.set_len(mark)
    ml.loc_prev.set_len(mark)
    ml.loc_slot.set_len(mark)
    ml.loc_kind.set_len(mark)
    ml.loc_mty.set_len(mark)
    ml.loc_vsub.set_len(mark)
    ml.loc_stype.set_len(mark)
    ml.loc_tkinds.set_len(mark)
    ml.loc_velem.set_len(mark)
    ml.loc_is_ptr.set_len(mark)
    ml.loc_ftag.set_len(mark)
    ml.loc_ref_ty.set_len(mark)
}

fn ml_loc_find_sym(mut ml: MlCtx, sym: i64) -> i64 {
    if sym <= 0 || sym >= ml.sym_to_loc.len() { return -1 }
    let idx: i64 = ml.sym_to_loc[sym] - 1
    if idx >= ml.loc_base { return idx }
    -1
}

pub fn ml_loc_find(mut ml: MlCtx, name: str) -> i64 {
    ml_loc_find_sym(mut ml, ml_intern_local(mut ml, name))
}

fn ml_defer_push(mut ml: MlCtx, expr: i64, is_err: i64) {
    ml.defer_expr.push(expr)
    ml.defer_is_err.push(is_err)
}

fn ml_defer_truncate(mut ml: MlCtx, mark: i64) {
    if ml.defer_expr.len() > mark {
        ml.defer_expr.set_len(mark)
        ml.defer_is_err.set_len(mark)
    }
}

fn ml_emit_defers_from(mut ml: MlCtx, mut m: MirMod, mark: i64, is_err: bool) {
    let cur_len = ml.defer_expr.len()
    if cur_len <= mark { return }
    let cnt = cur_len - mark
    var saved_expr = Vec[i64].with_capacity(cnt)
    var saved_err = Vec[i64].with_capacity(cnt)
    var k: i64 = mark
    while k < cur_len {
        saved_expr.push(ml.defer_expr[k])
        saved_err.push(ml.defer_is_err[k])
        k += 1
    }
    var i: i64 = cur_len - 1
    while i >= mark {
        if ml.terminated != 0 { break }
        let off = i - mark
        if is_err || saved_err[off] == 0 {
            // Shrink active defer stack BEFORE emitting defer #i so a `throw` inside
            // defer #i unwinds only outer defers (< i) and never re-enters defer #i!
            ml.defer_expr.set_len(i)
            ml.defer_is_err.set_len(i)
            let _ = ml_emit_expr(mut ml, mut m, saved_expr[off])
        }
        i -= 1
    }
    // Restore active defer stack for any sibling CFG branches in the caller
    ml.defer_expr.set_len(mark)
    ml.defer_is_err.set_len(mark)
    var r: i64 = 0
    while r < cnt {
        ml.defer_expr.push(saved_expr[r])
        ml.defer_is_err.push(saved_err[r])
        r += 1
    }
}

fn ml_struct_drop_sym_id(mut ml: MlCtx, st_sym: i64) -> i64 {
    if st_sym <= 0 { return 0 }
    g_ml_struct_drop_fn.get_or(st_sym, 0)
}

fn ml_enum_drop_sym_id(en_sym: i64) -> i64 {
    if en_sym <= 0 { return 0 }
    g_ml_enum_drop_fn.get_or(en_sym, 0)
}

fn ml_drop_push_ex(mut ml: MlCtx, sym: i64, kind: i64, slot: i64, sfn: i64, lu: i64, pin: i64) {
    ml.drop_sym.push(sym)
    ml.drop_kind.push(kind)
    ml.drop_slot.push(slot)
    ml.drop_sfn.push(sfn)
    ml.drop_lu.push(lu)
    ml.drop_pin.push(pin)
}

fn ml_drop_truncate(mut ml: MlCtx, mark: i64) {
    if ml.drop_kind.len() > mark {
        ml.drop_sym.set_len(mark)
        ml.drop_kind.set_len(mark)
        ml.drop_slot.set_len(mark)
        ml.drop_sfn.set_len(mark)
        ml.drop_lu.set_len(mark)
        ml.drop_pin.set_len(mark)
    }
}

fn ml_emit_drop_ptr_val_sym(mut ml: MlCtx, mut m: MirMod, v: i64, dsym: i64, sdrop_fn: i64) {
    if ml.terminated != 0 { return }
    let p = ml_ensure_ty(mut ml, mut m, v, MT_PTR)
    let z = ml_const_i64(mut ml, mut m, 0)
    let do_bb = mir_add_bb(mut m, ml.fid)
    let skip_bb = mir_add_bb(mut m, ml.fid)
    ml_emit_br_icmp(mut ml, mut m, CC_NE, p, z, do_bb, skip_bb)

    ml_switch_bb(mut ml, do_bb)
    if sdrop_fn < 0 {
        let _ = ml_emit_rt_call1(mut ml, mut m, 0 - sdrop_fn, MT_VOID, p)
    } else if sdrop_fn > 0 {
        let _ = ml_emit_rt_call1(mut ml, mut m, sdrop_fn, MT_VOID, p)
        let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_STR_FREE, MT_VOID, p)
    } else if dsym > 0 {
        let _ = ml_emit_rt_call1(mut ml, mut m, dsym, MT_VOID, p)
    }
    ml_emit_jmp(mut ml, mut m, skip_bb)
    ml_switch_bb(mut ml, skip_bb)
}

fn ml_emit_drop_one_sym(mut ml: MlCtx, mut m: MirMod, kind: i64, slot: i64, sfn: i64) {
    if ml.terminated != 0 { return }
    if kind == LK_STRUCT_DROP || kind == LK_ENUM_DROP {
        if sfn <= 0 { return }
        let v = ml_load_slot(mut ml, mut m, slot, MT_PTR, 0)
        let z = ml_const_i64(mut ml, mut m, 0)
        let do_bb = mir_add_bb(mut m, ml.fid)
        let skip_bb = mir_add_bb(mut m, ml.fid)
        ml_emit_br_icmp(mut ml, mut m, CC_NE, v, z, do_bb, skip_bb)
        ml_switch_bb(mut ml, do_bb)
        let _ = ml_emit_rt_call1(mut ml, mut m, sfn, MT_VOID, v)
        if kind == LK_STRUCT_DROP {
            let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_STR_FREE, MT_VOID, v)
        }
        ml_store_slot(mut ml, mut m, slot, MT_PTR, 0, ml_zero_val(mut ml, mut m, MT_PTR, 0))
        ml_emit_jmp(mut ml, mut m, skip_bb)
        ml_switch_bb(mut ml, skip_bb)
        return
    }
    let dsym = ml_drop_sym_id(kind)
    if dsym <= 0 { return }
    let v = ml_load_slot(mut ml, mut m, slot, MT_PTR, 0)
    let z = ml_const_i64(mut ml, mut m, 0)
    let do_bb = mir_add_bb(mut m, ml.fid)
    let skip_bb = mir_add_bb(mut m, ml.fid)
    ml_emit_br_icmp(mut ml, mut m, CC_NE, v, z, do_bb, skip_bb)
    ml_switch_bb(mut ml, do_bb)
    let _ = ml_emit_rt_call1(mut ml, mut m, dsym, MT_VOID, v)
    ml_store_slot(mut ml, mut m, slot, MT_PTR, 0, ml_zero_val(mut ml, mut m, MT_PTR, 0))
    ml_emit_jmp(mut ml, mut m, skip_bb)
    ml_switch_bb(mut ml, skip_bb)
}

fn ml_emit_drops_from_sym(mut ml: MlCtx, mut m: MirMod, mark: i64, skip_sym: i64) {
    var i: i64 = ml.drop_kind.len() - 1
    while i >= mark {
        let dk: i64 = ml.drop_kind[i]
        if dk != 0 {
            if skip_sym <= 0 || ml.drop_sym[i] != skip_sym {
                ml_emit_drop_one_sym(mut ml, mut m, dk, ml.drop_slot[i], ml.drop_sfn[i])
            }
        }
        i -= 1
    }
}

fn ml_null_local_drop_slot(mut ml: MlCtx, mut m: MirMod, sym: i64) {
    if sym <= 0 || ml.terminated != 0 { return }
    var i: i64 = ml.drop_kind.len() - 1
    while i >= ml.drop_base {
        if ml.drop_sym[i] == sym && ml.drop_kind[i] != 0 {
            let dk: i64 = ml.drop_kind[i]
            if dk != LK_STACK_VEC && dk != LK_STACK_BYTES && dk != LK_STACK_FLAT_VEC {
                ml_store_slot(mut ml, mut m, ml.drop_slot[i], MT_PTR, 0, ml_zero_val(mut ml, mut m, MT_PTR, 0))
            }
            return
        }
        i -= 1
    }
}

fn ml_emit_copy_struct_clone(mut ml: MlCtx, mut m: MirMod, ptr: i64, st: i64, stack_alloc: bool) -> i64 {
    if ml.terminated != 0 { return ptr }
    var size = g_ml_struct_size.get_or(st, 8)
    if size < 8 { size = 8 }
    let dst = if stack_alloc && size <= 256 {
        ml_alloc_slot(mut ml, mut m, size, 8)
    } else {
        ml_emit_alloc_struct(mut ml, mut m, size)
    }
    let _ = mir_emit(mut m, ml.cur_bb, MOP_MEMCPY, MT_VOID, 0, -1, dst, ml_ensure_ty(mut ml, mut m, ptr, MT_PTR), ml_const_i64(mut ml, mut m, size), 0)
    dst
}

fn ml_emit_arena_pops(mut ml: MlCtx, mut m: MirMod, count: i64) {
    var ai: i64 = 0
    while ai < count {
        if ml.terminated != 0 { break }
        let _ = ml_emit_rt_call0(mut ml, mut m, ML_RT_ARENA_POP, MT_VOID)
        ai += 1
    }
}

fn ml_emit_refined_check(mut ml: MlCtx, mut m: MirMod, ty: i64, val: i64, kind: i64, mt: i64, sub: i64, st: i64, tk: i64, ve: i64, ft: i64, is_ref: i64) {
    if ty < 0 || g_n_kind[ty] != NK_TY_REFINED || ml.terminated != 0 { return }
    if g_chk_ran != 0 && g_refine_checked.contains(ty) && !g_refine_unproved.contains(ty) { return }
    let base_ty: i64 = g_n_i0[ty]
    if base_ty >= 0 && g_n_kind[base_ty] == NK_TY_REFINED {
        ml_emit_refined_check(mut ml, mut m, base_ty, val, kind, mt, sub, st, tk, ve, ft, is_ref)
        if ml.terminated != 0 { return }
    }
    let pred: i64 = g_n_i1[ty]
    if pred < 0 { return }
    let bsym: i64 = g_n_sym0[ty]
    let lm = ml.loc_kind.len()
    let dm = ml.drop_kind.len()
    let rlk = if kind == LK_OWNED_STR { LK_STR } else { kind }
    let rslot = ml_value_slot(mut ml, mut m, mt, sub)
    ml_store_slot(mut ml, mut m, rslot, mt, sub, val)
    ml_loc_push_all_sym(mut ml, bsym, rslot, rlk, mt, sub, st, tk, ve, is_ref)
    if ml_ftag_is_int(ft) {
        ml.loc_ftag[ml.loc_ftag.len() - 1] = ft
        if ft != FT_I64 { ml.fn_has_non_i64_loc = 1 }
    } else if mt == MT_F32 {
        ml.loc_ftag[ml.loc_ftag.len() - 1] = FT_F32
    }
    let cond = ml_emit_expr(mut ml, mut m, pred)
    if ml.terminated == 0 {
        let ok_bb = mir_add_bb(mut m, ml.fid)
        let fail_bb = mir_add_bb(mut m, ml.fid)
        ml_emit_br(mut ml, mut m, cond, ok_bb, fail_bb)
        ml_switch_bb(mut ml, fail_bb)
        let msg = str.concat("refinement predicate failed for `", str.concat(ml_sym_str(ml, bsym), str.concat("` at ", ast_format_loc_ro(g_n_start[ty]))))
        ml_emit_trap(mut ml, mut m, "refinement_failed", msg)
        ml_switch_bb(mut ml, ok_bb)
        ml_emit_drops_from_sym(mut ml, mut m, dm, 0)
    }
    ml_drop_truncate(mut ml, dm)
    ml_loc_truncate(mut ml, lm)
}

fn ml_emit_ret_ok(mut ml: MlCtx, mut m: MirMod, val: i64) {
    if ml.terminated != 0 { return }
    var rv: i64 = -1
    if ml.fn_cabi_ret_sz > 0 {
        rv = ml_ensure_ty(mut ml, mut m, val, MT_PTR)
    } else if ml.fn_ret_mty != MT_VOID {
        rv = ml_ensure_ty(mut ml, mut m, val, ml.fn_ret_mty)
        if ml.fn_ret_lk == LK_SCALAR && ml_ftag_is_narrow(ml.fn_ret_ftag_cur) {
            rv = ml_narrow_int_checked(mut ml, mut m, rv, ml.fn_ret_ftag_cur)
        }
    }
    if ml.fn_has_ens != 0 && ml.in_ens == 0 && ml.fn_ast >= 0 {
        ml.in_ens = 1
        let f = ml.fn_ast
        let rty: i64 = ml_unwrap_type_alias(mut ml, g_n_i1[f])
        let rst = g_ml_fn_ret_stype.get_or(ml.fn_sym, 0)
        let rtk = g_ml_fn_ret_tkinds.get_or(ml.fn_sym, 0)
        let rve = g_ml_fn_ret_velem.get_or(ml.fn_sym, 0)
        if rty >= 0 && g_n_kind[rty] == NK_TY_REFINED && ml.fn_ret_mty != MT_VOID {
            let rsub = ml_lk_to_vsub(ml.fn_ret_lk)
            ml_emit_refined_check(mut ml, mut m, rty, rv, ml.fn_ret_lk, ml.fn_ret_mty, rsub, rst, rtk, rve, ml.fn_ret_ftag_cur, ml.fn_ret_is_ref_cur)
        }
        if ml.terminated == 0 {
            let lm = ml.loc_kind.len()
            let dm = ml.drop_kind.len()
            if ml.fn_ret_mty != MT_VOID {
                let rlk = if ml.fn_ret_lk == LK_OWNED_STR { LK_STR } else { ml.fn_ret_lk }
                let rsub = ml_lk_to_vsub(rlk)
                let rslot = ml_value_slot(mut ml, mut m, ml.fn_ret_mty, rsub)
                ml_store_slot(mut ml, mut m, rslot, ml.fn_ret_mty, rsub, rv)
                ml_loc_push_all_sym(mut ml, MS_RESULT, rslot, rlk, ml.fn_ret_mty, rsub, rst, rtk, rve, ml.fn_ret_is_ref_cur)
                if ml_ftag_is_int(ml.fn_ret_ftag_cur) {
                    ml.loc_ftag[ml.loc_ftag.len() - 1] = ml.fn_ret_ftag_cur
                    if ml.fn_ret_ftag_cur != FT_I64 { ml.fn_has_non_i64_loc = 1 }
                } else if ml.fn_ret_mty == MT_F32 {
                    ml.loc_ftag[ml.loc_ftag.len() - 1] = FT_F32
                }
            }
            let fcl = ast_clen(f)
            var ei: i64 = 0
            while ei < fcl && ml.terminated == 0 {
                let ch = ast_child(f, ei)
                if g_n_kind[ch] == NK_CLAUSE_ENS {
                    let cond = ml_emit_expr(mut ml, mut m, g_n_i0[ch])
                    if ml.terminated == 0 {
                        let ok_bb = mir_add_bb(mut m, ml.fid)
                        let fail_bb = mir_add_bb(mut m, ml.fid)
                        ml_emit_br(mut ml, mut m, cond, ok_bb, fail_bb)
                        ml_switch_bb(mut ml, fail_bb)
                        let msg = str.concat("postcondition failed in `", str.concat(ast_str0(f), str.concat("` at ", ast_format_loc_ro(g_n_start[ch]))))
                        ml_emit_trap(mut ml, mut m, "postcondition_failed", msg)
                        ml_switch_bb(mut ml, ok_bb)
                    }
                }
                ei += 1
            }
            if ml.terminated == 0 {
                ml_emit_drops_from_sym(mut ml, mut m, dm, 0)
            }
            ml_drop_truncate(mut ml, dm)
            ml_loc_truncate(mut ml, lm)
        }
        ml.in_ens = 0
        if ml.terminated != 0 { return }
    }
    if ml.fn_throws != 0 {
        let g_ef = ml_error_flag(mut ml, mut m)
        let z = ml_const_i64(mut ml, mut m, 0)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, g_ef, z, -1, 0)
    }
    if ml.fn_cabi_ret_sz > 0 {
        let rsz = ml.fn_cabi_ret_sz
        let ptr = ml_ensure_ty(mut ml, mut m, rv, MT_PTR)
        if rsz <= 8 {
            let w0 = ml_emit_load_c_word(mut ml, mut m, ptr, 0, rsz)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_RET, MT_VOID, 0, -1, w0, -1, -1, 0)
        } else {
            let w0 = ml_emit_load_c_word(mut ml, mut m, ptr, 0, 8)
            let w1 = ml_emit_load_c_word(mut ml, mut m, ptr, 8, rsz - 8)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_RET, MT_VOID, 0, -1, w0, w1, -1, 0)
        }
    } else if ml.fn_ret_mty == MT_VOID {
        let _ = mir_emit(mut m, ml.cur_bb, MOP_RET, MT_VOID, 0, -1, -1, -1, -1, 0)
    } else {
        if ml_is_pair(ml.fn_ret_lk) {
            let idx = m.fn_param_vregs_start[ml.fid] + m.fn_nparams[ml.fid] - 1
            let dst = m.fn_param_vregs[idx]
            ml_pair_copy(mut ml, mut m, dst, rv)
            rv = dst
        }
        let _ = mir_emit(mut m, ml.cur_bb, MOP_RET, MT_VOID, 0, -1, rv, -1, -1, 0)
    }
    ml.terminated = 1
}

/// Transfers control on an error value: jumps to innermost active `catch` block if any,
/// otherwise runs function-level `errdefer`/`defer`/drops and returns error via `grace_err_flag`.
fn ml_emit_throw_val(mut ml: MlCtx, mut m: MirMod, err_val: i64, err_type: i64) {
    if ml.terminated != 0 { return }
    let top = ml.catch_bb.len() - 1
    if top >= 0 && m.bb_fn[ml.catch_bb[top]] == ml.fid {
        let cbb = ml.catch_bb[top]
        let eslot = ml.catch_eslot[top]
        let cdmark = ml.catch_dmark[top]
        let cdefmark = ml.catch_defmark[top]
        ml_emit_defers_from(mut ml, mut m, cdefmark, true)
        ml_emit_drops_from_sym(mut ml, mut m, cdmark, 0)
        let g_ef = ml_error_flag(mut ml, mut m)
        let z = ml_const_i64(mut ml, mut m, 0)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, g_ef, z, -1, 0)
        ml_store_slot(mut ml, mut m, eslot, MT_I64, 0, ml_ensure_ty(mut ml, mut m, err_val, MT_I64))
        let prev = ml.catch_type[top]
        if prev == ML_NO_THROW { ml.catch_type[top] = err_type }
        else if ml_infer_type_node_kind(mut ml, prev) != ml_infer_type_node_kind(mut ml, err_type) { ml.catch_type[top] = -1 }
        ml_emit_jmp(mut ml, mut m, cbb)
        return
    }
    ml_emit_defers_from(mut ml, mut m, ml.defer_base, true)
    ml_emit_drops_from_sym(mut ml, mut m, ml.drop_base, 0)
    ml_emit_arena_pops(mut ml, mut m, ml.arena_depth)
    if ml.fn_throws != 0 {
        let g_ef = ml_error_flag(mut ml, mut m)
        let one = ml_const_i64(mut ml, mut m, 1)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, g_ef, one, -1, 0)
        if ml.fn_ret_mty == MT_VOID {
            let _ = mir_emit(mut m, ml.cur_bb, MOP_RET, MT_VOID, 0, -1, -1, -1, -1, 0)
        } else {
            // A throw carries one opaque word in the normal return register.
            // Convert pointers to integer bits before moving into the FP bank.
            let bits = ml_ensure_ty(mut ml, mut m, err_val, MT_I64)
            let ev = ml_ensure_ty(mut ml, mut m, bits, ml.fn_ret_mty)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_RET, MT_VOID, 0, -1, ev, -1, -1, 0)
        }
        ml.terminated = 1
    } else {
        ml_emit_trap(mut ml, mut m, "uncaught_throw", "uncaught throw")
    }
}

// ===========================================================================
// 6. Type, Struct Layout, Tuple, Vec[T], Enum & Const-Eval Helpers
// ===========================================================================

fn ml_csv_i64_at(csv: str, idx: i64, def_val: i64) -> i64 {
    let n = str.len(csv)
    if n == 0 || idx < 0 { return def_val }
    var cur: i64 = 0
    var start: i64 = 0
    var i: i64 = 0
    while i <= n {
        if i == n || str.byte_at(csv, i) == 44 {
            if cur == idx {
                return str.parse_i64_or(str.slice(csv, start, i), def_val)
            }
            cur += 1
            start = i + 1
        }
        i += 1
    }
    def_val
}

fn ml_tkinds_elem_lk(tks: str, idx: i64, def_val: i64) -> i64 {
    let n = str.len(tks)
    if n == 0 || idx < 0 { return def_val }
    var cur: i64 = 0
    var start: i64 = 0
    var depth: i64 = 0
    var i: i64 = 0
    while i <= n {
        let c = if i < n { str.byte_at(tks, i) } else { 44 }
        if c == 40 { depth += 1 }
        else if c == 41 { if depth > 0 { depth -= 1 } }
        else if c == 44 && depth == 0 {
            if cur == idx {
                var num_end = start
                while num_end < i {
                    let dc = str.byte_at(tks, num_end)
                    if dc < 48 || dc > 57 { break }
                    num_end += 1
                }
                if num_end > start {
                    return str.parse_i64_or(str.slice(tks, start, num_end), def_val)
                }
                return def_val
            }
            cur += 1
            start = i + 1
        }
        i += 1
    }
    def_val
}

fn ml_tkinds_elem_sub(mut ml: MlCtx, tks: str, idx: i64) -> i64 {
    let n = str.len(tks)
    if n == 0 || idx < 0 { return 0 }
    var cur: i64 = 0
    var start: i64 = 0
    var depth: i64 = 0
    var i: i64 = 0
    while i <= n {
        let c = if i < n { str.byte_at(tks, i) } else { 44 }
        if c == 40 { depth += 1 }
        else if c == 41 { if depth > 0 { depth -= 1 } }
        else if c == 44 && depth == 0 {
            if cur == idx {
                var lp = start
                while lp < i && str.byte_at(tks, lp) != 40 { lp += 1 }
                if lp < i && i > lp + 1 && str.byte_at(tks, i - 1) == 41 {
                    return ml_intern_local(mut ml, str.slice(tks, lp + 1, i - 1))
                }
                return 0
            }
            cur += 1
            start = i + 1
        }
        i += 1
    }
    0
}

fn ml_tkinds_elem_ft(tks: str, idx: i64) -> i64 {
    let n = str.len(tks)
    if n == 0 || idx < 0 { return FT_I64 }
    var cur: i64 = 0
    var start: i64 = 0
    var depth: i64 = 0
    var i: i64 = 0
    while i <= n {
        let c = if i < n { str.byte_at(tks, i) } else { 44 }
        if c == 40 { depth += 1 }
        else if c == 41 { if depth > 0 { depth -= 1 } }
        else if c == 44 && depth == 0 {
            if cur == idx {
                var hp = start
                while hp < i {
                    let b = str.byte_at(tks, hp)
                    if b == 40 { return FT_I64 }
                    if b == 35 {
                        var he = hp + 1
                        while he < i {
                            let dc = str.byte_at(tks, he)
                            if dc < 48 || dc > 57 { break }
                            he += 1
                        }
                        if he > hp + 1 {
                            let ft = str.parse_i64_or(str.slice(tks, hp + 1, he), FT_I64)
                            if ft >= FT_I64 && ft <= FT_U64 { return ft }
                        }
                        return FT_I64
                    }
                    hp += 1
                }
                return FT_I64
            }
            cur += 1
            start = i + 1
        }
        i += 1
    }
    FT_I64
}

fn ml_fn_tk_arity(tks: str) -> i64 {
    if !str.starts_with(tks, "fn:") { return -1 }
    let n = str.len(tks)
    var i: i64 = 3
    while i < n {
        let c = str.byte_at(tks, i)
        if c < 48 || c > 57 { break }
        i += 1
    }
    str.parse_i64_or(str.slice(tks, 3, i), 0)
}

fn ml_fn_tk_ret_lk(tks: str) -> i64 {
    if !str.starts_with(tks, "fn:") { return LK_SCALAR }
    let n = str.len(tks)
    var c1: i64 = 3
    while c1 < n && str.byte_at(tks, c1) != 58 { c1 += 1 }
    if c1 >= n { return LK_SCALAR }
    var c2 = c1 + 1
    while c2 < n {
        let c = str.byte_at(tks, c2)
        if c < 48 || c > 57 { break }
        c2 += 1
    }
    if c2 <= c1 + 1 { return LK_SCALAR }
    str.parse_i64_or(str.slice(tks, c1 + 1, c2), LK_SCALAR)
}

fn ml_fn_tk_ret_mty(tks: str) -> i64 {
    if !str.starts_with(tks, "fn:") { return MT_I64 }
    let n = str.len(tks)
    var colons: i64 = 0
    var start: i64 = 0
    var i: i64 = 0
    while i < n {
        if str.byte_at(tks, i) == 58 {
            colons += 1
            if colons == 3 { start = i + 1; break }
        }
        i += 1
    }
    if colons < 3 { return MT_I64 }
    var end = start
    while end < n {
        let c = str.byte_at(tks, end)
        if c < 48 || c > 57 { break }
        end += 1
    }
    if end <= start { return MT_I64 }
    str.parse_i64_or(str.slice(tks, start, end), MT_I64)
}

fn ml_fn_tk_ret_sub(mut ml: MlCtx, tks: str) -> i64 {
    if !str.starts_with(tks, "fn:") { return 0 }
    let n = str.len(tks)
    var lp: i64 = 0
    while lp < n && str.byte_at(tks, lp) != 40 { lp += 1 }
    if lp >= n { return 0 }
    var depth: i64 = 0
    var rp = lp
    while rp < n {
        let c = str.byte_at(tks, rp)
        if c == 40 { depth += 1 }
        else if c == 41 {
            depth -= 1
            if depth == 0 { return ml_intern_local(mut ml, str.slice(tks, lp + 1, rp)) }
        }
        rp += 1
    }
    0
}

fn ml_fn_tk_param_mty(tks: str, idx: i64) -> i64 {
    if !str.starts_with(tks, "fn:") || idx < 0 { return -1 }
    let n = str.len(tks)
    var depth: i64 = 0
    var semi: i64 = -1
    var hash: i64 = n
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(tks, i)
        if c == 40 { depth += 1 }
        else if c == 41 { if depth > 0 { depth -= 1 } }
        else if c == 59 && depth == 0 && semi < 0 { semi = i }
        else if c == 35 && depth == 0 && semi >= 0 { hash = i; break }
        i += 1
    }
    if semi < 0 || semi + 1 >= hash { return -1 }
    ml_csv_i64_at(str.slice(tks, semi + 1, hash), idx, -1)
}

fn ml_fn_tk_ref_mask(tks: str) -> i64 {
    if !str.starts_with(tks, "fn:") { return 0 }
    let n = str.len(tks)
    var depth: i64 = 0
    var hash: i64 = -1
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(tks, i)
        if c == 40 { depth += 1 }
        else if c == 41 { if depth > 0 { depth -= 1 } }
        else if c == 35 && depth == 0 { hash = i; break }
        i += 1
    }
    if hash < 0 || hash + 1 >= n { return 0 }
    str.parse_i64_or(str.slice(tks, hash + 1, n), 0)
}

fn ml_encode_fn_tk_str_ex(mut ml: MlCtx, nargs: i64, ret_lk0: i64, ret_mty0: i64, ret_sub: i64, pmtys: Vec[i64], ref_mask: i64) -> i64 {
    let ret_lk = if ret_lk0 == LK_OWNED_STR { LK_STR } else { ret_lk0 }
    let ret_mty = if ret_mty0 == MT_VOID { MT_I64 } else { ret_mty0 }
    var sb = StringBuilder.with_capacity(32)
    sb.push_str("fn:")
    sb.push_i64(nargs)
    sb.push_byte(58)
    sb.push_i64(ret_lk)
    sb.push_byte(58)
    sb.push_i64(ret_mty)
    if ret_sub > 0 {
        sb.push_byte(40)
        sb.push_str(ml_sym_str(ml, ret_sub))
        sb.push_byte(41)
    }
    if pmtys.len() > 0 {
        sb.push_byte(59)
        var i: i64 = 0
        while i < pmtys.len() {
            if i > 0 { sb.push_byte(44) }
            sb.push_i64(pmtys[i])
            i += 1
        }
    }
    if ref_mask != 0 {
        sb.push_byte(35)
        sb.push_i64(ref_mask)
    }
    ml_intern_local(mut ml, sb.finish())
}

fn ml_encode_fn_tk_str(mut ml: MlCtx, nargs: i64, ret_lk0: i64, ret_mty0: i64, ret_sub: i64, pmtys: Vec[i64]) -> i64 {
    ml_encode_fn_tk_str_ex(mut ml, nargs, ret_lk0, ret_mty0, ret_sub, pmtys, 0)
}

fn ml_fn_param_mty_at_sym(fn_sym: i64, idx: i64) -> i64 {
    let off = g_ml_fn_pmty_off.get_or(fn_sym, -1)
    if off < 0 { return MT_I64 }
    let np = g_ml_fn_param_count.get_or(fn_sym, 0)
    if idx < 0 || idx >= np { return MT_I64 }
    g_ml_pmty_pool[off + idx]
}

fn ml_ftag_size(ft: i64) -> i64 {
    if ft == FT_U8 || ft == FT_I8 || ft == FT_BOOL { return 1 }
    if ft == FT_U16 || ft == FT_I16 { return 2 }
    if ft == FT_U32 || ft == FT_I32 || ft == FT_F32 { return 4 }
    8
}

fn ml_unwrap_type_alias(mut ml: MlCtx, ty: i64) -> i64 {
    if ty < 0 || g_n_kind[ty] != NK_TY_PATH { return ty }
    var cur = ty
    var depth: i64 = 0
    while cur >= 0 && depth < 8 && g_n_kind[cur] == NK_TY_PATH {
        let last_sym: i64 = g_n_sym1[cur]
        if (ml_sym_flags(ml, last_sym) & (SYMF_PRIM_ANY | SYMF_SIMD)) != 0 { return cur }
        let full_sym: i64 = g_n_sym0[cur]
        let tmod: i64 = g_n_mod[cur]
        var nid: i64 = -1
        if full_sym != last_sym {
            let dot = ml_sym_find_dot(ml, full_sym)
            if dot > 0 {
                let target = mod_resolve_alias_sym(tmod, ml_sym_prefix(mut ml, full_sym, dot))
                if target >= 0 { nid = ml_resolve_member_sym(mut ml, target, last_sym) }
            }
        } else {
            nid = ml_resolve_local_sym(mut ml, tmod, last_sym)
        }
        if nid >= 0 && g_n_kind[nid] == NK_TYPE_ALIAS && g_n_i0[nid] >= 0 {
            cur = g_n_i0[nid]
            depth += 1
        } else {
            break
        }
    }
    cur
}

fn ml_ftag_from_type_node(mut ml: MlCtx, ty: i64) -> i64 {
    if ty < 0 { return FT_I64 }
    let t = ml_unwrap_type_alias(mut ml, ty)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_REFINED { return ml_ftag_from_type_node(mut ml, g_n_i0[t]) }
    if k == NK_TY_PATH { return ml_ftag_from_sym(g_n_sym1[t]) }
    FT_I64
}

// Integer velem encoding: 0 = none (i64/non-flat), 1..10 = FT_*, <0 = -(st_sym)
fn ml_velem_is_struct(ve: i64) -> bool { ve < 0 }

fn ml_velem_struct_sym(ve: i64) -> i64 {
    if ve < 0 { return 0 - ve }
    0
}

fn ml_velem_ftag(ve: i64) -> i64 {
    if ve > 0 { return ve }
    FT_I64
}

fn ml_velem_size(ve: i64) -> i64 {
    if ve == 0 { return 8 }
    if ve < 0 {
        let sz = g_ml_struct_size.get_or(0 - ve, 8)
        if sz <= 0 { return 8 }
        return sz
    }
    ml_ftag_size(ve)
}

fn ml_velem_elem_lk(ve: i64) -> i64 {
    if ve == FT_F32 || ve == FT_F64 { return LK_FLOAT }
    if ve == FT_BOOL { return LK_BOOL }
    LK_SCALAR
}

fn ml_velem_from_name_in_sym(mut ml: MlCtx, full_sym: i64, last_sym: i64, mid: i64) -> i64 {
    if last_sym <= 0 || last_sym == MS_I64 || last_sym == MS_ISIZE { return 0 }
    if last_sym == MS_U8 { return FT_U8 }
    if last_sym == MS_I8 { return FT_I8 }
    if last_sym == MS_U16 { return FT_U16 }
    if last_sym == MS_I16 { return FT_I16 }
    if last_sym == MS_U32 { return FT_U32 }
    if last_sym == MS_I32 { return FT_I32 }
    if last_sym == MS_U64 { return FT_U64 }
    if last_sym == MS_F32 { return FT_F32 }
    if last_sym == MS_F64 { return FT_F64 }
    if last_sym == MS_BOOL { return FT_BOOL }
    if ml_lk_from_sym(last_sym) != LK_SCALAR { return 0 }
    if full_sym != last_sym {
        let dot = ml_sym_find_dot(ml, full_sym)
        if dot > 0 {
            let tmod = mod_resolve_alias_sym(mid, ml_sym_prefix(mut ml, full_sym, dot))
            if tmod >= 0 {
                let nid = ml_resolve_member_sym(mut ml, tmod, last_sym)
                if nid >= 0 && g_n_kind[nid] == NK_STRUCT {
                    return 0 - ml_mod_mangle_sym(mut ml, tmod, last_sym)
                }
            }
            return 0
        }
    }
    let nid = ml_resolve_local_sym(mut ml, mid, last_sym)
    if nid >= 0 && g_n_kind[nid] == NK_STRUCT {
        return 0 - ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
    }
    if g_ml_struct_flen.contains(last_sym) {
        return 0 - last_sym
    }
    0
}

fn ml_velem_from_type_in(mut ml: MlCtx, ty: i64, mid: i64) -> i64 {
    if ty < 0 { return 0 }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_REF { return ml_velem_from_type_in(mut ml, g_n_i1[ty], mid) }
    if k == NK_TY_REFINED { return ml_velem_from_type_in(mut ml, g_n_i0[ty], mid) }
    if k == NK_TY_PATH && g_n_sym1[ty] == SYM_VEC && ast_clen(ty) > 0 {
        let arg = ast_child(ty, 0)
        if arg >= 0 && g_n_kind[arg] == NK_TY_PATH {
            return ml_velem_from_name_in_sym(mut ml, g_n_sym0[arg], g_n_sym1[arg], mid)
        }
    }
    0
}

fn ml_velem_from_ctor_recv(mut ml: MlCtx, recv: i64) -> i64 {
    if recv < 0 || g_n_kind[recv] != NK_INDEX { return 0 }
    let b: i64 = g_n_i0[recv]
    let arg: i64 = g_n_i1[recv]
    if b < 0 || g_n_kind[b] != NK_PATH || g_n_sym0[b] != SYM_VEC { return 0 }
    if arg < 0 { return 0 }
    let ak: i64 = g_n_kind[arg]
    if ak == NK_TY_PATH {
        return ml_velem_from_name_in_sym(mut ml, g_n_sym0[arg], g_n_sym1[arg], ml.cur_mod)
    }
    if ak == NK_PATH {
        let sym: i64 = g_n_sym0[arg]
        return ml_velem_from_name_in_sym(mut ml, sym, sym, ml.cur_mod)
    }
    if ak == NK_FIELD_ACCESS {
        let ab: i64 = g_n_i0[arg]
        let af: i64 = g_n_sym0[arg]
        if ab >= 0 && g_n_kind[ab] == NK_PATH {
            let full = ml_sym_concat_dot(mut ml, g_n_sym0[ab], af)
            return ml_velem_from_name_in_sym(mut ml, full, af, ml.cur_mod)
        }
    }
    0
}

pub fn ml_infer_type_node_kind(mut ml: MlCtx, ty: i64) -> i64 {
    if ty < 0 { return LK_SCALAR }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_REF { return ml_infer_type_node_kind(mut ml, g_n_i1[ty]) }
    if k == NK_TY_REFINED { return ml_infer_type_node_kind(mut ml, g_n_i0[ty]) }
    if k == NK_TY_FN { return if g_n_i1[ty] != 0 { LK_CFN } else { LK_FN } }
    if k == NK_TY_TUPLE { return LK_TUPLE }
    if k == NK_TY_SLICE {
        let el: i64 = g_n_i0[ty]
        if el >= 0 && g_n_kind[el] == NK_TY_PATH && g_n_sym1[el] == MS_U8 {
            return LK_BYTES
        }
        return LK_VEC
    }
    if k == NK_TY_PATH {
        let lsym: i64 = g_n_sym1[ty]
        if lsym == SYM_VEC && ast_clen(ty) > 0 {
            if ml_velem_from_type_in(mut ml, ty, ml.cur_mod) != 0 { return LK_FLAT_VEC }
            return LK_VEC
        }
        let lk = ml_lk_from_sym(lsym)
        if lk != LK_SCALAR { return lk }
        if (ml_sym_flags(ml, lsym) & (SYMF_PRIM_ANY | SYMF_SIMD)) != 0 { return LK_SCALAR }
        if g_n_sym0[ty] == lsym {
            let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, lsym)
            if nid >= 0 && g_n_kind[nid] == NK_STRUCT {
                return ml_lk_from_sym(ml.res_sym)
            }
        }
    }
    LK_SCALAR
}

fn ml_encode_tuple_type_kinds(mut ml: MlCtx, ty: i64) -> i64 {
    if ty < 0 { return 0 }
    var t = ty
    if g_n_kind[t] == NK_TY_REF { t = g_n_i1[t] }
    if t >= 0 && g_n_kind[t] == NK_TY_REFINED { t = g_n_i0[t] }
    if t < 0 { return 0 }
    let tk: i64 = g_n_kind[t]
    if tk == NK_TY_FN {
        let np = ast_clen(t)
        let rty: i64 = g_n_i0[t]
        let rlk = ml_infer_type_node_kind(mut ml, rty)
        let is_c_fn = g_n_i1[t] != 0
        var rmt = ml_type_node_to_mty(mut ml, rty)
        var rsub = ml_encode_tuple_type_kinds(mut ml, rty)
        if is_c_fn {
            let rst = ml_resolve_type_struct_in(mut ml, rty, ml.cur_mod)
            let rsz = ml_c_struct_byval_size(mut ml, rst)
            if rsz > 0 { rmt = 100 + rsz }
            if rsub == 0 && rst > 0 { rsub = ml_intern_local(mut ml, str.concat("st:", str.from_i64(rst))) }
        }
        var pmtys = Vec[i64].with_capacity(np)
        var ref_mask: i64 = 0
        var pi: i64 = 0
        while pi < np {
            let pt = ast_child(t, pi)
            var pmt = ml_type_node_to_mty(mut ml, pt)
            if pmt == MT_VOID { pmt = MT_I64 }
            if pi < 62 && pt >= 0 && g_n_kind[pt] == NK_TY_REF && !ml_ty_is_handle_ptr(mut ml, pt, ml.cur_mod) {
                ref_mask = ref_mask | (1 << pi)
            }
            if is_c_fn && pt >= 0 && g_n_kind[pt] != NK_TY_REF {
                let pst = ml_resolve_type_struct_in(mut ml, pt, ml.cur_mod)
                let psz = ml_c_struct_byval_size(mut ml, pst)
                if psz > 0 { pmt = 100 + psz }
            }
            pmtys.push(pmt)
            pi += 1
        }
        return ml_encode_fn_tk_str_ex(mut ml, np, rlk, rmt, rsub, pmtys, ref_mask)
    }
    if tk != NK_TY_TUPLE { return 0 }
    let n = ast_clen(t)
    if n == 0 { return 0 }
    var sb = StringBuilder.with_capacity(n * 8)
    var i: i64 = 0
    while i < n {
        if i > 0 { sb.push_byte(44) }
        let et = ast_child(t, i)
        var ek = ml_infer_type_node_kind(mut ml, et)
        if ek == LK_OWNED_STR { ek = LK_STR }
        sb.push_i64(ek)
        if ek == LK_SCALAR {
            let eft = ml_ftag_from_type_node(mut ml, et)
            if ml_ftag_is_int(eft) && eft != FT_I64 {
                sb.push_byte(35)
                sb.push_i64(eft)
                ml.any_non_i64_field = 1
            }
        }
        let sub_tk = ml_encode_tuple_type_kinds(mut ml, et)
        if sub_tk > 0 {
            sb.push_byte(40)
            sb.push_str(ml_sym_str(ml, sub_tk))
            sb.push_byte(41)
        }
        i += 1
    }
    ml_intern_local(mut ml, sb.finish())
}

fn ml_resolve_type_struct_in(mut ml: MlCtx, ty: i64, mid: i64) -> i64 {
    if ty < 0 { return 0 }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_REF { return ml_resolve_type_struct_in(mut ml, g_n_i1[ty], mid) }
    if k == NK_TY_REFINED { return ml_resolve_type_struct_in(mut ml, g_n_i0[ty], mid) }
    if k == NK_TY_PATH {
        let full_sym: i64 = g_n_sym0[ty]
        let last_sym: i64 = g_n_sym1[ty]
        if ml_lk_from_sym(last_sym) != LK_SCALAR { return 0 }
        if (ml_sym_flags(ml, last_sym) & SYMF_PRIM_ANY) != 0 { return 0 }
        let ty_mod: i64 = g_n_mod[ty]
        let first_mod = if ty_mod >= 0 { ty_mod } else { mid }
        if full_sym != last_sym {
            let dot = ml_sym_find_dot(ml, full_sym)
            if dot > 0 {
                let pfx = ml_sym_prefix(mut ml, full_sym, dot)
                var tmod = mod_resolve_alias_sym(first_mod, pfx)
                if tmod < 0 && first_mod != mid { tmod = mod_resolve_alias_sym(mid, pfx) }
                if tmod >= 0 {
                    let nid = ml_resolve_member_sym(mut ml, tmod, last_sym)
                    if nid >= 0 && g_n_kind[nid] == NK_STRUCT {
                        return ml_mod_mangle_sym(mut ml, tmod, last_sym)
                    }
                }
            }
        } else {
            var nid = ml_resolve_local_sym(mut ml, first_mod, last_sym)
            if (nid < 0 || g_n_kind[nid] != NK_STRUCT) && first_mod != mid {
                nid = ml_resolve_local_sym(mut ml, mid, last_sym)
            }
            if nid >= 0 && g_n_kind[nid] == NK_STRUCT {
                if ml_lk_from_sym(ml.res_sym) != LK_SCALAR { return 0 }
                return ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
            }
        }
        if g_ml_struct_decl.contains(last_sym) { return last_sym }
    }
    0
}

fn ml_resolve_type_enum_in(mut ml: MlCtx, ty: i64, mid: i64) -> i64 {
    if ty < 0 || g_ml_enum_list.len() == 0 { return 0 }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_REF { return ml_resolve_type_enum_in(mut ml, g_n_i1[ty], mid) }
    if k == NK_TY_REFINED { return ml_resolve_type_enum_in(mut ml, g_n_i0[ty], mid) }
    if k == NK_TY_PATH {
        let full_sym: i64 = g_n_sym0[ty]
        let last_sym: i64 = g_n_sym1[ty]
        if ml_lk_from_sym(last_sym) != LK_SCALAR { return 0 }
        if (ml_sym_flags(ml, last_sym) & SYMF_PRIM_ANY) != 0 { return 0 }
        let ty_mod: i64 = g_n_mod[ty]
        let first_mod = if ty_mod >= 0 { ty_mod } else { mid }
        if full_sym != last_sym {
            let dot = ml_sym_find_dot(ml, full_sym)
            if dot > 0 {
                let pfx = ml_sym_prefix(mut ml, full_sym, dot)
                var tmod = mod_resolve_alias_sym(first_mod, pfx)
                if tmod < 0 && first_mod != mid { tmod = mod_resolve_alias_sym(mid, pfx) }
                if tmod >= 0 {
                    let nid = ml_resolve_member_sym(mut ml, tmod, last_sym)
                    if nid >= 0 && g_n_kind[nid] == NK_ENUM {
                        return ml_mod_mangle_sym(mut ml, tmod, last_sym)
                    }
                }
            }
        } else {
            var nid = ml_resolve_local_sym(mut ml, first_mod, last_sym)
            if (nid < 0 || g_n_kind[nid] != NK_ENUM) && first_mod != mid {
                nid = ml_resolve_local_sym(mut ml, mid, last_sym)
            }
            if nid >= 0 && g_n_kind[nid] == NK_ENUM {
                return ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
            }
        }
        if g_ml_enum_decl.contains(last_sym) { return last_sym }
    }
    0
}

fn ml_resolve_type_tag_in(mut ml: MlCtx, ty: i64, mid: i64) -> i64 {
    let st = ml_resolve_type_struct_in(mut ml, ty, mid)
    if st > 0 { return st }
    let en = ml_resolve_type_enum_in(mut ml, ty, mid)
    if en > 0 { return 0 - en }
    0
}

fn ml_ty_is_direct_niche_ptr(mut ml: MlCtx, ty: i64, mid: i64) -> bool {
    if ty < 0 { return false }
    if g_n_kind[ty] == NK_TY_REF { return false }
    var t = ty
    if g_n_kind[t] == NK_TY_REFINED { t = g_n_i0[t] }
    if t < 0 { return false }
    let st = ml_resolve_type_struct_in(mut ml, t, mid)
    if st > 0 { return !g_ml_struct_is_c.contains(st) }
    let pk = ml_infer_type_node_kind(mut ml, t)
    lk_is_any_vec(pk) || lk_is_bytes(pk) || pk == LK_STRVEC || pk == LK_SB ||
        pk == LK_HASHMAP || pk == LK_HASHSET || pk == LK_STRMAP || pk == LK_DICT ||
        pk == LK_DEQUE || pk == LK_HEAP || pk == LK_JSON || pk == LK_REGEX ||
        pk == LK_ATOMIC || pk == LK_STR
}

fn ml_resolve_struct_lit_sym(mut ml: MlCtx, e: i64) -> i64 {
    let ssym: i64 = g_n_sym0[e]
    let ms: i64 = g_n_sym1[e]
    if ms > 0 {
        let tmod = mod_resolve_alias_sym(ml.cur_mod, ms)
        if tmod >= 0 {
            let _ = ml_resolve_member_sym(mut ml, tmod, ssym)
            return ml_mod_mangle_sym(mut ml, tmod, ssym)
        }
    }
    let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, ssym)
    if nid >= 0 && g_n_kind[nid] == NK_STRUCT {
        return ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
    }
    ssym
}

// Resolves enum variant to its mangled enum SymId (0 if not found).
// Lookup key into g_ml_var_tag / g_ml_var_arity is ml_pack2(en_sym, v_sym).
fn ml_resolve_variant_en_sym(mut ml: MlCtx, v_sym: i64, full_sym: i64) -> i64 {
    if full_sym != v_sym && full_sym > 0 {
        let full = ml_sym_str(ml, full_sym)
        let d1 = str.find(full, ".")
        if d1 > 0 {
            let seg0 = ml_intern_local(mut ml, str.slice(full, 0, d1))
            let rest = str.slice(full, d1 + 1, str.len(full))
            let d2 = str.find(rest, ".")
            if d2 > 0 {
                let ename = ml_intern_local(mut ml, str.slice(rest, 0, d2))
                let tmod = mod_resolve_alias_sym(ml.cur_mod, seg0)
                if tmod >= 0 {
                    let en_sym = ml_mod_mangle_sym(mut ml, tmod, ename)
                    if g_ml_var_tag.contains(ml_pack2(en_sym, v_sym)) { return en_sym }
                }
            } else {
                let en_nid = ml_resolve_local_sym(mut ml, ml.cur_mod, seg0)
                if en_nid >= 0 && g_n_kind[en_nid] == NK_ENUM {
                    let en_sym = ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
                    if g_ml_var_tag.contains(ml_pack2(en_sym, v_sym)) { return en_sym }
                }
            }
        }
    }
    let en_nid = mod_resolve_variant_sym(ml.cur_mod, v_sym)
    if en_nid >= 0 {
        let en_sym = ml_mod_mangle_sym(mut ml, g_n_mod[en_nid], g_n_sym0[en_nid])
        if g_ml_var_tag.contains(ml_pack2(en_sym, v_sym)) { return en_sym }
    }
    let fb = g_ml_var_fb_enum.get_or(v_sym, 0)
    if fb > 0 && g_ml_var_tag.contains(ml_pack2(fb, v_sym)) { return fb }
    0
}

fn ml_resolve_pat_const_sym(mut ml: MlCtx, full_sym: i64, v_sym: i64) -> i64 {
    if full_sym <= 0 || full_sym == v_sym { return 0 }
    let full = ml_sym_str(ml, full_sym)
    let d1 = str.find(full, ".")
    if d1 <= 0 { return 0 }
    let rest = str.slice(full, d1 + 1, str.len(full))
    if str.find(rest, ".") >= 0 { return 0 }
    let tmod = mod_resolve_alias_sym(ml.cur_mod, ml_intern_local(mut ml, str.slice(full, 0, d1)))
    if tmod < 0 { return 0 }
    let nid = ml_resolve_member_sym(mut ml, tmod, v_sym)
    if nid >= 0 && g_n_kind[nid] == NK_CONST { return ml_mod_mangle_sym(mut ml, tmod, v_sym) }
    0
}

fn ml_eval_sizeof_or_alignof(mut ml: MlCtx, arg_e: i64, want_align: bool) -> i64 {
    if arg_e < 0 { return 8 }
    let k: i64 = g_n_kind[arg_e]
    var full_sym: i64 = 0
    var last_sym: i64 = 0
    if k == NK_PATH {
        full_sym = g_n_sym0[arg_e]
        last_sym = full_sym
    } else if k == NK_FIELD_ACCESS {
        let ab: i64 = g_n_i0[arg_e]
        last_sym = g_n_sym0[arg_e]
        if ab >= 0 && g_n_kind[ab] == NK_PATH {
            full_sym = ml_sym_concat_dot(mut ml, g_n_sym0[ab], last_sym)
        }
    }
    if last_sym <= 0 { return 8 }
    if last_sym == MS_U8 || last_sym == MS_I8 || last_sym == MS_BOOL { return 1 }
    if last_sym == MS_U16 || last_sym == MS_I16 { return 2 }
    if last_sym == MS_U32 || last_sym == MS_I32 || last_sym == MS_F32 || last_sym == MS_CHAR { return 4 }
    if last_sym == MS_U64 || last_sym == MS_I64 || last_sym == MS_F64 || last_sym == MS_USIZE || last_sym == MS_ISIZE || last_sym == SYM_STR { return 8 }
    let sk = ml_simd_lk_from_sym(last_sym)
    if lk_is_simd_vec(sk) { return lk_simd_byte_width(sk) }
    if last_sym == SYM_VEC || last_sym == SYM_BYTES {
        if want_align { return 8 }
        return 24
    }
    var ms: i64 = 0
    if full_sym != last_sym && full_sym > 0 {
        let dot = ml_sym_find_dot(ml, full_sym)
        if dot > 0 {
            let tmod = mod_resolve_alias_sym(ml.cur_mod, ml_sym_prefix(mut ml, full_sym, dot))
            if tmod >= 0 {
                let nid = ml_resolve_member_sym(mut ml, tmod, last_sym)
                if nid >= 0 && g_n_kind[nid] == NK_STRUCT { ms = ml_mod_mangle_sym(mut ml, tmod, last_sym) }
            }
        }
    } else {
        let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, last_sym)
        if nid >= 0 && g_n_kind[nid] == NK_STRUCT { ms = ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym) }
    }
    if ms <= 0 && (g_ml_struct_size.contains(last_sym) || g_ml_struct_decl.contains(last_sym)) { ms = last_sym }
    if ms > 0 {
        ml_ensure_struct_layout(mut ml, ms)
        if want_align { return g_ml_struct_align.get_or(ms, 8) }
        return g_ml_struct_size.get_or(ms, 8)
    }
    8
}

fn ml_is_const_int_expr(mut ml: MlCtx, e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT || k == NK_LIT_BOOL || k == NK_LIT_CHAR || k == NK_LIT_BYTE { return true }
    if k == NK_PATH {
        let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, g_n_sym0[e])
        if nid >= 0 && g_n_kind[nid] == NK_CONST {
            let ms = ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
            return !g_ml_const_str_sym.contains(ms) && !g_ml_const_str_idx.contains(ms)
        }
        return false
    }
    if k == NK_UNARY {
        let op: i64 = g_n_i0[e]
        return (op == UOP_NEG || op == UOP_BITNOT || op == UOP_NOT) && ml_is_const_int_expr(mut ml, g_n_i1[e])
    }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        if !ml_is_const_int_expr(mut ml, g_n_i1[e]) || !ml_is_const_int_expr(mut ml, g_n_i2[e]) { return false }
        if (op == BOP_DIV || op == BOP_MOD) && ml_eval_const_i64(mut ml, g_n_i2[e]) == 0 { return false }
        return true
    }
    false
}

fn ml_ce_narrow(v: i64, ft: i64) -> i64 {
    if ft == FT_U8 { return v & 0xFF }
    if ft == FT_I8 { return (v << 56) >> 56 }
    if ft == FT_U16 { return v & 0xFFFF }
    if ft == FT_I16 { return (v << 48) >> 48 }
    if ft == FT_U32 { return v & 0xFFFFFFFF }
    if ft == FT_I32 { return (v << 32) >> 32 }
    v
}

fn ml_ce_str_put(mut ml: MlCtx, s: str) -> i64 {
    if ml.is_par != 0 {
        let idx = ml.ce_str_pool.len()
        ml.ce_str_pool.push(s)
        return 0 - idx - 1
    }
    let idx = g_ml_const_str_pool.len()
    g_ml_const_str_pool.push(s)
    idx
}

fn ml_ce_u64_to_f64(v: i64) -> f64 {
    if v >= 0 { return v as f64 }
    let half = bits.lshr(v, 1) | (v & 1)
    let fh = half as f64
    fh + fh
}

fn ml_ce_f64_to_u64(f: f64) -> i64 {
    if f >= 9223372036854775808.0 {
        return ((f - 9223372036854775808.0) as i64) | (-9223372036854775807 - 1)
    }
    f as i64
}

fn ml_ce_combine_ftag(op: i64, lft: i64, rft: i64, le: i64, re: i64) -> i64 {
    if op == BOP_SHL || op == BOP_SHR { return lft }
    if lft == rft { return lft }
    if lft != FT_I64 && re >= 0 && g_n_kind[re] == NK_LIT_INT && g_n_sym1[re] == 0 {
        if lft == FT_U64 || !ml_ftag_is_unsigned(lft) || g_n_i0[re] >= 0 { return lft }
    }
    if rft != FT_I64 && le >= 0 && g_n_kind[le] == NK_LIT_INT && g_n_sym1[le] == 0 {
        if rft == FT_U64 || !ml_ftag_is_unsigned(rft) || g_n_i0[le] >= 0 { return rft }
    }
    if lft == FT_U64 || rft == FT_U64 { return FT_U64 }
    if ml_ftag_is_unsigned(lft) && ml_ftag_is_unsigned(rft) { return FT_U64 }
    FT_I64
}

fn ml_ce_fail(mut ml: MlCtx, msg: str) {
    ml.ce_kind = CE_ERR
    ml.ce_val = 0
    ml.ce_ftag = FT_I64
    if str.len(ml.ce_err_msg) == 0 { ml.ce_err_msg = str.concat(msg, "") }
}

fn ml_ce_eval_const_decl(mut ml: MlCtx, ms: i64, nid: i64, depth: i64) {
    if g_ml_const_str_sym.contains(ms) {
        let lit = g_ml_const_str_sym.get_or(ms, -1)
        ml.ce_kind = CE_STR
        ml.ce_val = ml_ce_str_put(mut ml, ast_str0(lit))
        ml.ce_ftag = FT_I64
        return
    }
    if g_ml_const_str_idx.contains(ms) {
        ml.ce_kind = CE_STR
        ml.ce_val = g_ml_const_str_idx.get_or(ms, 0)
        ml.ce_ftag = FT_I64
        return
    }
    if g_ml_const_kind.contains(ms) {
        ml.ce_kind = g_ml_const_kind.get_or(ms, CE_INT)
        ml.ce_val = g_ml_const_i64.get_or(ms, 0)
        ml.ce_ftag = g_ml_const_ftag.get_or(ms, FT_I64)
        return
    }
    if g_ml_const_visiting.contains(ms) {
        ml_ce_fail(mut ml, "cyclic constant definition")
        return
    }
    g_ml_const_visiting.insert(ms, 1)
    let saved_mod = ml.cur_mod
    let saved_ret = ml.ce_ret
    let saved_brk = ml.ce_brk
    ml.cur_mod = g_n_mod[nid]
    ml.ce_ret = 0
    ml.ce_brk = 0
    let init = g_n_i1[nid]
    if init >= 0 && g_n_kind[init] == NK_ARRAY_LIT {
        let decl_ty = g_n_i0[nid]
        var aft: i64 = FT_I64
        var has_decl_ft = false
        if decl_ty >= 0 && g_n_kind[decl_ty] == NK_TY_ARRAY {
            aft = ml_ftag_from_type_node(mut ml, g_n_i0[decl_ty])
            has_decl_ft = true
            let len_e = g_n_i1[decl_ty]
            if len_e >= 0 {
                ml_ce_eval(mut ml, len_e, depth + 1)
                if ml.ce_kind == CE_ERR {
                    ml.cur_mod = saved_mod; ml.ce_ret = saved_ret; ml.ce_brk = saved_brk
                    let _ = g_ml_const_visiting.remove(ms)
                    return
                }
                if ml.ce_val != ast_clen(init) {
                    ml_ce_fail(mut ml, "constant array length does not match declared `[T; N]` size")
                    ml.cur_mod = saved_mod; ml.ce_ret = saved_ret; ml.ce_brk = saved_brk
                    let _ = g_ml_const_visiting.remove(ms)
                    return
                }
            }
        }
        let n = ast_clen(init)
        var vals = Vec[i64].with_capacity(n)
        var kinds = Vec[i64].with_capacity(n)
        var j: i64 = 0
        while j < n {
            ml_ce_eval(mut ml, ast_child(init, j), depth + 1)
            if ml.ce_kind == CE_ERR {
                ml.cur_mod = saved_mod; ml.ce_ret = saved_ret; ml.ce_brk = saved_brk
                let _ = g_ml_const_visiting.remove(ms)
                return
            }
            if ml.ce_kind == CE_STR {
                ml_ce_fail(mut ml, "string elements in `const` arrays are not supported in rodata; use a `b\"...\\0...\"` byte blob")
                ml.cur_mod = saved_mod; ml.ce_ret = saved_ret; ml.ce_brk = saved_brk
                let _ = g_ml_const_visiting.remove(ms)
                return
            }
            if !has_decl_ft && j == 0 {
                if ml.ce_kind == CE_FLOAT { aft = FT_F64 }
                else if ml.ce_kind == CE_BOOL { aft = FT_BOOL }
                else { aft = ml.ce_ftag }
            }
            vals.push(ml.ce_val)
            kinds.push(ml.ce_kind)
            j += 1
        }
        let off = g_ml_const_arr_data.len()
        j = 0
        while j < n {
            var v = vals[j]
            let ck = kinds[j]
            if aft == FT_F64 {
                if ck == CE_INT { v = math.f64_to_bits(v as f64) }
                g_ml_const_arr_data.push_u64_le(v)
            } else if aft == FT_F32 {
                let fv: f64 = if ck == CE_FLOAT { math.f64_from_bits(v) } else { v as f64 }
                g_ml_const_arr_data.push_u32_le(math.f32_to_bits(fv as f32))
            } else if aft == FT_U8 || aft == FT_I8 {
                g_ml_const_arr_data.push(v & 0xFF)
            } else if aft == FT_BOOL {
                g_ml_const_arr_data.push(if v != 0 { 1 } else { 0 })
            } else if aft == FT_U16 || aft == FT_I16 {
                g_ml_const_arr_data.push_u16_le(v & 0xFFFF)
            } else if aft == FT_U32 || aft == FT_I32 {
                g_ml_const_arr_data.push_u32_le(v & 0xFFFFFFFF)
            } else {
                g_ml_const_arr_data.push_u64_le(v)
            }
            j += 1
        }
        g_ml_const_arr_off.insert(ms, off)
        g_ml_const_arr_len.insert(ms, n)
        g_ml_const_arr_ftag.insert(ms, aft)
        g_ml_const_kind.insert(ms, CE_ARR)
        ml.cur_mod = saved_mod
        ml.ce_ret = saved_ret
        ml.ce_brk = saved_brk
        let _ = g_ml_const_visiting.remove(ms)
        ml.ce_kind = CE_ARR
        ml.ce_val = n
        ml.ce_ftag = aft
        return
    }
    ml_ce_eval(mut ml, init, depth + 1)
    ml.cur_mod = saved_mod
    ml.ce_ret = saved_ret
    ml.ce_brk = saved_brk
    let _ = g_ml_const_visiting.remove(ms)
    if ml.ce_kind == CE_ERR { return }
    let decl_ty = g_n_i0[nid]
    let decl_lk = ml_infer_type_node_kind(mut ml, decl_ty)
    if ml.ce_kind == CE_STR {
        g_ml_const_str_idx.insert(ms, ml.ce_val)
        g_ml_const_kind.insert(ms, CE_STR)
        return
    }
    if decl_lk == LK_FLOAT && ml.ce_kind == CE_INT {
        ml.ce_kind = CE_FLOAT
        ml.ce_ftag = FT_I64
    } else if decl_lk == LK_BOOL && ml.ce_kind == CE_INT {
        ml.ce_val = if ml.ce_val != 0 { 1 } else { 0 }
        ml.ce_kind = CE_BOOL
        ml.ce_ftag = FT_I64
    } else if decl_lk == LK_SCALAR && ml.ce_kind == CE_INT {
        let dft = ml_ftag_from_type_node(mut ml, decl_ty)
        if decl_ty >= 0 && ml_ftag_is_int(dft) {
            ml.ce_ftag = dft
            ml.ce_val = ml_ce_narrow(ml.ce_val, dft)
        }
        if ml.ce_ftag != FT_I64 { g_ml_const_ftag.insert(ms, ml.ce_ftag) }
    }
    g_ml_const_i64.insert(ms, ml.ce_val)
    g_ml_const_kind.insert(ms, ml.ce_kind)
}

fn ml_ce_call_fn(mut ml: MlCtx, fn_node: i64, call_e: i64, depth: i64) {
    if fn_node < 0 || g_n_kind[fn_node] != NK_FN { ml_ce_fail(mut ml, "unknown function in constant expression"); return }
    let body: i64 = g_n_i2[fn_node]
    if body < 0 { ml_ce_fail(mut ml, "cannot call extern or bodyless function at compile time"); return }
    if g_n_i3[fn_node] >= 0 { ml_ce_fail(mut ml, "cannot call throwing function at compile time"); return }
    let fcl = ast_clen(fn_node)
    var np: i64 = 0
    var fi: i64 = 0
    while fi < fcl {
        let ch = ast_child(fn_node, fi)
        let ck: i64 = g_n_kind[ch]
        if ck == NK_CLAUSE_EFF { ml_ce_fail(mut ml, "cannot call effectful function at compile time"); return }
        if ck == NK_PARAM { np += 1 }
        fi += 1
    }
    let nargs = ast_clen(call_e)
    if nargs != np { ml_ce_fail(mut ml, "argument count mismatch in constant call"); return }
    var ak = Vec[i64].with_capacity(nargs)
    var av = Vec[i64].with_capacity(nargs)
    var aft = Vec[i64].with_capacity(nargs)
    var ai: i64 = 0
    while ai < nargs {
        ml_ce_eval(mut ml, g_n_i0[ast_child(call_e, ai)], depth + 1)
        if ml.ce_kind == CE_ERR { return }
        ak.push(ml.ce_kind)
        av.push(ml.ce_val)
        aft.push(ml.ce_ftag)
        ai += 1
    }
    let vmark = ml.ce_var_sym.len()
    ai = 0
    fi = 0
    while fi < fcl && ai < nargs {
        let ch = ast_child(fn_node, fi)
        if g_n_kind[ch] == NK_PARAM {
            var pk = ak[ai]
            var pv = av[ai]
            var pft = aft[ai]
            let pty = g_n_i1[ch]
            if ml_infer_type_node_kind(mut ml, pty) == LK_FLOAT && pk == CE_INT {
                pv = math.f64_to_bits(if pft == FT_U64 { ml_ce_u64_to_f64(pv) } else { pv as f64 })
                pk = CE_FLOAT
                pft = FT_I64
            } else if pk == CE_INT {
                let dft = ml_ftag_from_type_node(mut ml, pty)
                if pty >= 0 && ml_ftag_is_int(dft) {
                    pft = dft
                    pv = ml_ce_narrow(pv, pft)
                }
            }
            ml.ce_var_sym.push(g_n_sym0[ch])
            ml.ce_var_kind.push(pk)
            ml.ce_var_val.push(pv)
            ml.ce_var_ftag.push(pft)
            ai += 1
        }
        fi += 1
    }
    let saved_mod = ml.cur_mod
    let saved_ret = ml.ce_ret
    let saved_brk = ml.ce_brk
    ml.cur_mod = g_n_mod[fn_node]
    ml.ce_ret = 0
    ml.ce_brk = 0
    ml_ce_eval(mut ml, body, depth + 1)
    ml.cur_mod = saved_mod
    ml.ce_ret = saved_ret
    ml.ce_brk = saved_brk
    ml.ce_var_sym.set_len(vmark)
    ml.ce_var_kind.set_len(vmark)
    ml.ce_var_val.set_len(vmark)
    ml.ce_var_ftag.set_len(vmark)
    if ml.ce_kind != CE_ERR {
        let rty = g_n_i1[fn_node]
        if ml_infer_type_node_kind(mut ml, rty) == LK_FLOAT && ml.ce_kind == CE_INT {
            ml.ce_val = math.f64_to_bits(if ml.ce_ftag == FT_U64 { ml_ce_u64_to_f64(ml.ce_val) } else { ml.ce_val as f64 })
            ml.ce_kind = CE_FLOAT
            ml.ce_ftag = FT_I64
        } else if ml.ce_kind == CE_INT {
            let rft = ml_ftag_from_type_node(mut ml, rty)
            if rty >= 0 && ml_ftag_is_int(rft) {
                ml.ce_ftag = rft
                ml.ce_val = ml_ce_narrow(ml.ce_val, rft)
            }
        }
    }
}

fn ml_ce_eval(mut ml: MlCtx, e: i64, depth: i64) {
    if e < 0 { ml.ce_kind = CE_INT; ml.ce_val = 0; ml.ce_ftag = FT_I64; return }
    ml.ce_steps += 1
    if ml.ce_steps > 100000 || depth > 64 {
        ml_ce_fail(mut ml, "compile-time evaluation exceeded step or recursion limit")
        return
    }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT || k == NK_LIT_CHAR || k == NK_LIT_BYTE {
        ml.ce_kind = CE_INT
        var ft: i64 = FT_I64
        if k == NK_LIT_INT {
            let sf: i64 = g_n_sym1[e]
            if sf > 0 {
                let sft = ml_ftag_from_sym(sf)
                if ml_ftag_is_int(sft) { ft = sft }
            }
        }
        ml.ce_ftag = ft
        ml.ce_val = ml_ce_narrow(g_n_i0[e], ft)
        return
    }
    if k == NK_LIT_BOOL {
        ml.ce_kind = CE_BOOL
        ml.ce_val = g_n_i0[e]
        ml.ce_ftag = FT_I64
        return
    }
    if k == NK_LIT_FLOAT {
        ml.ce_kind = CE_FLOAT
        ml.ce_val = g_n_i0[e]
        ml.ce_ftag = FT_I64
        return
    }
    if k == NK_LIT_STR || k == NK_LIT_CSTR {
        ml.ce_kind = CE_STR
        ml.ce_val = ml_ce_str_put(mut ml, ast_str0(e))
        ml.ce_ftag = FT_I64
        return
    }
    if k == NK_COMPTIME {
        ml_ce_eval(mut ml, g_n_i0[e], depth + 1)
        return
    }
    if k == NK_BLOCK {
        ml.ce_kind = CE_INT
        ml.ce_val = 0
        ml.ce_ftag = FT_I64
        let vmark = ml.ce_var_sym.len()
        let ns = ast_clen(e)
        var i: i64 = 0
        while i < ns {
            let st = ast_child(e, i)
            let sk: i64 = g_n_kind[st]
            if sk == NK_STMT_EXPR {
                ml_ce_eval(mut ml, g_n_i0[st], depth + 1)
            } else if sk == NK_STMT_LET || sk == NK_STMT_VAR {
                ml_ce_eval(mut ml, g_n_i1[st], depth + 1)
                if ml.ce_kind != CE_ERR {
                    var vk = ml.ce_kind
                    var vv = ml.ce_val
                    var vft = ml.ce_ftag
                    let ty = g_n_i0[st]
                    if ml_infer_type_node_kind(mut ml, ty) == LK_FLOAT && vk == CE_INT {
                        vv = math.f64_to_bits(if vft == FT_U64 { ml_ce_u64_to_f64(vv) } else { vv as f64 })
                        vk = CE_FLOAT
                        vft = FT_I64
                    } else if vk == CE_INT {
                        let dft = ml_ftag_from_type_node(mut ml, ty)
                        if ty >= 0 && ml_ftag_is_int(dft) {
                            vft = dft
                            vv = ml_ce_narrow(vv, vft)
                        }
                    }
                    ml.ce_var_sym.push(g_n_sym0[st])
                    ml.ce_var_kind.push(vk)
                    ml.ce_var_val.push(vv)
                    ml.ce_var_ftag.push(vft)
                }
            } else {
                ml_ce_fail(mut ml, "unsupported statement in constant block")
            }
            if ml.ce_kind == CE_ERR || ml.ce_ret != 0 || ml.ce_brk != 0 { break }
            i += 1
        }
        if ml.ce_kind != CE_ERR && ml.ce_ret == 0 && ml.ce_brk == 0 {
            let tail: i64 = g_n_i0[e]
            if tail >= 0 { ml_ce_eval(mut ml, tail, depth + 1) }
            else { ml.ce_kind = CE_INT; ml.ce_val = 0; ml.ce_ftag = FT_I64 }
        }
        ml.ce_var_sym.set_len(vmark)
        ml.ce_var_kind.set_len(vmark)
        ml.ce_var_val.set_len(vmark)
        ml.ce_var_ftag.set_len(vmark)
        return
    }
    if k == NK_RETURN {
        let rv: i64 = g_n_i0[e]
        if rv >= 0 { ml_ce_eval(mut ml, rv, depth + 1) } else { ml.ce_kind = CE_INT; ml.ce_val = 0; ml.ce_ftag = FT_I64 }
        if ml.ce_kind != CE_ERR { ml.ce_ret = 1 }
        return
    }
    if k == NK_BREAK {
        ml.ce_brk = 1
        ml.ce_kind = CE_INT
        ml.ce_val = 0
        ml.ce_ftag = FT_I64
        return
    }
    if k == NK_CONTINUE {
        ml.ce_brk = 2
        ml.ce_kind = CE_INT
        ml.ce_val = 0
        ml.ce_ftag = FT_I64
        return
    }
    if k == NK_IF {
        ml_ce_eval(mut ml, g_n_i0[e], depth + 1)
        if ml.ce_kind == CE_ERR { return }
        if ml.ce_val != 0 {
            ml_ce_eval(mut ml, g_n_i1[e], depth + 1)
        } else if g_n_i2[e] >= 0 {
            ml_ce_eval(mut ml, g_n_i2[e], depth + 1)
        } else {
            ml.ce_kind = CE_INT
            ml.ce_val = 0
            ml.ce_ftag = FT_I64
        }
        return
    }
    if k == NK_WHILE {
        while true {
            ml_ce_eval(mut ml, g_n_i0[e], depth + 1)
            if ml.ce_kind == CE_ERR { return }
            if ml.ce_val == 0 { break }
            ml_ce_eval(mut ml, g_n_i1[e], depth + 1)
            if ml.ce_kind == CE_ERR || ml.ce_ret != 0 { return }
            if ml.ce_brk == 1 { ml.ce_brk = 0; break }
            if ml.ce_brk == 2 { ml.ce_brk = 0 }
        }
        ml.ce_kind = CE_INT
        ml.ce_val = 0
        ml.ce_ftag = FT_I64
        return
    }
    if k == NK_ASSIGN {
        let aop: i64 = g_n_i0[e]
        let tgt: i64 = g_n_i1[e]
        if tgt < 0 || g_n_kind[tgt] != NK_PATH { ml_ce_fail(mut ml, "unsupported assignment target in constant expression"); return }
        let tsym: i64 = g_n_sym0[tgt]
        var vi: i64 = ml.ce_var_sym.len() - 1
        while vi >= 0 {
            if ml.ce_var_sym[vi] == tsym { break }
            vi -= 1
        }
        if vi < 0 { ml_ce_fail(mut ml, "cannot mutate non-local variable at compile time"); return }
        ml_ce_eval(mut ml, g_n_i2[e], depth + 1)
        if ml.ce_kind == CE_ERR { return }
        let rk = ml.ce_kind
        let rv = ml.ce_val
        let vft: i64 = ml.ce_var_ftag[vi]
        if aop == AOP_ASSIGN {
            ml.ce_var_kind[vi] = rk
            ml.ce_var_val[vi] = if rk == CE_INT { ml_ce_narrow(rv, vft) } else { rv }
            ml.ce_kind = CE_INT
            ml.ce_val = 0
            ml.ce_ftag = FT_I64
            return
        }
        let lk = ml.ce_var_kind[vi]
        let lv = ml.ce_var_val[vi]
        if lk == CE_FLOAT || rk == CE_FLOAT {
            let lf = if lk == CE_FLOAT { math.f64_from_bits(lv) } else if vft == FT_U64 { ml_ce_u64_to_f64(lv) } else { lv as f64 }
            let rf = if rk == CE_FLOAT { math.f64_from_bits(rv) } else if ml.ce_ftag == FT_U64 { ml_ce_u64_to_f64(rv) } else { rv as f64 }
            var rf_out = lf
            if aop == AOP_ADD { rf_out = lf + rf }
            else if aop == AOP_SUB { rf_out = lf - rf }
            else if aop == AOP_MUL { rf_out = lf * rf }
            else if aop == AOP_DIV { rf_out = lf / rf }
            else { ml_ce_fail(mut ml, "unsupported float compound assignment at compile time"); return }
            ml.ce_var_kind[vi] = CE_FLOAT
            ml.ce_var_val[vi] = math.f64_to_bits(rf_out)
        } else if lk == CE_INT && rk == CE_INT {
            let is_u = ml_ftag_is_unsigned(vft)
            let i64_min: i64 = -9223372036854775807 - 1
            var res = lv
            if aop == AOP_ADD { res = bits.add_wrap(lv, rv) }
            else if aop == AOP_SUB { res = bits.sub_wrap(lv, rv) }
            else if aop == AOP_MUL { res = bits.mul_wrap(lv, rv) }
            else if aop == AOP_DIV {
                if rv == 0 { ml_ce_fail(mut ml, "division by zero in constant expression"); return }
                res = if is_u { bits.udiv(lv, rv) } else if lv == i64_min && rv == -1 { i64_min } else { lv / rv }
            } else if aop == AOP_MOD {
                if rv == 0 { ml_ce_fail(mut ml, "remainder by zero in constant expression"); return }
                res = if is_u { bits.urem(lv, rv) } else if lv == i64_min && rv == -1 { 0 } else { lv % rv }
            } else if aop == AOP_BITAND { res = lv & rv }
            else if aop == AOP_BITOR { res = lv | rv }
            else if aop == AOP_BITXOR { res = lv ^ rv }
            else if aop == AOP_SHL { res = lv << (rv & 63) }
            else if aop == AOP_SHR { res = if is_u { bits.lshr(lv, rv & 63) } else { lv >> (rv & 63) } }
            else { ml_ce_fail(mut ml, "unsupported compound assignment at compile time"); return }
            ml.ce_var_val[vi] = ml_ce_narrow(res, vft)
        } else {
            ml_ce_fail(mut ml, "type mismatch in constant compound assignment")
            return
        }
        ml.ce_kind = CE_INT
        ml.ce_val = 0
        ml.ce_ftag = FT_I64
        return
    }
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        var vi: i64 = ml.ce_var_sym.len() - 1
        while vi >= 0 {
            if ml.ce_var_sym[vi] == sym {
                ml.ce_kind = ml.ce_var_kind[vi]
                ml.ce_val = ml.ce_var_val[vi]
                ml.ce_ftag = ml.ce_var_ftag[vi]
                return
            }
            vi -= 1
        }
        let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, sym)
        if nid >= 0 && g_n_kind[nid] == NK_CONST {
            ml_ce_eval_const_decl(mut ml, ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym), nid, depth + 1)
            return
        }
        if g_ml_const_i64.contains(sym) {
            ml.ce_kind = g_ml_const_kind.get_or(sym, CE_INT)
            ml.ce_val = g_ml_const_i64.get_or(sym, 0)
            ml.ce_ftag = g_ml_const_ftag.get_or(sym, FT_I64)
            return
        }
        ml_ce_fail(mut ml, str.concat("non-constant identifier `", str.concat(ml_sym_str(ml, sym), "`")))
        return
    }
    if k == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[e]
        let fsym: i64 = g_n_sym0[e]
        if base >= 0 && g_n_kind[base] == NK_PATH {
            let tmod = mod_resolve_alias_sym(ml.cur_mod, g_n_sym0[base])
            if tmod >= 0 {
                let nid = ml_resolve_member_sym(mut ml, tmod, fsym)
                if nid >= 0 && g_n_kind[nid] == NK_CONST {
                    ml_ce_eval_const_decl(mut ml, ml_mod_mangle_sym(mut ml, tmod, fsym), nid, depth + 1)
                    return
                }
            }
        }
        ml_ce_fail(mut ml, "unsupported field access in constant expression")
        return
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let csym: i64 = g_n_sym0[cal]
            if ast_clen(e) >= 1 && (csym == SYM_SIZEOF || csym == SYM_ALIGNOF) {
                ml.ce_kind = CE_INT
                ml.ce_val = ml_eval_sizeof_or_alignof(mut ml, g_n_i0[ast_child(e, 0)], csym == SYM_ALIGNOF)
                ml.ce_ftag = FT_I64
                return
            }
            let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, csym)
            if nid >= 0 && g_n_kind[nid] == NK_FN {
                ml_ce_call_fn(mut ml, nid, e, depth + 1)
                return
            }
        }
        ml_ce_fail(mut ml, "unsupported call in constant expression")
        return
    }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[e]
        let msym: i64 = g_n_sym0[e]
        if r >= 0 && g_n_kind[r] == NK_PATH {
            let tmod = mod_resolve_alias_sym(ml.cur_mod, g_n_sym0[r])
            if tmod >= 0 {
                let nid = ml_resolve_member_sym(mut ml, tmod, msym)
                if nid >= 0 && g_n_kind[nid] == NK_FN {
                    ml_ce_call_fn(mut ml, nid, e, depth + 1)
                    return
                }
            }
        }
        ml_ce_fail(mut ml, "unsupported method call in constant expression")
        return
    }
    if k == NK_CAST {
        ml_ce_eval(mut ml, g_n_i0[e], depth + 1)
        if ml.ce_kind == CE_ERR { return }
        let src_ft = ml.ce_ftag
        let dst_ty = g_n_i1[e]
        let dk = ml_infer_type_node_kind(mut ml, dst_ty)
        let dft = ml_ftag_from_type_node(mut ml, dst_ty)
        if dk == LK_FLOAT {
            if ml.ce_kind == CE_INT {
                let fv = if src_ft == FT_U64 { ml_ce_u64_to_f64(ml.ce_val) } else { ml.ce_val as f64 }
                ml.ce_val = math.f64_to_bits(fv)
                ml.ce_kind = CE_FLOAT
            }
            ml.ce_ftag = FT_I64
            return
        }
        if dk == LK_BOOL {
            ml.ce_val = if ml.ce_val != 0 { 1 } else { 0 }
            ml.ce_kind = CE_BOOL
            ml.ce_ftag = FT_I64
            return
        }
        if ml.ce_kind == CE_FLOAT {
            let fv = math.f64_from_bits(ml.ce_val)
            ml.ce_val = if dft == FT_U64 { ml_ce_f64_to_u64(fv) } else { fv as i64 }
            ml.ce_kind = CE_INT
        } else if ml.ce_kind == CE_BOOL {
            ml.ce_kind = CE_INT
        }
        if ml.ce_kind == CE_INT {
            ml.ce_ftag = if ml_ftag_is_int(dft) { dft } else { FT_I64 }
            ml.ce_val = ml_ce_narrow(ml.ce_val, ml.ce_ftag)
        }
        return
    }
    if k == NK_UNARY {
        let op: i64 = g_n_i0[e]
        ml_ce_eval(mut ml, g_n_i1[e], depth + 1)
        if ml.ce_kind == CE_ERR { return }
        if op == UOP_NEG {
            if ml.ce_kind == CE_FLOAT {
                ml.ce_val = math.f64_to_bits(0.0 - math.f64_from_bits(ml.ce_val))
            } else if ml.ce_kind == CE_INT {
                ml.ce_val = ml_ce_narrow(bits.sub_wrap(0, ml.ce_val), ml.ce_ftag)
            } else {
                ml_ce_fail(mut ml, "unsupported unary `-` in constant expression")
            }
            return
        }
        if op == UOP_BITNOT {
            if ml.ce_kind == CE_INT { ml.ce_val = ml_ce_narrow(~ml.ce_val, ml.ce_ftag); return }
            ml_ce_fail(mut ml, "unsupported unary `~` in constant expression")
            return
        }
        if op == UOP_NOT {
            if ml.ce_kind == CE_BOOL || ml.ce_kind == CE_INT {
                ml.ce_kind = CE_BOOL
                ml.ce_val = if ml.ce_val == 0 { 1 } else { 0 }
                ml.ce_ftag = FT_I64
                return
            }
            ml_ce_fail(mut ml, "unsupported unary `!` in constant expression")
            return
        }
        return
    }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        if op == BOP_AND {
            ml_ce_eval(mut ml, g_n_i1[e], depth + 1)
            if ml.ce_kind == CE_ERR { return }
            if ml.ce_val == 0 { ml.ce_kind = CE_BOOL; ml.ce_val = 0; ml.ce_ftag = FT_I64; return }
            ml_ce_eval(mut ml, g_n_i2[e], depth + 1)
            if ml.ce_kind == CE_ERR { return }
            ml.ce_kind = CE_BOOL
            ml.ce_val = if ml.ce_val != 0 { 1 } else { 0 }
            ml.ce_ftag = FT_I64
            return
        }
        if op == BOP_OR {
            ml_ce_eval(mut ml, g_n_i1[e], depth + 1)
            if ml.ce_kind == CE_ERR { return }
            if ml.ce_val != 0 { ml.ce_kind = CE_BOOL; ml.ce_val = 1; ml.ce_ftag = FT_I64; return }
            ml_ce_eval(mut ml, g_n_i2[e], depth + 1)
            if ml.ce_kind == CE_ERR { return }
            ml.ce_kind = CE_BOOL
            ml.ce_val = if ml.ce_val != 0 { 1 } else { 0 }
            ml.ce_ftag = FT_I64
            return
        }
        let le: i64 = g_n_i1[e]
        let re: i64 = g_n_i2[e]
        ml_ce_eval(mut ml, le, depth + 1)
        if ml.ce_kind == CE_ERR { return }
        let lk = ml.ce_kind
        let lv = ml.ce_val
        let lft = ml.ce_ftag
        ml_ce_eval(mut ml, re, depth + 1)
        if ml.ce_kind == CE_ERR { return }
        let rk = ml.ce_kind
        let rv = ml.ce_val
        let rft = ml.ce_ftag
        if lk == CE_STR && rk == CE_STR {
            let ls = ml_ce_str_get(ml, lv)
            let rs = ml_ce_str_get(ml, rv)
            ml.ce_ftag = FT_I64
            if op == BOP_ADD {
                ml.ce_kind = CE_STR
                ml.ce_val = ml_ce_str_put(mut ml, str.concat(ls, rs))
                return
            }
            if op >= BOP_EQ && op <= BOP_GE {
                let c = str.cmp(ls, rs)
                var sat = false
                if op == BOP_EQ { sat = c == 0 }
                else if op == BOP_NE { sat = c != 0 }
                else if op == BOP_LT { sat = c < 0 }
                else if op == BOP_LE { sat = c <= 0 }
                else if op == BOP_GT { sat = c > 0 }
                else if op == BOP_GE { sat = c >= 0 }
                ml.ce_kind = CE_BOOL
                ml.ce_val = if sat { 1 } else { 0 }
                return
            }
            ml_ce_fail(mut ml, "unsupported string operator in constant expression")
            return
        }
        if lk == CE_FLOAT || rk == CE_FLOAT {
            let lf = if lk == CE_FLOAT { math.f64_from_bits(lv) } else if lft == FT_U64 { ml_ce_u64_to_f64(lv) } else { lv as f64 }
            let rf = if rk == CE_FLOAT { math.f64_from_bits(rv) } else if rft == FT_U64 { ml_ce_u64_to_f64(rv) } else { rv as f64 }
            ml.ce_ftag = FT_I64
            if op == BOP_ADD { ml.ce_kind = CE_FLOAT; ml.ce_val = math.f64_to_bits(lf + rf); return }
            if op == BOP_SUB { ml.ce_kind = CE_FLOAT; ml.ce_val = math.f64_to_bits(lf - rf); return }
            if op == BOP_MUL { ml.ce_kind = CE_FLOAT; ml.ce_val = math.f64_to_bits(lf * rf); return }
            if op == BOP_DIV { ml.ce_kind = CE_FLOAT; ml.ce_val = math.f64_to_bits(lf / rf); return }
            if op >= BOP_EQ && op <= BOP_GE {
                var sat = false
                if op == BOP_EQ { sat = lf == rf }
                else if op == BOP_NE { sat = lf != rf }
                else if op == BOP_LT { sat = lf < rf }
                else if op == BOP_LE { sat = lf <= rf }
                else if op == BOP_GT { sat = lf > rf }
                else if op == BOP_GE { sat = lf >= rf }
                ml.ce_kind = CE_BOOL
                ml.ce_val = if sat { 1 } else { 0 }
                return
            }
            ml_ce_fail(mut ml, "unsupported float operator in constant expression")
            return
        }
        if (lk == CE_INT || lk == CE_BOOL) && (rk == CE_INT || rk == CE_BOOL) {
            let ft = ml_ce_combine_ftag(op, lft, rft, le, re)
            let is_u = ml_ftag_is_unsigned(ft)
            let i64_min: i64 = -9223372036854775807 - 1
            if op == BOP_ADD { ml.ce_kind = CE_INT; ml.ce_ftag = ft; ml.ce_val = ml_ce_narrow(bits.add_wrap(lv, rv), ft); return }
            if op == BOP_SUB { ml.ce_kind = CE_INT; ml.ce_ftag = ft; ml.ce_val = ml_ce_narrow(bits.sub_wrap(lv, rv), ft); return }
            if op == BOP_MUL { ml.ce_kind = CE_INT; ml.ce_ftag = ft; ml.ce_val = ml_ce_narrow(bits.mul_wrap(lv, rv), ft); return }
            if op == BOP_DIV {
                if rv == 0 { ml_ce_fail(mut ml, "division by zero in constant expression"); return }
                let q = if is_u { bits.udiv(lv, rv) } else if lv == i64_min && rv == -1 { i64_min } else { lv / rv }
                ml.ce_kind = CE_INT; ml.ce_ftag = ft; ml.ce_val = ml_ce_narrow(q, ft); return
            }
            if op == BOP_MOD {
                if rv == 0 { ml_ce_fail(mut ml, "remainder by zero in constant expression"); return }
                let rem = if is_u { bits.urem(lv, rv) } else if lv == i64_min && rv == -1 { 0 } else { lv % rv }
                ml.ce_kind = CE_INT; ml.ce_ftag = ft; ml.ce_val = ml_ce_narrow(rem, ft); return
            }
            if op == BOP_SHL { ml.ce_kind = CE_INT; ml.ce_ftag = ft; ml.ce_val = ml_ce_narrow(lv << (rv & 63), ft); return }
            if op == BOP_SHR {
                let sh = if is_u { bits.lshr(lv, rv & 63) } else { lv >> (rv & 63) }
                ml.ce_kind = CE_INT; ml.ce_ftag = ft; ml.ce_val = ml_ce_narrow(sh, ft); return
            }
            if op == BOP_BITOR { ml.ce_kind = CE_INT; ml.ce_ftag = ft; ml.ce_val = ml_ce_narrow(lv | rv, ft); return }
            if op == BOP_BITAND { ml.ce_kind = CE_INT; ml.ce_ftag = ft; ml.ce_val = ml_ce_narrow(lv & rv, ft); return }
            if op == BOP_BITXOR { ml.ce_kind = CE_INT; ml.ce_ftag = ft; ml.ce_val = ml_ce_narrow(lv ^ rv, ft); return }
            if op >= BOP_EQ && op <= BOP_GE {
                var sat = false
                if op == BOP_EQ { sat = lv == rv }
                else if op == BOP_NE { sat = lv != rv }
                else if is_u {
                    let ul = lv ^ i64_min
                    let ur = rv ^ i64_min
                    if op == BOP_LT { sat = ul < ur }
                    else if op == BOP_LE { sat = ul <= ur }
                    else if op == BOP_GT { sat = ul > ur }
                    else if op == BOP_GE { sat = ul >= ur }
                } else {
                    if op == BOP_LT { sat = lv < rv }
                    else if op == BOP_LE { sat = lv <= rv }
                    else if op == BOP_GT { sat = lv > rv }
                    else if op == BOP_GE { sat = lv >= rv }
                }
                ml.ce_kind = CE_BOOL
                ml.ce_val = if sat { 1 } else { 0 }
                ml.ce_ftag = FT_I64
                return
            }
        }
        ml_ce_fail(mut ml, "unsupported binary operation in constant expression")
        return
    }
    ml_ce_fail(mut ml, "unsupported expression in constant initializer")
}

fn ml_ce_eval_top(mut ml: MlCtx, e: i64) {
    ml.ce_kind = CE_ERR
    ml.ce_val = 0
    ml.ce_ftag = FT_I64
    ml.ce_steps = 0
    ml.ce_ret = 0
    ml.ce_brk = 0
    ml.ce_err_msg = ""
    ml.ce_var_sym.clear()
    ml.ce_var_kind.clear()
    ml.ce_var_val.clear()
    ml.ce_var_ftag.clear()
    ml_ce_eval(mut ml, e, 0)
}

fn ml_eval_const_i64(mut ml: MlCtx, e: i64) -> i64 {
    ml_ce_eval_top(mut ml, e)
    if ml.ce_kind == CE_ERR || ml.ce_kind == CE_STR { return 0 }
    ml.ce_val
}

// ===========================================================================
// 7. Expression Metadata Inference (100% Symbol-Driven & Integer-Keyed)
// ===========================================================================

fn ml_ui_sym_id(mut ml: MlCtx, rk: i64, mth_sym: i64) -> i64 {
    let k = ml_pack2(rk, mth_sym)
    let ex = ml.ui_sym_cache.get_or(k, -1)
    if ex >= 0 { return ex }
    let s = native_ui_symbol(rk, ml_sym_str(ml, mth_sym))
    let id = if str.len(s) > 0 { ml_intern_local(mut ml, s) } else { 0 }
    ml.ui_sym_cache.insert(k, id)
    id
}

fn ml_infer_expr_velem(mut ml: MlCtx, e: i64) -> i64 {
    if e < 0 { return 0 }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        let lidx = ml_loc_find_sym(mut ml, sym)
        if lidx >= 0 { return ml.loc_velem[lidx] }
        let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, sym)
        if nid >= 0 && g_n_kind[nid] == NK_STATIC {
            return g_ml_static_velem.get_or(ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym), 0)
        }
        return 0
    }
    if k == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[e]
        let fsym: i64 = g_n_sym0[e]
        if base >= 0 && g_n_kind[base] == NK_PATH && ml_loc_find_sym(mut ml, g_n_sym0[base]) < 0 {
            let tmod = mod_resolve_alias_sym(ml.cur_mod, g_n_sym0[base])
            if tmod >= 0 {
                let nid = ml_resolve_member_sym(mut ml, tmod, fsym)
                if nid >= 0 && g_n_kind[nid] == NK_STATIC {
                    return g_ml_static_velem.get_or(ml_mod_mangle_sym(mut ml, tmod, fsym), 0)
                }
            }
        }
        let bst = ml_infer_expr_stype(mut ml, base)
        if bst > 0 {
            return g_ml_struct_fvelem.get_or(ml_pack2(bst, fsym), 0)
        }
        return 0
    }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[e]
        let msym: i64 = g_n_sym0[e]
        if r >= 0 && g_n_kind[r] == NK_INDEX {
            let ve = ml_velem_from_ctor_recv(mut ml, r)
            if ve != 0 && (msym == SYM_NEW || msym == SYM_WITH_CAPACITY || msym == SYM_ZEROED) {
                return ve
            }
        }
        if r >= 0 && g_n_kind[r] == NK_PATH && ml_loc_find_sym(mut ml, g_n_sym0[r]) < 0 {
            let rsym_t: i64 = g_n_sym0[r]
            let tmod = mod_resolve_alias_sym(ml.cur_mod, rsym_t)
            if tmod >= 0 {
                let nid = ml_resolve_member_sym(mut ml, tmod, msym)
                if nid >= 0 && g_n_kind[nid] == NK_FN {
                    return g_ml_fn_ret_velem.get_or(ml_mod_mangle_sym(mut ml, tmod, msym), 0)
                }
            }
        }
        let rtag = ml_infer_expr_type_tag(mut ml, r)
        let rst = if rtag > 0 { rtag } else if rtag < 0 { 0 - rtag } else { 0 }
        if rst > 0 {
            let ms = g_ml_impl_mth.get_or(ml_pack2(rst, msym), 0)
            if ms > 0 { return g_ml_fn_ret_velem.get_or(ms, 0) }
        }
        return 0
    }
    if k == NK_MATCH && ast_clen(e) > 0 {
        let scr: i64 = g_n_i0[e]
        let slk = ml_infer_expr_kind(mut ml, scr)
        let stk = ml_infer_expr_tkinds(mut ml, scr)
        let sst = ml_infer_expr_type_tag(mut ml, scr)
        let sve = ml_infer_expr_velem(mut ml, scr)
        var ai: i64 = 0
        while ai < ast_clen(e) {
            let arm = ast_child(e, ai)
            let mark = ml.loc_kind.len()
            ml_push_pat_kinds_temp_ex(mut ml, g_n_i0[arm], slk, stk, sst, sve)
            let ave = ml_infer_expr_velem(mut ml, g_n_i2[arm])
            ml_loc_truncate(mut ml, mark)
            if ave != 0 { return ave }
            ai += 1
        }
        return 0
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, g_n_sym0[cal])
            if nid >= 0 && g_n_kind[nid] == NK_FN {
                return g_ml_fn_ret_velem.get_or(ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym), 0)
            }
        }
        return 0
    }
    if k == NK_UNARY && (g_n_i0[e] == UOP_TAKE || g_n_i0[e] == UOP_MUT) {
        return ml_infer_expr_velem(mut ml, g_n_i1[e])
    }
    0
}

fn ml_resolve_inline_arr_field(mut ml: MlCtx, e: i64) -> i64 {
    if e < 0 || g_ml_struct_f_arr_len.len() == 0 || g_n_kind[e] != NK_FIELD_ACCESS { return 0 }
    let bst = ml_infer_expr_stype(mut ml, g_n_i0[e])
    if bst <= 0 { return 0 }
    let key = ml_pack2(bst, g_n_sym0[e])
    if g_ml_struct_f_arr_len.contains(key) { return key }
    0
}

fn ml_infer_expr_type_tag(mut ml: MlCtx, e: i64) -> i64 {
    if e < 0 { return 0 }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        let lidx = ml_loc_find_sym(mut ml, sym)
        if lidx >= 0 { return ml.loc_stype[lidx] }
        let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, sym)
        if nid >= 0 && g_n_kind[nid] == NK_STATIC {
            return g_ml_static_stype.get_or(ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym), 0)
        }
        if g_ml_enum_list.len() > 0 {
            let en = ml_resolve_variant_en_sym(mut ml, sym, sym)
            if en > 0 { return 0 - en }
        }
        return 0
    }
    if k == NK_STRUCT_LIT { return ml_resolve_struct_lit_sym(mut ml, e) }
    if k == NK_CAST { return ml_resolve_type_tag_in(mut ml, g_n_i1[e], ml.cur_mod) }
    if k == NK_INDEX {
        let base_e: i64 = g_n_i0[e]
        let idx_e: i64 = g_n_i1[e]
        if idx_e >= 0 && g_n_kind[idx_e] == NK_RANGE {
            let bst = ml_infer_expr_stype(mut ml, base_e)
            if bst > 0 {
                let sfn = g_ml_impl_mth.get_or(ml_pack2(bst, SYM_SLICE), 0)
                if sfn > 0 { return g_ml_fn_ret_stype.get_or(sfn, 0) }
            }
            return 0
        }
        let afkey = ml_resolve_inline_arr_field(mut ml, base_e)
        if afkey != 0 {
            let aft = g_ml_struct_f_arr_ftag.get_or(afkey, FT_I64)
            if aft < 0 { return 0 - aft }
            return 0
        }
        let ve = ml_infer_expr_velem(mut ml, base_e)
        if ve < 0 { return 0 - ve }
        let bst = ml_infer_expr_stype(mut ml, base_e)
        if bst > 0 {
            let ifn = g_ml_impl_mth.get_or(ml_pack2(bst, SYM_INDEX), 0)
            if ifn > 0 { return g_ml_fn_ret_stype.get_or(ifn, 0) }
        }
        return 0
    }
    if k == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[e]
        let fsym: i64 = g_n_sym0[e]
        if base >= 0 && g_n_kind[base] == NK_PATH {
            let bsym: i64 = g_n_sym0[base]
            if ml_loc_find_sym(mut ml, bsym) < 0 {
                let tmod = mod_resolve_alias_sym(ml.cur_mod, bsym)
                if tmod >= 0 {
                    let nid = ml_resolve_member_sym(mut ml, tmod, fsym)
                    if nid >= 0 && g_n_kind[nid] == NK_STATIC {
                        return g_ml_static_stype.get_or(ml_mod_mangle_sym(mut ml, tmod, fsym), 0)
                    }
                    return 0
                }
                if g_ml_enum_list.len() > 0 {
                    let en_nid = ml_resolve_local_sym(mut ml, ml.cur_mod, bsym)
                    if en_nid >= 0 && g_n_kind[en_nid] == NK_ENUM {
                        let es = ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
                        if g_ml_var_tag.contains(ml_pack2(es, fsym)) { return 0 - es }
                    }
                }
            }
        } else if base >= 0 && g_n_kind[base] == NK_FIELD_ACCESS && g_ml_enum_list.len() > 0 {
            let bb: i64 = g_n_i0[base]
            if bb >= 0 && g_n_kind[bb] == NK_PATH && ml_loc_find_sym(mut ml, g_n_sym0[bb]) < 0 {
                let tmod = mod_resolve_alias_sym(ml.cur_mod, g_n_sym0[bb])
                if tmod >= 0 {
                    let es = ml_mod_mangle_sym(mut ml, tmod, g_n_sym0[base])
                    if g_ml_var_tag.contains(ml_pack2(es, fsym)) { return 0 - es }
                }
            }
        }
        let bst = ml_infer_expr_stype(mut ml, base)
        if bst > 0 {
            return g_ml_struct_fstype.get_or(ml_pack2(bst, fsym), 0)
        }
        return 0
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let csym: i64 = g_n_sym0[cal]
            if ml_loc_find_sym(mut ml, csym) < 0 {
                let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, csym)
                if nid >= 0 && g_n_kind[nid] == NK_FN {
                    if (g_n_i0[nid] & FN_EXTERN) != 0 { return g_ml_fn_ret_stype.get_or(ml.res_sym, 0) }
                    return g_ml_fn_ret_stype.get_or(ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym), 0)
                }
                if g_ml_ext_fn_ret_lk.contains(csym) {
                    return g_ml_fn_ret_stype.get_or(csym, 0)
                }
                if g_ml_enum_list.len() > 0 {
                    let en = ml_resolve_variant_en_sym(mut ml, csym, csym)
                    if en > 0 { return 0 - en }
                }
            }
        }
        let ctks = ml_infer_expr_tkinds(mut ml, cal)
        if ctks > 0 {
            let rsub = ml_fn_tk_ret_sub(mut ml, ml_sym_str(ml, ctks))
            if rsub > 0 {
                let rs = ml_sym_str(ml, rsub)
                if str.starts_with(rs, "st:") {
                    return str.parse_i64_or(str.slice(rs, 3, str.len(rs)), 0)
                }
            }
        }
        return 0
    }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[e]
        let msym: i64 = g_n_sym0[e]
        if ast_clen(e) == 1 && ml_infer_expr_kind(mut ml, r) == LK_ARENA && str.eq(ml_sym_str(ml, msym), "alloc") {
            return ml_infer_expr_type_tag(mut ml, g_n_i0[ast_child(e, 0)])
        }
        if r >= 0 && g_n_kind[r] == NK_PATH {
            let rsym: i64 = g_n_sym0[r]
            if ml_loc_find_sym(mut ml, rsym) < 0 {
                let tmod = mod_resolve_alias_sym(ml.cur_mod, rsym)
                if tmod >= 0 {
                    let nid = ml_resolve_member_sym(mut ml, tmod, msym)
                    if nid >= 0 && g_n_kind[nid] == NK_FN {
                        if (g_n_i0[nid] & FN_EXTERN) != 0 { return g_ml_fn_ret_stype.get_or(msym, 0) }
                        return g_ml_fn_ret_stype.get_or(ml_mod_mangle_sym(mut ml, tmod, msym), 0)
                    }
                    return 0
                }
                let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, rsym)
                if nid >= 0 && (g_n_kind[nid] == NK_STRUCT || g_n_kind[nid] == NK_ENUM) {
                    let st = ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
                    let ms = g_ml_impl_mth.get_or(ml_pack2(st, msym), 0)
                    if ms > 0 { return g_ml_fn_ret_stype.get_or(ms, 0) }
                    if g_n_kind[nid] == NK_ENUM && g_ml_var_tag.contains(ml_pack2(st, msym)) { return 0 - st }
                    return 0
                }
            }
        }
        if r >= 0 && g_n_kind[r] == NK_FIELD_ACCESS {
            let b: i64 = g_n_i0[r]
            if b >= 0 && g_n_kind[b] == NK_PATH && ml_loc_find_sym(mut ml, g_n_sym0[b]) < 0 {
                let tmod = mod_resolve_alias_sym(ml.cur_mod, g_n_sym0[b])
                if tmod >= 0 {
                    let tsym: i64 = g_n_sym0[r]
                    let tnid = ml_resolve_member_sym(mut ml, tmod, tsym)
                    if tnid >= 0 && (g_n_kind[tnid] == NK_STRUCT || g_n_kind[tnid] == NK_ENUM) {
                        let st = ml_mod_mangle_sym(mut ml, tmod, tsym)
                        let ms = g_ml_impl_mth.get_or(ml_pack2(st, msym), 0)
                        if ms > 0 { return g_ml_fn_ret_stype.get_or(ms, 0) }
                        if g_n_kind[tnid] == NK_ENUM && g_ml_var_tag.contains(ml_pack2(st, msym)) { return 0 - st }
                        return 0
                    }
                }
            }
        }
        let rtag = ml_infer_expr_type_tag(mut ml, r)
        let rbase = if rtag > 0 { rtag } else if rtag < 0 { 0 - rtag } else { 0 }
        if rbase > 0 {
            let ms = g_ml_impl_mth.get_or(ml_pack2(rbase, msym), 0)
            if ms > 0 { return g_ml_fn_ret_stype.get_or(ms, 0) }
            if rtag > 0 {
                let ftk = g_ml_struct_ftkinds.get_or(ml_pack2(rtag, msym), 0)
                if ftk > 0 {
                    let rsub = ml_fn_tk_ret_sub(mut ml, ml_sym_str(ml, ftk))
                    if rsub > 0 {
                        let rs = ml_sym_str(ml, rsub)
                        if str.starts_with(rs, "st:") {
                            return str.parse_i64_or(str.slice(rs, 3, str.len(rs)), 0)
                        }
                    }
                }
            }
        }
        return 0
    }
    if k == NK_BLOCK { return ml_infer_expr_type_tag(mut ml, g_n_i0[e]) }
    if k == NK_IF && g_n_i1[e] >= 0 { return ml_infer_expr_type_tag(mut ml, g_n_i0[g_n_i1[e]]) }
    if k == NK_MATCH && ast_clen(e) > 0 {
        let scr: i64 = g_n_i0[e]
        let slk = ml_infer_expr_kind(mut ml, scr)
        let stk = ml_infer_expr_tkinds(mut ml, scr)
        let sst = ml_infer_expr_type_tag(mut ml, scr)
        let sve = ml_infer_expr_velem(mut ml, scr)
        var ai: i64 = 0
        while ai < ast_clen(e) {
            let arm = ast_child(e, ai)
            let mark = ml.loc_kind.len()
            ml_push_pat_kinds_temp_ex(mut ml, g_n_i0[arm], slk, stk, sst, sve)
            let at = ml_infer_expr_type_tag(mut ml, g_n_i2[arm])
            ml_loc_truncate(mut ml, mark)
            if at != 0 { return at }
            ai += 1
        }
        return 0
    }
    if k == NK_TRY || k == NK_CATCH || k == NK_COMPTIME || k == NK_HANDLE || k == NK_WITH {
        return ml_infer_expr_type_tag(mut ml, g_n_i0[e])
    }
    if k == NK_UNARY && (g_n_i0[e] == UOP_TAKE || g_n_i0[e] == UOP_MUT) { return ml_infer_expr_type_tag(mut ml, g_n_i1[e]) }
    if k == NK_UNARY && g_n_i0[e] == UOP_NEG {
        let st = ml_infer_expr_stype(mut ml, g_n_i1[e])
        if st > 0 {
            let nfn = g_ml_impl_mth.get_or(ml_pack2(st, SYM_NEG), 0)
            if nfn > 0 { return g_ml_fn_ret_stype.get_or(nfn, st) }
        }
        return 0
    }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        if op == BOP_COALESCE {
            let l_en = ml_infer_expr_enum(mut ml, g_n_i1[e])
            if l_en > 0 {
                let ed = g_ml_enum_decl.get_or(l_en, -1)
                if ed >= 0 && ast_clen(ed) == 2 {
                    let v0 = ast_child(ed, 0)
                    let v1 = ast_child(ed, 1)
                    if g_n_kind[v0] == NK_VARIANT && g_n_i0[v0] == 0 && g_n_kind[v1] == NK_VARIANT && g_n_i0[v1] == 1 && ast_clen(v1) >= 1 {
                        return ml_resolve_type_tag_in(mut ml, g_n_i0[ast_child(v1, 0)], g_n_mod[ed])
                    }
                }
            }
            return ml_infer_expr_type_tag(mut ml, g_n_i1[e])
        }
        if op < BOP_EQ || op > BOP_OR {
            let lst = ml_infer_expr_stype(mut ml, g_n_i1[e])
            if lst > 0 {
                let oms = ml_struct_op_method(lst, op)
                if oms > 0 { return g_ml_fn_ret_stype.get_or(oms, lst) }
            }
        }
    }
    0
}

fn ml_infer_expr_stype(mut ml: MlCtx, e: i64) -> i64 {
    let t = ml_infer_expr_type_tag(mut ml, e)
    if t > 0 { t } else { 0 }
}

fn ml_infer_expr_enum(mut ml: MlCtx, e: i64) -> i64 {
    if g_ml_enum_list.len() == 0 { return 0 }
    let t = ml_infer_expr_type_tag(mut ml, e)
    if t < 0 { 0 - t } else { 0 }
}

fn ml_infer_expr_tkinds(mut ml: MlCtx, e: i64) -> i64 {
    if e < 0 { return 0 }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        let lidx = ml_loc_find_sym(mut ml, sym)
        if lidx >= 0 { return ml.loc_tkinds[lidx] }
        let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, sym)
        if nid >= 0 && g_n_kind[nid] == NK_FN {
            let ms = ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
            let np = g_ml_fn_param_count.get_or(ms, 0)
            let rlk = g_ml_fn_ret_kind.get_or(ms, LK_SCALAR)
            let rmt = g_ml_fn_ret_mtys.get_or(ms, MT_I64)
            let rsub = g_ml_fn_ret_tkinds.get_or(ms, 0)
            var pmtys = Vec[i64].with_capacity(np)
            var pi: i64 = 0
            while pi < np { pmtys.push(ml_fn_param_mty_at_sym(ms, pi)); pi += 1 }
            return ml_encode_fn_tk_str_ex(mut ml, np, rlk, rmt, rsub, pmtys, g_ml_fn_ref_mask.get_or(ms, 0))
        }
        return 0
    }
    if k == NK_CLOSURE {
        let np = ast_clen(e)
        let rty: i64 = g_n_i1[e]
        var rlk = LK_SCALAR
        var rmt = MT_I64
        var rsub: i64 = 0
        var pmtys = Vec[i64].with_capacity(np)
        var ref_mask: i64 = 0
        var pi: i64 = 0
        while pi < np {
            let p = ast_child(e, pi)
            let pt = g_n_i1[p]
            var pmt = ml_type_node_to_mty(mut ml, pt)
            if pmt == MT_VOID { pmt = MT_I64 }
            if pi < 62 && ml_param_is_ref_slot(mut ml, p) {
                ref_mask = ref_mask | (1 << pi)
            }
            pmtys.push(pmt)
            pi += 1
        }
        if rty >= 0 {
            rlk = ml_infer_type_node_kind(mut ml, rty)
            rmt = ml_type_node_to_mty(mut ml, rty)
            rsub = ml_encode_tuple_type_kinds(mut ml, rty)
        } else {
            let mark = ml.loc_kind.len()
            pi = 0
            while pi < np {
                let p = ast_child(e, pi)
                let pt = g_n_i1[p]
                let pk = ml_infer_type_node_kind(mut ml, pt)
                ml_loc_push_all_sym(mut ml, g_n_sym0[p], -1, pk, ml_lk_to_mty(pk), ml_lk_to_vsub(pk), ml_resolve_type_struct_in(mut ml, pt, ml.cur_mod), ml_encode_tuple_type_kinds(mut ml, pt), 0, 0)
                pi += 1
            }
            rlk = ml_infer_expr_kind(mut ml, g_n_i0[e])
            rmt = ml_lk_to_mty(rlk)
            rsub = ml_infer_expr_tkinds(mut ml, g_n_i0[e])
            ml_loc_truncate(mut ml, mark)
        }
        return ml_encode_fn_tk_str_ex(mut ml, np, rlk, rmt, rsub, pmtys, ref_mask)
    }
    if k == NK_TUPLE {
        let n = ast_clen(e)
        if n == 0 { return 0 }
        var sb = StringBuilder.with_capacity(n * 8)
        var i: i64 = 0
        while i < n {
            if i > 0 { sb.push_byte(44) }
            let ce = ast_child(e, i)
            var ek = ml_infer_expr_kind(mut ml, ce)
            if ek == LK_OWNED_STR { ek = LK_STR }
            sb.push_i64(ek)
            if ek == LK_SCALAR {
                let eft = ml_infer_expr_ftag(mut ml, ce)
                if ml_ftag_is_int(eft) && eft != FT_I64 {
                    sb.push_byte(35)
                    sb.push_i64(eft)
                    ml.any_non_i64_field = 1
                }
            }
            let sub_tk = ml_infer_expr_tkinds(mut ml, ce)
            if sub_tk > 0 {
                sb.push_byte(40)
                sb.push_str(ml_sym_str(ml, sub_tk))
                sb.push_byte(41)
            }
            i += 1
        }
        return ml_intern_local(mut ml, sb.finish())
    }
    if k == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[e]
        let fsym: i64 = g_n_sym0[e]
        let tidx = sym_parse_tuple_idx(fsym)
        if tidx >= 0 {
            let btks = ml_infer_expr_tkinds(mut ml, base)
            if btks > 0 { return ml_tkinds_elem_sub(mut ml, ml_sym_str(ml, btks), tidx) }
            return 0
        }
        if base >= 0 && g_n_kind[base] == NK_PATH && ml_loc_find_sym(mut ml, g_n_sym0[base]) < 0 {
            let tmod = mod_resolve_alias_sym(ml.cur_mod, g_n_sym0[base])
            if tmod >= 0 {
                let nid = ml_resolve_member_sym(mut ml, tmod, fsym)
                if nid >= 0 && g_n_kind[nid] == NK_FN {
                    let ms = ml_mod_mangle_sym(mut ml, tmod, fsym)
                    let np = g_ml_fn_param_count.get_or(ms, 0)
                    let rlk = g_ml_fn_ret_kind.get_or(ms, LK_SCALAR)
                    let rmt = g_ml_fn_ret_mtys.get_or(ms, MT_I64)
                    let rsub = g_ml_fn_ret_tkinds.get_or(ms, 0)
                    var pmtys = Vec[i64].with_capacity(np)
                    var pi: i64 = 0
                    while pi < np { pmtys.push(ml_fn_param_mty_at_sym(ms, pi)); pi += 1 }
                    return ml_encode_fn_tk_str_ex(mut ml, np, rlk, rmt, rsub, pmtys, g_ml_fn_ref_mask.get_or(ms, 0))
                }
            }
        }
        let bst = ml_infer_expr_stype(mut ml, base)
        if bst > 0 {
            let ftk = g_ml_struct_ftkinds.get_or(ml_pack2(bst, fsym), 0)
            if ftk > 0 { return ftk }
        }
        return 0
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH && ml_loc_find_sym(mut ml, g_n_sym0[cal]) < 0 {
            let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, g_n_sym0[cal])
            if nid >= 0 && g_n_kind[nid] == NK_FN {
                return g_ml_fn_ret_tkinds.get_or(ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym), 0)
            }
        }
        let ctks = ml_infer_expr_tkinds(mut ml, cal)
        if ctks > 0 { return ml_fn_tk_ret_sub(mut ml, ml_sym_str(ml, ctks)) }
        return 0
    }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[e]
        let msym: i64 = g_n_sym0[e]
        if r >= 0 && g_n_kind[r] == NK_PATH && ml_loc_find_sym(mut ml, g_n_sym0[r]) < 0 {
            let rsym_t: i64 = g_n_sym0[r]
            if rsym_t == SYM_TASK && msym == SYM_TASK_ALL && ast_clen(e) == 2 {
                let c0 = g_n_i0[ast_child(e, 0)]
                let c1 = g_n_i0[ast_child(e, 1)]
                let b0 = if c0 >= 0 && g_n_kind[c0] == NK_CLOSURE { g_n_i0[c0] } else { c0 }
                let b1 = if c1 >= 0 && g_n_kind[c1] == NK_CLOSURE { g_n_i0[c1] } else { c1 }
                let k0 = if b0 >= 0 { ml_infer_expr_kind(mut ml, b0) } else { LK_SCALAR }
                let k1 = if b1 >= 0 { ml_infer_expr_kind(mut ml, b1) } else { LK_SCALAR }
                let c0_ch = if k0 == LK_FLOAT { "f" } else if lk_is_str(k0) { "s" } else if k0 == LK_BOOL { "b" } else { "i" }
                let c1_ch = if k1 == LK_FLOAT { "f" } else if lk_is_str(k1) { "s" } else if k1 == LK_BOOL { "b" } else { "i" }
                return ml_intern_local(mut ml, str.concat(c0_ch, str.concat(",", c1_ch)))
            }
            if rsym_t == SYM_TASK && msym == SYM_TIMEOUT && ast_clen(e) == 2 {
                let c1 = g_n_i0[ast_child(e, 1)]
                let b1 = if c1 >= 0 && g_n_kind[c1] == NK_CLOSURE { g_n_i0[c1] } else { c1 }
                let k1 = if b1 >= 0 { ml_infer_expr_kind(mut ml, b1) } else { LK_SCALAR }
                let c1_ch = if k1 == LK_FLOAT { "f" } else if lk_is_str(k1) { "s" } else if k1 == LK_BOOL { "b" } else { "i" }
                return ml_intern_local(mut ml, str.concat("b,", c1_ch))
            }
            let tmod = mod_resolve_alias_sym(ml.cur_mod, rsym_t)
            if tmod >= 0 {
                let nid = ml_resolve_member_sym(mut ml, tmod, msym)
                if nid >= 0 && g_n_kind[nid] == NK_FN {
                    return g_ml_fn_ret_tkinds.get_or(ml_mod_mangle_sym(mut ml, tmod, msym), 0)
                }
            }
        }
        let rtag = ml_infer_expr_type_tag(mut ml, r)
        let rst = if rtag > 0 { rtag } else if rtag < 0 { 0 - rtag } else { 0 }
        if rst > 0 {
            let ms = g_ml_impl_mth.get_or(ml_pack2(rst, msym), 0)
            if ms > 0 { return g_ml_fn_ret_tkinds.get_or(ms, 0) }
        }
        return 0
    }
    if k == NK_BLOCK { return ml_infer_expr_tkinds(mut ml, g_n_i0[e]) }
    if k == NK_IF && g_n_i1[e] >= 0 { return ml_infer_expr_tkinds(mut ml, g_n_i0[g_n_i1[e]]) }
    if k == NK_MATCH && ast_clen(e) > 0 { return ml_infer_expr_tkinds(mut ml, g_n_i2[ast_child(e, 0)]) }
    0
}

fn ml_array_lit_is_str(mut ml: MlCtx, e: i64) -> bool {
    if e < 0 || g_n_kind[e] != NK_ARRAY_LIT || ast_clen(e) == 0 { return false }
    lk_is_str(ml_infer_expr_kind(mut ml, ast_child(e, 0)))
}

fn ml_call_owns_result_sym(fn_sym: i64, kind: i64) -> bool {
    if kind == LK_UINODE { return g_ml_ui_owned.contains(fn_sym) }
    ml_drop_sym_id(kind) > 0
}

fn ml_fn_result_kind_and_owned(mut ml: MlCtx, ms: i64) -> i64 {
    let rk = g_ml_fn_ret_kind.get_or(ms, LK_SCALAR)
    if g_ml_fn_ret_borrowed.contains(ms) {
        return if rk == LK_OWNED_STR { LK_STR } else { rk }
    }
    if ml_call_owns_result_sym(ms, rk) {
        ml.infer_owned = 1
    } else if !g_ml_fn_ret_is_ref.contains(ms) {
        let rst = g_ml_fn_ret_stype.get_or(ms, 0)
        if (rst > 0 && ml_struct_drop_sym_id(mut ml, rst) > 0) || (rst < 0 && ml_enum_drop_sym_id(0 - rst) > 0) {
            ml.infer_owned = 1
        }
    }
    rk
}

fn ml_push_pat_kinds_temp_ex(mut ml: MlCtx, pat: i64, lk: i64, tk: i64, stype: i64, velem: i64) {
    if pat < 0 { return }
    let pk: i64 = g_n_kind[pat]
    if pk == NK_PAT_IDENT {
        let sym: i64 = g_n_sym0[pat]
        if sym > 0 && sym != SYM_UNDERSCORE {
            let kind = if lk == LK_OWNED_STR { LK_STR } else { lk }
            let mt = if stype > 0 { MT_PTR } else { ml_lk_to_mty(kind) }
            ml_loc_push_all_sym(mut ml, sym, -1, kind, mt, ml_lk_to_vsub(kind), stype, tk, velem, 0)
        }
        return
    }
    if pk == NK_PAT_OR && ast_clen(pat) > 0 {
        ml_push_pat_kinds_temp_ex(mut ml, ast_child(pat, 0), lk, tk, stype, velem)
        return
    }
    if pk == NK_PAT_TUPLE {
        let tk_s = if tk > 0 { ml_sym_str(ml, tk) } else { "" }
        var i: i64 = 0
        while i < ast_clen(pat) {
            let ek = if tk > 0 { ml_tkinds_elem_lk(tk_s, i, LK_SCALAR) } else { LK_SCALAR }
            let sub = if tk > 0 { ml_tkinds_elem_sub(mut ml, tk_s, i) } else { 0 }
            ml_push_pat_kinds_temp_ex(mut ml, ast_child(pat, i), ek, sub, 0, 0)
            i += 1
        }
        return
    }
    if pk == NK_PAT_VARIANT && ast_clen(pat) > 0 {
        let vsym: i64 = g_n_sym0[pat]
        let full_sym: i64 = g_n_sym1[pat]
        let scr_en = if stype < 0 { 0 - stype } else { 0 }
        var en_sym: i64 = 0
        if scr_en > 0 && g_ml_var_tag.contains(ml_pack2(scr_en, vsym)) {
            en_sym = scr_en
        } else {
            en_sym = ml_resolve_variant_en_sym(mut ml, vsym, full_sym)
        }
        if en_sym > 0 {
            let en = g_ml_enum_decl.get_or(en_sym, -1)
            if en >= 0 {
                let tag = g_ml_var_tag.get_or(ml_pack2(en_sym, vsym), 0)
                if tag >= 0 && tag < ast_clen(en) {
                    let variant = ast_child(en, tag)
                    let emod = g_n_mod[en]
                    var i: i64 = 0
                    let n = ast_clen(pat)
                    while i < n && i < ast_clen(variant) {
                        let ty = g_n_i0[ast_child(variant, i)]
                        let ek = ml_infer_type_node_kind(mut ml, ty)
                        let sub = ml_encode_tuple_type_kinds(mut ml, ty)
                        let est = ml_resolve_type_tag_in(mut ml, ty, emod)
                        let eve = ml_velem_from_type_in(mut ml, ty, emod)
                        ml_push_pat_kinds_temp_ex(mut ml, ast_child(pat, i), ek, sub, est, eve)
                        i += 1
                    }
                }
            }
        }
    }
}

fn ml_push_pat_kinds_temp(mut ml: MlCtx, pat: i64, lk: i64, tk: i64) {
    ml_push_pat_kinds_temp_ex(mut ml, pat, lk, tk, 0, 0)
}

pub fn ml_infer_expr_kind(mut ml: MlCtx, e: i64) -> i64 {
    ml.infer_owned = 0
    if e < 0 { return LK_SCALAR }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT || k == NK_LIT_CHAR || k == NK_LIT_BYTE { return LK_SCALAR }
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        let lidx = ml_loc_find_sym(mut ml, sym)
        if lidx >= 0 { return ml.loc_kind[lidx] }
        let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, sym)
        if nid >= 0 {
            let ms = ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
            let nk: i64 = g_n_kind[nid]
            if nk == NK_STATIC { return g_ml_static_kind.get_or(ms, LK_SCALAR) }
            if nk == NK_CONST {
                if g_ml_const_str_sym.contains(ms) || g_ml_const_str_idx.contains(ms) { return LK_STR }
                let ck = g_ml_const_kind.get_or(ms, 0)
                if ck == CE_BOOL { return LK_BOOL }
                if ck == CE_FLOAT { return LK_FLOAT }
                if ck == CE_STR { return LK_STR }
                if ck == CE_BYTES { ml.infer_owned = 1; return LK_BYTES }
                return ml_infer_type_node_kind(mut ml, g_n_i0[nid])
            }
            if nk == NK_FN { return LK_FN }
        }
        return LK_SCALAR
    }
    if k == NK_LIT_BOOL { return LK_BOOL }
    if k == NK_LIT_FLOAT { return LK_FLOAT }
    if k == NK_LIT_STR || k == NK_LIT_CSTR || k == NK_LIT_TAGSTR { return LK_STR }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        if op >= BOP_EQ && op <= BOP_OR { return LK_BOOL }
        if op == BOP_COALESCE {
            let l_en = ml_infer_expr_enum(mut ml, g_n_i1[e])
            if l_en > 0 {
                let ed = g_ml_enum_decl.get_or(l_en, -1)
                if ed >= 0 && ast_clen(ed) == 2 {
                    let v0 = ast_child(ed, 0)
                    let v1 = ast_child(ed, 1)
                    if g_n_kind[v0] == NK_VARIANT && g_n_i0[v0] == 0 && g_n_kind[v1] == NK_VARIANT && g_n_i0[v1] == 1 && ast_clen(v1) >= 1 {
                        ml.infer_owned = 0
                        return ml_infer_type_node_kind(mut ml, g_n_i0[ast_child(v1, 0)])
                    }
                }
            }
            let lk = ml_infer_expr_kind(mut ml, g_n_i1[e])
            ml.infer_owned = 0
            if lk == LK_OWNED_STR { return LK_STR }
            return lk
        }
        let lk = ml_infer_expr_kind(mut ml, g_n_i1[e])
        let rk = ml_infer_expr_kind(mut ml, g_n_i2[e])
        if lk_is_simd(lk) { ml.infer_owned = 0; return lk }
        if lk_is_simd(rk) { ml.infer_owned = 0; return rk }
        if op == BOP_ADD && lk_is_str(lk) && lk_is_str(rk) {
            ml.infer_owned = 1
            return LK_OWNED_STR
        }
        if (op == BOP_ADD || op == BOP_SUB || op == BOP_MUL || op == BOP_DIV) &&
            (lk == LK_FLOAT || rk == LK_FLOAT)
        {
            ml.infer_owned = 0
            return LK_FLOAT
        }
        ml.infer_owned = 0
        return LK_SCALAR
    }
    if k == NK_INDEX {
        let base_e: i64 = g_n_i0[e]
        let idx_e: i64 = g_n_i1[e]
        if idx_e >= 0 && g_n_kind[idx_e] == NK_RANGE {
            let bk = ml_infer_expr_kind(mut ml, base_e)
            if lk_is_str(bk) { ml.infer_owned = 1; return LK_OWNED_STR }
            if lk_is_bytes(bk) { ml.infer_owned = 0; return LK_BYTES }
            ml.infer_owned = 0
            return LK_SCALAR
        }
        let casym = ml_resolve_const_arr_sym(mut ml, base_e)
        if casym > 0 {
            ml.infer_owned = 0
            return ml_ftag_to_lk(g_ml_const_arr_ftag.get_or(casym, FT_I64))
        }
        let afkey = ml_resolve_inline_arr_field(mut ml, base_e)
        if afkey != 0 {
            ml.infer_owned = 0
            return g_ml_struct_f_arr_lk.get_or(afkey, LK_SCALAR)
        }
        let bk = ml_infer_expr_kind(mut ml, base_e)
        if bk == LK_STRVEC || bk == LK_DICT { ml.infer_owned = 1; return LK_OWNED_STR }
        if lk_is_flat_vec(bk) {
            ml.infer_owned = 0
            return ml_velem_elem_lk(ml_infer_expr_velem(mut ml, base_e))
        }
        let bst = ml_infer_expr_stype(mut ml, base_e)
        if bst > 0 {
            let ifn = g_ml_impl_mth.get_or(ml_pack2(bst, SYM_INDEX), 0)
            if ifn > 0 {
                ml.infer_owned = 0
                return g_ml_fn_ret_kind.get_or(ifn, LK_SCALAR)
            }
        }
        ml.infer_owned = 0
        return LK_SCALAR
    }
    if k == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[e]
        let fsym: i64 = g_n_sym0[e]
        let tidx = sym_parse_tuple_idx(fsym)
        if tidx >= 0 {
            let tks = ml_infer_expr_tkinds(mut ml, base)
            if tks > 0 { return ml_tkinds_elem_lk(ml_sym_str(ml, tks), tidx, LK_SCALAR) }
            return LK_SCALAR
        }
        if base >= 0 && g_n_kind[base] == NK_PATH && ml_loc_find_sym(mut ml, g_n_sym0[base]) < 0 {
            let tmod = mod_resolve_alias_sym(ml.cur_mod, g_n_sym0[base])
            if tmod >= 0 {
                let nid = ml_resolve_member_sym(mut ml, tmod, fsym)
                if nid >= 0 {
                    let ms = ml_mod_mangle_sym(mut ml, tmod, fsym)
                    let nk: i64 = g_n_kind[nid]
                    if nk == NK_STATIC { return g_ml_static_kind.get_or(ms, LK_SCALAR) }
                    if nk == NK_CONST {
                        if g_ml_const_str_sym.contains(ms) || g_ml_const_str_idx.contains(ms) { return LK_STR }
                        let ck = g_ml_const_kind.get_or(ms, 0)
                        if ck == CE_BOOL { return LK_BOOL }
                        if ck == CE_FLOAT { return LK_FLOAT }
                        if ck == CE_STR { return LK_STR }
                        if ck == CE_BYTES { ml.infer_owned = 1; return LK_BYTES }
                        return ml_infer_type_node_kind(mut ml, g_n_i0[nid])
                    }
                    if nk == NK_FN { return LK_FN }
                }
                return LK_SCALAR
            }
            if g_ml_enum_drop_fn.len() > 0 {
                let en_nid = ml_resolve_local_sym(mut ml, ml.cur_mod, g_n_sym0[base])
                if en_nid >= 0 && g_n_kind[en_nid] == NK_ENUM {
                    let es = ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
                    if g_ml_var_tag.contains(ml_pack2(es, fsym)) && ml_enum_drop_sym_id(es) > 0 {
                        ml.infer_owned = 1
                        return LK_SCALAR
                    }
                }
            }
        }
        let st = ml_infer_expr_stype(mut ml, base)
        if st > 0 {
            let fk = g_ml_struct_fkind.get_or(ml_pack2(st, fsym), -1)
            if fk >= 0 { return fk }
        }
        return LK_SCALAR
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let csym: i64 = g_n_sym0[cal]
            if ml_loc_find_sym(mut ml, csym) < 0 {
                let ext = g_ml_ext_fn_ret_lk.get_or(csym, -1)
                if ext >= 0 { return ext }
                let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, csym)
                if nid >= 0 && g_n_kind[nid] == NK_FN {
                    return ml_fn_result_kind_and_owned(mut ml, ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym))
                }
                if g_ml_enum_drop_fn.len() > 0 {
                    let en = ml_resolve_variant_en_sym(mut ml, csym, csym)
                    if en > 0 && ml_enum_drop_sym_id(en) > 0 { ml.infer_owned = 1 }
                }
            }
        }
        let ctks = ml_infer_expr_tkinds(mut ml, cal)
        if ctks > 0 { return ml_fn_tk_ret_lk(ml_sym_str(ml, ctks)) }
        return LK_SCALAR
    }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[e]
        let msym: i64 = g_n_sym0[e]
        if r >= 0 && g_n_kind[r] == NK_LIT_TAGSTR && g_n_sym1[r] == SYM_RE && str.eq(ml_sym_str(ml, msym), "is_match") {
            return LK_BOOL
        }
        if r >= 0 && g_n_kind[r] == NK_INDEX {
            if msym == SYM_NEW || msym == SYM_WITH_CAPACITY || msym == SYM_ZEROED {
                let ve = ml_velem_from_ctor_recv(mut ml, r)
                if ve != 0 { ml.infer_owned = 1; return LK_FLAT_VEC }
                let b: i64 = g_n_i0[r]
                if b >= 0 && g_n_kind[b] == NK_PATH && g_n_sym0[b] == SYM_VEC {
                    ml.infer_owned = 1
                    return LK_VEC
                }
            }
        }
        if r >= 0 && g_n_kind[r] == NK_PATH {
            let psym: i64 = g_n_sym0[r]
            if ml_loc_find_sym(mut ml, psym) < 0 {
                let pfl = ml_sym_flags(ml, psym)
                if (pfl & SYMF_STD_INTRINSIC) != 0 {
                    if psym == SYM_SYS || psym == SYM_ATOMIC { return LK_SCALAR }
                    let mth = ml_sym_str(ml, msym)
                    if psym == SYM_MEM {
                        if str.eq(mth, "load_f64") || str.eq(mth, "load_f32") || str.eq(mth, "foreign_f64") { return LK_FLOAT }
                        if str.eq(mth, "load_u8x16") { return LK_U8X16 }
                        if str.eq(mth, "load_u8x32") { return LK_U8X32 }
                        if str.eq(mth, "load_i32x4") { return LK_I32X4 }
                        if str.eq(mth, "load_i32x8") { return LK_I32X8 }
                        if str.eq(mth, "str_from_ptr") { return LK_STR }
                        if str.eq(mth, "eq_val") { return LK_BOOL }
                        if str.eq(mth, "dup_if_str") && ast_clen(e) >= 1 {
                            return ml_infer_expr_kind(mut ml, g_n_i0[ast_child(e, 0)])
                        }
                        return LK_SCALAR
                    }
                    if psym == SYM_CPU {
                        if str.eq(mth, "bits_to_f64") || str.eq(mth, "bits_to_f32") || str.eq(mth, "f16_to_f32") ||
                            str.eq(mth, "sqrt") || str.eq(mth, "fabs") || str.eq(mth, "floor") ||
                            str.eq(mth, "ceil") || str.eq(mth, "round") || str.eq(mth, "trunc") ||
                            str.eq(mth, "fma") || str.eq(mth, "fmin") || str.eq(mth, "fmax")
                        {
                            return LK_FLOAT
                        }
                        if str.eq(mth, "aesenc") || str.eq(mth, "aesenclast") || str.eq(mth, "aeskeygen") ||
                            str.eq(mth, "pclmul") || str.eq(mth, "sha256rnds2") || str.eq(mth, "sha256msg1") ||
                            str.eq(mth, "sha256msg2") || str.eq(mth, "x64_lo128") || str.eq(mth, "x64_hi128")
                        {
                            return LK_U8X16
                        }
                        if str.eq(mth, "arm64_sha256h") || str.eq(mth, "arm64_sha256h2") ||
                            str.eq(mth, "arm64_sha256su0") || str.eq(mth, "arm64_sha256su1") ||
                            str.eq(mth, "x64_pshufd") || str.eq(mth, "x64_palignr")
                        {
                            return LK_I32X4
                        }
                        if str.eq(mth, "x64_mulhuw") || str.eq(mth, "x64_mullw") ||
                            str.eq(mth, "x64_maddubsw") || str.eq(mth, "x64_maddwd")
                        {
                            return LK_U8X32
                        }
                        return LK_SCALAR
                    }
                    if psym == SYM_RT {
                        let rtk = rt_return_kind(mth)
                        if ml_drop_sym_id(rtk) > 0 { ml.infer_owned = 1 }
                        return rtk
                    }
                }
                let ssk = ml_simd_lk_from_sym(psym)
                if ssk != 0 {
                    let rtk = rt_static_ctor_kind(ml_sym_str(ml, psym), ml_sym_str(ml, msym))
                    if rtk != LK_SCALAR { ml.infer_owned = 0; return rtk }
                }
                if psym == SYM_TASK && (msym == SYM_TASK_ALL || msym == SYM_TIMEOUT) {
                    ml.infer_owned = 0
                    return LK_TUPLE
                }
                if psym == SYM_VEC || psym == SYM_BYTES || psym == SYM_ARENA || psym == SYM_SB || psym == SYM_STRVEC {
                    let rtk = rt_static_ctor_kind(ml_sym_str(ml, psym), ml_sym_str(ml, msym))
                    if rtk != LK_SCALAR {
                        if ml_drop_sym_id(rtk) > 0 { ml.infer_owned = 1 }
                        return rtk
                    }
                }
                let tmod = mod_resolve_alias_sym(ml.cur_mod, psym)
                if tmod >= 0 {
                    let nid = ml_resolve_member_sym(mut ml, tmod, msym)
                    if nid >= 0 && g_n_kind[nid] == NK_FN {
                        if (g_n_i0[nid] & FN_EXTERN) != 0 {
                            return ml_fn_result_kind_and_owned(mut ml, msym)
                        }
                        return ml_fn_result_kind_and_owned(mut ml, ml_mod_mangle_sym(mut ml, tmod, msym))
                    }
                }
                let snid = ml_resolve_local_sym(mut ml, ml.cur_mod, psym)
                if snid >= 0 && (g_n_kind[snid] == NK_STRUCT || g_n_kind[snid] == NK_ENUM) {
                    let st = ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
                    let ms = g_ml_impl_mth.get_or(ml_pack2(st, msym), 0)
                    if ms > 0 { return ml_fn_result_kind_and_owned(mut ml, ms) }
                    if g_n_kind[snid] == NK_ENUM && g_ml_var_tag.contains(ml_pack2(st, msym)) {
                        if ml_enum_drop_sym_id(st) > 0 { ml.infer_owned = 1 }
                        return LK_SCALAR
                    }
                    if g_n_kind[snid] == NK_STRUCT && ml_lk_from_sym(ml.res_sym) != LK_SCALAR {
                        let rtk = rt_static_ctor_kind(ml_sym_str(ml, ml.res_sym), ml_sym_str(ml, msym))
                        if rtk != LK_SCALAR {
                            if ml_drop_sym_id(rtk) > 0 { ml.infer_owned = 1 }
                            return rtk
                        }
                    }
                }
                if ml_lk_from_sym(psym) != LK_SCALAR {
                    let brtk = rt_static_ctor_kind(ml_sym_str(ml, psym), ml_sym_str(ml, msym))
                    if brtk != LK_SCALAR {
                        if ml_drop_sym_id(brtk) > 0 { ml.infer_owned = 1 }
                        return brtk
                    }
                }
            }
        }
        if r >= 0 && g_n_kind[r] == NK_FIELD_ACCESS {
            let b: i64 = g_n_i0[r]
            if b >= 0 && g_n_kind[b] == NK_PATH && ml_loc_find_sym(mut ml, g_n_sym0[b]) < 0 {
                let tmod = mod_resolve_alias_sym(ml.cur_mod, g_n_sym0[b])
                if tmod >= 0 {
                    let tsym: i64 = g_n_sym0[r]
                    let tnid = ml_resolve_member_sym(mut ml, tmod, tsym)
                    if tnid >= 0 && (g_n_kind[tnid] == NK_STRUCT || g_n_kind[tnid] == NK_ENUM) {
                        let st = ml_mod_mangle_sym(mut ml, tmod, tsym)
                        let ms = g_ml_impl_mth.get_or(ml_pack2(st, msym), 0)
                        if ms > 0 { return ml_fn_result_kind_and_owned(mut ml, ms) }
                        if g_n_kind[tnid] == NK_ENUM && g_ml_var_tag.contains(ml_pack2(st, msym)) {
                            if ml_enum_drop_sym_id(st) > 0 { ml.infer_owned = 1 }
                            return LK_SCALAR
                        }
                        if g_n_kind[tnid] == NK_STRUCT && ml_lk_from_sym(tsym) != LK_SCALAR {
                            let rtk = rt_static_ctor_kind(ml_sym_str(ml, tsym), ml_sym_str(ml, msym))
                            if rtk != LK_SCALAR {
                                if ml_drop_sym_id(rtk) > 0 { ml.infer_owned = 1 }
                                return rtk
                            }
                        }
                    }
                }
            }
        }
        let rtag = ml_infer_expr_type_tag(mut ml, r)
        let rbase = if rtag > 0 { rtag } else if rtag < 0 { 0 - rtag } else { 0 }
        if rbase > 0 {
            let ms = g_ml_impl_mth.get_or(ml_pack2(rbase, msym), 0)
            if ms > 0 { return ml_fn_result_kind_and_owned(mut ml, ms) }
            if rtag > 0 {
                let ftk = g_ml_struct_ftkinds.get_or(ml_pack2(rtag, msym), 0)
                if ftk > 0 { return ml_fn_tk_ret_lk(ml_sym_str(ml, ftk)) }
            }
        }
        let rk = ml_infer_expr_kind(mut ml, r)
        if rk >= LK_UI_APP && rk <= LK_UI_ROUTE_CTX {
            let usym = ml_ui_sym_id(mut ml, rk, msym)
            let decl = if usym > 0 { g_ml_ui_methods.get_or(usym, -1) } else { -1 }
            ml.infer_owned = 0
            if decl >= 0 { return ml_infer_type_node_kind(mut ml, g_n_i1[decl]) }
        }
        if rk == LK_UINODE && msym == SYM_PROP_F64 {
            ml.infer_owned = 0
            return LK_FLOAT
        }
        if rk == LK_HTTP_REQ || rk == LK_HTTP_CLIENT_RESP {
            if msym == SYM_JSON { ml.infer_owned = 1; return LK_JSON }
            if str.eq(ml_sym_str(ml, msym), "body_bytes") { ml.infer_owned = 1; return LK_BYTES }
            ml.infer_owned = 0
            if msym == SYM_QUERY_I64 || msym == SYM_STATUS { return LK_SCALAR }
            if msym == SYM_OK { return LK_BOOL }
            return LK_STR
        }
        if rk == LK_HTTP_RESP { ml.infer_owned = 0; return LK_HTTP_RESP }
        if rk == LK_CLI && (msym == SYM_HELP_TEXT || msym == SYM_POS || msym == SYM_SUBCOMMAND) {
            ml.infer_owned = 1
            return LK_OWNED_STR
        }
        if lk_is_simd(rk) {
            var a0k: i64 = LK_SCALAR
            if ast_clen(e) > 0 { a0k = ml_infer_expr_kind(mut ml, g_n_i0[ast_child(e, 0)]) }
            ml.infer_owned = 0
            return simd_method_ret_kind(rk, ml_sym_str(ml, msym), a0k)
        }
        if lk_is_flat_vec(rk) {
            if msym == SYM_IS_EMPTY { ml.infer_owned = 0; return LK_BOOL }
            if msym == SYM_POP { ml.infer_owned = 0; return ml_velem_elem_lk(ml_infer_expr_velem(mut ml, r)) }
            ml.infer_owned = 0
            return LK_SCALAR
        }
        if lk_is_bytes(rk) {
            if msym == SYM_SLICE_STR || msym == SYM_TO_STR { ml.infer_owned = 1; return LK_OWNED_STR }
            if msym == SYM_SLICE_COPY { ml.infer_owned = 1; return LK_BYTES }
            if msym == SYM_READ_F32_LE || msym == SYM_READ_F64_LE { ml.infer_owned = 0; return LK_FLOAT }
            if msym == SYM_SLICE_EQ || msym == SYM_SLICE_EQ_STR || msym == SYM_EQ || msym == SYM_IS_EMPTY {
                ml.infer_owned = 0
                return LK_BOOL
            }
        }
        if rk == LK_REGEX && (str.eq(ml_sym_str(ml, msym), "find_all_ends") || str.eq(ml_sym_str(ml, msym), "find_all_starts")) {
            ml.infer_owned = 1
            return LK_VEC
        }
        if (lk_is_str(rk) && (msym == SYM_SPLIT || msym == SYM_LINES)) ||
            (rk == LK_DICT && msym == SYM_KEYS) ||
            (rk == LK_REGEX && (msym == SYM_FIND_ALL || msym == SYM_SPLIT || str.eq(ml_sym_str(ml, msym), "groups")))
        {
            ml.infer_owned = 1
            return LK_STRVEC
        }
        if (lk_is_str(rk) && (msym == SYM_PARSE_F64 || msym == SYM_PARSE_F64_OR)) ||
            (rk == LK_JSON && (msym == SYM_GET_F64 || msym == SYM_AT_F64 || str.eq(ml_sym_str(ml, msym), "get_path_f64") || str.eq(ml_sym_str(ml, msym), "node_f64") || str.eq(ml_sym_str(ml, msym), "obj_get_f64"))) ||
            (rk == LK_CLI && msym == SYM_GET_F64)
        {
            ml.infer_owned = 0
            return LK_FLOAT
        }
        let mfl = ml_mth_fl(msym)
        if (mfl & MF_OWNED_STR_MTH) != 0 ||
            (lk_is_str(rk) && (mfl & MF_STR_OWNED_MTH) != 0) ||
            (rk == LK_REGEX && msym == SYM_REPLACE_ALL)
        {
            ml.infer_owned = 1
            return LK_OWNED_STR
        }
        if (rk == LK_STRVEC && (msym == SYM_GET || msym == SYM_POP)) ||
            (rk == LK_DICT && (msym == SYM_GET || msym == SYM_GET_OR)) ||
            (rk == LK_CLI && msym == SYM_GET) ||
            (rk == LK_REGEX && (msym == SYM_FIND || msym == SYM_GROUP))
        {
            ml.infer_owned = 1
            return LK_OWNED_STR
        }
        if rk == LK_UINODE && (msym == SYM_CHILD || msym == SYM_FIND_ID) {
            ml.infer_owned = 1
            return LK_UINODE
        }
        if (mfl & MF_BOOL_MTH) != 0 {
            ml.infer_owned = 0
            return LK_BOOL
        }
        ml.infer_owned = 0
        return LK_SCALAR
    }
    if k == NK_UNARY {
        let op: i64 = g_n_i0[e]
        let ik = ml_infer_expr_kind(mut ml, g_n_i1[e])
        if op == UOP_NOT { return LK_BOOL }
        if op == UOP_BITNOT && lk_is_simd(ik) { ml.infer_owned = 0; return ik }
        if op == UOP_NEG && ik == LK_FLOAT { ml.infer_owned = 0; return LK_FLOAT }
        if op == UOP_TAKE { return ik }
        return LK_SCALAR
    }
    if k == NK_CLOSURE { return LK_FN }
    if k == NK_TUPLE { return LK_TUPLE }
    if k == NK_IS { return LK_BOOL }
    if k == NK_CAST { return ml_infer_type_node_kind(mut ml, g_n_i1[e]) }
    if k == NK_INTERP_STR { ml.infer_owned = 1; return LK_OWNED_STR }
    if k == NK_VIEW {
        if g_n_i0[e] == VIEW_UI { ml.infer_owned = 1; return LK_UINODE }
        var op_k = Vec[i64].with_capacity(8)
        var op_e = Vec[i64].with_capacity(8)
        var op_s0 = StrVec.with_capacity(8)
        var op_s1 = StrVec.with_capacity(8)
        ml_lower_html_view_into(e, mut op_k, mut op_e, mut op_s0, mut op_s1)
        if op_k.len() == 0 || (op_k.len() == 1 && op_k[0] == HOP_STATIC) { return LK_STR }
        ml.infer_owned = 1
        return LK_OWNED_STR
    }
    if k == NK_LIT_BSTR { ml.infer_owned = 1; return LK_VEC }
    if k == NK_LIT_BYTES { ml.infer_owned = 1; return LK_BYTES }
    if k == NK_ARRAY_LIT {
        ml.infer_owned = 1
        if ml_array_lit_is_str(mut ml, e) { ml.infer_owned = 1; return LK_STRVEC }
        ml.infer_owned = 1
        return LK_VEC
    }
    if k == NK_STRUCT_LIT {
        let sn = ml_resolve_struct_lit_sym(mut ml, e)
        if ml_struct_drop_sym_id(mut ml, sn) > 0 { ml.infer_owned = 1 }
        return LK_SCALAR
    }
    if k == NK_IF {
        let tb: i64 = g_n_i1[e]
        let eb: i64 = g_n_i2[e]
        var tk: i64 = LK_SCALAR
        var t_own: i64 = 0
        var t_div = false
        var t_tag: i64 = 0
        if tb >= 0 {
            t_div = ml_expr_diverges(tb)
            if !t_div && g_n_i0[tb] >= 0 {
                tk = ml_infer_expr_kind(mut ml, g_n_i0[tb])
                t_own = ml.infer_owned
                t_tag = ml_infer_expr_type_tag(mut ml, g_n_i0[tb])
            }
        }
        var ek: i64 = LK_SCALAR
        var e_own: i64 = 0
        var e_div = false
        var e_tag: i64 = 0
        if eb >= 0 {
            e_div = ml_expr_diverges(eb)
            if !e_div {
                ek = ml_infer_expr_kind(mut ml, eb)
                e_own = ml.infer_owned
                e_tag = ml_infer_expr_type_tag(mut ml, eb)
            }
        }
        if tk == LK_OWNED_STR && ek == LK_OWNED_STR && t_own != 0 && e_own != 0 {
            ml.infer_owned = 1
            return LK_OWNED_STR
        }
        let res_k = if tk != LK_SCALAR { if tk == LK_OWNED_STR { LK_STR } else { tk } }
            else if ek == LK_OWNED_STR { LK_STR } else { ek }
        let res_tag = if t_tag != 0 { t_tag } else { e_tag }
        let is_droppable = (ml_drop_sym_id(res_k) > 0 && res_k != LK_OWNED_STR) ||
            (res_tag > 0 && ml_struct_drop_sym_id(mut ml, res_tag) > 0) ||
            (res_tag < 0 && ml_enum_drop_sym_id(0 - res_tag) > 0)
        if eb >= 0 && is_droppable && (t_own != 0 || t_div) && (e_own != 0 || e_div) && (t_own != 0 || e_own != 0) {
            ml.infer_owned = 1
        } else {
            ml.infer_owned = 0
        }
        return res_k
    }
    if k == NK_MATCH {
        let na = ast_clen(e)
        if na > 0 {
            let scr: i64 = g_n_i0[e]
            let slk = ml_infer_expr_kind(mut ml, scr)
            let scr_owned = ml.infer_owned
            let stk = ml_infer_expr_tkinds(mut ml, scr)
            let sst = ml_infer_expr_type_tag(mut ml, scr)
            let sve = ml_infer_expr_velem(mut ml, scr)
            let scr_en = if sst < 0 { 0 - sst } else { 0 }
            let scr_edrop = if scr_en > 0 { ml_enum_drop_sym_id(scr_en) } else { 0 }
            var scr_movable = scr_edrop > 0 && scr_owned != 0
            if !scr_movable && scr_edrop > 0 && scr >= 0 && g_n_kind[scr] == NK_PATH {
                let ssym = g_n_sym0[scr]
                var di: i64 = ml.drop_kind.len() - 1
                while di >= ml.drop_base {
                    if ml.drop_sym[di] == ssym && ml.drop_kind[di] == LK_ENUM_DROP {
                        scr_movable = true
                        break
                    }
                    di -= 1
                }
            }
            var res_lk: i64 = LK_SCALAR
            var all_owned = true
            var any_live_owned = false
            var any_owned_str = false
            var all_owned_str = true
            var ai: i64 = 0
            while ai < na {
                let arm = ast_child(e, ai)
                let mark = ml.loc_kind.len()
                ml_push_pat_kinds_temp_ex(mut ml, g_n_i0[arm], slk, stk, sst, sve)
                let body = g_n_i2[arm]
                let tk = ml_infer_expr_kind(mut ml, body)
                var aown = ml.infer_owned
                let atag = ml_infer_expr_type_tag(mut ml, body)
                let div = ml_expr_diverges(body)
                if !div && aown == 0 {
                    let tsym = ml_tail_path_sym(body)
                    if tsym > 0 {
                        let tli = ml_loc_find_sym(mut ml, tsym)
                        if tli >= mark && scr_movable {
                            let tlk = ml.loc_kind[tli]
                            let tst = ml.loc_stype[tli]
                            let droppable = (ml_drop_sym_id(tlk) > 0 && tlk != LK_OWNED_STR) ||
                                (tst > 0 && ml_struct_drop_sym_id(mut ml, tst) > 0) ||
                                (tst < 0 && ml_enum_drop_sym_id(0 - tst) > 0)
                            if droppable { aown = 1 }
                        } else if tli >= 0 && tli < mark {
                            var di: i64 = ml.drop_kind.len() - 1
                            while di >= ml.drop_base {
                                if ml.drop_sym[di] == tsym && ml.drop_kind[di] != 0 {
                                    aown = 1
                                    break
                                }
                                di -= 1
                            }
                        }
                    }
                }
                ml_loc_truncate(mut ml, mark)
                if !div {
                    let arm_droppable = (ml_drop_sym_id(tk) > 0 && tk != LK_OWNED_STR) ||
                        (atag > 0 && ml_struct_drop_sym_id(mut ml, atag) > 0) ||
                        (atag < 0 && ml_enum_drop_sym_id(0 - atag) > 0)
                    if tk == LK_OWNED_STR && aown != 0 {
                        any_owned_str = true
                    } else {
                        all_owned_str = false
                    }
                    if aown != 0 && arm_droppable {
                        any_live_owned = true
                    } else {
                        all_owned = false
                    }
                    if res_lk == LK_SCALAR && tk != LK_SCALAR {
                        res_lk = if tk == LK_OWNED_STR { LK_STR } else { tk }
                    }
                }
                ai += 1
            }
            if any_owned_str && all_owned_str {
                ml.infer_owned = 1
                return LK_OWNED_STR
            }
            ml.infer_owned = if all_owned && any_live_owned { 1 } else { 0 }
            return res_lk
        }
        return LK_SCALAR
    }
    if k == NK_BLOCK {
        let t: i64 = g_n_i0[e]
        if t >= 0 { return ml_infer_expr_kind(mut ml, t) }
    }
    if k == NK_CATCH {
        let success = ml_infer_expr_kind(mut ml, g_n_i0[e])
        if success == LK_OWNED_STR && ml.infer_owned != 0 {
            if ml_infer_expr_kind(mut ml, g_n_i1[e]) != LK_OWNED_STR || ml.infer_owned == 0 {
                ml.infer_owned = 0
                return LK_STR
            }
        }
        return success
    }
    if k == NK_TRY || k == NK_COMPTIME || k == NK_HANDLE || k == NK_WITH {
        return ml_infer_expr_kind(mut ml, g_n_i0[e])
    }
    LK_SCALAR
}

// A method name alone cannot prove ownership. A user-defined slice_str may
// return a borrowed string, whereas Bytes.slice_str always allocates a copy.
fn ml_bytes_param(mut ml: MlCtx, f: i64, receiver: i64) -> bool {
    if receiver < 0 || g_n_kind[receiver] != NK_PATH { return false }
    let rsym: i64 = g_n_sym0[receiver]
    var i = 0
    while i < ast_clen(f) {
        let p = ast_child(f, i)
        if g_n_kind[p] == NK_PARAM && g_n_sym0[p] == rsym {
            return lk_is_bytes(ml_infer_type_node_kind(mut ml, g_n_i1[p]))
        }
        i += 1
    }
    false
}

fn ml_is_grace_alloc_call(mut ml: MlCtx, e: i64) -> bool {
    if e < 0 || g_n_kind[e] != NK_CALL { return false }
    let cal: i64 = g_n_i0[e]
    if cal < 0 || g_n_kind[cal] != NK_PATH { return false }
    let nm = ml_sym_str(ml, g_n_sym0[cal])
    str.eq(nm, "grace_alloc") || str.eq(nm, "grace_calloc")
}

fn ml_local_is_grace_alloc(mut ml: MlCtx, node: i64, sym: i64) -> bool {
    if node < 0 { return false }
    let k: i64 = g_n_kind[node]
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        if g_n_sym0[node] == sym {
            return ml_is_grace_alloc_call(mut ml, g_n_i1[node])
        }
        return false
    }
    if k == NK_BLOCK {
        var i: i64 = 0
        while i < ast_clen(node) {
            if ml_local_is_grace_alloc(mut ml, ast_child(node, i), sym) { return true }
            i += 1
        }
    }
    false
}

fn ml_owned_result(mut ml: MlCtx, f: i64, kind: i64, e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if kind == LK_UINODE { return k == NK_VIEW && g_n_i0[e] == VIEW_UI }
    if k == NK_UNARY && g_n_i0[e] == UOP_TAKE { return ml_owned_result(mut ml, f, kind, g_n_i1[e]) }
    if k == NK_BLOCK { return ml_owned_result(mut ml, f, kind, g_n_i0[e]) }
    if k == NK_IF {
        let tb: i64 = g_n_i1[e]
        let eb: i64 = g_n_i2[e]
        if tb < 0 || eb < 0 { return false }
        return ml_owned_result(mut ml, f, kind, tb) && ml_owned_result(mut ml, f, kind, eb)
    }
    if k == NK_PATH && kind == LK_STR {
        let psym: i64 = g_n_sym0[e]
        var pi: i64 = 0
        while pi < ast_clen(f) {
            let ch = ast_child(f, pi)
            if g_n_kind[ch] == NK_PARAM && g_n_i0[ch] == PM_TAKE && g_n_sym0[ch] == psym {
                return true
            }
            pi += 1
        }
        return false
    }
    if k == NK_INTERP_STR { return true }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[e]
        let msym: i64 = g_n_sym0[e]
        if r >= 0 && g_n_kind[r] == NK_PATH {
            let rsym: i64 = g_n_sym0[r]
            if rsym == SYM_RT { return rt_return_kind(ml_sym_str(ml, msym)) == LK_OWNED_STR }
            if rsym == SYM_MEM && str.eq(ml_sym_str(ml, msym), "str_from_ptr") && ast_clen(e) >= 1 {
                let a0: i64 = g_n_i0[ast_child(e, 0)]
                if ml_is_grace_alloc_call(mut ml, a0) { return true }
                if a0 >= 0 && g_n_kind[a0] == NK_PATH {
                    return ml_local_is_grace_alloc(mut ml, g_n_i2[f], g_n_sym0[a0])
                }
                return false
            }
            let tmod = mod_resolve_alias_sym(ml.cur_mod, rsym)
            if tmod >= 0 {
                let nid = ml_resolve_member_sym(mut ml, tmod, msym)
                if nid >= 0 && g_n_kind[nid] == NK_FN {
                    return g_ml_fn_ret_kind.get_or(ml_mod_mangle_sym(mut ml, tmod, msym), LK_SCALAR) == LK_OWNED_STR
                }
            }
        }
        if msym == SYM_SLICE_STR { return ml_bytes_param(mut ml, f, r) }
        if msym == SYM_FINISH || msym == SYM_GET_STR || msym == SYM_AT_STR ||
            msym == SYM_TO_STR || msym == SYM_TRIM || msym == SYM_JOIN
        {
            return true
        }
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, g_n_sym0[cal])
            if nid >= 0 && g_n_kind[nid] == NK_FN {
                return g_ml_fn_ret_kind.get_or(ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym), LK_SCALAR) == LK_OWNED_STR
            }
        }
    }
    false
}

fn ml_all_returns_owned(mut ml: MlCtx, f: i64, kind: i64, id: i64) -> bool {
    if id < 0 { return true }
    let k: i64 = g_n_kind[id]
    if k == NK_RETURN { return ml_owned_result(mut ml, f, kind, g_n_i0[id]) }
    if k == NK_CLOSURE { return true }
    if k == NK_BLOCK {
        var i: i64 = 0
        while i < ast_clen(id) {
            if !ml_all_returns_owned(mut ml, f, kind, ast_child(id, i)) { return false }
            i += 1
        }
        return ml_all_returns_owned(mut ml, f, kind, g_n_i0[id])
    }
    if k == NK_STMT_EXPR { return ml_all_returns_owned(mut ml, f, kind, g_n_i0[id]) }
    if k == NK_STMT_LET || k == NK_STMT_VAR { return ml_all_returns_owned(mut ml, f, kind, g_n_i1[id]) }
    if k == NK_CATCH {
        return ml_all_returns_owned(mut ml, f, kind, g_n_i0[id]) && ml_all_returns_owned(mut ml, f, kind, g_n_i1[id])
    }
    if k == NK_IF {
        return ml_all_returns_owned(mut ml, f, kind, g_n_i1[id]) && ml_all_returns_owned(mut ml, f, kind, g_n_i2[id])
    }
    if k == NK_WHILE || k == NK_FOR { return ml_all_returns_owned(mut ml, f, kind, g_n_i1[id]) }
    if k == NK_LOOP || k == NK_WITH { return ml_all_returns_owned(mut ml, f, kind, g_n_i0[id]) }
    if k == NK_MATCH {
        var i: i64 = 0
        while i < ast_clen(id) {
            if !ml_all_returns_owned(mut ml, f, kind, g_n_i2[ast_child(id, i)]) { return false }
            i += 1
        }
    }
    true
}

fn ml_fn_returns_owned(mut ml: MlCtx, f: i64, kind: i64) -> bool {
    let body: i64 = g_n_i2[f]
    if body < 0 { return false }
    let saved = ml.cur_mod
    ml.cur_mod = g_n_mod[f]
    var res = false
    if (g_n_i0[f] & FN_EXPR_BODY) != 0 {
        res = ml_owned_result(mut ml, f, kind, body)
    } else if g_n_kind[body] == NK_BLOCK {
        let tail: i64 = g_n_i0[body]
        if tail >= 0 {
            res = ml_owned_result(mut ml, f, kind, tail) && ml_all_returns_owned(mut ml, f, kind, body)
        } else if ast_clen(body) > 0 {
            let last = ast_child(body, ast_clen(body) - 1)
            if g_n_kind[last] == NK_STMT_EXPR && g_n_i0[last] >= 0 && g_n_kind[g_n_i0[last]] == NK_RETURN {
                res = ml_all_returns_owned(mut ml, f, kind, body)
            }
        }
    }
    ml.cur_mod = saved
    res
}

pub fn ml_fn_returns_owned_str(mut ml: MlCtx, f: i64) -> bool {
    ml_fn_returns_owned(mut ml, f, LK_STR)
}

fn ml_ret_var_mark(mut ml: MlCtx, sym: i64) {
    if sym > 0 {
        if sym >= ml.ret_gen.len() {  }
        ml.ret_gen[sym] = ml.cur_ret_gen
    }
}

fn ml_ret_var_has(mut ml: MlCtx, sym: i64) -> bool {
    sym > 0 && sym < ml.ret_gen.len() && ml.ret_gen[sym] == ml.cur_ret_gen
}

fn ml_no_unbox_mark(mut ml: MlCtx, sym: i64) {
    if sym > 0 {
        if sym >= ml.no_unbox_gen.len() {  }
        ml.no_unbox_gen[sym] = ml.cur_ret_gen
    }
}

fn ml_no_unbox_has(mut ml: MlCtx, sym: i64) -> bool {
    sym > 0 && sym < ml.no_unbox_gen.len() && ml.no_unbox_gen[sym] == ml.cur_ret_gen
}

fn ml_scan_pat_bound_syms(pat: i64, mut bound: HashMap) {
    if pat < 0 { return }
    let pk: i64 = g_n_kind[pat]
    if pk == NK_PAT_IDENT {
        let sym: i64 = g_n_sym0[pat]
        if sym > 0 && sym != SYM_UNDERSCORE { bound.insert(sym, 1) }
        return
    }
    if pk == NK_PAT_TUPLE || pk == NK_PAT_VARIANT || pk == NK_PAT_OR {
        var i: i64 = 0
        while i < ast_clen(pat) {
            ml_scan_pat_bound_syms(ast_child(pat, i), mut bound)
            i += 1
        }
    }
}

fn ml_mark_closure_free_escaped(mut ml: MlCtx, id: i64, only_no_unbox: bool, mut cbound: HashMap) {
    if id < 0 { return }
    let k: i64 = g_n_kind[id]
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[id]
        if sym > 0 && !cbound.contains(sym) {
            if only_no_unbox { ml_no_unbox_mark(mut ml, sym) }
            else { ml_ret_var_mark(mut ml, sym) }
        }
        return
    }
    if k == NK_BLOCK {
        var i: i64 = 0
        while i < ast_clen(id) { ml_mark_closure_free_escaped(mut ml, ast_child(id, i), only_no_unbox, mut cbound); i += 1 }
        ml_mark_closure_free_escaped(mut ml, g_n_i0[id], only_no_unbox, mut cbound)
        return
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        ml_mark_closure_free_escaped(mut ml, g_n_i1[id], only_no_unbox, mut cbound)
        if ast_clen(id) > 0 { ml_mark_closure_free_escaped(mut ml, ast_child(id, 0), only_no_unbox, mut cbound) }
        let pat: i64 = g_n_i3[id]
        if pat >= 0 { ml_scan_pat_bound_syms(pat, mut cbound) }
        else {
            let bsym: i64 = g_n_sym0[id]
            if bsym > 0 { cbound.insert(bsym, 1) }
        }
        return
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_STMT_ASSERT ||
        k == NK_RETURN || k == NK_THROW || k == NK_BECOME || k == NK_BREAK ||
        k == NK_TRY || k == NK_COMPTIME || k == NK_HANDLE || k == NK_LOOP ||
        k == NK_WITH || k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS
    {
        ml_mark_closure_free_escaped(mut ml, g_n_i0[id], only_no_unbox, mut cbound)
        return
    }
    if k == NK_STMT_CHECK || k == NK_WHILE || k == NK_INDEX || k == NK_RANGE || k == NK_CATCH {
        ml_mark_closure_free_escaped(mut ml, g_n_i0[id], only_no_unbox, mut cbound)
        ml_mark_closure_free_escaped(mut ml, g_n_i1[id], only_no_unbox, mut cbound)
        return
    }
    if k == NK_FOR {
        ml_mark_closure_free_escaped(mut ml, g_n_i0[id], only_no_unbox, mut cbound)
        let vsym: i64 = g_n_sym0[id]
        if vsym > 0 { cbound.insert(vsym, 1) }
        ml_mark_closure_free_escaped(mut ml, g_n_i1[id], only_no_unbox, mut cbound)
        return
    }
    if k == NK_CLOSURE {
        var pi: i64 = 0
        while pi < ast_clen(id) { cbound.insert(g_n_sym0[ast_child(id, pi)], 1); pi += 1 }
        ml_mark_closure_free_escaped(mut ml, g_n_i0[id], only_no_unbox, mut cbound)
        return
    }
    if k == NK_UNARY { ml_mark_closure_free_escaped(mut ml, g_n_i1[id], only_no_unbox, mut cbound); return }
    if k == NK_BINARY || k == NK_ASSIGN {
        ml_mark_closure_free_escaped(mut ml, g_n_i1[id], only_no_unbox, mut cbound)
        ml_mark_closure_free_escaped(mut ml, g_n_i2[id], only_no_unbox, mut cbound)
        return
    }
    if k == NK_IF {
        ml_mark_closure_free_escaped(mut ml, g_n_i0[id], only_no_unbox, mut cbound)
        ml_mark_closure_free_escaped(mut ml, g_n_i1[id], only_no_unbox, mut cbound)
        ml_mark_closure_free_escaped(mut ml, g_n_i2[id], only_no_unbox, mut cbound)
        return
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        ml_mark_closure_free_escaped(mut ml, g_n_i0[id], only_no_unbox, mut cbound)
        var i: i64 = 0
        while i < ast_clen(id) { ml_mark_closure_free_escaped(mut ml, g_n_i0[ast_child(id, i)], only_no_unbox, mut cbound); i += 1 }
        return
    }
    if k == NK_MATCH {
        ml_mark_closure_free_escaped(mut ml, g_n_i0[id], only_no_unbox, mut cbound)
        var i: i64 = 0
        while i < ast_clen(id) {
            let arm = ast_child(id, i)
            ml_scan_pat_bound_syms(g_n_i0[arm], mut cbound)
            ml_mark_closure_free_escaped(mut ml, g_n_i1[arm], only_no_unbox, mut cbound)
            ml_mark_closure_free_escaped(mut ml, g_n_i2[arm], only_no_unbox, mut cbound)
            i += 1
        }
        return
    }
    if k == NK_VATTR || k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP ||
        k == NK_VNODE_CODE || k == NK_VNODE_STMT {
        ml_mark_closure_free_escaped(mut ml, g_n_i0[id], only_no_unbox, mut cbound)
        return
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR || k == NK_VIEW ||
        k == NK_VNODE_ELEM || k == NK_VNODE_IF || k == NK_VNODE_FOR {
        if k == NK_VNODE_IF || k == NK_VNODE_FOR { ml_mark_closure_free_escaped(mut ml, g_n_i0[id], only_no_unbox, mut cbound) }
        var i: i64 = 0
        while i < ast_clen(id) {
            let ch = ast_child(id, i)
            if g_n_kind[ch] == NK_ARG { ml_mark_closure_free_escaped(mut ml, g_n_i0[ch], only_no_unbox, mut cbound) }
            else { ml_mark_closure_free_escaped(mut ml, ch, only_no_unbox, mut cbound) }
            i += 1
        }
    }
}

fn ml_scan_returned_vars(mut ml: MlCtx, id: i64) {
    if id < 0 { return }
    let k: i64 = g_n_kind[id]
    if k == NK_LIT_INT || k == NK_PATH ||
        k == NK_LIT_STR || k == NK_LIT_BOOL || k == NK_LIT_FLOAT ||
        k == NK_LIT_CHAR || k == NK_LIT_BYTE || k == NK_LIT_CSTR || k == NK_LIT_BSTR || k == NK_LIT_BYTES ||
        k == NK_LIT_TAGSTR || k == NK_CONTINUE || k == NK_RANGE
    {
        return
    }
    if k == NK_BINARY {
        ml_scan_returned_vars(mut ml, g_n_i1[id])
        ml_scan_returned_vars(mut ml, g_n_i2[id])
        return
    }
    if k == NK_FIELD_ACCESS {
        ml_scan_returned_vars(mut ml, g_n_i0[id])
        return
    }
    if k == NK_INDEX {
        ml_scan_returned_vars(mut ml, g_n_i0[id])
        ml_scan_returned_vars(mut ml, g_n_i1[id])
        return
    }
    if k == NK_CAST {
        let ce: i64 = g_n_i0[id]
        if ce >= 0 && g_n_kind[ce] == NK_PATH { ml_no_unbox_mark(mut ml, g_n_sym0[ce]) }
        ml_scan_returned_vars(mut ml, ce)
        return
    }
    if k == NK_BLOCK {
        var i: i64 = 0
        let cl = ast_clen(id)
        while i < cl { ml_scan_returned_vars(mut ml, ast_child(id, i)); i += 1 }
        let t: i64 = g_n_i0[id]
        if t >= 0 {
            if g_n_kind[t] == NK_PATH { ml_ret_var_mark(mut ml, g_n_sym0[t]) }
            ml_scan_returned_vars(mut ml, t)
        }
        return
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER ||
        k == NK_TRY || k == NK_COMPTIME || k == NK_HANDLE
    {
        ml_scan_returned_vars(mut ml, g_n_i0[id])
        return
    }
    if k == NK_STMT_ASSERT || k == NK_CATCH {
        ml_scan_returned_vars(mut ml, g_n_i0[id])
        ml_scan_returned_vars(mut ml, g_n_i1[id])
        return
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        let init_e: i64 = g_n_i1[id]
        if init_e >= 0 {
            let lsym: i64 = g_n_sym0[id]
            if lsym > 0 && lsym != SYM_UNDERSCORE && g_n_kind[init_e] == NK_PATH { ml_ret_var_mark(mut ml, g_n_sym0[init_e]) }
            ml_scan_returned_vars(mut ml, init_e)
        }
        if ast_clen(id) > 0 { ml_scan_returned_vars(mut ml, ast_child(id, 0)) }
        return
    }
    if k == NK_METHOD_CALL || k == NK_CALL {
        let recv_n: i64 = g_n_i0[id]
        if k == NK_METHOD_CALL && recv_n >= 0 && g_n_kind[recv_n] == NK_PATH && g_ml_take_self_mths.contains(g_n_sym0[id]) {
            ml_no_unbox_mark(mut ml, g_n_sym0[recv_n])
        }
        ml_scan_returned_vars(mut ml, recv_n)
        var mark_args_no_unbox = false
        if k == NK_METHOD_CALL {
            let msym_s: i64 = g_n_sym0[id]
            let fc = ml_sym_first(ml, msym_s)
            if msym_s == SYM_PUSH || (fc >= 65 && fc <= 90) {
                mark_args_no_unbox = true
            } else {
                let mn = ml_sym_str(ml, msym_s)
                if str.eq(mn, "insert") || str.eq(mn, "set") || str.eq(mn, "put") ||
                    str.eq(mn, "push_back") || str.eq(mn, "push_front") || str.eq(mn, "store_i64") ||
                    str.eq(mn, "ptr_of") || str.eq(mn, "new") || str.eq(mn, "send") ||
                    str.eq(mn, "try_send") || str.eq(mn, "send_timeout_ns") ||
                    str.eq(mn, "replace") || str.eq(mn, "recv_or")
                {
                    mark_args_no_unbox = true
                }
            }
        } else if recv_n >= 0 && g_n_kind[recv_n] == NK_PATH {
            let fc = ml_sym_first(ml, g_n_sym0[recv_n])
            if fc >= 65 && fc <= 90 { mark_args_no_unbox = true }
        }
        var i: i64 = 0
        let cl = ast_clen(id)
        while i < cl {
            let arg = ast_child(id, i)
            let aval: i64 = g_n_i0[arg]
            if aval >= 0 && g_n_kind[aval] == NK_PATH {
                if g_n_i1[arg] == PM_TAKE || mark_args_no_unbox {
                    ml_no_unbox_mark(mut ml, g_n_sym0[aval])
                }
            }
            ml_scan_returned_vars(mut ml, aval)
            i += 1
        }
        return
    }
    if k == NK_IF {
        ml_scan_returned_vars(mut ml, g_n_i0[id])
        ml_scan_returned_vars(mut ml, g_n_i1[id])
        ml_scan_returned_vars(mut ml, g_n_i2[id])
        return
    }
    if k == NK_ASSIGN {
        let val: i64 = g_n_i2[id]
        if val >= 0 {
            if g_n_kind[val] == NK_PATH { ml_ret_var_mark(mut ml, g_n_sym0[val]) }
            ml_scan_returned_vars(mut ml, val)
        }
        return
    }
    if k == NK_RETURN || k == NK_THROW || k == NK_BREAK {
        let rv: i64 = g_n_i0[id]
        if rv >= 0 {
            if g_n_kind[rv] == NK_PATH { ml_ret_var_mark(mut ml, g_n_sym0[rv]) }
            ml_scan_returned_vars(mut ml, rv)
        }
        return
    }
    if k == NK_WHILE || k == NK_FOR {
        ml_scan_returned_vars(mut ml, g_n_i0[id])
        ml_scan_returned_vars(mut ml, g_n_i1[id])
        return
    }
    // Event handlers installed in a UI tree may outlive the render function.
    // Reach closures nested under elements and conditional/loop children.
    if k == NK_VIEW || k == NK_VNODE_ELEM || k == NK_VNODE_IF || k == NK_VNODE_FOR {
        if k == NK_VNODE_IF || k == NK_VNODE_FOR { ml_scan_returned_vars(mut ml, g_n_i0[id]) }
        var i = 0
        while i < ast_clen(id) { ml_scan_returned_vars(mut ml, ast_child(id, i)); i += 1 }
        return
    }
    if k == NK_VATTR || k == NK_VNODE_STMT || k == NK_VNODE_COMP || k == NK_VNODE_TEXT || k == NK_VNODE_RAW {
        ml_scan_returned_vars(mut ml, g_n_i0[id])
        return
    }
    if k == NK_CLOSURE {
        var cbound = HashMap.with_capacity(8)
        var pi: i64 = 0
        while pi < ast_clen(id) { cbound.insert(g_n_sym0[ast_child(id, pi)], 1); pi += 1 }
        ml_mark_closure_free_escaped(mut ml, g_n_i0[id], g_n_i2[id] != 0, mut cbound)
        ml_scan_returned_vars(mut ml, g_n_i0[id])
        return
    }
    if k == NK_STMT_CHECK { ml_scan_returned_vars(mut ml, g_n_i0[id]); ml_scan_returned_vars(mut ml, g_n_i1[id]); return }
    if k == NK_UNARY {
        let inn: i64 = g_n_i1[id]
        if g_n_i0[id] == UOP_TAKE && inn >= 0 && g_n_kind[inn] == NK_PATH { ml_no_unbox_mark(mut ml, g_n_sym0[inn]) }
        ml_scan_returned_vars(mut ml, inn)
        return
    }
    if k == NK_LOOP || k == NK_WITH { ml_scan_returned_vars(mut ml, g_n_i0[id]); return }
    if k == NK_MATCH {
        var i: i64 = 0
        while i < ast_clen(id) { ml_scan_returned_vars(mut ml, g_n_i2[ast_child(id, i)]); i += 1 }
        return
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE {
        var i: i64 = 0
        while i < ast_clen(id) {
            var ch = ast_child(id, i)
            if g_n_kind[ch] == NK_ARG { ch = g_n_i0[ch] }
            if ch >= 0 && g_n_kind[ch] == NK_PATH { ml_ret_var_mark(mut ml, g_n_sym0[ch]) }
            ml_scan_returned_vars(mut ml, ch)
            i += 1
        }
    }
}

// ===========================================================================
// 8. Field Load/Store, Arithmetic (Checked & DBM Div0), and Float Ops
// ===========================================================================

fn ml_emit_field_load(mut ml: MlCtx, mut m: MirMod, bp: i64, off: i64, ftag: i64, field_lk: i64) -> i64 {
    let ptr = ml_ensure_ty(mut ml, mut m, bp, MT_PTR)
    if ftag == FT_F32 {
        let f = mir_new_vreg(mut m, MT_F32)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_F32, MW_F32, f, ptr, -1, -1, off)
        let d = mir_new_vreg(mut m, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F32_TO_F64, MT_F64, 0, d, f, -1, -1, 0)
        return d
    }
    if ftag == FT_F64 {
        let d = mir_new_vreg(mut m, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_F64, MW_F64, d, ptr, -1, -1, off)
        return d
    }
    let mw = ml_ftag_to_mw(ftag)
    var rty = MT_I64
    if ftag == FT_BOOL { rty = MT_BOOL }
    else if ftag == FT_I64 && ml_lk_to_mty(field_lk) == MT_PTR { rty = MT_PTR }
    let r = mir_new_vreg(mut m, rty)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, rty, mw, r, ptr, -1, -1, off)
    r
}

fn ml_emit_field_store(mut ml: MlCtx, mut m: MirMod, bp: i64, off: i64, ftag: i64, val: i64) {
    if ml.terminated != 0 { return }
    let ptr = ml_ensure_ty(mut ml, mut m, bp, MT_PTR)
    if ftag == FT_F32 {
        let f = ml_ensure_ty(mut ml, mut m, val, MT_F32)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_F32, -1, ptr, f, -1, off)
        return
    }
    if ftag == FT_F64 {
        let d = ml_ensure_ty(mut ml, mut m, val, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_F64, -1, ptr, d, -1, off)
        return
    }
    let mw = ml_ftag_to_mw(ftag)
    let iv = ml_ensure_ty(mut ml, mut m, val, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, mw, -1, ptr, iv, -1, off)
}

fn ml_ftag_is_unsigned(ft: i64) -> bool {
    ft == FT_U8 || ft == FT_U16 || ft == FT_U32 || ft == FT_U64
}

fn ml_ftag_is_narrow(ft: i64) -> bool {
    ft >= FT_U8 && ft <= FT_I32
}

fn ml_ftag_is_int(ft: i64) -> bool {
    ft >= FT_I64 && ft <= FT_U64
}

fn ml_const_narrow_val(v: i64, ft: i64) -> i64 {
    if ft == FT_U8 { return v & 0xFF }
    if ft == FT_U16 { return v & 0xFFFF }
    if ft == FT_U32 { return v & 0xFFFFFFFF }
    if ft == FT_I8 { return (v << 56) >> 56 }
    if ft == FT_I16 { return (v << 48) >> 48 }
    if ft == FT_I32 { return (v << 32) >> 32 }
    v
}

fn ml_infer_expr_ftag(mut ml: MlCtx, e: i64) -> i64 {
    if e < 0 { return FT_I64 }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT {
        let sf: i64 = g_n_sym1[e]
        if sf > 0 {
            let ft = ml_ftag_from_sym(sf)
            if ml_ftag_is_int(ft) { return ft }
        }
        return FT_I64
    }
    if k == NK_INDEX {
        let casym = ml_resolve_const_arr_sym(mut ml, g_n_i0[e])
        if casym > 0 { return g_ml_const_arr_ftag.get_or(casym, FT_I64) }
        let afkey = ml_resolve_inline_arr_field(mut ml, g_n_i0[e])
        if afkey != 0 {
            let aft = g_ml_struct_f_arr_ftag.get_or(afkey, FT_I64)
            if aft >= 0 && ml_ftag_is_int(aft) { return aft }
            return FT_I64
        }
    }
    if k == NK_PATH {
        let has_glob = g_ml_static_ftag.len() != 0 || g_ml_const_ftag.len() != 0
        if ml.fn_has_non_i64_loc == 0 && !has_glob { return FT_I64 }
        let sym: i64 = g_n_sym0[e]
        let li = ml_loc_find_sym(mut ml, sym)
        if li >= 0 {
            let lft: i64 = ml.loc_ftag[li]
            if ml_ftag_is_int(lft) { return lft }
            return FT_I64
        }
        if !has_glob { return FT_I64 }
        let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, sym)
        if nid >= 0 {
            let ms = ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
            let nk: i64 = g_n_kind[nid]
            if nk == NK_STATIC { return g_ml_static_ftag.get_or(ms, FT_I64) }
            if nk == NK_CONST { return g_ml_const_ftag.get_or(ms, FT_I64) }
        }
        return FT_I64
    }
    if k == NK_FIELD_ACCESS {
        let has_glob = g_ml_static_ftag.len() != 0 || g_ml_const_ftag.len() != 0
        if ml.any_non_i64_field == 0 && !has_glob { return FT_I64 }
        let base: i64 = g_n_i0[e]
        let fsym: i64 = g_n_sym0[e]
        if has_glob && base >= 0 && g_n_kind[base] == NK_PATH && ml_loc_find_sym(mut ml, g_n_sym0[base]) < 0 {
            let tmod = mod_resolve_alias_sym(ml.cur_mod, g_n_sym0[base])
            if tmod >= 0 {
                let nid = ml_resolve_member_sym(mut ml, tmod, fsym)
                if nid >= 0 {
                    let ms = ml_mod_mangle_sym(mut ml, tmod, fsym)
                    let nk: i64 = g_n_kind[nid]
                    if nk == NK_STATIC { return g_ml_static_ftag.get_or(ms, FT_I64) }
                    if nk == NK_CONST { return g_ml_const_ftag.get_or(ms, FT_I64) }
                }
                return FT_I64
            }
        }
        if ml.any_non_i64_field != 0 {
            let tidx = sym_parse_tuple_idx(fsym)
            if tidx >= 0 {
                let btks = ml_infer_expr_tkinds(mut ml, base)
                if btks > 0 { return ml_tkinds_elem_ft(ml_sym_str(ml, btks), tidx) }
                return FT_I64
            }
            let st = ml_infer_expr_stype(mut ml, base)
            if st > 0 {
                let ft = g_ml_struct_ftag.get_or(ml_pack2(st, fsym), FT_I64)
                if ml_ftag_is_int(ft) { return ft }
            }
        }
        return FT_I64
    }
    if k == NK_INDEX {
        let base: i64 = g_n_i0[e]
        if ml.any_int_flat_vec == 0 && (base < 0 || g_n_kind[base] != NK_METHOD_CALL) { return FT_I64 }
        if lk_is_flat_vec(ml_infer_expr_kind(mut ml, base)) {
            let ve = ml_infer_expr_velem(mut ml, base)
            if ve >= FT_U8 && ve <= FT_U64 { return ve }
        }
        return FT_I64
    }
    if k == NK_CAST {
        let ft = ml_ftag_from_type_node(mut ml, g_n_i1[e])
        if ml_ftag_is_int(ft) { return ft }
        return FT_I64
    }
    if k == NK_CALL {
        if g_ml_fn_ret_ftag.len() == 0 { return FT_I64 }
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH && ml_loc_find_sym(mut ml, g_n_sym0[cal]) < 0 {
            let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, g_n_sym0[cal])
            if nid >= 0 && g_n_kind[nid] == NK_FN {
                return g_ml_fn_ret_ftag.get_or(ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym), FT_I64)
            }
        }
        return FT_I64
    }
    if k == NK_METHOD_CALL {
        let msym: i64 = g_n_sym0[e]
        let r: i64 = g_n_i0[e]
        if (msym == MS_PARSE_U64 || msym == MS_PARSE_U64_OR) && lk_is_str(ml_infer_expr_kind(mut ml, r)) {
            return FT_U64
        }
        let has_fn = g_ml_fn_ret_ftag.len() != 0
        let maybe_pop = msym == SYM_POP && ml.any_int_flat_vec != 0
        if !has_fn && !maybe_pop { return FT_I64 }
        if has_fn {
            if r >= 0 && g_n_kind[r] == NK_PATH && ml_loc_find_sym(mut ml, g_n_sym0[r]) < 0 {
                let tmod = mod_resolve_alias_sym(ml.cur_mod, g_n_sym0[r])
                if tmod >= 0 {
                    let nid = ml_resolve_member_sym(mut ml, tmod, msym)
                    if nid >= 0 && g_n_kind[nid] == NK_FN {
                        return g_ml_fn_ret_ftag.get_or(ml_mod_mangle_sym(mut ml, tmod, msym), FT_I64)
                    }
                }
            }
            let rtag = ml_infer_expr_type_tag(mut ml, r)
            let rst = if rtag > 0 { rtag } else if rtag < 0 { 0 - rtag } else { 0 }
            if rst > 0 {
                let ms = g_ml_impl_mth.get_or(ml_pack2(rst, msym), 0)
                if ms > 0 { return g_ml_fn_ret_ftag.get_or(ms, FT_I64) }
            }
        }
        if maybe_pop && lk_is_flat_vec(ml_infer_expr_kind(mut ml, r)) {
            let ve = ml_infer_expr_velem(mut ml, r)
            if ve >= FT_U8 && ve <= FT_U64 { return ve }
        }
        return FT_I64
    }
    if k == NK_UNARY {
        let op: i64 = g_n_i0[e]
        if op == UOP_NEG || op == UOP_BITNOT || op == UOP_MUT || op == UOP_TAKE {
            return ml_infer_expr_ftag(mut ml, g_n_i1[e])
        }
        return FT_I64
    }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        if op >= BOP_EQ && op <= BOP_OR { return FT_I64 }
        return ml_bin_result_ftag(mut ml, op, g_n_i1[e], g_n_i2[e])
    }
    if k == NK_IF && g_n_i1[e] >= 0 && g_n_i2[e] >= 0 {
        let tft = ml_infer_expr_ftag(mut ml, g_n_i1[e])
        if tft != FT_I64 && ml_infer_expr_ftag(mut ml, g_n_i2[e]) == tft { return tft }
        return FT_I64
    }
    if k == NK_MATCH {
        let na = ast_clen(e)
        var ai: i64 = 0
        while ai < na {
            let arm = ast_child(e, ai)
            let aft = ml_infer_expr_ftag(mut ml, g_n_i2[arm])
            if aft != FT_I64 { return aft }
            ai += 1
        }
        return FT_I64
    }
    if k == NK_BLOCK {
        if e == ml.last_block_node { return ml.last_block_ftag }
        return ml_infer_expr_ftag(mut ml, g_n_i0[e])
    }
    if k == NK_TRY || k == NK_COMPTIME { return ml_infer_expr_ftag(mut ml, g_n_i0[e]) }
    FT_I64
}

fn ml_bin_combine_ftag(op: i64, le: i64, lft: i64, re: i64, rft: i64) -> i64 {
    if op == BOP_SHL || op == BOP_SHR { return lft }
    if lft == rft { return lft }
    if lft != FT_I64 && re >= 0 && g_n_kind[re] == NK_LIT_INT && g_n_sym1[re] == 0 {
        if lft == FT_U64 || !ml_ftag_is_unsigned(lft) || g_n_i0[re] >= 0 { return lft }
    }
    if rft != FT_I64 && le >= 0 && g_n_kind[le] == NK_LIT_INT && g_n_sym1[le] == 0 {
        if rft == FT_U64 || !ml_ftag_is_unsigned(rft) || g_n_i0[le] >= 0 { return rft }
    }
    if ml_ftag_is_unsigned(lft) && ml_ftag_is_unsigned(rft) { return FT_U64 }
    FT_I64
}

fn ml_bin_result_ftag(mut ml: MlCtx, op: i64, le: i64, re: i64) -> i64 {
    let lft = ml_infer_expr_ftag(mut ml, le)
    if op == BOP_SHL || op == BOP_SHR { return lft }
    let rft = ml_infer_expr_ftag(mut ml, re)
    ml_bin_combine_ftag(op, le, lft, re, rft)
}

fn ml_narrow_int(mut ml: MlCtx, mut m: MirMod, v0: i64, ft: i64) -> i64 {
    let v = ml_ensure_ty(mut ml, mut m, v0, MT_I64)
    if ft == FT_U8 {
        let r = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_AND, MT_I64, 0, r, v, ml_const_i64(mut ml, mut m, 0xFF), -1, 0)
        return r
    }
    if ft == FT_U16 {
        let r = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_AND, MT_I64, 0, r, v, ml_const_i64(mut ml, mut m, 0xFFFF), -1, 0)
        return r
    }
    if ft == FT_U32 {
        let r = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_AND, MT_I64, 0, r, v, ml_const_i64(mut ml, mut m, 0xFFFFFFFF), -1, 0)
        return r
    }
    if ft == FT_I8 || ft == FT_I16 || ft == FT_I32 {
        let sh = if ft == FT_I8 { 56 } else if ft == FT_I16 { 48 } else { 32 }
        let s = ml_const_i64(mut ml, mut m, sh)
        let t = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_SHL, MT_I64, 0, t, v, s, -1, 0)
        let r = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_ASHR, MT_I64, 0, r, t, s, -1, 0)
        return r
    }
    v
}

fn ml_should_check_ovf(ml: MlCtx) -> bool {
    if g_mod_is_rt[ml.cur_mod] != 0 { return false }
    if ml.overflow_mode == 1 { return false }
    if ml.overflow_mode == 2 { return true }
    g_ml_checked_arith != 0
}

fn ml_narrow_int_checked(mut ml: MlCtx, mut m: MirMod, v0: i64, ft: i64) -> i64 {
    let v = ml_ensure_ty(mut ml, mut m, v0, MT_I64)
    let narrowed = ml_narrow_int(mut ml, mut m, v, ft)
    if ml_ftag_is_narrow(ft) && ml_should_check_ovf(ml) {
        let trap_bb = mir_add_bb(mut m, ml.fid)
        let ok_bb = mir_add_bb(mut m, ml.fid)
        ml_emit_br_icmp(mut ml, mut m, CC_NE, narrowed, v, trap_bb, ok_bb)
        ml_switch_bb(mut ml, trap_bb)
        ml_emit_trap_ovf(mut ml, mut m)
        ml_switch_bb(mut ml, ok_bb)
    }
    narrowed
}

fn ml_emit_arith_op_ft(mut ml: MlCtx, mut m: MirMod, op: i64, l0: i64, r0: i64, ft: i64) -> i64 {
    let l = ml_ensure_ty(mut ml, mut m, l0, MT_I64)
    let r = ml_ensure_ty(mut ml, mut m, r0, MT_I64)
    var mop = MOP_ADD
    var ovf_op = MOP_SADD_OVF
    if op == BOP_SUB { mop = MOP_SUB; ovf_op = MOP_SSUB_OVF }
    else if op == BOP_MUL { mop = MOP_MUL; ovf_op = MOP_SMUL_OVF }
    let do_ovf = ml_should_check_ovf(ml)

    if ml_ftag_is_narrow(ft) {
        let raw = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, mop, MT_I64, 0, raw, l, r, -1, 0)
        let narrowed = ml_narrow_int(mut ml, mut m, raw, ft)
        if do_ovf {
            let trap_bb = mir_add_bb(mut m, ml.fid)
            let ok_bb = mir_add_bb(mut m, ml.fid)
            ml_emit_br_icmp(mut ml, mut m, CC_NE, narrowed, raw, trap_bb, ok_bb)
            ml_switch_bb(mut ml, trap_bb)
            ml_emit_trap_ovf(mut ml, mut m)
            ml_switch_bb(mut ml, ok_bb)
        }
        return narrowed
    }

    if ft == FT_U64 {
        let out = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, mop, MT_I64, 0, out, l, r, -1, 0)
        if do_ovf {
            let trap_bb = mir_add_bb(mut m, ml.fid)
            let ok_bb = mir_add_bb(mut m, ml.fid)
            if op == BOP_ADD {
                ml_emit_br_icmp(mut ml, mut m, CC_ULT, out, l, trap_bb, ok_bb)
            } else if op == BOP_SUB {
                ml_emit_br_icmp(mut ml, mut m, CC_ULT, l, r, trap_bb, ok_bb)
            } else {
                let hi = mir_new_vreg(mut m, MT_I64)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_MULHI_U, MT_I64, 0, hi, l, r, -1, 0)
                ml_emit_br_icmp(mut ml, mut m, CC_NE, hi, ml_const_i64(mut ml, mut m, 0), trap_bb, ok_bb)
            }
            ml_switch_bb(mut ml, trap_bb)
            ml_emit_trap_ovf(mut ml, mut m)
            ml_switch_bb(mut ml, ok_bb)
        }
        return out
    }

    if do_ovf {
        let ovf = mir_new_vreg(mut m, MT_BOOL)
        let _ = mir_emit(mut m, ml.cur_bb, ovf_op, MT_BOOL, 0, ovf, l, r, -1, 0)
        let trap_bb = mir_add_bb(mut m, ml.fid)
        let ok_bb = mir_add_bb(mut m, ml.fid)
        ml_emit_br(mut ml, mut m, ovf, trap_bb, ok_bb)
        ml_switch_bb(mut ml, trap_bb)
        ml_emit_trap_ovf(mut ml, mut m)
        ml_switch_bb(mut ml, ok_bb)
    }
    let out = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, mop, MT_I64, 0, out, l, r, -1, 0)
    out
}

fn ml_struct_op_method(st: i64, op: i64) -> i64 {
    if st <= 0 { return 0 }
    var msym: i64 = 0
    if op == BOP_ADD { msym = SYM_ADD }
    else if op == BOP_SUB { msym = SYM_SUB }
    else if op == BOP_MUL { msym = SYM_MUL }
    else if op == BOP_DIV { msym = SYM_DIV }
    else if op == BOP_MOD { msym = SYM_REM }
    else if op == BOP_BITAND { msym = SYM_BITAND }
    else if op == BOP_BITOR { msym = SYM_BITOR }
    else if op == BOP_BITXOR { msym = SYM_BITXOR }
    else if op == BOP_SHL { msym = SYM_SHL }
    else if op == BOP_SHR { msym = SYM_SHR }
    else if op == BOP_EQ || op == BOP_NE { msym = SYM_EQ }
    else if op == BOP_LT || op == BOP_LE || op == BOP_GT || op == BOP_GE { msym = SYM_CMP }
    if msym <= 0 { return 0 }
    let sym = g_ml_impl_mth.get_or(ml_pack2(st, msym), 0)
    if sym > 0 && g_ml_defined_fns.contains(sym) { return sym }
    0
}

fn ml_emit_struct_binop(mut ml: MlCtx, mut m: MirMod, st: i64, op: i64, lhs: i64, rhs: i64) -> i64 {
    let fn_sym = ml_struct_op_method(st, op)
    if fn_sym <= 0 { return -1 }
    ml.call_args.clear()
    ml.call_args.push(lhs)
    ml.call_args.push(rhs)
    let raw = ml_emit_direct_fn_call_sym(mut ml, mut m, fn_sym, ml.call_args)
    if op == BOP_EQ { return ml_to_bool(mut ml, mut m, raw) }
    if op == BOP_NE {
        let r = mir_new_vreg(mut m, MT_BOOL)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_EQ, r, ml_ensure_ty(mut ml, mut m, raw, MT_I64), ml_const_i64(mut ml, mut m, 0), -1, 0)
        return r
    }
    if op == BOP_LT || op == BOP_LE || op == BOP_GT || op == BOP_GE {
        // Support both `Ordering` unit enum (`1=Less, 3=Equal, 5=Greater`, i.e. `(vidx<<1)|1`) and raw `i64` (`<0, 0, >0`)
        let rtag = g_ml_fn_ret_stype.get_or(fn_sym, 0)
        let is_ord_enum = rtag < 0
        let cmp_rhs = ml_const_i64(mut ml, mut m, if is_ord_enum { 3 } else { 0 })
        var cc = CC_SLT
        if op == BOP_LE { cc = CC_SLE }
        else if op == BOP_GT { cc = CC_SGT }
        else if op == BOP_GE { cc = CC_SGE }
        let out = mir_new_vreg(mut m, MT_BOOL)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, cc, out, ml_ensure_ty(mut ml, mut m, raw, MT_I64), cmp_rhs, -1, 0)
        return out
    }
    raw
}

fn ml_emit_arith_op(mut ml: MlCtx, mut m: MirMod, op: i64, l0: i64, r0: i64) -> i64 {
    ml_emit_arith_op_ft(mut ml, mut m, op, l0, r0, FT_I64)
}

fn ml_emit_div_or_mod_ft(mut ml: MlCtx, mut m: MirMod, op: i64, l0: i64, r0: i64, span_key: i64, ft: i64) -> i64 {
    let l = ml_ensure_ty(mut ml, mut m, l0, MT_I64)
    let r = ml_ensure_ty(mut ml, mut m, r0, MT_I64)
    if g_proved_div0.contains(span_key) {
        ml.elided_div0 += 1
    } else {
        let z = ml_const_i64(mut ml, mut m, 0)
        let trap_bb = mir_add_bb(mut m, ml.fid)
        let ok_bb = mir_add_bb(mut m, ml.fid)
        ml_emit_br_icmp(mut ml, mut m, CC_EQ, r, z, trap_bb, ok_bb)
        ml_switch_bb(mut ml, trap_bb)
        ml_emit_trap_div0(mut ml, mut m)
        ml_switch_bb(mut ml, ok_bb)
    }
    if !ml_ftag_is_unsigned(ft) {
        let rdef = m.vreg_def[r]
        let r_safe = rdef >= 0 && m.in_op[rdef] == MOP_CONST_I64 && m.in_imm[rdef] != -1
        if !r_safe {
            let type_min: i64 = if ft == FT_I8 { -128 }
                else if ft == FT_I16 { -32768 }
                else if ft == FT_I32 { -2147483648 }
                else { -9223372036854775807 - 1 }
            let checked = g_ml_checked_arith != 0 && g_mod_is_rt[ml.cur_mod] == 0
            let chk_min_bb = mir_add_bb(mut m, ml.fid)
            let ovf_bb = mir_add_bb(mut m, ml.fid)
            let do_div_bb = mir_add_bb(mut m, ml.fid)
            ml_emit_br_icmp(mut ml, mut m, CC_EQ, r, ml_const_i64(mut ml, mut m, -1), chk_min_bb, do_div_bb)
            ml_switch_bb(mut ml, chk_min_bb)
            ml_emit_br_icmp(mut ml, mut m, CC_EQ, l, ml_const_i64(mut ml, mut m, type_min), ovf_bb, do_div_bb)
            if checked {
                ml_switch_bb(mut ml, ovf_bb)
                ml_emit_trap_ovf(mut ml, mut m)
                ml_switch_bb(mut ml, do_div_bb)
                let out = mir_new_vreg(mut m, MT_I64)
                let mop = if op == BOP_MOD { MOP_SREM } else { MOP_SDIV }
                let _ = mir_emit(mut m, ml.cur_bb, mop, MT_I64, 0, out, l, r, -1, 0)
                if ml_ftag_is_narrow(ft) { return ml_narrow_int(mut ml, mut m, out, ft) }
                return out
            } else {
                let done_bb = mir_add_bb(mut m, ml.fid)
                let slot = ml_alloc_typed_slot(mut ml, mut m, MT_I64)
                ml_switch_bb(mut ml, ovf_bb)
                let wrap_v = if op == BOP_MOD { ml_const_i64(mut ml, mut m, 0) } else { ml_const_i64(mut ml, mut m, type_min) }
                ml_store_slot(mut ml, mut m, slot, MT_I64, 0, wrap_v)
                ml_emit_jmp(mut ml, mut m, done_bb)
                ml_switch_bb(mut ml, do_div_bb)
                let out = mir_new_vreg(mut m, MT_I64)
                let mop = if op == BOP_MOD { MOP_SREM } else { MOP_SDIV }
                let _ = mir_emit(mut m, ml.cur_bb, mop, MT_I64, 0, out, l, r, -1, 0)
                let final_out = if ml_ftag_is_narrow(ft) { ml_narrow_int(mut ml, mut m, out, ft) } else { out }
                ml_store_slot(mut ml, mut m, slot, MT_I64, 0, final_out)
                ml_emit_jmp(mut ml, mut m, done_bb)
                ml_switch_bb(mut ml, done_bb)
                return ml_load_slot(mut ml, mut m, slot, MT_I64, 0)
            }
        }
    }
    let out = mir_new_vreg(mut m, MT_I64)
    var mop = if op == BOP_MOD { MOP_SREM } else { MOP_SDIV }
    if ml_ftag_is_unsigned(ft) {
        mop = if op == BOP_MOD { MOP_UREM } else { MOP_UDIV }
    }
    let _ = mir_emit(mut m, ml.cur_bb, mop, MT_I64, 0, out, l, r, -1, 0)
    if ml_ftag_is_narrow(ft) { return ml_narrow_int(mut ml, mut m, out, ft) }
    out
}

fn ml_emit_div_or_mod(mut ml: MlCtx, mut m: MirMod, op: i64, l0: i64, r0: i64, span_key: i64) -> i64 {
    ml_emit_div_or_mod_ft(mut ml, mut m, op, l0, r0, span_key, FT_I64)
}

fn ml_emit_float_arith(mut ml: MlCtx, mut m: MirMod, op: i64, l: i64, lk: i64, r: i64, rk: i64) -> i64 {
    let both_f32 = l >= 0 && r >= 0 && m.vreg_ty[l] == MT_F32 && m.vreg_ty[r] == MT_F32
    let ld = ml_to_f64_numeric(mut ml, mut m, l, lk)
    let rd = ml_to_f64_numeric(mut ml, mut m, r, rk)
    var mop = MOP_FADD
    if op == BOP_SUB { mop = MOP_FSUB }
    else if op == BOP_MUL { mop = MOP_FMUL }
    else if op == BOP_DIV { mop = MOP_FDIV }
    let out = mir_new_vreg(mut m, MT_F64)
    let _ = mir_emit(mut m, ml.cur_bb, mop, MT_F64, 0, out, ld, rd, -1, 0)
    if both_f32 {
        let out32 = mir_new_vreg(mut m, MT_F32)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F64_TO_F32, MT_F32, 0, out32, out, -1, -1, 0)
        return out32
    }
    out
}

fn ml_emit_float_cmp(mut ml: MlCtx, mut m: MirMod, op: i64, l: i64, lk: i64, r: i64, rk: i64) -> i64 {
    let ld = ml_to_f64_numeric(mut ml, mut m, l, lk)
    let rd = ml_to_f64_numeric(mut ml, mut m, r, rk)
    var cc = CC_EQ
    if op == BOP_NE { cc = CC_NE }
    else if op == BOP_LT { cc = CC_SLT }
    else if op == BOP_LE { cc = CC_SLE }
    else if op == BOP_GT { cc = CC_SGT }
    else if op == BOP_GE { cc = CC_SGE }
    let out = mir_new_vreg(mut m, MT_BOOL)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_FCMP, MT_BOOL, cc, out, ld, rd, -1, 0)
    out
}

fn ml_emit_compound_op_ft(mut ml: MlCtx, mut m: MirMod, aop: i64, cur: i64, rhs: i64, span_key: i64, ft: i64) -> i64 {
    if aop == AOP_ADD { return ml_emit_arith_op_ft(mut ml, mut m, BOP_ADD, cur, rhs, ft) }
    if aop == AOP_SUB { return ml_emit_arith_op_ft(mut ml, mut m, BOP_SUB, cur, rhs, ft) }
    if aop == AOP_MUL { return ml_emit_arith_op_ft(mut ml, mut m, BOP_MUL, cur, rhs, ft) }
    if aop == AOP_DIV { return ml_emit_div_or_mod_ft(mut ml, mut m, BOP_DIV, cur, rhs, span_key, ft) }
    if aop == AOP_MOD { return ml_emit_div_or_mod_ft(mut ml, mut m, BOP_MOD, cur, rhs, span_key, ft) }
    let l = ml_ensure_ty(mut ml, mut m, cur, MT_I64)
    let r = ml_ensure_ty(mut ml, mut m, rhs, MT_I64)
    if (aop == AOP_SHL || aop == AOP_SHR) && g_ml_checked_arith != 0 && g_mod_is_rt[ml.cur_mod] == 0 {
        let width: i64 = if ft == FT_U8 || ft == FT_I8 { 8 }
            else if ft == FT_U16 || ft == FT_I16 { 16 }
            else if ft == FT_U32 || ft == FT_I32 { 32 }
            else { 64 }
        let trap_bb = mir_add_bb(mut m, ml.fid)
        let ok_bb = mir_add_bb(mut m, ml.fid)
        ml_emit_br_icmp(mut ml, mut m, CC_UGE, r, ml_const_i64(mut ml, mut m, width), trap_bb, ok_bb)
        ml_switch_bb(mut ml, trap_bb)
        ml_emit_trap(mut ml, mut m, "overflow", "shift overflow")
        ml_switch_bb(mut ml, ok_bb)
    }
    var mop = MOP_AND
    if aop == AOP_BITOR { mop = MOP_OR }
    else if aop == AOP_BITXOR { mop = MOP_XOR }
    else if aop == AOP_SHL { mop = MOP_SHL }
    else if aop == AOP_SHR { mop = if ml_ftag_is_unsigned(ft) { MOP_LSHR } else { MOP_ASHR } }
    let out = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, mop, MT_I64, 0, out, l, r, -1, 0)
    if ml_ftag_is_narrow(ft) && aop != AOP_SHR { return ml_narrow_int(mut ml, mut m, out, ft) }
    out
}

fn ml_emit_compound_op(mut ml: MlCtx, mut m: MirMod, aop: i64, cur: i64, rhs: i64, span_key: i64) -> i64 {
    ml_emit_compound_op_ft(mut ml, mut m, aop, cur, rhs, span_key, FT_I64)
}

// ===========================================================================
// 9. Low-Level Hardware & OS Intrinsics (`__sys`, `__mem`, `__atomic`, `__cpu`, `__rt`)
// ===========================================================================

fn ml_emit_sys_intrinsic(mut ml: MlCtx, mut m: MirMod, mth: str, call_e: i64) -> i64 {
    let nargs = ast_clen(call_e)
    if str.eq(mth, "clone") && nargs == 5 {
        let nr = ml_const_i64(mut ml, mut m, 56)
        var args = Vec[i64].with_capacity(6)
        var i = 0
        while i < nargs {
            let v = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, i)]), MT_I64)
            args.push(v)
            if i == 2 { args.push(v) }
            i += 1
        }
        let dst = mir_new_vreg(mut m, MT_I64)
        let iid = mir_emit_call(mut m, ml.cur_bb, MOP_SYSCALL, MT_I64, dst, nr, 0, args)
        m.in_sub[iid] = 1
        ml.has_call = 1
        return dst
    }
    if nargs < 1 { return ml_error(mut ml, mut m, call_e, "missing syscall number") }
    ml.has_call = 1
    let nr = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_I64)
    if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
    var sargs = Vec[i64].with_capacity(nargs - 1)
    var i: i64 = 1
    while i < nargs {
        let av = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, i)])
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        sargs.push(ml_ensure_ty(mut ml, mut m, av, MT_I64))
        i += 1
    }
    let dst = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit_call(mut m, ml.cur_bb, MOP_SYSCALL, MT_I64, dst, nr, 0, sargs)
    dst
}

fn ml_mem_addr_disp(mut ml: MlCtx, mut m: MirMod, addr_e: i64, off_e: i64, mut out_disp: Vec[i64]) -> i64 {
    let av = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, addr_e), MT_PTR)
    if ml.terminated != 0 { out_disp[0] = 0; return av }
    if off_e < 0 {
        out_disp[0] = 0
        return av
    }
    if ml_is_const_int_expr(mut ml, off_e) {
        out_disp[0] = ml_eval_const_i64(mut ml, off_e)
        return av
    }
    let ov = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, off_e), MT_I64)
    if ml.terminated != 0 { out_disp[0] = 0; return av }
    let ptr = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ptr, av, ov, 1, 0)
    out_disp[0] = 0
    ptr
}

fn ml_emit_mem_intrinsic(mut ml: MlCtx, mut m: MirMod, mth: str, call_e: i64) -> i64 {
    let nargs = ast_clen(call_e)

    if str.eq(mth, "stack_alloc") && nargs == 1 {
        let arg = g_n_i0[ast_child(call_e, 0)]
        let size = ml_eval_const_i64(mut ml, arg)
        if size <= 0 || size > 1048576 {
            return ml_error(mut ml, mut m, call_e, "stack_alloc needs a positive constant byte count up to 1 MiB")
        }
        return ml_ensure_ty(mut ml, mut m, ml_alloc_slot(mut ml, mut m, size, 16), MT_I64)
    }

    // The first two fields of every closure retain the {entry, env} ABI.
    // A capturing closure also carries its exact, compiler-computed payload
    // length, allowing async owners to make an independent snapshot.
    if str.eq(mth, "closure_size") && nargs == 1 {
        let cl = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)])
        return ml_emit_field_load(mut ml, mut m, cl, 16, FT_I64, LK_SCALAR)
    }
    // `__mem.ptr_of(val)` -> identity i64 bitcast
    if str.eq(mth, "addr_of") && nargs == 1 {
        let arg = g_n_i0[ast_child(call_e, 0)]
        let casym = ml_resolve_const_arr_sym(mut ml, arg)
        if casym > 0 {
            return ml_ensure_ty(mut ml, mut m, ml_emit_const_arr_ptr(mut ml, mut m, casym), MT_I64)
        }
        if g_n_kind[arg] == NK_PATH && ml_loc_find_sym(mut ml, g_n_sym0[arg]) < 0 {
            let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, g_n_sym0[arg])
            if nid >= 0 && g_n_kind[nid] == NK_FN {
                let fid = ml_queue_fn_sym(mut ml, mut m, ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym))
                if fid != -1 { return ml_const_fn(mut ml, mut m, fid) }
            }
        }
        let addr = ml_emit_place_addr(mut ml, mut m, arg)
        if addr >= 0 { return ml_ensure_ty(mut ml, mut m, addr, MT_I64) }
        return ml_error(mut ml, mut m, call_e, "expected addressable value")
    }
    if (str.eq(mth, "ptr_of") || str.eq(mth, "str_ptr")) && nargs >= 1 {
        let arg0 = g_n_i0[ast_child(call_e, 0)]
        let casym = ml_resolve_const_arr_sym(mut ml, arg0)
        if casym > 0 {
            return ml_ensure_ty(mut ml, mut m, ml_emit_const_arr_ptr(mut ml, mut m, casym), MT_I64)
        }
        let v = ml_emit_expr(mut ml, mut m, arg0)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        return ml_ensure_ty(mut ml, mut m, v, MT_I64)
    }

    // `__mem.str_from_ptr(addr)` -> zero-cost identity ptr typed as str
    if str.eq(mth, "str_from_ptr") && nargs >= 1 {
        let v = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_PTR, 0) }
        return ml_ensure_ty(mut ml, mut m, v, MT_PTR)
    }

    // `__mem.call_closure0..6(clos, a0..aN)` -> load fn_ptr + env_ptr, emit MOP_CALL_IND
    if str.starts_with(mth, "call_closure") && nargs >= 1 {
        ml.has_call = 1
        let clp = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_PTR)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let fnp = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, fnp, clp, -1, -1, 0)
        let envp = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, envp, clp, -1, -1, 8)
        var cargs = Vec[i64].with_capacity(nargs)
        cargs.push(envp)
        var i: i64 = 1
        while i < nargs {
            let av = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, i)])
            if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
            cargs.push(ml_ensure_ty(mut ml, mut m, av, MT_I64))
            i += 1
        }
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit_call(mut m, ml.cur_bb, MOP_CALL_IND, MT_I64, dst, fnp, 0, cargs)
        return dst
    }

    // `__mem.call_fn_ptr0..8(fn_ptr, a0..aN)` -> direct indirect call MOP_CALL_IND
    // Foreign calls retain the register class of each floating point argument.
    let foreign = str.eq(mth, "foreign_i64") || str.eq(mth, "foreign_f64")
    if (str.starts_with(mth, "call_fn_ptr") || foreign) && nargs >= 1 {
        ml.has_call = 1
        let fnp = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_PTR)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        var cargs = Vec[i64].with_capacity(nargs - 1)
        var i: i64 = 1
        while i < nargs {
            let av = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, i)])
            if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
            if foreign && m.vreg_ty[av] == MT_F64 { cargs.push(av) }
            else { cargs.push(ml_ensure_ty(mut ml, mut m, av, MT_I64)) }
            i += 1
        }
        let result = if str.eq(mth, "foreign_f64") { MT_F64 } else { MT_I64 }
        let dst = mir_new_vreg(mut m, result)
        let _ = mir_emit_call(mut m, ml.cur_bb, MOP_CALL_IND, result, dst, fnp, 0, cargs)
        return dst
    }

    // `__mem.memcpy` / `memmove` / `memset`
    if (str.eq(mth, "memcpy") || str.eq(mth, "memmove") || str.eq(mth, "memset")) && nargs >= 3 {
        let a = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_PTR)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let b_ty = if str.eq(mth, "memset") { MT_I64 } else { MT_PTR }
        let b = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)]), b_ty)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let c = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 2)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        var op = MOP_MEMCPY
        if str.eq(mth, "memmove") { op = MOP_MEMMOVE }
        else if str.eq(mth, "memset") { op = MOP_MEMSET }
        let _ = mir_emit(mut m, ml.cur_bb, op, MT_VOID, 0, -1, a, b, c, 0)
        return ml_const_i64(mut ml, mut m, 0)
    }

    if str.eq(mth, "drop_val") && nargs >= 1 {
        let arg = g_n_i0[ast_child(call_e, 0)]
        let ek = ml_infer_expr_kind(mut ml, arg)
        let etag = ml_infer_expr_type_tag(mut ml, arg)
        var sub_sfn: i64 = 0
        if etag > 0 { sub_sfn = ml_struct_drop_sym_id(mut ml, etag) }
        else if etag < 0 {
            let efn = ml_enum_drop_sym_id(0 - etag)
            if efn > 0 { sub_sfn = 0 - efn }
        }
        let dsym = if sub_sfn != 0 { 0 } else if ek != LK_OWNED_STR { ml_drop_sym_id(ek) } else { 0 }
        if sub_sfn != 0 || dsym > 0 {
            let v = ml_emit_expr(mut ml, mut m, arg)
            if ml.terminated == 0 {
                ml_emit_drop_ptr_val_sym(mut ml, mut m, v, dsym, sub_sfn)
            }
        }
        return ml_const_i64(mut ml, mut m, 0)
    }

    if str.eq(mth, "drop_val_owned") && nargs >= 1 {
        let arg = g_n_i0[ast_child(call_e, 0)]
        let ek = ml_infer_expr_kind(mut ml, arg)
        let etag = ml_infer_expr_type_tag(mut ml, arg)
        var sub_sfn: i64 = 0
        if etag > 0 { sub_sfn = ml_struct_drop_sym_id(mut ml, etag) }
        else if etag < 0 {
            let efn = ml_enum_drop_sym_id(0 - etag)
            if efn > 0 { sub_sfn = 0 - efn }
        }
        var dsym: i64 = 0
        if sub_sfn == 0 {
            if lk_is_str(ek) { dsym = ML_RT_STR_FREE }
            else { dsym = ml_drop_sym_id(ek) }
        }
        if sub_sfn != 0 || dsym > 0 {
            let v = ml_emit_expr(mut ml, mut m, arg)
            if ml.terminated == 0 {
                ml_emit_drop_ptr_val_sym(mut ml, mut m, v, dsym, sub_sfn)
            }
        }
        return ml_const_i64(mut ml, mut m, 0)
    }

    if str.eq(mth, "drop_if_str") && nargs >= 1 {
        let arg = g_n_i0[ast_child(call_e, 0)]
        let ek = ml_infer_expr_kind(mut ml, arg)
        if lk_is_str(ek) {
            let v = ml_emit_expr(mut ml, mut m, arg)
            if ml.terminated == 0 {
                ml_emit_drop_ptr_val_sym(mut ml, mut m, v, ML_RT_STR_FREE, 0)
            }
        }
        return ml_const_i64(mut ml, mut m, 0)
    }

    if str.eq(mth, "dup_if_str") && nargs >= 1 {
        let arg_node = ast_child(call_e, 0)
        let arg = g_n_i0[arg_node]
        let ek = ml_infer_expr_kind(mut ml, arg)
        let v = ml_emit_expr(mut ml, mut m, arg)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        if lk_is_str(ek) {
            return ml_emit_rt_call1(mut ml, mut m, ML_RT_STR_DUP, MT_PTR, ml_ensure_ty(mut ml, mut m, v, MT_PTR))
        }
        if g_n_i1[arg_node] == PM_TAKE && arg >= 0 && g_n_kind[arg] == NK_PATH {
            ml_null_local_drop_slot(mut ml, mut m, g_n_sym0[arg])
        } else if arg >= 0 && g_n_kind[arg] == NK_UNARY && g_n_i0[arg] == UOP_TAKE {
            let inner = g_n_i1[arg]
            if inner >= 0 && g_n_kind[inner] == NK_PATH {
                ml_null_local_drop_slot(mut ml, mut m, g_n_sym0[inner])
            }
        }
        return v
    }

    if str.eq(mth, "hash_val") && nargs >= 1 {
        let arg = g_n_i0[ast_child(call_e, 0)]
        let ek = ml_infer_expr_kind(mut ml, arg)
        let etag = ml_infer_expr_type_tag(mut ml, arg)
        let v = ml_emit_expr(mut ml, mut m, arg)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        if lk_is_str(ek) {
            return ml_emit_rt_call1(mut ml, mut m, ML_RT_STR_HASH, MT_I64, ml_ensure_ty(mut ml, mut m, v, MT_PTR))
        }
        if etag > 0 {
            let hms = g_ml_impl_mth.get_or(ml_pack2(etag, ml_intern_local(mut ml, "hash_u64")), 0)
            if hms > 0 && g_ml_defined_fns.contains(hms) {
                var ha = Vec[i64].with_capacity(1)
                ha.push(ml_ensure_ty(mut ml, mut m, v, MT_PTR))
                return ml_ensure_ty(mut ml, mut m, ml_emit_direct_fn_call_sym(mut ml, mut m, hms, ha), MT_I64)
            }
        }
        // Inline SplitMix64 finalizer for scalars / pointers / enums (0 call overhead)
        let x0 = ml_ensure_ty(mut ml, mut m, v, MT_I64)
        let s1 = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LSHR, MT_I64, 0, s1, x0, ml_const_i64(mut ml, mut m, 30), -1, 0)
        let x1 = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_XOR, MT_I64, 0, x1, x0, s1, -1, 0)
        let x2 = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_MUL, MT_I64, 0, x2, x1, ml_const_i64(mut ml, mut m, -4658895280553007687), -1, 0)
        let s2 = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LSHR, MT_I64, 0, s2, x2, ml_const_i64(mut ml, mut m, 27), -1, 0)
        let x3 = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_XOR, MT_I64, 0, x3, x2, s2, -1, 0)
        let x4 = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_MUL, MT_I64, 0, x4, x3, ml_const_i64(mut ml, mut m, -7723592293110705685), -1, 0)
        let s3 = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LSHR, MT_I64, 0, s3, x4, ml_const_i64(mut ml, mut m, 31), -1, 0)
        let x5 = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_XOR, MT_I64, 0, x5, x4, s3, -1, 0)
        return x5
    }

    if str.eq(mth, "eq_val") && nargs >= 2 {
        let a_e = g_n_i0[ast_child(call_e, 0)]
        let b_e = g_n_i0[ast_child(call_e, 1)]
        let ek = ml_infer_expr_kind(mut ml, a_e)
        let etag = ml_infer_expr_type_tag(mut ml, a_e)
        let av = ml_emit_expr(mut ml, mut m, a_e)
        let bv = ml_emit_expr(mut ml, mut m, b_e)
        if ml.terminated != 0 { return ml_const_bool(mut ml, mut m, 0) }
        if lk_is_str(ek) {
            let r = ml_emit_rt_call2(mut ml, mut m, ML_RT_STR_EQ, MT_I64, ml_ensure_ty(mut ml, mut m, av, MT_PTR), ml_ensure_ty(mut ml, mut m, bv, MT_PTR))
            let b = mir_new_vreg(mut m, MT_BOOL)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_NE, b, r, ml_const_i64(mut ml, mut m, 0), -1, 0)
            return b
        }
        if etag > 0 {
            let ems = g_ml_impl_mth.get_or(ml_pack2(etag, ml_intern_local(mut ml, "eq")), 0)
            if ems > 0 && g_ml_defined_fns.contains(ems) {
                var ea = Vec[i64].with_capacity(2)
                ea.push(ml_ensure_ty(mut ml, mut m, av, MT_PTR))
                ea.push(ml_ensure_ty(mut ml, mut m, bv, MT_PTR))
                return ml_ensure_ty(mut ml, mut m, ml_emit_direct_fn_call_sym(mut ml, mut m, ems, ea), MT_BOOL)
            }
        }
        let eq = mir_new_vreg(mut m, MT_BOOL)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_EQ, eq, ml_ensure_ty(mut ml, mut m, av, MT_I64), ml_ensure_ty(mut ml, mut m, bv, MT_I64), -1, 0)
        return eq
    }

    if str.eq(mth, "prefetch") && nargs >= 1 {
        let a = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_PTR)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        var rw: i64 = 0
        if nargs >= 2 { rw = ml_eval_const_i64(mut ml, g_n_i0[ast_child(call_e, 1)]) }
        let _ = mir_emit(mut m, ml.cur_bb, MOP_PREFETCH, MT_VOID, rw, -1, a, -1, -1, 0)
        return ml_const_i64(mut ml, mut m, 0)
    }

    // SIMD raw-pointer loads: `__mem.load_u8x16/u8x32/i32x4/i32x8(addr [, off])`
    if (str.eq(mth, "load_u8x16") || str.eq(mth, "load_u8x32") ||
        str.eq(mth, "load_i32x4") || str.eq(mth, "load_i32x8")) && nargs >= 1
    {
        var vty: i64 = MT_V128
        var vsub: i64 = VSUB_U8X16
        if str.eq(mth, "load_u8x32") { vty = MT_V256; vsub = VSUB_U8X32 }
        else if str.eq(mth, "load_i32x4") { vty = MT_V128; vsub = VSUB_I32X4 }
        else if str.eq(mth, "load_i32x8") { vty = MT_V256; vsub = VSUB_I32X8 }
        var disp_box = Vec[i64].zeroed(1)
        let off_e = if nargs >= 2 { g_n_i0[ast_child(call_e, 1)] } else { -1 }
        let ptr = ml_mem_addr_disp(mut ml, mut m, g_n_i0[ast_child(call_e, 0)], off_e, mut disp_box)
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, vty, vsub) }
        let dst = mir_new_vreg(mut m, vty)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VLOAD, vty, vsub, dst, ptr, -1, -1, disp_box[0])
        return dst
    }

    // SIMD raw-pointer stores: `__mem.store_u8x16/u8x32/i32x4/i32x8(addr, [off,] val)`
    if (str.eq(mth, "store_u8x16") || str.eq(mth, "store_u8x32") ||
        str.eq(mth, "store_i32x4") || str.eq(mth, "store_i32x8")) && nargs >= 2
    {
        var vsub: i64 = VSUB_U8X16
        if str.eq(mth, "store_u8x32") { vsub = VSUB_U8X32 }
        else if str.eq(mth, "store_i32x4") { vsub = VSUB_I32X4 }
        else if str.eq(mth, "store_i32x8") { vsub = VSUB_I32X8 }
        var disp_box = Vec[i64].zeroed(1)
        let off_e = if nargs >= 3 { g_n_i0[ast_child(call_e, 1)] } else { -1 }
        let val_e = if nargs >= 3 { g_n_i0[ast_child(call_e, 2)] } else { g_n_i0[ast_child(call_e, 1)] }
        let ptr = ml_mem_addr_disp(mut ml, mut m, g_n_i0[ast_child(call_e, 0)], off_e, mut disp_box)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let val = ml_emit_expr(mut ml, mut m, val_e)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VSTORE, MT_VOID, vsub, -1, ptr, val, -1, disp_box[0])
        return ml_const_i64(mut ml, mut m, 0)
    }

    // Loads: `__mem.load_u8/i8/u16/i16/u32/i32/i64/u64/ptr/f32/f64(addr [, off])`
    if str.starts_with(mth, "load_") && nargs >= 1 {
        var mw: i64 = MW_I64
        var rty: i64 = MT_I64
        if str.eq(mth, "load_u8") { mw = MW_U8 }
        else if str.eq(mth, "load_i8") { mw = MW_I8 }
        else if str.eq(mth, "load_u16") { mw = MW_U16 }
        else if str.eq(mth, "load_i16") { mw = MW_I16 }
        else if str.eq(mth, "load_u32") { mw = MW_U32 }
        else if str.eq(mth, "load_i32") { mw = MW_I32 }
        else if str.eq(mth, "load_ptr") { mw = MW_I64; rty = MT_PTR }
        else if str.eq(mth, "load_f32") { mw = MW_F32; rty = MT_F32 }
        else if str.eq(mth, "load_f64") { mw = MW_F64; rty = MT_F64 }
        var disp_box = Vec[i64].zeroed(1)
        let off_e = if nargs >= 2 { g_n_i0[ast_child(call_e, 1)] } else { -1 }
        let ptr = ml_mem_addr_disp(mut ml, mut m, g_n_i0[ast_child(call_e, 0)], off_e, mut disp_box)
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, rty, 0) }
        let dst = mir_new_vreg(mut m, rty)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, rty, mw, dst, ptr, -1, -1, disp_box[0])
        return dst
    }

    // Stores: `__mem.store_u8/i8/u16/i16/u32/i32/i64/u64/ptr/f32/f64(addr, [off,] val)`
    if str.starts_with(mth, "store_") && nargs >= 2 {
        var mw: i64 = MW_I64
        var vty: i64 = MT_I64
        if str.eq(mth, "store_u8") { mw = MW_U8 }
        else if str.eq(mth, "store_i8") { mw = MW_I8 }
        else if str.eq(mth, "store_u16") { mw = MW_U16 }
        else if str.eq(mth, "store_i16") { mw = MW_I16 }
        else if str.eq(mth, "store_u32") { mw = MW_U32 }
        else if str.eq(mth, "store_i32") { mw = MW_I32 }
        else if str.eq(mth, "store_f32") { mw = MW_F32; vty = MT_F32 }
        else if str.eq(mth, "store_f64") { mw = MW_F64; vty = MT_F64 }
        var disp_box = Vec[i64].zeroed(1)
        let off_e = if nargs >= 3 { g_n_i0[ast_child(call_e, 1)] } else { -1 }
        let val_e = if nargs >= 3 { g_n_i0[ast_child(call_e, 2)] } else { g_n_i0[ast_child(call_e, 1)] }
        let ptr = ml_mem_addr_disp(mut ml, mut m, g_n_i0[ast_child(call_e, 0)], off_e, mut disp_box)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let raw_v = ml_emit_expr(mut ml, mut m, val_e)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let val = ml_ensure_ty(mut ml, mut m, raw_v, vty)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, mw, -1, ptr, val, -1, disp_box[0])
        return ml_const_i64(mut ml, mut m, 0)
    }

    ml_error(mut ml, mut m, call_e, str.concat("unsupported __mem.", mth))
}

fn ml_emit_atomic_intrinsic(mut ml: MlCtx, mut m: MirMod, mth: str, call_e: i64) -> i64 {
    let nargs = ast_clen(call_e)
    if str.eq(mth, "fence") {
        var ord: i64 = 0
        if nargs >= 1 { ord = ml_eval_const_i64(mut ml, g_n_i0[ast_child(call_e, 0)]) }
        let _ = mir_emit(mut m, ml.cur_bb, MOP_FENCE, MT_VOID, ord, -1, -1, -1, -1, 0)
        return ml_const_i64(mut ml, mut m, 0)
    }
    if str.eq(mth, "pause") {
        let _ = mir_emit(mut m, ml.cur_bb, MOP_PAUSE, MT_VOID, 0, -1, -1, -1, -1, 0)
        return ml_const_i64(mut ml, mut m, 0)
    }
    if str.eq(mth, "load") && nargs >= 1 {
        let ptr = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_PTR)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        var ord: i64 = 0
        if nargs >= 2 { ord = ml_eval_const_i64(mut ml, g_n_i0[ast_child(call_e, 1)]) }
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_ATOMIC_LOAD, MT_I64, ord, dst, ptr, -1, -1, 0)
        return dst
    }
    if str.eq(mth, "store") && nargs >= 2 {
        let ptr = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_PTR)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let val = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        var ord: i64 = 0
        if nargs >= 3 { ord = ml_eval_const_i64(mut ml, g_n_i0[ast_child(call_e, 2)]) }
        let _ = mir_emit(mut m, ml.cur_bb, MOP_ATOMIC_STORE, MT_VOID, ord, -1, ptr, val, -1, 0)
        return ml_const_i64(mut ml, mut m, 0)
    }
    if str.eq(mth, "cas") && nargs >= 3 {
        let ptr = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_PTR)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let exp = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let des = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 2)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let dst = mir_new_vreg(mut m, MT_BOOL)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_ATOMIC_CAS, MT_BOOL, 0, dst, ptr, exp, des, 0)
        return dst
    }
    if nargs >= 2 {
        var op: i64 = -1
        if str.eq(mth, "xadd") || str.eq(mth, "fetch_add") { op = MOP_ATOMIC_XADD }
        else if str.eq(mth, "xchg") || str.eq(mth, "swap") { op = MOP_ATOMIC_XCHG }
        else if str.eq(mth, "and") || str.eq(mth, "fetch_and") { op = MOP_ATOMIC_AND }
        else if str.eq(mth, "or") || str.eq(mth, "fetch_or") { op = MOP_ATOMIC_OR }
        else if str.eq(mth, "xor") || str.eq(mth, "fetch_xor") { op = MOP_ATOMIC_XOR }
        if op >= 0 {
            let ptr = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_PTR)
            if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
            let val = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)]), MT_I64)
            if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
            let dst = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, op, MT_I64, 0, dst, ptr, val, -1, 0)
            return dst
        }
    }
    ml_error(mut ml, mut m, call_e, str.concat("unsupported __atomic.", mth))
}

fn ml_emit_cpu_intrinsic(mut ml: MlCtx, mut m: MirMod, mth: str, call_e: i64) -> i64 {
    if str.eq(mth, "thread_ptr") { return ml_thread_ptr(mut ml, mut m) }
    let nargs = ast_clen(call_e)

    if str.eq(mth, "set_thread_ptr") && nargs == 1 {
        let base = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_SET_THREAD_PTR, MT_VOID, 0, -1, base, -1, -1, 0)
        return ml_const_i64(mut ml, mut m, 0)
    }
    if str.eq(mth, "rdtsc") {
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_RDTSC, MT_I64, 0, dst, -1, -1, -1, 0)
        return dst
    }
    if str.eq(mth, "fiber_swap") && nargs >= 2 {
        let old_p = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_PTR)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let new_sp = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)]), MT_PTR)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let _ = mir_emit(mut m, ml.cur_bb, MOP_FIBER_SWAP, MT_VOID, 0, -1, old_p, new_sp, -1, 0)
        ml.has_call = 1
        return ml_const_i64(mut ml, mut m, 0)
    }
    if str.eq(mth, "cpuid") && nargs >= 1 {
        let leaf = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        var subleaf: i64 = -1
        var out_copy: i64 = -1
        if nargs >= 2 {
            subleaf = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)]), MT_I64)
            if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        }
        if nargs >= 3 {
            let out_p = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 2)]), MT_PTR)
            if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
            // Anchor `out_p` via MOP_COPY (mask=1) so mir_mem2reg always keeps `out_copy` live!
            out_copy = mir_new_vreg(mut m, MT_PTR)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_COPY, MT_PTR, 0, out_copy, out_p, -1, -1, 0)
        }
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_CPUID, MT_I64, 0, dst, leaf, subleaf, out_copy, 0)
        return dst
    }
    if str.eq(mth, "x64_xgetbv") && nargs >= 1 {
        let ecx_v = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_CPUID, MT_I64, 16, dst, ecx_v, -1, -1, 0)
        return dst
    }
    if str.eq(mth, "x64_crc32c_vpclmul") && nargs >= 3 {
        let crc_v = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let ptr_v = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let len_v = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 2)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_CPUID, MT_I64, 17, dst, crc_v, ptr_v, len_v, 0)
        return dst
    }
    if (str.eq(mth, "x64_b64_encode_vbmi") || str.eq(mth, "x64_b64_decode_vbmi") ||
        str.eq(mth, "arm64_b64_encode_neon") || str.eq(mth, "arm64_b64_decode_neon")) && nargs >= 4
    {
        let src_v = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let dst_v = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let len_v = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 2)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let is_url_imm = ml_eval_const_i64(mut ml, g_n_i0[ast_child(call_e, 3)])
        let sub_k =
            if str.eq(mth, "x64_b64_encode_vbmi") { 18 }
            else if str.eq(mth, "x64_b64_decode_vbmi") { 19 }
            else if str.eq(mth, "arm64_b64_encode_neon") { 20 }
            else { 21 }
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_CPUID, MT_I64, sub_k, dst, src_v, dst_v, len_v, is_url_imm)
        return dst
    }

    // CRC32
    if (str.eq(mth, "crc32_u64") || str.eq(mth, "crc32_u8")) && nargs >= 2 {
        let a = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let b = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let op = if str.eq(mth, "crc32_u64") { MOP_CRC32_U64 } else { MOP_CRC32_U8 }
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, op, MT_I64, 0, dst, a, b, -1, 0)
        return dst
    }

    // AES-NI / PCLMULQDQ / SHA-NI
    if (str.eq(mth, "aesenc") || str.eq(mth, "aesenclast") || str.eq(mth, "sha256msg1") || str.eq(mth, "sha256msg2")) && nargs >= 2 {
        let a = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_U8X16) }
        let b = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_U8X16) }
        var op = MOP_AESENC
        if str.eq(mth, "aesenclast") { op = MOP_AESENCLAST }
        else if str.eq(mth, "sha256msg1") { op = MOP_SHA256MSG1 }
        else if str.eq(mth, "sha256msg2") { op = MOP_SHA256MSG2 }
        let dst = mir_new_vreg(mut m, MT_V128)
        let _ = mir_emit(mut m, ml.cur_bb, op, MT_V128, 0, dst, a, b, -1, 0)
        return dst
    }
    if str.eq(mth, "aeskeygen") && nargs >= 2 {
        let a = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_U8X16) }
        let rcon = ml_eval_const_i64(mut ml, g_n_i0[ast_child(call_e, 1)])
        let dst = mir_new_vreg(mut m, MT_V128)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_AESKEYGEN, MT_V128, 0, dst, a, -1, -1, rcon)
        return dst
    }
    if str.eq(mth, "pclmul") && nargs >= 3 {
        let a = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_U8X16) }
        let b = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_U8X16) }
        let imm = ml_eval_const_i64(mut ml, g_n_i0[ast_child(call_e, 2)])
        let dst = mir_new_vreg(mut m, MT_V128)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_PCLMUL, MT_V128, 0, dst, a, b, -1, imm)
        return dst
    }
    if str.eq(mth, "sha256rnds2") && nargs >= 2 {
        let s0 = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_I32X4) }
        let s1 = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_I32X4) }
        var wk: i64 = -1
        if nargs >= 3 {
            wk = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 2)])
            if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_I32X4) }
        }
        let dst = mir_new_vreg(mut m, MT_V128)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_SHA256RNDS2, MT_V128, 0, dst, s0, s1, wk, 0)
        return dst
    }
    if str.eq(mth, "arm64_sha256su0") && nargs >= 2 {
        let a = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_I32X4) }
        let b = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_I32X4) }
        let dst = mir_new_vreg(mut m, MT_V128)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_SHA256MSG1, MT_V128, VSUB_I32X4, dst, a, b, -1, 1)
        return dst
    }
    if (str.eq(mth, "arm64_sha256h") || str.eq(mth, "arm64_sha256h2") || str.eq(mth, "arm64_sha256su1")) && nargs >= 3 {
        let a = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_I32X4) }
        let b = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_I32X4) }
        let c = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 2)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_I32X4) }
        let mode = if str.eq(mth, "arm64_sha256h") { 1 } else if str.eq(mth, "arm64_sha256h2") { 2 } else { 3 }
        let dst = mir_new_vreg(mut m, MT_V128)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_SHA256RNDS2, MT_V128, VSUB_I32X4, dst, a, b, c, mode)
        return dst
    }
    if str.eq(mth, "x64_pshufd") && nargs >= 2 {
        let a = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_I32X4) }
        let imm = ml_eval_const_i64(mut ml, g_n_i0[ast_child(call_e, 1)])
        let dst = mir_new_vreg(mut m, MT_V128)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VSHUF, MT_V128, VSUB_I32X4, dst, a, -1, -1, imm)
        return dst
    }
    if str.eq(mth, "x64_palignr") && nargs >= 3 {
        let a = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_I32X4) }
        let b = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_I32X4) }
        let imm = ml_eval_const_i64(mut ml, g_n_i0[ast_child(call_e, 2)])
        let dst = mir_new_vreg(mut m, MT_V128)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VSHUF, MT_V128, VSUB_I64X2, dst, a, b, -1, imm)
        return dst
    }
    if (str.eq(mth, "x64_mulhuw") || str.eq(mth, "x64_mullw") ||
        str.eq(mth, "x64_maddubsw") || str.eq(mth, "x64_maddwd")) && nargs >= 2
    {
        let a = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V256, VSUB_U8X32) }
        let b = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V256, VSUB_U8X32) }
        let dst = mir_new_vreg(mut m, MT_V256)
        if str.eq(mth, "x64_mulhuw") {
            let _ = mir_emit(mut m, ml.cur_bb, MOP_VMUL, MT_V256, VSUB_U8X32, dst, a, b, -1, 2)
        } else if str.eq(mth, "x64_mullw") {
            let _ = mir_emit(mut m, ml.cur_bb, MOP_VMUL, MT_V256, VSUB_U8X32, dst, a, b, -1, 1)
        } else if str.eq(mth, "x64_maddubsw") {
            let _ = mir_emit(mut m, ml.cur_bb, MOP_VMADDUBSW, MT_V256, VSUB_U8X32, dst, a, b, -1, 1)
        } else {
            let _ = mir_emit(mut m, ml.cur_bb, MOP_VMADDWD, MT_V256, VSUB_U8X32, dst, a, b, -1, 1)
        }
        return dst
    }
    if (str.eq(mth, "x64_lo128") || str.eq(mth, "x64_hi128")) && nargs >= 1 {
        let a = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_V128, VSUB_U8X16) }
        let lane = if str.eq(mth, "x64_hi128") { 1 } else { 0 }
        let dst = mir_new_vreg(mut m, MT_V128)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VSHUF, MT_V128, VSUB_I64X4, dst, a, -1, -1, lane)
        return dst
    }

    // Integer Bit Manipulation
    if (str.eq(mth, "clz") || str.eq(mth, "ctz") || str.eq(mth, "popcnt") ||
        str.eq(mth, "bswap64") || str.eq(mth, "bswap32") || str.eq(mth, "bswap16")) && nargs >= 1
    {
        let a = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        var op = MOP_CLZ
        var sub: i64 = 0
        if str.eq(mth, "ctz") { op = MOP_CTZ }
        else if str.eq(mth, "popcnt") { op = MOP_POPCNT }
        else if str.eq(mth, "bswap64") { op = MOP_BSWAP; sub = 8 }
        else if str.eq(mth, "bswap32") { op = MOP_BSWAP; sub = 4 }
        else if str.eq(mth, "bswap16") { op = MOP_BSWAP; sub = 2 }
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, op, MT_I64, sub, dst, a, -1, -1, 0)
        return dst
    }
    if (str.eq(mth, "rotl") || str.eq(mth, "rotr") || str.eq(mth, "mul_u128_hi")) && nargs >= 2 {
        let a = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let b = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        var op = MOP_ROTL
        if str.eq(mth, "rotr") { op = MOP_ROTR }
        else if str.eq(mth, "mul_u128_hi") { op = MOP_MULHI_U }
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, op, MT_I64, 0, dst, a, b, -1, 0)
        return dst
    }

    // Float Bitcasts & FP16
    if str.eq(mth, "f64_to_bits") && nargs >= 1 {
        let a = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_F64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F64_TO_BITS, MT_I64, 0, dst, a, -1, -1, 0)
        return dst
    }
    if str.eq(mth, "bits_to_f64") && nargs >= 1 {
        let a = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_I64)
        if ml.terminated != 0 { return ml_const_f64_bits(mut ml, mut m, 0) }
        let dst = mir_new_vreg(mut m, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_BITS_TO_F64, MT_F64, 0, dst, a, -1, -1, 0)
        return dst
    }
    if str.eq(mth, "f32_to_bits") && nargs >= 1 {
        let a = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_F32)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F32_TO_BITS, MT_I64, 0, dst, a, -1, -1, 0)
        return dst
    }
    if str.eq(mth, "bits_to_f32") && nargs >= 1 {
        let a = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_I64)
        if ml.terminated != 0 { return ml_const_f64_bits(mut ml, mut m, 0) }
        let f = mir_new_vreg(mut m, MT_F32)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_BITS_TO_F32, MT_F32, 0, f, a, -1, -1, 0)
        return f
    }
    if str.eq(mth, "f16_to_f32") && nargs >= 1 {
        let a = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_I64)
        if ml.terminated != 0 { return ml_const_f64_bits(mut ml, mut m, 0) }
        let f = mir_new_vreg(mut m, MT_F32)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F16_TO_F32, MT_F32, 0, f, a, -1, -1, 0)
        return f
    }
    if str.eq(mth, "f32_to_f16") && nargs >= 1 {
        let a = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_F32)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F32_TO_F16, MT_I64, 0, dst, a, -1, -1, 0)
        return dst
    }

    // Float Hardware Math
    if (str.eq(mth, "sqrt") || str.eq(mth, "fabs") || str.eq(mth, "floor") ||
        str.eq(mth, "ceil") || str.eq(mth, "round") || str.eq(mth, "trunc")) && nargs >= 1
    {
        let a = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_F64)
        if ml.terminated != 0 { return ml_const_f64_bits(mut ml, mut m, 0) }
        var op = MOP_FSQRT
        if str.eq(mth, "fabs") { op = MOP_FABS }
        else if str.eq(mth, "floor") { op = MOP_FFLOOR }
        else if str.eq(mth, "ceil") { op = MOP_FCEIL }
        else if str.eq(mth, "round") { op = MOP_FROUND }
        else if str.eq(mth, "trunc") { op = MOP_FTRUNC }
        let dst = mir_new_vreg(mut m, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, op, MT_F64, 0, dst, a, -1, -1, 0)
        return dst
    }
    if (str.eq(mth, "fmin") || str.eq(mth, "fmax")) && nargs >= 2 {
        let a = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_F64)
        if ml.terminated != 0 { return ml_const_f64_bits(mut ml, mut m, 0) }
        let b = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)]), MT_F64)
        if ml.terminated != 0 { return ml_const_f64_bits(mut ml, mut m, 0) }
        let op = if str.eq(mth, "fmin") { MOP_FMIN } else { MOP_FMAX }
        let dst = mir_new_vreg(mut m, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, op, MT_F64, 0, dst, a, b, -1, 0)
        return dst
    }
    if str.eq(mth, "fma") && nargs >= 3 {
        let a = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_F64)
        if ml.terminated != 0 { return ml_const_f64_bits(mut ml, mut m, 0) }
        let b = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)]), MT_F64)
        if ml.terminated != 0 { return ml_const_f64_bits(mut ml, mut m, 0) }
        let c = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 2)]), MT_F64)
        if ml.terminated != 0 { return ml_const_f64_bits(mut ml, mut m, 0) }
        let dst = mir_new_vreg(mut m, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_FFMA, MT_F64, 0, dst, a, b, c, 0)
        return dst
    }

    ml_error(mut ml, mut m, call_e, str.concat("unsupported __cpu.", mth))
}

fn ml_emit_rt_intrinsic(mut ml: MlCtx, mut m: MirMod, mth: str, av: Vec[i64]) -> i64 {
    // Hardware-accelerated bit/math/hint ops directly into MIR ops!
    if str.eq(mth, "math_ctz") && av.len() >= 1 {
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_CTZ, MT_I64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), -1, -1, 0)
        return dst
    }
    if str.eq(mth, "math_clz") && av.len() >= 1 {
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_CLZ, MT_I64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), -1, -1, 0)
        return dst
    }
    if str.eq(mth, "math_popcnt") && av.len() >= 1 {
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_POPCNT, MT_I64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), -1, -1, 0)
        return dst
    }
    if str.eq(mth, "math_rotl") && av.len() >= 2 {
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_ROTL, MT_I64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), ml_ensure_ty(mut ml, mut m, av[1], MT_I64), -1, 0)
        return dst
    }
    if str.eq(mth, "math_rotr") && av.len() >= 2 {
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_ROTR, MT_I64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), ml_ensure_ty(mut ml, mut m, av[1], MT_I64), -1, 0)
        return dst
    }
    if str.eq(mth, "math_saturating_add") && av.len() >= 2 {
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_SADD_SAT, MT_I64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), ml_ensure_ty(mut ml, mut m, av[1], MT_I64), -1, 0)
        return dst
    }
    if str.eq(mth, "math_saturating_sub") && av.len() >= 2 {
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_SSUB_SAT, MT_I64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), ml_ensure_ty(mut ml, mut m, av[1], MT_I64), -1, 0)
        return dst
    }
    if (str.eq(mth, "bits_bswap64") || str.eq(mth, "bits_bswap32") || str.eq(mth, "bits_bswap16")) && av.len() >= 1 {
        let sub = if str.eq(mth, "bits_bswap64") { 8 } else if str.eq(mth, "bits_bswap32") { 4 } else { 2 }
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_BSWAP, MT_I64, sub, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), -1, -1, 0)
        return dst
    }
    if (str.eq(mth, "bits_rotl32") || str.eq(mth, "bits_rotr32")) && av.len() == 2 {
        // Replicate the low word into both halves to obtain a 32-bit rotate
        // using the native 64-bit op, independent of the high 32 input bits.
        let mask = ml_const_i64(mut ml, mut m, 0xffffffff)
        let lo = ml_emit_compound_op(mut ml, mut m, AOP_BITAND, av[0], mask, 0)
        let hi = ml_emit_compound_op(mut ml, mut m, AOP_SHL, lo, ml_const_i64(mut ml, mut m, 32), 0)
        let x = ml_emit_compound_op(mut ml, mut m, AOP_BITOR, lo, hi, 0)
        let op = if str.eq(mth, "bits_rotl32") { MOP_ROTL } else { MOP_ROTR }
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, op, MT_I64, 0, dst, x, av[1], -1, 0)
        return ml_emit_compound_op(mut ml, mut m, AOP_BITAND, dst, mask, 0)
    }
    if str.eq(mth, "bits_lshr") && av.len() >= 2 {
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LSHR, MT_I64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), ml_ensure_ty(mut ml, mut m, av[1], MT_I64), -1, 0)
        return dst
    }
    if str.eq(mth, "bits_udiv") && av.len() >= 2 {
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_UDIV, MT_I64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), ml_ensure_ty(mut ml, mut m, av[1], MT_I64), -1, 0)
        return dst
    }
    if str.eq(mth, "bits_urem") && av.len() >= 2 {
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_UREM, MT_I64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), ml_ensure_ty(mut ml, mut m, av[1], MT_I64), -1, 0)
        return dst
    }
    if str.eq(mth, "bits_mul_u128_hi") && av.len() >= 2 {
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_MULHI_U, MT_I64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), ml_ensure_ty(mut ml, mut m, av[1], MT_I64), -1, 0)
        return dst
    }
    if (str.eq(mth, "bits_add_wrap") || str.eq(mth, "bits_sub_wrap") || str.eq(mth, "bits_mul_wrap")) && av.len() >= 2 {
        let op = if str.eq(mth, "bits_add_wrap") { MOP_ADD } else if str.eq(mth, "bits_sub_wrap") { MOP_SUB } else { MOP_MUL }
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, op, MT_I64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), ml_ensure_ty(mut ml, mut m, av[1], MT_I64), -1, 0)
        return dst
    }
    if (str.eq(mth, "bits_ult") || str.eq(mth, "bits_ule") || str.eq(mth, "bits_ugt") || str.eq(mth, "bits_uge")) && av.len() >= 2 {
        var cc = CC_ULT
        if str.eq(mth, "bits_ule") { cc = CC_ULE }
        else if str.eq(mth, "bits_ugt") { cc = CC_UGT }
        else if str.eq(mth, "bits_uge") { cc = CC_UGE }
        let dst = mir_new_vreg(mut m, MT_BOOL)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, cc, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), ml_ensure_ty(mut ml, mut m, av[1], MT_I64), -1, 0)
        return dst
    }
    if (str.eq(mth, "math_sqrt_f64") || str.eq(mth, "math_fabs_f64") || str.eq(mth, "math_floor_f64") ||
        str.eq(mth, "math_ceil_f64") || str.eq(mth, "math_round_f64")) && av.len() >= 1
    {
        var op = MOP_FSQRT
        if str.eq(mth, "math_fabs_f64") { op = MOP_FABS }
        else if str.eq(mth, "math_floor_f64") { op = MOP_FFLOOR }
        else if str.eq(mth, "math_ceil_f64") { op = MOP_FCEIL }
        else if str.eq(mth, "math_round_f64") { op = MOP_FROUND }
        let dst = mir_new_vreg(mut m, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, op, MT_F64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_F64), -1, -1, 0)
        return dst
    }
    if (str.eq(mth, "math_fmin_f64") || str.eq(mth, "math_fmax_f64")) && av.len() >= 2 {
        let op = if str.eq(mth, "math_fmin_f64") { MOP_FMIN } else { MOP_FMAX }
        let dst = mir_new_vreg(mut m, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, op, MT_F64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_F64), ml_ensure_ty(mut ml, mut m, av[1], MT_F64), -1, 0)
        return dst
    }
    if str.eq(mth, "math_fma_f64") && av.len() >= 3 {
        let dst = mir_new_vreg(mut m, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_FFMA, MT_F64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_F64), ml_ensure_ty(mut ml, mut m, av[1], MT_F64), ml_ensure_ty(mut ml, mut m, av[2], MT_F64), 0)
        return dst
    }
    if str.eq(mth, "math_f64_to_bits") && av.len() >= 1 {
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F64_TO_BITS, MT_I64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_F64), -1, -1, 0)
        return dst
    }
    if str.eq(mth, "math_f64_from_bits") && av.len() >= 1 {
        let dst = mir_new_vreg(mut m, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_BITS_TO_F64, MT_F64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), -1, -1, 0)
        return dst
    }
    if str.eq(mth, "math_f32_to_bits") && av.len() >= 1 {
        let dst = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F32_TO_BITS, MT_I64, 0, dst, ml_ensure_ty(mut ml, mut m, av[0], MT_F32), -1, -1, 0)
        return dst
    }
    if str.eq(mth, "math_f32_from_bits") && av.len() >= 1 {
        let f = mir_new_vreg(mut m, MT_F32)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_BITS_TO_F32, MT_F32, 0, f, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), -1, -1, 0)
        let d = mir_new_vreg(mut m, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F32_TO_F64, MT_F64, 0, d, f, -1, -1, 0)
        return d
    }
    if str.eq(mth, "math_f16_to_f32") && av.len() >= 1 {
        let f = mir_new_vreg(mut m, MT_F32)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F16_TO_F32, MT_F32, 0, f, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), -1, -1, 0)
        let d = mir_new_vreg(mut m, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_F32_TO_F64, MT_F64, 0, d, f, -1, -1, 0)
        return d
    }
    if (str.eq(mth, "hint_likely") || str.eq(mth, "hint_unlikely")) && av.len() == 1 {
        let cond = ml_to_bool(mut ml, mut m, av[0])
        let hint = if str.eq(mth, "hint_likely") { MH_LIKELY } else { MH_UNLIKELY }
        let result = mir_new_vreg(mut m, MT_BOOL)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_COPY, MT_BOOL, hint, result, cond, -1, -1, 0)
        return result
    }
    if str.eq(mth, "hint_assume") && av.len() == 1 {
        let cond = ml_to_bool(mut ml, mut m, av[0])
        let ok = mir_add_bb(mut m, ml.fid)
        let fail = mir_add_bb(mut m, ml.fid)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_BR, MT_VOID, MH_ASSUME, -1, cond, ok, fail, 0)
        ml.terminated = 1
        ml_switch_bb(mut ml, fail)
        ml_emit_trap(mut ml, mut m, "assumption_failed", "std.hint.assume received false")
        ml_switch_bb(mut ml, ok)
        return ml_const_i64(mut ml, mut m, 0)
    }
    if str.eq(mth, "hint_black_box") && av.len() == 1 {
        let input = ml_ensure_ty(mut ml, mut m, av[0], MT_I64)
        let result = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_BLACK_BOX, MT_I64, 0, result, input, -1, -1, 0)
        return result
    }
    if str.eq(mth, "hint_spin_loop") {
        let _ = mir_emit(mut m, ml.cur_bb, MOP_PAUSE, MT_VOID, 0, -1, -1, -1, -1, 0)
        return ml_const_i64(mut ml, mut m, 0)
    }
    if (str.eq(mth, "hint_prefetch_read") || str.eq(mth, "hint_prefetch_write") ||
        str.eq(mth, "hint_prefetch_vec_f32") || str.eq(mth, "hint_prefetch_vec_u32") ||
        str.eq(mth, "hint_prefetch_vec_i64")) && av.len() >= 2
    {
        let vp = ml_ensure_ty(mut ml, mut m, av[0], MT_PTR)
        let dp = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, dp, vp, -1, -1, 0)
        var sc: i64 = 1
        if str.eq(mth, "hint_prefetch_vec_f32") || str.eq(mth, "hint_prefetch_vec_u32") { sc = 4 }
        else if str.eq(mth, "hint_prefetch_vec_i64") { sc = 8 }
        let ep = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, dp, ml_ensure_ty(mut ml, mut m, av[1], MT_I64), sc, 0)
        let rw = if str.eq(mth, "hint_prefetch_write") { 1 } else { 0 }
        let _ = mir_emit(mut m, ml.cur_bb, MOP_PREFETCH, MT_VOID, rw, -1, ep, -1, -1, 0)
        return ml_const_i64(mut ml, mut m, 0)
    }

    // General `__rt.<name>(...)` -> resolves to `grace_<name>` in MirMod (or ext sym)!
    let rtk = rt_return_kind(mth)
    let rty = ml_lk_to_mty(rtk)
    var sym = str.concat("grace_", mth)
    if str.eq(mth, "http_request") { sym = "grace_http_client_request" }
    else if str.eq(mth, "http_url_encode") { sym = "grace_url_encode" }
    else if str.eq(mth, "http_url_decode") { sym = "grace_url_decode" }
    else if str.eq(mth, "net_tcp_connect") { sym = "grace_net_tcp_connect_raw" }
    else if str.eq(mth, "net_unix_connect") { sym = "grace_net_unix_connect_raw" }
    else if str.eq(mth, "net_tcp_listen") { sym = "grace_net_tcp_listen_raw" }
    else if str.eq(mth, "net_tcp_accept") { sym = "grace_net_tcp_accept_raw" }
    else if str.eq(mth, "cli_term_is_tty") { sym = "grace_term_is_tty" }
    else if str.eq(mth, "cli_term_width") { sym = "grace_term_width" }
    else if str.eq(mth, "cli_term_color_enabled") { sym = "grace_term_color_enabled" }
    else if str.eq(mth, "cli_ansi_wrap") { sym = "grace_ansi_wrap" }
    else if str.eq(mth, "cli_ansi_strip") { sym = "grace_ansi_strip" }
    else if str.eq(mth, "regex_is_match") { sym = "grace_re_is_match" }
    else if str.eq(mth, "regex_find") { sym = "grace_re_find" }
    else if str.eq(mth, "regex_replace_all") { sym = "grace_re_replace_all" }
    ml_emit_rt_call(mut ml, mut m, sym, rty, av)
}

// ===========================================================================
// 10. SIMD Lowering (`MOP_V*`)
// ===========================================================================

fn ml_emit_span_bounds_check(mut ml: MlCtx, mut m: MirMod, vp: i64, off: i64, need: i64, msg: str) {
    let lv = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, lv, vp, -1, -1, 8)
    let need_v = ml_const_i64(mut ml, mut m, need)
    let span = mir_add_bb(mut m, ml.fid)
    let ok_bb = mir_add_bb(mut m, ml.fid)
    let oob_bb = mir_add_bb(mut m, ml.fid)
    // Compare the start before subtracting, avoiding wrap at both ends.
    ml_emit_br_icmp(mut ml, mut m, CC_ULE, off, lv, span, oob_bb)
    ml_switch_bb(mut ml, span)
    let remain = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_SUB, MT_I64, 0, remain, lv, off, -1, 0)
    ml_emit_br_icmp(mut ml, mut m, CC_ULE, need_v, remain, ok_bb, oob_bb)
    ml_switch_bb(mut ml, oob_bb)
    ml_emit_trap(mut ml, mut m, "bounds_check", msg)
    ml_switch_bb(mut ml, ok_bb)
}

fn ml_emit_simd_splat(mut ml: MlCtx, mut m: MirMod, sk: i64, scalar_v: i64) -> i64 {
    if ml_is_pair(sk) {
        let v = ml_emit_simd_splat(mut ml, mut m, ml_half_kind(sk), scalar_v)
        return ml_pair(mut ml, mut m, v, v)
    }
    let vty = ml_lk_to_mty(sk)
    let vsub = ml_lk_to_vsub(sk)
    var sc = scalar_v
    if vsub == VSUB_F32X4 || vsub == VSUB_F32X8 { sc = ml_ensure_ty(mut ml, mut m, scalar_v, MT_F32) }
    else if vsub == VSUB_F64X2 || vsub == VSUB_F64X4 { sc = ml_ensure_ty(mut ml, mut m, scalar_v, MT_F64) }
    else { sc = ml_ensure_ty(mut ml, mut m, scalar_v, MT_I64) }
    let r = mir_new_vreg(mut m, vty)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_VSPLAT, vty, vsub, r, sc, -1, -1, 0)
    r
}

fn ml_emit_simd_binary(mut ml: MlCtx, mut m: MirMod, sk: i64, op_name: str, lhs: i64, rhs: i64) -> i64 {
    if ml_is_pair(sk) {
        let half = ml_half_kind(sk)
        let lo = ml_emit_simd_binary(mut ml, mut m, half, op_name, ml_half(mut ml, mut m, lhs, 0), ml_half(mut ml, mut m, rhs, 0))
        let hi = ml_emit_simd_binary(mut ml, mut m, half, op_name, ml_half(mut ml, mut m, lhs, 1), ml_half(mut ml, mut m, rhs, 1))
        return ml_pair(mut ml, mut m, lo, hi)
    }
    let vty = ml_lk_to_mty(sk)
    let vsub = ml_lk_to_vsub(sk)
    let is_u = lk_is_simd_unsigned(sk)

    if str.eq(op_name, "eq") || str.eq(op_name, "ne") || str.eq(op_name, "lt") ||
        str.eq(op_name, "le") || str.eq(op_name, "gt") || str.eq(op_name, "ge")
    {
        var cc = CC_EQ
        if str.eq(op_name, "ne") { cc = CC_NE }
        else if str.eq(op_name, "lt") { cc = if is_u { CC_ULT } else { CC_SLT } }
        else if str.eq(op_name, "le") { cc = if is_u { CC_ULE } else { CC_SLE } }
        else if str.eq(op_name, "gt") { cc = if is_u { CC_UGT } else { CC_SGT } }
        else if str.eq(op_name, "ge") { cc = if is_u { CC_UGE } else { CC_SGE } }
        let r = mir_new_vreg(mut m, vty)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VCMP, vty, vsub, r, lhs, rhs, -1, cc)
        return r
    }

    var mop = MOP_VADD
    if str.eq(op_name, "sub") || str.eq(op_name, "sat_sub") { mop = MOP_VSUB }
    else if str.eq(op_name, "mul") { mop = MOP_VMUL }
    else if str.eq(op_name, "div") { mop = MOP_VDIV }
    else if str.eq(op_name, "min") { mop = MOP_VMIN }
    else if str.eq(op_name, "max") { mop = MOP_VMAX }
    else if str.eq(op_name, "and") { mop = MOP_VAND }
    else if str.eq(op_name, "or") { mop = MOP_VOR }
    else if str.eq(op_name, "xor") { mop = MOP_VXOR }
    else if str.eq(op_name, "shl") { mop = MOP_VSHL }
    else if str.eq(op_name, "shr") { mop = MOP_VSHR }
    let r = mir_new_vreg(mut m, vty)
    let mode = if str.starts_with(op_name, "sat_") || (mop == MOP_VSHR && !is_u) { 1 } else { 0 }
    let _ = mir_emit(mut m, ml.cur_bb, mop, vty, vsub, r, lhs, rhs, -1, mode)
    r
}

fn ml_emit_simd_unary_not(mut ml: MlCtx, mut m: MirMod, sk: i64, val: i64) -> i64 {
    let vty = ml_lk_to_mty(sk)
    let vsub = ml_lk_to_vsub(sk)
    let ones = ml_emit_simd_splat(mut ml, mut m, sk, ml_const_i64(mut ml, mut m, -1))
    if ml_is_pair(sk) { return ml_emit_simd_binary(mut ml, mut m, sk, "xor", val, ones) }
    let r = mir_new_vreg(mut m, vty)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_VXOR, vty, vsub, r, val, ones, -1, 0)
    r
}

fn ml_emit_simd_static(mut ml: MlCtx, mut m: MirMod, sk: i64, mth: str, call_e: i64) -> i64 {
    let nargs = ast_clen(call_e)
    let vty = ml_lk_to_mty(sk)
    let vsub = ml_lk_to_vsub(sk)
    if str.eq(mth, "zero") {
        return ml_zero_val(mut ml, mut m, vty, vsub)
    }
    if str.eq(mth, "splat") && nargs >= 1 {
        let sv = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, vty, vsub) }
        return ml_emit_simd_splat(mut ml, mut m, sk, sv)
    }
    if (str.eq(mth, "load") || str.eq(mth, "load_vec") || str.eq(mth, "load_str")) && nargs >= 2 {
        let bv = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_PTR)
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, vty, vsub) }
        let ov = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)]), MT_I64)
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, vty, vsub) }
        if str.eq(mth, "load_str") {
            let ep = mir_new_vreg(mut m, MT_PTR)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, bv, ov, 1, 0)
            let r = mir_new_vreg(mut m, vty)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_VLOAD, vty, vsub, r, ep, -1, -1, 0)
            return r
        }
        let from_vec = str.eq(mth, "load_vec")
        let need = if from_vec { lk_simd_lanes(sk) } else { lk_simd_byte_width(sk) }
        if g_proved_bounds.contains(ast_span_key(call_e)) {
            ml.elided_bounds += 1
        } else {
            ml_emit_span_bounds_check(mut ml, mut m, bv, ov, need, "SIMD load out of bounds")
        }
        let dp = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, dp, bv, -1, -1, 0)
        let sc = if from_vec { lk_simd_elem_bytes(sk) } else { 1 }
        let ep = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, dp, ov, sc, 0)
        let r = mir_new_vreg(mut m, vty)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VLOAD, vty, vsub, r, ep, -1, -1, 0)
        return r
    }
    if (str.eq(mth, "load_i8") || str.eq(mth, "load_u8") || str.eq(mth, "load_i16") || str.eq(mth, "load_u16")) && nargs >= 2 {
        let bv = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_PTR)
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, vty, vsub) }
        let ov = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)]), MT_I64)
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, vty, vsub) }
        let eb = if str.eq(mth, "load_i16") || str.eq(mth, "load_u16") { 2 } else { 1 }
        let need = lk_simd_lanes(sk) * eb
        if g_proved_bounds.contains(ast_span_key(call_e)) {
            ml.elided_bounds += 1
        } else {
            ml_emit_span_bounds_check(mut ml, mut m, bv, ov, need, "SIMD widening load out of bounds")
        }
        let dp = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, dp, bv, -1, -1, 0)
        let ep = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, dp, ov, 1, 0)
        let raw = mir_new_vreg(mut m, if need <= 8 { MT_I64 } else { MT_V128 })
        if need <= 8 {
            let width = if need == 4 { MW_U32 } else { MW_I64 }
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, width, raw, ep, -1, -1, 0)
        } else {
            let _ = mir_emit(mut m, ml.cur_bb, MOP_VLOAD, MT_V128, VSUB_U8X16, raw, ep, -1, -1, 0)
        }
        let is_s = if str.eq(mth, "load_i8") || str.eq(mth, "load_i16") { 1 } else { 0 }
        let r = mir_new_vreg(mut m, vty)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VWIDEN, vty, vsub, r, raw, -1, -1, is_s | ((eb - 1) << 1))
        return r
    }
    if str.eq(mth, "pack_i32x8") && nargs >= 4 {
        let v0 = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)])
        let v1 = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 1)])
        let v2 = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 2)])
        let v3 = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 3)])
        if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, vty, vsub) }
        let p01 = mir_new_vreg(mut m, MT_V256)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VPACK, MT_V256, VSUB_I32X8, p01, v0, v1, -1, 0)
        let p23 = mir_new_vreg(mut m, MT_V256)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VPACK, MT_V256, VSUB_I32X8, p23, v2, v3, -1, 0)
        let r = mir_new_vreg(mut m, MT_V256)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VPACK, MT_V256, VSUB_U8X32, r, p01, p23, -1, 0)
        return r
    }
    ml_error(mut ml, mut m, call_e, str.concat("unsupported static SIMD ", mth))
}

fn ml_emit_simd_instance(mut ml: MlCtx, mut m: MirMod, rk: i64, rv: i64, mth: str, av: Vec[i64], ak: Vec[i64], call_e: i64) -> i64 {
    let vty = ml_lk_to_mty(rk)
    let vsub = ml_lk_to_vsub(rk)

    if lk_is_simd_mask(rk) {
        if str.eq(mth, "and") || str.eq(mth, "or") || str.eq(mth, "xor") {
            return ml_emit_simd_binary(mut ml, mut m, rk, mth, rv, av[0])
        }
        if str.eq(mth, "not") { return ml_emit_simd_unary_not(mut ml, mut m, rk, rv) }
        if str.eq(mth, "bitmask") || str.eq(mth, "movemask") {
            let r = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_VMOVEMASK, MT_I64, vsub, r, rv, -1, -1, 0)
            return r
        }
        if str.eq(mth, "any") || str.eq(mth, "none") {
            let bm = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_VMOVEMASK, MT_I64, vsub, bm, rv, -1, -1, 0)
            let z = ml_const_i64(mut ml, mut m, 0)
            let cc = if str.eq(mth, "any") { CC_NE } else { CC_EQ }
            let r = mir_new_vreg(mut m, MT_BOOL)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, cc, r, bm, z, -1, 0)
            return r
        }
        if str.eq(mth, "all") {
            let bm = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_VMOVEMASK, MT_I64, vsub, bm, rv, -1, -1, 0)
            let lanes = lk_simd_lanes(rk)
            let full_mask = ml_const_i64(mut ml, mut m, (1 << lanes) - 1)
            let r = mir_new_vreg(mut m, MT_BOOL)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_EQ, r, bm, full_mask, -1, 0)
            return r
        }
        if str.eq(mth, "count_ones") {
            let bm = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_VMOVEMASK, MT_I64, vsub, bm, rv, -1, -1, 0)
            let r = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_POPCNT, MT_I64, 0, r, bm, -1, -1, 0)
            return r
        }
        if str.eq(mth, "first_set") {
            let bm = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_VMOVEMASK, MT_I64, vsub, bm, rv, -1, -1, 0)
            let z = ml_const_i64(mut ml, mut m, 0)
            let isz = mir_new_vreg(mut m, MT_BOOL)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_EQ, isz, bm, z, -1, 0)
            let tz = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_CTZ, MT_I64, 0, tz, bm, -1, -1, 0)
            let neg1 = ml_const_i64(mut ml, mut m, -1)
            let r = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_SELECT, MT_I64, 0, r, isz, neg1, tz, 0)
            return r
        }
        if str.eq(mth, "select") && av.len() >= 2 {
            let rty = ml_lk_to_mty(ak[0])
            let rsub = ml_lk_to_vsub(ak[0])
            let r = mir_new_vreg(mut m, rty)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_VBLEND, rty, rsub, r, rv, av[0], av[1], 0)
            return r
        }
        return ml_error(mut ml, mut m, call_e, str.concat("unsupported SIMD mask method ", mth))
    }

    // SIMD vector instance methods
    if str.eq(mth, "eq") || str.eq(mth, "ne") || str.eq(mth, "lt") ||
        str.eq(mth, "le") || str.eq(mth, "gt") || str.eq(mth, "ge") ||
        str.eq(mth, "add") || str.eq(mth, "sub") || str.eq(mth, "mul") || str.eq(mth, "div") ||
        str.eq(mth, "and") || str.eq(mth, "or") || str.eq(mth, "xor") ||
        str.eq(mth, "min") || str.eq(mth, "max") || str.eq(mth, "sat_add") || str.eq(mth, "sat_sub") ||
        str.eq(mth, "shl") || str.eq(mth, "shr")
    {
        var rhs = av[0]
        if ak.len() > 0 && !lk_is_simd(ak[0]) { rhs = ml_emit_simd_splat(mut ml, mut m, rk, rhs) }
        return ml_emit_simd_binary(mut ml, mut m, rk, mth, rv, rhs)
    }
    if str.eq(mth, "not") { return ml_emit_simd_unary_not(mut ml, mut m, rk, rv) }
    if str.eq(mth, "fma") && av.len() >= 2 {
        var b = av[0]
        var c = av[1]
        if ak.len() > 0 && !lk_is_simd(ak[0]) { b = ml_emit_simd_splat(mut ml, mut m, rk, b) }
        if ak.len() > 1 && !lk_is_simd(ak[1]) { c = ml_emit_simd_splat(mut ml, mut m, rk, c) }
        let r = mir_new_vreg(mut m, vty)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VFMA, vty, vsub, r, rv, b, c, 0)
        return r
    }
    if str.eq(mth, "sqrt") || str.eq(mth, "abs") {
        let op = if str.eq(mth, "sqrt") { MOP_VSQRT } else { MOP_VABS }
        let r = mir_new_vreg(mut m, vty)
        let _ = mir_emit(mut m, ml.cur_bb, op, vty, vsub, r, rv, -1, -1, 0)
        return r
    }
    if str.eq(mth, "movemask") || str.eq(mth, "bitmask") {
        let r = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VMOVEMASK, MT_I64, vsub, r, rv, -1, -1, 0)
        return r
    }
    if str.eq(mth, "select") && av.len() >= 2 {
        let r = mir_new_vreg(mut m, vty)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VBLEND, vty, vsub, r, av[0], rv, av[1], 0)
        return r
    }
    if str.eq(mth, "shuffle") && av.len() >= 1 {
        var mask_imm: i64 = 0
        var b: i64 = -1
        if av.len() >= 2 {
            b = av[0]
            mask_imm = ml_eval_const_i64(mut ml, g_n_i0[ast_child(call_e, 1)])
        } else if ak.len() > 0 && lk_is_simd_vec(ak[0]) {
            b = av[0]
        } else {
            mask_imm = ml_eval_const_i64(mut ml, g_n_i0[ast_child(call_e, 0)])
        }
        let r = mir_new_vreg(mut m, vty)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VSHUF, vty, vsub, r, rv, b, -1, mask_imm)
        return r
    }
    if str.eq(mth, "as_i32x4") || str.eq(mth, "as_u8x16") || str.eq(mth, "as_i32x8") || str.eq(mth, "as_u8x32") {
        return rv
    }
    if str.eq(mth, "to_i32x8") || str.eq(mth, "to_f32x8") || str.eq(mth, "to_i32x4") || str.eq(mth, "to_f32x4") {
        let target = ml_lk_to_vsub(simd_method_ret_kind(rk, mth, LK_SCALAR))
        let r = mir_new_vreg(mut m, vty)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VWIDEN, vty, target, r, rv, -1, -1, 4)
        return r
    }
    if str.eq(mth, "concat") && rk == LK_F32X8 && av.len() == 1 { return ml_pair(mut ml, mut m, rv, av[0]) }
    if str.eq(mth, "concat") && rk == LK_U8X16 && av.len() == 1 {
        let r = mir_new_vreg(mut m, MT_V256)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VPACK, MT_V256, VSUB_U8X16, r, rv, av[0], -1, 0)
        return r
    }
    if str.eq(mth, "sum_i8") && rk == LK_U8X32 {
        let ones = ml_emit_simd_splat(mut ml, mut m, rk, ml_const_i64(mut ml, mut m, 1))
        let partial = mir_new_vreg(mut m, MT_V256)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VMADDWD, MT_V256, VSUB_I32X8, partial, rv, ones, -1, 0)
        let r = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VREDUCE, MT_I64, VSUB_I32X8, r, partial, -1, -1, 0)
        return r
    }
    if (str.eq(mth, "dot_i8") || str.eq(mth, "dot_u8_i8")) && av.len() >= 1 {
        let p = mir_new_vreg(mut m, MT_V256)
        let op1 = if str.eq(mth, "dot_u8_i8") { MOP_VMADDUBSW } else { MOP_VMADDWD }
        let _ = mir_emit(mut m, ml.cur_bb, op1, MT_V256, VSUB_I32X8, p, rv, av[0], -1, 0)
        let r = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VREDUCE, MT_I64, VSUB_I32X8, r, p, -1, -1, 0)
        return r
    }
    if (str.eq(mth, "dot_i8_vec16") || str.eq(mth, "dot_u8_i8_vec16")) && av.len() == 1 {
        let lhs = ml_alloc_slot(mut ml, mut m, 32, 32)
        let rhs = ml_alloc_slot(mut ml, mut m, 32, 32)
        ml_store_slot(mut ml, mut m, lhs, MT_V256, VSUB_U8X32, rv)
        ml_store_slot(mut ml, mut m, rhs, MT_V256, VSUB_U8X32, av[0])
        let dst = ml_alloc_slot(mut ml, mut m, 64, 32)
        let op = if str.eq(mth, "dot_i8_vec16") { MOP_VMADDWD } else { MOP_VMADDUBSW }
        var part = 0
        while part < 2 {
            let a = mir_new_vreg(mut m, MT_V128)
            let b = mir_new_vreg(mut m, MT_V128)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_VLOAD, MT_V128, VSUB_U8X16, a, lhs, -1, -1, 16 * part)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_VLOAD, MT_V128, VSUB_U8X16, b, rhs, -1, -1, 16 * part)
            let value = mir_new_vreg(mut m, MT_V256)
            let _ = mir_emit(mut m, ml.cur_bb, op, MT_V256, VSUB_I32X8, value, a, b, -1, 0)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_VSTORE, MT_VOID, VSUB_I32X8, -1, dst, value, -1, 32 * part)
            part += 1
        }
        return dst
    }
    if (str.eq(mth, "dot_i8_vec") || str.eq(mth, "dot_u8_i8_vec")) && av.len() >= 1 {
        let p = mir_new_vreg(mut m, MT_V256)
        let op1 = if str.eq(mth, "dot_u8_i8_vec") { MOP_VMADDUBSW } else { MOP_VMADDWD }
        let _ = mir_emit(mut m, ml.cur_bb, op1, MT_V256, VSUB_I32X8, p, rv, av[0], -1, 0)
        return p
    }
    if str.eq(mth, "reduce_add") || str.eq(mth, "reduce_min") || str.eq(mth, "reduce_max") {
        let rop = if str.eq(mth, "reduce_min") { 1 } else if str.eq(mth, "reduce_max") { 2 } else { 0 }
        let rty = if lk_is_simd_float(rk) { MT_F64 } else { MT_I64 }
        let r = mir_new_vreg(mut m, rty)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VREDUCE, rty, vsub, r, rv, -1, -1, rop)
        return r
    }
    if (str.eq(mth, "lane") || str.eq(mth, "with_lane")) && av.len() >= 1 {
        let index = g_n_i0[ast_child(call_e, 0)]
        let lanes = lk_simd_lanes(rk)
        if ml_is_const_int_expr(mut ml, index) {
            let idx = ml_eval_const_i64(mut ml, index)
            if idx < 0 || idx >= lanes { return ml_error(mut ml, mut m, call_e, "SIMD lane index out of bounds") }
        } else {
            // x86 extract/insert takes an immediate lane. Variable indices
            // instead address exactly one checked scalar in a vector spill.
            let ok = mir_add_bb(mut m, ml.fid)
            let bad = mir_add_bb(mut m, ml.fid)
            ml_emit_br_icmp(mut ml, mut m, CC_ULT, av[0], ml_const_i64(mut ml, mut m, lanes), ok, bad)
            ml_switch_bb(mut ml, bad)
            ml_emit_trap(mut ml, mut m, "index_oob", "SIMD lane index out of bounds")
            ml_switch_bb(mut ml, ok)
            let slot = ml_alloc_typed_slot(mut ml, mut m, vty)
            ml_store_slot(mut ml, mut m, slot, vty, vsub, rv)
            let width = lk_simd_elem_bytes(rk)
            let ptr = mir_new_vreg(mut m, MT_PTR)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ptr, slot, av[0], width, 0)
            var tag = if width == 1 { FT_U8 } else if width == 4 { FT_I32 } else { FT_I64 }
            if lk_is_simd_float(rk) { tag = if width == 4 { FT_F32 } else { FT_F64 } }
            if str.eq(mth, "lane") { return ml_emit_field_load(mut ml, mut m, ptr, 0, tag, LK_SCALAR) }
            ml_emit_field_store(mut ml, mut m, ptr, 0, tag, av[1])
            return ml_load_slot(mut ml, mut m, slot, vty, vsub)
        }
    }
    if str.eq(mth, "lane") && ast_clen(call_e) >= 1 {
        let idx = ml_eval_const_i64(mut ml, g_n_i0[ast_child(call_e, 0)])
        let rty = if lk_is_simd_float(rk) { MT_F64 } else { MT_I64 }
        let r = mir_new_vreg(mut m, rty)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VEXTRACT, rty, vsub, r, rv, -1, -1, idx)
        return r
    }
    if str.eq(mth, "with_lane") && ast_clen(call_e) >= 2 {
        let idx = ml_eval_const_i64(mut ml, g_n_i0[ast_child(call_e, 0)])
        var lv = av[1]
        if vsub == VSUB_F32X4 || vsub == VSUB_F32X8 { lv = ml_ensure_ty(mut ml, mut m, lv, MT_F32) }
        else if vsub == VSUB_F64X2 || vsub == VSUB_F64X4 { lv = ml_ensure_ty(mut ml, mut m, lv, MT_F64) }
        else { lv = ml_ensure_ty(mut ml, mut m, lv, MT_I64) }
        let r = mir_new_vreg(mut m, vty)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VINSERT, vty, vsub, r, rv, lv, -1, idx)
        return r
    }
    if (str.eq(mth, "store") || str.eq(mth, "store_vec")) && av.len() >= 2 {
        let to_vec = str.eq(mth, "store_vec")
        let bv = ml_ensure_ty(mut ml, mut m, av[0], MT_PTR)
        let ov = ml_ensure_ty(mut ml, mut m, av[1], MT_I64)
        let need = if to_vec { lk_simd_lanes(rk) } else { lk_simd_byte_width(rk) }
        if g_proved_bounds.contains(ast_span_key(call_e)) {
            ml.elided_bounds += 1
        } else {
            ml_emit_span_bounds_check(mut ml, mut m, bv, ov, need, "SIMD store out of bounds")
        }
        let dp = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, dp, bv, -1, -1, 0)
        let sc = if to_vec { lk_simd_elem_bytes(rk) } else { 1 }
        let ep = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, dp, ov, sc, 0)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VSTORE, MT_VOID, vsub, -1, ep, rv, -1, 0)
        return ml_const_i64(mut ml, mut m, 0)
    }
    ml_error(mut ml, mut m, call_e, str.concat("unsupported SIMD ", mth))
}

// ===========================================================================
// 11. Inline Vec / Flat Vec[T] / Bytes Fast Paths & Stdlib Dispatch
// ===========================================================================

fn ml_emit_index_addr(mut ml: MlCtx, mut m: MirMod, id: i64, base: i64, index: i64) -> i64 {
    let bk = ml_infer_expr_kind(mut ml, base)
    let is_byte = if lk_is_bytes(bk) { 1 } else { 0 }
    let bv = ml_emit_expr(mut ml, mut m, base)
    if ml.terminated != 0 { return -1 }
    let iv = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, index), MT_I64)
    if ml.terminated != 0 { return -1 }
    ml.idx_is_byte = is_byte
    let vp = ml_ensure_ty(mut ml, mut m, bv, MT_PTR)

    if g_proved_bounds.contains(ast_span_key(id)) {
        ml.elided_bounds += 1
    } else {
        let lv = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, lv, vp, -1, -1, 8)
        let ok_bb = mir_add_bb(mut m, ml.fid)
        let oob_bb = mir_add_bb(mut m, ml.fid)
        ml_emit_br_icmp(mut ml, mut m, CC_ULT, iv, lv, ok_bb, oob_bb)
        ml_switch_bb(mut ml, oob_bb)
        ml_emit_trap_oob(mut ml, mut m)
        ml_switch_bb(mut ml, ok_bb)
    }

    let dp = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, dp, vp, -1, -1, 0)
    let sc = if is_byte != 0 { 1 } else { 8 }
    let ep = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, dp, iv, sc, 0)
    ep
}

fn ml_emit_flat_vec_elem_ptr(mut ml: MlCtx, mut m: MirMod, id: i64, base: i64, index: i64, elem_sz: i64) -> i64 {
    let bv = ml_emit_expr(mut ml, mut m, base)
    if ml.terminated != 0 { return -1 }
    let iv = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, index), MT_I64)
    if ml.terminated != 0 { return -1 }
    let vp = ml_ensure_ty(mut ml, mut m, bv, MT_PTR)

    if g_proved_bounds.contains(ast_span_key(id)) {
        ml.elided_bounds += 1
    } else {
        let lv = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, lv, vp, -1, -1, 8)
        let ok_bb = mir_add_bb(mut m, ml.fid)
        let oob_bb = mir_add_bb(mut m, ml.fid)
        ml_emit_br_icmp(mut ml, mut m, CC_ULT, iv, lv, ok_bb, oob_bb)
        ml_switch_bb(mut ml, oob_bb)
        ml_emit_trap_oob(mut ml, mut m)
        ml_switch_bb(mut ml, ok_bb)
    }

    let dp = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, dp, vp, -1, -1, 0)
    if elem_sz == 1 || elem_sz == 2 || elem_sz == 4 || elem_sz == 8 {
        let ep = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, dp, iv, elem_sz, 0)
        return ep
    }
    let off = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_MUL, MT_I64, 0, off, iv, ml_const_i64(mut ml, mut m, elem_sz), -1, 0)
    let ep = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, dp, off, 1, 0)
    ep
}

fn ml_emit_flat_vec_alloc_slot(mut ml: MlCtx, mut m: MirMod, vp: i64, elem_sz: i64, out_len_slot: i64) -> i64 {
    let lv = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, lv, vp, -1, -1, 8)
    let cv = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, cv, vp, -1, -1, 16)
    let grow_bb = mir_add_bb(mut m, ml.fid)
    let ready_bb = mir_add_bb(mut m, ml.fid)
    ml_emit_br_icmp(mut ml, mut m, CC_EQ, lv, cv, grow_bb, ready_bb)

    ml_switch_bb(mut ml, grow_bb)
    let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_BUF_GROW, MT_VOID, vp, ml_const_i64(mut ml, mut m, elem_sz))
    ml_emit_jmp(mut ml, mut m, ready_bb)

    ml_switch_bb(mut ml, ready_bb)
    let dp = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, dp, vp, -1, -1, 0)
    var ep: i64 = -1
    if elem_sz == 1 || elem_sz == 2 || elem_sz == 4 || elem_sz == 8 {
        ep = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, dp, lv, elem_sz, 0)
    } else {
        let off = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_MUL, MT_I64, 0, off, lv, ml_const_i64(mut ml, mut m, elem_sz), -1, 0)
        ep = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, dp, off, 1, 0)
    }
    let nlen = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_ADD, MT_I64, 0, nlen, lv, ml_const_i64(mut ml, mut m, 1), -1, 0)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, vp, nlen, -1, 8)
    if out_len_slot >= 0 {
        ml_store_slot(mut ml, mut m, out_len_slot, MT_I64, 0, lv)
    }
    ep
}

fn ml_emit_flat_vec_method(mut ml: MlCtx, mut m: MirMod, rv: i64, ve: i64, msym: i64, call_e: i64) -> i64 {
    let vp = ml_ensure_ty(mut ml, mut m, rv, MT_PTR)
    let esz = ml_velem_size(ve)
    let nargs = ast_clen(call_e)
    if msym == SYM_LEN {
        let r = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, r, vp, -1, -1, 8)
        return r
    }
    if msym == MS_CAP {
        let r = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, r, vp, -1, -1, 16)
        return r
    }
    if msym == SYM_IS_EMPTY {
        let lv = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, lv, vp, -1, -1, 8)
        let r = mir_new_vreg(mut m, MT_BOOL)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_EQ, r, lv, ml_const_i64(mut ml, mut m, 0), -1, 0)
        return r
    }
    if msym == SYM_CLEAR {
        let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, vp, ml_const_i64(mut ml, mut m, 0), -1, 8)
        return ml_const_i64(mut ml, mut m, 0)
    }
    if msym == SYM_SET_LEN && nargs >= 1 {
        let nl = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let cv = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, cv, vp, -1, -1, 16)
        let ok_bb = mir_add_bb(mut m, ml.fid)
        let oob_bb = mir_add_bb(mut m, ml.fid)
        ml_emit_br_icmp(mut ml, mut m, CC_ULE, nl, cv, ok_bb, oob_bb)
        ml_switch_bb(mut ml, oob_bb)
        ml_emit_trap(mut ml, mut m, "bounds_check", "Vec.set_len exceeds capacity")
        ml_switch_bb(mut ml, ok_bb)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, vp, nl, -1, 8)
        return ml_const_i64(mut ml, mut m, 0)
    }
    if msym == MS_RESERVE && nargs >= 1 {
        let ex = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let _ = ml_emit_rt_call3(mut ml, mut m, ML_RT_BUF_RESERVE, MT_VOID, vp, ex, ml_const_i64(mut ml, mut m, esz))
        return ml_const_i64(mut ml, mut m, 0)
    }
    if msym == MS_RESIZE_ZEROED && nargs >= 1 {
        let nl = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(call_e, 0)]), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let _ = ml_emit_rt_call3(mut ml, mut m, ML_RT_BUF_RESIZE_ZEROED, MT_VOID, vp, nl, ml_const_i64(mut ml, mut m, esz))
        return ml_const_i64(mut ml, mut m, 0)
    }
    if msym == MS_PUSH_ZEROED {
        let idx_slot = ml_alloc_slot(mut ml, mut m, 8, 8)
        let ep = ml_emit_flat_vec_alloc_slot(mut ml, mut m, vp, esz, idx_slot)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_MEMSET, MT_VOID, 0, -1, ep, ml_const_i64(mut ml, mut m, 0), ml_const_i64(mut ml, mut m, esz), 0)
        return ml_load_slot(mut ml, mut m, idx_slot, MT_I64, 0)
    }
    if msym == SYM_PUSH && nargs >= 1 {
        let a0: i64 = g_n_i0[ast_child(call_e, 0)]
        if ml_velem_is_struct(ve) {
            if a0 >= 0 && g_n_kind[a0] == NK_STRUCT_LIT && !g_ml_struct_has_inline.contains(ml_resolve_struct_lit_sym(mut ml, a0)) {
                let ssym = ml_resolve_struct_lit_sym(mut ml, a0)
                let nf = ast_clen(a0)
                var vals = Vec[i64].with_capacity(nf)
                var offs = Vec[i64].with_capacity(nf)
                var tags = Vec[i64].with_capacity(nf)
                var fi: i64 = 0
                while fi < nf {
                    let f = ast_child(a0, fi)
                    let key = ml_pack2(ssym, g_n_sym0[f])
                    let fidx = g_ml_struct_fidx.get_or(key, fi)
                    offs.push(g_ml_struct_foff.get_or(key, fidx * 8))
                    tags.push(g_ml_struct_ftag.get_or(key, FT_I64))
                    vals.push(ml_emit_expr(mut ml, mut m, g_n_i0[f]))
                    if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
                    fi += 1
                }
                let ep = ml_emit_flat_vec_alloc_slot(mut ml, mut m, vp, esz, -1)
                fi = 0
                while fi < nf {
                    ml_emit_field_store(mut ml, mut m, ep, offs[fi], tags[fi], vals[fi])
                    fi += 1
                }
                return ml_const_i64(mut ml, mut m, 0)
            }
            let src_p = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, a0), MT_PTR)
            if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
            if a0 >= 0 && g_n_kind[a0] == NK_PATH {
                let ast_st = ml_infer_expr_stype(mut ml, a0)
                if ast_st > 0 && ml_struct_drop_sym_id(mut ml, ast_st) > 0 {
                    ml_null_local_drop_slot(mut ml, mut m, g_n_sym0[a0])
                }
            }
            let ep = ml_emit_flat_vec_alloc_slot(mut ml, mut m, vp, esz, -1)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_MEMCPY, MT_VOID, 0, -1, ep, src_p, ml_const_i64(mut ml, mut m, esz), 0)
            return ml_const_i64(mut ml, mut m, 0)
        }
        let xv = ml_emit_expr(mut ml, mut m, a0)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        let ep = ml_emit_flat_vec_alloc_slot(mut ml, mut m, vp, esz, -1)
        ml_emit_field_store(mut ml, mut m, ep, 0, ml_velem_ftag(ve), xv)
        return ml_const_i64(mut ml, mut m, 0)
    }
    if msym == SYM_POP {
        let elk = ml_velem_elem_lk(ve)
        let emty = if ml_velem_is_struct(ve) { MT_PTR } else { ml_lk_to_mty(elk) }
        let lv = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, lv, vp, -1, -1, 8)
        let ok_bb = mir_add_bb(mut m, ml.fid)
        let emp_bb = mir_add_bb(mut m, ml.fid)
        let end_bb = mir_add_bb(mut m, ml.fid)
        ml_emit_br_icmp(mut ml, mut m, CC_SGT, lv, ml_const_i64(mut ml, mut m, 0), ok_bb, emp_bb)

        ml_switch_bb(mut ml, emp_bb)
        let zv = ml_zero_val(mut ml, mut m, emty, 0)
        ml_emit_jmp(mut ml, mut m, end_bb)

        ml_switch_bb(mut ml, ok_bb)
        let nl = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_SUB, MT_I64, 0, nl, lv, ml_const_i64(mut ml, mut m, 1), -1, 0)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, vp, nl, -1, 8)
        let dp = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, dp, vp, -1, -1, 0)
        var ep: i64 = -1
        if esz == 1 || esz == 2 || esz == 4 || esz == 8 {
            ep = mir_new_vreg(mut m, MT_PTR)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, dp, nl, esz, 0)
        } else {
            let off = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_MUL, MT_I64, 0, off, nl, ml_const_i64(mut ml, mut m, esz), -1, 0)
            ep = mir_new_vreg(mut m, MT_PTR)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, dp, off, 1, 0)
        }
        var pv = ep
        if !ml_velem_is_struct(ve) {
            pv = ml_emit_field_load(mut ml, mut m, ep, 0, ml_velem_ftag(ve), elk)
        }
        pv = ml_ensure_ty(mut ml, mut m, pv, emty)
        ml_emit_jmp(mut ml, mut m, end_bb)

        ml_switch_bb(mut ml, end_bb)
        let res = mir_new_vreg(mut m, emty)
        ml_emit_phi2(mut ml, mut m, ml.cur_bb, emty, res, emp_bb, zv, ok_bb, pv)
        return res
    }
    ml_error(mut ml, mut m, call_e, str.concat("unsupported vector ", ml_sym_str(ml, msym)))
}

fn ml_emit_bytes_wide_load(mut ml: MlCtx, mut m: MirMod, rv: i64, off0: i64, width: i64, big_endian: bool, signed_ext: bool, is_float: bool, proved: bool) -> i64 {
    let vp = ml_ensure_ty(mut ml, mut m, rv, MT_PTR)
    let off = ml_ensure_ty(mut ml, mut m, off0, MT_I64)
    if !proved {
        ml_emit_span_bounds_check(mut ml, mut m, vp, off, width, "Bytes read out of bounds")
    }
    let dp = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, dp, vp, -1, -1, 0)
    let ep = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, dp, off, 1, 0)
    if is_float {
        if width == 4 {
            let f = mir_new_vreg(mut m, MT_F32)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_F32, MW_F32, f, ep, -1, -1, 0)
            let d = mir_new_vreg(mut m, MT_F64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_F32_TO_F64, MT_F64, 0, d, f, -1, -1, 0)
            return d
        }
        let d = mir_new_vreg(mut m, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_F64, MW_F64, d, ep, -1, -1, 0)
        return d
    }
    var mw = MW_I64
    if width == 2 { mw = if signed_ext { MW_I16 } else { MW_U16 } }
    else if width == 4 { mw = if signed_ext && !big_endian { MW_I32 } else { MW_U32 } }
    let raw = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, mw, raw, ep, -1, -1, 0)
    if big_endian {
        let sw = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_BSWAP, MT_I64, width, sw, raw, -1, -1, 0)
        return sw
    }
    raw
}

fn ml_emit_bytes_wide_store(mut ml: MlCtx, mut m: MirMod, rv: i64, off0: i64, val0: i64, width: i64, big_endian: bool, is_float: bool, proved: bool) -> i64 {
    let vp = ml_ensure_ty(mut ml, mut m, rv, MT_PTR)
    let off = ml_ensure_ty(mut ml, mut m, off0, MT_I64)
    if !proved {
        ml_emit_span_bounds_check(mut ml, mut m, vp, off, width, "Bytes write out of bounds")
    }
    let dp = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, dp, vp, -1, -1, 0)
    let ep = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, dp, off, 1, 0)
    if is_float {
        if width == 4 {
            let f = ml_ensure_ty(mut ml, mut m, val0, MT_F32)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_F32, -1, ep, f, -1, 0)
            return ml_const_i64(mut ml, mut m, 0)
        }
        let d = ml_ensure_ty(mut ml, mut m, val0, MT_F64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_F64, -1, ep, d, -1, 0)
        return ml_const_i64(mut ml, mut m, 0)
    }
    var val = ml_ensure_ty(mut ml, mut m, val0, MT_I64)
    if big_endian {
        let sw = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_BSWAP, MT_I64, width, sw, val, -1, -1, 0)
        val = sw
    }
    var mw = MW_I64
    if width == 2 { mw = MW_U16 }
    else if width == 4 { mw = MW_U32 }
    let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, mw, -1, ep, val, -1, 0)
    ml_const_i64(mut ml, mut m, 0)
}

fn ml_try_stack_unbox(mut ml: MlCtx, mut m: MirMod, var_sym: i64, init_e: i64, decl_velem: i64) -> i64 {
    ml.su_velem = 0
    if ml_ret_var_has(mut ml, var_sym) || ml_no_unbox_has(mut ml, var_sym) || init_e < 0 || g_n_kind[init_e] != NK_METHOD_CALL { return -1 }
    let r: i64 = g_n_i0[init_e]
    let msym: i64 = g_n_sym0[init_e]
    if msym != SYM_NEW && msym != SYM_WITH_CAPACITY && msym != SYM_ZEROED { return -1 }

    var ve = ml_velem_from_ctor_recv(mut ml, r)
    var is_vec_ctor = ve != 0
    if !is_vec_ctor && r >= 0 && g_n_kind[r] == NK_INDEX {
        let b: i64 = g_n_i0[r]
        if b >= 0 && g_n_kind[b] == NK_PATH && g_n_sym0[b] == SYM_VEC { is_vec_ctor = true }
    }
    if !is_vec_ctor && r >= 0 && g_n_kind[r] == NK_PATH && g_n_sym0[r] == SYM_VEC {
        is_vec_ctor = true
        if decl_velem != 0 { ve = decl_velem }
    }
    if is_vec_ctor {
        let hdr = ml_alloc_slot(mut ml, mut m, 24, 8)
        if ve != 0 {
            let esz = ml_velem_size(ve)
            if msym == SYM_NEW {
                let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_BYTES_INIT, MT_VOID, hdr)
            } else {
                let nval = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(init_e, 0)]), MT_I64)
                let sym = if msym == SYM_WITH_CAPACITY { ML_RT_BUF_INIT_CAP } else { ML_RT_BUF_INIT_ZEROED }
                let _ = ml_emit_rt_call3(mut ml, mut m, sym, MT_VOID, hdr, nval, ml_const_i64(mut ml, mut m, esz))
            }
            let slot = ml_alloc_slot(mut ml, mut m, 8, 8)
            ml_store_slot(mut ml, mut m, slot, MT_PTR, 0, hdr)
            ml.su_kind = LK_STACK_FLAT_VEC
            ml.su_velem = ve
            return slot
        }
        if msym == SYM_NEW {
            let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_VEC_INIT, MT_VOID, hdr)
        } else {
            let nval = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(init_e, 0)]), MT_I64)
            let sym = if msym == SYM_WITH_CAPACITY { ML_RT_VEC_INIT_CAP } else { ML_RT_VEC_INIT_ZEROED }
            let _ = ml_emit_rt_call2(mut ml, mut m, sym, MT_VOID, hdr, nval)
        }
        let slot = ml_alloc_slot(mut ml, mut m, 8, 8)
        ml_store_slot(mut ml, mut m, slot, MT_PTR, 0, hdr)
        ml.su_kind = LK_STACK_VEC
        return slot
    }
    if r >= 0 && g_n_kind[r] == NK_PATH && g_n_sym0[r] == SYM_BYTES {
        let hdr = ml_alloc_slot(mut ml, mut m, 24, 8)
        if msym == SYM_NEW {
            let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_BYTES_INIT, MT_VOID, hdr)
        } else {
            let nval = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(init_e, 0)]), MT_I64)
            let sym = if msym == SYM_WITH_CAPACITY { ML_RT_BYTES_INIT_CAP } else { ML_RT_BYTES_INIT_ZEROED }
            let _ = ml_emit_rt_call2(mut ml, mut m, sym, MT_VOID, hdr, nval)
        }
        let slot = ml_alloc_slot(mut ml, mut m, 8, 8)
        ml_store_slot(mut ml, mut m, slot, MT_PTR, 0, hdr)
        ml.su_kind = LK_STACK_BYTES
        return slot
    }
    -1
}

fn ml_inst_rt_sym(mut ml: MlCtx, rk: i64, pfx: str, msym: i64) -> i64 {
    let k = ml_pack2(rk, msym)
    let ex = ml.inst_rt_cache.get_or(k, 0)
    if ex > 0 { return ex }
    let sid = ml_intern_local(mut ml, str.concat(pfx, ml_sym_str(ml, msym)))
    ml.inst_rt_cache.insert(k, sid)
    sid
}

fn ml_emit_static_stdlib_sym(mut ml: MlCtx, mut m: MirMod, typ_sym: i64, msym: i64, av: Vec[i64]) -> i64 {
    if typ_sym == SYM_RT { return ml_emit_rt_intrinsic(mut ml, mut m, ml_sym_str(ml, msym), av) }
    let ck = ml_pack2(typ_sym, msym)
    let cached = ml.static_rt_cache.get_or(ck, 0)
    if cached > 0 {
        return ml_emit_rt_call_sym(mut ml, mut m, cached, MT_PTR, av)
    }
    let typ = ml_sym_str(ml, typ_sym)
    let method = ml_sym_str(ml, msym)
    var rsym: i64 = 0
    if typ_sym == SYM_VEC {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_vec_new") }
        else if msym == SYM_WITH_CAPACITY { rsym = ML_RT_VEC_WITH_CAP }
        else if msym == SYM_ZEROED { rsym = ml_intern_local(mut ml, "grace_vec_zeroed") }
    } else if typ_sym == SYM_BYTES {
        if msym == SYM_NEW { rsym = ML_RT_BYTES_NEW }
        else if msym == SYM_WITH_CAPACITY { rsym = ml_intern_local(mut ml, "grace_bytes_with_capacity") }
        else if msym == SYM_ZEROED { rsym = ml_intern_local(mut ml, "grace_bytes_zeroed") }
        else if msym == MS_FROM_STR { rsym = ml_intern_local(mut ml, "grace_bytes_from_str") }
    } else if typ_sym == SYM_ARENA {
        if msym == SYM_NEW { return ml_emit_rt_call0(mut ml, mut m, ml_intern_local(mut ml, "grace_arena_new"), MT_PTR) }
        if msym == SYM_WITH_CAPACITY { return ml_emit_rt_call_sym(mut ml, mut m, ml_intern_local(mut ml, "grace_arena_with_capacity"), MT_PTR, av) }
    } else if str.eq(typ, "HashMap") {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_map_new") }
        else if msym == SYM_WITH_CAPACITY { rsym = ml_intern_local(mut ml, "grace_map_with_capacity") }
    } else if str.eq(typ, "SecureMap") {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_smap_new") }
        else if msym == SYM_WITH_CAPACITY { rsym = ml_intern_local(mut ml, "grace_smap_with_capacity") }
    } else if str.eq(typ, "HashSet") {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_set_new") }
        else if msym == SYM_WITH_CAPACITY { rsym = ml_intern_local(mut ml, "grace_set_with_capacity") }
    } else if str.eq(typ, "StrMap") {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_strmap_new") }
        else if msym == SYM_WITH_CAPACITY { rsym = ml_intern_local(mut ml, "grace_strmap_with_capacity") }
    } else if str.eq(typ, "BitSet") {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_bitset_new") }
    } else if str.eq(typ, "Deque") {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_deque_new") }
        else if msym == SYM_WITH_CAPACITY { rsym = ml_intern_local(mut ml, "grace_deque_with_capacity") }
    } else if str.eq(typ, "BinaryHeap") {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_heap_new") }
        else if msym == SYM_WITH_CAPACITY { rsym = ml_intern_local(mut ml, "grace_heap_with_capacity") }
    } else if typ_sym == SYM_SB {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_sb_new") }
        else if msym == SYM_WITH_CAPACITY { rsym = ML_RT_SB_WITH_CAP }
    } else if typ_sym == SYM_STRVEC {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_strvec_new") }
        else if msym == SYM_WITH_CAPACITY { rsym = ML_RT_STRVEC_WITH_CAP }
    } else if str.eq(typ, "Html") {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_html_new") }
        else if msym == SYM_WITH_CAPACITY { rsym = ML_RT_HTML_WITH_CAP }
    } else if typ_sym == MS_HTTP_SERVER {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_http_new") }
    } else if typ_sym == SYM_JSONDOC {
        if msym == SYM_PARSE { rsym = ml_intern_local(mut ml, "grace_json_parse") }
    } else if str.eq(typ, "JsonBuilder") {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_jb_new") }
        else if msym == SYM_WITH_CAPACITY { rsym = ml_intern_local(mut ml, "grace_jb_with_capacity") }
    } else if str.eq(typ, "Dict") {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_dict_new") }
        else if msym == SYM_WITH_CAPACITY { rsym = ml_intern_local(mut ml, "grace_dict_with_capacity") }
    } else if str.eq(typ, "Regex") {
        if str.eq(method, "compile") { rsym = ml_intern_local(mut ml, "grace_regex_compile") }
    } else if str.eq(typ, "Cli") {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_cli_new") }
    } else if typ_sym == SYM_RESPONSE {
        let sym = ml_intern_local(mut ml, str.concat("grace_http_resp_", method))
        if av.len() == 1 && (str.eq(method, "html") || str.eq(method, "text") || str.eq(method, "json")) {
            return ml_emit_rt_call2(mut ml, mut m, sym, MT_PTR, ml_const_i64(mut ml, mut m, 200), av[0])
        } else if av.len() == 1 && str.eq(method, "redirect") {
            return ml_emit_rt_call2(mut ml, mut m, sym, MT_PTR, av[0], ml_const_i64(mut ml, mut m, 302))
        } else if av.len() == 0 && str.eq(method, "empty") {
            return ml_emit_rt_call1(mut ml, mut m, sym, MT_PTR, ml_const_i64(mut ml, mut m, 204))
        } else { return ml_emit_rt_call_sym(mut ml, mut m, sym, MT_PTR, av) }
    } else if str.eq(typ, "Rng") {
        if str.eq(method, "seeded") { rsym = ml_intern_local(mut ml, "grace_rng_seeded") }
    } else if str.eq(typ, "AtomicI64") {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_atomic_new") }
    } else if str.eq(typ, "EventLoop") {
        if msym == SYM_NEW { rsym = ml_intern_local(mut ml, "grace_evloop_new") }
        else if str.eq(method, "with_backend") { rsym = ml_intern_local(mut ml, "grace_evloop_with_backend") }
    } else if str.eq(typ, "Clock") {
        if str.eq(method, "now") { return ml_emit_rt_call0(mut ml, mut m, ml_intern_local(mut ml, "grace_clock_now_ns"), MT_I64) }
    } else if typ_sym == SYM_TASK {
        if str.eq(method, "sleep") { let _ = ml_emit_rt_call_sym(mut ml, mut m, ml_intern_local(mut ml, "grace_task_sleep_ns"), MT_VOID, av); return ml_const_i64(mut ml, mut m, 0) }
    }
    if rsym > 0 {
        ml.static_rt_cache.insert(ck, rsym)
        return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_PTR, av)
    }
    -1
}

fn ml_prep_inst_args(mut ml: MlCtx, vp: i64, av: Vec[i64]) {
    ml.tmp_args.clear()
    ml.tmp_args.push(vp)
    var i: i64 = 0
    let n = av.len()
    while i < n { ml.tmp_args.push(av[i]); i += 1 }
}

fn ml_emit_instance_stdlib_sym(mut ml: MlCtx, mut m: MirMod, rk: i64, rv: i64, msym: i64, av: Vec[i64]) -> i64 {
    let vp = ml_ensure_ty(mut ml, mut m, rv, MT_PTR)

    // Inline fast paths for Vec (zero scratch alloc!)
    if lk_is_vec(rk) {
        if msym == SYM_PUSH && av.len() >= 1 {
            let val = ml_ensure_ty(mut ml, mut m, av[0], MT_I64)
            let lv = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, lv, vp, -1, -1, 8)
            let cv = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, cv, vp, -1, -1, 16)
            let grow_bb = mir_add_bb(mut m, ml.fid)
            let fast_bb = mir_add_bb(mut m, ml.fid)
            let done_bb = mir_add_bb(mut m, ml.fid)
            ml_emit_br_icmp(mut ml, mut m, CC_EQ, lv, cv, grow_bb, fast_bb)

            ml_switch_bb(mut ml, grow_bb)
            let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_VEC_GROW, MT_VOID, vp, val)
            ml_emit_jmp(mut ml, mut m, done_bb)

            ml_switch_bb(mut ml, fast_bb)
            let dp = mir_new_vreg(mut m, MT_PTR)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, dp, vp, -1, -1, 0)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE_IDX, MT_VOID, mir_pack_store_idx_sub(MW_I64, 8), -1, dp, lv, val, 0)
            let nlen = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_ADD, MT_I64, 0, nlen, lv, ml_const_i64(mut ml, mut m, 1), -1, 0)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, vp, nlen, -1, 8)
            ml_emit_jmp(mut ml, mut m, done_bb)

            ml_switch_bb(mut ml, done_bb)
            return ml_const_i64(mut ml, mut m, 0)
        }
        if msym == SYM_LEN {
            let r = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, r, vp, -1, -1, 8)
            return r
        }
        if msym == MS_CAP {
            let r = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, r, vp, -1, -1, 16)
            return r
        }
        if msym == SYM_IS_EMPTY {
            let lv = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, lv, vp, -1, -1, 8)
            let r = mir_new_vreg(mut m, MT_BOOL)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_EQ, r, lv, ml_const_i64(mut ml, mut m, 0), -1, 0)
            return r
        }
        if msym == MS_RESERVE && av.len() >= 1 {
            let _ = ml_emit_rt_call3(mut ml, mut m, ML_RT_BUF_RESERVE, MT_VOID, vp, ml_ensure_ty(mut ml, mut m, av[0], MT_I64), ml_const_i64(mut ml, mut m, 8))
            return ml_const_i64(mut ml, mut m, 0)
        }
        if msym == SYM_POP {
            ml_prep_inst_args(mut ml, vp, av)
            return ml_emit_rt_call_sym(mut ml, mut m, ML_RT_VEC_POP, MT_I64, ml.tmp_args)
        }
        if msym == SYM_CLEAR {
            ml_prep_inst_args(mut ml, vp, av)
            let _ = ml_emit_rt_call_sym(mut ml, mut m, ML_RT_VEC_CLEAR, MT_VOID, ml.tmp_args)
            return ml_const_i64(mut ml, mut m, 0)
        }
        return -1
    } else if lk_is_bytes(rk) {
        if (msym == SYM_PUSH || msym == MS_PUSH_BYTE) && av.len() >= 1 {
            let val = ml_ensure_ty(mut ml, mut m, av[0], MT_I64)
            let lv = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, lv, vp, -1, -1, 8)
            let cv = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, cv, vp, -1, -1, 16)
            let grow_bb = mir_add_bb(mut m, ml.fid)
            let fast_bb = mir_add_bb(mut m, ml.fid)
            let done_bb = mir_add_bb(mut m, ml.fid)
            ml_emit_br_icmp(mut ml, mut m, CC_EQ, lv, cv, grow_bb, fast_bb)

            ml_switch_bb(mut ml, grow_bb)
            let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_BYTES_GROW, MT_VOID, vp, val)
            ml_emit_jmp(mut ml, mut m, done_bb)

            ml_switch_bb(mut ml, fast_bb)
            let dp = mir_new_vreg(mut m, MT_PTR)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, dp, vp, -1, -1, 0)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE_IDX, MT_VOID, mir_pack_store_idx_sub(MW_U8, 1), -1, dp, lv, val, 0)
            let nlen = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_ADD, MT_I64, 0, nlen, lv, ml_const_i64(mut ml, mut m, 1), -1, 0)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, vp, nlen, -1, 8)
            ml_emit_jmp(mut ml, mut m, done_bb)

            ml_switch_bb(mut ml, done_bb)
            return ml_const_i64(mut ml, mut m, 0)
        }
        if msym == SYM_LEN {
            let r = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, r, vp, -1, -1, 8)
            return r
        }
        if msym == MS_CAP {
            let r = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, r, vp, -1, -1, 16)
            return r
        }
        if msym == SYM_IS_EMPTY {
            let lv = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, lv, vp, -1, -1, 8)
            let r = mir_new_vreg(mut m, MT_BOOL)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_EQ, r, lv, ml_const_i64(mut ml, mut m, 0), -1, 0)
            return r
        }
        ml_prep_inst_args(mut ml, vp, av)
        let rsym = ml_inst_rt_sym(mut ml, LK_BYTES, "grace_bytes_", msym)
        if msym == SYM_SLICE_STR || msym == SYM_TO_STR || msym == SYM_SLICE_COPY {
            return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_PTR, ml.tmp_args)
        }
        if (ml_mth_fl(msym) & MF_BYTES_I64_MTH) != 0 {
            return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_I64, ml.tmp_args)
        }
        let _ = ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_VOID, ml.tmp_args)
        return ml_const_i64(mut ml, mut m, 0)
    }

    ml_prep_inst_args(mut ml, vp, av)

    if rk == LK_HASHMAP {
        if msym == MS_INSERT || msym == SYM_CLEAR {
            let _ = ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_map_", msym), MT_VOID, ml.tmp_args)
            return ml_const_i64(mut ml, mut m, 0)
        }
        if msym == SYM_IS_EMPTY {
            let l = ml_emit_rt_call_sym(mut ml, mut m, ML_RT_MAP_LEN, MT_I64, ml.tmp_args)
            let r = mir_new_vreg(mut m, MT_BOOL)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_EQ, r, l, ml_const_i64(mut ml, mut m, 0), -1, 0)
            return r
        }
        return ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_map_", msym), MT_I64, ml.tmp_args)
    } else if rk == LK_HASHSET {
        if msym == SYM_CLEAR {
            let _ = ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_set_", msym), MT_VOID, ml.tmp_args)
            return ml_const_i64(mut ml, mut m, 0)
        }
        return ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_set_", msym), MT_I64, ml.tmp_args)
    } else if rk == LK_STRMAP {
        if msym == MS_INSERT || msym == SYM_CLEAR {
            let _ = ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_strmap_", msym), MT_VOID, ml.tmp_args)
            return ml_const_i64(mut ml, mut m, 0)
        }
        return ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_strmap_", msym), MT_I64, ml.tmp_args)
    } else if rk == LK_BITSET {
        let method = ml_sym_str(ml, msym)
        let rsym = ml_inst_rt_sym(mut ml, rk, "grace_bitset_", msym)
        if str.eq(method, "test") || str.eq(method, "count") || str.eq(method, "next_set") {
            return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_I64, ml.tmp_args)
        }
        let _ = ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_VOID, ml.tmp_args)
        return ml_const_i64(mut ml, mut m, 0)
    } else if rk == LK_DEQUE {
        let method = ml_sym_str(ml, msym)
        let rsym = ml_inst_rt_sym(mut ml, rk, "grace_deque_", msym)
        if str.eq(method, "push_back") || str.eq(method, "push_front") || msym == SYM_CLEAR {
            let _ = ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_VOID, ml.tmp_args)
            return ml_const_i64(mut ml, mut m, 0)
        }
        return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_I64, ml.tmp_args)
    } else if rk == LK_HEAP {
        let rsym = ml_inst_rt_sym(mut ml, rk, "grace_heap_", msym)
        if msym == SYM_PUSH || msym == SYM_CLEAR {
            let _ = ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_VOID, ml.tmp_args)
            return ml_const_i64(mut ml, mut m, 0)
        }
        return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_I64, ml.tmp_args)
    } else if rk == LK_SB {
        if msym == SYM_FINISH { return ml_emit_rt_call_sym(mut ml, mut m, ML_RT_SB_FINISH, MT_PTR, ml.tmp_args) }
        if msym == SYM_LEN { return ml_emit_rt_call_sym(mut ml, mut m, ML_RT_SB_LEN, MT_I64, ml.tmp_args) }
        let rsym = ml_inst_rt_sym(mut ml, rk, "grace_sb_", msym)
        if rsym == ML_RT_SB_CAP { return ml_emit_rt_call_sym(mut ml, mut m, ML_RT_SB_CAP, MT_I64, ml.tmp_args) }
        if rsym == ML_RT_SB_PUSH_F64 && ml.tmp_args.len() >= 2 {
            ml.tmp_args[1] = ml_ensure_ty(mut ml, mut m, ml_to_f64_numeric(mut ml, mut m, ml.tmp_args[1], LK_FLOAT), MT_I64)
        }
        let _ = ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_VOID, ml.tmp_args)
        return ml_const_i64(mut ml, mut m, 0)
    } else if rk == LK_STRVEC {
        if msym == SYM_GET { return ml_emit_rt_call_sym(mut ml, mut m, ML_RT_STRVEC_GET, MT_PTR, ml.tmp_args) }
        if msym == SYM_PUSH {
            let _ = ml_emit_rt_call_sym(mut ml, mut m, ML_RT_STRVEC_PUSH, MT_VOID, ml.tmp_args)
            return ml_const_i64(mut ml, mut m, 0)
        }
        if msym == SYM_LEN { return ml_emit_rt_call_sym(mut ml, mut m, ML_RT_STRVEC_LEN, MT_I64, ml.tmp_args) }
        if msym == SYM_POP || msym == SYM_JOIN {
            return ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_strvec_", msym), MT_PTR, ml.tmp_args)
        }
        if msym == SYM_IS_EMPTY {
            let l = ml_emit_rt_call_sym(mut ml, mut m, ML_RT_STRVEC_LEN, MT_I64, ml.tmp_args)
            let r = mir_new_vreg(mut m, MT_BOOL)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_EQ, r, l, ml_const_i64(mut ml, mut m, 0), -1, 0)
            return r
        }
        let _ = ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_strvec_", msym), MT_VOID, ml.tmp_args)
        return ml_const_i64(mut ml, mut m, 0)
    } else if rk == LK_DICT {
        let rsym = ml_inst_rt_sym(mut ml, rk, "grace_dict_", msym)
        if msym == SYM_GET || msym == SYM_GET_OR || msym == SYM_KEYS {
            return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_PTR, ml.tmp_args)
        }
        if msym == SYM_SET || msym == SYM_CLEAR {
            let _ = ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_VOID, ml.tmp_args)
            return ml_const_i64(mut ml, mut m, 0)
        }
        return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_I64, ml.tmp_args)
    } else if rk == LK_CLI {
        let is_str = msym == SYM_GET || msym == SYM_POS || msym == SYM_SUBCOMMAND || msym == SYM_HELP_TEXT
        let rty = if is_str { MT_PTR } else if msym == SYM_GET_F64 { MT_F64 } else { MT_I64 }
        return ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_cli_", msym), rty, ml.tmp_args)
    } else if rk == LK_HTTP {
        let method = ml_sym_str(ml, msym)
        if av.len() == 2 && (str.eq(method, "get") || str.eq(method, "post") || str.eq(method, "put") ||
            str.eq(method, "patch") || str.eq(method, "delete") || str.eq(method, "any")) {
            let mstr = ml_const_str(mut ml, mut m, if str.eq(method, "any") { "*" } else { method.to_upper() })
            return ml_emit_rt_call4(mut ml, mut m, ml_intern_local(mut ml, "grace_http_route"), MT_I64, vp, mstr, av[0], av[1])
        }
        return ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_http_", msym), MT_I64, ml.tmp_args)
    } else if rk == LK_HTTP_REQ {
        let ty = if msym == SYM_QUERY_I64 { MT_I64 } else { MT_PTR }
        return ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_http_req_", msym), ty, ml.tmp_args)
    } else if rk == LK_HTTP_RESP {
        let rsym = if msym == SYM_STATUS { ml_intern_local(mut ml, "grace_http_resp_set_status") } else { ml_inst_rt_sym(mut ml, rk, "grace_http_resp_", msym) }
        return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_PTR, ml.tmp_args)
    } else if rk == LK_HTTP_CLIENT_RESP {
        let ty = if msym == SYM_STATUS || msym == SYM_OK { MT_I64 } else { MT_PTR }
        return ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_http_cresp_", msym), ty, ml.tmp_args)
    } else if rk == LK_HTML {
        if msym == SYM_FINISH { return ml_emit_rt_call_sym(mut ml, mut m, ML_RT_HTML_FINISH, MT_PTR, ml.tmp_args) }
        if msym == SYM_LEN { return ml_emit_rt_call_sym(mut ml, mut m, ml_intern_local(mut ml, "grace_html_len"), MT_I64, ml.tmp_args) }
        let _ = ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_html_", msym), MT_VOID, ml.tmp_args)
        return ml_const_i64(mut ml, mut m, 0)
    } else if rk == LK_UINODE {
        if msym == SYM_PROP_F64 && av.len() == 2 {
            ml.tmp_args[2] = ml_to_f64_numeric(mut ml, mut m, av[1], LK_SCALAR)
            return ml_emit_rt_call_sym(mut ml, mut m, ML_RT_UI_PROP_F64, MT_F64, ml.tmp_args)
        }
        let method = ml_sym_str(ml, msym)
        let rsym = ml_inst_rt_sym(mut ml, rk, "grace_ui_", msym)
        if msym == SYM_HAS_PROP || str.eq(method, "child_count") || str.eq(method, "diff_count") {
            return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_I64, ml.tmp_args)
        }
        return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_PTR, ml.tmp_args)
    } else if rk == LK_JSON {
        let rsym = ml_inst_rt_sym(mut ml, rk, "grace_json_", msym)
        let jm = ml_sym_str(ml, msym)
        if msym == SYM_GET_STR || msym == SYM_GET_PATH || msym == SYM_AT_STR || str.eq(jm, "node_str") || str.eq(jm, "obj_get_str") {
            return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_PTR, ml.tmp_args)
        }
        if msym == SYM_GET_F64 || msym == SYM_AT_F64 || str.eq(jm, "get_path_f64") || str.eq(jm, "node_f64") || str.eq(jm, "obj_get_f64") {
            return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_F64, ml.tmp_args)
        }
        return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_I64, ml.tmp_args)
    } else if rk == LK_JSON_BUILDER {
        if msym == SYM_FINISH { return ml_emit_rt_call_sym(mut ml, mut m, ml_intern_local(mut ml, "grace_jb_finish"), MT_PTR, ml.tmp_args) }
        let _ = ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_jb_", msym), MT_VOID, ml.tmp_args)
        return ml_const_i64(mut ml, mut m, 0)
    } else if rk == LK_REGEX {
        let rsym = ml_inst_rt_sym(mut ml, rk, "grace_regex_", msym)
        let rm = ml_sym_str(ml, msym)
        if msym == SYM_FIND || msym == SYM_GROUP || msym == SYM_FIND_ALL || msym == SYM_REPLACE_ALL ||
            msym == SYM_SPLIT || str.eq(rm, "groups") || str.eq(rm, "find_all_ends") || str.eq(rm, "find_all_starts")
        {
            return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_PTR, ml.tmp_args)
        }
        return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_I64, ml.tmp_args)
    } else if rk == LK_ATOMIC {
        let amth = ml_sym_str(ml, msym)
        if msym == SYM_STORE || str.eq(amth, "store_relaxed") || str.eq(amth, "store_release") {
            let _ = ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_atomic_", msym), MT_VOID, ml.tmp_args)
            return ml_const_i64(mut ml, mut m, 0)
        }
        return ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_atomic_", msym), MT_I64, ml.tmp_args)
    } else if rk == LK_RNG {
        if str.eq(ml_sym_str(ml, msym), "fill_bytes") {
            let _ = ml_emit_rt_call_sym(mut ml, mut m, ml_intern_local(mut ml, "grace_rng_fill_bytes"), MT_VOID, ml.tmp_args)
            return ml_const_i64(mut ml, mut m, 0)
        }
        return ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, rk, "grace_rng_", msym), MT_I64, ml.tmp_args)
    } else if rk == LK_ARENA {
        let am = ml_sym_str(ml, msym)
        if str.eq(am, "alloc") || str.eq(am, "alloc_raw") { return ml_emit_rt_call_sym(mut ml, mut m, ml_intern_local(mut ml, "grace_arena_alloc"), MT_PTR, ml.tmp_args) }
        if str.eq(am, "reset") {
            let _ = ml_emit_rt_call_sym(mut ml, mut m, ml_intern_local(mut ml, "grace_arena_reset"), MT_VOID, ml.tmp_args)
            return ml_const_i64(mut ml, mut m, 0)
        }
        if str.eq(am, "bytes_used") { return ml_emit_rt_call_sym(mut ml, mut m, ml_intern_local(mut ml, "grace_arena_bytes_used"), MT_I64, ml.tmp_args) }
    } else if rk == LK_EVENT_LOOP {
        let method = ml_sym_str(ml, msym)
        if str.eq(method, "backend") { return ml_emit_rt_call_sym(mut ml, mut m, ml_intern_local(mut ml, "grace_evloop_backend"), MT_PTR, ml.tmp_args) }
        if str.eq(method, "wake") {
            let _ = ml_emit_rt_call_sym(mut ml, mut m, ml_intern_local(mut ml, "grace_evloop_wake"), MT_VOID, ml.tmp_args)
            return ml_const_i64(mut ml, mut m, 0)
        }
        let rsym = if str.eq(method, "mod_fd") { ml_intern_local(mut ml, "grace_evloop_mod") } else { ml_inst_rt_sym(mut ml, rk, "grace_evloop_", msym) }
        return ml_emit_rt_call_sym(mut ml, mut m, rsym, MT_I64, ml.tmp_args)
    } else if lk_is_str(rk) {
        if msym == MS_PARSE_I64 || msym == MS_PARSE_I64_OR {
            if av.len() == 0 { let _mv = ml_const_i64(mut ml, mut m, 0); ml.tmp_args.push(_mv) }
            return ml_emit_rt_call_sym(mut ml, mut m, ML_RT_STR_PARSE_I64_OR, MT_I64, ml.tmp_args)
        }
        if msym == MS_PARSE_U64 || msym == MS_PARSE_U64_OR {
            if av.len() == 0 { let _mv = ml_const_i64(mut ml, mut m, 0); ml.tmp_args.push(_mv) }
            return ml_emit_rt_call_sym(mut ml, mut m, ML_RT_STR_PARSE_U64_OR, MT_I64, ml.tmp_args)
        }
        if msym == SYM_PARSE_F64 || msym == SYM_PARSE_F64_OR {
            if av.len() == 0 { let _mv = ml_const_i64(mut ml, mut m, 0); ml.tmp_args.push(_mv) }
            return ml_emit_rt_call_sym(mut ml, mut m, ML_RT_STR_PARSE_F64_OR, MT_F64, ml.tmp_args)
        }
        if msym == SYM_LEN { return ml_emit_rt_call_sym(mut ml, mut m, ML_RT_STR_LEN, MT_I64, ml.tmp_args) }
        if msym == SYM_IS_EMPTY {
            let l = ml_emit_rt_call_sym(mut ml, mut m, ML_RT_STR_LEN, MT_I64, ml.tmp_args)
            let r = mir_new_vreg(mut m, MT_BOOL)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_EQ, r, l, ml_const_i64(mut ml, mut m, 0), -1, 0)
            return r
        }
        if msym == SYM_BYTE_AT { return ml_emit_rt_call_sym(mut ml, mut m, ML_RT_STR_BYTE_AT, MT_I64, ml.tmp_args) }
        if (ml_mth_fl(msym) & MF_STR_CMP_MTH) != 0 {
            return ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, LK_STR, "grace_str_", msym), MT_I64, ml.tmp_args)
        }
        if msym == SYM_CONTAINS {
            let idx = ml_emit_rt_call_sym(mut ml, mut m, ML_RT_STR_FIND, MT_I64, ml.tmp_args)
            let r = mir_new_vreg(mut m, MT_BOOL)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_SGE, r, idx, ml_const_i64(mut ml, mut m, 0), -1, 0)
            return r
        }
        if msym == SYM_SPLIT || msym == SYM_LINES {
            return ml_emit_rt_call_sym(mut ml, mut m, ml_inst_rt_sym(mut ml, LK_STR, "grace_str_", msym), MT_PTR, ml.tmp_args)
        }
        if (ml_mth_fl(msym) & MF_STR_OWNED_MTH) != 0 {
            let text_method = str_owned_method(ml_sym_str(ml, msym))
            if text_method != "" { return ml_emit_rt_call_sym(mut ml, mut m, ml_intern_local(mut ml, str.concat("grace_str_", text_method)), MT_PTR, ml.tmp_args) }
        }
    }
    -1
}

// ===========================================================================
// 12. Enums, Direct/Indirect Calls, Closures, Thunks & References
// ===========================================================================

fn ml_emit_enum_construct_sym(mut ml: MlCtx, mut m: MirMod, en_sym: i64, vidx: i64, args_node: i64) -> i64 {
    var nargs: i64 = 0
    if args_node >= 0 { nargs = ast_clen(args_node) }
    let niche = g_ml_enum_niche.get_or(en_sym, 0)
    let has_drop = g_ml_enum_drop_fn.contains(en_sym)
    if niche == 2 {
        if vidx == 0 { return ml_const_i64(mut ml, mut m, 0) }
        if nargs <= 0 { return ml_const_i64(mut ml, mut m, 0) }
        let a0 = g_n_i0[ast_child(args_node, 0)]
        let av = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, a0), MT_I64)
        if ml.terminated != 0 { return ml_const_i64(mut ml, mut m, 0) }
        if has_drop && a0 >= 0 && g_n_kind[a0] == NK_PATH {
            ml_null_local_drop_slot(mut ml, mut m, g_n_sym0[a0])
        }
        return av
    }
    if niche == 1 {
        if vidx == 0 { return ml_const_i64(mut ml, mut m, 0) }
        let mark = ml.arg_stk.len()
        var i: i64 = 0
        while i < nargs {
            let ae = g_n_i0[ast_child(args_node, i)]
            let _mv = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, ae), MT_I64)
            ml.arg_stk.push(_mv)
            if ml.terminated != 0 { ml.arg_stk.set_len(mark); return ml_const_i64(mut ml, mut m, 0) }
            if has_drop && ae >= 0 && g_n_kind[ae] == NK_PATH {
                ml_null_local_drop_slot(mut ml, mut m, g_n_sym0[ae])
            }
            i += 1
        }
        let mem = if has_drop {
            ml_emit_rt_call1(mut ml, mut m, ML_RT_ALLOC, MT_PTR, ml_const_i64(mut ml, mut m, nargs * 8))
        } else {
            ml_emit_alloc_struct(mut ml, mut m, nargs * 8)
        }
        i = 0
        while i < nargs {
            let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, mem, ml.arg_stk[mark + i], -1, i * 8)
            i += 1
        }
        ml.arg_stk.set_len(mark)
        return ml_ensure_ty(mut ml, mut m, mem, MT_I64)
    }
    if nargs == 0 {
        return ml_const_i64(mut ml, mut m, (vidx << 1) | 1)
    }
    let mark = ml.arg_stk.len()
    var i: i64 = 0
    while i < nargs {
        let ae = g_n_i0[ast_child(args_node, i)]
        let _mv = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, ae), MT_I64)
        ml.arg_stk.push(_mv)
        if ml.terminated != 0 { ml.arg_stk.set_len(mark); return ml_const_i64(mut ml, mut m, 0) }
        if has_drop && ae >= 0 && g_n_kind[ae] == NK_PATH {
            ml_null_local_drop_slot(mut ml, mut m, g_n_sym0[ae])
        }
        i += 1
    }
    let mem = if has_drop {
        ml_emit_rt_call1(mut ml, mut m, ML_RT_ALLOC, MT_PTR, ml_const_i64(mut ml, mut m, (nargs + 1) * 8))
    } else {
        ml_emit_alloc_struct(mut ml, mut m, (nargs + 1) * 8)
    }
    let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, mem, ml_const_i64(mut ml, mut m, vidx), -1, 0)
    i = 0
    while i < nargs {
        let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, mem, ml.arg_stk[mark + i], -1, (i + 1) * 8)
        i += 1
    }
    ml.arg_stk.set_len(mark)
    ml_ensure_ty(mut ml, mut m, mem, MT_I64)
}

fn ml_c_struct_is_int_only(mut ml: MlCtx, st_sym: i64, depth: i64) -> bool {
    if st_sym <= 0 || depth >= 8 { return false }
    let decl = g_ml_struct_decl.get_or(st_sym, -1)
    if decl < 0 { return false }
    let nf = ast_clen(decl)
    var i: i64 = 0
    while i < nf {
        let f = ast_child(decl, i)
        let key = ml_pack2(st_sym, g_n_sym0[f])
        let inl_st = g_ml_struct_f_inline_st.get_or(key, 0)
        if inl_st > 0 {
            if !ml_c_struct_is_int_only(mut ml, inl_st, depth + 1) { return false }
        } else if g_ml_struct_f_arr_len.contains(key) {
            let aft = g_ml_struct_f_arr_ftag.get_or(key, FT_I64)
            if aft < 0 {
                if !ml_c_struct_is_int_only(mut ml, 0 - aft, depth + 1) { return false }
            } else if aft == FT_F32 || aft == FT_F64 {
                return false
            }
        } else {
            let ft = g_ml_struct_ftag.get_or(key, FT_I64)
            if ft == FT_F32 || ft == FT_F64 { return false }
        }
        i += 1
    }
    true
}

fn ml_c_struct_byval_size(mut ml: MlCtx, st_sym: i64) -> i64 {
    if st_sym <= 0 || !g_ml_struct_is_c.contains(st_sym) { return 0 }
    ml_ensure_struct_layout(mut ml, st_sym)
    let sz = g_ml_struct_size.get_or(st_sym, 0)
    if sz <= 0 || sz > 16 { return 0 }
    if !ml_c_struct_is_int_only(mut ml, st_sym, 0) { return 0 }
    sz
}

// Loads `1..8` bytes from `[ptr + off]` into an `MT_I64` vreg without ever reading past `off + nbytes`.
fn ml_emit_load_c_word(mut ml: MlCtx, mut m: MirMod, ptr: i64, off: i64, nbytes: i64) -> i64 {
    let p = ml_ensure_ty(mut ml, mut m, ptr, MT_PTR)
    if nbytes >= 8 {
        let v = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, v, p, -1, -1, off)
        return v
    }
    if nbytes == 4 {
        let v = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_U32, v, p, -1, -1, off)
        return v
    }
    if nbytes == 2 {
        let v = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_U16, v, p, -1, -1, off)
        return v
    }
    if nbytes == 1 {
        let v = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_U8, v, p, -1, -1, off)
        return v
    }
    var acc = ml_const_i64(mut ml, mut m, 0)
    var cur: i64 = 0
    while cur < nbytes {
        let rem = nbytes - cur
        var chunk: i64 = 1
        var mw: i64 = MW_U8
        if rem >= 4 { chunk = 4; mw = MW_U32 }
        else if rem >= 2 { chunk = 2; mw = MW_U16 }
        let part = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, mw, part, p, -1, -1, off + cur)
        if cur == 0 {
            acc = part
        } else {
            let sh = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_SHL, MT_I64, 0, sh, part, ml_const_i64(mut ml, mut m, cur * 8), -1, 0)
            let nxt = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_OR, MT_I64, 0, nxt, acc, sh, -1, 0)
            acc = nxt
        }
        cur += chunk
    }
    acc
}

fn ml_emit_direct_fn_call_sym(mut ml: MlCtx, mut m: MirMod, ms: i64, vals: Vec[i64]) -> i64 {
    ml.has_call = 1
    let fid = ml_queue_fn_sym(mut ml, mut m, ms)
    let nargs = vals.len()
    var poff: i64 = -1
    var pcnt: i64 = 0
    var fflags: i64 = 0
    var ret_mty: i64 = MT_I64
    if fid >= 0 && fid < g_ml_fid_pmty_off.len() {
        poff = g_ml_fid_pmty_off[fid]
        pcnt = g_ml_fid_pcount[fid]
        fflags = g_ml_fid_flags[fid]
        ret_mty = m.fn_ret_ty[fid]
    } else {
        let qsym = if fid <= (0 - ML_TAG_FN) { ml.pend_fn_sym[(0 - fid) - ML_TAG_FN] } else { ms }
        poff = g_ml_fn_pmty_off.get_or(qsym, -1)
        pcnt = g_ml_fn_param_count.get_or(qsym, 0)
        if g_ml_throwing_fns.contains(qsym) { fflags |= 1 }
        if g_ml_fn_ret_is_ref.contains(qsym) { fflags |= 2 }
        if ml_is_pair(g_ml_fn_ret_kind.get_or(qsym, LK_SCALAR)) { fflags |= 4 }
        ret_mty = g_ml_fn_ret_mtys.get_or(qsym, MT_I64)
    }
    let cabi_sym = if fid >= 0 && fid < g_ml_fid_sym.len() { g_ml_fid_sym[fid] }
        else if fid <= (0 - ML_TAG_FN) { ml.pend_fn_sym[(0 - fid) - ML_TAG_FN] }
        else { ms }
    let cabi_poff = g_ml_fn_cabi_pinfo_off.get_or(cabi_sym, -1)
    let cabi_rsz = g_ml_fn_cabi_ret_sz.get_or(cabi_sym, 0)
    let is_ext_var = fid == -1 && g_ml_ext_variadic.contains(ms)
    if cabi_poff >= 0 || cabi_rsz > 0 {
        var cargs = Vec[i64].with_capacity(nargs + 4)
        var cpair = Vec[i64].with_capacity(nargs + 4)
        var fixed_mir: i64 = 0
        var i: i64 = 0
        while i < nargs {
            let psz = if cabi_poff >= 0 && i < pcnt { g_ml_cabi_pinfo_pool[cabi_poff + i] } else { 0 }
            if psz > 0 {
                let ptr = ml_ensure_ty(mut ml, mut m, vals[i], MT_PTR)
                if psz <= 8 {
                    cargs.push(ml_emit_load_c_word(mut ml, mut m, ptr, 0, psz))
                    cpair.push(0)
                    if i < pcnt { fixed_mir += 1 }
                } else {
                    cargs.push(ml_emit_load_c_word(mut ml, mut m, ptr, 0, 8))
                    cpair.push(1)
                    cargs.push(ml_emit_load_c_word(mut ml, mut m, ptr, 8, psz - 8))
                    cpair.push(0)
                    if i < pcnt { fixed_mir += 2 }
                }
            } else {
                var pty = if poff >= 0 && i < pcnt { g_ml_pmty_pool[poff + i] } else { MT_I64 }
                if is_ext_var && i >= pcnt {
                    let av: i64 = vals[i]
                    let vt = if av >= 0 { m.vreg_ty[av] } else { MT_I64 }
                    if vt == MT_F32 || vt == MT_F64 { pty = MT_F64 }
                    else if vt == MT_PTR { pty = MT_PTR }
                    else { pty = MT_I64 }
                }
                cargs.push(ml_ensure_ty(mut ml, mut m, vals[i], pty))
                cpair.push(0)
                if i < pcnt { fixed_mir += 1 }
            }
            i += 1
        }
        var call_rty = ret_mty
        var dst: i64 = -1
        var rslot: i64 = -1
        if cabi_rsz >= 9 {
            call_rty = MT_VOID
            rslot = ml_alloc_slot(mut ml, mut m, 16, 8)
        } else if cabi_rsz >= 1 {
            call_rty = MT_I64
            dst = mir_new_vreg(mut m, MT_I64)
        } else if ret_mty != MT_VOID {
            dst = mir_new_vreg(mut m, ret_mty)
        }
        var ciid: i64 = -1
        if fid != -1 {
            ciid = mir_emit_call(mut m, ml.cur_bb, MOP_CALL, call_rty, dst, -1, fid, cargs)
        } else {
            let eid = ml_add_ext_sym(mut ml, mut m, ml_sym_str(ml, ms))
            ciid = mir_emit_call(mut m, ml.cur_bb, MOP_CALL_EXT, call_rty, dst, -1, eid, cargs)
            if is_ext_var { m.in_sub[ciid] = fixed_mir + 1 }
        }
        let ast0 = m.in_aux_start[ciid]
        var k: i64 = 0
        while k < cpair.len() {
            m.aux_b[ast0 + k] = cpair[k]
            k += 1
        }
        if cabi_rsz >= 9 {
            m.in_b[ciid] = rslot
            m.in_sub[ciid] = m.in_sub[ciid] | CALL_SUB_PAIR_RET
            return rslot
        }
        if cabi_rsz >= 1 {
            rslot = ml_alloc_slot(mut ml, mut m, 8, 8)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, rslot, dst, -1, 0)
            return rslot
        }
        if dst < 0 { return ml_const_i64(mut ml, mut m, 0) }
        return dst
    }
    let need_sret = (fflags & 4) != 0
    var need_coerce = need_sret
    if !need_coerce {
        var i: i64 = 0
        while i < nargs {
            let av: i64 = vals[i]
            if is_ext_var && i >= pcnt {
                if av < 0 { need_coerce = true; break }
                let vt = m.vreg_ty[av]
                if vt != MT_I64 && vt != MT_PTR && vt != MT_F64 { need_coerce = true; break }
            } else {
                let pty = if poff >= 0 && i < pcnt { g_ml_pmty_pool[poff + i] } else { MT_I64 }
                if av < 0 || m.vreg_ty[av] != pty { need_coerce = true; break }
            }
            i += 1
        }
    }
    var dst: i64 = -1
    if ret_mty != MT_VOID { dst = mir_new_vreg(mut m, ret_mty) }
    if !need_coerce {
        if fid != -1 {
            let _ = mir_emit_call(mut m, ml.cur_bb, MOP_CALL, ret_mty, dst, -1, fid, vals)
        } else {
            let eid = ml_add_ext_sym(mut ml, mut m, ml_sym_str(ml, ms))
            let ciid = mir_emit_call(mut m, ml.cur_bb, MOP_CALL_EXT, ret_mty, dst, -1, eid, vals)
            if is_ext_var { m.in_sub[ciid] = pcnt + 1 }
        }
    } else {
        ml.coerced_args.clear()
        var i: i64 = 0
        while i < nargs {
            var pty = if poff >= 0 && i < pcnt { g_ml_pmty_pool[poff + i] } else { MT_I64 }
            if is_ext_var && i >= pcnt {
                let av: i64 = vals[i]
                let vt = if av >= 0 { m.vreg_ty[av] } else { MT_I64 }
                if vt == MT_F32 || vt == MT_F64 { pty = MT_F64 }
                else if vt == MT_PTR { pty = MT_PTR }
                else { pty = MT_I64 }
            }
            let _cv = ml_ensure_ty(mut ml, mut m, vals[i], pty)
            ml.coerced_args.push(_cv)
            i += 1
        }
        if need_sret {
            let _sv = ml_alloc_slot(mut ml, mut m, 64, 32)
            ml.coerced_args.push(_sv)
        }
        if fid != -1 {
            let _ = mir_emit_call(mut m, ml.cur_bb, MOP_CALL, ret_mty, dst, -1, fid, ml.coerced_args)
        } else {
            let eid = ml_add_ext_sym(mut ml, mut m, ml_sym_str(ml, ms))
            let ciid = mir_emit_call(mut m, ml.cur_bb, MOP_CALL_EXT, ret_mty, dst, -1, eid, ml.coerced_args)
            if is_ext_var { m.in_sub[ciid] = pcnt + 1 }
        }
    }

    if (fflags & 1) != 0 {
        let g_ef = ml_error_flag(mut ml, mut m)
        let ef = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, ef, g_ef, -1, -1, 0)
        let err_bb = mir_add_bb(mut m, ml.fid)
        let ok_bb = mir_add_bb(mut m, ml.fid)
        ml_emit_br_icmp(mut ml, mut m, CC_NE, ef, ml_const_i64(mut ml, mut m, 0), err_bb, ok_bb)

        ml_switch_bb(mut ml, err_bb)
        let callee = if fid >= 0 { g_ml_fid_ast[fid] } else { g_ml_defined_fns.get_or(ms, -1) }
        let err_type = if callee >= 0 { g_n_i3[callee] } else { -1 }
        ml_emit_throw_val(mut ml, mut m, if dst >= 0 { dst } else { ml_const_i64(mut ml, mut m, 1) }, err_type)

        ml_switch_bb(mut ml, ok_bb)
    }

    if dst < 0 { return ml_const_i64(mut ml, mut m, 0) }
    if ml.want_raw_ref == 0 && (fflags & 2) != 0 {
        let rp = ml_ensure_ty(mut ml, mut m, dst, MT_PTR)
        let dv = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, dv, rp, -1, -1, 0)
        return dv
    }
    dst
}

fn ml_emit_indirect_call(mut ml: MlCtx, mut m: MirMod, fn_v: i64, vals: Vec[i64]) -> i64 {
    ml.has_call = 1
    let clp = ml_ensure_ty(mut ml, mut m, fn_v, MT_PTR)
    let fnp = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, fnp, clp, -1, -1, 0)
    let envp = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, envp, clp, -1, -1, 8)
    var cargs = Vec[i64].with_capacity(vals.len() + 1)
    cargs.push(envp)
    var i: i64 = 0
    while i < vals.len() {
        cargs.push(ml_ensure_ty(mut ml, mut m, vals[i], MT_I64))
        i += 1
    }
    let dst = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit_call(mut m, ml.cur_bb, MOP_CALL_IND, MT_I64, dst, fnp, 0, cargs)
    dst
}

fn ml_emit_cfn_call(mut ml: MlCtx, mut m: MirMod, fn_v: i64, vals: Vec[i64], ret_mty: i64) -> i64 {
    ml_emit_cfn_call_ex(mut ml, mut m, fn_v, vals, ret_mty, "")
}

fn ml_emit_cfn_call_ex(mut ml: MlCtx, mut m: MirMod, fn_v: i64, vals: Vec[i64], ret_mty: i64, tks_s: str) -> i64 {
    ml.has_call = 1
    let fnp = ml_ensure_ty(mut ml, mut m, fn_v, MT_PTR)
    var cargs = Vec[i64].with_capacity(vals.len() + 4)
    var cpair = Vec[i64].with_capacity(vals.len() + 4)
    var i: i64 = 0
    while i < vals.len() {
        let pmty = if str.len(tks_s) > 0 { ml_fn_tk_param_mty(tks_s, i) } else { -1 }
        if pmty > 100 && pmty <= 116 {
            let psz = pmty - 100
            let ptr = ml_ensure_ty(mut ml, mut m, vals[i], MT_PTR)
            if psz <= 8 {
                cargs.push(ml_emit_load_c_word(mut ml, mut m, ptr, 0, psz))
                cpair.push(0)
            } else {
                cargs.push(ml_emit_load_c_word(mut ml, mut m, ptr, 0, 8))
                cpair.push(1)
                cargs.push(ml_emit_load_c_word(mut ml, mut m, ptr, 8, psz - 8))
                cpair.push(0)
            }
        } else {
            let av = vals[i]
            let vt = if av >= 0 { m.vreg_ty[av] } else { MT_I64 }
            if vt == MT_F32 {
                cargs.push(ml_ensure_ty(mut ml, mut m, av, MT_F32))
            } else if vt == MT_F64 {
                cargs.push(av)
            } else if vt == MT_PTR {
                cargs.push(av)
            } else {
                cargs.push(ml_ensure_ty(mut ml, mut m, av, MT_I64))
            }
            cpair.push(0)
        }
        i += 1
    }
    let cabi_rsz = if ret_mty > 100 && ret_mty <= 116 { ret_mty - 100 } else { 0 }
    var call_rty = ret_mty
    var dst: i64 = -1
    var rslot: i64 = -1
    if cabi_rsz >= 9 {
        call_rty = MT_VOID
        rslot = ml_alloc_slot(mut ml, mut m, 16, 8)
    } else if cabi_rsz >= 1 {
        call_rty = MT_I64
        dst = mir_new_vreg(mut m, MT_I64)
    } else if ret_mty != MT_VOID {
        dst = mir_new_vreg(mut m, ret_mty)
    }
    let iid = mir_emit_call(mut m, ml.cur_bb, MOP_CALL_IND, call_rty, dst, fnp, 0, cargs)
    m.in_sub[iid] = 1
    let ast0 = m.in_aux_start[iid]
    var k: i64 = 0
    while k < cpair.len() {
        m.aux_b[ast0 + k] = cpair[k]
        k += 1
    }
    if cabi_rsz >= 9 {
        m.in_b[iid] = rslot
        m.in_sub[iid] = 1 | CALL_SUB_PAIR_RET
        return rslot
    }
    if cabi_rsz >= 1 {
        rslot = ml_alloc_slot(mut ml, mut m, 8, 8)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, rslot, dst, -1, 0)
        return rslot
    }
    if dst < 0 { return ml_const_i64(mut ml, mut m, 0) }
    dst
}

fn ml_sync_fid_vecs(fid: i64) {
    while g_ml_fid_sym.len() <= fid {
        g_ml_fid_sym.push(0)
        g_ml_fid_ast.push(-1)
        g_ml_fid_pmty_off.push(-1)
        g_ml_fid_pcount.push(0)
        g_ml_fid_flags.push(0)
    }
}

fn ml_shard_add_synth_fn(mut m: MirMod, nparams: i64, ret_ty: i64, flags: i64) -> i64 {
    let fid = m.fn_entry_bb.len()
    m.fn_flags.push(flags)
    m.fn_nparams.push(nparams)
    m.fn_ret_ty.push(ret_ty)
    m.fn_entry_bb.push(-1)
    m.fn_bb_first.push(-1)
    m.fn_bb_last.push(-1)
    m.fn_bb_count.push(0)
    m.fn_vreg_count.push(0)
    m.fn_frame_size.push(0)
    m.fn_param_vregs_start.push(m.fn_param_vregs.len())
    var i: i64 = 0
    while i < nparams {
        m.fn_param_vregs.push(-1)
        i += 1
    }
    fid
}

fn ml_emit_fn_ref_closure_sym(mut ml: MlCtx, mut m: MirMod, ms: i64) -> i64 {
    var gid: i64 = g_ml_fn_thunk_gid.get_or(ms, -1)
    var tfid: i64 = g_ml_fn_thunk_fid.get_or(ms, -1)
    var emit_lfid: i64 = -1
    if tfid < 0 && ml.is_par != 0 {
        let lidx = ml.local_thunk_sidx.get_or(ms, -1)
        if lidx >= 0 {
            let seq = ml.cur_synth_seq
            ml.cur_synth_seq = seq + 1
            let oc = ml.pend_synth_caller[lidx]
            if ml.cur_global_fid < oc || (ml.cur_global_fid == oc && seq < ml.pend_synth_seq[lidx]) {
                ml.pend_synth_caller[lidx] = ml.cur_global_fid
                ml.pend_synth_seq[lidx] = seq
            }
            tfid = 0 - (ML_TAG_SYNTH + lidx)
            gid = ml.local_thunk_gtag.get_or(ms, -1)
            let gidx = (0 - gid) - ML_TAG_GLOB
            let gseq = ml.cur_glob_seq
            ml.cur_glob_seq = gseq + 1
            let goc = ml.pend_glob_caller[gidx]
            if ml.cur_global_fid < goc || (ml.cur_global_fid == goc && gseq < ml.pend_glob_seq[gidx]) {
                ml.pend_glob_caller[gidx] = ml.cur_global_fid
                ml.pend_glob_seq[gidx] = gseq
            }
        }
    }
    if tfid == -1 {
        let np = g_ml_fn_param_count.get_or(ms, 0)
        if ml.is_par != 0 {
            let lfid = ml_shard_add_synth_fn(mut m, np + 1, MT_I64, 0)
            let sidx = ml.pend_synth_lfid.len()
            let seq = ml.cur_synth_seq
            ml.cur_synth_seq = seq + 1
            ml.pend_synth_kind.push(PSYNTH_THUNK)
            ml.pend_synth_lfid.push(lfid)
            ml.pend_synth_sid.push(ml.cur_sid)
            ml.pend_synth_caller.push(ml.cur_global_fid)
            ml.pend_synth_seq.push(seq)
            ml.pend_synth_ms.push(ms)
            ml.pend_synth_nparams.push(np + 1)
            tfid = 0 - (ML_TAG_SYNTH + sidx)
            let gidx = ml.pend_glob_kind.len()
            let gseq = ml.cur_glob_seq
            ml.cur_glob_seq = gseq + 1
            ml.pend_glob_kind.push(PGLOB_THUNK)
            ml.pend_glob_sym.push(ms)
            ml.pend_glob_caller.push(ml.cur_global_fid)
            ml.pend_glob_seq.push(gseq)
            gid = 0 - (ML_TAG_GLOB + gidx)
            ml.local_thunk_sidx.insert(ms, sidx)
            ml.local_thunk_gtag.insert(ms, gid)
            emit_lfid = lfid
        } else {
            let ms_str = ml_sym_str(ml, ms)
            let tname = str.concat("grace_thunk_", ms_str)
            tfid = mir_add_fn(mut m, tname, np + 1, MT_I64, 0)
            ml_sync_fid_vecs(tfid)
            gid = mir_add_global(mut m, str.concat("gcl_", ms_str), 16, 0)
            g_ml_fn_thunk_fid.insert(ms, tfid)
            g_ml_fn_thunk_gid.insert(ms, gid)
            emit_lfid = tfid
        }
    }
    if emit_lfid >= 0 {
        let np = g_ml_fn_param_count.get_or(ms, 0)
        let s_fid = ml.fid
        let s_entry = ml.entry_bb
        let s_bb = ml.cur_bb
        let s_anc = ml.alloca_anchor
        let s_term = ml.terminated
        let s_hcall = ml.has_call

        ml.fid = emit_lfid
        ml.entry_bb = mir_add_bb(mut m, emit_lfid)
        ml.cur_bb = ml.entry_bb
        ml.alloca_anchor = -1
        ml.terminated = 0
        ml.has_call = 1

        let env_v = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_ARG, MT_PTR, 0, env_v, -1, -1, -1, 0)
        var cargs = Vec[i64].with_capacity(np)
        var i: i64 = 0
        while i < np {
            let av = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_ARG, MT_I64, 0, av, -1, -1, -1, i + 1)
            let pty = ml_fn_param_mty_at_sym(ms, i)
            cargs.push(ml_ensure_ty(mut ml, mut m, av, pty))
            i += 1
        }
        let target_fid = ml_queue_fn_sym(mut ml, mut m, ms)
        let ret_mty = g_ml_fn_ret_mtys.get_or(ms, MT_I64)
        var rval: i64 = -1
        if target_fid != -1 {
            if ret_mty != MT_VOID { rval = mir_new_vreg(mut m, ret_mty) }
            let _ = mir_emit_call(mut m, ml.cur_bb, MOP_CALL, ret_mty, rval, -1, target_fid, cargs)
        }
        let out = if rval >= 0 { ml_ensure_ty(mut ml, mut m, rval, MT_I64) } else { ml_const_i64(mut ml, mut m, 0) }
        let _ = mir_emit(mut m, ml.cur_bb, MOP_RET, MT_VOID, 0, -1, out, -1, -1, 0)

        ml.fid = s_fid
        ml.entry_bb = s_entry
        ml.cur_bb = s_bb
        ml.alloca_anchor = s_anc
        ml.terminated = s_term
        ml.has_call = s_hcall
    }
    let gp = ml_const_global(mut ml, mut m, gid)
    let fp = ml_const_fn(mut ml, mut m, tfid)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, gp, fp, -1, 0)
    gp
}

fn ml_scan_closure_free_vars(mut ml: MlCtx, id: i64, mut bound: HashMap, mut seen: HashMap, mut cap_idx: Vec[i64]) {
    if id < 0 { return }
    let k: i64 = g_n_kind[id]
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[id]
        if sym > 0 && !bound.contains(sym) && !seen.contains(sym) {
            let lidx = ml_loc_find_sym(mut ml, sym)
            if lidx >= 0 {
                seen.insert(sym, 1)
                cap_idx.push(lidx)
            }
        }
        return
    }
    if k == NK_BLOCK {
        var i: i64 = 0
        while i < ast_clen(id) { ml_scan_closure_free_vars(mut ml, ast_child(id, i), mut bound, mut seen, mut cap_idx); i += 1 }
        ml_scan_closure_free_vars(mut ml, g_n_i0[id], mut bound, mut seen, mut cap_idx)
        return
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        ml_scan_closure_free_vars(mut ml, g_n_i1[id], mut bound, mut seen, mut cap_idx)
        if ast_clen(id) > 0 { ml_scan_closure_free_vars(mut ml, ast_child(id, 0), mut bound, mut seen, mut cap_idx) }
        let pat: i64 = g_n_i3[id]
        if pat >= 0 { ml_scan_pat_bound_syms(pat, mut bound) }
        else {
            let bsym: i64 = g_n_sym0[id]
            if bsym > 0 { bound.insert(bsym, 1) }
        }
        return
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_STMT_ASSERT ||
        k == NK_RETURN || k == NK_THROW || k == NK_BECOME || k == NK_BREAK ||
        k == NK_TRY || k == NK_COMPTIME || k == NK_HANDLE || k == NK_LOOP ||
        k == NK_WITH || k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS
    {
        ml_scan_closure_free_vars(mut ml, g_n_i0[id], mut bound, mut seen, mut cap_idx)
        return
    }
    if k == NK_STMT_CHECK || k == NK_WHILE || k == NK_INDEX || k == NK_RANGE || k == NK_CATCH {
        ml_scan_closure_free_vars(mut ml, g_n_i0[id], mut bound, mut seen, mut cap_idx)
        ml_scan_closure_free_vars(mut ml, g_n_i1[id], mut bound, mut seen, mut cap_idx)
        return
    }
    if k == NK_FOR {
        ml_scan_closure_free_vars(mut ml, g_n_i0[id], mut bound, mut seen, mut cap_idx)
        let vsym: i64 = g_n_sym0[id]
        let had = vsym > 0 && bound.contains(vsym)
        if vsym > 0 { bound.insert(vsym, 1) }
        ml_scan_closure_free_vars(mut ml, g_n_i1[id], mut bound, mut seen, mut cap_idx)
        if !had && vsym > 0 { let _ = bound.remove(vsym) }
        return
    }
    if k == NK_UNARY { ml_scan_closure_free_vars(mut ml, g_n_i1[id], mut bound, mut seen, mut cap_idx); return }
    if k == NK_BINARY || k == NK_ASSIGN {
        ml_scan_closure_free_vars(mut ml, g_n_i1[id], mut bound, mut seen, mut cap_idx)
        ml_scan_closure_free_vars(mut ml, g_n_i2[id], mut bound, mut seen, mut cap_idx)
        return
    }
    if k == NK_IF {
        ml_scan_closure_free_vars(mut ml, g_n_i0[id], mut bound, mut seen, mut cap_idx)
        ml_scan_closure_free_vars(mut ml, g_n_i1[id], mut bound, mut seen, mut cap_idx)
        ml_scan_closure_free_vars(mut ml, g_n_i2[id], mut bound, mut seen, mut cap_idx)
        return
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        ml_scan_closure_free_vars(mut ml, g_n_i0[id], mut bound, mut seen, mut cap_idx)
        var i: i64 = 0
        while i < ast_clen(id) { ml_scan_closure_free_vars(mut ml, g_n_i0[ast_child(id, i)], mut bound, mut seen, mut cap_idx); i += 1 }
        return
    }
    if k == NK_MATCH {
        ml_scan_closure_free_vars(mut ml, g_n_i0[id], mut bound, mut seen, mut cap_idx)
        var i: i64 = 0
        while i < ast_clen(id) {
            let arm = ast_child(id, i)
            ml_scan_pat_bound_syms(g_n_i0[arm], mut bound)
            ml_scan_closure_free_vars(mut ml, g_n_i1[arm], mut bound, mut seen, mut cap_idx)
            ml_scan_closure_free_vars(mut ml, g_n_i2[arm], mut bound, mut seen, mut cap_idx)
            i += 1
        }
        return
    }
    if k == NK_CLOSURE {
        var pi: i64 = 0
        while pi < ast_clen(id) { bound.insert(g_n_sym0[ast_child(id, pi)], 1); pi += 1 }
        ml_scan_closure_free_vars(mut ml, g_n_i0[id], mut bound, mut seen, mut cap_idx)
        return
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR || k == NK_VIEW ||
        k == NK_VNODE_ELEM || k == NK_VNODE_IF || k == NK_VNODE_FOR
    {
        if k == NK_VNODE_IF || k == NK_VNODE_FOR { ml_scan_closure_free_vars(mut ml, g_n_i0[id], mut bound, mut seen, mut cap_idx) }
        if k == NK_VNODE_FOR && g_n_sym0[id] > 0 { bound.insert(g_n_sym0[id], 1) }
        var i: i64 = 0
        while i < ast_clen(id) {
            let ch = ast_child(id, i)
            if g_n_kind[ch] == NK_ARG { ml_scan_closure_free_vars(mut ml, g_n_i0[ch], mut bound, mut seen, mut cap_idx) }
            else { ml_scan_closure_free_vars(mut ml, ch, mut bound, mut seen, mut cap_idx) }
            i += 1
        }
        return
    }
    if k == NK_VATTR || k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP || k == NK_VNODE_CODE || k == NK_VNODE_STMT {
        ml_scan_closure_free_vars(mut ml, g_n_i0[id], mut bound, mut seen, mut cap_idx)
    }
}

pub fn ml_emit_closure_val(mut ml: MlCtx, mut m: MirMod, expr: i64, hint_p0: i64, hint_p1: i64, scoped: bool) -> i64 {
    var hid: i64 = 0
    var fname: str = ""
    if ml.is_par == 0 {
        hid = g_ml_helper_id
        g_ml_helper_id += 1
        fname = str.concat("grace_closure_", str.from_i64(hid))
    }
    let body = if g_n_kind[expr] == NK_CLOSURE { g_n_i0[expr] } else { expr }
    let nparams = if g_n_kind[expr] == NK_CLOSURE { ast_clen(expr) } else { 0 }
    let is_move = g_n_kind[expr] == NK_CLOSURE && g_n_i2[expr] != 0

    // 1. Scan free outer variables BEFORE switching function context
    var bound = HashMap.with_capacity(16)
    var seen = HashMap.with_capacity(16)
    var cap_idx = Vec[i64].with_capacity(8)
    var pi: i64 = 0
    while pi < nparams {
        bound.insert(g_n_sym0[ast_child(expr, pi)], 1)
        pi += 1
    }
    ml_scan_closure_free_vars(mut ml, body, mut bound, mut seen, mut cap_idx)

    let ncap = cap_idx.len()
    var cap_syms = Vec[i64].with_capacity(ncap)
    var cap_slots = Vec[i64].with_capacity(ncap)
    var cap_kinds = Vec[i64].with_capacity(ncap)
    var cap_mtys = Vec[i64].with_capacity(ncap)
    var cap_vsubs = Vec[i64].with_capacity(ncap)
    var cap_stypes = Vec[i64].with_capacity(ncap)
    var cap_tkinds = Vec[i64].with_capacity(ncap)
    var cap_is_ptrs = Vec[i64].with_capacity(ncap)
    var cap_velems = Vec[i64].with_capacity(ncap)
    var cap_ftags = Vec[i64].with_capacity(ncap)
    var cap_offsets = Vec[i64].with_capacity(ncap)
    var cap_dks = Vec[i64].with_capacity(ncap)
    var cap_dsfns = Vec[i64].with_capacity(ncap)
    var payload_size = 0
    var ci: i64 = 0
    while ci < ncap {
        let li: i64 = cap_idx[ci]
        let csym_i: i64 = ml.loc_sym[li]
        cap_syms.push(csym_i)
        cap_slots.push(ml.loc_slot[li])
        cap_kinds.push(ml.loc_kind[li])
        let mt = if ml.loc_is_ptr[li] == 1 {
            if ml.loc_ftag[li] == FT_F32 { MT_F32 } else { ml_lk_to_mty(ml.loc_kind[li]) }
        } else { ml.loc_mty[li] }
        let sub = ml.loc_vsub[li]
        cap_mtys.push(mt)
        cap_vsubs.push(sub)
        cap_offsets.push(payload_size)
        cap_velems.push(ml.loc_velem[li])
        if sub == ML_PAIR { payload_size += 64 }
        else if mt == MT_V256 { payload_size += 32 }
        else if mt == MT_V128 { payload_size += 16 }
        else { payload_size += 8 }
        cap_stypes.push(ml.loc_stype[li])
        cap_tkinds.push(ml.loc_tkinds[li])
        cap_is_ptrs.push(ml.loc_is_ptr[li])
        cap_ftags.push(ml.loc_ftag[li])
        var cdk: i64 = 0
        var cdsfn: i64 = 0
        if is_move {
            var di: i64 = ml.drop_kind.len() - 1
            while di >= ml.drop_base {
                if ml.drop_sym[di] == csym_i && ml.drop_kind[di] != 0 {
                    cdk = ml.drop_kind[di]
                    cdsfn = ml.drop_sfn[di]
                    break
                }
                di -= 1
            }
        }
        cap_dks.push(cdk)
        cap_dsfns.push(cdsfn)
        ci += 1
    }

    // 2. Declare & emit `grace_closure_N(env: ptr, a0: i64, ...) -> i64`
    var cfid: i64 = -1
    var cfid_ref: i64 = -1
    var clos_sidx: i64 = -1
    if ml.is_par != 0 {
        cfid = ml_shard_add_synth_fn(mut m, nparams + 1, MT_I64, 0)
        clos_sidx = ml.pend_synth_lfid.len()
        let seq = ml.cur_synth_seq
        ml.cur_synth_seq = seq + 1
        ml.pend_synth_kind.push(PSYNTH_CLOS)
        ml.pend_synth_lfid.push(cfid)
        ml.pend_synth_sid.push(ml.cur_sid)
        ml.pend_synth_caller.push(ml.cur_global_fid)
        ml.pend_synth_seq.push(seq)
        ml.pend_synth_ms.push(0)
        ml.pend_synth_nparams.push(nparams + 1)
        cfid_ref = 0 - (ML_TAG_SYNTH + clos_sidx)
    } else {
        cfid = mir_add_fn(mut m, fname, nparams + 1, MT_I64, 0)
        cfid_ref = cfid
        ml_sync_fid_vecs(cfid)
    }

    let s_fid = ml.fid
    let s_entry = ml.entry_bb
    let s_bb = ml.cur_bb
    let s_anc = ml.alloca_anchor
    let s_term = ml.terminated
    let s_hcall = ml.has_call
    let s_throws = ml.fn_throws
    let s_rlk = ml.fn_ret_lk
    let s_rmty = ml.fn_ret_mty
    let s_rftag = ml.fn_ret_ftag_cur
    let s_rref = ml.fn_ret_is_ref_cur
    let s_arena = ml.arena_depth
    let s_lbase = ml.loc_base
    let s_dbase = ml.drop_base
    let s_dfbase = ml.defer_base
    let s_h0 = ml.hint_p0
    let s_h1 = ml.hint_p1
    let s_s0 = ml.hint_s0_sym
    let s_s1 = ml.hint_s1_sym
    let s_fbody = ml.cur_fn_body
    let s_fn_ast = ml.fn_ast
    let s_has_ens = ml.fn_has_ens
    let s_in_ens = ml.in_ens
    let s_non_i64 = ml.fn_has_non_i64_loc
    let lmark = ml.loc_kind.len()
    let dmark = ml.drop_kind.len()
    let dfmark = ml.defer_expr.len()
    let loop_mark = ml.loop_cont.len()
    let catch_mark = ml.catch_bb.len()

    ml.fid = cfid
    ml.entry_bb = mir_add_bb(mut m, cfid)
    ml.cur_bb = ml.entry_bb
    ml.alloca_anchor = -1
    ml.terminated = 0
    ml.has_call = 0
    ml.fn_throws = 0
    ml.fn_ret_lk = LK_SCALAR
    ml.fn_ret_mty = MT_I64
    ml.fn_ret_ftag_cur = FT_I64
    ml.fn_ret_is_ref_cur = 0
    ml.arena_depth = 0
    ml.loc_base = lmark
    ml.drop_base = dmark
    ml.defer_base = dfmark
    ml.hint_p0 = 0
    ml.hint_p1 = 0
    ml.hint_s0_sym = 0
    ml.hint_s1_sym = 0
    ml.cur_fn_body = body
    ml.fn_ast = -1
    ml.fn_has_ens = 0
    ml.in_ens = 0
    ml.last_block_node = -1
    ml.last_block_ftag = FT_I64
    ml.fn_has_non_i64_loc = 0

    // Emit MOP_ARG instructions first in entry block
    let env_arg = mir_new_vreg(mut m, MT_PTR)
    ml.alloca_anchor = mir_emit(mut m, ml.entry_bb, MOP_ARG, MT_PTR, 0, env_arg, -1, -1, -1, 0)
    var param_vregs = Vec[i64].with_capacity(nparams)
    var i: i64 = 0
    while i < nparams {
        let pv = mir_new_vreg(mut m, MT_I64)
        ml.alloca_anchor = mir_emit(mut m, ml.entry_bb, MOP_ARG, MT_I64, 0, pv, -1, -1, -1, i + 1)
        param_vregs.push(pv)
        i += 1
    }

    // Unpack captured outer locals from `env_arg`
    ci = 0
    while ci < ncap {
        var ck = cap_kinds[ci]
        if ck == LK_OWNED_STR { ck = LK_STR }
        let cmty = cap_mtys[ci]
        let cvsub = cap_vsubs[ci]
        let cslot = ml_value_slot(mut ml, mut m, cmty, cvsub)
        let src = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, src, env_arg, -1, 1, cap_offsets[ci])
        let value = ml_load_slot(mut ml, mut m, src, cmty, cvsub)
        ml_store_slot(mut ml, mut m, cslot, cmty, cvsub, value)
        ml_loc_push_all_sym(mut ml, cap_syms[ci], cslot, ck, cmty, cvsub, cap_stypes[ci], cap_tkinds[ci], cap_velems[ci], 0)
        ml.loc_ftag[ml.loc_ftag.len() - 1] = cap_ftags[ci]
        if cap_ftags[ci] != FT_I64 { ml.fn_has_non_i64_loc = 1 }
        if is_move && cap_dks[ci] != 0 {
            ml_drop_push_ex(mut ml, cap_syms[ci], cap_dks[ci], cslot, cap_dsfns[ci], -1, 1)
        }
        ci += 1
    }

    // Bind closure parameters
    i = 0
    while i < nparams {
        let p = ast_child(expr, i)
        let psym: i64 = g_n_sym0[p]
        let pty: i64 = g_n_i1[p]
        var pkind = ml_infer_type_node_kind(mut ml, pty)
        if i == 0 && pty < 0 && hint_p0 != 0 { pkind = hint_p0 }
        if i == 1 && pty < 0 && hint_p1 != 0 { pkind = hint_p1 }
        var pstype = ml_resolve_type_tag_in(mut ml, pty, ml.cur_mod)
        if i == 0 && pty < 0 && s_s0 > 0 { pstype = s_s0 }
        if i == 1 && pty < 0 && s_s1 > 0 { pstype = s_s1 }
        let ptk = ml_encode_tuple_type_kinds(mut ml, pty)
        let pft = ml_ftag_from_type_node(mut ml, pty)
        let pve = ml_velem_from_type_in(mut ml, pty, ml.cur_mod)
        if pve >= FT_U8 && pve <= FT_U64 { ml.any_int_flat_vec = 1 }
        let refslot = if ml_param_is_ref_slot(mut ml, p) { 1 } else { 0 }
        var pmty = ml_lk_to_mty(pkind)
        if pkind == LK_FLOAT && pft == FT_F32 { pmty = MT_F32 }
        let pvsub = ml_lk_to_vsub(pkind)
        var pv = -1
        if refslot != 0 {
            let ptr_v = ml_ensure_ty(mut ml, mut m, param_vregs[i], MT_PTR)
            let pslot = ml_alloc_slot(mut ml, mut m, 8, 8)
            ml_store_slot(mut ml, mut m, pslot, MT_PTR, 0, ptr_v)
            ml_loc_push_all_sym(mut ml, psym, pslot, pkind, MT_PTR, pvsub, pstype, ptk, pve, 1)
            pv = ptr_v
        } else {
            pv = ml_ensure_ty(mut ml, mut m, param_vregs[i], pmty)
            if pkind == LK_SCALAR && ml_ftag_is_narrow(pft) {
                pv = ml_narrow_int_checked(mut ml, mut m, pv, pft)
            }
            let pslot = ml_value_slot(mut ml, mut m, pmty, pvsub)
            ml_store_slot(mut ml, mut m, pslot, pmty, pvsub, pv)
            ml_loc_push_all_sym(mut ml, psym, pslot, pkind, pmty, pvsub, pstype, ptk, pve, 0)
        }
        if ml_ftag_is_int(pft) {
            ml.loc_ftag[ml.loc_ftag.len() - 1] = pft
            if pft != FT_I64 { ml.fn_has_non_i64_loc = 1 }
        } else if pft == FT_F32 {
            ml.loc_ftag[ml.loc_ftag.len() - 1] = FT_F32
        }
        let pty_u = ml_unwrap_type_alias(mut ml, pty)
        if pty_u >= 0 && g_n_kind[pty_u] == NK_TY_REFINED {
            ml.loc_ref_ty[ml.loc_ref_ty.len() - 1] = pty_u
            ml_emit_refined_check(mut ml, mut m, pty_u, pv, pkind, pmty, pvsub, pstype, ptk, 0, pft, refslot)
        }
        i += 1
    }

    let rv = ml_emit_expr(mut ml, mut m, body)
    if ml.terminated == 0 {
        let cl_skip = ml_tail_path_sym(body)
        ml_emit_defers_from(mut ml, mut m, dfmark, false)
        ml_emit_drops_from_sym(mut ml, mut m, dmark, cl_skip)
        ml_emit_ret_ok(mut ml, mut m, ml_ensure_ty(mut ml, mut m, rv, MT_I64))
    }
    if ml.has_call == 0 {
        m.fn_flags[cfid] = m.fn_flags[cfid] | MF_LEAF
    }
    ml_finalize_fn_blocks(mut ml, mut m, cfid)

    // Restore outer function state
    ml.fid = s_fid
    ml.entry_bb = s_entry
    ml.cur_bb = s_bb
    ml.alloca_anchor = s_anc
    ml.terminated = s_term
    ml.has_call = s_hcall
    ml.fn_throws = s_throws
    ml.fn_ret_lk = s_rlk
    ml.fn_ret_mty = s_rmty
    ml.fn_ret_ftag_cur = s_rftag
    ml.fn_ret_is_ref_cur = s_rref
    ml.arena_depth = s_arena
    ml.loc_base = s_lbase
    ml.drop_base = s_dbase
    ml.defer_base = s_dfbase
    ml.hint_p0 = s_h0
    ml.hint_p1 = s_h1
    ml.hint_s0_sym = s_s0
    ml.hint_s1_sym = s_s1
    ml.cur_fn_body = s_fbody
    ml.fn_ast = s_fn_ast
    ml.fn_has_ens = s_has_ens
    ml.in_ens = s_in_ens
    ml.fn_has_non_i64_loc = s_non_i64
    ml_loc_truncate(mut ml, lmark)
    ml_drop_truncate(mut ml, dmark)
    ml_defer_truncate(mut ml, dfmark)
    if ml.loop_cont.len() > loop_mark {
        ml.loop_cont.set_len(loop_mark)
        ml.loop_exit.set_len(loop_mark)
        ml.loop_rslot.set_len(loop_mark)
        ml.loop_rmty.set_len(loop_mark)
        ml.loop_broke.set_len(loop_mark)
        ml.loop_cont_hit.set_len(loop_mark)
        ml.loop_dmark.set_len(loop_mark)
        ml.loop_defmark.set_len(loop_mark)
    }
    if ml.catch_bb.len() > catch_mark {
        ml.catch_bb.set_len(catch_mark)
        ml.catch_eslot.set_len(catch_mark)
        ml.catch_dmark.set_len(catch_mark)
        ml.catch_defmark.set_len(catch_mark)
        ml.catch_type.set_len(catch_mark)
    }

    // 3. Materialize `{ fn_ptr, env_ptr }` closure struct in the outer function
    let fp = ml_const_fn(mut ml, mut m, cfid_ref)
    if ncap == 0 {
        var gid: i64 = 0
        if ml.is_par != 0 {
            let gidx = ml.pend_glob_kind.len()
            let gseq = ml.cur_glob_seq
            ml.cur_glob_seq = gseq + 1
            ml.pend_glob_kind.push(PGLOB_CLOS)
            ml.pend_glob_sym.push(clos_sidx)
            ml.pend_glob_caller.push(ml.cur_global_fid)
            ml.pend_glob_seq.push(gseq)
            gid = 0 - (ML_TAG_GLOB + gidx)
        } else {
            gid = mir_add_global(mut m, str.concat("gcl_c", str.from_i64(hid)), 16, 0)
        }
        let gp = ml_const_global(mut ml, mut m, gid)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, gp, fp, -1, 0)
        return gp
    }
    let size = 24 + payload_size
    let buf = if scoped { ml_alloc_slot(mut ml, mut m, size, 8) } else { ml_emit_alloc_struct(mut ml, mut m, size) }
    let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, buf, fp, -1, 0)
    let env_p = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, env_p, buf, -1, 1, 24)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, buf, env_p, -1, 8)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, buf, ml_const_i64(mut ml, mut m, payload_size), -1, 16)
    ci = 0
    while ci < ncap {
        var src = cap_slots[ci]
        let dst = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, dst, env_p, -1, 1, cap_offsets[ci])
        let value = if cap_is_ptrs[ci] == 2 {
            src
        } else {
            if cap_is_ptrs[ci] == 1 { src = ml_load_slot(mut ml, mut m, src, MT_PTR, 0) }
            ml_load_slot(mut ml, mut m, src, cap_mtys[ci], cap_vsubs[ci])
        }
        ml_store_slot(mut ml, mut m, dst, cap_mtys[ci], cap_vsubs[ci], value)
        if is_move && cap_dks[ci] != 0 {
            ml_null_local_drop_slot(mut ml, mut m, cap_syms[ci])
        }
        ci += 1
    }
    buf
}

fn ml_emit_inline_arr_elem_ptr(mut ml: MlCtx, mut m: MirMod, e: i64, base_e: i64, idx_e: i64, afkey: i64) -> i64 {
    let bp = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, base_e), MT_PTR)
    if ml.terminated != 0 { return -1 }
    let iv = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, idx_e), MT_I64)
    if ml.terminated != 0 { return -1 }
    let alen = g_ml_struct_f_arr_len.get_or(afkey, 0)
    let aft = g_ml_struct_f_arr_ftag.get_or(afkey, FT_I64)
    let esz = if aft < 0 { g_ml_struct_size.get_or(0 - aft, 8) } else { ml_ftag_size(aft) }
    if g_proved_bounds.contains(ast_span_key(e)) {
        ml.elided_bounds += 1
    } else {
        let ok_bb = mir_add_bb(mut m, ml.fid)
        let oob_bb = mir_add_bb(mut m, ml.fid)
        ml_emit_br_icmp(mut ml, mut m, CC_ULT, iv, ml_const_i64(mut ml, mut m, alen), ok_bb, oob_bb)
        ml_switch_bb(mut ml, oob_bb)
        ml_emit_trap_oob(mut ml, mut m)
        ml_switch_bb(mut ml, ok_bb)
    }
    let ep = mir_new_vreg(mut m, MT_PTR)
    if esz == 1 || esz == 2 || esz == 4 || esz == 8 {
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, bp, iv, esz, 0)
    } else {
        let boff = ml_emit_arith_op(mut ml, mut m, BOP_MUL, iv, ml_const_i64(mut ml, mut m, esz))
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, bp, boff, 1, 0)
    }
    ep
}

fn ml_emit_place_addr(mut ml: MlCtx, mut m: MirMod, e: i64) -> i64 {
    if e < 0 { return -1 }
    let k: i64 = g_n_kind[e]
    if k == NK_UNARY && g_n_i0[e] == UOP_MUT {
        return ml_emit_place_addr(mut ml, mut m, g_n_i1[e])
    }
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        let lidx = ml_loc_find_sym(mut ml, sym)
        if lidx >= 0 {
            if ml.loc_is_ptr[lidx] == 2 {
                let tmp_slot = ml_value_slot(mut ml, mut m, ml.loc_mty[lidx], ml.loc_vsub[lidx])
                ml_store_slot(mut ml, mut m, tmp_slot, ml.loc_mty[lidx], ml.loc_vsub[lidx], ml.loc_slot[lidx])
                return tmp_slot
            }
            if ml.loc_is_ptr[lidx] == 1 {
                return ml_load_slot(mut ml, mut m, ml.loc_slot[lidx], MT_PTR, 0)
            }
            return ml.loc_slot[lidx]
        }
        let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, sym)
        if nid >= 0 && g_n_kind[nid] == NK_STATIC {
            let ms = ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
            let gid = ml_static_id_sym(mut ml, mut m, ms)
            if gid != -1 { return ml_const_global(mut ml, mut m, gid) }
        }
        return -1
    }
    if k == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[e]
        let fsym: i64 = g_n_sym0[e]
        if base >= 0 && g_n_kind[base] == NK_PATH && ml_loc_find_sym(mut ml, g_n_sym0[base]) < 0 {
            let tmod = mod_resolve_alias_sym(ml.cur_mod, g_n_sym0[base])
            if tmod >= 0 {
                let nid = ml_resolve_member_sym(mut ml, tmod, fsym)
                if nid >= 0 && g_n_kind[nid] == NK_STATIC {
                    let gid = ml_static_id_sym(mut ml, mut m, ml_mod_mangle_sym(mut ml, tmod, fsym))
                    if gid != -1 { return ml_const_global(mut ml, mut m, gid) }
                }
            }
        }
        let st = ml_infer_expr_stype(mut ml, base)
        let bv = ml_emit_expr(mut ml, mut m, base)
        if ml.terminated != 0 { return -1 }
        // A name alone is never enough to select an offset. Two layouts
        // may both contain "width", with completely different positions.
        var foff = if st > 0 { g_ml_struct_foff.get_or(ml_pack2(st, fsym), -1) } else { -1 }
        if foff < 0 {
            let idx = sym_parse_tuple_idx(fsym)
            if idx < 0 { return -1 }
            foff = idx * 8
        }
        let bp = ml_ensure_ty(mut ml, mut m, bv, MT_PTR)
        let gep = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, gep, bp, -1, 1, foff)
        return gep
    }
    if k == NK_INDEX {
        let base_e: i64 = g_n_i0[e]
        let idx_e: i64 = g_n_i1[e]
        let afkey = ml_resolve_inline_arr_field(mut ml, base_e)
        if afkey != 0 { return ml_emit_inline_arr_elem_ptr(mut ml, mut m, e, base_e, idx_e, afkey) }
        let bk = ml_infer_expr_kind(mut ml, base_e)
        if lk_is_vec(bk) || lk_is_bytes(bk) { return ml_emit_index_addr(mut ml, mut m, e, base_e, idx_e) }
        if lk_is_flat_vec(bk) {
            return ml_emit_flat_vec_elem_ptr(mut ml, mut m, e, base_e, idx_e, ml_velem_size(ml_infer_expr_velem(mut ml, base_e)))
        }
    }
    -1
}

fn ml_emit_ref_expr(mut ml: MlCtx, mut m: MirMod, e: i64) -> i64 {
    if e < 0 || ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_PTR, 0) }
    let k: i64 = g_n_kind[e]
    if k == NK_UNARY && g_n_i0[e] == UOP_MUT { return ml_emit_ref_expr(mut ml, mut m, g_n_i1[e]) }
    if k == NK_BLOCK { return ml_emit_block(mut ml, mut m, e, true) }
    if k == NK_IF { return ml_emit_if(mut ml, mut m, e, true) }
    let addr = ml_emit_place_addr(mut ml, mut m, e)
    if addr >= 0 { return ml_ensure_ty(mut ml, mut m, addr, MT_PTR) }
    if k == NK_CALL || k == NK_METHOD_CALL {
        let saved = ml.want_raw_ref
        ml.want_raw_ref = 1
        let rv = ml_emit_expr(mut ml, mut m, e)
        ml.want_raw_ref = saved
        return ml_ensure_ty(mut ml, mut m, rv, MT_PTR)
    }
    let rv = ml_emit_expr(mut ml, mut m, e)
    if ml.terminated != 0 { return ml_zero_val(mut ml, mut m, MT_PTR, 0) }
    let tmp = ml_alloc_slot(mut ml, mut m, 8, 8)
    ml_store_slot(mut ml, mut m, tmp, MT_I64, 0, ml_ensure_ty(mut ml, mut m, rv, MT_I64))
    tmp
}

// These standard APIs finish the call or copy its environment before
// returning. The source closure is therefore a caller-owned stack value.
fn ml_scoped_callback_sym(mut ml: MlCtx, ms: i64) -> bool {
    if ms <= 0 { return false }
    let f = g_ml_defined_fns.get_or(ms, -1)
    if f < 0 { return false }
    let mid = g_n_mod[f]
    let ksym: i64 = g_mod_key_sym[mid]
    if ksym == SYM_MOD_STD_UI { return ms == ml_mod_mangle_sym(mut ml, mid, MS_BATCH) }
    if ksym == MS_MOD_THREAD {
        if ms == ml_mod_mangle_sym(mut ml, mid, MS_SPAWN) ||
            ms == ml_mod_mangle_sym(mut ml, mid, MS_TP_SUBMIT) ||
            ms == ml_mod_mangle_sym(mut ml, mid, MS_TP_TRY_SUBMIT)
        {
            return true
        }
        let mname = ml_sym_str(ml, g_n_sym0[f])
        return str.eq(mname, "scope") || str.eq(mname, "spawn")
    }
    if ksym == MS_MOD_SYNC {
        var mname = ml_sym_str(ml, g_n_sym0[f])
        if str.starts_with(mname, "__mono_mth_") { mname = str.slice(mname, 11, str.len(mname)) }
        return str.eq(mname, "call_once") ||
            str.starts_with(mname, "with_lock") || str.starts_with(mname, "try_with_lock") ||
            str.starts_with(mname, "read") || str.starts_with(mname, "try_read") ||
            str.starts_with(mname, "write") || str.starts_with(mname, "try_write") ||
            str.starts_with(mname, "wait_while")
    }
    if str.eq(g_mod_key.get(mid), "std.collections") {
        var mname = ml_sym_str(ml, g_n_sym0[f])
        if str.starts_with(mname, "__mono_mth_") { mname = str.slice(mname, 11, str.len(mname)) }
        return str.starts_with(mname, "for_each") || str.starts_with(mname, "fold") ||
            str.starts_with(mname, "with_get")
    }
    false
}

fn ml_emit_call_arg_sym(mut ml: MlCtx, mut m: MirMod, ms: i64, rmask: i64, arg_idx: i64, arg_expr: i64) -> i64 {
    let saved = ml.want_raw_ref
    let saved_fn = ml.want_raw_fn
    ml.want_raw_ref = 0
    let cfn_mask = if ms > 0 { g_ml_fn_cfn_mask.get_or(ms, 0) } else { 0 }
    ml.want_raw_fn = if arg_idx < 62 && ((cfn_mask >> arg_idx) & 1) != 0 { 1 } else { 0 }
    var res: i64 = -1
    if arg_idx < 62 && ((rmask >> arg_idx) & 1) != 0 {
        res = ml_emit_ref_expr(mut ml, mut m, arg_expr)
    } else if g_n_kind[arg_expr] == NK_CLOSURE {
        let scoped = ml_scoped_callback_sym(mut ml, ms)
        var hp0 = ml.hint_p0
        var hp1 = ml.hint_p1
        let saved_s0 = ml.hint_s0_sym
        let saved_s1 = ml.hint_s1_sym
        if ms > 0 {
            let fn_d = g_ml_defined_fns.get_or(ms, -1)
            if fn_d >= 0 {
                var pi: i64 = 0
                var pcnt: i64 = 0
                let nch = ast_clen(fn_d)
                while pi < nch {
                    let ch = ast_child(fn_d, pi)
                    if g_n_kind[ch] == NK_PARAM {
                        if pcnt == arg_idx {
                            let pt = g_n_i1[ch]
                            if pt >= 0 && g_n_kind[pt] == NK_TY_FN {
                                let fmod = g_n_mod[fn_d]
                                if ast_clen(pt) > 0 {
                                    let p0 = ast_child(pt, 0)
                                    let k0 = ml_infer_type_node_kind(mut ml, p0)
                                    let st0 = ml_resolve_type_struct_in(mut ml, p0, fmod)
                                    if k0 != LK_SCALAR { hp0 = k0 }
                                    if st0 > 0 { ml.hint_s0_sym = st0 }
                                }
                                if ast_clen(pt) > 1 {
                                    let p1 = ast_child(pt, 1)
                                    let k1 = ml_infer_type_node_kind(mut ml, p1)
                                    let st1 = ml_resolve_type_struct_in(mut ml, p1, fmod)
                                    if k1 != LK_SCALAR { hp1 = k1 }
                                    if st1 > 0 { ml.hint_s1_sym = st1 }
                                }
                            }
                            break
                        }
                        pcnt += 1
                    }
                    pi += 1
                }
            }
        }
        res = ml_emit_closure_val(mut ml, mut m, arg_expr, hp0, hp1, scoped)
        ml.hint_s0_sym = saved_s0
        ml.hint_s1_sym = saved_s1
    } else {
        res = ml_emit_expr(mut ml, mut m, arg_expr)
    }
    ml.want_raw_ref = saved
    ml.want_raw_fn = saved_fn
    res
}

fn ml_ty_is_handle_ptr(mut ml: MlCtx, ty: i64, mid: i64) -> bool {
    if ty < 0 { return false }
    let is_mut_ref = g_n_kind[ty] == NK_TY_REF && g_n_i0[ty] != 0
    var t = ty
    if g_n_kind[t] == NK_TY_REF { t = g_n_i1[t] }
    if t >= 0 && g_n_kind[t] == NK_TY_REFINED { t = g_n_i0[t] }
    if t < 0 { return false }
    let k: i64 = g_n_kind[t]
    if k == NK_TY_TUPLE || k == NK_TY_FN || k == NK_TY_SLICE || k == NK_TY_ARRAY { return true }
    if ml_resolve_type_struct_in(mut ml, t, mid) > 0 { return true }
    let pk = ml_infer_type_node_kind(mut ml, t)
    if pk == LK_SCALAR || pk == LK_BOOL || pk == LK_FLOAT || lk_is_simd(pk) || (is_mut_ref && lk_is_str(pk)) {
        if k == NK_TY_PATH {
            let lsym: i64 = g_n_sym1[t]
            if lsym == MS_NAMED { return true }
            if (ml_sym_flags(ml, lsym) & (SYMF_PRIM_ANY | SYMF_SIMD)) == 0 {
                let nid = ml_resolve_local_sym(mut ml, mid, lsym)
                if nid >= 0 && g_n_kind[nid] == NK_ENUM {
                    var vi: i64 = 0
                    while vi < ast_clen(nid) {
                        if g_n_i0[ast_child(nid, vi)] > 0 { return true }
                        vi += 1
                    }
                }
            }
        }
        return false
    }
    true
}

fn ml_param_is_ref_slot(mut ml: MlCtx, ch: i64) -> bool {
    if g_n_i2[ch] != 0 { return false }
    let pty: i64 = g_n_i1[ch]
    if pty >= 0 && g_n_kind[pty] == NK_TY_REF {
        return !ml_ty_is_handle_ptr(mut ml, pty, ml.cur_mod)
    }
    if g_n_i0[ch] == PM_MUT && pty >= 0 {
        let pk = ml_infer_type_node_kind(mut ml, pty)
        let pst = ml_resolve_type_struct_in(mut ml, pty, ml.cur_mod)
        if pst <= 0 && (pk == LK_SCALAR || pk == LK_BOOL || pk == LK_FLOAT || lk_is_str(pk)) {
            if g_n_kind[pty] == NK_TY_PATH && g_n_sym1[pty] == MS_NAMED { return false }
            return true
        }
    }
    false
}

// ===========================================================================
// 13. Unified View DSL Lowering (`html { ... }` & `ui { ... }`)
// ===========================================================================

fn ml_html_map_island_attr(name: str) -> str {
    if str.eq(name, "name") { return "data-island" }
    if str.eq(name, "wasm") { return "data-wasm" }
    if str.eq(name, "trigger") { return "data-trigger" }
    if str.eq(name, "props") { return "data-props" }
    str.concat(name, "")
}

fn ml_hop_flush(mut sb: StringBuilder, mut op_k: Vec[i64], mut op_e: Vec[i64], mut op_s0: StrVec, mut op_s1: StrVec) {
    if sb.len() > 0 {
        let chunk = sb.finish()
        sb.clear()
        op_k.push(HOP_STATIC)
        op_e.push(-1)
        op_s0.push(chunk)
        op_s1.push("")
    }
}

fn ml_hop_emit(kind: i64, expr_id: i64, s0: str, s1: str, mut op_k: Vec[i64], mut op_e: Vec[i64], mut op_s0: StrVec, mut op_s1: StrVec) {
    op_k.push(kind)
    op_e.push(expr_id)
    op_s0.push(s0)
    op_s1.push(s1)
}

fn ml_html_try_static_lit(e: i64, mut sb: StringBuilder, is_attr: bool) -> bool {
    let ek: i64 = g_n_kind[e]
    if ek == NK_LIT_STR || ek == NK_LIT_CSTR {
        html_escape_into(sb, ast_str0(e))
        return true
    }
    if ek == NK_LIT_INT {
        let sf: i64 = g_n_sym1[e]
        let v: i64 = g_n_i0[e]
        if sf > 0 {
            let ft = ml_ftag_from_sym(sf)
            if ft == FT_U64 && v < 0 {
                let q = bits.udiv(v, 100)
                let r = bits.sub_wrap(v, bits.mul_wrap(q, 100))
                sb.push_i64(q)
                sb.push_byte(48 + r / 10)
                sb.push_byte(48 + r % 10)
                return true
            }
            if ml_ftag_is_narrow(ft) {
                sb.push_i64(ml_const_narrow_val(v, ft))
                return true
            }
        }
        sb.push_i64(v)
        return true
    }
    if ek == NK_LIT_FLOAT {
        sb.push_str(ast_str0(e))
        return true
    }
    if ek == NK_LIT_BOOL && !is_attr {
        if g_n_i0[e] != 0 { sb.push_str("true") } else { sb.push_str("false") }
        return true
    }
    if ek == NK_UNARY && g_n_i0[e] == UOP_NEG {
        let inner: i64 = g_n_i1[e]
        if g_n_kind[inner] == NK_LIT_INT {
            sb.push_i64(0 - g_n_i0[inner])
            return true
        }
    }
    false
}

fn ml_lower_vnode(vn: i64, mut sb: StringBuilder, mut op_k: Vec[i64], mut op_e: Vec[i64], mut op_s0: StrVec, mut op_s1: StrVec) {
    let k: i64 = g_n_kind[vn]
    if k == NK_VNODE_ELEM {
        let raw_tag = ast_str0(vn)
        let is_island = str.eq(raw_tag, "island")
        var tag: str = raw_tag
        if is_island { tag = "grace-island" }
        let elem_id = ast_str1(vn)
        let nattr: i64 = g_n_i0[vn]
        let cls_node: i64 = g_n_i1[vn]
        let total_kids = ast_clen(vn)

        sb.push_byte(60)
        sb.push_str(tag)

        if str.len(elem_id) > 0 {
            sb.push_str(" id=\"")
            html_escape_into(sb, elem_id)
            sb.push_byte(34)
        }

        var cls_sb = StringBuilder.with_capacity(64)
        if cls_node >= 0 {
            let cs = ast_str0(cls_node)
            if str.len(cs) > 0 { cls_sb.push_str(cs) }
        }
        var dyn_class_expr: i64 = -1
        var has_trigger = false
        var ai: i64 = 0
        while ai < nattr {
            let attr = ast_child(vn, ai)
            let raw_an = ast_str0(attr)
            var an: str = raw_an
            if is_island { an = ml_html_map_island_attr(raw_an) }
            if str.eq(an, "data-trigger") { has_trigger = true }
            if str.eq(an, "class") {
                let av: i64 = g_n_i0[attr]
                if av >= 0 {
                    if g_n_kind[av] == NK_LIT_STR {
                        let s = ast_str0(av)
                        if str.len(s) > 0 {
                            if cls_sb.len() > 0 { cls_sb.push_byte(32) }
                            cls_sb.push_str(s)
                        }
                    } else {
                        dyn_class_expr = av
                    }
                }
            }
            ai += 1
        }

        let static_cls = cls_sb.finish()
        if dyn_class_expr >= 0 {
            ml_hop_flush(mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
            ml_hop_emit(HOP_DYN_ATTR, dyn_class_expr, "class", static_cls, mut op_k, mut op_e, mut op_s0, mut op_s1)
        } else if str.len(static_cls) > 0 {
            sb.push_str(" class=\"")
            html_escape_into(sb, static_cls)
            sb.push_byte(34)
        }

        ai = 0
        while ai < nattr {
            let attr = ast_child(vn, ai)
            let raw_an = ast_str0(attr)
            var an: str = raw_an
            if is_island { an = ml_html_map_island_attr(raw_an) }
            if str.eq(an, "class") {
                ai += 1
                continue
            }
            let av: i64 = g_n_i0[attr]
            if av < 0 {
                sb.push_byte(32)
                sb.push_str(an)
            } else if g_n_kind[av] == NK_LIT_BOOL {
                if g_n_i0[av] != 0 {
                    sb.push_byte(32)
                    sb.push_str(an)
                }
            } else if g_n_kind[av] == NK_LIT_STR || g_n_kind[av] == NK_LIT_CSTR {
                let s = ast_str0(av)
                if !(is_island && str.eq(an, "data-props") && str.len(s) == 0) {
                    sb.push_byte(32)
                    sb.push_str(an)
                    sb.push_str("=\"")
                    html_escape_into(sb, s)
                    sb.push_byte(34)
                }
            } else if g_n_kind[av] == NK_LIT_INT {
                sb.push_byte(32)
                sb.push_str(an)
                sb.push_str("=\"")
                sb.push_i64(g_n_i0[av])
                sb.push_byte(34)
            } else {
                ml_hop_flush(mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
                ml_hop_emit(HOP_DYN_ATTR, av, an, "", mut op_k, mut op_e, mut op_s0, mut op_s1)
            }
            ai += 1
        }

        if is_island && !has_trigger {
            sb.push_str(" data-trigger=\"visible\"")
        }

        sb.push_byte(62)
        if !is_void_html_tag(tag) {
            var ci: i64 = nattr
            while ci < total_kids {
                ml_lower_vnode(ast_child(vn, ci), mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
                ci += 1
            }
            sb.push_str("</")
            sb.push_str(tag)
            sb.push_byte(62)
        }
        return
    }

    if k == NK_VNODE_TEXT {
        let e: i64 = g_n_i0[vn]
        if !ml_html_try_static_lit(e, sb, false) {
            ml_hop_flush(mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
            ml_hop_emit(HOP_DYN_TEXT, e, "", "", mut op_k, mut op_e, mut op_s0, mut op_s1)
        }
        return
    }

    if k == NK_VNODE_RAW || k == NK_VNODE_COMP {
        let e: i64 = g_n_i0[vn]
        if g_n_kind[e] == NK_LIT_STR || g_n_kind[e] == NK_LIT_CSTR {
            sb.push_str(ast_str0(e))
        } else {
            ml_hop_flush(mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
            ml_hop_emit(HOP_RAW, e, "", "", mut op_k, mut op_e, mut op_s0, mut op_s1)
        }
        return
    }

    if k == NK_VNODE_CODE {
        ml_hop_flush(mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
        ml_hop_emit(HOP_CODE_GRACE, g_n_i0[vn], "", "", mut op_k, mut op_e, mut op_s0, mut op_s1)
        return
    }

    if k == NK_VNODE_IF {
        let cond: i64 = g_n_i0[vn]
        let then_n: i64 = g_n_i1[vn]
        let total = ast_clen(vn)
        ml_hop_flush(mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
        ml_hop_emit(HOP_IF_BEGIN, cond, "", "", mut op_k, mut op_e, mut op_s0, mut op_s1)
        var i: i64 = 0
        while i < then_n {
            ml_lower_vnode(ast_child(vn, i), mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
            i += 1
        }
        ml_hop_flush(mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
        if then_n < total {
            ml_hop_emit(HOP_IF_ELSE, -1, "", "", mut op_k, mut op_e, mut op_s0, mut op_s1)
            while i < total {
                ml_lower_vnode(ast_child(vn, i), mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
                i += 1
            }
            ml_hop_flush(mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
        }
        ml_hop_emit(HOP_IF_END, -1, "", "", mut op_k, mut op_e, mut op_s0, mut op_s1)
        return
    }

    if k == NK_VNODE_FOR {
        let vname = ast_str0(vn)
        let iter_e: i64 = g_n_i0[vn]
        let total = ast_clen(vn)
        ml_hop_flush(mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
        ml_hop_emit(HOP_FOR_BEGIN, iter_e, vname, "", mut op_k, mut op_e, mut op_s0, mut op_s1)
        var i: i64 = 0
        while i < total {
            ml_lower_vnode(ast_child(vn, i), mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
            i += 1
        }
        ml_hop_flush(mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
        ml_hop_emit(HOP_FOR_END, -1, "", "", mut op_k, mut op_e, mut op_s0, mut op_s1)
        return
    }

    if k == NK_VNODE_STMT {
        ml_hop_flush(mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
        ml_hop_emit(HOP_STMT, g_n_i0[vn], "", "", mut op_k, mut op_e, mut op_s0, mut op_s1)
        return
    }
}

fn ml_lower_html_view_into(view_node: i64, mut op_k: Vec[i64], mut op_e: Vec[i64], mut op_s0: StrVec, mut op_s1: StrVec) {
    var sb = StringBuilder.with_capacity(256)
    let n = ast_clen(view_node)
    var i: i64 = 0
    while i < n {
        ml_lower_vnode(ast_child(view_node, i), mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
        i += 1
    }
    ml_hop_flush(mut sb, mut op_k, mut op_e, mut op_s0, mut op_s1)
}

fn ml_emit_html_view(mut ml: MlCtx, mut m: MirMod, view_node: i64) -> i64 {
    var op_k = Vec[i64].with_capacity(16)
    var op_e = Vec[i64].with_capacity(16)
    var op_s0 = StrVec.with_capacity(16)
    var op_s1 = StrVec.with_capacity(16)
    ml_lower_html_view_into(view_node, mut op_k, mut op_e, mut op_s0, mut op_s1)
    let nops = op_k.len()
    if nops == 0 {
        return ml_const_str(mut ml, mut m, "")
    }
    if nops == 1 && op_k[0] == HOP_STATIC {
        return ml_const_str(mut ml, mut m, op_s0.get(0))
    }
    var cap: i64 = 64
    var i: i64 = 0
    while i < nops {
        let kk: i64 = op_k[i]
        if kk == HOP_STATIC { cap += str.len(op_s0.get(i)) }
        else if kk == HOP_DYN_TEXT || kk == HOP_DYN_ATTR { cap += 64 }
        else if kk == HOP_RAW || kk == HOP_CODE_GRACE || kk == HOP_FOR_BEGIN { cap += 512 }
        i += 1
    }

    let hptr = ml_emit_rt_call1(mut ml, mut m, ML_RT_HTML_WITH_CAP, MT_PTR, ml_const_i64(mut ml, mut m, cap))

    var if_else_bbs = Vec[i64].with_capacity(8)
    var if_end_bbs = Vec[i64].with_capacity(8)
    var if_has_else = Vec[i64].with_capacity(8)
    var if_lmarks = Vec[i64].with_capacity(8)
    var if_dmarks = Vec[i64].with_capacity(8)

    var for_hdr_bbs = Vec[i64].with_capacity(8)
    var for_done_bbs = Vec[i64].with_capacity(8)
    var for_slots = Vec[i64].with_capacity(8)
    var for_lmarks = Vec[i64].with_capacity(8)
    var for_dmarks = Vec[i64].with_capacity(8)

    i = 0
    while i < nops {
        let k: i64 = op_k[i]
        let ex: i64 = op_e[i]
        if k == HOP_STATIC {
            let chunk = op_s0.get(i)
            let _ = ml_emit_rt_call3(mut ml, mut m, ML_RT_HTML_RAW_LEN, MT_VOID, hptr, ml_const_str(mut ml, mut m, chunk), ml_const_i64(mut ml, mut m, str.len(chunk)))
        } else if k == HOP_DYN_TEXT {
            let ek = ml_infer_expr_kind(mut ml, ex)
            let owned = ml.infer_owned
            let v = ml_emit_expr(mut ml, mut m, ex)
            if lk_is_str(ek) {
                let vp = ml_ensure_ty(mut ml, mut m, v, MT_PTR)
                let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_HTML_TEXT, MT_VOID, hptr, vp)
                if owned != 0 && ek == LK_OWNED_STR { ml_emit_drop_ptr_val_sym(mut ml, mut m, vp, ML_RT_STR_FREE, 0) }
            } else if ek == LK_FLOAT {
                let fv = ml_to_f64_numeric(mut ml, mut m, v, ek)
                let text = ml_emit_rt_call2(mut ml, mut m, ML_RT_STR_FROM_F64, MT_PTR, fv, ml_const_i64(mut ml, mut m, -1))
                let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_HTML_RAW, MT_VOID, hptr, text)
                ml_emit_drop_ptr_val_sym(mut ml, mut m, text, ML_RT_STR_FREE, 0)
            } else if ek == LK_BOOL {
                let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_HTML_BOOL, MT_VOID, hptr, ml_ensure_ty(mut ml, mut m, v, MT_I64))
            } else if ek == LK_SCALAR && ml_infer_expr_ftag(mut ml, ex) == FT_U64 {
                let text = ml_emit_rt_call1(mut ml, mut m, ML_RT_STR_FROM_U64, MT_PTR, ml_ensure_ty(mut ml, mut m, v, MT_I64))
                let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_HTML_RAW, MT_VOID, hptr, text)
                ml_emit_drop_ptr_val_sym(mut ml, mut m, text, ML_RT_STR_FREE, 0)
            } else {
                let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_HTML_I64, MT_VOID, hptr, ml_ensure_ty(mut ml, mut m, v, MT_I64))
            }
        } else if k == HOP_DYN_ATTR {
            let aname = op_s0.get(i)
            let pfx = op_s1.get(i)
            let ek = ml_infer_expr_kind(mut ml, ex)
            let owned = ml.infer_owned
            let v = ml_emit_expr(mut ml, mut m, ex)
            if ek == LK_BOOL && str.len(pfx) == 0 {
                let on_bb = mir_add_bb(mut m, ml.fid)
                let off_bb = mir_add_bb(mut m, ml.fid)
                ml_emit_br(mut ml, mut m, v, on_bb, off_bb)
                ml_switch_bb(mut ml, on_bb)
                let sp_an = str.concat(" ", aname)
                let _ = ml_emit_rt_call3(mut ml, mut m, ML_RT_HTML_RAW_LEN, MT_VOID, hptr, ml_const_str(mut ml, mut m, sp_an), ml_const_i64(mut ml, mut m, str.len(sp_an)))
                ml_emit_jmp(mut ml, mut m, off_bb)
                ml_switch_bb(mut ml, off_bb)
            } else {
                var open_sb = StringBuilder.with_capacity(32)
                open_sb.push_byte(32)
                open_sb.push_str(aname)
                open_sb.push_str("=\"")
                if str.len(pfx) > 0 { html_escape_into(mut open_sb, pfx) }
                let open_s = open_sb.finish()
                let _ = ml_emit_rt_call3(mut ml, mut m, ML_RT_HTML_RAW_LEN, MT_VOID, hptr, ml_const_str(mut ml, mut m, open_s), ml_const_i64(mut ml, mut m, str.len(open_s)))
                if lk_is_str(ek) {
                    let vp = ml_ensure_ty(mut ml, mut m, v, MT_PTR)
                    if str.len(pfx) > 0 {
                        let space = mir_add_bb(mut m, ml.fid)
                        let ready = mir_add_bb(mut m, ml.fid)
                        let n = ml_emit_rt_call1(mut ml, mut m, ML_RT_STR_LEN, MT_I64, vp)
                        ml_emit_br(mut ml, mut m, n, space, ready)
                        ml_switch_bb(mut ml, space)
                        let _ = ml_emit_rt_call3(mut ml, mut m, ML_RT_HTML_RAW_LEN, MT_VOID, hptr, ml_const_str(mut ml, mut m, " "), ml_const_i64(mut ml, mut m, 1))
                        ml_emit_jmp(mut ml, mut m, ready)
                        ml_switch_bb(mut ml, ready)
                    }
                    let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_HTML_TEXT, MT_VOID, hptr, vp)
                    if owned != 0 && ek == LK_OWNED_STR { ml_emit_drop_ptr_val_sym(mut ml, mut m, vp, ML_RT_STR_FREE, 0) }
                } else if ek == LK_SCALAR && ml_infer_expr_ftag(mut ml, ex) == FT_U64 {
                    let text = ml_emit_rt_call1(mut ml, mut m, ML_RT_STR_FROM_U64, MT_PTR, ml_ensure_ty(mut ml, mut m, v, MT_I64))
                    let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_HTML_RAW, MT_VOID, hptr, text)
                    ml_emit_drop_ptr_val_sym(mut ml, mut m, text, ML_RT_STR_FREE, 0)
                } else {
                    let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_HTML_I64, MT_VOID, hptr, ml_ensure_ty(mut ml, mut m, v, MT_I64))
                }
                let _ = ml_emit_rt_call3(mut ml, mut m, ML_RT_HTML_RAW_LEN, MT_VOID, hptr, ml_const_str(mut ml, mut m, "\""), ml_const_i64(mut ml, mut m, 1))
            }
        } else if k == HOP_RAW || k == HOP_CODE_GRACE {
            let ek = ml_infer_expr_kind(mut ml, ex)
            let owned = ml.infer_owned
            let vp = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, ex), MT_PTR)
            let sym = if k == HOP_CODE_GRACE { ML_RT_HTML_CODE_GRACE } else { ML_RT_HTML_RAW }
            let _ = ml_emit_rt_call2(mut ml, mut m, sym, MT_VOID, hptr, vp)
            if owned != 0 && ek == LK_OWNED_STR { ml_emit_drop_ptr_val_sym(mut ml, mut m, vp, ML_RT_STR_FREE, 0) }
        } else if k == HOP_IF_BEGIN {
            let cv = ml_emit_expr(mut ml, mut m, ex)
            let tbb = mir_add_bb(mut m, ml.fid)
            let ebb = mir_add_bb(mut m, ml.fid)
            let dbb = mir_add_bb(mut m, ml.fid)
            ml_emit_br(mut ml, mut m, cv, tbb, ebb)
            ml_switch_bb(mut ml, tbb)
            if_else_bbs.push(ebb)
            if_end_bbs.push(dbb)
            if_has_else.push(0)
            if_lmarks.push(ml.loc_kind.len())
            if_dmarks.push(ml.drop_kind.len())
        } else if k == HOP_IF_ELSE {
            let top = if_else_bbs.len() - 1
            let ebb = if_else_bbs[top]
            let dbb = if_end_bbs[top]
            ml_emit_drops_from_sym(mut ml, mut m, if_dmarks[top], 0)
            ml_drop_truncate(mut ml, if_dmarks[top])
            ml_loc_truncate(mut ml, if_lmarks[top])
            if_has_else[top] = 1
            ml_emit_jmp(mut ml, mut m, dbb)
            ml_switch_bb(mut ml, ebb)
        } else if k == HOP_IF_END {
            let ebb = if_else_bbs.pop()
            let dbb = if_end_bbs.pop()
            let he = if_has_else.pop()
            let lm = if_lmarks.pop()
            let dm = if_dmarks.pop()
            ml_emit_drops_from_sym(mut ml, mut m, dm, 0)
            ml_drop_truncate(mut ml, dm)
            ml_loc_truncate(mut ml, lm)
            ml_emit_jmp(mut ml, mut m, dbb)
            if he == 0 {
                ml_switch_bb(mut ml, ebb)
                ml_emit_jmp(mut ml, mut m, dbb)
            }
            ml_switch_bb(mut ml, dbb)
        } else if k == HOP_FOR_BEGIN {
            let vsym = ml_intern_local(mut ml, op_s0.get(i))
            let lm = ml.loc_kind.len()
            let dm = ml.drop_kind.len()
            let slot = ml_alloc_slot(mut ml, mut m, 8, 8)
            let hdr_bb = mir_add_bb(mut m, ml.fid)
            let bod_bb = mir_add_bb(mut m, ml.fid)
            let don_bb = mir_add_bb(mut m, ml.fid)
            if ex >= 0 && g_n_kind[ex] == NK_RANGE {
                let lo = if g_n_i0[ex] >= 0 { ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ex]), MT_I64) } else { ml_const_i64(mut ml, mut m, 0) }
                let hi = if g_n_i1[ex] >= 0 { ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i1[ex]), MT_I64) } else { ml_const_i64(mut ml, mut m, 0) }
                let cc = if g_n_i2[ex] != 0 { CC_SLE } else { CC_SLT }
                ml_store_slot(mut ml, mut m, slot, MT_I64, 0, lo)
                ml_emit_jmp(mut ml, mut m, hdr_bb)
                ml_switch_bb(mut ml, hdr_bb)
                let cur = ml_load_slot(mut ml, mut m, slot, MT_I64, 0)
                ml_emit_br_icmp(mut ml, mut m, cc, cur, hi, bod_bb, don_bb)
                ml_switch_bb(mut ml, bod_bb)
                ml_loc_push_sym(mut ml, vsym, slot, LK_SCALAR, 0)
            } else {
                let col_v = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, ex), MT_PTR)
                let ck = ml_infer_expr_kind(mut ml, ex)
                let lv = ml_collection_len(mut ml, mut m, col_v, ck)
                ml_store_slot(mut ml, mut m, slot, MT_I64, 0, ml_const_i64(mut ml, mut m, 0))
                ml_emit_jmp(mut ml, mut m, hdr_bb)
                ml_switch_bb(mut ml, hdr_bb)
                let cur = ml_load_slot(mut ml, mut m, slot, MT_I64, 0)
                ml_emit_br_icmp(mut ml, mut m, CC_SLT, cur, lv, bod_bb, don_bb)
                ml_switch_bb(mut ml, bod_bb)
                ml_bind_element(mut ml, mut m, ex, col_v, ck, cur, vsym)
            }
            for_hdr_bbs.push(hdr_bb)
            for_done_bbs.push(don_bb)
            for_slots.push(slot)
            for_lmarks.push(lm)
            for_dmarks.push(dm)
        } else if k == HOP_FOR_END {
            let hdr_bb = for_hdr_bbs.pop()
            let don_bb = for_done_bbs.pop()
            let slot = for_slots.pop()
            let lm = for_lmarks.pop()
            let dm = for_dmarks.pop()
            ml_emit_drops_from_sym(mut ml, mut m, dm, 0)
            ml_drop_truncate(mut ml, dm)
            let cur = ml_load_slot(mut ml, mut m, slot, MT_I64, 0)
            let nxt = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_ADD, MT_I64, 0, nxt, cur, ml_const_i64(mut ml, mut m, 1), -1, 0)
            ml_store_slot(mut ml, mut m, slot, MT_I64, 0, nxt)
            ml_emit_jmp(mut ml, mut m, hdr_bb)
            ml_switch_bb(mut ml, don_bb)
            ml_loc_truncate(mut ml, lm)
        } else if k == HOP_STMT {
            ml_emit_stmt(mut ml, mut m, ex)
        }
        i += 1
    }

    let result = ml_emit_rt_call1(mut ml, mut m, ML_RT_HTML_FINISH, MT_PTR, hptr)
    let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_HTML_FREE, MT_VOID, hptr)
    result
}

fn ml_ui_event_kind(name: str) -> i64 {
    if str.eq(name, "on_draw") { return LK_UI_CANVAS }
    if str.eq(name, "on_change") || str.eq(name, "on_input") || str.eq(name, "on_submit") ||
       str.eq(name, "on_message") || str.eq(name, "on_navigate") || str.eq(name, "on_url") ||
       str.eq(name, "on_select") { return LK_STR }
    if str.eq(name, "on_toggle") || str.eq(name, "on_hover") { return LK_BOOL }
    if str.eq(name, "on_slide") || str.eq(name, "on_scroll") { return LK_FLOAT }
    LK_UI_EVENT
}

fn ml_ui_callback_arity(mut ml: MlCtx, expr: i64, name: str) -> i64 {
    if g_n_kind[expr] == NK_CLOSURE { return ast_clen(expr) }
    let tks = ml_infer_expr_tkinds(mut ml, expr)
    if tks > 0 {
        let ar = ml_fn_tk_arity(ml_sym_str(ml, tks))
        if ar >= 0 { return ar }
    }
    if ml_ui_event_kind(name) == LK_UI_EVENT { return 0 }
    1
}

fn ml_ui_style_id(mut ml: MlCtx, mut m: MirMod, style: i64, expr: i64) -> i64 {
    let mid = g_mod_by_key.get_or("std.ui_pure", -1)
    if mid < 0 { return ml_error(mut ml, mut m, expr, "UI styles require std.ui_pure") }
    let ps = ml_mod_mangle_sym(mut ml, mid, MS_PURE_STYLE)
    let offset = g_ml_struct_foff.get_or(ml_pack2(ps, SYM_ID), -1)
    if offset < 0 { return ml_error(mut ml, mut m, expr, "missing PureStyle.id") }
    let id = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, id, style, -1, -1, offset)
    id
}

// Build nested elements in preorder in the same PureUiNode. A saved cursor
// identifies the parent even if the children resize the backing vectors.
fn ml_emit_ui_element(mut ml: MlCtx, mut m: MirMod, vn: i64, parent: i64) -> i64 {
    let nattr: i64 = g_n_i0[vn]
    let cls_node: i64 = g_n_i1[vn]
    let tag_v = ml_const_ast_str0(mut ml, mut m, vn)
    let eid_v = ml_const_ast_str1(mut ml, mut m, vn)
    let cls_v = if cls_node >= 0 { ml_const_ast_str0(mut ml, mut m, cls_node) } else { ml_const_sym_str(mut ml, mut m, 0) }
    var el = parent
    var cursor = -1
    if parent < 0 {
        el = ml_emit_rt_call3(mut ml, mut m, ML_RT_UI_ELEM, MT_PTR, tag_v, eid_v, cls_v)
    } else {
        cursor = ml_emit_rt_call4(mut ml, mut m, ML_RT_UI_BEGIN_CHILD, MT_I64, parent, tag_v, eid_v, cls_v)
    }

    var ai: i64 = 0
    while ai < nattr {
        let attr = ast_child(vn, ai)
        let av: i64 = g_n_i0[attr]
        let an_v = ml_const_ast_str0(mut ml, mut m, attr)
        if av < 0 {
            let _ = ml_emit_rt_call3(mut ml, mut m, ML_RT_UI_SET_PROP_BOOL, MT_VOID, el, an_v, ml_const_i64(mut ml, mut m, 1))
        } else {
            let ak = ml_infer_expr_kind(mut ml, av)
            let val = if g_n_kind[av] == NK_CLOSURE {
                ml_emit_closure_val(mut ml, mut m, av, ml_ui_event_kind(ast_str0(attr)), LK_SCALAR, false)
            } else { ml_emit_expr(mut ml, mut m, av) }
            if ml.terminated != 0 { return -1 }
            if lk_is_str(ak) {
                let _ = ml_emit_rt_call3(mut ml, mut m, ML_RT_UI_SET_PROP_STR, MT_VOID, el, an_v, ml_ensure_ty(mut ml, mut m, val, MT_PTR))
                ml_release_text_temp(mut ml, mut m, av, val)
            } else if ak == LK_BOOL {
                let _ = ml_emit_rt_call3(mut ml, mut m, ML_RT_UI_SET_PROP_BOOL, MT_VOID, el, an_v, ml_ensure_ty(mut ml, mut m, val, MT_I64))
            } else if ak == LK_FLOAT {
                let _ = ml_emit_rt_call3(mut ml, mut m, ML_RT_UI_SET_PROP_F64, MT_VOID, el, an_v, ml_ensure_ty(mut ml, mut m, val, MT_F64))
            } else if ak == LK_UI_STYLE {
                let sid = ml_ui_style_id(mut ml, mut m, val, av)
                let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_UI_SET_STYLE, MT_VOID, el, sid)
            } else if ak == LK_FN {
                let arity = ml_ui_callback_arity(mut ml, av, ast_str0(attr))
                let _ = ml_emit_rt_call4(mut ml, mut m, ML_RT_UI_SET_PROP_FN, MT_VOID, el, an_v, ml_ensure_ty(mut ml, mut m, val, MT_I64), ml_const_i64(mut ml, mut m, arity))
            } else if ak == LK_SCALAR && ml_infer_expr_ftag(mut ml, av) == FT_U64 {
                let text = ml_emit_rt_call1(mut ml, mut m, ML_RT_STR_FROM_U64, MT_PTR, ml_ensure_ty(mut ml, mut m, val, MT_I64))
                let _ = ml_emit_rt_call3(mut ml, mut m, ML_RT_UI_SET_PROP_STR, MT_VOID, el, an_v, text)
                ml_emit_drop_ptr_val_sym(mut ml, mut m, text, ML_RT_STR_FREE, 0)
            } else {
                let _ = ml_emit_rt_call3(mut ml, mut m, ML_RT_UI_SET_PROP_I64, MT_VOID, el, an_v, ml_ensure_ty(mut ml, mut m, val, MT_I64))
            }
        }
        ai += 1
    }
    var ci: i64 = nattr
    let nch = ast_clen(vn)
    while ci < nch && ml.terminated == 0 {
        ml_emit_ui_node_into(mut ml, mut m, el, ast_child(vn, ci))
        ci += 1
    }
    if parent >= 0 && ml.terminated == 0 {
        let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_UI_END_CHILD, MT_VOID, el, cursor)
    }
    el
}

fn ml_emit_ui_node_into(mut ml: MlCtx, mut m: MirMod, parent: i64, vn: i64) {
    let k: i64 = g_n_kind[vn]
    if k == NK_VNODE_ELEM {
        let _ = ml_emit_ui_element(mut ml, mut m, vn, parent)
        return
    }
    if k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP {
        let ex: i64 = g_n_i0[vn]
        let ek = ml_infer_expr_kind(mut ml, ex)
        let owned = ml.infer_owned != 0
        let val = ml_emit_expr(mut ml, mut m, ex)
        if ml.terminated != 0 { return }
        if ek == LK_UINODE {
            let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_UI_APPEND_CHILD, MT_VOID, parent, val)
            // append_child has copied the component tree. Never consume a
            // caller's named node or a component returning a borrowed alias.
            if owned && (g_n_kind[ex] == NK_CALL || g_n_kind[ex] == NK_METHOD_CALL || g_n_kind[ex] == NK_VIEW) {
                ml_emit_drop_ptr_val_sym(mut ml, mut m, val, ML_RT_UI_FREE, 0)
            }
        } else if lk_is_str(ek) {
            let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_UI_APPEND_TEXT, MT_VOID, parent, ml_ensure_ty(mut ml, mut m, val, MT_PTR))
            ml_release_text_temp(mut ml, mut m, ex, val)
        } else if ek == LK_FLOAT {
            let fv = ml_to_f64_numeric(mut ml, mut m, val, ek)
            let text = ml_emit_rt_call2(mut ml, mut m, ML_RT_STR_FROM_F64, MT_PTR, fv, ml_const_i64(mut ml, mut m, -1))
            let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_UI_APPEND_TEXT, MT_VOID, parent, text)
            ml_emit_drop_ptr_val_sym(mut ml, mut m, text, ML_RT_STR_FREE, 0)
        } else if ek == LK_BOOL {
            let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_UI_APPEND_BOOL, MT_VOID, parent, val)
        } else if ek == LK_SCALAR && ml_infer_expr_ftag(mut ml, ex) == FT_U64 {
            let text = ml_emit_rt_call1(mut ml, mut m, ML_RT_STR_FROM_U64, MT_PTR, ml_ensure_ty(mut ml, mut m, val, MT_I64))
            let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_UI_APPEND_TEXT, MT_VOID, parent, text)
            ml_emit_drop_ptr_val_sym(mut ml, mut m, text, ML_RT_STR_FREE, 0)
        } else {
            let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_UI_APPEND_I64, MT_VOID, parent, ml_ensure_ty(mut ml, mut m, val, MT_I64))
        }
        return
    }
    if k == NK_VNODE_IF {
        let cv = ml_emit_expr(mut ml, mut m, g_n_i0[vn])
        let then_n: i64 = g_n_i1[vn]
        let total = ast_clen(vn)
        let tbb = mir_add_bb(mut m, ml.fid)
        let ebb = mir_add_bb(mut m, ml.fid)
        let dbb = mir_add_bb(mut m, ml.fid)
        ml_emit_br(mut ml, mut m, cv, tbb, ebb)
        ml_switch_bb(mut ml, tbb)
        let lm = ml.loc_kind.len()
        let dm = ml.drop_kind.len()
        var i: i64 = 0
        while i < then_n { ml_emit_ui_node_into(mut ml, mut m, parent, ast_child(vn, i)); i += 1 }
        ml_emit_drops_from_sym(mut ml, mut m, dm, 0)
        ml_drop_truncate(mut ml, dm)
        ml_loc_truncate(mut ml, lm)
        ml_emit_jmp(mut ml, mut m, dbb)
        ml_switch_bb(mut ml, ebb)
        while i < total { ml_emit_ui_node_into(mut ml, mut m, parent, ast_child(vn, i)); i += 1 }
        ml_emit_drops_from_sym(mut ml, mut m, dm, 0)
        ml_drop_truncate(mut ml, dm)
        ml_loc_truncate(mut ml, lm)
        ml_emit_jmp(mut ml, mut m, dbb)
        ml_switch_bb(mut ml, dbb)
        return
    }
    if k == NK_VNODE_FOR {
        let iter: i64 = g_n_i0[vn]
        let vsym: i64 = g_n_sym0[vn]
        let lm = ml.loc_kind.len()
        let slot = ml_alloc_slot(mut ml, mut m, 8, 8)
        let hdr_bb = mir_add_bb(mut m, ml.fid)
        let bod_bb = mir_add_bb(mut m, ml.fid)
        let don_bb = mir_add_bb(mut m, ml.fid)
        let dm = ml.drop_kind.len()
        let range = g_n_kind[iter] == NK_RANGE
        var lo = ml_const_i64(mut ml, mut m, 0)
        var hi = -1
        var collection = -1
        var ck = LK_SCALAR
        var cc = CC_SLT
        if range {
            if g_n_i0[iter] >= 0 { lo = ml_emit_expr(mut ml, mut m, g_n_i0[iter]) }
            hi = ml_emit_expr(mut ml, mut m, g_n_i1[iter])
            if g_n_i2[iter] != 0 { cc = CC_SLE }
        } else {
            ck = ml_infer_expr_kind(mut ml, iter)
            collection = ml_emit_expr(mut ml, mut m, iter)
            hi = ml_collection_len(mut ml, mut m, collection, ck)
        }
        ml_store_slot(mut ml, mut m, slot, MT_I64, 0, lo)
        ml_emit_jmp(mut ml, mut m, hdr_bb)
        ml_switch_bb(mut ml, hdr_bb)
        let cur = ml_load_slot(mut ml, mut m, slot, MT_I64, 0)
        ml_emit_br_icmp(mut ml, mut m, cc, cur, hi, bod_bb, don_bb)
        ml_switch_bb(mut ml, bod_bb)
        if range { ml_loc_push_sym(mut ml, vsym, slot, LK_SCALAR, 0) }
        else { ml_bind_element(mut ml, mut m, iter, collection, ck, cur, vsym) }
        var i = 0
        while i < ast_clen(vn) { ml_emit_ui_node_into(mut ml, mut m, parent, ast_child(vn, i)); i += 1 }
        ml_emit_drops_from_sym(mut ml, mut m, dm, 0)
        ml_drop_truncate(mut ml, dm)
        let nx = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_ADD, MT_I64, 0, nx, cur, ml_const_i64(mut ml, mut m, 1), -1, 0)
        ml_store_slot(mut ml, mut m, slot, MT_I64, 0, nx)
        ml_emit_jmp(mut ml, mut m, hdr_bb)
        ml_switch_bb(mut ml, don_bb)
        ml_loc_truncate(mut ml, lm)
        return
    }
    if k == NK_VNODE_STMT { ml_emit_stmt(mut ml, mut m, g_n_i0[vn]) }
}

fn ml_emit_ui_view(mut ml: MlCtx, mut m: MirMod, view_node: i64) -> i64 {
    let n = ast_clen(view_node)
    if n == 1 && g_n_kind[ast_child(view_node, 0)] == NK_VNODE_ELEM {
        return ml_emit_ui_element(mut ml, mut m, ast_child(view_node, 0), -1)
    }
    let frag = ml_emit_rt_call0(mut ml, mut m, ML_RT_UI_FRAGMENT, MT_PTR)
    var i: i64 = 0
    while i < n { ml_emit_ui_node_into(mut ml, mut m, frag, ast_child(view_node, i)); i += 1 }
    frag
}

// Module declarations are indexed before lowering. Only calls and function-address
// uses enqueue a body. This keeps unrelated runtime facilities out of the image.

fn ml_error(mut ml: MlCtx, mut m: MirMod, e: i64, why: str) -> i64 {
    ml_diag_error(mut ml, "native_lowering", why, g_n_start[e], g_n_end[e], "")
    if ml.terminated != 0 { return -1 }
    ml_const_i64(mut ml, mut m, 0)
}

fn ml_queue_fn_sym(mut ml: MlCtx, mut m: MirMod, name_sym: i64) -> i64 {
    var sym = name_sym
    let prior = g_ml_sym_to_fid.get_or(sym, -1)
    if prior >= 0 { return prior }
    let rt = g_ml_runtime.get_or(sym, 0)
    if rt > 0 {
        sym = rt
        let p2 = g_ml_sym_to_fid.get_or(sym, -1)
        if p2 >= 0 {
            if ml.is_par == 0 { g_ml_sym_to_fid.insert(name_sym, p2) }
            return p2
        }
    }
    let f = g_ml_defined_fns.get_or(sym, -1)
    let synth_st = if f < 0 { g_ml_synth_drop_st.get_or(sym, 0) } else { 0 }
    let synth_en = if f < 0 && synth_st <= 0 { g_ml_synth_drop_en.get_or(sym, 0) } else { 0 }
    if f < 0 && synth_st <= 0 && synth_en <= 0 { return -1 }
    if ml.is_par != 0 {
        let seq = ml.cur_pfn_seq
        ml.cur_pfn_seq = seq + 1
        let ex = ml.pend_fn_map.get_or(sym, -1)
        if ex != -1 {
            let idx = (0 - ex) - ML_TAG_FN
            let oc = ml.pend_fn_caller[idx]
            if ml.cur_global_fid < oc || (ml.cur_global_fid == oc && seq < ml.pend_fn_seq[idx]) {
                ml.pend_fn_caller[idx] = ml.cur_global_fid
                ml.pend_fn_seq[idx] = seq
            }
            return ex
        }
        let idx = ml.pend_fn_sym.len()
        ml.pend_fn_sym.push(sym)
        ml.pend_fn_caller.push(ml.cur_global_fid)
        ml.pend_fn_seq.push(seq)
        let tag = 0 - (ML_TAG_FN + idx)
        ml.pend_fn_map.insert(sym, tag)
        if sym != name_sym { ml.pend_fn_map.insert(name_sym, tag) }
        return tag
    }
    if synth_st > 0 || synth_en > 0 {
        let fid = mir_add_fn(mut m, ml_sym_str(ml, sym), 1, MT_VOID, 0)
        ml_sync_fid_vecs(fid)
        g_ml_fid_sym[fid] = sym
        g_ml_fid_ast[fid] = if synth_st > 0 { -2 } else { -3 }
        g_ml_fid_pmty_off[fid] = -1
        g_ml_fid_pcount[fid] = 1
        g_ml_fid_flags[fid] = 0
        g_ml_sym_to_fid.insert(sym, fid)
        if sym != name_sym { g_ml_sym_to_fid.insert(name_sym, fid) }
        return fid
    }
    let flags = g_n_i0[f]
    var mf = 0
    if (flags & FN_INLINE) != 0 { mf |= MF_INLINE }
    if (flags & FN_NOINLINE) != 0 { mf |= MF_NOINLINE }
    if (flags & FN_HOT) != 0 { mf |= MF_HOT }
    if (flags & FN_COLD) != 0 { mf |= MF_COLD }
    if (flags & FN_EXPORT) != 0 { mf |= MF_EXPORT }
    if g_ast_tail_fns.contains(f) { mf |= MF_TAIL_CALLER }
    let ret_lk = g_ml_fn_ret_kind.get_or(sym, LK_SCALAR)
    let is_pair = ml_is_pair(ret_lk)
    let sret = if is_pair { 1 } else { 0 }
    let pcnt = g_ml_fn_param_count.get_or(sym, 0)
    let mir_np = g_ml_fn_cabi_mir_np.get_or(sym, pcnt)
    let fid = mir_add_fn(mut m, ml_sym_str(ml, sym), mir_np + sret, g_ml_fn_ret_mtys.get_or(sym, MT_VOID), mf)
    ml_sync_fid_vecs(fid)
    g_ml_fid_sym[fid] = sym
    g_ml_fid_ast[fid] = f
    g_ml_fid_pmty_off[fid] = g_ml_fn_pmty_off.get_or(sym, -1)
    g_ml_fid_pcount[fid] = pcnt
    var ff: i64 = 0
    if g_ml_throwing_fns.contains(sym) { ff |= 1 }
    if g_ml_fn_ret_is_ref.contains(sym) { ff |= 2 }
    if is_pair { ff |= 4 }
    g_ml_fid_flags[fid] = ff
    g_ml_sym_to_fid.insert(sym, fid)
    if sym != name_sym { g_ml_sym_to_fid.insert(name_sym, fid) }
    let raw_sym: i64 = g_n_sym0[f]
    if g_mod_is_rt[g_n_mod[f]] != 0 && sym_starts_with_grace(raw_sym) {
        m.fn_name_map.insert(sym_str(raw_sym), fid)
        g_ml_sym_to_fid.insert(raw_sym, fid)
    }
    fid
}

pub fn ml_queue_fn(mut ml: MlCtx, mut m: MirMod, name: str) -> i64 {
    ml_queue_fn_sym(mut ml, mut m, ml_intern_local(mut ml, name))
}

fn ml_declare_fn(mut ml: MlCtx, f: i64, owner_sym: i64) {
    let mid = g_n_mod[f]
    let raw_sym: i64 = g_n_sym0[f]
    let fflags: i64 = g_n_i0[f]
    let external = (fflags & FN_EXTERN) != 0
    if !external && g_n_i2[f] < 0 { return }
    var sym: i64 = 0
    if external {
        sym = raw_sym
    } else if owner_sym > 0 {
        sym = ml_sym_concat_und(mut ml, owner_sym, raw_sym)
        g_ml_owner.insert(sym, owner_sym)
        g_ml_impl_mth.insert(ml_pack2(owner_sym, raw_sym), sym)
        if raw_sym == SYM_DROP { g_ml_struct_drop_fn.insert(owner_sym, sym) }
    } else {
        sym = ml_mod_mangle_sym(mut ml, mid, raw_sym)
        if raw_sym > 0 && raw_sym < g_ml_fn_raw_syms.len() {
            g_ml_fn_raw_syms[raw_sym] = 1
        }
    }
    if !external {
        g_ml_defined_fns.insert(sym, f)
        if (fflags & FN_SERVER) != 0 { g_ml_has_server_fn = 1 }
        if (fflags & FN_EXPORT) != 0 {
            if g_link_platform == NATIVE_WEB && (fflags & FN_SERVER) != 0 {
                ml_diag_error(mut ml, "server_export", "cannot export a server function to the browser", g_n_start[f], g_n_end[f], "")
            } else { g_ml_exports.push(sym) }
        }
        if g_mod_is_rt[mid] != 0 && sym_starts_with_grace(raw_sym) {
            g_ml_runtime.insert(raw_sym, sym)
            let rs = sym_str(raw_sym)
            let rlen = str.len(rs)
            if rlen > 6 {
                g_ml_runtime_short.insert(sym_intern_str(str.slice(rs, 6, rlen)), sym)
            }
        }
    }
    let rty = g_n_i1[f]
    var rk: i64 = LK_SCALAR
    var rmt: i64 = MT_VOID
    var rst: i64 = 0
    var rtup: i64 = 0
    var ve: i64 = 0
    var rft: i64 = FT_I64
    if rty >= 0 {
        let rk_node = g_n_kind[rty]
        if rk_node == NK_TY_PATH && g_n_sym0[rty] == g_n_sym1[rty] && (ml_sym_flags(ml, g_n_sym1[rty]) & SYMF_PRIM_ANY) != 0 {
            let ls = g_n_sym1[rty]
            rk = ml_lk_from_sym(ls)
            rmt = if ls == MS_F64 { MT_F64 } else if ls == MS_F32 { MT_F32 } else if ls == MS_BOOL { MT_BOOL } else if rk != LK_SCALAR { ml_lk_to_mty(rk) } else { MT_I64 }
            rft = ml_ftag_from_sym(ls)
        } else {
            rk = ml_infer_type_node_kind(mut ml, rty)
            rmt = ml_type_node_to_mty(mut ml, rty)
            rst = ml_resolve_type_tag_in(mut ml, rty, mid)
            rtup = ml_encode_tuple_type_kinds(mut ml, rty)
            ve = ml_velem_from_type_in(mut ml, rty, mid)
            rft = ml_ftag_from_type_node(mut ml, rty)
            if rk_node == NK_TY_REF {
                g_ml_fn_ret_borrowed.insert(sym, 1)
                if !ml_ty_is_handle_ptr(mut ml, rty, mid) { g_ml_fn_ret_is_ref.insert(sym, 1) }
            }
        }
    }
    if g_n_i3[f] >= 0 {
        g_ml_throwing_fns.insert(sym, 1)
        if rmt == MT_VOID || rmt == MT_BOOL { rmt = MT_I64 }
        if rmt == MT_F32 { rmt = MT_F64 }
    }
    if rst != 0 { g_ml_fn_ret_stype.insert(sym, rst) }
    if rtup > 0 { g_ml_fn_ret_tkinds.insert(sym, rtup) }
    if ve != 0 {
        g_ml_fn_ret_velem.insert(sym, ve); rk = LK_FLAT_VEC
        if ve >= FT_U8 && ve <= FT_U64 { ml.any_int_flat_vec = 1 }
    }
    if sym == SYM_MAIN && rmt == MT_VOID { rmt = MT_I64 }
    if external { g_ml_ext_fn_ret_lk.insert(sym, rk) }
    else if rk == LK_STR && !g_ml_fn_ret_borrowed.contains(sym) { g_ml_str_fns.push(sym) }
    else if rk == LK_UINODE && !g_ml_fn_ret_borrowed.contains(sym) && ml_fn_returns_owned(mut ml, f, LK_UINODE) { g_ml_ui_owned.insert(sym, 1) }
    g_ml_fn_ret_kind.insert(sym, rk)
    g_ml_fn_ret_mtys.insert(sym, rmt)
    if !external && ml_ftag_is_int(rft) && rft != FT_I64 { g_ml_fn_ret_ftag.insert(sym, rft) }

    if external && (fflags & FN_VARIADIC) != 0 { g_ml_ext_variadic.insert(sym, 1) }
    let cl = ast_clen(f)
    let pmty_start = g_ml_pmty_pool.len()
    var mask: i64 = 0
    var cfn_mask: i64 = 0
    var take_mask: i64 = 0
    var take_str_mask: i64 = 0
    var np: i64 = 0
    var i: i64 = 0
    while i < cl {
        let p = ast_child(f, i)
        if g_n_kind[p] == NK_PARAM {
            let ty = g_n_i1[p]
            var mt = ml_type_node_to_mty(mut ml, ty)
            if mt == MT_VOID { mt = MT_I64 }
            let is_ref = ml_param_is_ref_slot(mut ml, p)
            if is_ref && np < 62 { mask = mask | (1 << np) }
            if ml_infer_type_node_kind(mut ml, ty) == LK_CFN && np < 62 {
                cfn_mask = cfn_mask | (1 << np)
            }
            if g_n_i0[p] == PM_TAKE && np < 62 {
                take_mask = take_mask | (1 << np)
                if np == 0 && g_n_i2[p] != 0 { g_ml_take_self_mths.insert(raw_sym, 1) }
                if lk_is_str(ml_infer_type_node_kind(mut ml, ty)) { take_str_mask = take_str_mask | (1 << np) }
            }
            if g_n_i2[p] != 0 || is_ref { mt = MT_PTR }
            g_ml_pmty_pool.push(mt)
            np += 1
        }
        i += 1
    }
    if mask != 0 { g_ml_fn_ref_mask.insert(sym, mask) }
    if cfn_mask != 0 { g_ml_fn_cfn_mask.insert(sym, cfn_mask) }
    if take_mask != 0 { g_ml_fn_take_mask.insert(sym, take_mask) }
    if take_str_mask != 0 { g_ml_fn_take_str_mask.insert(sym, take_str_mask) }
    g_ml_fn_param_count.insert(sym, np)
    if np > 0 { g_ml_fn_pmty_off.insert(sym, pmty_start) }
    if (fflags & (FN_EXTERN | FN_C_ABI)) != 0 {
        g_ml_cabi_fn_syms.push(sym)
        g_ml_cabi_fn_asts.push(f)
    }
}

fn ml_resolve_cabi_sigs(mut ml: MlCtx) {
    let saved_mod = ml.cur_mod
    var fi: i64 = 0
    while fi < g_ml_cabi_fn_syms.len() {
        let sym = g_ml_cabi_fn_syms[fi]
        let f = g_ml_cabi_fn_asts[fi]
        let mid = g_n_mod[f]
        ml.cur_mod = mid
        let rst = g_ml_fn_ret_stype.get_or(sym, 0)
        let rsz = ml_c_struct_byval_size(mut ml, rst)
        if rsz > 0 {
            g_ml_fn_cabi_ret_sz.insert(sym, rsz)
            g_ml_fn_ret_mtys.insert(sym, MT_I64)
        }
        let cl = ast_clen(f)
        let pinfo_start = g_ml_cabi_pinfo_pool.len()
        var any_struct_p = false
        var mir_np: i64 = 0
        var i: i64 = 0
        while i < cl {
            let p = ast_child(f, i)
            if g_n_kind[p] == NK_PARAM {
                let ty = g_n_i1[p]
                let is_byval = g_n_i0[p] != PM_MUT && g_n_i2[p] == 0 && (ty < 0 || g_n_kind[ty] != NK_TY_REF)
                let pst = if is_byval { ml_resolve_type_struct_in(mut ml, ty, mid) } else { 0 }
                let psz = if pst > 0 { ml_c_struct_byval_size(mut ml, pst) } else { 0 }
                g_ml_cabi_pinfo_pool.push(psz)
                if psz > 0 { any_struct_p = true }
                mir_np += if psz >= 9 { 2 } else { 1 }
            }
            i += 1
        }
        if any_struct_p {
            g_ml_fn_cabi_pinfo_off.insert(sym, pinfo_start)
            g_ml_fn_cabi_mir_np.insert(sym, mir_np)
        } else {
            g_ml_cabi_pinfo_pool.set_len(pinfo_start)
        }
        fi += 1
    }
    ml.cur_mod = saved_mod
}

fn ml_ensure_struct_layout(mut ml: MlCtx, st_sym: i64) {
    if st_sym <= 0 || g_ml_struct_size.contains(st_sym) { return }
    let it = g_ml_struct_decl.get_or(st_sym, -1)
    if it < 0 { return }
    if g_ml_struct_visiting.contains(st_sym) {
        ml_diag_error(mut ml, "cyclic_struct",
            str.concat("cyclic inline C struct layout involving `", str.concat(ast_str0(it), "`")),
            g_n_start[it], g_n_end[it],
            "break the cycle by using a pointer/i64 field instead of an inline value"
        )
        g_ml_struct_size.insert(st_sym, 8)
        g_ml_struct_align.insert(st_sym, 8)
        return
    }
    g_ml_struct_visiting.insert(st_sym, 1)
    let saved_mod = ml.cur_mod
    ml.cur_mod = g_n_mod[it]
    ml_layout_struct(mut ml, it, st_sym)
    ml.cur_mod = saved_mod
    let _ = g_ml_struct_visiting.remove(st_sym)
}

fn ml_layout_struct(mut ml: MlCtx, it: i64, st_sym: i64) {
    let flags: i64 = g_n_i0[it]
    let packed = (flags & STRUCT_PACKED) != 0
    let is_c = (flags & (STRUCT_VALUE | STRUCT_PACKED)) != 0
    if (flags & STRUCT_COPY) != 0 { g_ml_struct_is_copy.insert(st_sym, 1) }
    var off = 0
    var align = 1
    let nf = ast_clen(it)
    g_ml_struct_flen.insert(st_sym, nf)
    var i = 0
    while i < nf {
        let f = ast_child(it, i)
        let key = ml_pack2(st_sym, g_n_sym0[f])
        let raw_ty = g_n_i0[f]
        let ty = if raw_ty >= 0 { ml_unwrap_type_alias(mut ml, raw_ty) } else { -1 }
        if (raw_ty >= 0 && g_n_kind[raw_ty] == NK_TY_REF) || (ty >= 0 && g_n_kind[ty] == NK_TY_REF) {
            g_ml_struct_fref.insert(key, 1)
        }
        var tag: i64 = FT_I64
        var fkind: i64 = LK_SCALAR
        var st: i64 = 0
        var ve: i64 = 0
        var size: i64 = 8
        var falign: i64 = 8
        var is_inline = false
        if is_c && ty >= 0 && g_n_kind[ty] == NK_TY_ARRAY {
            let elem_ty = ml_unwrap_type_alias(mut ml, g_n_i0[ty])
            var arr_len = ml_eval_const_i64(mut ml, g_n_i1[ty])
            if arr_len < 0 {
                ml_diag_error(mut ml, "invalid_array_len", "fixed-size array length must be non-negative", g_n_start[f], g_n_end[f], "")
                arr_len = 0
            }
            let est = ml_resolve_type_struct_in(mut ml, elem_ty, ml.cur_mod)
            var aft: i64 = FT_I64
            var alk: i64 = LK_SCALAR
            var esz: i64 = 8
            var eal: i64 = 8
            if est > 0 && g_ml_struct_is_c.contains(est) {
                ml_ensure_struct_layout(mut ml, est)
                esz = g_ml_struct_size.get_or(est, 8)
                eal = g_ml_struct_align.get_or(est, 1)
                aft = 0 - est
                alk = LK_SCALAR
            } else {
                aft = ml_ftag_from_type_node(mut ml, elem_ty)
                alk = ml_infer_type_node_kind(mut ml, elem_ty)
                esz = ml_ftag_size(aft)
                eal = esz
                if ml_ftag_is_int(aft) && aft != FT_I64 { ml.any_non_i64_field = 1 }
            }
            if eal < 1 { eal = 1 }
            size = arr_len * esz
            falign = eal
            g_ml_struct_f_arr_len.insert(key, arr_len)
            g_ml_struct_f_arr_ftag.insert(key, aft)
            g_ml_struct_f_arr_lk.insert(key, alk)
            g_ml_struct_has_inline.insert(st_sym, 1)
            is_inline = true
        } else if ty >= 0 && g_n_kind[ty] == NK_TY_PATH && g_n_sym0[ty] == g_n_sym1[ty] && (ml_sym_flags(ml, g_n_sym1[ty]) & SYMF_PRIM_ANY) != 0 {
            let ls = g_n_sym1[ty]
            tag = ml_ftag_from_sym(ls)
            fkind = ml_lk_from_sym(ls)
            size = ml_ftag_size(tag)
            falign = size
        } else {
            tag = ml_ftag_from_type_node(mut ml, ty)
            fkind = ml_infer_type_node_kind(mut ml, ty)
            st = ml_resolve_type_struct_in(mut ml, ty, ml.cur_mod)
            ve = ml_velem_from_type_in(mut ml, ty, ml.cur_mod)
            if is_c && st > 0 && g_ml_struct_is_c.contains(st) {
                ml_ensure_struct_layout(mut ml, st)
                size = g_ml_struct_size.get_or(st, 8)
                falign = g_ml_struct_align.get_or(st, 1)
                if falign < 1 { falign = 1 }
                g_ml_struct_f_inline_st.insert(key, st)
                g_ml_struct_has_inline.insert(st_sym, 1)
                is_inline = true
            } else {
                size = ml_ftag_size(tag)
                falign = size
            }
        }
        if !packed {
            if falign < 1 { falign = 1 }
            if align < falign { align = falign }
            off = (off + falign - 1) & -falign
        }
        g_ml_struct_fidx.insert(key, i)
        g_ml_struct_foff.insert(key, off)
        g_ml_struct_ftag.insert(key, tag)
        if !is_inline && ml_ftag_is_int(tag) && tag != FT_I64 { ml.any_non_i64_field = 1 }
        g_ml_struct_fkind.insert(key, fkind)
        if !is_inline && (fkind == LK_CFN || fkind == LK_FN) && ty >= 0 {
            let ftk = ml_encode_tuple_type_kinds(mut ml, ty)
            if ftk > 0 { g_ml_struct_ftkinds.insert(key, ftk) }
        }
        if st > 0 {
            g_ml_struct_fstype.insert(key, st)
        } else if !is_inline && ty >= 0 {
            let fen = ml_resolve_type_enum_in(mut ml, ty, ml.cur_mod)
            if fen > 0 { g_ml_struct_fstype.insert(key, 0 - fen) }
        }
        if !is_inline && ve != 0 {
            g_ml_struct_fvelem.insert(key, ve); g_ml_struct_fkind.insert(key, LK_FLAT_VEC)
            if ve >= FT_U8 && ve <= FT_U64 { ml.any_int_flat_vec = 1 }
        }
        off += size
        i += 1
    }
    g_ml_struct_size.insert(st_sym, (off + align - 1) & -align)
    g_ml_struct_align.insert(st_sym, align)
}

fn ml_prescan(mut ml: MlCtx, root: i64) {
    let nitems = ast_clen(root)
    // Pass 0: register all struct & enum declarations first so cross-module monomorphized
    // signatures (`Option[UserStruct].unwrap() -> UserStruct`) resolve regardless of module order.
    var i = 0
    while i < nitems {
        let it = ast_child(root, i)
        let k = g_n_kind[it]
        if k == NK_STRUCT {
            let mid = g_n_mod[it]
            let raw_sym: i64 = g_n_sym0[it]
            let st_sym = ml_mod_mangle_sym(mut ml, mid, raw_sym)
            g_ml_struct_decl.insert(st_sym, it)
            g_ml_struct_flen.insert(st_sym, ast_clen(it))
            if (g_n_i0[it] & (STRUCT_VALUE | STRUCT_PACKED)) != 0 { g_ml_struct_is_c.insert(st_sym, 1) }
            if (g_n_i0[it] & STRUCT_COPY) != 0 { g_ml_struct_is_copy.insert(st_sym, 1) }
            g_ml_struct_list.push(st_sym)
        } else if k == NK_ENUM {
            let mid = g_n_mod[it]
            let raw_sym: i64 = g_n_sym0[it]
            let sym = ml_mod_mangle_sym(mut ml, mid, raw_sym)
            g_ml_enum_decl.insert(sym, it)
            g_ml_enum_list.push(sym)
            let nv = ast_clen(it)
            var j = 0
            while j < nv {
                let v = ast_child(it, j)
                let vsym: i64 = g_n_sym0[v]
                let key = ml_pack2(sym, vsym)
                g_ml_var_tag.insert(key, j)
                g_ml_var_arity.insert(key, g_n_i0[v])
                if !g_ml_var_fb_enum.contains(vsym) { g_ml_var_fb_enum.insert(vsym, sym) }
                j += 1
            }
            if j == 2 && g_n_i0[ast_child(it, 0)] == 0 && g_n_i0[ast_child(it, 1)] > 0 {
                g_ml_enum_niche.insert(sym, 1)
            }
        }
        i += 1
    }
    i = 0
    while i < nitems {
        let it = ast_child(root, i)
        let mid = g_n_mod[it]
        ml.cur_mod = mid
        let k = g_n_kind[it]
        let raw_sym: i64 = g_n_sym0[it]
        if k == NK_FN {
            ml_declare_fn(mut ml, it, 0)
        } else if k == NK_CONST {
            let sym = ml_mod_mangle_sym(mut ml, mid, raw_sym)
            let e = g_n_i1[it]
            var cft = ml_ftag_from_type_node(mut ml, g_n_i0[it])
            if g_n_i0[it] < 0 && e >= 0 && g_n_kind[e] == NK_LIT_INT && g_n_sym1[e] > 0 {
                let lft = ml_ftag_from_sym(g_n_sym1[e])
                if ml_ftag_is_int(lft) { cft = lft }
            }
            if ml_ftag_is_int(cft) && cft != FT_I64 { g_ml_const_ftag.insert(sym, cft) }
            if e >= 0 {
                let ek: i64 = g_n_kind[e]
                if ek == NK_LIT_INT || ek == NK_LIT_CHAR || ek == NK_LIT_BYTE {
                    var cv: i64 = g_n_i0[e]
                    if ml_ftag_is_narrow(cft) { cv = ml_const_narrow_val(cv, cft) }
                    g_ml_const_i64.insert(sym, cv)
                    g_ml_const_kind.insert(sym, if cft == FT_F64 || cft == FT_F32 { CE_FLOAT } else { CE_INT })
                } else if ek == NK_LIT_BOOL {
                    g_ml_const_i64.insert(sym, g_n_i0[e])
                    g_ml_const_kind.insert(sym, CE_BOOL)
                } else if ek == NK_LIT_FLOAT {
                    g_ml_const_i64.insert(sym, g_n_i0[e])
                    g_ml_const_kind.insert(sym, CE_FLOAT)
                } else if ek == NK_LIT_STR || ek == NK_LIT_CSTR {
                    g_ml_const_str_sym.insert(sym, e)
                    g_ml_const_kind.insert(sym, CE_STR)
                } else if ek == NK_LIT_BSTR {
                    let b = ast_blit_bytes(g_n_i0[e])
                    let off = g_ml_const_arr_data.len()
                    if b.len() > 0 { g_ml_const_arr_data.push_bytes(b) }
                    g_ml_const_arr_off.insert(sym, off)
                    g_ml_const_arr_len.insert(sym, b.len())
                    g_ml_const_arr_ftag.insert(sym, FT_U8)
                    g_ml_const_kind.insert(sym, CE_ARR)
                } else if ek == NK_LIT_BYTES {
                    g_ml_const_bytes_bid.insert(sym, g_n_i0[e])
                    g_ml_const_kind.insert(sym, CE_BYTES)
                } else {
                    g_ml_const_decl.insert(sym, it)
                    g_ml_const_list.push(it)
                }
            }
        } else if k == NK_STATIC {
            let sym = ml_mod_mangle_sym(mut ml, mid, raw_sym)
            let ty = g_n_i0[it]
            g_ml_static_decl.insert(sym, it)
            let lk = ml_infer_type_node_kind(mut ml, ty)
            g_ml_static_kind.insert(sym, lk)
            g_ml_static_mty.insert(sym, ml_lk_to_mty(lk))
            let sft = ml_ftag_from_type_node(mut ml, ty)
            if ml_ftag_is_int(sft) && sft != FT_I64 { g_ml_static_ftag.insert(sym, sft) }
            let st = ml_resolve_type_struct_in(mut ml, ty, mid)
            let ve = ml_velem_from_type_in(mut ml, ty, mid)
            if st > 0 { g_ml_static_stype.insert(sym, st) }
            if ve != 0 {
                g_ml_static_velem.insert(sym, ve); g_ml_static_kind.insert(sym, LK_FLAT_VEC)
                if ve >= FT_U8 && ve <= FT_U64 { ml.any_int_flat_vec = 1 }
            }
        } else if k == NK_IMPL || k == NK_EXTERN {
            if k == NK_EXTERN && g_n_sym1[it] > 0 {
                let lname = ast_str1(it)
                if str.len(lname) > 0 { g_ml_link_libs.push(lname) }
            }
            var target: i64 = 0
            var ui_kind = LK_SCALAR
            if k == NK_IMPL {
                target = ml_mod_mangle_sym(mut ml, mid, raw_sym)
                let nid = ml_resolve_local_sym(mut ml, mid, raw_sym)
                if nid >= 0 && (g_n_kind[nid] == NK_STRUCT || g_n_kind[nid] == NK_ENUM) { target = ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym) }
                let mks: i64 = g_mod_key_sym[mid]
                if mks == SYM_MOD_STD_UI || (mks == SYM_MOD_STD_WEB && raw_sym == SYM_UINODE) {
                    ui_kind = ml_lk_from_sym(raw_sym)
                }
            }
            var j = 0
            let nm = ast_clen(it)
            while j < nm {
                let member = ast_child(it, j)
                if ui_kind != LK_SCALAR && g_n_i2[member] < 0 {
                    let usym = ml_ui_sym_id(mut ml, ui_kind, g_n_sym0[member])
                    if usym > 0 { g_ml_ui_methods.insert(usym, member) }
                } else { ml_declare_fn(mut ml, member, target) }
                j += 1
            }
        }
        i += 1
    }
    // Lay out all structs (order-independent for nested C structs and const array lengths).
    i = 0
    while i < g_ml_struct_list.len() {
        ml_ensure_struct_layout(mut ml, g_ml_struct_list[i])
        i += 1
    }
    ml_resolve_cabi_sigs(mut ml)
    // Upgrade 2-variant 1-field non-null pointer enums (e.g. Option[Struct], Option[Vec[T]], Option[str])
    // to direct single-word null-pointer niche (g_ml_enum_niche = 2, zero heap allocation).
    i = 0
    while i < g_ml_enum_list.len() {
        let esym: i64 = g_ml_enum_list[i]
        if g_ml_enum_niche.get_or(esym, 0) == 1 {
            let ed = g_ml_enum_decl.get_or(esym, -1)
            if ed >= 0 && ast_clen(ed) == 2 && g_n_i0[ast_child(ed, 1)] == 1 {
                let v1 = ast_child(ed, 1)
                if ast_clen(v1) == 1 {
                    let pty = g_n_i0[ast_child(v1, 0)]
                    if ml_ty_is_direct_niche_ptr(mut ml, pty, g_n_mod[ed]) {
                        g_ml_enum_niche.insert(esym, 2)
                    }
                }
            }
        }
        i += 1
    }
    // Evaluate all non-literal `const` initializers once functions & structs are registered.
    i = 0
    while i < g_ml_const_list.len() {
        let it: i64 = g_ml_const_list[i]
        let mid: i64 = g_n_mod[it]
        let sym = ml_mod_mangle_sym(mut ml, mid, g_n_sym0[it])
        if !g_ml_const_kind.contains(sym) {
            ml.cur_mod = mid
            ml.ce_steps = 0
            ml.ce_err_msg = ""
            ml.ce_var_sym.clear()
            ml.ce_var_kind.clear()
            ml.ce_var_val.clear()
            ml_ce_eval_const_decl(mut ml, sym, it, 0)
            if ml.ce_kind == CE_ERR {
                g_ml_const_failed.insert(sym, 1)
                ml_diag_error(mut ml, 
                    "const_eval",
                    str.concat("cannot evaluate constant `", str.concat(ast_str0(it), str.concat("` at compile time: ", ml.ce_err_msg))),
                    g_n_start[it], g_n_end[it],
                    "use a compile-time constant expression"
                )
            }
        }
        i += 1
    }
    // Resolve wrappers independently of import order. Only promote a return
    // once every path is known to yield a newly allocated string.
    var changed = true
    while changed {
        changed = false
        i = g_ml_str_fns.len()
        while i > 0 {
            i -= 1
            let sym: i64 = g_ml_str_fns[i]
            if g_ml_fn_ret_kind.get_or(sym, LK_SCALAR) == LK_STR {
                let f = g_ml_defined_fns.get_or(sym, -1)
                ml.cur_mod = g_n_mod[f]
                if ml_fn_returns_owned_str(mut ml, f) {
                    g_ml_fn_ret_kind.insert(sym, LK_OWNED_STR)
                    changed = true
                }
            }
        }
    }
    ml_prescan_synth_drops(mut ml, root)
}

struct AdScan {
    n_syms: i64,
    gen: i64,
    relevant: i64,
    v_gen: Vec[i64],
    v_flags: Vec[i64],
    v_max_use: Vec[i64],
}

struct AdOut {
    lit_mod: Vec[i64],
    lit_node: Vec[i64],
    lit_fi: Vec[i64],
    cast_mod: Vec[i64],
    cast_ty: Vec[i64],
    ban_fsym: Vec[i64],
}

@inline
fn ml_ad_mark_escaped(sym: i64, mut st: AdScan) {
    if sym > 0 && sym < st.n_syms {
        if st.v_gen[sym] != st.gen {
            st.v_gen[sym] = st.gen
            st.v_flags[sym] = 4
            st.v_max_use[sym] = 0
        } else {
            st.v_flags[sym] = st.v_flags[sym] | 4
        }
    }
}

fn ml_ad_collect_uses(node: i64, depth: i64, drop_fsym: Bytes, mut st: AdScan) {
    if node < 0 { return }
    let k: i64 = g_n_kind[node]
    if k == NK_LIT_INT || k == NK_LIT_BOOL || k == NK_LIT_FLOAT ||
        k == NK_LIT_STR || k == NK_LIT_CSTR || k == NK_LIT_CHAR ||
        k == NK_LIT_BYTE || k == NK_LIT_BSTR || k == NK_LIT_BYTES || k == NK_LIT_TAGSTR || k == NK_CONTINUE
    {
        return
    }
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[node]
        if sym > 0 && sym < st.n_syms {
            let en: i64 = g_n_end[node]
            if st.v_gen[sym] != st.gen {
                st.v_gen[sym] = st.gen
                st.v_flags[sym] = 0
                st.v_max_use[sym] = en
            } else if en > st.v_max_use[sym] {
                st.v_max_use[sym] = en
            }
        }
        return
    }
    if k == NK_FIELD_ACCESS {
        let fsym: i64 = g_n_sym0[node]
        if fsym > 0 && fsym < st.n_syms && drop_fsym[fsym] != 0 { st.relevant = 1 }
        ml_ad_collect_uses(g_n_i0[node], depth, drop_fsym, mut st)
        return
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        let init_e: i64 = g_n_i1[node]
        ml_ad_collect_uses(init_e, depth, drop_fsym, mut st)
        let sym: i64 = g_n_sym0[node]
        if sym > 0 && sym < st.n_syms {
            let ik: i64 = if init_e >= 0 { g_n_kind[init_e] } else { -1 }
            let fresh_owned = ik == NK_CALL || ik == NK_METHOD_CALL || ik == NK_STRUCT_LIT ||
                ik == NK_ARRAY_LIT || ik == NK_LIT_BSTR || ik == NK_LIT_BYTES ||
                (ik == NK_UNARY && g_n_i0[init_e] == UOP_TAKE) ||
                (ik == NK_LIT_INT && g_n_i0[init_e] == 0)
            let owned_bit: i64 = if fresh_owned { 2 } else { 0 }
            if st.v_gen[sym] != st.gen {
                st.v_gen[sym] = st.gen
                st.v_flags[sym] = owned_bit | (depth << 8)
                st.v_max_use[sym] = 0
            } else {
                st.v_flags[sym] = (st.v_flags[sym] & 5) | owned_bit | (depth << 8)
            }
        }
        return
    }
    if k == NK_BLOCK {
        var i: i64 = 0
        while i < ast_clen(node) { ml_ad_collect_uses(ast_child(node, i), depth, drop_fsym, mut st); i += 1 }
        let t: i64 = g_n_i0[node]
        if t >= 0 && g_n_kind[t] == NK_PATH { ml_ad_mark_escaped(g_n_sym0[t], mut st) }
        ml_ad_collect_uses(t, depth, drop_fsym, mut st)
        return
    }
    if k == NK_RETURN || k == NK_THROW || k == NK_BREAK {
        let rv: i64 = g_n_i0[node]
        if rv >= 0 && g_n_kind[rv] == NK_PATH { ml_ad_mark_escaped(g_n_sym0[rv], mut st) }
        ml_ad_collect_uses(rv, depth, drop_fsym, mut st)
        return
    }
    if k == NK_CAST {
        let ty: i64 = g_n_i1[node]
        if ty >= 0 && g_n_kind[ty] == NK_TY_PATH {
            let tsym: i64 = g_n_sym1[ty]
            if tsym < ML_EXTRA_SYM_BIT && (sym_flags(tsym) & (SYMF_PRIM_ANY | SYMF_SIMD)) == 0 {
                st.relevant = 1
            }
        }
        ml_ad_collect_uses(g_n_i0[node], depth, drop_fsym, mut st)
        return
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_TRY || k == NK_COMPTIME || k == NK_HANDLE || k == NK_WITH {
        ml_ad_collect_uses(g_n_i0[node], depth, drop_fsym, mut st)
        return
    }
    if k == NK_UNARY { ml_ad_collect_uses(g_n_i1[node], depth, drop_fsym, mut st); return }
    if k == NK_BINARY || k == NK_ASSIGN {
        if k == NK_ASSIGN {
            let lhs: i64 = g_n_i1[node]
            if lhs >= 0 && g_n_kind[lhs] == NK_PATH {
                let lsym: i64 = g_n_sym0[lhs]
                if lsym > 0 && lsym < st.n_syms && st.v_gen[lsym] == st.gen {
                    st.v_flags[lsym] = st.v_flags[lsym] & (~2)
                }
            }
            let rhs: i64 = g_n_i2[node]
            if rhs >= 0 && g_n_kind[rhs] == NK_PATH { ml_ad_mark_escaped(g_n_sym0[rhs], mut st) }
        }
        ml_ad_collect_uses(g_n_i1[node], depth, drop_fsym, mut st)
        ml_ad_collect_uses(g_n_i2[node], depth, drop_fsym, mut st)
        return
    }
    if k == NK_INDEX || k == NK_RANGE || k == NK_CATCH {
        ml_ad_collect_uses(g_n_i0[node], depth, drop_fsym, mut st)
        ml_ad_collect_uses(g_n_i1[node], depth, drop_fsym, mut st)
        return
    }
    if k == NK_IF {
        ml_ad_collect_uses(g_n_i0[node], depth, drop_fsym, mut st)
        ml_ad_collect_uses(g_n_i1[node], depth, drop_fsym, mut st)
        ml_ad_collect_uses(g_n_i2[node], depth, drop_fsym, mut st)
        return
    }
    if k == NK_WHILE || k == NK_FOR {
        ml_ad_collect_uses(g_n_i0[node], depth, drop_fsym, mut st)
        ml_ad_collect_uses(g_n_i1[node], depth + 1, drop_fsym, mut st)
        return
    }
    if k == NK_LOOP {
        ml_ad_collect_uses(g_n_i0[node], depth + 1, drop_fsym, mut st)
        return
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        ml_ad_collect_uses(g_n_i0[node], depth, drop_fsym, mut st)
        let is_push = k == NK_METHOD_CALL && g_n_sym0[node] == SYM_PUSH
        var i: i64 = 0
        while i < ast_clen(node) {
            let arg = g_n_i0[ast_child(node, i)]
            if is_push && arg >= 0 && g_n_kind[arg] == NK_PATH { ml_ad_mark_escaped(g_n_sym0[arg], mut st) }
            ml_ad_collect_uses(arg, depth, drop_fsym, mut st)
            i += 1
        }
        return
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR {
        if k == NK_STRUCT_LIT { st.relevant = 1 }
        var i: i64 = 0
        while i < ast_clen(node) {
            var ch = ast_child(node, i)
            if g_n_kind[ch] == NK_ARG { ch = g_n_i0[ch] }
            if ch >= 0 && g_n_kind[ch] == NK_PATH { ml_ad_mark_escaped(g_n_sym0[ch], mut st) }
            ml_ad_collect_uses(ch, depth, drop_fsym, mut st)
            i += 1
        }
        return
    }
    if k == NK_MATCH {
        ml_ad_collect_uses(g_n_i0[node], depth, drop_fsym, mut st)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arm = ast_child(node, i)
            ml_ad_collect_uses(g_n_i1[arm], depth, drop_fsym, mut st)
            ml_ad_collect_uses(g_n_i2[arm], depth, drop_fsym, mut st)
            i += 1
        }
        return
    }
    if k == NK_CLOSURE {
        ml_ad_collect_uses(g_n_i0[node], depth + 1, drop_fsym, mut st)
        return
    }
}

fn ml_ad_val_is_owned(val_e: i64, depth: i64, st: AdScan) -> bool {
    if val_e < 0 { return true }
    let k: i64 = g_n_kind[val_e]
    if k == NK_CALL || k == NK_METHOD_CALL || k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_LIT_BSTR || k == NK_LIT_BYTES {
        return true
    }
    if k == NK_UNARY && g_n_i0[val_e] == UOP_TAKE { return true }
    if k == NK_LIT_INT && g_n_i0[val_e] == 0 { return true }
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[val_e]
        if sym > 0 && sym < st.n_syms && st.v_gen[sym] == st.gen {
            let f: i64 = st.v_flags[sym]
            if (f & 3) == 2 && (f >> 8) == depth && st.v_max_use[sym] <= g_n_end[val_e] {
                return true
            }
        }
    }
    false
}

fn ml_ad_ban_field_sym(fsym: i64, mut drop_fsym: Bytes) {
    if fsym <= 0 || fsym >= drop_fsym.len() || drop_fsym[fsym] == 0 { return }
    drop_fsym[fsym] = 0
    var si: i64 = 0
    while si < g_ml_struct_list.len() {
        let st_sym: i64 = g_ml_struct_list[si]
        let key = ml_pack2(st_sym, fsym)
        if g_ml_struct_foff.contains(key) && !g_ml_struct_fref.contains(key) {
            let fk = g_ml_struct_fkind.get_or(key, LK_SCALAR)
            let fst = g_ml_struct_fstype.get_or(key, 0)
            if (ml_drop_sym_id(fk) > 0 && fk != LK_OWNED_STR) || fst != 0 {
                g_ml_struct_no_autodrop.insert(st_sym, 1)
            }
        }
        si += 1
    }
}

fn ml_ad_check_node(node: i64, depth: i64, cur_mod: i64, drop_fsym: Bytes, st: AdScan, mut out: AdOut) {
    if node < 0 { return }
    let k: i64 = g_n_kind[node]
    if k == NK_LIT_INT || k == NK_LIT_BOOL || k == NK_LIT_FLOAT ||
        k == NK_LIT_STR || k == NK_LIT_CSTR || k == NK_LIT_CHAR ||
        k == NK_LIT_BYTE || k == NK_LIT_BSTR || k == NK_LIT_BYTES || k == NK_LIT_TAGSTR ||
        k == NK_PATH || k == NK_CONTINUE
    {
        return
    }
    if k == NK_STRUCT_LIT {
        var i: i64 = 0
        let nf = ast_clen(node)
        while i < nf {
            let item = ast_child(node, i)
            let fsym: i64 = g_n_sym0[item]
            let val_e: i64 = g_n_i0[item]
            if fsym > 0 && fsym < st.n_syms && drop_fsym[fsym] != 0 && !ml_ad_val_is_owned(val_e, depth, st) {
                out.lit_mod.push(cur_mod)
                out.lit_node.push(node)
                out.lit_fi.push(i)
            }
            ml_ad_check_node(val_e, depth, cur_mod, drop_fsym, st, mut out)
            i += 1
        }
        return
    }
    if k == NK_ASSIGN {
        let lhs: i64 = g_n_i1[node]
        let rhs: i64 = g_n_i2[node]
        if g_n_i0[node] == AOP_ASSIGN && lhs >= 0 && g_n_kind[lhs] == NK_FIELD_ACCESS {
            let fsym: i64 = g_n_sym0[lhs]
            if fsym > 0 && fsym < st.n_syms && drop_fsym[fsym] != 0 && !ml_ad_val_is_owned(rhs, depth, st) {
                out.ban_fsym.push(fsym)
            }
        }
        if g_n_i0[node] == AOP_ASSIGN && rhs >= 0 && g_n_kind[rhs] == NK_FIELD_ACCESS {
            let fsym: i64 = g_n_sym0[rhs]
            if fsym > 0 && fsym < st.n_syms && drop_fsym[fsym] != 0 { out.ban_fsym.push(fsym) }
        }
        ml_ad_check_node(lhs, depth, cur_mod, drop_fsym, st, mut out)
        ml_ad_check_node(rhs, depth, cur_mod, drop_fsym, st, mut out)
        return
    }
    if k == NK_BLOCK {
        var i: i64 = 0
        while i < ast_clen(node) { ml_ad_check_node(ast_child(node, i), depth, cur_mod, drop_fsym, st, mut out); i += 1 }
        let tail: i64 = g_n_i0[node]
        if tail >= 0 && g_n_kind[tail] == NK_FIELD_ACCESS {
            let fsym: i64 = g_n_sym0[tail]
            if fsym > 0 && fsym < st.n_syms && drop_fsym[fsym] != 0 {
                let rsym = ml_is_pure_place_root(tail)
                let ok = rsym > 0 && rsym < st.n_syms && st.v_gen[rsym] == st.gen &&
                    (st.v_flags[rsym] & 3) == 2 && (st.v_flags[rsym] >> 8) == depth
                if !ok { out.ban_fsym.push(fsym) }
            }
        }
        ml_ad_check_node(tail, depth, cur_mod, drop_fsym, st, mut out)
        return
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        let init_e: i64 = g_n_i1[node]
        let nsym: i64 = g_n_sym0[node]
        if init_e >= 0 && g_n_kind[init_e] == NK_FIELD_ACCESS &&
            nsym > 0 && nsym < st.n_syms && st.v_gen[nsym] == st.gen && (st.v_flags[nsym] & 4) != 0
        {
            let fsym: i64 = g_n_sym0[init_e]
            if fsym > 0 && fsym < st.n_syms && drop_fsym[fsym] != 0 { out.ban_fsym.push(fsym) }
        }
        ml_ad_check_node(init_e, depth, cur_mod, drop_fsym, st, mut out)
        return
    }
    if k == NK_CAST {
        let ty: i64 = g_n_i1[node]
        if ty >= 0 && g_n_kind[ty] == NK_TY_PATH {
            let tsym: i64 = g_n_sym1[ty]
            if tsym < ML_EXTRA_SYM_BIT && (sym_flags(tsym) & (SYMF_PRIM_ANY | SYMF_SIMD)) == 0 {
                out.cast_mod.push(cur_mod)
                out.cast_ty.push(ty)
            }
        }
        ml_ad_check_node(g_n_i0[node], depth, cur_mod, drop_fsym, st, mut out)
        return
    }
    if k == NK_RETURN {
        let rv: i64 = g_n_i0[node]
        if rv >= 0 && g_n_kind[rv] == NK_FIELD_ACCESS {
            let fsym: i64 = g_n_sym0[rv]
            if fsym > 0 && fsym < st.n_syms && drop_fsym[fsym] != 0 {
                let rsym = ml_is_pure_place_root(rv)
                let ok = rsym > 0 && rsym < st.n_syms && st.v_gen[rsym] == st.gen && (st.v_flags[rsym] & 3) == 2
                if !ok { out.ban_fsym.push(fsym) }
            }
        }
        ml_ad_check_node(rv, depth, cur_mod, drop_fsym, st, mut out)
        return
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_THROW || k == NK_BREAK || k == NK_FIELD_ACCESS || k == NK_TRY || k == NK_COMPTIME || k == NK_HANDLE || k == NK_WITH {
        ml_ad_check_node(g_n_i0[node], depth, cur_mod, drop_fsym, st, mut out)
        return
    }
    if k == NK_UNARY { ml_ad_check_node(g_n_i1[node], depth, cur_mod, drop_fsym, st, mut out); return }
    if k == NK_BINARY {
        ml_ad_check_node(g_n_i1[node], depth, cur_mod, drop_fsym, st, mut out)
        ml_ad_check_node(g_n_i2[node], depth, cur_mod, drop_fsym, st, mut out)
        return
    }
    if k == NK_INDEX || k == NK_RANGE || k == NK_CATCH {
        ml_ad_check_node(g_n_i0[node], depth, cur_mod, drop_fsym, st, mut out)
        ml_ad_check_node(g_n_i1[node], depth, cur_mod, drop_fsym, st, mut out)
        return
    }
    if k == NK_IF {
        ml_ad_check_node(g_n_i0[node], depth, cur_mod, drop_fsym, st, mut out)
        ml_ad_check_node(g_n_i1[node], depth, cur_mod, drop_fsym, st, mut out)
        ml_ad_check_node(g_n_i2[node], depth, cur_mod, drop_fsym, st, mut out)
        return
    }
    if k == NK_WHILE || k == NK_FOR {
        ml_ad_check_node(g_n_i0[node], depth, cur_mod, drop_fsym, st, mut out)
        ml_ad_check_node(g_n_i1[node], depth + 1, cur_mod, drop_fsym, st, mut out)
        return
    }
    if k == NK_LOOP {
        ml_ad_check_node(g_n_i0[node], depth + 1, cur_mod, drop_fsym, st, mut out)
        return
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        ml_ad_check_node(g_n_i0[node], depth, cur_mod, drop_fsym, st, mut out)
        let is_push = k == NK_METHOD_CALL && g_n_sym0[node] == SYM_PUSH
        var i: i64 = 0
        while i < ast_clen(node) {
            let arg = g_n_i0[ast_child(node, i)]
            if is_push && arg >= 0 && g_n_kind[arg] == NK_FIELD_ACCESS {
                let fsym: i64 = g_n_sym0[arg]
                if fsym > 0 && fsym < st.n_syms && drop_fsym[fsym] != 0 { out.ban_fsym.push(fsym) }
            }
            ml_ad_check_node(arg, depth, cur_mod, drop_fsym, st, mut out)
            i += 1
        }
        return
    }
    if k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR {
        var i: i64 = 0
        while i < ast_clen(node) {
            var ch = ast_child(node, i)
            if g_n_kind[ch] == NK_ARG { ch = g_n_i0[ch] }
            ml_ad_check_node(ch, depth, cur_mod, drop_fsym, st, mut out)
            i += 1
        }
        return
    }
    if k == NK_MATCH {
        ml_ad_check_node(g_n_i0[node], depth, cur_mod, drop_fsym, st, mut out)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arm = ast_child(node, i)
            ml_ad_check_node(g_n_i1[arm], depth, cur_mod, drop_fsym, st, mut out)
            ml_ad_check_node(g_n_i2[arm], depth, cur_mod, drop_fsym, st, mut out)
            i += 1
        }
        return
    }
    if k == NK_CLOSURE {
        ml_ad_check_node(g_n_i0[node], depth + 1, cur_mod, drop_fsym, st, mut out)
        return
    }
}

fn ml_ad_scan_fn(f: i64, is_test: bool, drop_fsym: Bytes, mut st: AdScan, mut out: AdOut) {
    let body = if is_test { g_n_i0[f] } else { g_n_i2[f] }
    if body < 0 { return }
    st.gen += 1
    st.relevant = 0
    if !is_test {
        var pi: i64 = 0
        while pi < ast_clen(f) {
            let p = ast_child(f, pi)
            if g_n_kind[p] == NK_PARAM && g_n_i0[p] != PM_TAKE {
                let psym: i64 = g_n_sym0[p]
                if psym > 0 && psym < st.n_syms {
                    st.v_gen[psym] = st.gen
                    st.v_flags[psym] = 1
                    st.v_max_use[psym] = 0
                }
            }
            pi += 1
        }
    }
    ml_ad_collect_uses(body, 0, drop_fsym, mut st)
    if st.relevant != 0 {
        ml_ad_check_node(body, 0, g_n_mod[f], drop_fsym, st, mut out)
    }
}

fn ml_ad_apply_out(mut ml: MlCtx, out: AdOut, mut drop_fsym: Bytes) {
    var bi: i64 = 0
    while bi < out.ban_fsym.len() {
        ml_ad_ban_field_sym(out.ban_fsym[bi], mut drop_fsym)
        bi += 1
    }
    var ci: i64 = 0
    while ci < out.cast_ty.len() {
        let cst = ml_resolve_type_struct_in(mut ml, out.cast_ty[ci], out.cast_mod[ci])
        if cst > 0 { g_ml_struct_no_autodrop.insert(cst, 1) }
        ci += 1
    }
    let saved_mod = ml.cur_mod
    var li: i64 = 0
    while li < out.lit_node.len() {
        ml.cur_mod = out.lit_mod[li]
        let node = out.lit_node[li]
        let st_sym = ml_resolve_struct_lit_sym(mut ml, node)
        if st_sym > 0 && !g_ml_struct_drop_fn.contains(st_sym) && !g_ml_struct_no_autodrop.contains(st_sym) {
            let item = ast_child(node, out.lit_fi[li])
            let fsym: i64 = g_n_sym0[item]
            let key = ml_pack2(st_sym, fsym)
            if !g_ml_struct_fref.contains(key) && !g_ml_struct_f_inline_st.contains(key) && !g_ml_struct_f_arr_len.contains(key) {
                let fk = g_ml_struct_fkind.get_or(key, LK_SCALAR)
                let fst = g_ml_struct_fstype.get_or(key, 0)
                let maybe_drop = (ml_drop_sym_id(fk) > 0 && fk != LK_OWNED_STR) || (fst > 0 && !g_ml_struct_is_copy.contains(fst) && !g_ml_struct_is_c.contains(fst)) || fst < 0
                if maybe_drop {
                    g_ml_struct_no_autodrop.insert(st_sym, 1)
                }
            }
        }
        li += 1
    }
    ml.cur_mod = saved_mod
}

fn ml_prescan_synth_drops(mut ml: MlCtx, root: i64) {
    // 1. Collect candidate droppable field names across structs lacking manual __drop.
    let n_syms: i64 = sym_count() + 1
    var has_candidate = false
    var drop_fsym = Bytes.zeroed(n_syms)
    var si: i64 = 0
    while si < g_ml_struct_list.len() {
        let st_sym: i64 = g_ml_struct_list[si]
        let decl = g_ml_struct_decl.get_or(st_sym, -1)
        if decl >= 0 && !g_ml_struct_drop_fn.contains(st_sym) &&
            !g_ml_struct_is_c.contains(st_sym) && !g_ml_struct_is_copy.contains(st_sym) &&
            g_mod_is_rt[g_n_mod[decl]] == 0 && !str.starts_with(ml_sym_str(ml, g_n_sym0[decl]), "__")
        {
            var fi: i64 = 0
            let nf = ast_clen(decl)
            while fi < nf {
                let fsym: i64 = g_n_sym0[ast_child(decl, fi)]
                let key = ml_pack2(st_sym, fsym)
                if !g_ml_struct_fref.contains(key) && !g_ml_struct_f_inline_st.contains(key) && !g_ml_struct_f_arr_len.contains(key) {
                    let fk = g_ml_struct_fkind.get_or(key, LK_SCALAR)
                    let fst = g_ml_struct_fstype.get_or(key, 0)
                    if (ml_drop_sym_id(fk) > 0 && fk != LK_OWNED_STR) || (fst > 0 && !g_ml_struct_is_copy.contains(fst) && !g_ml_struct_is_c.contains(fst)) || fst < 0 {
                        if fsym > 0 && fsym < n_syms { drop_fsym[fsym] = 1 }
                        has_candidate = true
                    }
                }
                fi += 1
            }
        }
        si += 1
    }
    if !has_candidate && g_ml_enum_list.len() == 0 { return }

    // 2. Whole-program safety scan (parallelized on large modules): reject auto-drop for
    //    any struct whose droppable field is initialized/overwritten from a borrowed/reused binding.
    if has_candidate {
    let nitems = ast_clen(root)
    var fns = Vec[i64].with_capacity(if nitems > 64 { nitems } else { 64 })
    var ftest = Vec[i64].with_capacity(if nitems > 64 { nitems } else { 64 })
    var ii: i64 = 0
    while ii < nitems {
        let it = ast_child(root, ii)
        if g_mod_is_rt[g_n_mod[it]] == 0 {
            let k = g_n_kind[it]
            if k == NK_FN {
                fns.push(it); ftest.push(0)
            } else if k == NK_TEST {
                fns.push(it); ftest.push(1)
            } else if k == NK_IMPL {
                var j: i64 = 0
                while j < ast_clen(it) {
                    fns.push(ast_child(it, j)); ftest.push(0)
                    j += 1
                }
            }
        }
        ii += 1
    }
    let nfns = fns.len()
    let nw = if nfns >= 64 { par_worker_count(nfns, 16) } else { 1 }
    if nw <= 1 {
        var st = AdScan {
            n_syms: n_syms,
            gen: 0,
            relevant: 0,
            v_gen: Vec[i64].zeroed(n_syms),
            v_flags: Vec[i64].zeroed(n_syms),
            v_max_use: Vec[i64].zeroed(n_syms),
        }
        var out = AdOut {
            lit_mod: Vec[i64].with_capacity(16),
            lit_node: Vec[i64].with_capacity(16),
            lit_fi: Vec[i64].with_capacity(16),
            cast_mod: Vec[i64].with_capacity(8),
            cast_ty: Vec[i64].with_capacity(8),
            ban_fsym: Vec[i64].with_capacity(16),
        }
        var fi: i64 = 0
        while fi < nfns {
            ml_ad_scan_fn(fns[fi], ftest[fi] != 0, drop_fsym, mut st, mut out)
            fi += 1
        }
        ml_ad_apply_out(mut ml, out, mut drop_fsym)
    } else {
        var outs = Vec[AdOut].with_capacity(nw)
        var wi: i64 = 0
        while wi < nw {
            outs.push(AdOut {
                lit_mod: Vec[i64].with_capacity(16),
                lit_node: Vec[i64].with_capacity(16),
                lit_fi: Vec[i64].with_capacity(16),
                cast_mod: Vec[i64].with_capacity(8),
                cast_ty: Vec[i64].with_capacity(8),
                ban_fsym: Vec[i64].with_capacity(16),
            })
            wi += 1
        }
        let next_f = AtomicI64.new(0)
        par_run(nw, |wid: i64| {
            var st = AdScan {
                n_syms: n_syms,
                gen: 0,
                relevant: 0,
                v_gen: Vec[i64].zeroed(n_syms),
                v_flags: Vec[i64].zeroed(n_syms),
                v_max_use: Vec[i64].zeroed(n_syms),
            }
            while true {
                let s = next_f.fetch_add(16)
                if s >= nfns { break }
                var en = s + 16
                if en > nfns { en = nfns }
                var idx = s
                while idx < en {
                    ml_ad_scan_fn(fns[idx], ftest[idx] != 0, drop_fsym, mut st, mut outs[wid])
                    idx += 1
                }
            }
        })
        wi = 0
        while wi < nw {
            ml_ad_apply_out(mut ml, outs[wi], mut drop_fsym)
            wi += 1
        }
    }
    }

    // 3. Fixed-point synthesis for structs and payload enums owning containers or nested droppable types.
    var changed = true
    while changed {
        changed = false
        si = 0
        while si < g_ml_struct_list.len() {
            let st_sym: i64 = g_ml_struct_list[si]
            if !g_ml_struct_drop_fn.contains(st_sym) && !g_ml_struct_no_autodrop.contains(st_sym) &&
                !g_ml_struct_is_c.contains(st_sym) && !g_ml_struct_is_copy.contains(st_sym)
            {
                let decl = g_ml_struct_decl.get_or(st_sym, -1)
                if decl >= 0 && g_mod_is_rt[g_n_mod[decl]] == 0 && !str.starts_with(ml_sym_str(ml, g_n_sym0[decl]), "__") {
                    var needs_drop = false
                    var fi: i64 = 0
                    let nf = ast_clen(decl)
                    while fi < nf {
                        let fsym: i64 = g_n_sym0[ast_child(decl, fi)]
                        let key = ml_pack2(st_sym, fsym)
                        if !g_ml_struct_fref.contains(key) && !g_ml_struct_f_inline_st.contains(key) && !g_ml_struct_f_arr_len.contains(key) {
                            let fk = g_ml_struct_fkind.get_or(key, LK_SCALAR)
                            let fst = g_ml_struct_fstype.get_or(key, 0)
                            if (ml_drop_sym_id(fk) > 0 && fk != LK_OWNED_STR) ||
                                (fst > 0 && fst != st_sym && g_ml_struct_drop_fn.contains(fst)) ||
                                (fst < 0 && g_ml_enum_drop_fn.contains(0 - fst))
                            {
                                needs_drop = true
                                break
                            }
                        }
                        fi += 1
                    }
                    if needs_drop {
                        let dsym = ml_sym_concat_und(mut ml, st_sym, SYM_DROP)
                        g_ml_struct_drop_fn.insert(st_sym, dsym)
                        g_ml_synth_drop_st.insert(dsym, st_sym)
                        g_ml_fn_ret_mtys.insert(dsym, MT_VOID)
                        g_ml_fn_param_count.insert(dsym, 1)
                        changed = true
                    }
                }
            }
            si += 1
        }
        var ei: i64 = 0
        while ei < g_ml_enum_list.len() {
            let en_sym: i64 = g_ml_enum_list[ei]
            if !g_ml_enum_drop_fn.contains(en_sym) {
                let edecl = g_ml_enum_decl.get_or(en_sym, -1)
                if edecl >= 0 && (g_n_i0[edecl] & STRUCT_COPY) == 0 && g_mod_is_rt[g_n_mod[edecl]] == 0 {
                    let emid = g_n_mod[edecl]
                    var needs_drop = false
                    var vi: i64 = 0
                    let nv = ast_clen(edecl)
                    while vi < nv && !needs_drop {
                        let vnode = ast_child(edecl, vi)
                        var pi: i64 = 0
                        let np = ast_clen(vnode)
                        while pi < np {
                            let pty = g_n_i0[ast_child(vnode, pi)]
                            if pty >= 0 && g_n_kind[pty] != NK_TY_REF {
                                let fk = ml_infer_type_node_kind(mut ml, pty)
                                let fst = ml_resolve_type_tag_in(mut ml, pty, emid)
                                if (ml_drop_sym_id(fk) > 0 && fk != LK_OWNED_STR) ||
                                    (fst > 0 && g_ml_struct_drop_fn.contains(fst)) ||
                                    (fst < 0 && (0 - fst) != en_sym && g_ml_enum_drop_fn.contains(0 - fst))
                                {
                                    needs_drop = true
                                    break
                                }
                            }
                            pi += 1
                        }
                        vi += 1
                    }
                    if needs_drop {
                        let dsym = ml_sym_concat_und(mut ml, en_sym, SYM_DROP)
                        g_ml_enum_drop_fn.insert(en_sym, dsym)
                        g_ml_synth_drop_en.insert(dsym, en_sym)
                        g_ml_fn_ret_mtys.insert(dsym, MT_VOID)
                        g_ml_fn_param_count.insert(dsym, 1)
                        changed = true
                    }
                }
            }
            ei += 1
        }
    }
}

fn ml_lower_synth_enum_drop(mut ml: MlCtx, mut m: MirMod, fid: i64, en_sym: i64) {
    ml_begin_fn(mut ml, mut m, fid)
    let raw_v = mir_new_vreg(mut m, MT_I64)
    ml.alloca_anchor = mir_emit(mut m, ml.cur_bb, MOP_ARG, MT_I64, 0, raw_v, -1, -1, -1, 0)
    let edecl = g_ml_enum_decl.get_or(en_sym, -1)
    if edecl >= 0 {
        let emid = g_n_mod[edecl]
        ml.cur_mod = emid
        let niche = g_ml_enum_niche.get_or(en_sym, 0)
        let done_bb = mir_add_bb(mut m, fid)
        let z = ml_const_i64(mut ml, mut m, 0)
        if niche == 2 {
            let drop_bb = mir_add_bb(mut m, fid)
            ml_emit_br_icmp(mut ml, mut m, CC_NE, raw_v, z, drop_bb, done_bb)
            ml_switch_bb(mut ml, drop_bb)
            let v1 = ast_child(edecl, 1)
            let pty = g_n_i0[ast_child(v1, 0)]
            let fk = ml_infer_type_node_kind(mut ml, pty)
            let fst = ml_resolve_type_tag_in(mut ml, pty, emid)
            var sub_sfn: i64 = 0
            if fst > 0 { sub_sfn = g_ml_struct_drop_fn.get_or(fst, 0) }
            else if fst < 0 {
                let ef = g_ml_enum_drop_fn.get_or(0 - fst, 0)
                if ef > 0 { sub_sfn = 0 - ef }
            }
            let dsym = if sub_sfn != 0 { 0 } else if fk != LK_OWNED_STR { ml_drop_sym_id(fk) } else { 0 }
            if sub_sfn != 0 || dsym > 0 {
                ml_emit_drop_ptr_val_sym(mut ml, mut m, raw_v, dsym, sub_sfn)
            }
            ml_emit_jmp(mut ml, mut m, done_bb)
        } else if niche == 1 {
            let drop_bb = mir_add_bb(mut m, fid)
            ml_emit_br_icmp(mut ml, mut m, CC_NE, raw_v, z, drop_bb, done_bb)
            ml_switch_bb(mut ml, drop_bb)
            let v1 = ast_child(edecl, 1)
            let np = ast_clen(v1)
            var pi: i64 = np - 1
            while pi >= 0 {
                let pty = g_n_i0[ast_child(v1, pi)]
                if pty >= 0 && g_n_kind[pty] != NK_TY_REF {
                    let fk = ml_infer_type_node_kind(mut ml, pty)
                    let fst = ml_resolve_type_tag_in(mut ml, pty, emid)
                    var sub_sfn: i64 = 0
                    if fst > 0 { sub_sfn = g_ml_struct_drop_fn.get_or(fst, 0) }
                    else if fst < 0 && (0 - fst) != en_sym {
                        let ef = g_ml_enum_drop_fn.get_or(0 - fst, 0)
                        if ef > 0 { sub_sfn = 0 - ef }
                    }
                    let dsym = if sub_sfn != 0 { 0 } else if fk != LK_OWNED_STR { ml_drop_sym_id(fk) } else { 0 }
                    if sub_sfn != 0 || dsym > 0 {
                        let fv = ml_emit_field_load(mut ml, mut m, raw_v, pi * 8, FT_I64, LK_SCALAR)
                        ml_emit_drop_ptr_val_sym(mut ml, mut m, fv, dsym, sub_sfn)
                    }
                }
                pi -= 1
            }
            let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_STR_FREE, MT_VOID, ml_ensure_ty(mut ml, mut m, raw_v, MT_PTR))
            ml_emit_jmp(mut ml, mut m, done_bb)
        } else {
            let not_zero = mir_add_bb(mut m, fid)
            let boxed_bb = mir_add_bb(mut m, fid)
            ml_emit_br_icmp(mut ml, mut m, CC_NE, raw_v, z, not_zero, done_bb)
            ml_switch_bb(mut ml, not_zero)
            let low = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_AND, MT_I64, 0, low, raw_v, ml_const_i64(mut ml, mut m, 1), -1, 0)
            ml_emit_br_icmp(mut ml, mut m, CC_EQ, low, z, boxed_bb, done_bb)
            ml_switch_bb(mut ml, boxed_bb)
            let tag = ml_emit_field_load(mut ml, mut m, raw_v, 0, FT_I64, LK_SCALAR)
            let free_bb = mir_add_bb(mut m, fid)
            let nv = ast_clen(edecl)
            var vi: i64 = 0
            while vi < nv {
                let vnode = ast_child(edecl, vi)
                let np = ast_clen(vnode)
                if np > 0 {
                    var has_d = false
                    var pi: i64 = 0
                    while pi < np {
                        let pty = g_n_i0[ast_child(vnode, pi)]
                        if pty >= 0 && g_n_kind[pty] != NK_TY_REF {
                            let fk = ml_infer_type_node_kind(mut ml, pty)
                            let fst = ml_resolve_type_tag_in(mut ml, pty, emid)
                            if (ml_drop_sym_id(fk) > 0 && fk != LK_OWNED_STR) ||
                                (fst > 0 && g_ml_struct_drop_fn.contains(fst)) ||
                                (fst < 0 && (0 - fst) != en_sym && g_ml_enum_drop_fn.contains(0 - fst))
                            {
                                has_d = true; break
                            }
                        }
                        pi += 1
                    }
                    if has_d {
                        let hit_bb = mir_add_bb(mut m, fid)
                        let nxt_bb = mir_add_bb(mut m, fid)
                        ml_emit_br_icmp(mut ml, mut m, CC_EQ, tag, ml_const_i64(mut ml, mut m, vi), hit_bb, nxt_bb)
                        ml_switch_bb(mut ml, hit_bb)
                        pi = np - 1
                        while pi >= 0 {
                            let pty = g_n_i0[ast_child(vnode, pi)]
                            if pty >= 0 && g_n_kind[pty] != NK_TY_REF {
                                let fk = ml_infer_type_node_kind(mut ml, pty)
                                let fst = ml_resolve_type_tag_in(mut ml, pty, emid)
                                var sub_sfn: i64 = 0
                                if fst > 0 { sub_sfn = g_ml_struct_drop_fn.get_or(fst, 0) }
                                else if fst < 0 && (0 - fst) != en_sym {
                                    let ef = g_ml_enum_drop_fn.get_or(0 - fst, 0)
                                    if ef > 0 { sub_sfn = 0 - ef }
                                }
                                let dsym = if sub_sfn != 0 { 0 } else if fk != LK_OWNED_STR { ml_drop_sym_id(fk) } else { 0 }
                                if sub_sfn != 0 || dsym > 0 {
                                    let fv = ml_emit_field_load(mut ml, mut m, raw_v, (pi + 1) * 8, FT_I64, LK_SCALAR)
                                    ml_emit_drop_ptr_val_sym(mut ml, mut m, fv, dsym, sub_sfn)
                                }
                            }
                            pi -= 1
                        }
                        ml_emit_jmp(mut ml, mut m, free_bb)
                        ml_switch_bb(mut ml, nxt_bb)
                    }
                }
                vi += 1
            }
            ml_emit_jmp(mut ml, mut m, free_bb)
            ml_switch_bb(mut ml, free_bb)
            let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_STR_FREE, MT_VOID, ml_ensure_ty(mut ml, mut m, raw_v, MT_PTR))
            ml_emit_jmp(mut ml, mut m, done_bb)
        }
        ml_switch_bb(mut ml, done_bb)
    }
    let _ = mir_emit(mut m, ml.cur_bb, MOP_RET, MT_VOID, 0, -1, -1, -1, -1, 0)
    ml_finalize_fn_blocks(mut ml, mut m, fid)
}

fn ml_lower_synth_struct_drop(mut ml: MlCtx, mut m: MirMod, fid: i64, st_sym: i64) {
    ml_begin_fn(mut ml, mut m, fid)
    let self_v = mir_new_vreg(mut m, MT_PTR)
    ml.alloca_anchor = mir_emit(mut m, ml.cur_bb, MOP_ARG, MT_PTR, 0, self_v, -1, -1, -1, 0)
    let decl = g_ml_struct_decl.get_or(st_sym, -1)
    if decl >= 0 {
        ml.cur_mod = g_n_mod[decl]
        var fi: i64 = ast_clen(decl) - 1
        while fi >= 0 {
            let fsym: i64 = g_n_sym0[ast_child(decl, fi)]
            let key = ml_pack2(st_sym, fsym)
            if !g_ml_struct_fref.contains(key) && !g_ml_struct_f_inline_st.contains(key) && !g_ml_struct_f_arr_len.contains(key) {
                let fk = g_ml_struct_fkind.get_or(key, LK_SCALAR)
                let fst = g_ml_struct_fstype.get_or(key, 0)
                var sub_sfn: i64 = 0
                if fst > 0 && fst != st_sym { sub_sfn = g_ml_struct_drop_fn.get_or(fst, 0) }
                else if fst < 0 {
                    let ef = g_ml_enum_drop_fn.get_or(0 - fst, 0)
                    if ef > 0 { sub_sfn = 0 - ef }
                }
                let dsym = if sub_sfn != 0 { 0 } else if fk != LK_OWNED_STR { ml_drop_sym_id(fk) } else { 0 }
                if sub_sfn != 0 || dsym > 0 {
                    let off = g_ml_struct_foff.get_or(key, 0)
                    let fv = ml_emit_field_load(mut ml, mut m, self_v, off, FT_I64, LK_SCALAR)
                    ml_emit_drop_ptr_val_sym(mut ml, mut m, fv, dsym, sub_sfn)
                    ml_emit_field_store(mut ml, mut m, self_v, off, FT_I64, ml_const_i64(mut ml, mut m, 0))
                }
            }
            fi -= 1
        }
    }
    let _ = mir_emit(mut m, ml.cur_bb, MOP_RET, MT_VOID, 0, -1, -1, -1, -1, 0)
    ml_finalize_fn_blocks(mut ml, mut m, fid)
}

fn ml_begin_fn(mut ml: MlCtx, mut m: MirMod, fid: i64) {
    ml.fid = fid
    if ml.is_par != 0 && m.fn_nparams[fid] > 0 {
        m.fn_param_vregs_start[fid] = m.fn_param_vregs.len()
        var pvi: i64 = 0
        let npv = m.fn_nparams[fid]
        while pvi < npv { m.fn_param_vregs.push(-1); pvi += 1 }
    }
    ml.entry_bb = mir_add_bb(mut m, fid)
    ml_switch_bb(mut ml, ml.entry_bb)
    ml.alloca_anchor = -1
    ml.has_call = 0
    let fsym = if fid < g_ml_fid_sym.len() { g_ml_fid_sym[fid] } else { ml_intern_local(mut ml, m.fn_names.get(fid)) }
    ml.fn_sym = fsym
    ml.fn_ast = -1
    ml.fn_has_ens = 0
    ml.in_ens = 0
    ml.fn_ret_mty = m.fn_ret_ty[fid]
    ml.fn_ret_lk = g_ml_fn_ret_kind.get_or(fsym, LK_SCALAR)
    ml.fn_ret_ftag_cur = if g_ml_fn_ret_ftag.len() != 0 { g_ml_fn_ret_ftag.get_or(fsym, FT_I64) } else { FT_I64 }
    ml.fn_has_non_i64_loc = 0
    let ff = if fid < g_ml_fid_flags.len() { g_ml_fid_flags[fid] } else { 0 }
    ml.fn_ret_is_ref_cur = if (ff & 2) != 0 { 1 } else { 0 }
    ml.fn_cabi_ret_sz = g_ml_fn_cabi_ret_sz.get_or(fsym, 0)
    ml.fn_throws = if (ff & 1) != 0 { 1 } else { 0 }
    ml.arena_depth = 0
    ml.want_raw_ref = 0
    ml_loc_truncate(mut ml, 0)
    ml_drop_truncate(mut ml, 0)
    ml_defer_truncate(mut ml, 0)
    ml.cur_ret_gen += 1
}

fn ml_finalize_fn_blocks(mut ml: MlCtx, mut m: MirMod, fid: i64) {
    if ml.has_call == 0 { m.fn_flags[fid] |= MF_LEAF }
    var live_bbs: i64 = 0
    var bb = m.fn_bb_first[fid]
    while bb >= 0 {
        if m.bb_first[bb] < 0 {
            mir_mark_bb_dead(mut m, bb)
        } else if m.bb_dead[bb] == 0 {
            live_bbs += 1
        }
        bb = m.bb_fn_next[bb]
    }
    m.fn_bb_count[fid] = live_bbs
}

fn ml_lower_body(mut ml: MlCtx, mut m: MirMod, fid: i64, f: i64, root: i64) {
    if f == -2 {
        let st_sym = g_ml_synth_drop_st.get_or(g_ml_fid_sym[fid], 0)
        ml_lower_synth_struct_drop(mut ml, mut m, fid, st_sym)
        return
    }
    if f == -3 {
        let en_sym = g_ml_synth_drop_en.get_or(g_ml_fid_sym[fid], 0)
        ml_lower_synth_enum_drop(mut ml, mut m, fid, en_sym)
        return
    }
    ml_begin_fn(mut ml, mut m, fid)
    ml.cur_mod = g_n_mod[f]
    ml.budget_steps_slot = -1
    ml.budget_steps_limit = if g_fn_budget_steps.len() > 0 { g_fn_budget_steps.get_or(f, 0) } else { 0 }
    if ml.budget_steps_limit > 0 {
        ml.budget_steps_slot = ml_alloc_typed_slot(mut ml, mut m, MT_I64)
        ml_store_slot(mut ml, mut m, ml.budget_steps_slot, MT_I64, 0, ml_const_i64(mut ml, mut m, 0))
    }
    let test_body = g_n_kind[f] == NK_TEST
    if g_link_platform == NATIVE_WEB && !test_body && (g_n_i0[f] & FN_SERVER) != 0 {
        // Also guard indirect calls through a function reference. Never
        // traverse the original body or queue any of its dependencies.
        ml_emit_trap(mut ml, mut m, "server_only", "invoke server functions through .rpc in the browser")
        ml_finalize_fn_blocks(mut ml, mut m, fid)
        return
    }
    let body = if test_body { g_n_i0[f] } else { g_n_i2[f] }
    ml.cur_fn_body = body
    ml_scan_returned_vars(mut ml, body)
    let owner = g_ml_owner.get_or(ml.fn_sym, 0)
    let np = m.fn_nparams[fid]
    let poff = if fid < g_ml_fid_pmty_off.len() { g_ml_fid_pmty_off[fid] } else { -1 }
    let pcnt = if fid < g_ml_fid_pcount.len() { g_ml_fid_pcount[fid] } else { 0 }
    let cabi_poff = g_ml_fn_cabi_pinfo_off.get_or(ml.fn_sym, -1)
    ml.call_args.clear()
    if cabi_poff >= 0 {
        // Emit all MOP_ARG instructions first so the entry block preserves
        // canonical `[MOP_ARG*] -> [MOP_ALLOCA*] -> [MOP_STORE* / body]` order.
        var cabi_w0 = Vec[i64].with_capacity(pcnt)
        var cabi_w1 = Vec[i64].with_capacity(pcnt)
        var mir_i: i64 = 0
        var pi: i64 = 0
        while pi < pcnt {
            let psz = g_ml_cabi_pinfo_pool[cabi_poff + pi]
            if psz > 0 {
                if psz <= 8 {
                    let w0 = mir_new_vreg(mut m, MT_I64)
                    ml.alloca_anchor = mir_emit(mut m, ml.cur_bb, MOP_ARG, MT_I64, 0, w0, -1, -1, -1, mir_i)
                    mir_i += 1
                    cabi_w0.push(w0)
                    cabi_w1.push(-1)
                } else {
                    let w0 = mir_new_vreg(mut m, MT_I64)
                    ml.alloca_anchor = mir_emit(mut m, ml.cur_bb, MOP_ARG, MT_I64, 1, w0, -1, -1, -1, mir_i)
                    let w1 = mir_new_vreg(mut m, MT_I64)
                    ml.alloca_anchor = mir_emit(mut m, ml.cur_bb, MOP_ARG, MT_I64, 0, w1, -1, -1, -1, mir_i + 1)
                    mir_i += 2
                    cabi_w0.push(w0)
                    cabi_w1.push(w1)
                }
            } else {
                let mt = if poff >= 0 && pi < pcnt { g_ml_pmty_pool[poff + pi] } else { MT_I64 }
                let v = mir_new_vreg(mut m, mt)
                ml.alloca_anchor = mir_emit(mut m, ml.cur_bb, MOP_ARG, mt, 0, v, -1, -1, -1, mir_i)
                mir_i += 1
                cabi_w0.push(v)
                cabi_w1.push(-1)
            }
            pi += 1
        }
        pi = 0
        while pi < pcnt {
            let psz = g_ml_cabi_pinfo_pool[cabi_poff + pi]
            if psz > 0 {
                let slot = ml_alloc_slot(mut ml, mut m, if psz <= 8 { 8 } else { 16 }, 8)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, slot, cabi_w0[pi], -1, 0)
                if psz > 8 {
                    let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, slot, cabi_w1[pi], -1, 8)
                }
                ml.call_args.push(slot)
            } else {
                ml.call_args.push(cabi_w0[pi])
            }
            pi += 1
        }
    } else {
        var i = 0
        while i < np {
            let mt = if poff >= 0 && i < pcnt { g_ml_pmty_pool[poff + i] } else { MT_I64 }
            let v = mir_new_vreg(mut m, mt)
            ml.alloca_anchor = mir_emit(mut m, ml.cur_bb, MOP_ARG, mt, 0, v, -1, -1, -1, i)
            ml.call_args.push(v)
            i += 1
        }
    }
    let ast_np = if cabi_poff >= 0 { pcnt } else { np }
    var has_ens: i64 = 0
    if !test_body {
        let rty: i64 = ml_unwrap_type_alias(mut ml, g_n_i1[f])
        if rty >= 0 && g_n_kind[rty] == NK_TY_REFINED && g_n_i1[rty] >= 0 { has_ens = 1 }
    }
    var has_ref_param: i64 = 0
    var j = 0
    var i = 0
    let fcl = ast_clen(f)
    while i < fcl {
        let p = ast_child(f, i)
        let pk: i64 = g_n_kind[p]
        if pk == NK_PARAM && j < ast_np {
            let ty = g_n_i1[p]
            var kind = ml_infer_type_node_kind(mut ml, ty)
            let is_take_p = g_n_i0[p] == PM_TAKE
            if is_take_p && kind == LK_STR { kind = LK_OWNED_STR }
            let st = if g_n_i2[p] != 0 { owner } else { ml_resolve_type_tag_in(mut ml, ty, ml.cur_mod) }
            let refslot = if ml_param_is_ref_slot(mut ml, p) { 1 } else { 0 }
            let pv0: i64 = ml.call_args[j]
            let mt = m.vreg_ty[pv0]
            let sub = ml_lk_to_vsub(kind)
            let pft = ml_ftag_from_type_node(mut ml, ty)
            let pv = if refslot == 0 && kind == LK_SCALAR && ml_ftag_is_narrow(pft) {
                ml_narrow_int_checked(mut ml, mut m, pv0, pft)
            } else { pv0 }
            let pve = ml_velem_from_type_in(mut ml, ty, ml.cur_mod)
            if pve >= FT_U8 && pve <= FT_U64 { ml.any_int_flat_vec = 1 }
            let psym: i64 = g_n_sym0[p]
            let direct_ssa = g_n_i0[p] != PM_MUT && refslot == 0 && sub != ML_PAIR && !is_take_p && pv >= 0
            if direct_ssa {
                ml_loc_push_all_sym(mut ml, psym, pv, kind, mt, sub, st, ml_encode_tuple_type_kinds(mut ml, ty), pve, 2)
            } else {
                let slot = ml_value_slot(mut ml, mut m, mt, sub)
                ml_store_slot(mut ml, mut m, slot, mt, sub, pv)
                ml_loc_push_all_sym(mut ml, psym, slot, kind, mt, sub, st, ml_encode_tuple_type_kinds(mut ml, ty), pve, refslot)
                let is_drop_self = g_n_i2[p] != 0 && !test_body && g_n_sym0[f] == SYM_DROP
                if is_take_p && !is_drop_self && !ml_ret_var_has(mut ml, psym) {
                    let sdrop = if st > 0 { ml_struct_drop_sym_id(mut ml, st) } else { 0 }
                    let edrop = if st < 0 { ml_enum_drop_sym_id(0 - st) } else { 0 }
                    if sdrop > 0 {
                        ml_drop_push_ex(mut ml, psym, LK_STRUCT_DROP, slot, sdrop, -1, 1)
                    } else if edrop > 0 {
                        ml_drop_push_ex(mut ml, psym, LK_ENUM_DROP, slot, edrop, -1, 1)
                    } else if ml_drop_sym_id(kind) > 0 {
                        ml_drop_push_ex(mut ml, psym, kind, slot, 0, -1, 1)
                    }
                }
            }
            if ml_ftag_is_int(pft) {
                ml.loc_ftag[ml.loc_ftag.len() - 1] = pft
                if pft != FT_I64 { ml.fn_has_non_i64_loc = 1 }
            } else if pft == FT_F32 {
                ml.loc_ftag[ml.loc_ftag.len() - 1] = FT_F32
            }
            let ty_u = ml_unwrap_type_alias(mut ml, ty)
            if ty_u >= 0 && g_n_kind[ty_u] == NK_TY_REFINED {
                ml.loc_ref_ty[ml.loc_ref_ty.len() - 1] = ty_u
                has_ref_param = 1
            }
            j += 1
        } else if pk == NK_CLAUSE_ENS {
            if g_chk_ran == 0 || g_ens_unproved_fns.contains(f) { has_ens = 1 }
        }
        i += 1
    }
    ml.fn_ast = if test_body { -1 } else { f }
    ml.fn_has_ens = has_ens
    ml.in_ens = 0
    if has_ref_param != 0 && ml.terminated == 0 {
        var pi: i64 = 0
        while pi < ml.loc_ref_ty.len() && ml.terminated == 0 {
            let rty: i64 = ml.loc_ref_ty[pi]
            if rty >= 0 {
                let pmt: i64 = ml.loc_mty[pi]
                let psub: i64 = ml.loc_vsub[pi]
                let pval = if ml.loc_is_ptr[pi] == 2 {
                    ml.loc_slot[pi]
                } else {
                    ml_load_slot(mut ml, mut m, ml.loc_slot[pi], pmt, psub)
                }
                ml_emit_refined_check(mut ml, mut m, rty, pval, ml.loc_kind[pi], pmt, psub, ml.loc_stype[pi], ml.loc_tkinds[pi], ml.loc_velem[pi], ml.loc_ftag[pi], if ml.loc_is_ptr[pi] == 1 { 1 } else { 0 })
            }
            pi += 1
        }
    }
    if !test_body && (g_n_i0[f] & FN_HAS_REQ) != 0 {
        let is_pub = (g_n_i0[f] & (FN_PUB | FN_EXPORT)) != 0
        let need_rt_req = is_pub || g_req_unproved_fns.contains(f) || !g_req_called_fns.contains(f)
        if need_rt_req {
            i = 0
            while i < fcl && ml.terminated == 0 {
                let ch = ast_child(f, i)
                if g_n_kind[ch] == NK_CLAUSE_REQ {
                    let cond = ml_emit_expr(mut ml, mut m, g_n_i0[ch])
                    if ml.terminated == 0 {
                        let ok_bb = mir_add_bb(mut m, ml.fid)
                        let fail_bb = mir_add_bb(mut m, ml.fid)
                        ml_emit_br(mut ml, mut m, cond, ok_bb, fail_bb)
                        ml_switch_bb(mut ml, fail_bb)
                        let msg = str.concat("precondition failed in `", str.concat(ast_str0(f), str.concat("` at ", ast_format_loc_ro(g_n_start[ch]))))
                        ml_emit_trap(mut ml, mut m, "precondition_failed", msg)
                        ml_switch_bb(mut ml, ok_bb)
                    }
                }
                i += 1
            }
        }
    }
    if g_ml_has_server_fn != 0 && g_link_platform != NATIVE_WEB && ml.fn_sym == SYM_MAIN {
        ast_ensure_strs()
        mir_rpc_register(mut ml, mut m, root)
    }
    var result = if ml.fn_ret_is_ref_cur != 0 { ml_emit_ref_expr(mut ml, mut m, body) } else { ml_emit_expr(mut ml, mut m, body) }
    if ml.terminated == 0 {
        var ret_e = body
        if ret_e >= 0 && g_n_kind[ret_e] == NK_BLOCK { ret_e = g_n_i0[ret_e] }
        if ml.fn_ret_is_ref_cur == 0 && !g_ml_fn_ret_borrowed.contains(ml.fn_sym) && ret_e >= 0 {
            let rst = g_ml_fn_ret_stype.get_or(ml.fn_sym, 0)
            if rst > 0 && g_ml_struct_is_copy.contains(rst) {
                let rek: i64 = g_n_kind[ret_e]
                if rek == NK_PATH || rek == NK_FIELD_ACCESS {
                    result = ml_emit_copy_struct_clone(mut ml, mut m, result, rst, false)
                }
            }
        }
        let skip = if ret_e >= 0 && g_n_kind[ret_e] == NK_PATH { g_n_sym0[ret_e] } else { 0 }
        ml_emit_drops_from_sym(mut ml, mut m, ml.drop_base, skip)
        ml_emit_ret_ok(mut ml, mut m, result)
    }
    ml_finalize_fn_blocks(mut ml, mut m, fid)
}

fn ml_test_main(mut ml: MlCtx, mut m: MirMod, root: i64) {
    let fid = mir_add_fn(mut m, "main", 0, MT_I64, MF_EXPORT)
    ml_sync_fid_vecs(fid)
    g_ml_fid_sym[fid] = SYM_MAIN
    g_ml_sym_to_fid.insert(SYM_MAIN, fid)
    ml_begin_fn(mut ml, mut m, fid)
    if g_ml_has_server_fn != 0 && g_link_platform != NATIVE_WEB {
        ast_ensure_strs()
        mir_rpc_register(mut ml, mut m, root)
    }
    let tfilt = sys.env("GRACE_TEST_FILTER")
    let has_tfilt = str.len(tfilt) > 0
    var i = 0
    var count = 0
    while i < ast_clen(root) {
        let it = ast_child(root, i)
        if g_n_kind[it] == NK_TEST {
            if has_tfilt && !str.contains(ast_str0(it), tfilt) {
                i += 1
                continue
            }
            let sym_s = str.concat("__grace_test_", str.from_i64(count))
            let sym = ml_intern_local(mut ml, sym_s)
            g_ml_defined_fns.insert(sym, it)
            let tfid = mir_add_fn(mut m, sym_s, 0, MT_VOID, 0)
            ml_sync_fid_vecs(tfid)
            g_ml_fid_sym[tfid] = sym
            g_ml_fid_ast[tfid] = it
            g_ml_sym_to_fid.insert(sym, tfid)
            let _ = mir_emit_call(mut m, ml.cur_bb, MOP_CALL, MT_VOID, -1, -1, tfid, ml.empty_args)
            let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_PRINTLN_STR, MT_VOID, ml_const_str(mut ml, mut m, str.concat("  ok: ", ast_str0(it))))
            count += 1
        }
        i += 1
    }
    let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_PRINTLN_STR, MT_VOID, ml_const_str(mut ml, mut m, str.concat("test result: ok. ", str.concat(str.from_i64(count), " passed; 0 failed"))))
    ml_emit_ret_ok(mut ml, mut m, ml_const_i64(mut ml, mut m, 0))
    ml_finalize_fn_blocks(mut ml, mut m, fid)
}

fn ml_reserve_mir_mod(mut m: MirMod, ast_nodes: i64) {
    if ast_nodes <= 60000 { return }
    let est_in = if ast_nodes > 400000 { ast_nodes } else { ast_nodes / 2 }
    let est_bb = est_in / 6
    let est_aux = est_in / 4
    let est_fn = est_in / 256 + 64
    m.fn_flags.reserve(est_fn)
    m.fn_nparams.reserve(est_fn)
    m.fn_ret_ty.reserve(est_fn)
    m.fn_entry_bb.reserve(est_fn)
    m.fn_bb_first.reserve(est_fn)
    m.fn_bb_last.reserve(est_fn)
    m.fn_bb_count.reserve(est_fn)
    m.fn_vreg_count.reserve(est_fn)
    m.fn_frame_size.reserve(est_fn)
    m.fn_param_vregs_start.reserve(est_fn)
    m.fn_param_vregs.reserve(est_fn * 3)
    m.bb_first.reserve(est_bb)
    m.bb_last.reserve(est_bb)
    m.bb_fn.reserve(est_bb)
    m.bb_fn_prev.reserve(est_bb)
    m.bb_fn_next.reserve(est_bb)
    m.bb_dead.reserve(est_bb)
    m.bb_loop_depth.reserve(est_bb)
    m.in_op.reserve(est_in)
    m.in_ty.reserve(est_in)
    m.in_sub.reserve(est_in)
    m.in_dst.reserve(est_in)
    m.in_a.reserve(est_in)
    m.in_b.reserve(est_in)
    m.in_c.reserve(est_in)
    m.in_imm.reserve(est_in)
    m.in_bb.reserve(est_in)
    m.in_prev.reserve(est_in)
    m.in_next.reserve(est_in)
    m.in_dead.reserve(est_in)
    m.in_aux_start.reserve(est_in)
    m.in_aux_len.reserve(est_in)
    m.aux_a.reserve(est_aux)
    m.aux_b.reserve(est_aux)
    m.vreg_ty.reserve(est_in)
    m.vreg_def.reserve(est_in)
}

fn ml_nll_can_early_drop(dk: i64) -> bool {
    dk == LK_OWNED_STR || dk == LK_VEC || dk == LK_STACK_VEC ||
        dk == LK_FLAT_VEC || dk == LK_STACK_FLAT_VEC ||
        dk == LK_BYTES || dk == LK_STACK_BYTES ||
        dk == LK_HASHMAP || dk == LK_HASHSET || dk == LK_STRMAP ||
        dk == LK_BITSET || dk == LK_DEQUE || dk == LK_HEAP ||
        dk == LK_SB || dk == LK_STRVEC || dk == LK_DICT ||
        dk == LK_JSON || dk == LK_JSON_BUILDER || dk == LK_REGEX
}

fn ml_nll_expr_may_drop(mut ml: MlCtx, e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT || k == NK_LIT_BOOL || k == NK_LIT_FLOAT ||
        k == NK_LIT_STR || k == NK_LIT_CSTR || k == NK_LIT_CHAR ||
        k == NK_LIT_BYTE || k == NK_LIT_TAGSTR ||
        k == NK_PATH || k == NK_FIELD_ACCESS || k == NK_CAST ||
        k == NK_CLOSURE || k == NK_TUPLE || k == NK_IS ||
        k == NK_MATCH
    {
        return false
    }
    if k == NK_IF { return true }
    if k == NK_BINARY { return g_n_i0[e] == BOP_ADD }
    if k == NK_UNARY { return g_n_i0[e] == UOP_TAKE }
    if k == NK_INDEX {
        let casym = ml_resolve_const_arr_sym(mut ml, g_n_i0[e])
        if casym > 0 { return false }
        if ml_resolve_inline_arr_field(mut ml, g_n_i0[e]) != 0 { return false }
        let bk = ml_infer_expr_kind(mut ml, g_n_i0[e])
        return bk == LK_STRVEC || bk == LK_DICT
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let csym: i64 = g_n_sym0[cal]
            if ml_loc_find_sym(mut ml, csym) < 0 {
                let ext = g_ml_ext_fn_ret_lk.get_or(csym, -1)
                if ext >= 0 { return ml_drop_sym_id(ext) > 0 }
                let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, csym)
                if nid >= 0 && g_n_kind[nid] == NK_FN {
                    let ms = ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
                    let rk = g_ml_fn_ret_kind.get_or(ms, LK_SCALAR)
                    if ml_drop_sym_id(rk) > 0 { return true }
                    if g_ml_struct_drop_fn.len() > 0 || g_ml_enum_drop_fn.len() > 0 {
                        let rst = g_ml_fn_ret_stype.get_or(ms, 0)
                        if (rst > 0 && ml_struct_drop_sym_id(mut ml, rst) > 0) || (rst < 0 && ml_enum_drop_sym_id(0 - rst) > 0) { return true }
                    }
                    return false
                }
                if g_ml_enum_drop_fn.len() > 0 {
                    let en = ml_resolve_variant_en_sym(mut ml, csym, csym)
                    if en > 0 && ml_enum_drop_sym_id(en) > 0 { return true }
                }
            }
        }
        return false
    }
    if k == NK_METHOD_CALL {
        let msym: i64 = g_n_sym0[e]
        if (ml_sym_flags(ml, msym) & (SYMF_MTH_RET_INT | SYMF_MTH_RET_BOOL)) != 0 { return false }
        let r: i64 = g_n_i0[e]
        if r >= 0 && g_n_kind[r] == NK_PATH {
            let rsym: i64 = g_n_sym0[r]
            if (ml_sym_flags(ml, rsym) & SYMF_STD_INTRINSIC) != 0 && rsym != SYM_RT { return false }
            let li = ml_loc_find_sym(mut ml, rsym)
            if li >= 0 {
                let lk = ml.loc_kind[li]
                if lk_is_vec(lk) || lk == LK_HASHMAP || lk == LK_HASHSET || lk == LK_STRMAP || lk == LK_BITSET || lk == LK_DEQUE || lk == LK_HEAP {
                    return false
                }
            } else {
                let tmod = mod_resolve_alias_sym(ml.cur_mod, rsym)
                if tmod >= 0 {
                    let nid = ml_resolve_member_sym(mut ml, tmod, msym)
                    if nid >= 0 && g_n_kind[nid] == NK_FN {
                        let ms = ml_mod_mangle_sym(mut ml, tmod, msym)
                        let rk = g_ml_fn_ret_kind.get_or(ms, LK_SCALAR)
                        if ml_drop_sym_id(rk) > 0 { return true }
                        if g_ml_struct_drop_fn.len() > 0 || g_ml_enum_drop_fn.len() > 0 {
                            let rst = g_ml_fn_ret_stype.get_or(ms, 0)
                            if (rst > 0 && ml_struct_drop_sym_id(mut ml, rst) > 0) || (rst < 0 && ml_enum_drop_sym_id(0 - rst) > 0) { return true }
                        }
                        return false
                    }
                }
            }
        }
        return true
    }
    if k == NK_STRUCT_LIT { return g_ml_struct_drop_fn.len() > 0 }
    true
}

fn ml_is_json_parse_call(mut ml: MlCtx, e: i64) -> bool {
    if e < 0 || g_n_kind[e] != NK_METHOD_CALL || ast_clen(e) != 1 { return false }
    if g_n_sym0[e] != SYM_PARSE { return false }
    let target = native_std_symbol("grace_json___parse_owned")
    if str.len(target) == 0 || !g_ml_defined_fns.contains(ml_intern_local(mut ml, target)) { return false }
    let r = g_n_i0[e]
    if r < 0 { return false }
    if g_n_kind[r] == NK_PATH {
        let rsym: i64 = g_n_sym0[r]
        if ml_loc_find_sym(mut ml, rsym) >= 0 { return false }
        let mid = mod_resolve_alias_sym(ml.cur_mod, rsym)
        if mid >= 0 {
            let mks: i64 = g_mod_key_sym[mid]
            return mks == SYM_MOD_STD_JSON || mks == SYM_MOD_STD_JSON_PURE
        }
        let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, rsym)
        if nid >= 0 && g_n_kind[nid] == NK_STRUCT {
            let mks: i64 = g_mod_key_sym[ml.res_mod]
            return (mks == SYM_MOD_STD_JSON && ml.res_sym == SYM_JSONDOC) ||
                (mks == SYM_MOD_STD_JSON_PURE && ml.res_sym == SYM_PURE_JSONDOC)
        }
        return rsym == SYM_JSONDOC
    }
    if g_n_kind[r] == NK_FIELD_ACCESS && g_n_kind[g_n_i0[r]] == NK_PATH {
        let mid = mod_resolve_alias_sym(ml.cur_mod, g_n_sym0[g_n_i0[r]])
        if mid >= 0 {
            let mks: i64 = g_mod_key_sym[mid]
            let fsym: i64 = g_n_sym0[r]
            return (mks == SYM_MOD_STD_JSON && fsym == SYM_JSONDOC) ||
                (mks == SYM_MOD_STD_JSON_PURE && fsym == SYM_PURE_JSONDOC)
        }
    }
    false
}

fn ml_nll_mark(mut ml: MlCtx, sym: i64, stmt_idx: i64) {
    if sym <= 0 || sym >= ml.nll_slot.len() { return }
    let slot: i64 = ml.nll_slot[sym] - 1
    if slot < 0 { return }
    if stmt_idx < 0 { ml.nll_pin[slot] = 1 }
    else { ml.nll_lu[slot] = stmt_idx }
}

fn ml_nll_pin_returned_paths(mut ml: MlCtx, e: i64) {
    if e < 0 { return }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH {
        ml_nll_mark(mut ml, g_n_sym0[e], -1)
    } else if k == NK_FIELD_ACCESS || k == NK_INDEX {
        ml_nll_pin_returned_paths(mut ml, g_n_i0[e])
    } else if k == NK_BLOCK {
        ml_nll_pin_returned_paths(mut ml, g_n_i0[e])
    } else if k == NK_IF {
        ml_nll_pin_returned_paths(mut ml, g_n_i1[e])
        ml_nll_pin_returned_paths(mut ml, g_n_i2[e])
    } else if k == NK_MATCH {
        var ai: i64 = 0
        while ai < ast_clen(e) {
            ml_nll_pin_returned_paths(mut ml, g_n_i2[ast_child(e, ai)])
            ai += 1
        }
    } else if k == NK_BINARY && g_n_i0[e] == BOP_COALESCE {
        ml_nll_pin_returned_paths(mut ml, g_n_i1[e])
        ml_nll_pin_returned_paths(mut ml, g_n_i2[e])
    }
}

fn ml_nll_safe_mod_call(mut ml: MlCtx, r: i64) -> bool {
    if r < 0 || g_n_kind[r] != NK_PATH { return false }
    let rsym: i64 = g_n_sym0[r]
    if ml_loc_find_sym(mut ml, rsym) >= 0 { return false }
    let mid = mod_resolve_alias_sym(ml.cur_mod, rsym)
    if mid < 0 { return false }
    (ml_mth_fl(g_mod_key_sym[mid]) & MF_NLL_SAFE_MOD) != 0
}

fn ml_nll_scan_node(mut ml: MlCtx, id: i64, stmt_idx: i64) {
    if id < 0 { return }
    let k: i64 = g_n_kind[id]
    if k == NK_PATH {
        ml_nll_mark(mut ml, g_n_sym0[id], stmt_idx)
        return
    }
    if k == NK_LIT_INT || k == NK_LIT_STR || k == NK_LIT_BOOL || k == NK_LIT_FLOAT ||
        k == NK_LIT_CHAR || k == NK_LIT_BYTE || k == NK_LIT_CSTR || k == NK_LIT_BSTR || k == NK_LIT_BYTES ||
        k == NK_LIT_TAGSTR || k == NK_CONTINUE
    {
        return
    }
    if k == NK_BINARY {
        ml_nll_scan_node(mut ml, g_n_i1[id], stmt_idx)
        ml_nll_scan_node(mut ml, g_n_i2[id], stmt_idx)
        return
    }
    if k == NK_INDEX || k == NK_RANGE || k == NK_CATCH {
        ml_nll_scan_node(mut ml, g_n_i0[id], stmt_idx)
        ml_nll_scan_node(mut ml, g_n_i1[id], stmt_idx)
        return
    }
    if k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS || k == NK_TRY ||
        k == NK_BECOME || k == NK_COMPTIME || k == NK_STMT_EXPR || k == NK_LOOP
    {
        ml_nll_scan_node(mut ml, g_n_i0[id], stmt_idx)
        return
    }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[id]
        let msym: i64 = g_n_sym0[id]
        let is_raw_mem = r >= 0 && g_n_kind[r] == NK_PATH &&
            (g_n_sym0[r] == SYM_MEM || g_n_sym0[r] == SYM_SYS || g_n_sym0[r] == SYM_ATOMIC)
        let is_json_p = msym == SYM_PARSE && ml_is_json_parse_call(mut ml, id)
        let is_safe_mod = ml_nll_safe_mod_call(mut ml, r)
        var has_mut_arg = false
        let cl = ast_clen(id)
        var ai: i64 = 0
        while ai < cl {
            if g_n_i1[ast_child(id, ai)] != 0 { has_mut_arg = true; break }
            ai += 1
        }
        let is_borrow_arg = is_raw_mem || has_mut_arg || !is_safe_mod ||
            (!is_json_p && msym == SYM_PARSE)
        if (ml_mth_fl(msym) & MF_NLL_BORROW_RECV) != 0 {
            ml_nll_scan_node(mut ml, r, -1)
        } else {
            ml_nll_scan_node(mut ml, r, stmt_idx)
        }
        var i: i64 = 0
        while i < cl {
            let ch = ast_child(id, i)
            let av: i64 = g_n_i0[ch]
            if is_borrow_arg || g_n_i1[ch] != 0 {
                ml_nll_scan_node(mut ml, av, -1)
            } else {
                ml_nll_scan_node(mut ml, av, stmt_idx)
            }
            i += 1
        }
        return
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[id]
        // Any arbitrary user function call may stash a shallow container header
        // into a `mut` parameter, a global, or its returned struct. Only known
        // non-aliasing print builtins leave arguments unpinned.
        let non_aliasing = cal >= 0 && g_n_kind[cal] == NK_PATH && (ml_mth_fl(g_n_sym0[cal]) & MF_NLL_PRINT_FN) != 0
        ml_nll_scan_node(mut ml, cal, stmt_idx)
        var i: i64 = 0
        let cl = ast_clen(id)
        while i < cl {
            let ch = ast_child(id, i)
            let av: i64 = g_n_i0[ch]
            if !non_aliasing || g_n_i1[ch] != 0 {
                ml_nll_scan_node(mut ml, av, -1)
            } else {
                ml_nll_scan_node(mut ml, av, stmt_idx)
            }
            i += 1
        }
        return
    }
    if k == NK_ASSIGN {
        let t: i64 = g_n_i1[id]
        let v: i64 = g_n_i2[id]
        if t >= 0 && g_n_kind[t] == NK_PATH { ml_nll_mark(mut ml, g_n_sym0[t], -1) }
        if v >= 0 && g_n_kind[v] == NK_PATH { ml_nll_mark(mut ml, g_n_sym0[v], -1) }
        ml_nll_pin_returned_paths(mut ml, v)
        ml_nll_scan_node(mut ml, t, stmt_idx)
        ml_nll_scan_node(mut ml, v, stmt_idx)
        return
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        let by_ref = g_n_i2[id] != 0 || (g_n_i0[id] >= 0 && g_n_kind[g_n_i0[id]] == NK_TY_REF)
        if by_ref {
            ml_nll_scan_node(mut ml, g_n_i1[id], -1)
        } else {
            ml_nll_pin_returned_paths(mut ml, g_n_i1[id])
            ml_nll_scan_node(mut ml, g_n_i1[id], stmt_idx)
        }
        return
    }
    if k == NK_BLOCK {
        var i: i64 = 0
        let cl = ast_clen(id)
        while i < cl { ml_nll_scan_node(mut ml, ast_child(id, i), stmt_idx); i += 1 }
        ml_nll_scan_node(mut ml, g_n_i0[id], stmt_idx)
        return
    }
    if k == NK_IF {
        ml_nll_scan_node(mut ml, g_n_i0[id], stmt_idx)
        ml_nll_scan_node(mut ml, g_n_i1[id], stmt_idx)
        ml_nll_scan_node(mut ml, g_n_i2[id], stmt_idx)
        return
    }
    if k == NK_WHILE || k == NK_FOR {
        ml_nll_scan_node(mut ml, g_n_i0[id], stmt_idx)
        ml_nll_scan_node(mut ml, g_n_i1[id], stmt_idx)
        return
    }
    if k == NK_UNARY {
        let op: i64 = g_n_i0[id]
        if op == UOP_TAKE || op == UOP_MUT {
            ml_nll_pin_returned_paths(mut ml, g_n_i1[id])
        }
        ml_nll_scan_node(mut ml, g_n_i1[id], stmt_idx)
        return
    }
    if k == NK_RETURN || k == NK_THROW || k == NK_BREAK {
        ml_nll_pin_returned_paths(mut ml, g_n_i0[id])
        ml_nll_scan_node(mut ml, g_n_i0[id], stmt_idx)
        return
    }
    if k == NK_STMT_ASSERT || k == NK_STMT_CHECK {
        ml_nll_scan_node(mut ml, g_n_i0[id], stmt_idx)
        ml_nll_scan_node(mut ml, g_n_i1[id], stmt_idx)
        return
    }
    if k == NK_STMT_DEFER {
        // Pin all locals referenced inside `defer`/`errdefer` until block exit!
        ml_nll_scan_node(mut ml, g_n_i0[id], -1)
        return
    }
    if k == NK_HANDLE || k == NK_WITH {
        ml_nll_scan_node(mut ml, g_n_i0[id], stmt_idx)
        var i: i64 = 0
        while i < ast_clen(id) {
            ml_nll_scan_node(mut ml, ast_child(id, i), -1)
            i += 1
        }
        return
    }
    if k == NK_MATCH {
        ml_nll_scan_node(mut ml, g_n_i0[id], stmt_idx)
        var i: i64 = 0
        while i < ast_clen(id) {
            let arm = ast_child(id, i)
            ml_nll_scan_node(mut ml, g_n_i1[arm], stmt_idx)
            ml_nll_scan_node(mut ml, g_n_i2[arm], stmt_idx)
            i += 1
        }
        return
    }
    if k == NK_VNODE_ELEM || k == NK_VNODE_IF || k == NK_VNODE_FOR {
        if k == NK_VNODE_IF || k == NK_VNODE_FOR {
            ml_nll_scan_node(mut ml, g_n_i0[id], stmt_idx)
        }
        var j: i64 = 0
        while j < ast_clen(id) { ml_nll_scan_node(mut ml, ast_child(id, j), stmt_idx); j += 1 }
        return
    }
    if k == NK_VATTR || k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP || k == NK_VNODE_CODE || k == NK_VNODE_STMT {
        ml_nll_scan_node(mut ml, g_n_i0[id], stmt_idx)
        return
    }
    if k == NK_INTERP_STR || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_STRUCT_LIT || k == NK_VIEW {
        let pin_elems = k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE
        var i: i64 = 0
        while i < ast_clen(id) {
            let ch = ast_child(id, i)
            let ev = if g_n_kind[ch] == NK_ARG { g_n_i0[ch] } else { ch }
            if pin_elems { ml_nll_pin_returned_paths(mut ml, ev) }
            ml_nll_scan_node(mut ml, ev, stmt_idx)
            i += 1
        }
        return
    }
    if k == NK_CLOSURE || k == NK_HANDLER || k == NK_FN {
        if k == NK_CLOSURE {
            ml_nll_scan_node(mut ml, g_n_i0[id], -1)
        } else if k == NK_FN {
            ml_nll_scan_node(mut ml, g_n_i2[id], -1)
        } else {
            var i: i64 = 0
            while i < ast_clen(id) { ml_nll_scan_node(mut ml, ast_child(id, i), -1); i += 1 }
        }
    }
}

// Safely transfers ownership of a last-use, non-pinned local `LK_OWNED_STR`
// (which this block was already scheduled to `grace_str_free`) directly into
// `PureJsonDoc.__parse_owned`, eliminating a full input copy and halving peak RSS.
fn ml_try_emit_json_parse_owned(mut ml: MlCtx, mut m: MirMod, e: i64, dm: i64, stmt_idx: i64, is_tail: bool) -> i64 {
    if ml.drop_kind.len() <= dm { return -1 }
    if !ml_is_json_parse_call(mut ml, e) { return -1 }
    let arg = g_n_i0[ast_child(e, 0)]
    if arg < 0 || g_n_kind[arg] != NK_PATH { return -1 }
    let asym: i64 = g_n_sym0[arg]
    if ml_ret_var_has(mut ml, asym) { return -1 }
    var di: i64 = ml.drop_kind.len() - 1
    while di >= dm {
        if ml.drop_kind[di] == LK_OWNED_STR && ml.drop_sym[di] == asym {
            if ml.drop_pin[di] != 0 { return -1 }
            if !is_tail && ml.drop_lu[di] != stmt_idx { return -1 }
            let v = ml_emit_expr(mut ml, mut m, arg)
            if ml.terminated != 0 { return -1 }
            ml_store_slot(mut ml, mut m, ml.drop_slot[di], MT_PTR, 0, ml_zero_val(mut ml, mut m, MT_PTR, 0))
            ml.drop_kind[di] = 0
            return ml_emit_rt_call1(mut ml, mut m, ML_RT_JSON_PARSE_OWNED, MT_PTR, v)
        }
        di -= 1
    }
    -1
}

fn ml_is_pure_place_root(e: i64) -> i64 {
    var cur = e
    while cur >= 0 && g_n_kind[cur] == NK_FIELD_ACCESS {
        cur = g_n_i0[cur]
    }
    if cur >= 0 && g_n_kind[cur] == NK_PATH { return g_n_sym0[cur] }
    0
}

fn ml_zero_escaped_field(mut ml: MlCtx, mut m: MirMod, expr: i64, drop_mark: i64) {
    if expr < 0 || ml.terminated != 0 { return }
    let k: i64 = g_n_kind[expr]
    if k == NK_FIELD_ACCESS {
        let root_sym = ml_is_pure_place_root(expr)
        if root_sym <= 0 { return }
        // Only zero if root_sym is actually registered for drop at or above drop_mark
        var found_drop = false
        var di: i64 = ml.drop_kind.len() - 1
        while di >= drop_mark {
            if ml.drop_sym[di] == root_sym && ml.drop_kind[di] == LK_STRUCT_DROP {
                found_drop = true
                break
            }
            di -= 1
        }
        if !found_drop { return }
        let base_e = g_n_i0[expr]
        let fsym = g_n_sym0[expr]
        let st = ml_infer_expr_stype(mut ml, base_e)
        if st <= 0 { return }
        let key = ml_pack2(st, fsym)
        let off = g_ml_struct_foff.get_or(key, -1)
        if off < 0 || g_ml_struct_fref.contains(key) || g_ml_struct_f_inline_st.contains(key) || g_ml_struct_f_arr_len.contains(key) { return }
        let fk = g_ml_struct_fkind.get_or(key, LK_SCALAR)
        let fst = g_ml_struct_fstype.get_or(key, 0)
        if ml_drop_sym_id(fk) <= 0 && ml_struct_drop_sym_id(mut ml, fst) <= 0 && !(fst < 0 && ml_enum_drop_sym_id(0 - fst) > 0) { return }
        let bp = ml_emit_expr(mut ml, mut m, base_e)
        if ml.terminated != 0 { return }
        ml_emit_field_store(mut ml, mut m, bp, off, g_ml_struct_ftag.get_or(key, FT_I64), ml_const_i64(mut ml, mut m, 0))
        return
    }
    if k == NK_TUPLE || k == NK_STRUCT_LIT {
        var i: i64 = 0
        while i < ast_clen(expr) {
            var ch = ast_child(expr, i)
            if g_n_kind[ch] == NK_ARG { ch = g_n_i0[ch] }
            ml_zero_escaped_field(mut ml, mut m, ch, drop_mark)
            i += 1
        }
    }
}

// Lexical scopes own their local slots, deferred expressions and drop lists.
// Exit edges run the appropriate cleanups before transferring control.
fn ml_emit_block(mut ml: MlCtx, mut m: MirMod, blk: i64, want_ref: bool) -> i64 {
    let lm = ml.loc_kind.len()
    let dm = ml.drop_kind.len()
    let df = ml.defer_expr.len()
    let saved_ovf = ml.overflow_mode
    let blk_ovf: i64 = g_n_i1[blk]
    if blk_ovf != 0 { ml.overflow_mode = blk_ovf }
    let n = ast_clen(blk)

    let nll_base = ml.nll_sym.len()
    var has_droppable: i64 = 0
    var i: i64 = 0
    while i < n {
        let st = ast_child(blk, i)
        let sk: i64 = g_n_kind[st]
        if sk == NK_STMT_LET || sk == NK_STMT_VAR {
            let bsym: i64 = g_n_sym0[st]
            if bsym > 0 && bsym != SYM_UNDERSCORE {
                let ex: i64 = ml.nll_slot[bsym] - 1
                if ex >= nll_base {
                    ml.nll_pin[ex] = 1
                } else {
                    let slot = ml.nll_sym.len()
                    ml.nll_sym.push(bsym)
                    ml.nll_lu.push(-1)
                    ml.nll_pin.push(0)
                    ml.nll_slot[bsym] = slot + 1
                }
                if has_droppable == 0 && !ml_ret_var_has(mut ml, bsym) && g_n_i2[st] == 0 {
                    let ty_a: i64 = g_n_i0[st]
                    if (ty_a < 0 || g_n_kind[ty_a] != NK_TY_REF) && ml_nll_expr_may_drop(mut ml, g_n_i1[st]) {
                        has_droppable = 1
                    }
                }
            }
        }
        i += 1
    }
    let tail = g_n_i0[blk]
    var tail_json_owned = false
    var nll_end = ml.nll_sym.len()
    if has_droppable != 0 {
        i = 0
        while i < n {
            let st = ast_child(blk, i)
            let sk: i64 = g_n_kind[st]
            if sk == NK_STMT_LET || sk == NK_STMT_VAR {
                let by_ref = g_n_i2[st] != 0 || (g_n_i0[st] >= 0 && g_n_kind[g_n_i0[st]] == NK_TY_REF)
                if by_ref { ml_nll_scan_node(mut ml, g_n_i1[st], -1) }
                else { ml_nll_pin_returned_paths(mut ml, g_n_i1[st]) }
            }
            ml_nll_scan_node(mut ml, st, i)
            i += 1
        }
        if tail >= 0 {
            tail_json_owned = !want_ref && ml_is_json_parse_call(mut ml, tail)
            if tail_json_owned {
                let jarg = g_n_i0[ast_child(tail, 0)]
                if jarg >= 0 && g_n_kind[jarg] == NK_PATH {
                    ml_nll_mark(mut ml, g_n_sym0[jarg], n)
                } else {
                    ml_nll_scan_node(mut ml, tail, -1)
                }
            } else {
                ml_nll_scan_node(mut ml, tail, -1)
            }
        }
        // Clear ml.nll_slot before lowering statements so nested blocks reuse it!
        var si = nll_base
        while si < nll_end {
            ml.nll_slot[ml.nll_sym[si]] = 0
            si += 1
        }
    } else if nll_end > nll_base {
        var si = nll_base
        while si < nll_end {
            ml.nll_slot[ml.nll_sym[si]] = 0
            si += 1
        }
        ml.nll_sym.set_len(nll_base)
        ml.nll_lu.set_len(nll_base)
        ml.nll_pin.set_len(nll_base)
        nll_end = nll_base
    }

    i = 0
    while i < n && ml.terminated == 0 {
        ml_emit_stmt_nll(mut ml, mut m, ast_child(blk, i), dm, i, nll_base, nll_end)
        if ml.terminated == 0 && ml.drop_kind.len() > dm {
            // Early non-lexical drop of any pure container owned by this block whose last use was `i`!
            var di: i64 = ml.drop_kind.len() - 1
            while di >= dm {
                let dk: i64 = ml.drop_kind[di]
                if dk != 0 && ml.drop_pin[di] == 0 && ml.drop_lu[di] == i && ml_nll_can_early_drop(dk) {
                    ml_emit_drop_one_sym(mut ml, mut m, dk, ml.drop_slot[di], ml.drop_sfn[di])
                    ml.drop_kind[di] = 0
                }
                di -= 1
            }
        }
        i += 1
    }
    var v = -1
    if ml.terminated == 0 {
        if want_ref && tail >= 0 {
            v = ml_emit_ref_expr(mut ml, mut m, tail)
        } else {
            if tail_json_owned {
                v = ml_try_emit_json_parse_owned(mut ml, mut m, tail, dm, n, true)
            }
            if v < 0 && ml.terminated == 0 {
                v = ml_emit_expr(mut ml, mut m, tail)
            }
        }
    }
    if ml.terminated == 0 && tail >= 0 {
        ml.last_block_node = blk
        ml.last_block_ftag = ml_infer_expr_ftag(mut ml, tail)
    }
    if ml.terminated == 0 {
        let skip = if tail >= 0 && g_n_kind[tail] == NK_PATH { g_n_sym0[tail] } else { 0 }
        ml_zero_escaped_field(mut ml, mut m, tail, dm)
        ml_emit_defers_from(mut ml, mut m, df, false)
        ml_emit_drops_from_sym(mut ml, mut m, dm, skip)
    }
    if nll_end > nll_base {
        ml.nll_sym.set_len(nll_base)
        ml.nll_lu.set_len(nll_base)
        ml.nll_pin.set_len(nll_base)
    }
    ml_loc_truncate(mut ml, lm)
    ml_drop_truncate(mut ml, dm)
    ml_defer_truncate(mut ml, df)
    ml.overflow_mode = saved_ovf
    v
}

fn ml_nll_lookup_slot(mut ml: MlCtx, sym: i64, nll_base: i64, nll_end: i64) -> i64 {
    var i: i64 = nll_base
    while i < nll_end {
        if ml.nll_sym[i] == sym { return i }
        i += 1
    }
    -1
}

fn ml_infer_vec_velem_from_pushes(mut ml: MlCtx, node: i64, var_sym: i64) -> i64 {
    if node < 0 || var_sym <= 0 { return 0 }
    let k: i64 = g_n_kind[node]
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[node]
        if g_n_sym0[node] == SYM_PUSH && ast_clen(node) == 1 && r >= 0 && g_n_kind[r] == NK_PATH && g_n_sym0[r] == var_sym {
            let arg = g_n_i0[ast_child(node, 0)]
            if ml_infer_expr_kind(mut ml, arg) == LK_FLOAT { return FT_F64 }
            return 0
        }
        var ci: i64 = 0
        while ci < ast_clen(node) {
            let v = ml_infer_vec_velem_from_pushes(mut ml, g_n_i0[ast_child(node, ci)], var_sym)
            if v != 0 { return v }
            ci += 1
        }
        return ml_infer_vec_velem_from_pushes(mut ml, r, var_sym)
    }
    if k == NK_BLOCK {
        var ci: i64 = 0
        while ci < ast_clen(node) {
            let v = ml_infer_vec_velem_from_pushes(mut ml, ast_child(node, ci), var_sym)
            if v != 0 { return v }
            ci += 1
        }
        return ml_infer_vec_velem_from_pushes(mut ml, g_n_i0[node], var_sym)
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_TRY || k == NK_COMPTIME || k == NK_LOOP {
        return ml_infer_vec_velem_from_pushes(mut ml, g_n_i0[node], var_sym)
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        return ml_infer_vec_velem_from_pushes(mut ml, g_n_i1[node], var_sym)
    }
    if k == NK_WHILE || k == NK_FOR {
        let v0 = ml_infer_vec_velem_from_pushes(mut ml, g_n_i0[node], var_sym)
        if v0 != 0 { return v0 }
        return ml_infer_vec_velem_from_pushes(mut ml, g_n_i1[node], var_sym)
    }
    if k == NK_IF {
        let v0 = ml_infer_vec_velem_from_pushes(mut ml, g_n_i0[node], var_sym)
        if v0 != 0 { return v0 }
        let v1 = ml_infer_vec_velem_from_pushes(mut ml, g_n_i1[node], var_sym)
        if v1 != 0 { return v1 }
        return ml_infer_vec_velem_from_pushes(mut ml, g_n_i2[node], var_sym)
    }
    if k == NK_MATCH {
        var ci: i64 = 0
        while ci < ast_clen(node) {
            let arm = ast_child(node, ci)
            let v = ml_infer_vec_velem_from_pushes(mut ml, g_n_i2[arm], var_sym)
            if v != 0 { return v }
            ci += 1
        }
    }
    0
}

fn ml_emit_stmt_nll(mut ml: MlCtx, mut m: MirMod, s: i64, dm: i64, stmt_idx: i64, nll_base: i64, nll_end: i64) {
    if s < 0 || ml.terminated != 0 { return }
    let k = g_n_kind[s]
    let a = g_n_i0[s]
    let b = g_n_i1[s]
    if k == NK_STMT_EXPR { let _ = ml_emit_expr(mut ml, mut m, a); return }
    if k == NK_STMT_DEFER { ml_defer_push(mut ml, a, b & 1); return }
    if k == NK_STMT_CHECK || k == NK_STMT_ASSERT {
        let cond = ml_emit_expr(mut ml, mut m, a)
        if ml.terminated != 0 { return }
        let ok = mir_add_bb(mut m, ml.fid)
        let fail = mir_add_bb(mut m, ml.fid)
        ml_emit_br(mut ml, mut m, cond, ok, fail)
        ml_switch_bb(mut ml, fail)
        if k == NK_STMT_CHECK {
            let _ = ml_emit_expr(mut ml, mut m, b)
            ml_emit_jmp(mut ml, mut m, ok)
        } else {
            let msg = if b >= 0 && g_n_kind[b] == NK_LIT_STR { ast_str0(b) } else {
                str.concat("assertion failed at ", ast_format_loc_ro(g_n_start[s]))
            }
            ml_emit_trap(mut ml, mut m, "assertion_failed", msg)
        }
        ml_switch_bb(mut ml, ok)
        return
    }
    if k != NK_STMT_VAR && k != NK_STMT_LET { let _ = ml_error(mut ml, mut m, s, "unknown statement"); return }
    let nsym: i64 = g_n_sym0[s]
    let pat = g_n_i3[s]
    // `let pat = expr else { ... }` irrefutable early-exit binding
    if k == NK_STMT_LET && ast_clen(s) > 0 {
        let else_blk = ast_child(s, 0)
        let slk = ml_infer_expr_kind(mut ml, b)
        let scr_owned = ml.infer_owned
        let stk = ml_infer_expr_tkinds(mut ml, b)
        let sst = ml_infer_expr_type_tag(mut ml, b)
        let sve = ml_infer_expr_velem(mut ml, b)
        let scr_en = if sst < 0 { 0 - sst } else { 0 }
        let scr_edrop = if scr_en > 0 { ml_enum_drop_sym_id(scr_en) } else { 0 }
        let owned_enum = scr_owned != 0 && scr_edrop > 0
        var scr_movable = owned_enum
        if !scr_movable && scr_edrop > 0 && b >= 0 && g_n_kind[b] == NK_PATH {
            let ssym = g_n_sym0[b]
            var di: i64 = ml.drop_kind.len() - 1
            while di >= ml.drop_base {
                if ml.drop_sym[di] == ssym && ml.drop_kind[di] == LK_ENUM_DROP {
                    scr_movable = true
                    break
                }
                di -= 1
            }
        }
        let sv = ml_emit_expr(mut ml, mut m, b)
        if ml.terminated != 0 { return }
        var scr_tmp_slot: i64 = -1
        if owned_enum {
            scr_tmp_slot = ml_value_slot(mut ml, mut m, MT_I64, 0)
            ml_store_slot(mut ml, mut m, scr_tmp_slot, MT_I64, 0, ml_ensure_ty(mut ml, mut m, sv, MT_I64))
        }
        let ok_bb = mir_add_bb(mut m, ml.fid)
        let else_bb = mir_add_bb(mut m, ml.fid)
        let bmark = ml.loc_kind.len()
        ml_pat_test_ex(mut ml, mut m, pat, sv, slk, stk, sst, sve, ok_bb, else_bb, bmark)
        let bound_end = ml.loc_kind.len()
        // Lower diverging `else` block without the pattern bindings in scope
        ml_switch_bb(mut ml, else_bb)
        if owned_enum && scr_tmp_slot >= 0 {
            ml_emit_drop_one_sym(mut ml, mut m, LK_ENUM_DROP, scr_tmp_slot, scr_edrop)
        }
        let _ = ml_emit_expr(mut ml, mut m, else_blk)
        if ml.terminated == 0 {
            ml_emit_trap(mut ml, mut m, "unreachable", "let-else block fell through")
        }
        // Resume in `ok_bb` with all pattern bindings live in enclosing block
        ml_switch_bb(mut ml, ok_bb)
        if scr_movable && pat >= 0 && g_n_kind[pat] == NK_PAT_VARIANT && ast_clen(pat) > 0 {
            let vsym: i64 = g_n_sym0[pat]
            let en_sym = if g_ml_var_tag.contains(ml_pack2(scr_en, vsym)) { scr_en } else { ml_resolve_variant_en_sym(mut ml, vsym, g_n_sym1[pat]) }
            if en_sym > 0 {
                let niche = g_ml_enum_niche.get_or(en_sym, 0)
                let off = if niche == 2 { -1 } else if niche == 1 { 0 } else { 8 }
                var pi: i64 = 0
                let pn = ast_clen(pat)
                while pi < pn {
                    let psub = ast_child(pat, pi)
                    if g_n_kind[psub] == NK_PAT_IDENT {
                        let bsym_p = g_n_sym0[psub]
                        let bli = if bsym_p > 0 && bsym_p != SYM_UNDERSCORE { ml_loc_find_sym(mut ml, bsym_p) } else { -1 }
                        if bli >= bmark && bli < bound_end {
                            let blk = ml.loc_kind[bli]
                            let bst = ml.loc_stype[bli]
                            let b_sdrop = if bst > 0 { ml_struct_drop_sym_id(mut ml, bst) } else { 0 }
                            let b_edrop = if bst < 0 { ml_enum_drop_sym_id(0 - bst) } else { 0 }
                            let b_bdrop = if b_sdrop == 0 && b_edrop == 0 && blk != LK_OWNED_STR { ml_drop_sym_id(blk) } else { 0 }
                            if b_sdrop > 0 || b_edrop > 0 || b_bdrop > 0 {
                                if off < 0 {
                                    if scr_tmp_slot >= 0 {
                                        ml_store_slot(mut ml, mut m, scr_tmp_slot, MT_I64, 0, ml_const_i64(mut ml, mut m, 0))
                                    } else if b >= 0 && g_n_kind[b] == NK_PATH {
                                        ml_null_local_drop_slot(mut ml, mut m, g_n_sym0[b])
                                    }
                                } else {
                                    ml_emit_field_store(mut ml, mut m, sv, off + pi * 8, FT_I64, ml_const_i64(mut ml, mut m, 0))
                                }
                                if !ml_ret_var_has(mut ml, bsym_p) {
                                    if b_sdrop > 0 {
                                        ml_drop_push_ex(mut ml, bsym_p, LK_STRUCT_DROP, ml.loc_slot[bli], b_sdrop, -1, 1)
                                    } else if b_edrop > 0 {
                                        ml_drop_push_ex(mut ml, bsym_p, LK_ENUM_DROP, ml.loc_slot[bli], b_edrop, -1, 1)
                                    } else {
                                        ml_drop_push_ex(mut ml, bsym_p, blk, ml.loc_slot[bli], 0, -1, 1)
                                    }
                                }
                            }
                        }
                    }
                    pi += 1
                }
            }
            if owned_enum && scr_tmp_slot >= 0 {
                ml_emit_drop_one_sym(mut ml, mut m, LK_ENUM_DROP, scr_tmp_slot, scr_edrop)
            }
        }
        return
    }
    var tk = ml_encode_tuple_type_kinds(mut ml, a)
    if pat >= 0 && g_n_kind[pat] == NK_PAT_TUPLE {
        if tk == 0 { tk = ml_infer_expr_tkinds(mut ml, b) }
        let v = ml_emit_expr(mut ml, mut m, b)
        if ml.terminated == 0 { ml_bind_pat(mut ml, mut m, pat, v, tk) }
        return
    }
    if nsym <= 0 || nsym == SYM_UNDERSCORE { let _ = ml_emit_expr(mut ml, mut m, b); return }
    let by_ref = g_n_i2[s] != 0 || (a >= 0 && g_n_kind[a] == NK_TY_REF)
    var ve = ml_velem_from_type_in(mut ml, a, ml.cur_mod)
    if ve == 0 && a < 0 {
        if g_chk_ran != 0 {
            if g_chk_f64_vecs.len() > 0 && g_chk_f64_vecs.contains(s) { ve = FT_F64 }
        } else if b >= 0 && g_n_kind[b] == NK_METHOD_CALL {
            let br: i64 = g_n_i0[b]
            let bm: i64 = g_n_sym0[b]
            if (bm == SYM_NEW || bm == SYM_WITH_CAPACITY) && br >= 0 && g_n_kind[br] == NK_PATH && g_n_sym0[br] == SYM_VEC {
                ve = ml_infer_vec_velem_from_pushes(mut ml, ml.cur_fn_body, nsym)
            }
        }
    }
    if !by_ref && (a < 0 || g_n_kind[a] != NK_TY_REFINED) {
        let su = ml_try_stack_unbox(mut ml, mut m, nsym, b, ve)
        if su >= 0 {
            if ml.su_velem >= FT_U8 && ml.su_velem <= FT_U64 { ml.any_int_flat_vec = 1 }
            ml_loc_push_all_sym(mut ml, nsym, su, ml.su_kind, MT_PTR, 0, 0, 0, ml.su_velem, 0)
            let ns = ml_nll_lookup_slot(mut ml, nsym, nll_base, nll_end)
            let lu = if ns >= 0 { ml.nll_lu[ns] } else { -1 }
            let pin = if ns >= 0 { ml.nll_pin[ns] } else { 1 }
            ml_drop_push_ex(mut ml, nsym, ml.su_kind, su, 0, lu, pin)
            return
        }
    }
    var kind = ml_infer_expr_kind(mut ml, b)
    var owned = ml.infer_owned
    let is_take_init = b >= 0 && g_n_kind[b] == NK_UNARY && g_n_i0[b] == UOP_TAKE
    let declared = ml_infer_type_node_kind(mut ml, a)
    if declared != LK_SCALAR { kind = declared }
    if ve == 0 && (kind == LK_FLAT_VEC || kind == LK_VEC) { ve = ml_infer_expr_velem(mut ml, b) }
    if tk == 0 && (kind == LK_TUPLE || kind == LK_FN || kind == LK_CFN) { tk = ml_infer_expr_tkinds(mut ml, b) }
    var st = ml_resolve_type_struct_in(mut ml, a, ml.cur_mod)
    if st == 0 && (kind == LK_SCALAR || (b >= 0 && g_n_kind[b] == NK_STRUCT_LIT)) {
        st = ml_infer_expr_stype(mut ml, b)
    }
    var en = if st == 0 { ml_resolve_type_enum_in(mut ml, a, ml.cur_mod) } else { 0 }
    if st == 0 && en == 0 {
        en = ml_infer_expr_enum(mut ml, b)
    }
    let loc_tag = if st > 0 { st } else { 0 - en }
    if ve != 0 && lk_is_vec(kind) { kind = LK_FLAT_VEC }
    if (k == NK_STMT_VAR || by_ref) && kind == LK_OWNED_STR { kind = LK_STR }
    let is_handle_ref = by_ref && (
        st > 0 || (a >= 0 && ml_ty_is_handle_ptr(mut ml, a, ml.cur_mod)) ||
        (kind != LK_SCALAR && kind != LK_BOOL && kind != LK_FLOAT && !lk_is_simd(kind) &&
            !(k == NK_STMT_VAR && lk_is_str(kind)))
    )
    let use_ref_slot = by_ref && !is_handle_ref
    let stack_plain_struct = !by_ref && !ml_ret_var_has(mut ml, nsym) && !ml_no_unbox_has(mut ml, nsym) &&
        g_mod_is_rt[ml.cur_mod] == 0 && b >= 0 && g_n_kind[b] == NK_STRUCT_LIT &&
        st > 0 && ml_struct_drop_sym_id(mut ml, st) == 0 && g_ml_struct_size.get_or(st, 0) > 0 &&
        g_ml_struct_size.get_or(st, 0) <= 256
    var v = -1
    if use_ref_slot {
        v = ml_emit_ref_expr(mut ml, mut m, b)
    } else if stack_plain_struct {
        v = ml_aggregate_into(mut ml, mut m, b, st, true)
    } else {
        if stmt_idx >= 0 && nll_end > nll_base {
            v = ml_try_emit_json_parse_owned(mut ml, mut m, b, dm, stmt_idx, false)
        }
        if v < 0 && ml.terminated == 0 {
            let saved_rf = ml.want_raw_fn
            if kind == LK_CFN { ml.want_raw_fn = 1 }
            v = ml_emit_expr(mut ml, mut m, b)
            ml.want_raw_fn = saved_rf
        }
        if is_take_init && ml.terminated == 0 {
            let t_inn: i64 = g_n_i1[b]
            if t_inn >= 0 && g_n_kind[t_inn] == NK_PATH {
                owned = 1
            } else if t_inn >= 0 && g_n_kind[t_inn] == NK_FIELD_ACCESS {
                let bst = ml_infer_expr_stype(mut ml, g_n_i0[t_inn])
                if bst > 0 {
                    let fkey = ml_pack2(bst, g_n_sym0[t_inn])
                    if !g_ml_struct_fref.contains(fkey) && !g_ml_struct_f_inline_st.contains(fkey) && !g_ml_struct_f_arr_len.contains(fkey) {
                        let fk = g_ml_struct_fkind.get_or(fkey, LK_SCALAR)
                        let fst = g_ml_struct_fstype.get_or(fkey, 0)
                        if ml_drop_sym_id(fk) > 0 || ml_struct_drop_sym_id(mut ml, fst) > 0 || (fst < 0 && ml_enum_drop_sym_id(0 - fst) > 0) {
                            owned = 1
                        }
                    }
                }
            }
        } else if !by_ref && st > 0 && g_ml_struct_is_copy.contains(st) && ml.terminated == 0 && b >= 0 {
            let bk: i64 = g_n_kind[b]
            if bk == NK_PATH || bk == NK_FIELD_ACCESS {
                let stk = !ml_ret_var_has(mut ml, nsym) && !ml_no_unbox_has(mut ml, nsym) && g_mod_is_rt[ml.cur_mod] == 0
                v = ml_emit_copy_struct_clone(mut ml, mut m, v, st, stk)
            }
        }
    }
    if ml.terminated != 0 { return }
    var mt = ml_lk_to_mty(kind)
    if by_ref || st > 0 { mt = MT_PTR }
    else if kind == LK_FLOAT {
        if a >= 0 && ml_ftag_from_type_node(mut ml, a) == FT_F32 { mt = MT_F32 }
        else if a < 0 && v >= 0 && m.vreg_ty[v] == MT_F32 { mt = MT_F32 }
    }
    let sub = ml_lk_to_vsub(kind)
    if ve >= FT_U8 && ve <= FT_U64 { ml.any_int_flat_vec = 1 }
    var loc_ft: i64 = FT_I64
    if a >= 0 {
        let dft = ml_ftag_from_type_node(mut ml, a)
        if ml_ftag_is_int(dft) { loc_ft = dft }
        else if dft == FT_F32 { loc_ft = FT_F32 }
        if !by_ref && kind == LK_SCALAR && ml_ftag_is_narrow(loc_ft) && ml_infer_expr_ftag(mut ml, b) != loc_ft {
            v = ml_narrow_int_checked(mut ml, mut m, v, loc_ft)
        }
    } else if !by_ref && kind == LK_SCALAR {
        loc_ft = ml_infer_expr_ftag(mut ml, b)
        if !ml_ftag_is_int(loc_ft) { loc_ft = FT_I64 }
    } else if mt == MT_F32 {
        loc_ft = FT_F32
    }
    let a_u = ml_unwrap_type_alias(mut ml, a)
    if a_u >= 0 && g_n_kind[a_u] == NK_TY_REFINED && ml.terminated == 0 {
        let cv = ml_ensure_ty(mut ml, mut m, v, mt)
        ml_emit_refined_check(mut ml, mut m, a_u, cv, kind, mt, sub, st, tk, ve, loc_ft, if use_ref_slot { 1 } else { 0 })
        if ml.terminated != 0 { return }
    }
    let need_drop = !by_ref && owned != 0 && !ml_ret_var_has(mut ml, nsym)
    let drop_fn = if need_drop { ml_struct_drop_sym_id(mut ml, st) } else { 0 }
    let edrop_fn = if need_drop && drop_fn == 0 { ml_enum_drop_sym_id(en) } else { 0 }
    let drop_builtin = if need_drop && drop_fn == 0 && edrop_fn == 0 { ml_drop_sym_id(kind) } else { 0 }
    let will_drop = drop_fn > 0 || edrop_fn > 0 || drop_builtin > 0
    if k == NK_STMT_LET && !by_ref && sub != ML_PAIR && !will_drop {
        let ssa_v = ml_ensure_ty(mut ml, mut m, v, mt)
        ml_loc_push_all_sym(mut ml, nsym, ssa_v, kind, mt, sub, loc_tag, tk, ve, 2)
        if loc_ft != FT_I64 {
            ml.loc_ftag[ml.loc_ftag.len() - 1] = loc_ft
            if ml_ftag_is_int(loc_ft) { ml.fn_has_non_i64_loc = 1 }
        }
        if a_u >= 0 && g_n_kind[a_u] == NK_TY_REFINED {
            ml.loc_ref_ty[ml.loc_ref_ty.len() - 1] = a_u
        }
        return
    }
    let slot = ml_value_slot(mut ml, mut m, mt, sub)
    ml_store_slot(mut ml, mut m, slot, mt, sub, v)
    ml_loc_push_all_sym(mut ml, nsym, slot, kind, mt, sub, loc_tag, tk, ve, if use_ref_slot { 1 } else { 0 })
    if loc_ft != FT_I64 {
        ml.loc_ftag[ml.loc_ftag.len() - 1] = loc_ft
        if ml_ftag_is_int(loc_ft) { ml.fn_has_non_i64_loc = 1 }
    }
    if a_u >= 0 && g_n_kind[a_u] == NK_TY_REFINED {
        ml.loc_ref_ty[ml.loc_ref_ty.len() - 1] = a_u
    }
    if will_drop {
        let pin_take: i64 = if ml_no_unbox_has(mut ml, nsym) { 1 } else { 0 }
        let ns = ml_nll_lookup_slot(mut ml, nsym, nll_base, nll_end)
        let lu = if ns >= 0 { ml.nll_lu[ns] } else { -1 }
        let pin = if pin_take != 0 { 1 } else if ns >= 0 { ml.nll_pin[ns] } else { 1 }
        if drop_fn > 0 {
            ml_drop_push_ex(mut ml, nsym, LK_STRUCT_DROP, slot, drop_fn, lu, pin)
        } else if edrop_fn > 0 {
            ml_drop_push_ex(mut ml, nsym, LK_ENUM_DROP, slot, edrop_fn, lu, pin)
        } else {
            ml_drop_push_ex(mut ml, nsym, kind, slot, 0, lu, pin)
        }
    }
}

fn ml_emit_stmt(mut ml: MlCtx, mut m: MirMod, s: i64) {
    ml_emit_stmt_nll(mut ml, mut m, s, 0, -1, 0, 0)
}

fn ml_emit_if(mut ml: MlCtx, mut m: MirMod, e: i64, want_ref: bool) -> i64 {
    let lm = ml.loc_kind.len()
    let yes = mir_add_bb(mut m, ml.fid)
    let no = mir_add_bb(mut m, ml.fid)
    let join_bb = mir_add_bb(mut m, ml.fid)
    let kind = ml_infer_expr_kind(mut ml, e)
    let if_owned = !want_ref && ml.infer_owned != 0
    let ty = if want_ref { MT_PTR } else { ml_lk_to_mty(kind) }
    let sub = if want_ref { 0 } else { ml_lk_to_vsub(kind) }
    let slot = ml_value_slot(mut ml, mut m, ty, sub)
    ml_emit_condition(mut ml, mut m, g_n_i0[e], yes, no)
    ml_switch_bb(mut ml, yes)
    let y = if want_ref { ml_emit_ref_expr(mut ml, mut m, g_n_i1[e]) } else { ml_emit_expr(mut ml, mut m, g_n_i1[e]) }
    let yes_live = ml.terminated == 0
    if yes_live && if_owned {
        let ys = ml_tail_path_sym(g_n_i1[e])
        if ys > 0 { ml_null_local_drop_slot(mut ml, mut m, ys) }
    }
    ml_store_slot(mut ml, mut m, slot, ty, sub, y)
    ml_emit_jmp(mut ml, mut m, join_bb)
    ml_loc_truncate(mut ml, lm)
    ml_switch_bb(mut ml, no)
    let n = if want_ref { ml_emit_ref_expr(mut ml, mut m, g_n_i2[e]) } else { ml_emit_expr(mut ml, mut m, g_n_i2[e]) }
    let no_live = ml.terminated == 0
    if no_live && if_owned {
        let ns = ml_tail_path_sym(g_n_i2[e])
        if ns > 0 { ml_null_local_drop_slot(mut ml, mut m, ns) }
    }
    ml_store_slot(mut ml, mut m, slot, ty, sub, n)
    ml_emit_jmp(mut ml, mut m, join_bb)
    if !yes_live && !no_live { return -1 }
    ml_switch_bb(mut ml, join_bb)
    ml_load_slot(mut ml, mut m, slot, ty, sub)
}

fn ml_collection_len(mut ml: MlCtx, mut m: MirMod, collection: i64, ck: i64) -> i64 {
    if lk_is_str(ck) {
        return ml_emit_rt_call1(mut ml, mut m, ML_RT_STR_LEN, MT_I64, collection)
    }
    ml_emit_field_load(mut ml, mut m, collection, 8, FT_I64, LK_SCALAR)
}

fn ml_bind_element(mut ml: MlCtx, mut m: MirMod, it: i64, collection: i64, ck: i64, v: i64, name_sym: i64) {
    let ve = ml_infer_expr_velem(mut ml, it)
    var tag = FT_I64
    var kind = LK_SCALAR
    var st: i64 = 0
    var size = 8
    if lk_is_bytes(ck) || lk_is_str(ck) { tag = FT_U8; size = 1 }
    if ck == LK_STRVEC { kind = LK_STR }
    if lk_is_flat_vec(ck) {
        tag = ml_velem_ftag(ve)
        size = ml_velem_size(ve)
        kind = ml_velem_elem_lk(ve)
        if ml_velem_is_struct(ve) { st = ml_velem_struct_sym(ve) }
    }
    let dp = if lk_is_str(ck) { collection } else { ml_load_slot(mut ml, mut m, collection, MT_PTR, 0) }
    let off = ml_emit_arith_op(mut ml, mut m, BOP_MUL, v, ml_const_i64(mut ml, mut m, size))
    let ptr = ml_emit_arith_op(mut ml, mut m, BOP_ADD, dp, off)
    let val = if st > 0 { ptr } else { ml_emit_field_load(mut ml, mut m, ptr, 0, tag, kind) }
    let elem = ml_alloc_slot(mut ml, mut m, 8, 8)
    ml_store_slot(mut ml, mut m, elem, ml_lk_to_mty(kind), 0, val)
    ml_loc_push_sym(mut ml, name_sym, elem, kind, st)
}

fn ml_emit_loop(mut ml: MlCtx, mut m: MirMod, e: i64) -> i64 {
    let k = g_n_kind[e]
    let lm = ml.loc_kind.len()
    let it = g_n_i0[e]
    let head = mir_add_bb(mut m, ml.fid)
    let body = mir_add_bb(mut m, ml.fid)
    let exit = mir_add_bb(mut m, ml.fid)
    let step = if k == NK_FOR { mir_add_bb(mut m, ml.fid) } else { head }
    let res = ml_alloc_slot(mut ml, mut m, 8, 8)
    ml_store_slot(mut ml, mut m, res, MT_I64, 0, ml_const_i64(mut ml, mut m, 0))
    var ctr = -1
    var limit = -1
    var incl = false
    var collection = -1
    var ck = LK_SCALAR
    if k == NK_FOR {
        if g_n_kind[it] != NK_RANGE {
            let it_st = ml_infer_expr_stype(mut ml, it)
            if it_st > 0 {
                let next_fn = g_ml_impl_mth.get_or(ml_pack2(it_st, SYM_NEXT), 0)
                if next_fn > 0 && g_ml_defined_fns.contains(next_fn) {
                    let rtag = g_ml_fn_ret_stype.get_or(next_fn, 0)
                    if rtag < 0 {
                        let en_sym = 0 - rtag
                        let niche = g_ml_enum_niche.get_or(en_sym, 0)
                        let it_val = ml_emit_expr(mut ml, mut m, it)
                        if ml.terminated != 0 { return -1 }
                        let it_slot = ml_alloc_slot(mut ml, mut m, 8, 8)
                        ml_store_slot(mut ml, mut m, it_slot, MT_PTR, 0, ml_ensure_ty(mut ml, mut m, it_val, MT_PTR))
                        // Determine payload type of the 1-arity variant (`Some(T)`)
                        var p_lk = LK_SCALAR
                        var p_st: i64 = 0
                        var p_ft = FT_I64
                        let en_decl = g_ml_enum_decl.get_or(en_sym, -1)
                        if en_decl >= 0 {
                            var vi: i64 = 0
                            while vi < ast_clen(en_decl) {
                                let vnode = ast_child(en_decl, vi)
                                if g_n_kind[vnode] == NK_VARIANT && g_n_i0[vnode] == 1 && ast_clen(vnode) >= 1 {
                                    let fty: i64 = g_n_i0[ast_child(vnode, 0)]
                                    p_lk = ml_infer_type_node_kind(mut ml, fty)
                                    p_st = ml_resolve_type_tag_in(mut ml, fty, g_n_mod[en_decl])
                                    p_ft = ml_ftag_from_type_node(mut ml, fty)
                                    break
                                }
                                vi += 1
                            }
                        }
                        let p_mty = if p_st > 0 { MT_PTR } else { ml_lk_to_mty(p_lk) }
                        ml_emit_jmp(mut ml, mut m, head)
                        ml_switch_bb(mut ml, head)
                        let it_cur = ml_load_slot(mut ml, mut m, it_slot, MT_PTR, 0)
                        ml.call_args.clear()
                        ml.call_args.push(it_cur)
                        let opt = ml_emit_direct_fn_call_sym(mut ml, mut m, next_fn, ml.call_args)
                        let zero = ml_const_i64(mut ml, mut m, 0)
                        let opt_i = ml_ensure_ty(mut ml, mut m, opt, MT_I64)
                        if niche == 2 || niche == 1 {
                            ml_emit_br_icmp(mut ml, mut m, CC_NE, opt_i, zero, body, exit)
                        } else {
                            let tag_v = ml_emit_field_load(mut ml, mut m, opt, 0, FT_I64, LK_SCALAR)
                            ml_emit_br_icmp(mut ml, mut m, CC_NE, tag_v, zero, body, exit)
                        }
                        ml_switch_bb(mut ml, body)
                        var elem_v = -1
                        if niche == 2 {
                            elem_v = ml_ensure_ty(mut ml, mut m, opt, p_mty)
                        } else if niche == 1 {
                            elem_v = ml_emit_field_load(mut ml, mut m, opt, 0, p_ft, p_lk)
                            let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_FREE, MT_VOID, ml_ensure_ty(mut ml, mut m, opt, MT_PTR))
                        } else {
                            elem_v = ml_emit_field_load(mut ml, mut m, opt, 8, p_ft, p_lk)
                            let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_FREE, MT_VOID, ml_ensure_ty(mut ml, mut m, opt, MT_PTR))
                        }
                        let elem_slot = ml_alloc_slot(mut ml, mut m, 8, 8)
                        ml_store_slot(mut ml, mut m, elem_slot, p_mty, 0, ml_ensure_ty(mut ml, mut m, elem_v, p_mty))
                        ml_loc_push_sym(mut ml, g_n_sym0[e], elem_slot, p_lk, p_st)
                        ml.loop_cont.push(step)
                        ml.loop_exit.push(exit)
                        ml.loop_rslot.push(res)
                        ml.loop_rmty.push(MT_I64)
                        ml.loop_broke.push(0)
                        ml.loop_cont_hit.push(0)
                        ml.loop_dmark.push(ml.drop_kind.len())
                        ml.loop_defmark.push(ml.defer_expr.len())
                        let _ = ml_emit_expr(mut ml, mut m, g_n_i1[e])
                        let _ = ml.loop_cont.pop()
                        let _ = ml.loop_exit.pop()
                        let _ = ml.loop_rslot.pop()
                        let _ = ml.loop_rmty.pop()
                        let _ = ml.loop_broke.pop()
                        let continued_it = ml.loop_cont_hit.pop()
                        let _ = ml.loop_dmark.pop()
                        let _ = ml.loop_defmark.pop()
                        ml_loc_truncate(mut ml, lm)
                        let falls_it = ml.terminated == 0
                        ml_emit_jmp(mut ml, mut m, step)
                        if falls_it || continued_it != 0 {
                            ml_switch_bb(mut ml, step)
                            ml_emit_jmp(mut ml, mut m, head)
                        }
                        ml_switch_bb(mut ml, exit)
                        return ml_load_slot(mut ml, mut m, res, MT_I64, 0)
                    }
                }
            }
        }
        ctr = ml_alloc_slot(mut ml, mut m, 8, 8)
        if g_n_kind[it] == NK_RANGE {
            let start = ml_emit_expr(mut ml, mut m, g_n_i0[it])
            limit = ml_emit_expr(mut ml, mut m, g_n_i1[it])
            incl = g_n_i2[it] != 0
            ml_store_slot(mut ml, mut m, ctr, MT_I64, 0, start)
        } else {
            ck = ml_infer_expr_kind(mut ml, it)
            collection = ml_emit_expr(mut ml, mut m, it)
            ml_store_slot(mut ml, mut m, ctr, MT_I64, 0, ml_const_i64(mut ml, mut m, 0))
            limit = ml_collection_len(mut ml, mut m, collection, ck)
        }
    }
    ml_emit_jmp(mut ml, mut m, head)
    ml_switch_bb(mut ml, head)
    if ml.budget_steps_limit > 0 && ml.budget_steps_slot >= 0 {
        let cur_st = ml_load_slot(mut ml, mut m, ml.budget_steps_slot, MT_I64, 0)
        let nxt_st = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_ADD, MT_I64, 0, nxt_st, cur_st, ml_const_i64(mut ml, mut m, 1), -1, 0)
        ml_store_slot(mut ml, mut m, ml.budget_steps_slot, MT_I64, 0, nxt_st)
        let ok_b = mir_add_bb(mut m, ml.fid)
        let tr_b = mir_add_bb(mut m, ml.fid)
        ml_emit_br_icmp(mut ml, mut m, CC_SLE, nxt_st, ml_const_i64(mut ml, mut m, ml.budget_steps_limit), ok_b, tr_b)
        ml_switch_bb(mut ml, tr_b)
        ml_emit_trap(mut ml, mut m, "budget_exceeded", "loop exceeded @budget(max_steps) limit")
        ml_switch_bb(mut ml, ok_b)
    }
    if k == NK_FOR {
        let v = ml_load_slot(mut ml, mut m, ctr, MT_I64, 0)
        ml_emit_br_icmp(mut ml, mut m, if incl { CC_SLE } else { CC_SLT }, v, limit, body, exit)
        ml_switch_bb(mut ml, body)
        if collection < 0 { ml_loc_push_sym(mut ml, g_n_sym0[e], ctr, LK_SCALAR, 0) }
        else {
            ml_bind_element(mut ml, mut m, it, collection, ck, v, g_n_sym0[e])
        }
    } else {
        if k == NK_WHILE { ml_emit_condition(mut ml, mut m, it, body, exit) }
        else { ml_emit_jmp(mut ml, mut m, body) }
        ml_switch_bb(mut ml, body)
    }
    ml.loop_cont.push(step)
    ml.loop_exit.push(exit)
    ml.loop_rslot.push(res)
    ml.loop_rmty.push(MT_I64)
    ml.loop_broke.push(0)
    ml.loop_cont_hit.push(0)
    ml.loop_dmark.push(ml.drop_kind.len())
    ml.loop_defmark.push(ml.defer_expr.len())
    let _ = ml_emit_expr(mut ml, mut m, if k == NK_LOOP { it } else { g_n_i1[e] })
    let _ = ml.loop_cont.pop()
    let _ = ml.loop_exit.pop()
    let _ = ml.loop_rslot.pop()
    let _ = ml.loop_rmty.pop()
    let broke = ml.loop_broke.pop()
    let continued = ml.loop_cont_hit.pop()
    let _ = ml.loop_dmark.pop()
    let _ = ml.loop_defmark.pop()
    ml_loc_truncate(mut ml, lm)
    let falls = ml.terminated == 0
    ml_emit_jmp(mut ml, mut m, step)
    if k == NK_FOR && (falls || continued != 0) {
        ml_switch_bb(mut ml, step)
        let cur = ml_load_slot(mut ml, mut m, ctr, MT_I64, 0)
        if incl {
            let inc = mir_add_bb(mut m, ml.fid)
            ml_emit_br_icmp(mut ml, mut m, CC_EQ, cur, limit, exit, inc)
            ml_switch_bb(mut ml, inc)
        }
        let next = ml_emit_arith_op(mut ml, mut m, BOP_ADD, cur, ml_const_i64(mut ml, mut m, 1))
        ml_store_slot(mut ml, mut m, ctr, MT_I64, 0, next)
        ml_emit_jmp(mut ml, mut m, head)
    }
    if k == NK_LOOP && broke == 0 { return -1 }
    ml_switch_bb(mut ml, exit)
    if k == NK_FOR && g_ast_for_take.len() > 0 && g_ast_for_take.contains(e) && collection >= 0 && lk_is_any_vec(ck) {
        let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_VEC_CLEAR, MT_VOID, ml_ensure_ty(mut ml, mut m, collection, MT_PTR))
    }
    ml_load_slot(mut ml, mut m, res, MT_I64, 0)
}

fn ml_bool_str(mut ml: MlCtx, mut m: MirMod, v: i64) -> i64 {
    let dst = mir_new_vreg(mut m, MT_PTR)
    let a = ml_const_sym_str(mut ml, mut m, MS_TRUE_STR)
    let b = ml_const_sym_str(mut ml, mut m, MS_FALSE_STR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_SELECT, MT_PTR, 0, dst, ml_to_bool(mut ml, mut m, v), a, b, 0)
    dst
}

fn ml_print(mut ml: MlCtx, mut m: MirMod, e: i64, name: str) -> i64 {
    let arg = if ast_clen(e) > 0 { g_n_i0[ast_child(e, 0)] } else { -1 }
    let lk = if arg >= 0 { ml_infer_expr_kind(mut ml, arg) } else { LK_STR }
    let release = lk == LK_OWNED_STR && ml.infer_owned != 0
    var v = if arg >= 0 { ml_emit_expr(mut ml, mut m, arg) } else { ml_const_sym_str(mut ml, mut m, 0) }
    if ml.terminated != 0 { return -1 }
    var sym = str.concat("grace_", name)
    if lk_is_str(lk) || lk == LK_BOOL {
        if lk == LK_BOOL { v = ml_bool_str(mut ml, mut m, v) }
        if str.starts_with(name, "e") { sym = str.concat("grace_io_", name) }
        else { sym = str.concat(sym, "_str") }
    } else if lk == LK_FLOAT {
        v = ml_to_f64_numeric(mut ml, mut m, v, lk)
        sym = str.concat(sym, "_f64")
    } else if arg >= 0 && lk == LK_SCALAR && ml_infer_expr_ftag(mut ml, arg) == FT_U64 {
        sym = str.concat(sym, "_u64")
    }
    else { sym = str.concat(sym, "_i64") }
    let _ = ml_emit_rt_call1(mut ml, mut m, ml_intern_local(mut ml, sym), MT_VOID, v)
    if release { let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_STR_FREE, MT_VOID, v) }
    ml_const_i64(mut ml, mut m, 0)
}

fn ml_emit_take_field(mut ml: MlCtx, mut m: MirMod, fnode: i64) -> i64 {
    let base_e = g_n_i0[fnode]
    let fsym = g_n_sym0[fnode]
    let st = ml_infer_expr_stype(mut ml, base_e)
    if st > 0 {
        let key = ml_pack2(st, fsym)
        let off = g_ml_struct_foff.get_or(key, -1)
        if off >= 0 && !g_ml_struct_f_inline_st.contains(key) && !g_ml_struct_f_arr_len.contains(key) {
            let bp = ml_emit_expr(mut ml, mut m, base_e)
            if ml.terminated != 0 { return -1 }
            let ftag = g_ml_struct_ftag.get_or(key, FT_I64)
            let fk = g_ml_struct_fkind.get_or(key, LK_SCALAR)
            let v = ml_emit_field_load(mut ml, mut m, bp, off, ftag, fk)
            let fst = g_ml_struct_fstype.get_or(key, 0)
            if !g_ml_struct_fref.contains(key) && (ml_drop_sym_id(fk) > 0 || ml_struct_drop_sym_id(mut ml, fst) > 0 || (fst < 0 && ml_enum_drop_sym_id(0 - fst) > 0)) {
                ml_emit_field_store(mut ml, mut m, bp, off, ftag, ml_const_i64(mut ml, mut m, 0))
            }
            return v
        }
    }
    ml_emit_expr(mut ml, mut m, fnode)
}

fn ml_push_args_rmask(mut ml: MlCtx, mut m: MirMod, e: i64, sym: i64, recv: i64, extra_rmask: i64) -> i64 {
    let mark = ml.arg_stk.len()
    let cl = ast_clen(e)
    let rmask = (if sym > 0 { g_ml_fn_ref_mask.get_or(sym, 0) } else { 0 }) | extra_rmask
    let tmask = if sym > 0 { g_ml_fn_take_mask.get_or(sym, 0) } else { 0 }
    let tsmask = if sym > 0 { g_ml_fn_take_str_mask.get_or(sym, 0) } else { 0 }
    if recv >= 0 { ml.arg_stk.push(recv) }
    var i = 0
    while i < cl && ml.terminated == 0 {
        let anode = ast_child(e, i)
        let arg = g_n_i0[anode]
        let idx = ml.arg_stk.len() - mark
        let is_take = g_n_i1[anode] == PM_TAKE || (idx < 62 && ((tmask >> idx) & 1) != 0)
        let is_take_str = is_take && idx < 62 && ((tsmask >> idx) & 1) != 0
        let take_field = is_take && !is_take_str && !(idx < 62 && ((rmask >> idx) & 1) != 0) &&
            arg >= 0 && g_n_kind[arg] == NK_FIELD_ACCESS
        var av = if take_field {
            ml_emit_take_field(mut ml, mut m, arg)
        } else {
            ml_emit_call_arg_sym(mut ml, mut m, sym, rmask, idx, arg)
        }
        if is_take && !take_field && ml.terminated == 0 {
            let inner = if arg >= 0 && g_n_kind[arg] == NK_UNARY && g_n_i0[arg] == UOP_TAKE { g_n_i1[arg] } else { arg }
            if is_take_str {
                var is_owned_str = false
                if inner >= 0 && g_n_kind[inner] == NK_PATH {
                    let li = ml_loc_find_sym(mut ml, g_n_sym0[inner])
                    if li >= 0 && ml.loc_kind[li] == LK_OWNED_STR {
                        ml_null_local_drop_slot(mut ml, mut m, g_n_sym0[inner])
                        is_owned_str = true
                    }
                } else if inner >= 0 {
                    if ml_infer_expr_kind(mut ml, inner) == LK_OWNED_STR && ml.infer_owned != 0 {
                        is_owned_str = true
                    }
                }
                if !is_owned_str {
                    av = ml_emit_rt_call1(mut ml, mut m, ML_RT_STR_DUP, MT_PTR, av)
                }
            } else if inner >= 0 && g_n_kind[inner] == NK_PATH {
                ml_null_local_drop_slot(mut ml, mut m, g_n_sym0[inner])
            }
        }
        ml.arg_stk.push(av)
        i += 1
    }
    mark
}

fn ml_push_args_sym(mut ml: MlCtx, mut m: MirMod, e: i64, sym: i64, recv: i64) -> i64 {
    ml_push_args_rmask(mut ml, mut m, e, sym, recv, 0)
}

fn ml_load_call_args(mut ml: MlCtx, mark: i64, end: i64) {
    ml.call_args.clear()
    var i: i64 = mark
    while i < end {
        ml.call_args.push(ml.arg_stk[i])
        i += 1
    }
}

fn ml_vreg_fast_kind(mut ml: MlCtx, m: MirMod, v: i64, e: i64) -> i64 {
    if v >= 0 {
        let mt: i64 = m.vreg_ty[v]
        if mt == MT_I64 {
            if e < 0 || g_n_kind[e] != NK_FIELD_ACCESS || ml_sym_first(ml, g_n_sym0[e]) >= 58 {
                return LK_SCALAR
            }
        } else if mt == MT_BOOL {
            return LK_BOOL
        } else if mt == MT_F64 || mt == MT_F32 {
            return LK_FLOAT
        }
    }
    ml_infer_expr_kind(mut ml, e)
}

// Only call after a consuming operation whose result cannot alias its input.
// A named local is always governed by its lexical drop or by the caller.
pub fn ml_release_text_temp(mut ml: MlCtx, mut m: MirMod, e: i64, value: i64) {
    if e < 0 || value < 0 || ml.terminated != 0 { return }
    let k = g_n_kind[e]
    if k != NK_CALL && k != NK_METHOD_CALL && k != NK_INTERP_STR && k != NK_INDEX && k != NK_BINARY { return }
    if ml_infer_expr_kind(mut ml, e) != LK_OWNED_STR || ml.infer_owned == 0 { return }
    let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_STR_FREE, MT_VOID, value)
}

fn ml_release_text_args_stk(mut ml: MlCtx, mut m: MirMod, e: i64, mark: i64) {
    var i = ast_clen(e)
    while i > 0 {
        i -= 1
        ml_release_text_temp(mut ml, mut m, g_n_i0[ast_child(e, i)], ml.arg_stk[mark + i])
    }
}

fn ml_direct_sym(mut ml: MlCtx, mut m: MirMod, e: i64, sym: i64, recv: i64, tail: bool) -> i64 {
    let saved_ext_arg = ml.in_extern_arg
    if g_ml_ext_fn_ret_lk.contains(sym) { ml.in_extern_arg = 1 }
    let mark = ml_push_args_sym(mut ml, mut m, e, sym, recv)
    ml.in_extern_arg = saved_ext_arg
    if ml.terminated != 0 { ml.arg_stk.set_len(mark); return -1 }
    let end = ml.arg_stk.len()
    let exp_np = g_ml_fn_param_count.get_or(sym, -1)
    let is_var = g_ml_ext_variadic.contains(sym)
    if (is_var && end - mark < exp_np) || (!is_var && end - mark != exp_np) {
        ml.arg_stk.set_len(mark)
        return ml_error(mut ml, mut m, e, str.concat("argument count mismatch in call to ", ml_sym_str(ml, sym)))
    }
    let use_tail = tail && !g_ml_fn_cabi_pinfo_off.contains(sym) && !g_ml_fn_cabi_ret_sz.contains(sym)
    if !use_tail {
        let f = g_ml_defined_fns.get_or(sym, -1)
        // Emit the hint at its use, even in dev and when called via an
        // import alias. Only the standard module has intrinsic semantics.
        if recv < 0 && f >= 0 {
            let mks: i64 = g_mod_key_sym[g_n_mod[f]]
            if mks == SYM_MOD_STD_HINT {
                ml_load_call_args(mut ml, mark, end)
                ml.arg_stk.set_len(mark)
                return ml_emit_rt_intrinsic(mut ml, mut m, str.concat("hint_", ast_str0(f)), ml.call_args)
            }
            ml_load_call_args(mut ml, mark, end)
            let result = ml_emit_direct_fn_call_sym(mut ml, mut m, sym, ml.call_args)
            if mks == SYM_MOD_STD_STR {
                ml_release_text_args_stk(mut ml, mut m, e, mark)
            }
            ml.arg_stk.set_len(mark)
            return result
        }
        ml_load_call_args(mut ml, mark, end)
        ml.arg_stk.set_len(mark)
        return ml_emit_direct_fn_call_sym(mut ml, mut m, sym, ml.call_args)
    }
    let fid = ml_queue_fn_sym(mut ml, mut m, sym)
    if fid == -1 { ml.arg_stk.set_len(mark); return ml_error(mut ml, mut m, e, "tail call requires a Grace function") }
    let nargs = end - mark
    var i = 0
    while i < nargs {
        ml.arg_stk[mark + i] = ml_ensure_ty(mut ml, mut m, ml.arg_stk[mark + i], ml_fn_param_mty_at_sym(sym, i))
        i += 1
    }
    ml_emit_defers_from(mut ml, mut m, ml.defer_base, false)
    ml_emit_drops_from_sym(mut ml, mut m, ml.drop_base, 0)
    ml_emit_arena_pops(mut ml, mut m, ml.arena_depth)
    ml_load_call_args(mut ml, mark, end)
    ml.arg_stk.set_len(mark)
    if ml_is_pair(ml.fn_ret_lk) {
        ml.call_args.push(m.fn_param_vregs[m.fn_param_vregs_start[ml.fid] + m.fn_nparams[ml.fid] - 1])
    }
    let _ = mir_emit_call(mut m, ml.cur_bb, MOP_TAILCALL, MT_VOID, -1, -1, fid, ml.call_args)
    ml.terminated = 1
    -1
}

fn ml_call(mut ml: MlCtx, mut m: MirMod, e: i64, tail: bool) -> i64 {
    let cal = g_n_i0[e]
    if g_n_kind[cal] == NK_PATH {
        let csym: i64 = g_n_sym0[cal]
        if ml_loc_find_sym(mut ml, csym) < 0 {
            if csym == SYM_SIZEOF || csym == SYM_ALIGNOF {
                return ml_const_i64(mut ml, mut m, ml_eval_sizeof_or_alignof(mut ml, g_n_i0[ast_child(e, 0)], csym == SYM_ALIGNOF))
            }
            if csym == SYM_PRINT || csym == SYM_PRINTLN || csym == SYM_EPRINT || csym == SYM_EPRINTLN {
                return ml_print(mut ml, mut m, e, ml_sym_str(ml, csym))
            }
            let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, csym)
            if nid >= 0 && g_n_kind[nid] == NK_FN {
                let sym = ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)
                if g_ml_defined_fns.contains(sym) { return ml_direct_sym(mut ml, mut m, e, sym, -1, tail) }
            }
            if g_ml_ext_fn_ret_lk.contains(csym) { return ml_direct_sym(mut ml, mut m, e, csym, -1, tail) }
            let en_sym = ml_resolve_variant_en_sym(mut ml, csym, csym)
            if en_sym > 0 { return ml_variant_sym(mut ml, mut m, en_sym, csym, e) }
            return ml_error(mut ml, mut m, e, str.concat("unknown function ", ml_sym_str(ml, csym)))
        }
    }
    let ctks = ml_infer_expr_tkinds(mut ml, cal)
    let cal_lk = ml_infer_expr_kind(mut ml, cal)
    let fnval = if g_n_kind[cal] == NK_CLOSURE {
        ml_emit_closure_val(mut ml, mut m, cal, 0, 0, true)
    } else { ml_emit_expr(mut ml, mut m, cal) }
    let ind_rmask = if ctks > 0 { ml_fn_tk_ref_mask(ml_sym_str(ml, ctks)) } else { 0 }
    let mark = ml_push_args_rmask(mut ml, mut m, e, 0, -1, ind_rmask)
    let end = ml.arg_stk.len()
    ml_load_call_args(mut ml, mark, end)
    ml.arg_stk.set_len(mark)
    if ctks > 0 {
        let tks_s = ml_sym_str(ml, ctks)
        var ai: i64 = 0
        while ai < ml.call_args.len() {
            let pmty = ml_fn_tk_param_mty(tks_s, ai)
            if pmty >= 0 && pmty != MT_I64 && pmty <= 100 {
                if pmty == MT_F64 {
                    let arg_e = g_n_i0[ast_child(e, ai)]
                    let ak = ml_vreg_fast_kind(mut ml, m, ml.call_args[ai], arg_e)
                    ml.call_args[ai] = ml_to_f64_numeric(mut ml, mut m, ml.call_args[ai], ak)
                } else if pmty == MT_F32 {
                    let arg_e = g_n_i0[ast_child(e, ai)]
                    let ak = ml_vreg_fast_kind(mut ml, m, ml.call_args[ai], arg_e)
                    let f64v = ml_to_f64_numeric(mut ml, mut m, ml.call_args[ai], ak)
                    ml.call_args[ai] = ml_ensure_ty(mut ml, mut m, f64v, MT_F32)
                } else {
                    ml.call_args[ai] = ml_ensure_ty(mut ml, mut m, ml.call_args[ai], pmty)
                }
            }
            ai += 1
        }
        let ret_mty = ml_fn_tk_ret_mty(tks_s)
        if cal_lk == LK_CFN {
            return ml_emit_cfn_call_ex(mut ml, mut m, fnval, ml.call_args, ret_mty, tks_s)
        }
        let raw = ml_emit_indirect_call(mut ml, mut m, fnval, ml.call_args)
        if ret_mty != MT_I64 && ret_mty != MT_VOID {
            return ml_ensure_ty(mut ml, mut m, raw, ret_mty)
        }
        return raw
    }
    if cal_lk == LK_CFN { return ml_emit_cfn_call(mut ml, mut m, fnval, ml.call_args, MT_I64) }
    ml_emit_indirect_call(mut ml, mut m, fnval, ml.call_args)
}

fn ml_variant_sym(mut ml: MlCtx, mut m: MirMod, en_sym: i64, v_sym: i64, args: i64) -> i64 {
    ml_emit_enum_construct_sym(mut ml, mut m, en_sym, g_ml_var_tag.get_or(ml_pack2(en_sym, v_sym), 0), args)
}

// Use the public declaration for callback types and numeric coercions. The
// implementation may receive an opaque handle or a raw closure pointer, which
// cannot supply these types on its own.
fn ml_ui_method(mut ml: MlCtx, mut m: MirMod, e: i64, rk: i64, rv: i64) -> i64 {
    let msym: i64 = g_n_sym0[e]
    if g_link_platform == NATIVE_WEB && rk == LK_UI_APP && msym == SYM_ON_SSR {
        // Do not construct the callback, including its closure or captures.
        return ml_const_i64(mut ml, mut m, 0)
    }
    let usym = ml_ui_sym_id(mut ml, rk, msym)
    let decl = if usym > 0 { g_ml_ui_methods.get_or(usym, -1) } else { -1 }
    if decl < 0 { return ml_error(mut ml, mut m, e, str.concat("unknown UI method ", ml_sym_str(ml, msym))) }
    let np = ast_clen(decl)
    let instance = np > 0 && g_n_i2[ast_child(decl, 0)] != 0
    let first = if rv < 0 { 0 } else { 1 }
    if instance != (rv >= 0) || np != ast_clen(e) + first {
        return ml_error(mut ml, mut m, e, str.concat("invalid receiver or argument count for UI method ", ml_sym_str(ml, msym)))
    }
    let mark = ml.arg_stk.len()
    if rv >= 0 { ml.arg_stk.push(rv) }
    var i = first
    while i < np {
        let arg = g_n_i0[ast_child(e, i - first)]
        let ty = g_n_i1[ast_child(decl, i)]
        var value = -1
        if ty >= 0 && g_n_kind[ty] == NK_TY_FN && g_n_kind[arg] == NK_CLOSURE {
            let p0 = if ast_clen(ty) > 0 { ml_infer_type_node_kind(mut ml, ast_child(ty, 0)) } else { LK_SCALAR }
            let p1 = if ast_clen(ty) > 1 { ml_infer_type_node_kind(mut ml, ast_child(ty, 1)) } else { LK_SCALAR }
            value = ml_emit_closure_val(mut ml, mut m, arg, p0, p1, false)
        } else {
            value = ml_emit_expr(mut ml, mut m, arg)
            if ml.terminated != 0 { ml.arg_stk.set_len(mark); return -1 }
            let expected = ml_infer_type_node_kind(mut ml, ty)
            if expected == LK_FLOAT {
                value = ml_to_f64_numeric(mut ml, mut m, value, ml_vreg_fast_kind(mut ml, m, value, arg))
            } else if expected == LK_SCALAR && ml_vreg_fast_kind(mut ml, m, value, arg) == LK_FLOAT {
                let fp = ml_ensure_ty(mut ml, mut m, value, MT_F64)
                value = mir_new_vreg(mut m, MT_I64)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_F64_TO_I64, MT_I64, 0, value, fp, -1, -1, 0)
            }
        }
        ml.arg_stk.push(value)
        i += 1
    }
    let end = ml.arg_stk.len()
    ml_load_call_args(mut ml, mark, end)
    ml.arg_stk.set_len(mark)
    let result_ty = ml_type_node_to_mty(mut ml, g_n_i1[decl])
    let result = ml_emit_rt_call_sym(mut ml, mut m, usym, result_ty, ml.call_args)
    if result_ty == MT_VOID { return ml_const_i64(mut ml, mut m, 0) }
    result
}

fn ml_method(mut ml: MlCtx, mut m: MirMod, e: i64, tail: bool) -> i64 {
    let r = g_n_i0[e]
    let msym: i64 = g_n_sym0[e]
    let rsym: i64 = g_n_sym0[r]
    if g_ml_has_server_fn != 0 && (msym == SYM_RPC || msym == SYM_RPC_WITH_STATUS) {
        ast_ensure_strs()
        let rpc = mir_rpc_call(mut ml, mut m, e, msym == SYM_RPC_WITH_STATUS)
        if rpc >= 0 { return rpc }
    }
    if msym == SYM_BYTE_AT && g_proved_bounds.contains(ast_span_key(e)) {
        if ast_clen(e) == 1 && lk_is_str(ml_infer_expr_kind(mut ml, r)) {
            return ml_emit_proved_byte(mut ml, mut m, r, g_n_i0[ast_child(e, 0)])
        }
        if ast_clen(e) == 2 && g_n_kind[r] == NK_PATH {
            let mid = mod_resolve_alias_sym(ml.cur_mod, rsym)
            if mid >= 0 && g_mod_key_sym[mid] == SYM_MOD_STD_STR {
                return ml_emit_proved_byte(mut ml, mut m, g_n_i0[ast_child(e, 0)], g_n_i0[ast_child(e, 1)])
            }
        }
    }
    if msym == SYM_LEN && ast_clen(e) == 0 {
        let casym = ml_resolve_const_arr_sym(mut ml, r)
        if casym > 0 { return ml_const_i64(mut ml, mut m, g_ml_const_arr_len.get_or(casym, 0)) }
        let afkey = ml_resolve_inline_arr_field(mut ml, r)
        if afkey != 0 { return ml_const_i64(mut ml, mut m, g_ml_struct_f_arr_len.get_or(afkey, 0)) }
    }
    let rkind: i64 = g_n_kind[r]
    if rkind == NK_INDEX && g_n_kind[g_n_i0[r]] == NK_PATH && g_n_sym0[g_n_i0[r]] == SYM_VEC {
        let ve = ml_velem_from_ctor_recv(mut ml, r)
        let mark = ml_push_args_sym(mut ml, mut m, e, 0, -1)
        let end = ml.arg_stk.len()
        ml_load_call_args(mut ml, mark, end)
        ml.arg_stk.set_len(mark)
        if ve == 0 { return ml_emit_static_stdlib_sym(mut ml, mut m, SYM_VEC, msym, ml.call_args) }
        if msym == SYM_NEW { return ml_emit_rt_call_sym(mut ml, mut m, ML_RT_BYTES_NEW, MT_PTR, ml.call_args) }
        let _mv = ml_const_i64(mut ml, mut m, ml_velem_size(ve))
        ml.call_args.push(_mv)
        return ml_emit_rt_call_sym(mut ml, mut m, ml_intern_local(mut ml, str.concat("grace_buf_", ml_sym_str(ml, msym))), MT_PTR, ml.call_args)
    }
    if rkind == NK_PATH && ml_loc_find_sym(mut ml, rsym) < 0 {
        if rsym == SYM_TASK && msym == SYM_RACE && ast_clen(e) == 2 {
            // The scheduler joins both fibers synchronously. Their captures can
            // therefore live in the caller's frame until the race returns.
            let c0 = ml_emit_closure_val(mut ml, mut m, g_n_i0[ast_child(e, 0)], 0, 0, true)
            let c1 = ml_emit_closure_val(mut ml, mut m, g_n_i0[ast_child(e, 1)], 0, 0, true)
            return ml_emit_rt_call2(mut ml, mut m, ML_RT_SIM_RACE2, MT_I64, c0, c1)
        }
        if rsym == SYM_TASK && msym == SYM_TASK_ALL && ast_clen(e) == 2 {
            let c0 = ml_emit_closure_val(mut ml, mut m, g_n_i0[ast_child(e, 0)], 0, 0, true)
            let c1 = ml_emit_closure_val(mut ml, mut m, g_n_i0[ast_child(e, 1)], 0, 0, true)
            let tup = ml_emit_alloc_struct(mut ml, mut m, 16)
            let _ = ml_emit_rt_call3(mut ml, mut m, ML_RT_SIM_ALL2, MT_VOID, c0, c1, ml_ensure_ty(mut ml, mut m, tup, MT_I64))
            return tup
        }
        if rsym == SYM_TASK && msym == SYM_TIMEOUT && ast_clen(e) == 2 {
            let dur = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(e, 0)]), MT_I64)
            if ml.terminated != 0 { return -1 }
            let c0 = ml_emit_closure_val(mut ml, mut m, g_n_i0[ast_child(e, 1)], 0, 0, true)
            let tup = ml_emit_alloc_struct(mut ml, mut m, 16)
            let _ = ml_emit_rt_call3(mut ml, mut m, ML_RT_SIM_TIMEOUT, MT_VOID, dur, c0, ml_ensure_ty(mut ml, mut m, tup, MT_I64))
            return tup
        }
        if (ml_sym_flags(ml, rsym) & (SYMF_PRIM_INT | SYMF_PRIM_FLOAT)) != 0 && msym == SYM_FROM && ast_clen(e) == 1 {
            let av_e: i64 = g_n_i0[ast_child(e, 0)]
            let av = ml_emit_expr(mut ml, mut m, av_e)
            if ml.terminated != 0 { return -1 }
            let ak = ml_vreg_fast_kind(mut ml, m, av, av_e)
            if (ml_sym_flags(ml, rsym) & SYMF_PRIM_FLOAT) != 0 {
                let f64v = ml_to_f64_numeric(mut ml, mut m, av, ak)
                if ml_ftag_from_sym(rsym) == FT_F32 {
                    let r32 = mir_new_vreg(mut m, MT_F32)
                    let _ = mir_emit(mut m, ml.cur_bb, MOP_F64_TO_F32, MT_F32, 0, r32, f64v, -1, -1, 0)
                    return r32
                }
                return f64v
            }
            let dft = ml_ftag_from_sym(rsym)
            let iv = ml_ensure_ty(mut ml, mut m, av, MT_I64)
            return if ml_ftag_is_narrow(dft) { ml_narrow_int(mut ml, mut m, iv, dft) } else { iv }
        }
        if (ml_sym_flags(ml, rsym) & SYMF_STD_INTRINSIC) != 0 {
            if rsym == SYM_MEM { return ml_emit_mem_intrinsic(mut ml, mut m, ml_sym_str(ml, msym), e) }
            if rsym == SYM_SYS { return ml_emit_sys_intrinsic(mut ml, mut m, ml_sym_str(ml, msym), e) }
            if rsym == SYM_CPU { return ml_emit_cpu_intrinsic(mut ml, mut m, ml_sym_str(ml, msym), e) }
            if rsym == SYM_ATOMIC { return ml_emit_atomic_intrinsic(mut ml, mut m, ml_sym_str(ml, msym), e) }
        }
        let sk = ml_simd_lk_from_sym(rsym)
        if lk_is_simd(sk) {
            if ml_is_pair(sk) { return ml_pair_static(mut ml, mut m, sk, ml_sym_str(ml, msym), e) }
            return ml_emit_simd_static(mut ml, mut m, sk, ml_sym_str(ml, msym), e)
        }
        let mid = mod_resolve_alias_sym(ml.cur_mod, rsym)
        if mid >= 0 {
            let sym = ml_mod_mangle_sym(mut ml, mid, msym)
            if g_ml_defined_fns.contains(sym) { return ml_direct_sym(mut ml, mut m, e, sym, -1, tail) }
            if g_ml_ext_fn_ret_lk.contains(msym) {
                let mnid = ml_resolve_member_sym(mut ml, mid, msym)
                if mnid >= 0 && g_n_kind[mnid] == NK_FN && (g_n_i0[mnid] & FN_EXTERN) != 0 {
                    return ml_direct_sym(mut ml, mut m, e, msym, -1, tail)
                }
            }
        }
        let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, rsym)
        if nid < 0 || g_n_kind[nid] == NK_STRUCT || g_n_kind[nid] == NK_ENUM {
            var typ_sym = rsym
            if nid >= 0 {
                typ_sym = ml.res_sym
                let st = ml_mod_mangle_sym(mut ml, ml.res_mod, typ_sym)
                let sym = g_ml_impl_mth.get_or(ml_pack2(st, msym), 0)
                if sym > 0 && g_ml_defined_fns.contains(sym) { return ml_direct_sym(mut ml, mut m, e, sym, -1, tail) }
                if g_mod_key_sym[ml.res_mod] == SYM_MOD_STD_UI {
                    return ml_ui_method(mut ml, mut m, e, ml_lk_from_sym(typ_sym), -1)
                }
                if g_n_kind[nid] == NK_ENUM {
                    if g_ml_var_tag.contains(ml_pack2(st, msym)) { return ml_variant_sym(mut ml, mut m, st, msym, e) }
                    let en_sym = ml_resolve_variant_en_sym(mut ml, msym, ml_sym_concat_dot(mut ml, rsym, msym))
                    if en_sym > 0 { return ml_variant_sym(mut ml, mut m, en_sym, msym, e) }
                }
            }
            let mark = ml_push_args_sym(mut ml, mut m, e, 0, -1)
            let end = ml.arg_stk.len()
            ml_load_call_args(mut ml, mark, end)
            ml.arg_stk.set_len(mark)
            let result = ml_emit_static_stdlib_sym(mut ml, mut m, typ_sym, msym, ml.call_args)
            if result >= 0 { return result }
            return ml_error(mut ml, mut m, e, str.concat("unresolved static method ", str.concat(ml_sym_str(ml, rsym), str.concat(".", ml_sym_str(ml, msym)))))
        }
    }
    if rkind == NK_FIELD_ACCESS && g_n_kind[g_n_i0[r]] == NK_PATH {
        let mid = mod_resolve_alias_sym(ml.cur_mod, g_n_sym0[g_n_i0[r]])
        if mid >= 0 {
            let typ = ml_mod_mangle_sym(mut ml, mid, rsym)
            let sym = g_ml_impl_mth.get_or(ml_pack2(typ, msym), 0)
            if sym > 0 && g_ml_defined_fns.contains(sym) { return ml_direct_sym(mut ml, mut m, e, sym, -1, tail) }
            if g_ml_var_tag.contains(ml_pack2(typ, msym)) { return ml_variant_sym(mut ml, mut m, typ, msym, e) }
            let member = ml_resolve_member_sym(mut ml, mid, rsym)
            if member >= 0 && g_n_kind[member] == NK_STRUCT {
                if g_mod_key_sym[mid] == SYM_MOD_STD_UI {
                    return ml_ui_method(mut ml, mut m, e, ml_lk_from_sym(rsym), -1)
                }
                let mark = ml_push_args_sym(mut ml, mut m, e, 0, -1)
                let end = ml.arg_stk.len()
                ml_load_call_args(mut ml, mark, end)
                ml.arg_stk.set_len(mark)
                let v = ml_emit_static_stdlib_sym(mut ml, mut m, rsym, msym, ml.call_args)
                if v >= 0 { return v }
            }
        }
    }
    // Single-lookup fast path for local receivers (`v.push(x)`, `m.in_op.push(x)`)
    var st: i64 = 0
    var rk: i64 = LK_SCALAR
    var rv: i64 = -1
    var r_done = false
    if rkind == NK_PATH {
        let li = ml_loc_find_sym(mut ml, rsym)
        if li >= 0 {
            st = ml.loc_stype[li]
            rk = ml.loc_kind[li]
            if ml.loc_is_ptr[li] == 2 {
                rv = ml.loc_slot[li]
            } else {
                rv = ml_load_slot(mut ml, mut m, ml.loc_slot[li], ml.loc_mty[li], ml.loc_vsub[li])
                if ml.loc_is_ptr[li] == 1 { rv = ml_load_slot(mut ml, mut m, rv, ml_lk_to_mty(rk), ml.loc_vsub[li]) }
            }
            r_done = true
        }
    } else if rkind == NK_FIELD_ACCESS && g_n_kind[g_n_i0[r]] == NK_PATH {
        let bi = ml_loc_find_sym(mut ml, g_n_sym0[g_n_i0[r]])
        if bi >= 0 {
            let bst: i64 = ml.loc_stype[bi]
            if bst > 0 {
                let fkey = ml_pack2(bst, rsym)
                let foff = g_ml_struct_foff.get_or(fkey, -1)
                if foff >= 0 {
                    st = g_ml_struct_fstype.get_or(fkey, 0)
                    rk = g_ml_struct_fkind.get_or(fkey, LK_SCALAR)
                    var bp: i64 = -1
                    if ml.loc_is_ptr[bi] == 2 {
                        bp = ml.loc_slot[bi]
                    } else {
                        bp = ml_load_slot(mut ml, mut m, ml.loc_slot[bi], ml.loc_mty[bi], ml.loc_vsub[bi])
                        if ml.loc_is_ptr[bi] == 1 { bp = ml_load_slot(mut ml, mut m, bp, MT_PTR, 0) }
                    }
                    if g_ml_struct_f_inline_st.contains(fkey) || g_ml_struct_f_arr_len.contains(fkey) {
                        let gep = mir_new_vreg(mut m, MT_PTR)
                        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, gep, ml_ensure_ty(mut ml, mut m, bp, MT_PTR), -1, 1, foff)
                        rv = gep
                    } else {
                        rv = ml_emit_field_load(mut ml, mut m, bp, foff, g_ml_struct_ftag.get_or(fkey, FT_I64), rk)
                    }
                    r_done = true
                }
            }
        }
    }
    if !r_done {
        rk = ml_infer_expr_kind(mut ml, r)
        if rk == LK_SCALAR || rkind == NK_STRUCT_LIT { st = ml_infer_expr_type_tag(mut ml, r) }
        rv = ml_emit_expr(mut ml, mut m, r)
    }
    if ml.terminated != 0 { return -1 }
    let rbase = if st > 0 { st } else if st < 0 { 0 - st } else { 0 }
    if rbase > 0 {
        let sym = g_ml_impl_mth.get_or(ml_pack2(rbase, msym), 0)
        if sym > 0 && g_ml_defined_fns.contains(sym) {
            if (g_ml_fn_take_mask.get_or(sym, 0) & 1) != 0 {
                let r_unw = if rkind == NK_UNARY && g_n_i0[r] == UOP_TAKE { g_n_i1[r] } else { r }
                if r_unw >= 0 && g_n_kind[r_unw] == NK_PATH {
                    ml_null_local_drop_slot(mut ml, mut m, g_n_sym0[r_unw])
                } else if rkind == NK_FIELD_ACCESS && ml_is_pure_place_root(r) > 0 {
                    let base_e = g_n_i0[r]
                    let bst = ml_infer_expr_stype(mut ml, base_e)
                    if bst > 0 {
                        let rk_key = ml_pack2(bst, g_n_sym0[r])
                        let rk_off = g_ml_struct_foff.get_or(rk_key, -1)
                        if rk_off >= 0 && !g_ml_struct_fref.contains(rk_key) && !g_ml_struct_f_inline_st.contains(rk_key) && !g_ml_struct_f_arr_len.contains(rk_key) {
                            let rfk = g_ml_struct_fkind.get_or(rk_key, LK_SCALAR)
                            let rfst = g_ml_struct_fstype.get_or(rk_key, 0)
                            if ml_drop_sym_id(rfk) > 0 || ml_struct_drop_sym_id(mut ml, rfst) > 0 || (rfst < 0 && ml_enum_drop_sym_id(0 - rfst) > 0) {
                                let rbp = ml_emit_expr(mut ml, mut m, base_e)
                                if ml.terminated == 0 {
                                    ml_emit_field_store(mut ml, mut m, rbp, rk_off, g_ml_struct_ftag.get_or(rk_key, FT_I64), ml_const_i64(mut ml, mut m, 0))
                                }
                            }
                        }
                    }
                }
            }
            return ml_direct_sym(mut ml, mut m, e, sym, rv, tail)
        }
        if st > 0 {
        let fkey = ml_pack2(st, msym)
        let foff = g_ml_struct_foff.get_or(fkey, -1)
        if foff >= 0 {
            let fk = g_ml_struct_fkind.get_or(fkey, LK_SCALAR)
            if fk == LK_CFN || fk == LK_FN {
                let fnval = ml_emit_field_load(mut ml, mut m, rv, foff, FT_I64, fk)
                let mark = ml_push_args_sym(mut ml, mut m, e, 0, -1)
                let end = ml.arg_stk.len()
                ml_load_call_args(mut ml, mark, end)
                ml.arg_stk.set_len(mark)
                let ftks = g_ml_struct_ftkinds.get_or(fkey, 0)
                if ftks > 0 {
                    let tks_s = ml_sym_str(ml, ftks)
                    var ai: i64 = 0
                    while ai < ml.call_args.len() {
                        let pmty = ml_fn_tk_param_mty(tks_s, ai)
                        if pmty >= 0 && pmty != MT_I64 && pmty <= 100 {
                            if pmty == MT_F64 {
                                let arg_e = g_n_i0[ast_child(e, ai)]
                                let ak = ml_vreg_fast_kind(mut ml, m, ml.call_args[ai], arg_e)
                                ml.call_args[ai] = ml_to_f64_numeric(mut ml, mut m, ml.call_args[ai], ak)
                            } else if pmty == MT_F32 {
                                let arg_e = g_n_i0[ast_child(e, ai)]
                                let ak = ml_vreg_fast_kind(mut ml, m, ml.call_args[ai], arg_e)
                                let f64v = ml_to_f64_numeric(mut ml, mut m, ml.call_args[ai], ak)
                                ml.call_args[ai] = ml_ensure_ty(mut ml, mut m, f64v, MT_F32)
                            } else {
                                ml.call_args[ai] = ml_ensure_ty(mut ml, mut m, ml.call_args[ai], pmty)
                            }
                        }
                        ai += 1
                    }
                    let ret_mty = ml_fn_tk_ret_mty(tks_s)
                    if fk == LK_CFN { return ml_emit_cfn_call_ex(mut ml, mut m, fnval, ml.call_args, ret_mty, tks_s) }
                    let raw = ml_emit_indirect_call(mut ml, mut m, fnval, ml.call_args)
                    if ret_mty != MT_I64 && ret_mty != MT_VOID { return ml_ensure_ty(mut ml, mut m, raw, ret_mty) }
                    return raw
                }
                if fk == LK_CFN { return ml_emit_cfn_call(mut ml, mut m, fnval, ml.call_args, MT_I64) }
                return ml_emit_indirect_call(mut ml, mut m, fnval, ml.call_args)
            }
        }
        }
    }
    if (rk >= LK_UI_APP && rk <= LK_UI_ROUTE_CTX) ||
        (rk == LK_UINODE && g_ml_ui_methods.contains(ml_ui_sym_id(mut ml, rk, msym))) {
        return ml_ui_method(mut ml, mut m, e, rk, rv)
    }
    if lk_is_flat_vec(rk) || (lk_is_vec(rk) && msym == SYM_SET_LEN) {
        return ml_emit_flat_vec_method(mut ml, mut m, rv, ml_infer_expr_velem(mut ml, r), msym, e)
    }
    let saved_hint = ml.hint_p0
    let saved_st = ml.hint_s1_sym
    if rk == LK_HTTP {
        ml.hint_p0 = LK_HTTP_REQ
        if msym == SYM_WS { ml.hint_s1_sym = ml_mod_mangle_sym(mut ml, g_mod_by_key.get_or("std.ws", -1), SYM_WSCONN) }
        if msym == SYM_SSE { ml.hint_s1_sym = ml_mod_mangle_sym(mut ml, g_mod_by_key.get_or("std.sse", -1), SYM_SSEWRITER) }
        let http = g_mod_by_key.get_or("std.http", -1)
        if http >= 0 {
            let sym = ml_mod_mangle_sym(mut ml, http, ml_sym_concat_und(mut ml, MS_HTTP_SERVER, msym))
            if g_ml_defined_fns.contains(sym) {
                let value = ml_direct_sym(mut ml, mut m, e, sym, rv, tail)
                ml.hint_p0 = saved_hint
                ml.hint_s1_sym = saved_st
                return value
            }
        }
    }
    let mark = ml_push_args_sym(mut ml, mut m, e, 0, -1)
    ml.hint_p0 = saved_hint
    ml.hint_s1_sym = saved_st
    if ml.terminated != 0 { ml.arg_stk.set_len(mark); return -1 }
    let end = ml.arg_stk.len()
    let nargs = end - mark
    if lk_is_bytes(rk) {
        let fc = ml_sym_first(ml, msym)
        if fc == 114 || fc == 119 {
            let method = ml_sym_str(ml, msym)
            if (str.starts_with(method, "read_") || str.starts_with(method, "write_")) &&
                (str.ends_with(method, "_le") || str.ends_with(method, "_be")) {
                let width = if str.find(method, "16") >= 0 { 2 } else if str.find(method, "32") >= 0 { 4 } else { 8 }
                let be = str.ends_with(method, "_be")
                let fp = str.find(method, "_f") >= 0
                let proved = g_proved_bounds.contains(ast_span_key(e))
                if proved { ml.elided_bounds += 1 }
                if str.starts_with(method, "read_") && nargs == 1 {
                    let a0: i64 = ml.arg_stk[mark]
                    ml.arg_stk.set_len(mark)
                    return ml_emit_bytes_wide_load(mut ml, mut m, rv, a0, width, be, str.find(method, "_i") >= 0, fp, proved)
                }
                if str.starts_with(method, "write_") && nargs == 2 {
                    let a0: i64 = ml.arg_stk[mark]
                    let a1: i64 = ml.arg_stk[mark + 1]
                    ml.arg_stk.set_len(mark)
                    return ml_emit_bytes_wide_store(mut ml, mut m, rv, a0, a1, width, be, fp, proved)
                }
            }
        }
    }
    if lk_is_simd(rk) {
        ml_load_call_args(mut ml, mark, end)
        ml.arg_stk.set_len(mark)
        var kinds = Vec[i64].with_capacity(nargs)
        var i = 0
        while i < nargs { kinds.push(ml_infer_expr_kind(mut ml, g_n_i0[ast_child(e, i)])); i += 1 }
        if ml_is_pair(rk) { return ml_pair_method(mut ml, mut m, rk, rv, ml_sym_str(ml, msym), ml.call_args, kinds, e) }
        return ml_emit_simd_instance(mut ml, mut m, rk, rv, ml_sym_str(ml, msym), ml.call_args, kinds, e)
    }
    // Primitive numeric conversion & explicit wrapping/saturating arithmetic methods
    if (rk == LK_SCALAR || rk == LK_FLOAT) && st == 0 {
        if msym == SYM_TRUNCATE && nargs == 0 && ast_targ_count(e) == 1 {
            ml.arg_stk.set_len(mark)
            let tnode = ast_targ_at(e, 0)
            let dft = ml_ftag_from_type_node(mut ml, tnode)
            var iv = rv
            if rk == LK_FLOAT {
                let fp = ml_ensure_ty(mut ml, mut m, rv, MT_F64)
                iv = mir_new_vreg(mut m, MT_I64)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_F64_TO_I64, MT_I64, 0, iv, fp, -1, -1, 0)
            } else {
                iv = ml_ensure_ty(mut ml, mut m, rv, MT_I64)
            }
            return if ml_ftag_is_narrow(dft) { ml_narrow_int(mut ml, mut m, iv, dft) } else { iv }
        }
        if msym == SYM_SATURATE && nargs == 0 && ast_targ_count(e) == 1 {
            ml.arg_stk.set_len(mark)
            let tnode = ast_targ_at(e, 0)
            let dft = ml_ftag_from_type_node(mut ml, tnode)
            let sft = ml_infer_expr_ftag(mut ml, r)
            let iv = ml_ensure_ty(mut ml, mut m, rv, MT_I64)
            var lo: i64 = -9223372036854775808
            var hi: i64 = 9223372036854775807
            var is_u_dst = false
            if dft == FT_U8 { lo = 0; hi = 255; is_u_dst = true }
            else if dft == FT_U16 { lo = 0; hi = 65535; is_u_dst = true }
            else if dft == FT_U32 { lo = 0; hi = 4294967295; is_u_dst = true }
            else if dft == FT_U64 { lo = 0; hi = -1; is_u_dst = true }
            else if dft == FT_I8 { lo = -128; hi = 127 }
            else if dft == FT_I16 { lo = -32768; hi = 32767 }
            else if dft == FT_I32 { lo = -2147483648; hi = 2147483647 }
            if dft == FT_U64 {
                if sft == FT_U64 { return iv }
                let is_neg = mir_new_vreg(mut m, MT_BOOL)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_SLT, is_neg, iv, ml_const_i64(mut ml, mut m, 0), -1, 0)
                let out = mir_new_vreg(mut m, MT_I64)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_SELECT, MT_I64, 0, out, is_neg, ml_const_i64(mut ml, mut m, 0), iv, 0)
                return out
            }
            if dft == FT_I64 && sft == FT_U64 {
                let is_hi = mir_new_vreg(mut m, MT_BOOL)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_UGT, is_hi, iv, ml_const_i64(mut ml, mut m, 9223372036854775807), -1, 0)
                let out = mir_new_vreg(mut m, MT_I64)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_SELECT, MT_I64, 0, out, is_hi, ml_const_i64(mut ml, mut m, 9223372036854775807), iv, 0)
                return out
            }
            let cc_lt = if sft == FT_U64 { CC_ULT } else { CC_SLT }
            let cc_gt = if sft == FT_U64 { CC_UGT } else { CC_SGT }
            var cur = iv
            if !(is_u_dst && sft == FT_U64) {
                let c_lo = mir_new_vreg(mut m, MT_BOOL)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, cc_lt, c_lo, cur, ml_const_i64(mut ml, mut m, lo), -1, 0)
                let cl1 = mir_new_vreg(mut m, MT_I64)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_SELECT, MT_I64, 0, cl1, c_lo, ml_const_i64(mut ml, mut m, lo), cur, 0)
                cur = cl1
            }
            let c_hi = mir_new_vreg(mut m, MT_BOOL)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, cc_gt, c_hi, cur, ml_const_i64(mut ml, mut m, hi), -1, 0)
            let cl2 = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_SELECT, MT_I64, 0, cl2, c_hi, ml_const_i64(mut ml, mut m, hi), cur, 0)
            return cl2
        }
        if msym == SYM_BITCAST && nargs == 0 && ast_targ_count(e) == 1 {
            ml.arg_stk.set_len(mark)
            let tnode = ast_targ_at(e, 0)
            let dft = ml_ftag_from_type_node(mut ml, tnode)
            if dft == FT_F64 {
                if rk == LK_FLOAT { return ml_ensure_ty(mut ml, mut m, rv, MT_F64) }
                let out = mir_new_vreg(mut m, MT_F64)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_BITS_TO_F64, MT_F64, 0, out, ml_ensure_ty(mut ml, mut m, rv, MT_I64), -1, -1, 0)
                return out
            }
            if rk == LK_FLOAT {
                let out = mir_new_vreg(mut m, MT_I64)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_F64_TO_BITS, MT_I64, 0, out, ml_ensure_ty(mut ml, mut m, rv, MT_F64), -1, -1, 0)
                return if ml_ftag_is_narrow(dft) { ml_narrow_int(mut ml, mut m, out, dft) } else { out }
            }
            let iv = ml_ensure_ty(mut ml, mut m, rv, MT_I64)
            return if ml_ftag_is_narrow(dft) { ml_narrow_int(mut ml, mut m, iv, dft) } else { iv }
        }
        if (msym == SYM_WRAPPING_ADD || msym == SYM_WRAPPING_SUB || msym == SYM_WRAPPING_MUL) && nargs == 1 {
            let av0: i64 = ml.arg_stk[mark]
            ml.arg_stk.set_len(mark)
            let sft = ml_infer_expr_ftag(mut ml, r)
            let bop = if msym == SYM_WRAPPING_ADD { BOP_ADD } else if msym == SYM_WRAPPING_SUB { BOP_SUB } else { BOP_MUL }
            let sv = ml.overflow_mode
            ml.overflow_mode = 1
            let res = ml_emit_arith_op_ft(mut ml, mut m, bop, rv, av0, sft)
            ml.overflow_mode = sv
            return res
        }
        if (msym == SYM_SATURATING_ADD || msym == SYM_SATURATING_SUB || msym == SYM_SATURATING_MUL) && nargs == 1 {
            let av0: i64 = ml.arg_stk[mark]
            ml.arg_stk.set_len(mark)
            let sft = ml_infer_expr_ftag(mut ml, r)
            let lv = ml_ensure_ty(mut ml, mut m, rv, MT_I64)
            let rhs_v = ml_ensure_ty(mut ml, mut m, av0, MT_I64)
            let bop = if msym == SYM_SATURATING_ADD { BOP_ADD } else if msym == SYM_SATURATING_SUB { BOP_SUB } else { BOP_MUL }
            if ml_ftag_is_narrow(sft) {
                let raw = mir_new_vreg(mut m, MT_I64)
                let mop = if bop == BOP_ADD { MOP_ADD } else if bop == BOP_SUB { MOP_SUB } else { MOP_MUL }
                let _ = mir_emit(mut m, ml.cur_bb, mop, MT_I64, 0, raw, lv, rhs_v, -1, 0)
                var lo: i64 = 0
                var hi: i64 = 255
                if sft == FT_U16 { hi = 65535 }
                else if sft == FT_U32 { hi = 4294967295 }
                else if sft == FT_I8 { lo = -128; hi = 127 }
                else if sft == FT_I16 { lo = -32768; hi = 32767 }
                else if sft == FT_I32 { lo = -2147483648; hi = 2147483647 }
                if sft == FT_U32 && bop == BOP_MUL {
                    let is_hi = mir_new_vreg(mut m, MT_BOOL)
                    let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_UGT, is_hi, raw, ml_const_i64(mut ml, mut m, hi), -1, 0)
                    let out = mir_new_vreg(mut m, MT_I64)
                    let _ = mir_emit(mut m, ml.cur_bb, MOP_SELECT, MT_I64, 0, out, is_hi, ml_const_i64(mut ml, mut m, hi), raw, 0)
                    return out
                }
                let c_lo = mir_new_vreg(mut m, MT_BOOL)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_SLT, c_lo, raw, ml_const_i64(mut ml, mut m, lo), -1, 0)
                let cl1 = mir_new_vreg(mut m, MT_I64)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_SELECT, MT_I64, 0, cl1, c_lo, ml_const_i64(mut ml, mut m, lo), raw, 0)
                let c_hi = mir_new_vreg(mut m, MT_BOOL)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_SGT, c_hi, cl1, ml_const_i64(mut ml, mut m, hi), -1, 0)
                let cl2 = mir_new_vreg(mut m, MT_I64)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_SELECT, MT_I64, 0, cl2, c_hi, ml_const_i64(mut ml, mut m, hi), cl1, 0)
                return cl2
            }
            if sft == FT_U64 {
                let mop = if bop == BOP_ADD { MOP_ADD } else if bop == BOP_SUB { MOP_SUB } else { MOP_MUL }
                let raw = mir_new_vreg(mut m, MT_I64)
                let _ = mir_emit(mut m, ml.cur_bb, mop, MT_I64, 0, raw, lv, rhs_v, -1, 0)
                let ovf = mir_new_vreg(mut m, MT_BOOL)
                if bop == BOP_ADD {
                    let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_ULT, ovf, raw, lv, -1, 0)
                    let out = mir_new_vreg(mut m, MT_I64)
                    let _ = mir_emit(mut m, ml.cur_bb, MOP_SELECT, MT_I64, 0, out, ovf, ml_const_i64(mut ml, mut m, -1), raw, 0)
                    return out
                }
                if bop == BOP_SUB {
                    let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_ULT, ovf, lv, rhs_v, -1, 0)
                    let out = mir_new_vreg(mut m, MT_I64)
                    let _ = mir_emit(mut m, ml.cur_bb, MOP_SELECT, MT_I64, 0, out, ovf, ml_const_i64(mut ml, mut m, 0), raw, 0)
                    return out
                }
                let hi = mir_new_vreg(mut m, MT_I64)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_MULHI_U, MT_I64, 0, hi, lv, rhs_v, -1, 0)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_NE, ovf, hi, ml_const_i64(mut ml, mut m, 0), -1, 0)
                let out = mir_new_vreg(mut m, MT_I64)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_SELECT, MT_I64, 0, out, ovf, ml_const_i64(mut ml, mut m, -1), raw, 0)
                return out
            }
            // Signed i64 saturating add/sub/mul via hardware overflow flag
            let mop = if bop == BOP_ADD { MOP_ADD } else if bop == BOP_SUB { MOP_SUB } else { MOP_MUL }
            let ovf_op = if bop == BOP_ADD { MOP_SADD_OVF } else if bop == BOP_SUB { MOP_SSUB_OVF } else { MOP_SMUL_OVF }
            let raw = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, mop, MT_I64, 0, raw, lv, rhs_v, -1, 0)
            let ovf = mir_new_vreg(mut m, MT_BOOL)
            let _ = mir_emit(mut m, ml.cur_bb, ovf_op, MT_BOOL, 0, ovf, lv, rhs_v, -1, 0)
            // Sign of saturated bound: for add/sub, if raw < 0 we overflowed positive (clamp MAX), else MIN;
            // for mul, if (lv ^ rhs_v) < 0 clamp MIN else MAX.
            let sat_val = mir_new_vreg(mut m, MT_I64)
            let is_min = mir_new_vreg(mut m, MT_BOOL)
            if bop == BOP_MUL {
                let x = mir_new_vreg(mut m, MT_I64)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_XOR, MT_I64, 0, x, lv, rhs_v, -1, 0)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_SLT, is_min, x, ml_const_i64(mut ml, mut m, 0), -1, 0)
            } else {
                let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_SGE, is_min, raw, ml_const_i64(mut ml, mut m, 0), -1, 0)
            }
            let _ = mir_emit(mut m, ml.cur_bb, MOP_SELECT, MT_I64, 0, sat_val, is_min, ml_const_i64(mut ml, mut m, -9223372036854775808), ml_const_i64(mut ml, mut m, 9223372036854775807), 0)
            let out = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_SELECT, MT_I64, 0, out, ovf, sat_val, raw, 0)
            return out
        }
    }
    ml_load_call_args(mut ml, mark, end)
    // Compile-time `.rodata` precompiled regex DFA/NFA bytecode for `re"...".is_match(s)`!
    if r >= 0 && g_n_kind[r] == NK_LIT_TAGSTR && g_n_sym1[r] == SYM_RE && ml.call_args.len() == 1 && str.eq(ml_sym_str(ml, msym), "is_match") {
        let bc = ml_compile_regex_ro(ast_str0(r))
        let blen = bc.len()
        var bc_pad = Bytes.with_capacity(blen + 1)
        if blen > 0 { bc_pad.push_bytes_slice(bc, 0, blen) }
        bc_pad.push(0)
        let ro = mir_intern_bytes(mut m, bc_pad)
        m.ro_lens[ro] = blen
        let bc_ptr = ml_emit_const_str_ro(mut ml, mut m, ro)
        let subj = ml_ensure_ty(mut ml, mut m, ml.call_args[0], MT_PTR)
        var rargs = Vec[i64].with_capacity(3)
        rargs.push(bc_ptr)
        rargs.push(ml_const_i64(mut ml, mut m, blen))
        rargs.push(subj)
        let matched = ml_emit_rt_call_sym(mut ml, mut m, ml_intern_local(mut ml, "grace_regex_ro_is_match"), MT_I64, rargs)
        ml_release_text_args_stk(mut ml, mut m, e, mark)
        ml.arg_stk.set_len(mark)
        let bres = mir_new_vreg(mut m, MT_BOOL)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_NE, bres, matched, ml_const_i64(mut ml, mut m, 0), -1, 0)
        return bres
    }
    // Caller-passed explicit arena struct allocation: `arena.alloc(StructVal)` copies struct into `arena` slab!
    if rk == LK_ARENA && ml.call_args.len() == 1 && str.eq(ml_sym_str(ml, msym), "alloc") {
        let a0_e = g_n_i0[ast_child(e, 0)]
        let a0_st = ml_infer_expr_type_tag(mut ml, a0_e)
        if a0_st > 0 && g_ml_struct_decl.contains(a0_st) {
            let ssz = g_ml_struct_size.get_or(a0_st, 8)
            let sz = if ssz > 0 { ssz } else { 8 }
            let src_p = ml_ensure_ty(mut ml, mut m, ml.call_args[0], MT_PTR)
            let dst_p = ml_emit_rt_call2(mut ml, mut m, ml_intern_local(mut ml, "grace_arena_alloc"), MT_PTR, ml_ensure_ty(mut ml, mut m, rv, MT_PTR), ml_const_i64(mut ml, mut m, sz))
            var coff: i64 = 0
            while coff < sz {
                let w = mir_new_vreg(mut m, MT_I64)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, w, src_p, -1, -1, coff)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, dst_p, w, -1, coff)
                coff += 8
            }
            ml.arg_stk.set_len(mark)
            return dst_p
        }
    }
    let v = ml_emit_instance_stdlib_sym(mut ml, mut m, rk, rv, msym, ml.call_args)
    if lk_is_str(rk) || rk == LK_SB || rk == LK_STRVEC || lk_is_bytes(rk) {
        ml_release_text_args_stk(mut ml, mut m, e, mark)
    }
    ml.arg_stk.set_len(mark)
    if lk_is_str(rk) { ml_release_text_temp(mut ml, mut m, r, rv) }
    if v < 0 { return ml_error(mut ml, mut m, e, str.concat("unresolved method ", str.concat(ml_sym_str(ml, st), str.concat(".", ml_sym_str(ml, msym))))) }
    v
}

fn ml_emit_symbol_sym(mut ml: MlCtx, mut m: MirMod, e: i64, sym: i64) -> i64 {
    let gid = ml_static_id_sym(mut ml, mut m, sym)
    if gid != -1 { return ml_load_slot(mut ml, mut m, ml_const_global(mut ml, mut m, gid), g_ml_static_mty.get_or(sym, MT_I64), 0) }
    let cnode = g_ml_const_str_sym.get_or(sym, -1)
    if cnode >= 0 { return ml_const_ast_str0(mut ml, mut m, cnode) }
    if g_ml_const_str_idx.contains(sym) {
        return ml_const_str(mut ml, mut m, ml_ce_str_get(ml, g_ml_const_str_idx.get_or(sym, 0)))
    }
    if g_ml_const_bytes_bid.contains(sym) {
        return ml_emit_lit_bytes(mut ml, mut m, g_ml_const_bytes_bid.get_or(sym, -1))
    }
    if g_ml_const_i64.contains(sym) {
        let v = g_ml_const_i64.get_or(sym, 0)
        let ck = g_ml_const_kind.get_or(sym, CE_INT)
        if ck == CE_FLOAT || ml_infer_expr_kind(mut ml, e) == LK_FLOAT { return ml_const_f64_bits(mut ml, mut m, v) }
        if ck == CE_BOOL || ml_infer_expr_kind(mut ml, e) == LK_BOOL { return ml_const_bool(mut ml, mut m, v) }
        return ml_const_i64(mut ml, mut m, v)
    }
    if g_ml_const_failed.contains(sym) {
        return ml_const_i64(mut ml, mut m, 0)
    }
    if g_ml_const_arr_len.contains(sym) {
        if ml.in_extern_arg != 0 {
            return ml_emit_const_arr_ptr(mut ml, mut m, sym)
        }
        let n = g_ml_const_arr_len.get_or(sym, 0)
        let ft = g_ml_const_arr_ftag.get_or(sym, FT_I64)
        let esz = ml_ftag_size(ft)
        let elk = ml_ftag_to_lk(ft)
        let base_ptr = ml_emit_const_arr_ptr(mut ml, mut m, sym)
        let ptr = ml_emit_rt_call1(mut ml, mut m, ML_RT_VEC_WITH_CAP, MT_PTR, ml_const_i64(mut ml, mut m, n))
        var ci: i64 = 0
        while ci < n {
            var ev = ml_emit_field_load(mut ml, mut m, base_ptr, ci * esz, ft, elk)
            if elk == LK_FLOAT {
                let bv = mir_new_vreg(mut m, MT_I64)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_F64_TO_BITS, MT_I64, 0, bv, ml_ensure_ty(mut ml, mut m, ev, MT_F64), -1, -1, 0)
                ev = bv
            } else {
                ev = ml_ensure_ty(mut ml, mut m, ev, MT_I64)
            }
            let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_VEC_PUSH, MT_VOID, ptr, ev)
            ci += 1
        }
        return ptr
    }
    if g_ml_defined_fns.contains(sym) {
        if ml.want_raw_fn != 0 {
            let fid = ml_queue_fn_sym(mut ml, mut m, sym)
            if fid != -1 { return ml_const_fn(mut ml, mut m, fid) }
        }
        return ml_emit_fn_ref_closure_sym(mut ml, mut m, sym)
    }
    ml_error(mut ml, mut m, e, str.concat("unresolved symbol ", ml_sym_str(ml, sym)))
}

fn ml_emit_path(mut ml: MlCtx, mut m: MirMod, e: i64) -> i64 {
    let sym: i64 = g_n_sym0[e]
    let li = ml_loc_find_sym(mut ml, sym)
    if li >= 0 {
        if ml.loc_is_ptr[li] == 2 { return ml.loc_slot[li] }
        let v = ml_load_slot(mut ml, mut m, ml.loc_slot[li], ml.loc_mty[li], ml.loc_vsub[li])
        if ml.loc_is_ptr[li] == 1 {
            let lmt = if ml.loc_ftag[li] == FT_F32 { MT_F32 } else { ml_lk_to_mty(ml.loc_kind[li]) }
            return ml_load_slot(mut ml, mut m, v, lmt, ml.loc_vsub[li])
        }
        return v
    }
    let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, sym)
    if nid >= 0 { return ml_emit_symbol_sym(mut ml, mut m, e, ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym)) }
    let en_sym = ml_resolve_variant_en_sym(mut ml, sym, sym)
    if en_sym > 0 { return ml_variant_sym(mut ml, mut m, en_sym, sym, -1) }
    ml_error(mut ml, mut m, e, str.concat("unresolved variable ", ml_sym_str(ml, sym)))
}

fn ml_read_field(mut ml: MlCtx, mut m: MirMod, e: i64) -> i64 {
    let b = g_n_i0[e]
    let fsym: i64 = g_n_sym0[e]
    if g_n_kind[b] == NK_PATH {
        let bsym: i64 = g_n_sym0[b]
        if ml_loc_find_sym(mut ml, bsym) < 0 {
            let mid = mod_resolve_alias_sym(ml.cur_mod, bsym)
            if mid >= 0 { return ml_emit_symbol_sym(mut ml, mut m, e, ml_mod_mangle_sym(mut ml, mid, fsym)) }
            let nid = ml_resolve_local_sym(mut ml, ml.cur_mod, bsym)
            if nid >= 0 && g_n_kind[nid] == NK_ENUM {
                let en_sym = ml_resolve_variant_en_sym(mut ml, fsym, ml_sym_concat_dot(mut ml, bsym, fsym))
                if en_sym > 0 { return ml_variant_sym(mut ml, mut m, en_sym, fsym, -1) }
            }
        }
    }
    let st = ml_infer_expr_stype(mut ml, b)
    let ptr = ml_emit_expr(mut ml, mut m, b)
    if st == 0 {
        if fsym == SYM_NS { return ptr }
        if fsym == SYM_US { return ml_emit_arith_op(mut ml, mut m, BOP_MUL, ptr, ml_const_i64(mut ml, mut m, 1000)) }
        if fsym == SYM_MS { return ml_emit_arith_op(mut ml, mut m, BOP_MUL, ptr, ml_const_i64(mut ml, mut m, 1000000)) }
        if fsym == SYM_SEC { return ml_emit_arith_op(mut ml, mut m, BOP_MUL, ptr, ml_const_i64(mut ml, mut m, 1000000000)) }
    }
    let key = ml_pack2(st, fsym)
    var off = if st > 0 { g_ml_struct_foff.get_or(key, -1) } else { -1 }
    if off < 0 {
        let idx = sym_parse_tuple_idx(fsym)
        if idx >= 0 {
            off = idx * 8
            let btks = ml_infer_expr_tkinds(mut ml, b)
            let elk = if btks > 0 { ml_tkinds_elem_lk(ml_sym_str(ml, btks), idx, LK_SCALAR) } else { LK_SCALAR }
            let eft = if elk == LK_FLOAT { FT_F64 } else { FT_I64 }
            return ml_emit_field_load(mut ml, mut m, ptr, off, eft, elk)
        }
        return ml_error(mut ml, mut m, e, str.concat("unknown field ", str.concat(ml_sym_str(ml, st), str.concat(".", ml_sym_str(ml, fsym)))))
    }
    if g_ml_struct_f_inline_st.contains(key) || g_ml_struct_f_arr_len.contains(key) {
        let gep = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, gep, ml_ensure_ty(mut ml, mut m, ptr, MT_PTR), -1, 1, off)
        return gep
    }
    ml_emit_field_load(mut ml, mut m, ptr, off, g_ml_struct_ftag.get_or(key, FT_I64), g_ml_struct_fkind.get_or(key, LK_SCALAR))
}

// Pattern bindings are borrowed locals (unless ownership is transferred out of
// a movable droppable enum arm). Alternatives of one pattern write the same
// slots, and a binding never overwrites a shadowed outer local.
fn ml_pat_bind_sym_full(mut ml: MlCtx, mut m: MirMod, sym: i64, v: i64, lk: i64, tk: i64, ft: i64, stype: i64, velem: i64, mark: i64) {
    if mark < 0 || sym <= 0 || sym == SYM_UNDERSCORE { return }
    let prev = ml_loc_find_sym(mut ml, sym)
    if prev >= mark {
        ml_store_slot(mut ml, mut m, ml.loc_slot[prev], ml.loc_mty[prev], ml.loc_vsub[prev], v)
        return
    }
    let kind = if lk == LK_OWNED_STR { LK_STR } else { lk }
    let mt = if stype > 0 { MT_PTR } else { ml_lk_to_mty(kind) }
    let sub = ml_lk_to_vsub(kind)
    let slot = ml_value_slot(mut ml, mut m, mt, sub)
    ml_store_slot(mut ml, mut m, slot, mt, sub, v)
    ml_loc_push_all_sym(mut ml, sym, slot, kind, mt, sub, stype, tk, velem, 0)
    if ml_ftag_is_int(ft) && ft != FT_I64 {
        ml.loc_ftag[ml.loc_ftag.len() - 1] = ft
        ml.fn_has_non_i64_loc = 1
    }
}

fn ml_pat_bind_sym_ft(mut ml: MlCtx, mut m: MirMod, sym: i64, v: i64, lk: i64, tk: i64, ft: i64, mark: i64) {
    ml_pat_bind_sym_full(mut ml, mut m, sym, v, lk, tk, ft, 0, 0, mark)
}

fn ml_pat_bind_sym(mut ml: MlCtx, mut m: MirMod, sym: i64, v: i64, lk: i64, tk: i64, mark: i64) {
    ml_pat_bind_sym_ft(mut ml, mut m, sym, v, lk, tk, FT_I64, mark)
}

// A tuple declaration is irrefutable. Even an identifier which happens to
// name a module constant declares a fresh local here.
fn ml_bind_pat(mut ml: MlCtx, mut m: MirMod, pat: i64, v: i64, tk: i64) {
    if pat < 0 || ml.terminated != 0 { return }
    if g_n_kind[pat] == NK_PAT_IDENT {
        ml_pat_bind_sym(mut ml, mut m, g_n_sym0[pat], v, LK_SCALAR, tk, ml.loc_kind.len())
        return
    }
    if g_n_kind[pat] != NK_PAT_TUPLE { return }
    let tk_s = if tk > 0 { ml_sym_str(ml, tk) } else { "" }
    var i = 0
    while i < ast_clen(pat) {
        let sub = ast_child(pat, i)
        let kind = g_n_kind[sub]
        if kind == NK_PAT_IDENT || kind == NK_PAT_TUPLE {
            let lk = if tk > 0 { ml_tkinds_elem_lk(tk_s, i, LK_SCALAR) } else { LK_SCALAR }
            let sub_tk = if tk > 0 { ml_tkinds_elem_sub(mut ml, tk_s, i) } else { 0 }
            let eft = if tk > 0 && lk == LK_SCALAR { ml_tkinds_elem_ft(tk_s, i) } else { FT_I64 }
            let ft = if lk == LK_FLOAT { FT_F64 } else { FT_I64 }
            let field = ml_emit_field_load(mut ml, mut m, v, i * 8, ft, lk)
            if kind == NK_PAT_TUPLE {
                ml_bind_pat(mut ml, mut m, sub, field, sub_tk)
            } else {
                ml_pat_bind_sym_ft(mut ml, mut m, g_n_sym0[sub], field, lk, sub_tk, eft, ml.loc_kind.len())
            }
        }
        i += 1
    }
}

fn ml_pat_eq(mut ml: MlCtx, mut m: MirMod, v: i64, lk: i64, rhs: i64, rk: i64, yes: i64, no: i64) {
    if lk_is_str(lk) || lk_is_str(rk) {
        let eq = ml_emit_rt_call2(mut ml, mut m, ML_RT_STR_EQ, MT_I64, ml_ensure_ty(mut ml, mut m, v, MT_PTR), ml_ensure_ty(mut ml, mut m, rhs, MT_PTR))
        ml_emit_br(mut ml, mut m, eq, yes, no)
    } else if lk == LK_FLOAT || rk == LK_FLOAT {
        let eq = ml_emit_float_cmp(mut ml, mut m, BOP_EQ, v, lk, rhs, rk)
        ml_emit_br(mut ml, mut m, eq, yes, no)
    } else {
        let a = ml_ensure_ty(mut ml, mut m, v, MT_I64)
        let b = ml_ensure_ty(mut ml, mut m, rhs, MT_I64)
        ml_emit_br_icmp(mut ml, mut m, CC_EQ, a, b, yes, no)
    }
}

// The variant check dominates all payload loads. Niche enums use zero for
// the empty variant. Other nullary variants have an odd immediate tag.
fn ml_pat_variant_sym(mut ml: MlCtx, mut m: MirMod, en_sym: i64, v_sym: i64, v: i64, yes: i64, no: i64) -> i64 {
    let key = ml_pack2(en_sym, v_sym)
    let tag = g_ml_var_tag.get_or(key, 0)
    let word = ml_ensure_ty(mut ml, mut m, v, MT_I64)
    let niche = g_ml_enum_niche.get_or(en_sym, 0)
    if niche != 0 {
        let cc = if tag == 0 { CC_EQ } else { CC_NE }
        ml_emit_br_icmp(mut ml, mut m, cc, word, ml_const_i64(mut ml, mut m, 0), yes, no)
        if niche == 2 { return -1 }
        return 0
    }
    if g_ml_var_arity.get_or(key, 0) == 0 {
        ml_emit_br_icmp(mut ml, mut m, CC_EQ, word, ml_const_i64(mut ml, mut m, (tag << 1) | 1), yes, no)
        return 0
    }
    let check_tag = mir_add_bb(mut m, ml.fid)
    let low = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_AND, MT_I64, 0, low, word, ml_const_i64(mut ml, mut m, 1), -1, 0)
    ml_emit_br_icmp(mut ml, mut m, CC_EQ, low, ml_const_i64(mut ml, mut m, 0), check_tag, no)
    ml_switch_bb(mut ml, check_tag)
    let actual = ml_emit_field_load(mut ml, mut m, word, 0, FT_I64, LK_SCALAR)
    ml_emit_br_icmp(mut ml, mut m, CC_EQ, actual, ml_const_i64(mut ml, mut m, tag), yes, no)
    8
}

// A negative mark requests a pure boolean test without introducing locals.
// Tuple and enum fields are word-sized, including the bit pattern of a float.
fn ml_pat_test_ex(mut ml: MlCtx, mut m: MirMod, pat: i64, v: i64, lk: i64, tk: i64, stype: i64, velem: i64, yes: i64, no: i64, mark: i64) {
    let pk = g_n_kind[pat]
    let n = ast_clen(pat)
    if pk == NK_PAT_WILD {
        ml_emit_jmp(mut ml, mut m, yes)
        return
    }
    if pk == NK_PAT_OR {
        var i = 0
        while i < n {
            let next = if i + 1 < n { mir_add_bb(mut m, ml.fid) } else { no }
            ml_pat_test_ex(mut ml, mut m, ast_child(pat, i), v, lk, tk, stype, velem, yes, next, mark)
            if next != no { ml_switch_bb(mut ml, next) }
            i += 1
        }
        return
    }
    if pk == NK_PAT_RANGE {
        let lo = ml_emit_expr(mut ml, mut m, g_n_i0[pat])
        let hi = ml_emit_expr(mut ml, mut m, g_n_i1[pat])
        let word = ml_ensure_ty(mut ml, mut m, v, MT_I64)
        let upper = mir_add_bb(mut m, ml.fid)
        ml_emit_br_icmp(mut ml, mut m, CC_SGE, word, lo, upper, no)
        ml_switch_bb(mut ml, upper)
        let cc = if g_n_i2[pat] != 0 { CC_SLE } else { CC_SLT }
        ml_emit_br_icmp(mut ml, mut m, cc, word, hi, yes, no)
        return
    }
    if pk == NK_PAT_LIT {
        let lit = g_n_i0[pat]
        let rhs = ml_emit_expr(mut ml, mut m, lit)
        ml_pat_eq(mut ml, mut m, v, lk, rhs, ml_infer_expr_kind(mut ml, lit), yes, no)
        return
    }

    var off = 0
    var variant = -1
    var variant_mod = ml.cur_mod
    if pk == NK_PAT_IDENT || pk == NK_PAT_VARIANT {
        let vsym: i64 = g_n_sym0[pat]
        let full_sym: i64 = if pk == NK_PAT_IDENT { vsym } else { g_n_sym1[pat] }
        var sym: i64 = 0
        if pk == NK_PAT_IDENT {
            let id = ml_resolve_local_sym(mut ml, ml.cur_mod, vsym)
            if id >= 0 && g_n_kind[id] == NK_CONST { sym = ml_mod_mangle_sym(mut ml, ml.res_mod, ml.res_sym) }
        } else {
            sym = ml_resolve_pat_const_sym(mut ml, full_sym, vsym)
        }
        if sym > 0 {
            let cnode = g_ml_const_str_sym.get_or(sym, -1)
            if cnode >= 0 {
                let rhs = ml_const_ast_str0(mut ml, mut m, cnode)
                ml_pat_eq(mut ml, mut m, v, lk, rhs, LK_STR, yes, no)
                return
            }
            if g_ml_const_str_idx.contains(sym) {
                let rhs = ml_const_str(mut ml, mut m, ml_ce_str_get(ml, g_ml_const_str_idx.get_or(sym, 0)))
                ml_pat_eq(mut ml, mut m, v, lk, rhs, LK_STR, yes, no)
                return
            }
            if g_ml_const_i64.contains(sym) {
                let cv = g_ml_const_i64.get_or(sym, 0)
                let ck = g_ml_const_kind.get_or(sym, CE_INT)
                if ck == CE_FLOAT {
                    ml_pat_eq(mut ml, mut m, v, lk, ml_const_f64_bits(mut ml, mut m, cv), LK_FLOAT, yes, no)
                } else {
                    ml_pat_eq(mut ml, mut m, v, lk, ml_const_i64(mut ml, mut m, cv), if ck == CE_BOOL { LK_BOOL } else { LK_SCALAR }, yes, no)
                }
                return
            }
        }
        let scr_en = if stype < 0 { 0 - stype } else { 0 }
        var en_sym: i64 = 0
        if scr_en > 0 && g_ml_var_tag.contains(ml_pack2(scr_en, vsym)) {
            en_sym = scr_en
        } else {
            en_sym = ml_resolve_variant_en_sym(mut ml, vsym, full_sym)
        }
        if en_sym <= 0 {
            if pk == NK_PAT_IDENT {
                ml_pat_bind_sym_full(mut ml, mut m, vsym, v, lk, tk, FT_I64, stype, velem, mark)
                ml_emit_jmp(mut ml, mut m, yes)
            } else {
                let _ = ml_error(mut ml, mut m, pat, str.concat("unknown pattern ", ml_sym_str(ml, full_sym)))
                ml_emit_jmp(mut ml, mut m, no)
            }
            return
        }
        let vkey = ml_pack2(en_sym, vsym)
        if n > g_ml_var_arity.get_or(vkey, 0) {
            let _ = ml_error(mut ml, mut m, pat, "too many fields in variant pattern")
            ml_emit_jmp(mut ml, mut m, no)
            return
        }
        let hit = if n == 0 { yes } else { mir_add_bb(mut m, ml.fid) }
        off = ml_pat_variant_sym(mut ml, mut m, en_sym, vsym, v, hit, no)
        if n == 0 { return }
        ml_switch_bb(mut ml, hit)
        let en = g_ml_enum_decl.get_or(en_sym, -1)
        if en >= 0 {
            variant = ast_child(en, g_ml_var_tag.get_or(vkey, 0))
            variant_mod = g_n_mod[en]
        } else {
            let en2 = mod_resolve_variant_sym(ml.cur_mod, vsym)
            if en2 >= 0 && ml_mod_mangle_sym(mut ml, g_n_mod[en2], g_n_sym0[en2]) == en_sym {
                variant = ast_child(en2, g_ml_var_tag.get_or(vkey, 0))
                variant_mod = g_n_mod[en2]
            }
        }
    }
    let tk_s = if tk > 0 { ml_sym_str(ml, tk) } else { "" }
    var i = 0
    while i < n {
        let sub = ast_child(pat, i)
        if g_n_kind[sub] != NK_PAT_WILD {
            var kind = if tk > 0 { ml_tkinds_elem_lk(tk_s, i, LK_SCALAR) } else { LK_SCALAR }
            var nested: i64 = if tk > 0 { ml_tkinds_elem_sub(mut ml, tk_s, i) } else { 0 }
            var fstype: i64 = 0
            var fve: i64 = 0
            if variant >= 0 {
                let ty = g_n_i0[ast_child(variant, i)]
                kind = ml_infer_type_node_kind(mut ml, ty)
                nested = ml_encode_tuple_type_kinds(mut ml, ty)
                fstype = ml_resolve_type_tag_in(mut ml, ty, variant_mod)
                fve = ml_velem_from_type_in(mut ml, ty, variant_mod)
            }
            let ft = if kind == LK_FLOAT { FT_F64 } else { FT_I64 }
            let field = if off < 0 {
                ml_ensure_ty(mut ml, mut m, v, if fstype > 0 { MT_PTR } else { ml_lk_to_mty(kind) })
            } else {
                ml_emit_field_load(mut ml, mut m, v, off + i * 8, ft, kind)
            }
            let next = if i + 1 == n { yes } else { mir_add_bb(mut m, ml.fid) }
            ml_pat_test_ex(mut ml, mut m, sub, field, kind, nested, fstype, fve, next, no, mark)
            if next == yes { return }
            ml_switch_bb(mut ml, next)
        }
        i += 1
    }
    ml_emit_jmp(mut ml, mut m, yes)
}

fn ml_pat_test(mut ml: MlCtx, mut m: MirMod, pat: i64, v: i64, lk: i64, tk: i64, yes: i64, no: i64, mark: i64) {
    ml_pat_test_ex(mut ml, mut m, pat, v, lk, tk, 0, 0, yes, no, mark)
}

// Enter the true block with bindings visible. The enclosing if/while restores
// its mark before lowering the other branch. A conjunction also exposes
// bindings from the left operand while evaluating the right operand.
fn ml_emit_condition(mut ml: MlCtx, mut m: MirMod, cond: i64, yes: i64, no: i64) {
    if g_n_kind[cond] == NK_BINARY && g_n_i0[cond] == BOP_AND {
        let rhs = mir_add_bb(mut m, ml.fid)
        ml_emit_condition(mut ml, mut m, g_n_i1[cond], rhs, no)
        if ml.terminated == 0 { ml_emit_condition(mut ml, mut m, g_n_i2[cond], yes, no) }
        return
    }
    if g_n_kind[cond] == NK_IS {
        let scr = g_n_i0[cond]
        let lk = ml_infer_expr_kind(mut ml, scr)
        let tk = ml_infer_expr_tkinds(mut ml, scr)
        let sst = ml_infer_expr_type_tag(mut ml, scr)
        let sve = ml_infer_expr_velem(mut ml, scr)
        let v = ml_emit_expr(mut ml, mut m, scr)
        if ml.terminated != 0 { return }
        ml_pat_test_ex(mut ml, mut m, g_n_i1[cond], v, lk, tk, sst, sve, yes, no, ml.loc_kind.len())
    } else {
        let v = ml_emit_expr(mut ml, mut m, cond)
        if ml.terminated != 0 { return }
        ml_emit_br(mut ml, mut m, v, yes, no)
    }
    ml_switch_bb(mut ml, yes)
}

fn ml_tail_path_sym(e: i64) -> i64 {
    if e < 0 { return 0 }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH { return g_n_sym0[e] }
    if k == NK_BLOCK { return ml_tail_path_sym(g_n_i0[e]) }
    if k == NK_UNARY && g_n_i0[e] == UOP_TAKE { return ml_tail_path_sym(g_n_i1[e]) }
    0
}

fn ml_expr_diverges(e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_RETURN || k == NK_THROW || k == NK_BREAK || k == NK_CONTINUE || k == NK_LOOP { return true }
    if k == NK_CALL {
        let cal = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let cs = g_n_sym0[cal]
            let cn = sym_str(cs)
            if str.eq(cn, "panic") || str.eq(cn, "unreachable") || str.eq(cn, "todo") { return true }
        }
        return false
    }
    if k == NK_BLOCK {
        if g_n_i0[e] >= 0 && ml_expr_diverges(g_n_i0[e]) { return true }
        let n = ast_clen(e)
        if n > 0 {
            let last = ast_child(e, n - 1)
            let lk = g_n_kind[last]
            if lk == NK_STMT_EXPR { return ml_expr_diverges(g_n_i0[last]) }
            if lk == NK_STMT_ASSERT && g_n_i0[last] >= 0 && g_n_kind[g_n_i0[last]] == NK_LIT_BOOL && g_n_i0[g_n_i0[last]] == 0 {
                return true
            }
        }
    }
    false
}

fn ml_expr_escapes_sym(ml: MlCtx, e: i64, sym: i64, tail_escapes: bool) -> bool {
    if e < 0 || sym <= 0 { return false }
    if tail_escapes && ml_tail_path_sym(e) == sym { return true }
    let k: i64 = g_n_kind[e]
    if k == NK_RETURN { return ml_tail_path_sym(g_n_i0[e]) == sym }
    if k == NK_UNARY {
        if g_n_i0[e] == UOP_TAKE && g_n_i1[e] >= 0 && g_n_kind[g_n_i1[e]] == NK_PATH && g_n_sym0[g_n_i1[e]] == sym {
            return true
        }
        return ml_expr_escapes_sym(ml, g_n_i1[e], sym, false)
    }
    if k == NK_BLOCK {
        var i: i64 = 0
        while i < ast_clen(e) {
            let st = ast_child(e, i)
            let sk = g_n_kind[st]
            if (sk == NK_STMT_LET || sk == NK_STMT_VAR) && g_n_sym0[st] == sym {
                return ml_expr_escapes_sym(ml, g_n_i1[st], sym, false)
            }
            if ml_expr_escapes_sym(ml, st, sym, false) { return true }
            i += 1
        }
        return ml_expr_escapes_sym(ml, g_n_i0[e], sym, tail_escapes)
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_TRY || k == NK_HANDLE || k == NK_WITH {
        return ml_expr_escapes_sym(ml, g_n_i0[e], sym, false)
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        return ml_expr_escapes_sym(ml, g_n_i1[e], sym, false)
    }
    if k == NK_STRUCT_LIT {
        var i: i64 = 0
        while i < ast_clen(e) {
            let val = g_n_i0[ast_child(e, i)]
            if val >= 0 && g_n_kind[val] == NK_PATH && g_n_sym0[val] == sym { return true }
            if ml_expr_escapes_sym(ml, val, sym, false) { return true }
            i += 1
        }
        return false
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        let cal = g_n_i0[e]
        if k == NK_METHOD_CALL && cal >= 0 && g_n_kind[cal] == NK_PATH && g_n_sym0[cal] == sym && g_ml_take_self_mths.contains(g_n_sym0[e]) {
            return true
        }
        var is_ctor = false
        if k == NK_METHOD_CALL {
            let fc = ml_sym_first(ml, g_n_sym0[e])
            if fc >= 65 && fc <= 90 { is_ctor = true }
        } else if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let fc = ml_sym_first(ml, g_n_sym0[cal])
            if fc >= 65 && fc <= 90 { is_ctor = true }
        }
        if ml_expr_escapes_sym(ml, cal, sym, false) { return true }
        var i: i64 = 0
        while i < ast_clen(e) {
            let arg = ast_child(e, i)
            let av = g_n_i0[arg]
            if (is_ctor || g_n_i1[arg] == PM_TAKE) && av >= 0 && g_n_kind[av] == NK_PATH && g_n_sym0[av] == sym {
                return true
            }
            if ml_expr_escapes_sym(ml, av, sym, false) { return true }
            i += 1
        }
        return false
    }
    if k == NK_ASSIGN {
        if g_n_i0[e] == AOP_ASSIGN && g_n_i1[e] >= 0 && g_n_kind[g_n_i1[e]] == NK_FIELD_ACCESS &&
            g_n_i2[e] >= 0 && g_n_kind[g_n_i2[e]] == NK_PATH && g_n_sym0[g_n_i2[e]] == sym
        {
            return true
        }
        return ml_expr_escapes_sym(ml, g_n_i1[e], sym, false) || ml_expr_escapes_sym(ml, g_n_i2[e], sym, false)
    }
    if k == NK_IF {
        return ml_expr_escapes_sym(ml, g_n_i0[e], sym, false) ||
            ml_expr_escapes_sym(ml, g_n_i1[e], sym, tail_escapes) ||
            ml_expr_escapes_sym(ml, g_n_i2[e], sym, tail_escapes)
    }
    if k == NK_MATCH {
        if ml_expr_escapes_sym(ml, g_n_i0[e], sym, false) { return true }
        var i: i64 = 0
        while i < ast_clen(e) {
            let arm = ast_child(e, i)
            if ml_expr_escapes_sym(ml, g_n_i1[arm], sym, false) || ml_expr_escapes_sym(ml, g_n_i2[arm], sym, tail_escapes) {
                return true
            }
            i += 1
        }
        return false
    }
    if k == NK_WHILE || k == NK_FOR {
        return ml_expr_escapes_sym(ml, g_n_i0[e], sym, false) || ml_expr_escapes_sym(ml, g_n_i1[e], sym, false)
    }
    if k == NK_LOOP { return ml_expr_escapes_sym(ml, g_n_i0[e], sym, false) }
    false
}

fn ml_emit_match(mut ml: MlCtx, mut m: MirMod, e: i64) -> i64 {
    let scr = g_n_i0[e]
    let lk = ml_infer_expr_kind(mut ml, scr)
    let scr_owned = ml.infer_owned
    let owned_str = scr_owned != 0 && lk == LK_OWNED_STR
    let tk = ml_infer_expr_tkinds(mut ml, scr)
    let sst = ml_infer_expr_type_tag(mut ml, scr)
    let sve = ml_infer_expr_velem(mut ml, scr)
    let scr_en = if sst < 0 { 0 - sst } else { 0 }
    let scr_edrop = if scr_en > 0 { ml_enum_drop_sym_id(scr_en) } else { 0 }
    let owned_enum = scr_owned != 0 && scr_edrop > 0
    var scr_movable = owned_enum
    if !scr_movable && scr_edrop > 0 && scr >= 0 && g_n_kind[scr] == NK_PATH {
        let ssym = g_n_sym0[scr]
        var di: i64 = ml.drop_kind.len() - 1
        while di >= ml.drop_base {
            if ml.drop_sym[di] == ssym && ml.drop_kind[di] == LK_ENUM_DROP {
                scr_movable = true
                break
            }
            di -= 1
        }
    }
    let v = ml_emit_expr(mut ml, mut m, scr)
    if ml.terminated != 0 { return -1 }
    var scr_tmp_slot: i64 = -1
    if owned_enum {
        scr_tmp_slot = ml_value_slot(mut ml, mut m, MT_I64, 0)
        ml_store_slot(mut ml, mut m, scr_tmp_slot, MT_I64, 0, ml_ensure_ty(mut ml, mut m, v, MT_I64))
    }
    let kind = ml_infer_expr_kind(mut ml, e)
    let match_res_owned = ml.infer_owned != 0
    let mt = ml_lk_to_mty(kind)
    let sub = ml_lk_to_vsub(kind)
    let slot = ml_value_slot(mut ml, mut m, mt, sub)
    let done = mir_add_bb(mut m, ml.fid)
    let mark = ml.loc_kind.len()
    let dm_base = ml.drop_kind.len()
    var i = 0
    while i < ast_clen(e) {
        let arm = ast_child(e, i)
        let pat = g_n_i0[arm]
        let guard = g_n_i1[arm]
        let arm_body = g_n_i2[arm]
        let hit = mir_add_bb(mut m, ml.fid)
        let next = mir_add_bb(mut m, ml.fid)
        ml_pat_test_ex(mut ml, mut m, pat, v, lk, tk, sst, sve, hit, next, mark)
        ml_switch_bb(mut ml, hit)
        if guard >= 0 {
            let body = mir_add_bb(mut m, ml.fid)
            ml_emit_condition(mut ml, mut m, guard, body, next)
        }
        if ml.terminated == 0 {
            // Transfer ownership of escaping payload bindings from movable droppable enums
            // into arm-scoped drop slots (zeroing the source field/slot to prevent double-free).
            if scr_movable && pat >= 0 && g_n_kind[pat] == NK_PAT_VARIANT && ast_clen(pat) > 0 {
                let vsym: i64 = g_n_sym0[pat]
                let en_sym = if g_ml_var_tag.contains(ml_pack2(scr_en, vsym)) { scr_en } else { ml_resolve_variant_en_sym(mut ml, vsym, g_n_sym1[pat]) }
                if en_sym > 0 {
                    let niche = g_ml_enum_niche.get_or(en_sym, 0)
                    let off = if niche == 2 { -1 } else if niche == 1 { 0 } else { 8 }
                    var pi: i64 = 0
                    let pn = ast_clen(pat)
                    while pi < pn {
                        let psub = ast_child(pat, pi)
                        if g_n_kind[psub] == NK_PAT_IDENT {
                            let bsym = g_n_sym0[psub]
                            let bli = if bsym > 0 && bsym != SYM_UNDERSCORE { ml_loc_find_sym(mut ml, bsym) } else { -1 }
                            if bli >= mark {
                                let blk = ml.loc_kind[bli]
                                let bst = ml.loc_stype[bli]
                                let b_sdrop = if bst > 0 { ml_struct_drop_sym_id(mut ml, bst) } else { 0 }
                                let b_edrop = if bst < 0 { ml_enum_drop_sym_id(0 - bst) } else { 0 }
                                let b_bdrop = if b_sdrop == 0 && b_edrop == 0 && blk != LK_OWNED_STR { ml_drop_sym_id(blk) } else { 0 }
                                if (b_sdrop > 0 || b_edrop > 0 || b_bdrop > 0) && ml_expr_escapes_sym(ml, arm_body, bsym, match_res_owned) {
                                    if off < 0 {
                                        if scr_tmp_slot >= 0 {
                                            ml_store_slot(mut ml, mut m, scr_tmp_slot, MT_I64, 0, ml_const_i64(mut ml, mut m, 0))
                                        } else if scr >= 0 && g_n_kind[scr] == NK_PATH {
                                            ml_null_local_drop_slot(mut ml, mut m, g_n_sym0[scr])
                                        }
                                    } else {
                                        ml_emit_field_store(mut ml, mut m, v, off + pi * 8, FT_I64, ml_const_i64(mut ml, mut m, 0))
                                    }
                                    if b_sdrop > 0 {
                                        ml_drop_push_ex(mut ml, bsym, LK_STRUCT_DROP, ml.loc_slot[bli], b_sdrop, -1, 1)
                                    } else if b_edrop > 0 {
                                        ml_drop_push_ex(mut ml, bsym, LK_ENUM_DROP, ml.loc_slot[bli], b_edrop, -1, 1)
                                    } else {
                                        ml_drop_push_ex(mut ml, bsym, blk, ml.loc_slot[bli], 0, -1, 1)
                                    }
                                }
                            }
                        }
                        pi += 1
                    }
                }
            }
            let value = ml_emit_expr(mut ml, mut m, arm_body)
            if ml.terminated == 0 {
                let arm_skip = if match_res_owned { ml_tail_path_sym(arm_body) } else { 0 }
                if ml.drop_kind.len() > dm_base {
                    ml_emit_drops_from_sym(mut ml, mut m, dm_base, arm_skip)
                }
                if arm_skip > 0 {
                    ml_null_local_drop_slot(mut ml, mut m, arm_skip)
                }
                ml_store_slot(mut ml, mut m, slot, mt, sub, value)
                ml_emit_jmp(mut ml, mut m, done)
            }
        }
        ml_drop_truncate(mut ml, dm_base)
        ml_loc_truncate(mut ml, mark)
        ml_switch_bb(mut ml, next)
        i += 1
    }
    // Match expressions without a matching arm evaluate to zero.
    ml_store_slot(mut ml, mut m, slot, mt, sub, ml_zero_val(mut ml, mut m, mt, sub))
    ml_emit_jmp(mut ml, mut m, done)
    ml_switch_bb(mut ml, done)
    if owned_str {
        let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_STR_FREE, MT_VOID, v)
    } else if owned_enum && scr_tmp_slot >= 0 {
        ml_emit_drop_one_sym(mut ml, mut m, LK_ENUM_DROP, scr_tmp_slot, scr_edrop)
    }
    ml_load_slot(mut ml, mut m, slot, mt, sub)
}

fn ml_emit_catch(mut ml: MlCtx, mut m: MirMod, e: i64) -> i64 {
    let handler_bb = mir_add_bb(mut m, ml.fid)
    let err = ml_alloc_typed_slot(mut ml, mut m, MT_I64)
    ml.catch_bb.push(handler_bb)
    ml.catch_eslot.push(err)
    ml.catch_dmark.push(ml.drop_kind.len())
    ml.catch_defmark.push(ml.defer_expr.len())
    ml.catch_type.push(ML_NO_THROW)
    let value = ml_emit_expr(mut ml, mut m, g_n_i0[e])
    // Restore the enclosing handler before lowering a possible rethrow.
    let err_type = ml.catch_type.pop()
    let _ = ml.catch_defmark.pop()
    let _ = ml.catch_dmark.pop()
    let _ = ml.catch_eslot.pop()
    let _ = ml.catch_bb.pop()
    if err_type == ML_NO_THROW {
        mir_mark_bb_dead(mut m, handler_bb)
        return value
    }
    let success = ml.terminated == 0
    let kind = ml_infer_expr_kind(mut ml, e)
    let mt = ml_lk_to_mty(kind)
    let sub = ml_lk_to_vsub(kind)
    var slot = -1
    var done = -1
    if success {
        slot = ml_value_slot(mut ml, mut m, mt, sub)
        done = mir_add_bb(mut m, ml.fid)
        ml_store_slot(mut ml, mut m, slot, mt, sub, value)
        ml_emit_jmp(mut ml, mut m, done)
    }
    ml_switch_bb(mut ml, handler_bb)
    let mark = ml.loc_kind.len()
    let nsym: i64 = g_n_sym0[e]
    if nsym > 0 && nsym != SYM_UNDERSCORE {
        let mid = if err_type >= 0 { g_n_mod[err_type] } else { ml.cur_mod }
        let kind = ml_infer_type_node_kind(mut ml, err_type)
        let st = ml_resolve_type_tag_in(mut ml, err_type, mid)
        ml_loc_push_sym(mut ml, nsym, err, kind, st)
    }
    let fallback = ml_emit_expr(mut ml, mut m, g_n_i1[e])
    ml_loc_truncate(mut ml, mark)
    if !success { return fallback }
    ml_store_slot(mut ml, mut m, slot, mt, sub, fallback)
    ml_emit_jmp(mut ml, mut m, done)
    ml_switch_bb(mut ml, done)
    ml_load_slot(mut ml, mut m, slot, mt, sub)
}

fn ml_emit_cap_csv_arg(mut ml: MlCtx, mut m: MirMod, h: i64) -> i64 {
    if ast_clen(h) == 0 { return ml_const_str(mut ml, mut m, "") }
    let a0 = g_n_i0[ast_child(h, 0)]
    if a0 >= 0 && g_n_kind[a0] == NK_ARRAY_LIT {
        var sb = StringBuilder.with_capacity(64)
        var j: i64 = 0
        while j < ast_clen(a0) {
            let el = ast_child(a0, j)
            if j > 0 { sb.push_byte(44) }
            if el >= 0 && g_n_kind[el] == NK_LIT_STR { sb.push_str(ast_str0(el)) }
            j += 1
        }
        return ml_const_str(mut ml, mut m, sb.finish())
    }
    ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, a0), MT_PTR)
}

fn ml_emit_with(mut ml: MlCtx, mut m: MirMod, e: i64) -> i64 {
    let depth = ml.arena_depth
    var sim = 0
    var mt_cnt = 0
    var env_cap = 0
    var proc_cap = 0
    var net_cap = 0
    var i = 0
    while i < ast_clen(e) && ml.terminated == 0 {
        let h = ast_child(e, i)
        let r = g_n_i0[h]
        if g_n_kind[h] == NK_METHOD_CALL && r >= 0 && g_n_kind[r] == NK_PATH {
            let rsym: i64 = g_n_sym0[r]
            if rsym == SYM_ARENA {
                let _ = ml_emit_rt_call0(mut ml, mut m, ML_RT_ARENA_PUSH, MT_VOID)
                ml.arena_depth += 1
            } else if rsym == SYM_SIM || (rsym == SYM_TASK && g_n_sym0[h] == SYM_DETERMINISTIC) {
                let seed = if ast_clen(h) > 0 { ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(h, 0)]) } else { ml_const_i64(mut ml, mut m, 0) }
                if ml.terminated == 0 {
                    let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_SIM_ENTER, MT_VOID, seed)
                    sim += 1
                }
            } else if rsym == SYM_TASK && g_n_sym0[h] == SYM_MULTI_THREAD {
                let _ = ml_emit_rt_call0(mut ml, mut m, ML_RT_MT_ENTER, MT_VOID)
                mt_cnt += 1
            } else {
                let rn = ml_sym_str(ml, rsym)
                let mn = ml_sym_str(ml, g_n_sym0[h])
                if str.eq(rn, "env") && str.eq(mn, "allow_keys") {
                    let csv = ml_emit_cap_csv_arg(mut ml, mut m, h)
                    let _ = ml_emit_rt_call1(mut ml, mut m, ml_intern_local(mut ml, "grace_cap_env_push"), MT_VOID, csv)
                    env_cap += 1
                } else if str.eq(rn, "proc") && str.eq(mn, "allow_bins") {
                    let csv = ml_emit_cap_csv_arg(mut ml, mut m, h)
                    let _ = ml_emit_rt_call1(mut ml, mut m, ml_intern_local(mut ml, "grace_cap_proc_push"), MT_VOID, csv)
                    proc_cap += 1
                } else if str.eq(rn, "net") && str.eq(mn, "allow_hosts") {
                    let csv = ml_emit_cap_csv_arg(mut ml, mut m, h)
                    let _ = ml_emit_rt_call1(mut ml, mut m, ml_intern_local(mut ml, "grace_cap_net_push"), MT_VOID, csv)
                    net_cap += 1
                }
            }
        }
        i += 1
    }
    let v = ml_emit_expr(mut ml, mut m, g_n_i0[e])
    ml_emit_arena_pops(mut ml, mut m, ml.arena_depth - depth)
    ml.arena_depth = depth
    while net_cap > 0 && ml.terminated == 0 {
        let _ = ml_emit_rt_call0(mut ml, mut m, ml_intern_local(mut ml, "grace_cap_net_pop"), MT_VOID)
        net_cap -= 1
    }
    while proc_cap > 0 && ml.terminated == 0 {
        let _ = ml_emit_rt_call0(mut ml, mut m, ml_intern_local(mut ml, "grace_cap_proc_pop"), MT_VOID)
        proc_cap -= 1
    }
    while env_cap > 0 && ml.terminated == 0 {
        let _ = ml_emit_rt_call0(mut ml, mut m, ml_intern_local(mut ml, "grace_cap_env_pop"), MT_VOID)
        env_cap -= 1
    }
    while mt_cnt > 0 && ml.terminated == 0 {
        let _ = ml_emit_rt_call0(mut ml, mut m, ML_RT_MT_LEAVE, MT_VOID)
        mt_cnt -= 1
    }
    while sim > 0 && ml.terminated == 0 {
        let _ = ml_emit_rt_call0(mut ml, mut m, ML_RT_SIM_LEAVE, MT_VOID)
        sim -= 1
    }
    v
}

fn ml_emit_pattern_expr(mut ml: MlCtx, mut m: MirMod, e: i64) -> i64 {
    let k = g_n_kind[e]
    if k == NK_MATCH { return ml_emit_match(mut ml, mut m, e) }
    if k == NK_CATCH { return ml_emit_catch(mut ml, mut m, e) }
    if k == NK_WITH { return ml_emit_with(mut ml, mut m, e) }
    if k == NK_HANDLE { return ml_emit_expr(mut ml, mut m, g_n_i0[e]) }
    let mark = ml.loc_kind.len()
    let yes = mir_add_bb(mut m, ml.fid)
    let no = mir_add_bb(mut m, ml.fid)
    let done = mir_add_bb(mut m, ml.fid)
    let slot = ml_alloc_typed_slot(mut ml, mut m, MT_BOOL)
    ml_emit_condition(mut ml, mut m, e, yes, no)
    ml_loc_truncate(mut ml, mark)
    if ml.terminated != 0 { return -1 }
    ml_store_slot(mut ml, mut m, slot, MT_BOOL, 0, ml_const_bool(mut ml, mut m, 1))
    ml_emit_jmp(mut ml, mut m, done)
    ml_switch_bb(mut ml, no)
    ml_store_slot(mut ml, mut m, slot, MT_BOOL, 0, ml_const_bool(mut ml, mut m, 0))
    ml_emit_jmp(mut ml, mut m, done)
    ml_switch_bb(mut ml, done)
    ml_load_slot(mut ml, mut m, slot, MT_BOOL, 0)
}

fn ml_emit_coalesce_opt(mut ml: MlCtx, mut m: MirMod, l_en: i64, opt_v: i64, rhs: i64) -> i64 {
    let ed = g_ml_enum_decl.get_or(l_en, -1)
    let v1 = ast_child(ed, 1)
    let fty: i64 = g_n_i0[ast_child(v1, 0)]
    let p_lk = ml_infer_type_node_kind(mut ml, fty)
    let p_st = ml_resolve_type_tag_in(mut ml, fty, g_n_mod[ed])
    let p_ft = ml_ftag_from_type_node(mut ml, fty)
    let mt = if p_st > 0 { MT_PTR } else { ml_lk_to_mty(p_lk) }
    let niche = g_ml_enum_niche.get_or(l_en, 0)
    let some_bb = mir_add_bb(mut m, ml.fid)
    let none_bb = mir_add_bb(mut m, ml.fid)
    let end_bb = mir_add_bb(mut m, ml.fid)
    let slot = ml_alloc_typed_slot(mut ml, mut m, mt)
    let zero = ml_const_i64(mut ml, mut m, 0)
    let opt_i = ml_ensure_ty(mut ml, mut m, opt_v, MT_I64)
    if niche == 2 || niche == 1 {
        ml_emit_br_icmp(mut ml, mut m, CC_NE, opt_i, zero, some_bb, none_bb)
    } else {
        let tag_v = ml_emit_field_load(mut ml, mut m, opt_v, 0, FT_I64, LK_SCALAR)
        ml_emit_br_icmp(mut ml, mut m, CC_NE, tag_v, zero, some_bb, none_bb)
    }
    ml_switch_bb(mut ml, some_bb)
    var val = -1
    if niche == 2 {
        val = ml_ensure_ty(mut ml, mut m, opt_v, mt)
    } else if niche == 1 {
        val = ml_emit_field_load(mut ml, mut m, opt_v, 0, p_ft, p_lk)
        let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_FREE, MT_VOID, ml_ensure_ty(mut ml, mut m, opt_v, MT_PTR))
    } else {
        val = ml_emit_field_load(mut ml, mut m, opt_v, 8, p_ft, p_lk)
        let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_FREE, MT_VOID, ml_ensure_ty(mut ml, mut m, opt_v, MT_PTR))
    }
    ml_store_slot(mut ml, mut m, slot, mt, 0, ml_ensure_ty(mut ml, mut m, val, mt))
    ml_emit_jmp(mut ml, mut m, end_bb)
    ml_switch_bb(mut ml, none_bb)
    let rv = ml_emit_expr(mut ml, mut m, rhs)
    if ml.terminated == 0 {
        ml_store_slot(mut ml, mut m, slot, mt, 0, ml_ensure_ty(mut ml, mut m, rv, mt))
        ml_emit_jmp(mut ml, mut m, end_bb)
    }
    ml_switch_bb(mut ml, end_bb)
    ml_load_slot(mut ml, mut m, slot, mt, 0)
}

fn ml_short_circuit(mut ml: MlCtx, mut m: MirMod, op: i64, l: i64, lk: i64, rhs: i64) -> i64 {
    let fb = mir_add_bb(mut m, ml.fid)
    let end = mir_add_bb(mut m, ml.fid)
    let mt = if op == BOP_COALESCE { m.vreg_ty[l] } else { MT_BOOL }
    let slot = ml_alloc_typed_slot(mut ml, mut m, mt)
    ml_store_slot(mut ml, mut m, slot, mt, 0, l)
    if op == BOP_COALESCE && lk_is_str(lk) {
        let probe = mir_add_bb(mut m, ml.fid)
        ml_emit_br(mut ml, mut m, l, probe, fb)
        ml_switch_bb(mut ml, probe)
        ml_emit_br(mut ml, mut m, ml_emit_field_load(mut ml, mut m, l, 0, FT_U8, LK_SCALAR), end, fb)
    } else { ml_emit_br(mut ml, mut m, l, end, fb) }
    ml_switch_bb(mut ml, fb)
    let r = ml_emit_expr(mut ml, mut m, rhs)
    ml_store_slot(mut ml, mut m, slot, mt, 0, r)
    ml_emit_jmp(mut ml, mut m, end)
    ml_switch_bb(mut ml, end)
    ml_load_slot(mut ml, mut m, slot, mt, 0)
}

fn ml_bin_value_ft(mut ml: MlCtx, mut m: MirMod, e: i64, op: i64, lhs: i64, lk: i64, rhs: i64, rk: i64, ft: i64) -> i64 {
    let cmp = op >= BOP_EQ && op <= BOP_GE
    if op == BOP_ADD && lk_is_str(lk) != lk_is_str(rk) {
        return ml_error(mut ml, mut m, e, "string addition requires two string operands")
    }
    if lk_is_simd(lk) || lk_is_simd(rk) {
        let sk = if lk_is_simd(lk) { lk } else { rk }
        let l = if lk_is_simd(lk) { lhs } else { ml_emit_simd_splat(mut ml, mut m, sk, lhs) }
        let r = if lk_is_simd(rk) { rhs } else { ml_emit_simd_splat(mut ml, mut m, sk, rhs) }
        var mop = "add"
        if op == BOP_SUB { mop = "sub" }
        else if op == BOP_MUL { mop = "mul" }
        else if op == BOP_DIV { mop = "div" }
        else if op == BOP_BITAND { mop = "and" }
        else if op == BOP_BITOR { mop = "or" }
        else if op == BOP_BITXOR { mop = "xor" }
        else if op == BOP_SHL { mop = "shl" }
        else if op == BOP_SHR { mop = "shr" }
        else if op == BOP_EQ { mop = "eq" }
        else if op == BOP_NE { mop = "ne" }
        else if op == BOP_LT { mop = "lt" }
        else if op == BOP_LE { mop = "le" }
        else if op == BOP_GT { mop = "gt" }
        else if op == BOP_GE { mop = "ge" }
        else if op != BOP_ADD { return ml_error(mut ml, mut m, e, "unsupported SIMD operation") }
        return ml_emit_simd_binary(mut ml, mut m, sk, mop, l, r)
    }
    if lk == LK_FLOAT || rk == LK_FLOAT {
        if cmp { return ml_emit_float_cmp(mut ml, mut m, op, lhs, lk, rhs, rk) }
        if op <= BOP_DIV { return ml_emit_float_arith(mut ml, mut m, op, lhs, lk, rhs, rk) }
    }
    var a = lhs
    var b = rhs
    var use_unsigned = ml_ftag_is_unsigned(ft)
    if lk_is_str(lk) && lk_is_str(rk) {
        if op == BOP_ADD { return ml_emit_rt_call2(mut ml, mut m, ML_RT_STR_CONCAT, MT_PTR, lhs, rhs) }
        if cmp {
            a = ml_emit_rt_call2(mut ml, mut m, ML_RT_STR_CMP, MT_I64, lhs, rhs)
            b = ml_const_i64(mut ml, mut m, 0)
            use_unsigned = false
        }
    }
    if !cmp { return ml_emit_compound_op_ft(mut ml, mut m, op + 1, a, b, ast_span_key(e), ft) }
    var cc = CC_EQ
    if op == BOP_NE { cc = CC_NE }
    else if op == BOP_LT { cc = if use_unsigned { CC_ULT } else { CC_SLT } }
    else if op == BOP_LE { cc = if use_unsigned { CC_ULE } else { CC_SLE } }
    else if op == BOP_GT { cc = if use_unsigned { CC_UGT } else { CC_SGT } }
    else if op == BOP_GE { cc = if use_unsigned { CC_UGE } else { CC_SGE } }
    let v = mir_new_vreg(mut m, MT_BOOL)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, cc, v, a, b, -1, 0)
    v
}

fn ml_bin_value(mut ml: MlCtx, mut m: MirMod, e: i64, op: i64, lhs: i64, lk: i64, rhs: i64, rk: i64) -> i64 {
    ml_bin_value_ft(mut ml, mut m, e, op, lhs, lk, rhs, rk, FT_I64)
}

fn ml_emit_proved_byte(mut ml: MlCtx, mut m: MirMod, base: i64, idx: i64) -> i64 {
    let bv = ml_emit_expr(mut ml, mut m, base)
    let iv = ml_emit_expr(mut ml, mut m, idx)
    let dst = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD_IDX, MT_I64, MW_U8, dst, bv, iv, 1, 0)
    ml.elided_bounds += 1
    dst
}

fn ml_indexed(mut ml: MlCtx, mut m: MirMod, e: i64, aop: i64, val: i64, rk: i64) -> i64 {
    let base = g_n_i0[e]
    let idx = g_n_i1[e]
    let casym = ml_resolve_const_arr_sym(mut ml, base)
    if casym > 0 {
        if aop != 0 { return ml_error(mut ml, mut m, e, "cannot mutate immutable `const` array") }
        let iv = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, idx), MT_I64)
        if ml.terminated != 0 { return -1 }
        let alen = g_ml_const_arr_len.get_or(casym, 0)
        let aft = g_ml_const_arr_ftag.get_or(casym, FT_I64)
        let esz = ml_ftag_size(aft)
        if g_proved_bounds.contains(ast_span_key(e)) {
            ml.elided_bounds += 1
        } else {
            let ok_bb = mir_add_bb(mut m, ml.fid)
            let oob_bb = mir_add_bb(mut m, ml.fid)
            ml_emit_br_icmp(mut ml, mut m, CC_ULT, iv, ml_const_i64(mut ml, mut m, alen), ok_bb, oob_bb)
            ml_switch_bb(mut ml, oob_bb)
            ml_emit_trap_oob(mut ml, mut m)
            ml_switch_bb(mut ml, ok_bb)
        }
        let bp = ml_emit_const_arr_ptr(mut ml, mut m, casym)
        let ep = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, bp, iv, esz, 0)
        return ml_emit_field_load(mut ml, mut m, ep, 0, aft, ml_ftag_to_lk(aft))
    }
    let afkey = ml_resolve_inline_arr_field(mut ml, base)
    if afkey != 0 {
        let ep = ml_emit_inline_arr_elem_ptr(mut ml, mut m, e, base, idx, afkey)
        if ml.terminated != 0 { return -1 }
        let aft = g_ml_struct_f_arr_ftag.get_or(afkey, FT_I64)
        if aft < 0 {
            if aop == 0 { return ep }
            let esz = g_ml_struct_size.get_or(0 - aft, 8)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_MEMCPY, MT_VOID, 0, -1, ep, ml_ensure_ty(mut ml, mut m, val, MT_PTR), ml_const_i64(mut ml, mut m, esz), 0)
            return ml_const_i64(mut ml, mut m, 0)
        }
        let elk = g_ml_struct_f_arr_lk.get_or(afkey, ml_ftag_to_lk(aft))
        var fv = val
        if aop != AOP_ASSIGN {
            let cur = ml_emit_field_load(mut ml, mut m, ep, 0, aft, elk)
            if aop == 0 { return cur }
            let ift = if ml_ftag_is_int(aft) { aft } else { FT_I64 }
            fv = ml_bin_value_ft(mut ml, mut m, e, aop - 1, cur, elk, val, rk, ift)
        }
        ml_emit_field_store(mut ml, mut m, ep, 0, aft, fv)
        return ml_const_i64(mut ml, mut m, 0)
    }
    let bk = ml_infer_expr_kind(mut ml, base)
    if aop == 0 && idx >= 0 && g_n_kind[idx] == NK_RANGE {
        let bv = ml_emit_expr(mut ml, mut m, base)
        let lo = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i0[idx]), MT_I64)
        var hi = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, g_n_i1[idx]), MT_I64)
        if g_n_i2[idx] != 0 {
            hi = ml_emit_arith_op(mut ml, mut m, BOP_ADD, hi, ml_const_i64(mut ml, mut m, 1))
        }
        if ml.terminated != 0 { return -1 }
        if lk_is_str(bk) {
            return ml_emit_rt_call3(mut ml, mut m, ml_intern_local(mut ml, "grace_str_slice"), MT_PTR, bv, lo, hi)
        }
        if lk_is_bytes(bk) {
            let slen = ml_emit_arith_op(mut ml, mut m, BOP_SUB, hi, lo)
            return ml_emit_rt_call3(mut ml, mut m, ml_intern_local(mut ml, "grace_bytes_slice_copy"), MT_PTR, bv, lo, slen)
        }
        let bst = ml_infer_expr_stype(mut ml, base)
        if bst > 0 {
            let sfn = g_ml_impl_mth.get_or(ml_pack2(bst, SYM_SLICE), 0)
            if sfn > 0 && g_ml_defined_fns.contains(sfn) {
                ml.call_args.clear()
                ml.call_args.push(bv); ml.call_args.push(lo); ml.call_args.push(hi)
                return ml_emit_direct_fn_call_sym(mut ml, mut m, sfn, ml.call_args)
            }
        }
    }
    if aop == 0 && bk == LK_SCALAR {
        let bst = ml_infer_expr_stype(mut ml, base)
        if bst > 0 {
            let ifn = g_ml_impl_mth.get_or(ml_pack2(bst, SYM_INDEX), 0)
            if ifn > 0 && g_ml_defined_fns.contains(ifn) {
                let bv = ml_emit_expr(mut ml, mut m, base)
                let iv = ml_emit_expr(mut ml, mut m, idx)
                if ml.terminated != 0 { return -1 }
                ml.call_args.clear()
                ml.call_args.push(bv); ml.call_args.push(iv)
                return ml_emit_direct_fn_call_sym(mut ml, mut m, ifn, ml.call_args)
            }
        }
    }
    if lk_is_str(bk) && aop == 0 && g_proved_bounds.contains(ast_span_key(e)) {
        return ml_emit_proved_byte(mut ml, mut m, base, idx)
    }
    if bk == LK_HASHMAP || bk == LK_STRMAP || bk == LK_DICT || bk == LK_STRVEC || lk_is_str(bk) {
        let bv = ml_emit_expr(mut ml, mut m, base)
        let iv = ml_emit_expr(mut ml, mut m, idx)
        let map = bk == LK_HASHMAP || bk == LK_STRMAP
        var get_sym = ML_RT_STR_BYTE_AT
        var set_sym = ML_RT_STRVEC_SET
        if bk == LK_HASHMAP { get_sym = ML_RT_MAP_GET_OR; set_sym = ML_RT_MAP_INSERT }
        if bk == LK_STRMAP { get_sym = ML_RT_STRMAP_GET_OR; set_sym = ML_RT_STRMAP_INSERT }
        if bk == LK_STRVEC { get_sym = ML_RT_STRVEC_GET }
        if bk == LK_DICT { get_sym = ML_RT_DICT_GET; set_sym = ML_RT_DICT_SET }
        let concat = aop == AOP_ADD && (bk == LK_STRVEC || bk == LK_DICT) && lk_is_str(rk)
        var fv = val
        if aop != AOP_ASSIGN {
            let lk = if bk == LK_STRVEC || bk == LK_DICT { LK_STR } else { LK_SCALAR }
            let cur = if map {
                ml_emit_rt_call3(mut ml, mut m, get_sym, ml_lk_to_mty(lk), bv, iv, ml_const_i64(mut ml, mut m, 0))
            } else {
                ml_emit_rt_call2(mut ml, mut m, get_sym, ml_lk_to_mty(lk), bv, iv)
            }
            if aop == 0 { return cur }
            fv = ml_bin_value(mut ml, mut m, e, aop - 1, cur, lk, val, rk)
            // The text getters return a copy and the setters copy their input.
            if concat { ml_emit_drop_ptr_val_sym(mut ml, mut m, cur, ML_RT_STR_FREE, 0) }
        }
        let _ = ml_emit_rt_call3(mut ml, mut m, set_sym, MT_VOID, bv, iv, fv)
        if concat { ml_emit_drop_ptr_val_sym(mut ml, mut m, fv, ML_RT_STR_FREE, 0) }
        return ml_const_i64(mut ml, mut m, 0)
    }
    var tag = if lk_is_bytes(bk) { FT_U8 } else { FT_I64 }
    var lk = LK_SCALAR
    var addr = -1
    if lk_is_flat_vec(bk) {
        let ve = ml_infer_expr_velem(mut ml, base)
        let size = ml_velem_size(ve)
        addr = ml_emit_flat_vec_elem_ptr(mut ml, mut m, e, base, idx, size)
        if ml_velem_is_struct(ve) {
            if aop == 0 { return addr }
            let n = ml_const_i64(mut ml, mut m, size)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_MEMCPY, MT_VOID, 0, -1, addr, val, n, 0)
            return ml_const_i64(mut ml, mut m, 0)
        }
        tag = ml_velem_ftag(ve)
        lk = ml_velem_elem_lk(ve)
    } else { addr = ml_emit_index_addr(mut ml, mut m, e, base, idx) }
    var fv = val
    if aop != AOP_ASSIGN {
        let cur = ml_emit_field_load(mut ml, mut m, addr, 0, tag, lk)
        if aop == 0 { return cur }
        let ift = if ml_ftag_is_int(tag) { tag } else { FT_I64 }
        fv = ml_bin_value_ft(mut ml, mut m, e, aop - 1, cur, lk, val, rk, ift)
    }
    ml_emit_field_store(mut ml, mut m, addr, 0, tag, fv)
    ml_const_i64(mut ml, mut m, 0)
}

fn ml_emit_inline_arr_init(mut ml: MlCtx, mut m: MirMod, dst_ptr: i64, fkey: i64, expr: i64, pre_zeroed: bool) {
    let alen = g_ml_struct_f_arr_len.get_or(fkey, 0)
    let aft = g_ml_struct_f_arr_ftag.get_or(fkey, FT_I64)
    let alk = g_ml_struct_f_arr_lk.get_or(fkey, LK_SCALAR)
    let esz = if aft < 0 { g_ml_struct_size.get_or(0 - aft, 8) } else { ml_ftag_size(aft) }
    let total_bytes = alen * esz
    if !pre_zeroed && total_bytes > 0 {
        let _ = mir_emit(mut m, ml.cur_bb, MOP_MEMSET, MT_VOID, 0, -1, dst_ptr, ml_const_i64(mut ml, mut m, 0), ml_const_i64(mut ml, mut m, total_bytes), 0)
    }
    if expr < 0 || alen <= 0 { return }
    let ek: i64 = g_n_kind[expr]
    if ek == NK_LIT_INT && g_n_i0[expr] == 0 {
        return
    }
    if ek == NK_LIT_BSTR {
        let bbuf = ast_blit_bytes(g_n_i0[expr])
        let blen = bbuf.len()
        if blen > alen {
            let _ = ml_error(mut ml, mut m, expr, "byte literal is longer than fixed-size array field")
            return
        }
        if blen > 0 && (aft == FT_U8 || aft == FT_I8) {
            var b = Bytes.with_capacity(blen + 1)
            b.push_bytes(bbuf)
            b.push(0)
            let ro = mir_intern_bytes(mut m, b)
            m.ro_lens[ro] = blen
            let rop = ml_emit_const_str_ro(mut ml, mut m, ro)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_MEMCPY, MT_VOID, 0, -1, dst_ptr, rop, ml_const_i64(mut ml, mut m, blen), 0)
            return
        }
        var bi: i64 = 0
        while bi < blen {
            ml_emit_field_store(mut ml, mut m, dst_ptr, bi * esz, aft, ml_const_i64(mut ml, mut m, bbuf[bi]))
            bi += 1
        }
        return
    }
    if ek == NK_ARRAY_LIT {
        let n = ast_clen(expr)
        if n > alen {
            let _ = ml_error(mut ml, mut m, expr, "array literal has more elements than fixed-size array field")
            return
        }
        var j: i64 = 0
        while j < n {
            let ce = ast_child(expr, j)
            if aft < 0 {
                let ev = if g_n_kind[ce] == NK_STRUCT_LIT {
                    ml_aggregate_into(mut ml, mut m, ce, 0 - aft, true)
                } else {
                    ml_emit_expr(mut ml, mut m, ce)
                }
                if ml.terminated != 0 { return }
                let ep = mir_new_vreg(mut m, MT_PTR)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, ep, dst_ptr, -1, 1, j * esz)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_MEMCPY, MT_VOID, 0, -1, ep, ml_ensure_ty(mut ml, mut m, ev, MT_PTR), ml_const_i64(mut ml, mut m, esz), 0)
            } else {
                let saved_rf = ml.want_raw_fn
                if alk == LK_CFN { ml.want_raw_fn = 1 }
                let ev = ml_emit_expr(mut ml, mut m, ce)
                ml.want_raw_fn = saved_rf
                if ml.terminated != 0 { return }
                ml_emit_field_store(mut ml, mut m, dst_ptr, j * esz, aft, ev)
            }
            j += 1
        }
        return
    }
    let casym = ml_resolve_const_arr_sym(mut ml, expr)
    if casym > 0 {
        let clen = g_ml_const_arr_len.get_or(casym, 0)
        if clen > alen {
            let _ = ml_error(mut ml, mut m, expr, "const array is longer than fixed-size array field")
            return
        }
        let cft = g_ml_const_arr_ftag.get_or(casym, FT_I64)
        let cp = ml_emit_const_arr_ptr(mut ml, mut m, casym)
        if clen > 0 {
            if cft == aft {
                let _ = mir_emit(mut m, ml.cur_bb, MOP_MEMCPY, MT_VOID, 0, -1, dst_ptr, cp, ml_const_i64(mut ml, mut m, clen * esz), 0)
            } else if aft >= 0 {
                let cesz = ml_ftag_size(cft)
                let clk = ml_ftag_to_lk(cft)
                var ci: i64 = 0
                while ci < clen {
                    let ev = ml_emit_field_load(mut ml, mut m, cp, ci * cesz, cft, clk)
                    ml_emit_field_store(mut ml, mut m, dst_ptr, ci * esz, aft, ev)
                    ci += 1
                }
            }
        }
        return
    }
    let src_p = ml_ensure_ty(mut ml, mut m, ml_emit_expr(mut ml, mut m, expr), MT_PTR)
    if ml.terminated != 0 { return }
    if total_bytes > 0 {
        let _ = mir_emit(mut m, ml.cur_bb, MOP_MEMCPY, MT_VOID, 0, -1, dst_ptr, src_p, ml_const_i64(mut ml, mut m, total_bytes), 0)
    }
}

fn ml_assign(mut ml: MlCtx, mut m: MirMod, e: i64) -> i64 {
    let op = g_n_i0[e]
    let target = g_n_i1[e]
    let rhs = g_n_i2[e]
    if op == AOP_ASSIGN {
        let afkey = ml_resolve_inline_arr_field(mut ml, target)
        if afkey != 0 {
            let ptr = ml_emit_place_addr(mut ml, mut m, target)
            if ptr < 0 { return ml_error(mut ml, mut m, e, "assignment requires an addressable target") }
            ml_emit_inline_arr_init(mut ml, mut m, ptr, afkey, rhs, false)
            return ml_const_i64(mut ml, mut m, 0)
        }
    }
    let saved_rf = ml.want_raw_fn
    if op == AOP_ASSIGN && ml_infer_expr_kind(mut ml, target) == LK_CFN { ml.want_raw_fn = 1 }
    var val = ml_emit_expr(mut ml, mut m, rhs)
    ml.want_raw_fn = saved_rf
    if ml.terminated != 0 { return -1 }
    let rk = ml_vreg_fast_kind(mut ml, m, val, rhs)
    if g_n_kind[target] == NK_INDEX {
        let result = ml_indexed(mut ml, mut m, target, op, val, rk)
        if op == AOP_ADD && lk_is_str(rk) && lk_is_str(ml_infer_expr_kind(mut ml, target)) {
            ml_release_text_temp(mut ml, mut m, rhs, val)
        }
        return result
    }
    // Single-lookup fast path for simple local assignments (`x = val`, `x += val`)
    if g_n_kind[target] == NK_PATH {
        let li = ml_loc_find_sym(mut ml, g_n_sym0[target])
        if li >= 0 {
            let lk: i64 = ml.loc_kind[li]
            var mt: i64 = ml.loc_mty[li]
            let sub: i64 = ml.loc_vsub[li]
            let ft: i64 = ml.loc_ftag[li]
            let rty: i64 = ml.loc_ref_ty[li]
            var ptr: i64 = ml.loc_slot[li]
            if ml.loc_is_ptr[li] == 2 {
                let tmp_slot = ml_value_slot(mut ml, mut m, mt, sub)
                ml_store_slot(mut ml, mut m, tmp_slot, mt, sub, ptr)
                ml.loc_slot[li] = tmp_slot
                ml.loc_is_ptr[li] = 0
                ptr = tmp_slot
            } else if ml.loc_is_ptr[li] == 1 {
                ptr = ml_load_slot(mut ml, mut m, ptr, MT_PTR, 0)
                mt = if ft == FT_F32 { MT_F32 } else { ml_lk_to_mty(lk) }
            }
            let ift = if ml_ftag_is_int(ft) { ft } else { FT_I64 }
            if op != AOP_ASSIGN {
                let cur = ml_load_slot(mut ml, mut m, ptr, mt, sub)
                let input = val
                if mt == MT_PTR && ml.loc_stype[li] > 0 {
                    let sres = ml_emit_struct_binop(mut ml, mut m, ml.loc_stype[li], op - 1, cur, val)
                    if sres >= 0 { val = sres }
                    else { val = ml_bin_value_ft(mut ml, mut m, e, op - 1, cur, lk, val, rk, ift) }
                } else {
                    val = ml_bin_value_ft(mut ml, mut m, e, op - 1, cur, lk, val, rk, ift)
                }
                if op == AOP_ADD && lk_is_str(lk) && lk_is_str(rk) { ml_release_text_temp(mut ml, mut m, rhs, input) }
            } else if lk == LK_SCALAR && ml_ftag_is_narrow(ift) && ml_infer_expr_ftag(mut ml, rhs) != ift {
                val = ml_narrow_int_checked(mut ml, mut m, val, ift)
            }
            if rty >= 0 && ml.terminated == 0 {
                let cv = ml_ensure_ty(mut ml, mut m, val, mt)
                ml_emit_refined_check(mut ml, mut m, rty, cv, lk, mt, sub, ml.loc_stype[li], ml.loc_tkinds[li], ml.loc_velem[li], ft, 0)
            }
            ml_store_slot(mut ml, mut m, ptr, mt, sub, val)
            return ml_const_i64(mut ml, mut m, 0)
        }
    }
    let lk = ml_infer_expr_kind(mut ml, target)
    let ptr = ml_emit_place_addr(mut ml, mut m, target)
    if ptr < 0 { return ml_error(mut ml, mut m, e, "assignment requires an addressable target") }
    let mt = ml_lk_to_mty(lk)
    let sub = ml_lk_to_vsub(lk)
    var tag = -1
    if g_n_kind[target] == NK_FIELD_ACCESS {
        let st = ml_infer_expr_stype(mut ml, g_n_i0[target])
        if st > 0 {
            let fkey = ml_pack2(st, g_n_sym0[target])
            if op == AOP_ASSIGN && g_ml_struct_f_inline_st.contains(fkey) {
                let nst = g_ml_struct_f_inline_st.get_or(fkey, 0)
                let nsz = g_ml_struct_size.get_or(nst, 8)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_MEMCPY, MT_VOID, 0, -1, ptr, ml_ensure_ty(mut ml, mut m, val, MT_PTR), ml_const_i64(mut ml, mut m, nsz), 0)
                return ml_const_i64(mut ml, mut m, 0)
            }
            tag = g_ml_struct_ftag.get_or(fkey, -1)
        }
    }
    var aft = if tag >= 0 && ml_ftag_is_int(tag) { tag } else { ml_infer_expr_ftag(mut ml, target) }
    if op != AOP_ASSIGN {
        let cur = if tag < 0 { ml_load_slot(mut ml, mut m, ptr, mt, sub) } else { ml_emit_field_load(mut ml, mut m, ptr, 0, tag, lk) }
        let input = val
        val = ml_bin_value_ft(mut ml, mut m, e, op - 1, cur, lk, val, rk, aft)
        if op == AOP_ADD && lk_is_str(lk) && lk_is_str(rk) { ml_release_text_temp(mut ml, mut m, rhs, input) }
    } else if lk == LK_SCALAR && ml_ftag_is_narrow(aft) && ml_infer_expr_ftag(mut ml, rhs) != aft {
        if tag < 0 || (g_ml_checked_arith != 0 && g_mod_is_rt[ml.cur_mod] == 0) {
            val = ml_narrow_int_checked(mut ml, mut m, val, aft)
        }
    }
    if tag < 0 { ml_store_slot(mut ml, mut m, ptr, mt, sub, val) }
    else { ml_emit_field_store(mut ml, mut m, ptr, 0, tag, val) }
    if op == AOP_ASSIGN && g_n_kind[target] == NK_FIELD_ACCESS && rhs >= 0 && g_n_kind[rhs] == NK_PATH {
        let ast = ml_infer_expr_stype(mut ml, g_n_i0[target])
        let asd = if ast > 0 { ml_struct_drop_sym_id(mut ml, ast) } else { 0 }
        if asd > 0 && g_ml_synth_drop_st.contains(asd) {
            let afkey = ml_pack2(ast, g_n_sym0[target])
            if !g_ml_struct_fref.contains(afkey) && !g_ml_struct_f_inline_st.contains(afkey) && !g_ml_struct_f_arr_len.contains(afkey) {
                let afk = g_ml_struct_fkind.get_or(afkey, LK_SCALAR)
                let afst = g_ml_struct_fstype.get_or(afkey, 0)
                if (ml_drop_sym_id(afk) > 0 && afk != LK_OWNED_STR) || ml_struct_drop_sym_id(mut ml, afst) > 0 || (afst < 0 && ml_enum_drop_sym_id(0 - afst) > 0) {
                    ml_null_local_drop_slot(mut ml, mut m, g_n_sym0[rhs])
                }
            }
        }
    }
    ml_const_i64(mut ml, mut m, 0)
}

fn ml_aggregate_into(mut ml: MlCtx, mut m: MirMod, e: i64, st_override: i64, stack_alloc: bool) -> i64 {
    let tuple = g_n_kind[e] == NK_TUPLE
    let st: i64 = if tuple { 0 } else if st_override > 0 { st_override } else { ml_resolve_struct_lit_sym(mut ml, e) }
    let n = ast_clen(e)
    let size = if st > 0 { g_ml_struct_size.get_or(st, n * 8) } else { n * 8 }
    let is_c = st > 0 && g_ml_struct_is_c.contains(st)
    var ptr = -1
    if stack_alloc {
        let sal = if st > 0 { g_ml_struct_align.get_or(st, 8) } else { 8 }
        ptr = ml_alloc_slot(mut ml, mut m, if size < 8 { 8 } else { size }, if sal < 8 { 8 } else { sal })
    } else if st > 0 && ml_struct_drop_sym_id(mut ml, st) > 0 {
        ptr = ml_emit_rt_call1(mut ml, mut m, ML_RT_ALLOC, MT_PTR, ml_const_i64(mut ml, mut m, size))
    } else { ptr = ml_emit_alloc_struct(mut ml, mut m, size) }
    if is_c && size > 0 {
        let _ = mir_emit(mut m, ml.cur_bb, MOP_MEMSET, MT_VOID, 0, -1, ptr, ml_const_i64(mut ml, mut m, 0), ml_const_i64(mut ml, mut m, size), 0)
    }
    var i = 0
    while i < n {
        let item = ast_child(e, i)
        let expr = if tuple { item } else { g_n_i0[item] }
        if st > 0 {
            let key = ml_pack2(st, g_n_sym0[item])
            let off = g_ml_struct_foff.get_or(key, i * 8)
            if g_ml_struct_f_inline_st.contains(key) {
                let nst = g_ml_struct_f_inline_st.get_or(key, 0)
                let nsz = g_ml_struct_size.get_or(nst, 8)
                let v = if g_n_kind[expr] == NK_STRUCT_LIT {
                    ml_aggregate_into(mut ml, mut m, expr, nst, true)
                } else {
                    ml_emit_expr(mut ml, mut m, expr)
                }
                if ml.terminated != 0 { return -1 }
                let dst = if off == 0 { ptr } else {
                    let g = mir_new_vreg(mut m, MT_PTR)
                    let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, g, ptr, -1, 1, off)
                    g
                }
                let _ = mir_emit(mut m, ml.cur_bb, MOP_MEMCPY, MT_VOID, 0, -1, dst, ml_ensure_ty(mut ml, mut m, v, MT_PTR), ml_const_i64(mut ml, mut m, nsz), 0)
            } else if g_ml_struct_f_arr_len.contains(key) {
                let dst = if off == 0 { ptr } else {
                    let g = mir_new_vreg(mut m, MT_PTR)
                    let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, g, ptr, -1, 1, off)
                    g
                }
                ml_emit_inline_arr_init(mut ml, mut m, dst, key, expr, true)
                if ml.terminated != 0 { return -1 }
            } else {
                let saved_rf = ml.want_raw_fn
                if g_ml_struct_fkind.get_or(key, LK_SCALAR) == LK_CFN {
                    ml.want_raw_fn = 1
                }
                let v = ml_emit_expr(mut ml, mut m, expr)
                ml.want_raw_fn = saved_rf
                if ml.terminated != 0 { return -1 }
                ml_emit_field_store(mut ml, mut m, ptr, off, g_ml_struct_ftag.get_or(key, FT_I64), v)
                let ssd = ml_struct_drop_sym_id(mut ml, st)
                if ssd > 0 && g_ml_synth_drop_st.contains(ssd) && expr >= 0 && g_n_kind[expr] == NK_PATH && !g_ml_struct_fref.contains(key) {
                    let fk = g_ml_struct_fkind.get_or(key, LK_SCALAR)
                    let fst = g_ml_struct_fstype.get_or(key, 0)
                    if (ml_drop_sym_id(fk) > 0 && fk != LK_OWNED_STR) || ml_struct_drop_sym_id(mut ml, fst) > 0 || (fst < 0 && ml_enum_drop_sym_id(0 - fst) > 0) {
                        ml_null_local_drop_slot(mut ml, mut m, g_n_sym0[expr])
                    }
                }
            }
        } else {
            let v = ml_emit_expr(mut ml, mut m, expr)
            if ml.terminated != 0 { return -1 }
            let tv = if v >= 0 && m.vreg_ty[v] == MT_F32 { ml_ensure_ty(mut ml, mut m, v, MT_F64) } else { v }
            ml_emit_field_store(mut ml, mut m, ptr, i * 8, FT_I64, tv)
        }
        i += 1
    }
    ptr
}

fn ml_aggregate(mut ml: MlCtx, mut m: MirMod, e: i64) -> i64 {
    ml_aggregate_into(mut ml, mut m, e, 0, false)
}

fn ml_emit_lit_bytes(mut ml: MlCtx, mut m: MirMod, bid: i64) -> i64 {
    let bbuf = ast_blit_bytes(bid)
    let n = bbuf.len()
    if n <= 0 {
        return ml_emit_rt_call0(mut ml, mut m, ML_RT_BYTES_NEW, MT_PTR)
    }
    var padded = Bytes.with_capacity(n + 1)
    padded.push_bytes(bbuf)
    padded.push(0)
    let ro = mir_intern_bytes(mut m, padded)
    m.ro_lens[ro] = n
    let rop = ml_emit_const_str_ro(mut ml, mut m, ro)
    let bp = ml_emit_rt_call1(mut ml, mut m, ML_RT_BYTES_WITH_CAP, MT_PTR, ml_const_i64(mut ml, mut m, n))
    let dp = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_PTR, MW_I64, dp, bp, -1, -1, 0)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_MEMCPY, MT_VOID, 0, -1, dp, rop, ml_const_i64(mut ml, mut m, n), 0)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_STORE, MT_VOID, MW_I64, -1, bp, ml_const_i64(mut ml, mut m, n), -1, 8)
    bp
}

fn ml_sequence(mut ml: MlCtx, mut m: MirMod, e: i64) -> i64 {
    let ek: i64 = g_n_kind[e]
    let interp = ek == NK_INTERP_STR
    let bytes = ek == NK_LIT_BSTR
    let strings = !interp && !bytes && ml_array_lit_is_str(mut ml, e)
    if bytes {
        let bbuf = ast_blit_bytes(g_n_i0[e])
        let n = bbuf.len()
        let ptr = ml_emit_rt_call1(mut ml, mut m, ML_RT_VEC_WITH_CAP, MT_PTR, ml_const_i64(mut ml, mut m, n))
        var i: i64 = 0
        while i < n {
            let _ = ml_emit_rt_call2(mut ml, mut m, ML_RT_VEC_PUSH, MT_VOID, ptr, ml_const_i64(mut ml, mut m, bbuf[i]))
            i += 1
        }
        return ptr
    }
    let n = ast_clen(e)
    let ctor = if interp { ML_RT_SB_WITH_CAP } else if strings { ML_RT_STRVEC_WITH_CAP } else { ML_RT_VEC_WITH_CAP }
    let ptr = ml_emit_rt_call1(mut ml, mut m, ctor, MT_PTR, ml_const_i64(mut ml, mut m, n))
    var i = 0
    while i < n {
        let arg = ast_child(e, i)
        let lk = ml_infer_expr_kind(mut ml, arg)
        var val = ml_emit_expr(mut ml, mut m, arg)
        var push = if strings { ML_RT_STRVEC_PUSH } else { ML_RT_VEC_PUSH }
        if interp {
            if lk == LK_BOOL { val = ml_bool_str(mut ml, mut m, val) }
            if lk_is_str(lk) || lk == LK_BOOL { push = ML_RT_SB_PUSH_STR }
            else if lk == LK_FLOAT {
                val = ml_to_f64_numeric(mut ml, mut m, val, lk)
                push = ML_RT_SB_PUSH_F64
            }
            else if lk == LK_SCALAR && ml_infer_expr_ftag(mut ml, arg) == FT_U64 {
                push = ML_RT_SB_PUSH_U64
            }
            else { push = ML_RT_SB_PUSH_I64 }
        }
        let _ = ml_emit_rt_call2(mut ml, mut m, push, MT_VOID, ptr, val)
        if lk_is_str(lk) && (strings || interp) { ml_release_text_temp(mut ml, mut m, arg, val) }
        i += 1
    }
    if !interp { return ptr }
    let out = ml_emit_rt_call1(mut ml, mut m, ML_RT_SB_FINISH, MT_PTR, ptr)
    let _ = ml_emit_rt_call1(mut ml, mut m, ML_RT_SB_FREE, MT_VOID, ptr)
    out
}

pub fn ml_emit_expr(mut ml: MlCtx, mut m: MirMod, e: i64) -> i64 {
    if ml.terminated != 0 { return -1 }
    if e < 0 { return ml_const_i64(mut ml, mut m, 0) }
    let k = g_n_kind[e]
    let a = g_n_i0[e]
    let b = g_n_i1[e]
    if k == NK_LIT_INT {
        let sf: i64 = g_n_sym1[e]
        if sf > 0 {
            let ft = ml_ftag_from_sym(sf)
            if ml_ftag_is_narrow(ft) { return ml_const_i64(mut ml, mut m, ml_const_narrow_val(a, ft)) }
        }
        return ml_const_i64(mut ml, mut m, a)
    }
    if k == NK_LIT_CHAR || k == NK_LIT_BYTE { return ml_const_i64(mut ml, mut m, a) }
    if k == NK_PATH { return ml_emit_path(mut ml, mut m, e) }
    if k == NK_METHOD_CALL { return ml_method(mut ml, mut m, e, false) }
    if k == NK_CALL { return ml_call(mut ml, mut m, e, false) }
    if k == NK_INDEX { return ml_indexed(mut ml, mut m, e, 0, -1, LK_SCALAR) }
    if k == NK_LIT_STR || k == NK_LIT_CSTR || k == NK_LIT_TAGSTR { return ml_const_ast_str0(mut ml, mut m, e) }
    if k == NK_BINARY {
        // Bindings introduced by an is-pattern are visible throughout the
        // true path of &&, including when the result is used as a value.
        if a == BOP_AND { return ml_emit_pattern_expr(mut ml, mut m, e) }
        let right = g_n_i2[e]
        if a == BOP_COALESCE {
            // 1. `Option[T] ?? default`: unwrap `.Some(v)`, lazily evaluate `default` on `.None`
            let l_en = ml_infer_expr_enum(mut ml, b)
            if l_en > 0 {
                let ed = g_ml_enum_decl.get_or(l_en, -1)
                if ed >= 0 && ast_clen(ed) == 2 {
                    let v0 = ast_child(ed, 0)
                    let v1 = ast_child(ed, 1)
                    if g_n_kind[v0] == NK_VARIANT && g_n_i0[v0] == 0 && g_n_kind[v1] == NK_VARIANT && g_n_i0[v1] == 1 && ast_clen(v1) >= 1 {
                        let opt_v = ml_emit_expr(mut ml, mut m, b)
                        if ml.terminated != 0 { return -1 }
                        return ml_emit_coalesce_opt(mut ml, mut m, l_en, opt_v, right)
                    }
                }
            }
            // 2. Throwing expression `fallible() ?? default`: catch thrown error and evaluate `default`
            let h_bb = mir_add_bb(mut m, ml.fid)
            let err_s = ml_alloc_typed_slot(mut ml, mut m, MT_I64)
            ml.catch_bb.push(h_bb)
            ml.catch_eslot.push(err_s)
            ml.catch_dmark.push(ml.drop_kind.len())
            ml.catch_defmark.push(ml.defer_expr.len())
            ml.catch_type.push(ML_NO_THROW)
            let lhs_c = ml_emit_expr(mut ml, mut m, b)
            let et_c = ml.catch_type.pop()
            let _ = ml.catch_defmark.pop()
            let _ = ml.catch_dmark.pop()
            let _ = ml.catch_eslot.pop()
            let _ = ml.catch_bb.pop()
            if et_c != ML_NO_THROW {
                let ok = ml.terminated == 0
                let lkc = ml_infer_expr_kind(mut ml, b)
                let mtc = ml_lk_to_mty(lkc)
                let subc = ml_lk_to_vsub(lkc)
                var slc = -1
                var dnc = -1
                if ok {
                    slc = ml_value_slot(mut ml, mut m, mtc, subc)
                    dnc = mir_add_bb(mut m, ml.fid)
                    ml_store_slot(mut ml, mut m, slc, mtc, subc, lhs_c)
                    ml_emit_jmp(mut ml, mut m, dnc)
                }
                ml_switch_bb(mut ml, h_bb)
                let fbv = ml_emit_expr(mut ml, mut m, right)
                if !ok { return fbv }
                if ml.terminated == 0 {
                    ml_store_slot(mut ml, mut m, slc, mtc, subc, ml_ensure_ty(mut ml, mut m, fbv, mtc))
                    ml_emit_jmp(mut ml, mut m, dnc)
                }
                ml_switch_bb(mut ml, dnc)
                return ml_load_slot(mut ml, mut m, slc, mtc, subc)
            }
            mir_mark_bb_dead(mut m, h_bb)
            if ml.terminated != 0 { return -1 }
            let lk_c = ml_vreg_fast_kind(mut ml, m, lhs_c, b)
            return ml_short_circuit(mut ml, mut m, a, lhs_c, lk_c, right)
        }
        let lhs = ml_emit_expr(mut ml, mut m, b)
        if ml.terminated != 0 { return -1 }
        let lk = ml_vreg_fast_kind(mut ml, m, lhs, b)
        let lft = if lk == LK_FLOAT || lk_is_str(lk) { FT_I64 } else { ml_infer_expr_ftag(mut ml, b) }
        if a == BOP_OR { return ml_short_circuit(mut ml, mut m, a, lhs, lk, right) }
        let rhs = ml_emit_expr(mut ml, mut m, right)
        if ml.terminated != 0 { return -1 }
        if lhs >= 0 && m.vreg_ty[lhs] == MT_PTR && !lk_is_str(lk) {
            let lst = ml_infer_expr_stype(mut ml, b)
            if lst > 0 {
                let sres = ml_emit_struct_binop(mut ml, mut m, lst, a, lhs, rhs)
                if sres >= 0 { return sres }
            }
        }
        let rk = ml_vreg_fast_kind(mut ml, m, rhs, right)
        let bft = if lk == LK_FLOAT || rk == LK_FLOAT || lk_is_str(lk) || lk_is_str(rk) {
            FT_I64
        } else if a == BOP_SHL || a == BOP_SHR {
            lft
        } else {
            ml_bin_combine_ftag(a, b, lft, right, ml_infer_expr_ftag(mut ml, right))
        }
        let result = ml_bin_value_ft(mut ml, mut m, e, a, lhs, lk, rhs, rk, bft)
        if lk_is_str(lk) && lk_is_str(rk) {
            ml_release_text_temp(mut ml, mut m, right, rhs)
            ml_release_text_temp(mut ml, mut m, b, lhs)
        }
        return result
    }
    if k == NK_ASSIGN { return ml_assign(mut ml, mut m, e) }
    if k == NK_IF { return ml_emit_if(mut ml, mut m, e, false) }
    if k == NK_BLOCK { return ml_emit_block(mut ml, mut m, e, false) }
    if k == NK_FIELD_ACCESS { return ml_read_field(mut ml, mut m, e) }
    if k == NK_RETURN || k == NK_THROW {
        let saved_rf = ml.want_raw_fn
        if k == NK_RETURN && ml.fn_ret_lk == LK_CFN { ml.want_raw_fn = 1 }
        var v = if k == NK_RETURN && ml.fn_ret_is_ref_cur != 0 { ml_emit_ref_expr(mut ml, mut m, a) } else { ml_emit_expr(mut ml, mut m, a) }
        ml.want_raw_fn = saved_rf
        if k == NK_THROW {
            let f = g_ml_defined_fns.get_or(ml.fn_sym, -1)
            let err_type = if f >= 0 && g_n_kind[f] == NK_FN { g_n_i3[f] } else { -1 }
            ml_emit_throw_val(mut ml, mut m, v, err_type)
            return -1
        }
        if ml.fn_ret_is_ref_cur == 0 && !g_ml_fn_ret_borrowed.contains(ml.fn_sym) && a >= 0 {
            let rst = g_ml_fn_ret_stype.get_or(ml.fn_sym, 0)
            if rst > 0 && g_ml_struct_is_copy.contains(rst) {
                let ak: i64 = g_n_kind[a]
                if ak == NK_PATH || ak == NK_FIELD_ACCESS {
                    v = ml_emit_copy_struct_clone(mut ml, mut m, v, rst, false)
                }
            }
        }
        let skip = if a >= 0 && g_n_kind[a] == NK_PATH { g_n_sym0[a] } else { 0 }
        ml_zero_escaped_field(mut ml, mut m, a, ml.drop_base)
        ml_emit_defers_from(mut ml, mut m, ml.defer_base, false)
        ml_emit_drops_from_sym(mut ml, mut m, ml.drop_base, skip)
        ml_emit_arena_pops(mut ml, mut m, ml.arena_depth)
        ml_emit_ret_ok(mut ml, mut m, v)
        return -1
    }
    if k == NK_LIT_BOOL { return ml_const_bool(mut ml, mut m, a) }
    if k == NK_LIT_FLOAT { return ml_const_f64_bits(mut ml, mut m, a) }
    if k == NK_WHILE || k == NK_FOR || k == NK_LOOP { return ml_emit_loop(mut ml, mut m, e) }
    if k == NK_UNARY {
        if a == UOP_TAKE {
            if b >= 0 && g_n_kind[b] == NK_FIELD_ACCESS {
                return ml_emit_take_field(mut ml, mut m, b)
            }
            let v = ml_emit_expr(mut ml, mut m, b)
            if ml.terminated != 0 { return -1 }
            if b >= 0 && g_n_kind[b] == NK_PATH { ml_null_local_drop_slot(mut ml, mut m, g_n_sym0[b]) }
            return v
        }
        let v = ml_emit_expr(mut ml, mut m, b)
        if ml.terminated != 0 { return -1 }
        if a == UOP_MUT { return v }
        let lk = ml_vreg_fast_kind(mut ml, m, v, b)
        if a == UOP_BITNOT && lk_is_simd(lk) { return ml_emit_simd_unary_not(mut ml, mut m, lk, v) }
        if a == UOP_NOT {
            let r = mir_new_vreg(mut m, MT_BOOL)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_ICMP, MT_BOOL, CC_EQ, r, v, ml_const_i64(mut ml, mut m, 0), -1, 0)
            return r
        }
        if a == UOP_NEG && lk != LK_FLOAT {
            if b >= 0 && g_n_kind[b] == NK_LIT_INT && g_n_i0[b] == -9223372036854775808 {
                return ml_const_i64(mut ml, mut m, -9223372036854775808)
            }
            if v >= 0 && m.vreg_ty[v] == MT_PTR {
                let ust = ml_infer_expr_stype(mut ml, b)
                if ust > 0 {
                    let nfn = g_ml_impl_mth.get_or(ml_pack2(ust, SYM_NEG), 0)
                    if nfn > 0 && g_ml_defined_fns.contains(nfn) {
                        ml.call_args.clear()
                        ml.call_args.push(v)
                        return ml_emit_direct_fn_call_sym(mut ml, mut m, nfn, ml.call_args)
                    }
                }
            }
            let uft = ml_infer_expr_ftag(mut ml, b)
            return ml_emit_arith_op_ft(mut ml, mut m, BOP_SUB, ml_const_i64(mut ml, mut m, 0), v, uft)
        }
        if a == UOP_NEG {
            let is_f32 = v >= 0 && m.vreg_ty[v] == MT_F32
            let r = mir_new_vreg(mut m, MT_F64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_FNEG, MT_F64, 0, r, ml_ensure_ty(mut ml, mut m, v, MT_F64), -1, -1, 0)
            if is_f32 {
                let r32 = mir_new_vreg(mut m, MT_F32)
                let _ = mir_emit(mut m, ml.cur_bb, MOP_F64_TO_F32, MT_F32, 0, r32, r, -1, -1, 0)
                return r32
            }
            return r
        }
        let r = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_NOT, MT_I64, 0, r, ml_ensure_ty(mut ml, mut m, v, MT_I64), -1, -1, 0)
        if a == UOP_BITNOT {
            let uft = ml_infer_expr_ftag(mut ml, b)
            if ml_ftag_is_narrow(uft) { return ml_narrow_int(mut ml, mut m, r, uft) }
        }
        return r
    }
    if k == NK_LIT_BYTES { return ml_emit_lit_bytes(mut ml, mut m, g_n_i0[e]) }
    if k == NK_INTERP_STR || k == NK_ARRAY_LIT || k == NK_LIT_BSTR { return ml_sequence(mut ml, mut m, e) }
    if k == NK_STRUCT_LIT || k == NK_TUPLE { return ml_aggregate(mut ml, mut m, e) }
    if k == NK_IS || k == NK_MATCH || k == NK_CATCH || k == NK_WITH || k == NK_HANDLE {
        return ml_emit_pattern_expr(mut ml, mut m, e)
    }
    if k == NK_TRY { return ml_emit_expr(mut ml, mut m, a) }
    if k == NK_COMPTIME {
        ml_ce_eval_top(mut ml, a)
        if ml.ce_kind == CE_INT { return ml_const_i64(mut ml, mut m, ml.ce_val) }
        if ml.ce_kind == CE_BOOL { return ml_const_bool(mut ml, mut m, ml.ce_val) }
        if ml.ce_kind == CE_FLOAT { return ml_const_f64_bits(mut ml, mut m, ml.ce_val) }
        if ml.ce_kind == CE_STR { return ml_const_str(mut ml, mut m, ml_ce_str_get(ml, ml.ce_val)) }
        return ml_error(mut ml, mut m, e, str.concat("cannot evaluate comptime expression: ", ml.ce_err_msg))
    }
    if k == NK_CLOSURE { return ml_emit_closure_val(mut ml, mut m, e, ml.hint_p0, ml.hint_p1, false) }
    if k == NK_VIEW {
        if a == VIEW_UI { return ml_emit_ui_view(mut ml, mut m, e) }
        return ml_emit_html_view(mut ml, mut m, e)
    }
    if k == NK_CAST {
        let v = ml_emit_expr(mut ml, mut m, a)
        let lk = ml_vreg_fast_kind(mut ml, m, v, a)
        let dk = ml_infer_type_node_kind(mut ml, b)
        let cft = ml_ftag_from_type_node(mut ml, b)
        if dk == LK_FLOAT {
            let fv = if lk != LK_FLOAT && ml_infer_expr_ftag(mut ml, a) == FT_U64 {
                ml_emit_u64_to_f64(mut ml, mut m, v)
            } else {
                ml_to_f64_numeric(mut ml, mut m, v, lk)
            }
            if cft == FT_F32 { return ml_ensure_ty(mut ml, mut m, fv, MT_F32) }
            return fv
        }
        if lk == LK_FLOAT {
            if cft == FT_U64 { return ml_emit_f64_to_u64(mut ml, mut m, v) }
            let dst = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_F64_TO_I64, MT_I64, 0, dst, ml_ensure_ty(mut ml, mut m, v, MT_F64), -1, -1, 0)
            if ml_ftag_is_narrow(cft) { return ml_narrow_int(mut ml, mut m, dst, cft) }
            return dst
        }
        let res = ml_ensure_ty(mut ml, mut m, v, ml_lk_to_mty(dk))
        if dk == LK_SCALAR && ml_ftag_is_narrow(cft) { return ml_narrow_int(mut ml, mut m, res, cft) }
        return res
    }
    if k == NK_BREAK || k == NK_CONTINUE {
        let top = ml.loop_cont.len() - 1
        if top < 0 { return ml_error(mut ml, mut m, e, "loop exit without loop") }
        if k == NK_BREAK {
            let v = ml_emit_expr(mut ml, mut m, a)
            ml_store_slot(mut ml, mut m, ml.loop_rslot[top], ml.loop_rmty[top], 0, v)
            ml.loop_broke[top] = 1
        } else { ml.loop_cont_hit[top] = 1 }
        ml_emit_defers_from(mut ml, mut m, ml.loop_defmark[top], false)
        ml_emit_drops_from_sym(mut ml, mut m, ml.loop_dmark[top], 0)
        ml_emit_jmp(mut ml, mut m, if k == NK_BREAK { ml.loop_exit[top] } else { ml.loop_cont[top] })
        return -1
    }
    if k == NK_BECOME {
        let do_tail = ml.fn_has_ens == 0
        if g_n_kind[a] == NK_CALL {
            let rv = ml_call(mut ml, mut m, a, do_tail)
            if !do_tail && ml.terminated == 0 {
                ml_emit_defers_from(mut ml, mut m, ml.defer_base, false)
                ml_emit_drops_from_sym(mut ml, mut m, ml.drop_base, 0)
                ml_emit_arena_pops(mut ml, mut m, ml.arena_depth)
                ml_emit_ret_ok(mut ml, mut m, rv)
            }
            return rv
        }
        if g_n_kind[a] == NK_METHOD_CALL {
            let rv = ml_method(mut ml, mut m, a, do_tail)
            if !do_tail && ml.terminated == 0 {
                ml_emit_defers_from(mut ml, mut m, ml.defer_base, false)
                ml_emit_drops_from_sym(mut ml, mut m, ml.drop_base, 0)
                ml_emit_arena_pops(mut ml, mut m, ml.arena_depth)
                ml_emit_ret_ok(mut ml, mut m, rv)
            }
            return rv
        }
        return ml_error(mut ml, mut m, e, "expected call in become")
    }
    ml_error(mut ml, mut m, e, str.concat("unsupported expression ", str.from_i64(k)))
}

// A 16 x 32-bit value travels in two AVX2 registers. The in-memory form
// is contiguous, low half first, including for caller-owned return slots.
const ML_PAIR: i64 = -1

fn ml_is_pair(k: i64) -> bool { k == LK_I32X16 || k == LK_F32X16 || k == LK_M32X16 }

fn ml_half_kind(k: i64) -> i64 {
    if k == LK_I32X16 { return LK_I32X8 }
    if k == LK_F32X16 { return LK_F32X8 }
    if k == LK_M32X16 { return LK_M32X8 }
    k
}

fn ml_value_slot(mut ml: MlCtx, mut m: MirMod, mt: i64, sub: i64) -> i64 {
    if sub == ML_PAIR { return ml_alloc_slot(mut ml, mut m, 64, 32) }
    ml_alloc_typed_slot(mut ml, mut m, mt)
}

fn ml_half(mut ml: MlCtx, mut m: MirMod, ptr: i64, part: i64) -> i64 {
    let v = mir_new_vreg(mut m, MT_V256)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_VLOAD, MT_V256, VSUB_I32X8, v, ptr, -1, -1, part * 32)
    v
}

fn ml_pair_store(mut ml: MlCtx, mut m: MirMod, ptr: i64, lo: i64, hi: i64) {
    let _ = mir_emit(mut m, ml.cur_bb, MOP_VSTORE, MT_VOID, VSUB_I32X8, -1, ptr, lo, -1, 0)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_VSTORE, MT_VOID, VSUB_I32X8, -1, ptr, hi, -1, 32)
}

fn ml_pair(mut ml: MlCtx, mut m: MirMod, lo: i64, hi: i64) -> i64 {
    let slot = ml_alloc_slot(mut ml, mut m, 64, 32)
    ml_pair_store(mut ml, mut m, slot, lo, hi)
    slot
}

fn ml_pair_copy(mut ml: MlCtx, mut m: MirMod, dst: i64, src: i64) {
    let lo = ml_half(mut ml, mut m, src, 0)
    let hi = ml_half(mut ml, mut m, src, 1)
    ml_pair_store(mut ml, mut m, dst, lo, hi)
}

fn ml_pair_static(mut ml: MlCtx, mut m: MirMod, k: i64, method: str, e: i64) -> i64 {
    if str.eq(method, "zero") || str.eq(method, "splat") {
        let v = ml_emit_simd_static(mut ml, mut m, ml_half_kind(k), method, e)
        return ml_pair(mut ml, mut m, v, v)
    }
    if ast_clen(e) != 2 || !str.starts_with(method, "load") {
        return ml_error(mut ml, mut m, e, str.concat("unsupported SIMD constructor ", method))
    }
    let buf = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(e, 0)])
    let idx = ml_emit_expr(mut ml, mut m, g_n_i0[ast_child(e, 1)])
    let vec = str.eq(method, "load_vec")
    let b8 = str.eq(method, "load_i8") || str.eq(method, "load_u8")
    let b16 = str.eq(method, "load_i16") || str.eq(method, "load_u16")
    let need = if vec || b8 { 16 } else if b16 { 32 } else { 64 }
    ml_emit_span_bounds_check(mut ml, mut m, buf, idx, need, "SIMD load out of bounds")
    let data = ml_load_slot(mut ml, mut m, buf, MT_PTR, 0)
    let base = mir_new_vreg(mut m, MT_PTR)
    let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, base, data, idx, if vec { 4 } else { 1 }, 0)
    if !b8 && !b16 { return ml_pair(mut ml, mut m, ml_half(mut ml, mut m, base, 0), ml_half(mut ml, mut m, base, 1)) }
    let signed = str.eq(method, "load_i8") || str.eq(method, "load_i16")
    let flags = (if signed { 1 } else { 0 }) | (if b16 { 2 } else { 0 })
    let dst = ml_alloc_slot(mut ml, mut m, 64, 32)
    var part = 0
    while part < 2 {
        let v = mir_new_vreg(mut m, if b8 { MT_I64 } else { MT_V128 })
        if b8 {
            let _ = mir_emit(mut m, ml.cur_bb, MOP_LOAD, MT_I64, MW_I64, v, base, -1, -1, part * 8)
        } else {
            let _ = mir_emit(mut m, ml.cur_bb, MOP_VLOAD, MT_V128, VSUB_U8X16, v, base, -1, -1, part * 16)
        }
        let wide = mir_new_vreg(mut m, MT_V256)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VWIDEN, MT_V256, VSUB_I32X8, wide, v, -1, -1, flags)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_VSTORE, MT_VOID, VSUB_I32X8, -1, dst, wide, -1, part * 32)
        part += 1
    }
    dst
}

fn ml_pair_method(mut ml: MlCtx, mut m: MirMod, k: i64, rv: i64, method: str, av: Vec[i64], ak: Vec[i64], e: i64) -> i64 {
    if str.eq(method, "as_f32x16") { return rv }
    if str.eq(method, "store") || str.eq(method, "store_vec") {
        let vec = str.eq(method, "store_vec")
        ml_emit_span_bounds_check(mut ml, mut m, av[0], av[1], if vec { 16 } else { 64 }, "SIMD store out of bounds")
        let data = ml_load_slot(mut ml, mut m, av[0], MT_PTR, 0)
        let dst = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, dst, data, av[1], if vec { 4 } else { 1 }, 0)
        ml_pair_copy(mut ml, mut m, dst, rv)
        return ml_const_i64(mut ml, mut m, 0)
    }
    if str.eq(method, "lane") || str.eq(method, "with_lane") {
        let ok = mir_add_bb(mut m, ml.fid)
        let bad = mir_add_bb(mut m, ml.fid)
        ml_emit_br_icmp(mut ml, mut m, CC_ULT, av[0], ml_const_i64(mut ml, mut m, 16), ok, bad)
        ml_switch_bb(mut ml, bad)
        ml_emit_trap(mut ml, mut m, "index_oob", "SIMD lane index out of bounds")
        ml_switch_bb(mut ml, ok)
        var data = rv
        if av.len() == 2 {
            data = ml_alloc_slot(mut ml, mut m, 64, 32)
            ml_pair_copy(mut ml, mut m, data, rv)
        }
        let dst = mir_new_vreg(mut m, MT_PTR)
        let _ = mir_emit(mut m, ml.cur_bb, MOP_LEA, MT_PTR, 0, dst, data, av[0], 4, 0)
        let tag = if k == LK_F32X16 { FT_F32 } else { FT_I32 }
        if av.len() == 1 { return ml_emit_field_load(mut ml, mut m, dst, 0, tag, LK_SCALAR) }
        ml_emit_field_store(mut ml, mut m, dst, 0, tag, av[1])
        return data
    }
    let hk = ml_half_kind(k)
    let lo = ml_half(mut ml, mut m, rv, 0)
    let hi = ml_half(mut ml, mut m, rv, 1)
    if str.starts_with(method, "reduce_") {
        let op = if str.eq(method, "reduce_max") { "max" } else if str.eq(method, "reduce_min") { "min" } else { "add" }
        let joined = ml_emit_simd_binary(mut ml, mut m, hk, op, lo, hi)
        return ml_emit_simd_instance(mut ml, mut m, hk, joined, method, av, ak, e)
    }
    if k == LK_M32X16 && av.len() == 0 && !str.eq(method, "not") {
        let a = ml_emit_simd_instance(mut ml, mut m, hk, lo, "bitmask", av, ak, e)
        let b = ml_emit_simd_instance(mut ml, mut m, hk, hi, "bitmask", av, ak, e)
        let moved = ml_emit_compound_op(mut ml, mut m, AOP_SHL, b, ml_const_i64(mut ml, mut m, 8), 0)
        let mask = ml_emit_compound_op(mut ml, mut m, AOP_BITOR, a, moved, 0)
        if str.eq(method, "bitmask") { return mask }
        if str.eq(method, "count_ones") {
            let v = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_POPCNT, MT_I64, 0, v, mask, -1, -1, 0)
            return v
        }
        if str.eq(method, "first_set") {
            let idx = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_CTZ, MT_I64, 0, idx, mask, -1, -1, 0)
            let out = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit(mut m, ml.cur_bb, MOP_SELECT, MT_I64, 0, out, ml_to_bool(mut ml, mut m, mask), idx, ml_const_i64(mut ml, mut m, -1), 0)
            return out
        }
        let expected = ml_const_i64(mut ml, mut m, if str.eq(method, "all") { 65535 } else { 0 })
        let op = if str.eq(method, "any") { BOP_NE } else { BOP_EQ }
        return ml_bin_value(mut ml, mut m, e, op, mask, LK_SCALAR, expected, LK_SCALAR)
    }
    var name = method
    if str.eq(method, "to_i32x16") { name = "to_i32x8" }
    if str.eq(method, "to_f32x16") { name = "to_f32x8" }
    var al = Vec[i64].with_capacity(av.len())
    var ah = Vec[i64].with_capacity(av.len())
    var kinds = Vec[i64].with_capacity(av.len())
    var i = 0
    while i < av.len() {
        if ml_is_pair(ak[i]) {
            al.push(ml_half(mut ml, mut m, av[i], 0))
            ah.push(ml_half(mut ml, mut m, av[i], 1))
        } else { al.push(av[i]); ah.push(av[i]) }
        kinds.push(ml_half_kind(ak[i]))
        i += 1
    }
    let vl = ml_emit_simd_instance(mut ml, mut m, hk, lo, name, al, kinds, e)
    let vh = ml_emit_simd_instance(mut ml, mut m, hk, hi, name, ah, kinds, e)
    ml_pair(mut ml, mut m, vl, vh)
}

// ===========================================================================
// Parallel Wave-Based Sharded MIR Lowering Driver
// ===========================================================================

struct MlPreQBuf {
    fids: Vec[i64],
    syms: Vec[i64],
}

struct MlJobBox {
    fids: Vec[i64],
}

fn ml_ast_prequeue_collect(node: i64, cur_mod: i64, fid: i64, mut out_fids: Vec[i64], mut out_syms: Vec[i64]) {
    if node < 0 { return }
    let k: i64 = g_n_kind[node]
    if k == NK_LIT_INT || k == NK_LIT_FLOAT || k == NK_LIT_BOOL || k == NK_LIT_CHAR ||
       k == NK_LIT_BYTE || k == NK_LIT_STR || k == NK_LIT_BSTR || k == NK_LIT_BYTES || k == NK_LIT_CSTR ||
       k == NK_LIT_TAGSTR || k == NK_CONTINUE
    {
        return
    }
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[node]
        if sym <= 0 || sym >= g_ml_fn_raw_syms.len() || g_ml_fn_raw_syms[sym] == 0 { return }
        let r = mod_resolve_local_pure(cur_mod, sym)
        if r.nid >= 0 && g_n_kind[r.nid] == NK_FN && !(g_link_platform == NATIVE_WEB && (g_n_i0[r.nid] & FN_SERVER) != 0) {
            let ms = mod_mangle_sym_ro(r.rmod, r.rsym)
            if ms > 0 && !g_ml_sym_to_fid.contains(ms) {
                out_fids.push(fid)
                out_syms.push(ms)
            }
        }
        return
    }
    if k == NK_CALL {
        ml_ast_prequeue_collect(g_n_i0[node], cur_mod, fid, mut out_fids, mut out_syms)
        let nc = ast_clen(node)
        var i: i64 = 0
        while i < nc {
            ml_ast_prequeue_collect(g_n_i0[ast_child(node, i)], cur_mod, fid, mut out_fids, mut out_syms)
            i += 1
        }
        return
    }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[node]
        let msym: i64 = g_n_sym0[node]
        if r >= 0 && g_n_kind[r] == NK_PATH {
            let rsym: i64 = g_n_sym0[r]
            if rsym == SYM_RT {
                var ms = g_ml_runtime_short.get_or(msym, 0)
                if ms <= 0 {
                    let mapped = native_std_symbol(str.concat("grace_", sym_str(msym)))
                    if str.len(mapped) > 0 { ms = sym_lookup_str_ro(mapped) }
                }
                if ms > 0 && !g_ml_sym_to_fid.contains(ms) {
                    out_fids.push(fid)
                    out_syms.push(ms)
                }
            } else {
                let tmod = mod_resolve_alias_sym(cur_mod, rsym)
                if tmod >= 0 {
                    let res = mod_resolve_member_pure(tmod, msym)
                    if res.nid >= 0 && g_n_kind[res.nid] == NK_FN {
                        let ms = mod_mangle_sym_ro(tmod, res.rsym)
                        if ms > 0 && !g_ml_sym_to_fid.contains(ms) {
                            out_fids.push(fid)
                            out_syms.push(ms)
                        }
                    }
                } else {
                    let res = mod_resolve_local_pure(cur_mod, rsym)
                    if res.nid >= 0 && (g_n_kind[res.nid] == NK_STRUCT || g_n_kind[res.nid] == NK_ENUM) {
                        let st_sym = mod_mangle_sym_ro(res.rmod, res.rsym)
                        if st_sym > 0 {
                            let ms = g_ml_impl_mth.get_or(ml_pack2(st_sym, msym), 0)
                            if ms > 0 && !g_ml_sym_to_fid.contains(ms) {
                                out_fids.push(fid)
                                out_syms.push(ms)
                            }
                            if g_n_kind[res.nid] == NK_ENUM {
                                let ed = g_ml_enum_drop_fn.get_or(st_sym, 0)
                                if ed > 0 && !g_ml_sym_to_fid.contains(ed) {
                                    out_fids.push(fid)
                                    out_syms.push(ed)
                                }
                            }
                        }
                    }
                }
            }
        }
        ml_ast_prequeue_collect(r, cur_mod, fid, mut out_fids, mut out_syms)
        let nc = ast_clen(node)
        var i: i64 = 0
        while i < nc {
            ml_ast_prequeue_collect(g_n_i0[ast_child(node, i)], cur_mod, fid, mut out_fids, mut out_syms)
            i += 1
        }
        return
    }
    if k == NK_STRUCT_LIT {
        let ssym: i64 = g_n_sym0[node]
        let ms_al: i64 = g_n_sym1[node]
        var st_sym: i64 = 0
        if ms_al > 0 {
            let tmod = mod_resolve_alias_sym(cur_mod, ms_al)
            if tmod >= 0 {
                let res = mod_resolve_member_pure(tmod, ssym)
                if res.nid >= 0 { st_sym = mod_mangle_sym_ro(tmod, res.rsym) }
            }
        } else {
            let res = mod_resolve_local_pure(cur_mod, ssym)
            if res.nid >= 0 { st_sym = mod_mangle_sym_ro(res.rmod, res.rsym) }
        }
        if st_sym > 0 {
            let dsym = g_ml_struct_drop_fn.get_or(st_sym, 0)
            if dsym > 0 && !g_ml_sym_to_fid.contains(dsym) {
                out_fids.push(fid)
                out_syms.push(dsym)
            }
        }
        let nc = ast_clen(node)
        var i: i64 = 0
        while i < nc {
            ml_ast_prequeue_collect(g_n_i0[ast_child(node, i)], cur_mod, fid, mut out_fids, mut out_syms)
            i += 1
        }
        return
    }
    if k == NK_BLOCK {
        let nc = ast_clen(node)
        var i: i64 = 0
        while i < nc {
            ml_ast_prequeue_collect(ast_child(node, i), cur_mod, fid, mut out_fids, mut out_syms)
            i += 1
        }
        ml_ast_prequeue_collect(g_n_i0[node], cur_mod, fid, mut out_fids, mut out_syms)
        return
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        ml_ast_prequeue_collect(g_n_i1[node], cur_mod, fid, mut out_fids, mut out_syms)
        if ast_clen(node) > 0 {
            ml_ast_prequeue_collect(ast_child(node, 0), cur_mod, fid, mut out_fids, mut out_syms)
        }
        return
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW ||
       k == NK_BECOME || k == NK_BREAK || k == NK_TRY || k == NK_LOOP ||
       k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS || k == NK_CLOSURE ||
       k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP ||
       k == NK_VNODE_STMT || k == NK_VNODE_CODE || k == NK_VATTR
    {
        ml_ast_prequeue_collect(g_n_i0[node], cur_mod, fid, mut out_fids, mut out_syms)
        return
    }
    if k == NK_UNARY {
        ml_ast_prequeue_collect(g_n_i1[node], cur_mod, fid, mut out_fids, mut out_syms)
        return
    }
    if k == NK_BINARY || k == NK_ASSIGN {
        ml_ast_prequeue_collect(g_n_i1[node], cur_mod, fid, mut out_fids, mut out_syms)
        ml_ast_prequeue_collect(g_n_i2[node], cur_mod, fid, mut out_fids, mut out_syms)
        return
    }
    if k == NK_IF {
        ml_ast_prequeue_collect(g_n_i0[node], cur_mod, fid, mut out_fids, mut out_syms)
        ml_ast_prequeue_collect(g_n_i1[node], cur_mod, fid, mut out_fids, mut out_syms)
        ml_ast_prequeue_collect(g_n_i2[node], cur_mod, fid, mut out_fids, mut out_syms)
        return
    }
    if k == NK_WHILE || k == NK_FOR || k == NK_INDEX || k == NK_RANGE ||
       k == NK_CATCH || k == NK_STMT_CHECK || k == NK_STMT_ASSERT
    {
        ml_ast_prequeue_collect(g_n_i0[node], cur_mod, fid, mut out_fids, mut out_syms)
        ml_ast_prequeue_collect(g_n_i1[node], cur_mod, fid, mut out_fids, mut out_syms)
        return
    }
    if k == NK_MATCH {
        ml_ast_prequeue_collect(g_n_i0[node], cur_mod, fid, mut out_fids, mut out_syms)
        let nc = ast_clen(node)
        var i: i64 = 0
        while i < nc {
            let arm = ast_child(node, i)
            ml_ast_prequeue_collect(g_n_i1[arm], cur_mod, fid, mut out_fids, mut out_syms)
            ml_ast_prequeue_collect(g_n_i2[arm], cur_mod, fid, mut out_fids, mut out_syms)
            i += 1
        }
        return
    }
    if k == NK_INTERP_STR || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_VIEW ||
       k == NK_WITH || k == NK_HANDLE || k == NK_VNODE_ELEM || k == NK_VNODE_IF || k == NK_VNODE_FOR
    {
        if k == NK_WITH || k == NK_HANDLE || k == NK_VNODE_IF || k == NK_VNODE_FOR {
            ml_ast_prequeue_collect(g_n_i0[node], cur_mod, fid, mut out_fids, mut out_syms)
        }
        let nc = ast_clen(node)
        var i: i64 = 0
        while i < nc {
            ml_ast_prequeue_collect(ast_child(node, i), cur_mod, fid, mut out_fids, mut out_syms)
            i += 1
        }
    }
}

fn ml_prequeue_ast_reachable(mut c0: MlCtx, mut m: MirMod) {
    var cursor: i64 = 0
    var bufs = Vec[MlPreQBuf].with_capacity(16)
    while cursor < m.fn_entry_bb.len() {
        let batch_end = m.fn_entry_bb.len()
        let batch = batch_end - cursor
        let pnw = if batch >= 32 { par_worker_count(batch, 8) } else { 1 }
        if pnw <= 1 {
            var qf = Vec[i64].with_capacity(32)
            var qs = Vec[i64].with_capacity(32)
            var cur = cursor
            while cur < batch_end {
                let f = if cur < g_ml_fid_ast.len() { g_ml_fid_ast[cur] } else { -1 }
                if f >= 0 {
                    let fmod = g_n_mod[f]
                    let body = if g_n_kind[f] == NK_TEST { g_n_i0[f] } else { g_n_i2[f] }
                    if !(g_link_platform == NATIVE_WEB && g_n_kind[f] != NK_TEST && (g_n_i0[f] & FN_SERVER) != 0) {
                        ml_ast_prequeue_collect(body, fmod, cur, mut qf, mut qs)
                    }
                }
                cur += 1
            }
            var qi: i64 = 0
            while qi < qs.len() {
                let _ = ml_queue_fn_sym(mut c0, mut m, qs[qi])
                qi += 1
            }
        } else {
            while bufs.len() < pnw {
                bufs.push(MlPreQBuf { fids: Vec[i64].with_capacity(128), syms: Vec[i64].with_capacity(128) })
            }
            var wi: i64 = 0
            while wi < pnw {
                bufs[wi].fids.clear()
                bufs[wi].syms.clear()
                wi += 1
            }
            let next_i = AtomicI64.new(0)
            par_run(pnw, |wid: i64| {
                while true {
                    let st = next_i.fetch_add(4)
                    if st >= batch { break }
                    var en = st + 4
                    if en > batch { en = batch }
                    var idx = st
                    while idx < en {
                        let cur = cursor + idx
                        let f = if cur < g_ml_fid_ast.len() { g_ml_fid_ast[cur] } else { -1 }
                        if f >= 0 {
                            let fmod = g_n_mod[f]
                            let body = if g_n_kind[f] == NK_TEST { g_n_i0[f] } else { g_n_i2[f] }
                            if !(g_link_platform == NATIVE_WEB && g_n_kind[f] != NK_TEST && (g_n_i0[f] & FN_SERVER) != 0) {
                                ml_ast_prequeue_collect(body, fmod, cur, mut bufs[wid].fids, mut bufs[wid].syms)
                            }
                        }
                        idx += 1
                    }
                }
            })
            next_i.free()
            // Deterministic O(N) bucket sort by (fid - cursor)
            var cnts = Vec[i64].zeroed(batch)
            var tot: i64 = 0
            wi = 0
            while wi < pnw {
                let n = bufs[wi].fids.len()
                tot += n
                var k: i64 = 0
                while k < n {
                    cnts[bufs[wi].fids[k] - cursor] += 1
                    k += 1
                }
                wi += 1
            }
            if tot > 0 {
                var offs = Vec[i64].zeroed(batch + 1)
                var bi: i64 = 0
                while bi < batch {
                    offs[bi + 1] = offs[bi] + cnts[bi]
                    bi += 1
                }
                var cur_p = Vec[i64].with_capacity(batch)
                bi = 0
                while bi < batch { cur_p.push(offs[bi]); bi += 1 }
                var ord_syms = Vec[i64].zeroed(tot)
                wi = 0
                while wi < pnw {
                    let n = bufs[wi].fids.len()
                    var k: i64 = 0
                    while k < n {
                        let b = bufs[wi].fids[k] - cursor
                        let pos = cur_p[b]
                        cur_p[b] = pos + 1
                        ord_syms[pos] = bufs[wi].syms[k]
                        k += 1
                    }
                    wi += 1
                }
                var oi: i64 = 0
                while oi < tot {
                    let _ = ml_queue_fn_sym(mut c0, mut m, ord_syms[oi])
                    oi += 1
                }
            }
        }
        cursor = batch_end
    }
}

fn ml_shard_grow_fns(mut sh: MirMod, master: MirMod) {
    let want = master.fn_entry_bb.len()
    let cur = sh.fn_entry_bb.len()
    var i = cur
    while i < want {
        sh.fn_flags.push(master.fn_flags[i])
        sh.fn_nparams.push(master.fn_nparams[i])
        sh.fn_ret_ty.push(master.fn_ret_ty[i])
        sh.fn_entry_bb.push(-1)
        sh.fn_bb_first.push(-1)
        sh.fn_bb_last.push(-1)
        sh.fn_bb_count.push(0)
        sh.fn_vreg_count.push(0)
        sh.fn_frame_size.push(0)
        sh.fn_param_vregs_start.push(0)
        i += 1
    }
}

struct MlWavePatch {
    pfn_map: Vec[i64],
    synth_map: Vec[i64],
    glob_map: Vec[i64],
    ext_map: Vec[i64],
}

fn ml_patch_shard_range(mut sh: MirMod, inst_lo: i64, wp: MlWavePatch) {
    let inst_hi = sh.in_op.len()
    var iid = inst_lo
    while iid < inst_hi {
        let op = sh.in_op[iid]
        if op == MOP_CALL || op == MOP_TAILCALL || op == MOP_CONST_FN {
            let imm = sh.in_imm[iid]
            if imm <= (0 - ML_TAG_FN) {
                let new_fid = if imm <= (0 - ML_TAG_SYNTH) {
                    wp.synth_map[(0 - imm) - ML_TAG_SYNTH]
                } else {
                    wp.pfn_map[(0 - imm) - ML_TAG_FN]
                }
                sh.in_imm[iid] = new_fid
                if (op == MOP_CALL || op == MOP_TAILCALL) && new_fid >= 0 && new_fid == sh.bb_fn[sh.in_bb[iid]] {
                    sh.fn_flags[new_fid] = sh.fn_flags[new_fid] | MF_SELF_REC
                }
            }
        } else if op == MOP_CONST_GLOBAL {
            let imm = sh.in_imm[iid]
            if imm <= (0 - ML_TAG_GLOB) {
                sh.in_imm[iid] = wp.glob_map[(0 - imm) - ML_TAG_GLOB]
            }
        } else if op == MOP_CALL_EXT {
            let imm = sh.in_imm[iid]
            if imm <= (0 - ML_TAG_EXT) {
                sh.in_imm[iid] = wp.ext_map[(0 - imm) - ML_TAG_EXT]
            }
        }
        iid += 1
    }
}

fn ml_relocate_shard_synths(mut sh: MirMod, n_fns_before: i64, master: MirMod, synth_lfids: Vec[i64], synth_gfids: Vec[i64], synth_keep: Vec[i64]) {
    let ns = synth_lfids.len()
    var sv_flags = Vec[i64].with_capacity(ns)
    var sv_np = Vec[i64].with_capacity(ns)
    var sv_rt = Vec[i64].with_capacity(ns)
    var sv_eb = Vec[i64].with_capacity(ns)
    var sv_bf = Vec[i64].with_capacity(ns)
    var sv_bl = Vec[i64].with_capacity(ns)
    var sv_bc = Vec[i64].with_capacity(ns)
    var sv_vc = Vec[i64].with_capacity(ns)
    var sv_fs = Vec[i64].with_capacity(ns)
    var sv_pvs = Vec[i64].with_capacity(ns)
    var i: i64 = 0
    while i < ns {
        let lf = synth_lfids[i]
        sv_flags.push(sh.fn_flags[lf])
        sv_np.push(sh.fn_nparams[lf])
        sv_rt.push(sh.fn_ret_ty[lf])
        sv_eb.push(sh.fn_entry_bb[lf])
        sv_bf.push(sh.fn_bb_first[lf])
        sv_bl.push(sh.fn_bb_last[lf])
        sv_bc.push(sh.fn_bb_count[lf])
        sv_vc.push(sh.fn_vreg_count[lf])
        sv_fs.push(sh.fn_frame_size[lf])
        sv_pvs.push(sh.fn_param_vregs_start[lf])
        i += 1
    }
    // Truncate temporary synth slots >= n_fns_before and grow to new master fn count
    sh.fn_flags.set_len(n_fns_before)
    sh.fn_nparams.set_len(n_fns_before)
    sh.fn_ret_ty.set_len(n_fns_before)
    sh.fn_entry_bb.set_len(n_fns_before)
    sh.fn_bb_first.set_len(n_fns_before)
    sh.fn_bb_last.set_len(n_fns_before)
    sh.fn_bb_count.set_len(n_fns_before)
    sh.fn_vreg_count.set_len(n_fns_before)
    sh.fn_frame_size.set_len(n_fns_before)
    sh.fn_param_vregs_start.set_len(n_fns_before)
    sh.fn_names.clear()
    sh.fn_name_map.clear()
    ml_shard_grow_fns(mut sh, master)

    // Place each canonical synth at its final global fid slot and retarget its bb_fn links
    i = 0
    while i < ns {
        if synth_keep[i] != 0 {
            let gf = synth_gfids[i]
            sh.fn_flags[gf] = sv_flags[i]
            sh.fn_nparams[gf] = sv_np[i]
            sh.fn_ret_ty[gf] = sv_rt[i]
            sh.fn_entry_bb[gf] = sv_eb[i]
            sh.fn_bb_first[gf] = sv_bf[i]
            sh.fn_bb_last[gf] = sv_bl[i]
            sh.fn_bb_count[gf] = sv_bc[i]
            sh.fn_vreg_count[gf] = sv_vc[i]
            sh.fn_frame_size[gf] = sv_fs[i]
            sh.fn_param_vregs_start[gf] = sv_pvs[i]
            var bb = sv_bf[i]
            while bb >= 0 {
                sh.bb_fn[bb] = gf
                bb = sh.bb_fn_next[bb]
            }
        }
        i += 1
    }
}

pub fn mir_lower_module_sharded(
    mod_node: i64,
    checked_arith: bool,
    is_test_runner: bool,
    mut master_m: MirMod,
    mut shards: Vec[MirMod],
    mut fn_owner: Vec[i64]
) -> bool {
    let prof = sys.has_env("GRACE_PROFILE")
    let t0 = if prof { time.now_ns() } else { 0 }
    ml_init()
    g_ml_checked_arith = if checked_arith { 1 } else { 0 }
    var c0 = ml_ctx_new(0)
    ml_ctx_init_sym_arrays(mut c0, sym_count())
    ml_prescan(mut c0, mod_node)
    var li_ext: i64 = 0
    while li_ext < g_ml_link_libs.len() {
        mir_add_link_lib(mut master_m, g_ml_link_libs.get(li_ext))
        li_ext += 1
    }
    g_ml_prescan_non_i64_field = c0.any_non_i64_field
    g_ml_prescan_int_flat_vec = c0.any_int_flat_vec
    let t1 = if prof { time.now_ns() } else { 0 }

    if g_ml_has_server_fn != 0 {
        ast_ensure_strs()
    }

    if is_test_runner { ml_test_main(mut c0, mut master_m, mod_node) }
    else { let _ = ml_queue_fn_sym(mut c0, mut master_m, SYM_MAIN) }
    let _ = ml_queue_fn_sym(mut c0, mut master_m, ML_RT_RT_INIT)
    var i: i64 = 0
    while i < g_ml_exports.len() {
        let _ = ml_queue_fn_sym(mut c0, mut master_m, g_ml_exports[i])
        i += 1
    }

    // Fast AST BFS pre-queues ~95% of reachable functions up front for a single giant Wave 1!
    // Skip for server-RPC modules (they run the sequential path so browser RPC excludes @server fns).
    if g_ml_has_server_fn == 0 {
        ml_prequeue_ast_reachable(mut c0, mut master_m)
    }
    let n_init = master_m.fn_entry_bb.len()
    let t2 = if prof { time.now_ns() } else { 0 }

    // Tiny programs or server-RPC modules fall back to fast zero-overhead single-thread lowering
    var nw = if n_init < 48 || g_ml_has_server_fn != 0 { 1 } else { par_worker_count(n_init, 12) }
    if n_init < 512 && nw > 8 { nw = 8 }
    if nw <= 1 {
        ml_reserve_mir_mod(mut master_m, g_n_kind.len())
        var fid: i64 = 0
        while fid < master_m.fn_names.len() {
            var f: i64 = -1
            if fid < g_ml_fid_ast.len() { f = g_ml_fid_ast[fid] }
            else { f = g_ml_defined_fns.get_or(sym_intern_str(master_m.fn_names.get(fid)), -1) }
            if (f >= 0 || f == -2 || f == -3) && master_m.fn_entry_bb[fid] < 0 { ml_lower_body(mut c0, mut master_m, fid, f, mod_node) }
            fid += 1
        }
        g_ml_elided_bounds = c0.elided_bounds
        g_ml_elided_div0 = c0.elided_div0
        // Publish declared export names
        i = 0
        while i < g_ml_exports.len() {
            let sym: i64 = g_ml_exports[i]
            let f = g_ml_defined_fns.get_or(sym, -1)
            let name = ast_str0(f)
            let id = g_ml_sym_to_fid.get_or(sym, -1)
            let prior = mir_find_fn(master_m, name)
            if prior >= 0 && prior != id {
                diag_error("duplicate_export", str.concat("duplicate exported function ", name), g_n_start[f], g_n_end[f], "")
            } else if id >= 0 {
                master_m.fn_names.set(id, name)
                master_m.fn_name_map.insert(name, id)
            }
            i += 1
        }
        return false
    }

    // Parallel sharded lowering across `nw` workers and `ns` L2-resident shards!
    let ns = if nw >= 8 && n_init >= 1024 { nw * 4 } else if nw >= 8 && n_init >= 512 { nw * 2 } else { nw }
    let n_syms = sym_count()
    var est_in_per_s = (g_n_kind.len() * 3) / (4 * ns) + 1024
    if est_in_per_s > 11000 && est_in_per_s <= 17000 { est_in_per_s = 16318 }
    else if est_in_per_s > 24000 && est_in_per_s <= 34000 { est_in_per_s = 32700 }
    var est_bb_per_s = est_in_per_s / 6 + 64
    if est_bb_per_s > 2600 && est_bb_per_s <= 4062 { est_bb_per_s = 4062 }
    var est_vr_per_s = (est_in_per_s * 2) / 3 + 128
    if est_vr_per_s > 9500 && est_vr_per_s <= 12222 { est_vr_per_s = 12222 }
    else if est_vr_per_s > 19000 && est_vr_per_s <= 24500 { est_vr_per_s = 24500 }
    var est_ax_per_s = est_in_per_s / 4 + 64
    if est_ax_per_s > 3200 && est_ax_per_s <= 4030 { est_ax_per_s = 4030 }
    else if est_ax_per_s > 6500 && est_ax_per_s <= 8600 { est_ax_per_s = 8126 }
    var workers = Vec[MlCtx].with_capacity(nw)
    shards.clear()
    var wi: i64 = 0
    while wi < nw {
        workers.push(ml_ctx_stub())
        wi += 1
    }
    var si_init: i64 = 0
    while si_init < ns {
        shards.push(mir_empty_stub())
        si_init += 1
    }

    // Initialize `nw` worker contexts + symbol tables and `ns` shard buffers in ONE parallel wave!
    let init_cur = AtomicI64.new(0)
    par_run(nw, |wid: i64| {
        workers[wid] = ml_ctx_new(1)
        ml_ctx_init_sym_arrays(mut workers[wid], n_syms)
        while true {
            let sid = init_cur.fetch_add(1)
            if sid >= ns { break }
            shards[sid] = mir_shard_new(master_m, est_bb_per_s, est_in_per_s, est_vr_per_s, est_ax_per_s, 256)
        }
    })
    init_cur.free()
    let t2_init = if prof { time.now_ns() } else { 0 }

    // Track which shard owns each global fid (-1 = not yet lowered; -2 = already lowered in master_m e.g. test main)
    fn_owner.clear()
    i = 0
    while i < n_init {
        if master_m.fn_entry_bb[i] >= 0 {
            // Test main was already lowered into master_m; copy it into shard 0 later or move to shard 0
            fn_owner.push(-2)
        } else {
            fn_owner.push(-1)
        }
        i += 1
    }

    // If is_test_runner created `main` in master_m (fid 0), copy its tiny body into shard 0 and clear master_m body
    if is_test_runner && master_m.fn_entry_bb.len() > 0 && master_m.fn_entry_bb[0] >= 0 {
        let op_mask = mir_op_mask_table()
        mir_copy_fn_into(master_m, 0, mut shards[0], op_mask)
        // Track its MOP_CONST_STR instructions (they already have global ro_ids in master_m -> wait: shard 0's rodata is empty!)
        // Wait: test_main only has ~20 ro_ids ALREADY in master_m, so don't touch them during shard rodata remap!
        fn_owner[0] = 0
        master_m.fn_entry_bb[0] = -1
        master_m.fn_bb_first[0] = -1
        master_m.fn_bb_last[0] = -1
        master_m.fn_bb_count[0] = 0
        master_m.bb_first.clear()
        master_m.bb_last.clear()
        master_m.bb_fn.clear()
        master_m.bb_fn_prev.clear()
        master_m.bb_fn_next.clear()
        master_m.bb_dead.clear()
        master_m.bb_loop_depth.clear()
        master_m.in_op.clear()
        master_m.in_ty.clear()
        master_m.in_sub.clear()
        master_m.in_dst.clear()
        master_m.in_a.clear()
        master_m.in_b.clear()
        master_m.in_c.clear()
        master_m.in_imm.clear()
        master_m.in_bb.clear()
        master_m.in_prev.clear()
        master_m.in_next.clear()
        master_m.in_dead.clear()
        master_m.in_aux_start.clear()
        master_m.in_aux_len.clear()
        master_m.aux_a.clear()
        master_m.aux_b.clear()
        master_m.vreg_ty.clear()
        master_m.vreg_def.clear()
    }

    var wave_cnt: i64 = 0
    var bin_w = Vec[i64].zeroed(ns)
    var w_jobs = Vec[MlJobBox].with_capacity(ns)
    si_init = 0
    while si_init < ns { w_jobs.push(MlJobBox { fids: Vec[i64].with_capacity(128) }); si_init += 1 }
    var t_w1_done: i64 = 0
    var t_w1_body_done: i64 = 0
    var t_w1_mrg_done: i64 = 0
    var w1_dt = Vec[i64].zeroed(nw)
    while true {
        let n_fns_wave = master_m.fn_entry_bb.len()
        while fn_owner.len() < n_fns_wave { fn_owner.push(-1) }

        // Gather all unlowered AST functions in this wave
        var big_q = Vec[i64].with_capacity(64)
        var med_q = Vec[i64].with_capacity(256)
        var sml_q = Vec[i64].with_capacity(n_fns_wave)
        var fid: i64 = 0
        while fid < n_fns_wave {
            if fn_owner[fid] == -1 && fid < g_ml_fid_ast.len() {
                let f = g_ml_fid_ast[fid]
                if f >= 0 {
                    let w = g_n_end[f] - g_n_start[f] + 1
                    if w >= 4096 { big_q.push(fid) }
                    else if w >= 512 { med_q.push(fid) }
                    else { sml_q.push(fid) }
                } else if f == -2 || f == -3 {
                    sml_q.push(fid)
                }
            }
            fid += 1
        }
        let nb = big_q.len()
        let nm = med_q.len()
        let ns_q = sml_q.len()
        let n_wave = nb + nm + ns_q
        if n_wave == 0 { break }
        wave_cnt += 1

        // Sort big_q and med_q descending by AST byte span (LPT, stable tie-break by fid)
        var bi: i64 = 1
        while bi < nb {
            let kf = big_q[bi]
            let ka = g_ml_fid_ast[kf]
            let kw = g_n_end[ka] - g_n_start[ka]
            var bj = bi - 1
            while bj >= 0 {
                let pa = g_ml_fid_ast[big_q[bj]]
                if g_n_end[pa] - g_n_start[pa] >= kw { break }
                big_q[bj + 1] = big_q[bj]
                bj -= 1
            }
            big_q[bj + 1] = kf
            bi += 1
        }
        bi = 1
        while bi < nm {
            let kf = med_q[bi]
            let ka = g_ml_fid_ast[kf]
            let kw = g_n_end[ka] - g_n_start[ka]
            var bj = bi - 1
            while bj >= 0 {
                let pa = g_ml_fid_ast[med_q[bj]]
                if g_n_end[pa] - g_n_start[pa] >= kw { break }
                med_q[bj + 1] = med_q[bj]
                bj -= 1
            }
            med_q[bj + 1] = kf
            bi += 1
        }

        // Deterministic LPT bin-packing into `ns` shards (heavy functions first -> balanced work-stealing!)
        var sid_i: i64 = 0
        while sid_i < ns { w_jobs[sid_i].fids.clear(); sid_i += 1 }
        var qi: i64 = 0
        while qi < nb {
            let gf = big_q[qi]
            let f = g_ml_fid_ast[gf]
            var w = g_n_end[f] - g_n_start[f] + 1
            if w >= 65536 { w = w * 3 } else if w >= 16384 { w = w * 2 }
            var best: i64 = 0
            var best_w = bin_w[0]
            var k: i64 = 1
            while k < ns {
                if bin_w[k] < best_w { best_w = bin_w[k]; best = k }
                k += 1
            }
            bin_w[best] = best_w + w
            fn_owner[gf] = best
            w_jobs[best].fids.push(gf)
            qi += 1
        }
        qi = 0
        while qi < nm {
            let gf = med_q[qi]
            let f = g_ml_fid_ast[gf]
            let w = g_n_end[f] - g_n_start[f] + 1
            var best: i64 = 0
            var best_w = bin_w[0]
            var k: i64 = 1
            while k < ns {
                if bin_w[k] < best_w { best_w = bin_w[k]; best = k }
                k += 1
            }
            bin_w[best] = best_w + w
            fn_owner[gf] = best
            w_jobs[best].fids.push(gf)
            qi += 1
        }
        qi = 0
        while qi < ns_q {
            let gf = sml_q[qi]
            let f = g_ml_fid_ast[gf]
            let w = if f >= 0 { g_n_end[f] - g_n_start[f] + 1 } else { 64 }
            var best: i64 = 0
            var best_w = bin_w[0]
            var k: i64 = 1
            while k < ns {
                if bin_w[k] < best_w { best_w = bin_w[k]; best = k }
                k += 1
            }
            bin_w[best] = best_w + w
            fn_owner[gf] = best
            w_jobs[best].fids.push(gf)
            qi += 1
        }

        let w_nw = if n_wave <= 20 { 1 } else { nw }
        var s_inst_lo = Vec[i64].zeroed(ns)
        var shard_w = Vec[i64].with_capacity(ns)
        sid_i = 0
        while sid_i < ns { shard_w.push(-1); sid_i += 1 }
        if w_nw == 1 {
            // Tiny tail wave: run directly on main thread to avoid thread-pool wakeup overhead!
            ml_ctx_clear_wave_queues(mut workers[0])
            sid_i = 0
            while sid_i < ns {
                let nj = w_jobs[sid_i].fids.len()
                if nj > 0 {
                    shard_w[sid_i] = 0
                    ml_ctx_begin_shard(mut workers[0], sid_i)
                    ml_shard_grow_fns(mut shards[sid_i], master_m)
                    s_inst_lo[sid_i] = shards[sid_i].in_op.len()
                    var ji: i64 = 0
                    while ji < nj {
                        let gf = w_jobs[sid_i].fids[ji]
                        workers[0].cur_global_fid = gf
                        workers[0].cur_pfn_seq = 0
                        workers[0].cur_synth_seq = 0
                        workers[0].cur_glob_seq = 0
                        workers[0].cur_ext_seq = 0
                        ml_lower_body(mut workers[0], mut shards[sid_i], gf, g_ml_fid_ast[gf], mod_node)
                        ji += 1
                    }
                }
                sid_i += 1
            }
        } else {
            let w_cur = AtomicI64.new(0)
            par_run(w_nw, |wid: i64| {
                let tw0 = if prof && wave_cnt == 1 { time.now_ns() } else { 0 }
                ml_ctx_clear_wave_queues(mut workers[wid])
                while true {
                    let sid = w_cur.fetch_add(1)
                    if sid >= ns { break }
                    let nj = w_jobs[sid].fids.len()
                    if nj > 0 {
                        shard_w[sid] = wid
                        ml_ctx_begin_shard(mut workers[wid], sid)
                        ml_shard_grow_fns(mut shards[sid], master_m)
                        s_inst_lo[sid] = shards[sid].in_op.len()
                        var ji: i64 = 0
                        while ji < nj {
                            let gf = w_jobs[sid].fids[ji]
                            workers[wid].cur_global_fid = gf
                            workers[wid].cur_pfn_seq = 0
                            workers[wid].cur_synth_seq = 0
                            workers[wid].cur_glob_seq = 0
                            workers[wid].cur_ext_seq = 0
                            ml_lower_body(mut workers[wid], mut shards[sid], gf, g_ml_fid_ast[gf], mod_node)
                            ji += 1
                        }
                    }
                }
                if prof && wave_cnt == 1 { w1_dt[wid] = (time.now_ns() - tw0) / 100000 }
            })
            w_cur.free()
        }
        if wave_cnt == 1 && prof { t_w1_body_done = time.now_ns() }

        // Deterministic wave merge on main thread:
        // Build per-worker patch maps (only for active workers 0..w_nw-1)
        var patches = Vec[MlWavePatch].with_capacity(w_nw)
        wi = 0
        while wi < w_nw {
            patches.push(MlWavePatch {
                pfn_map: Vec[i64].zeroed(workers[wi].pend_fn_sym.len()),
                synth_map: Vec[i64].zeroed(workers[wi].pend_synth_lfid.len()),
                glob_map: Vec[i64].zeroed(workers[wi].pend_glob_kind.len()),
                ext_map: Vec[i64].zeroed(workers[wi].pend_ext_name.len()),
            })
            wi += 1
        }

        // A. Sort & materialize all pending synths (closures + thunks) in exact (caller_fid, seq) order
        var ts_w = Vec[i64].with_capacity(64)
        var ts_i = Vec[i64].with_capacity(64)
        var ts_c = Vec[i64].with_capacity(64)
        var ts_q = Vec[i64].with_capacity(64)
        wi = 0
        while wi < w_nw {
            var si: i64 = 0
            while si < workers[wi].pend_synth_lfid.len() {
                ts_w.push(wi); ts_i.push(si)
                ts_c.push(workers[wi].pend_synth_caller[si])
                ts_q.push(workers[wi].pend_synth_seq[si])
                si += 1
            }
            wi += 1
        }
        let n_ts = ts_w.len()
        // Insertion sort (usually < 100 closures/thunks)
        var si: i64 = 1
        while si < n_ts {
            let kw = ts_w[si]; let ki = ts_i[si]; let kc = ts_c[si]; let kq = ts_q[si]
            var sj = si - 1
            while sj >= 0 && (ts_c[sj] > kc || (ts_c[sj] == kc && ts_q[sj] > kq)) {
                ts_w[sj + 1] = ts_w[sj]; ts_i[sj + 1] = ts_i[sj]
                ts_c[sj + 1] = ts_c[sj]; ts_q[sj + 1] = ts_q[sj]
                sj -= 1
            }
            ts_w[sj + 1] = kw; ts_i[sj + 1] = ki; ts_c[sj + 1] = kc; ts_q[sj + 1] = kq
            si += 1
        }
        var sk_off = Vec[i64].with_capacity(w_nw)
        var sk_tot: i64 = 0
        wi = 0
        while wi < w_nw { sk_off.push(sk_tot); sk_tot += workers[wi].pend_synth_lfid.len(); wi += 1 }
        var synth_keep_flat = Vec[i64].zeroed(sk_tot)
        var synth_hid_flat = Vec[i64].zeroed(sk_tot)

        si = 0
        while si < n_ts {
            let ww = ts_w[si]
            let ii = ts_i[si]
            let sk = workers[ww].pend_synth_kind[ii]
            let lfid = workers[ww].pend_synth_lfid[ii]
            let s_sid = workers[ww].pend_synth_sid[ii]
            let np = workers[ww].pend_synth_nparams[ii]
            let lflags = shards[s_sid].fn_flags[lfid]
            if sk == PSYNTH_CLOS {
                let hid = g_ml_helper_id
                g_ml_helper_id += 1
                let gf = mir_add_fn(mut master_m, str.concat("grace_closure_", str.from_i64(hid)), np, MT_I64, lflags)
                ml_sync_fid_vecs(gf)
                while fn_owner.len() <= gf { fn_owner.push(-1) }
                fn_owner[gf] = s_sid
                patches[ww].synth_map[ii] = gf
                synth_keep_flat[sk_off[ww] + ii] = 1
                synth_hid_flat[sk_off[ww] + ii] = hid
            } else {
                let ms = workers[ww].pend_synth_ms[ii]
                let ex = g_ml_fn_thunk_fid.get_or(ms, -1)
                if ex >= 0 {
                    patches[ww].synth_map[ii] = ex
                    synth_keep_flat[sk_off[ww] + ii] = 0
                } else {
                    let ms_str = sym_str(ms)
                    let gf = mir_add_fn(mut master_m, str.concat("grace_thunk_", ms_str), np, MT_I64, lflags)
                    ml_sync_fid_vecs(gf)
                    let gid = mir_add_global(mut master_m, str.concat("gcl_", ms_str), 16, 0)
                    g_ml_fn_thunk_fid.insert(ms, gf)
                    g_ml_fn_thunk_gid.insert(ms, gid)
                    while fn_owner.len() <= gf { fn_owner.push(-1) }
                    fn_owner[gf] = s_sid
                    patches[ww].synth_map[ii] = gf
                    synth_keep_flat[sk_off[ww] + ii] = 1
                }
            }
            si += 1
        }

        // B. O(N) bucket-sort & register all pending callee functions in exact (caller_fid, seq) order
        var n_tf: i64 = 0
        wi = 0
        while wi < w_nw { n_tf += workers[wi].pend_fn_sym.len(); wi += 1 }
        if n_tf > 0 {
            var tf_cnt = Vec[i64].zeroed(n_fns_wave)
            wi = 0
            while wi < w_nw {
                var pi: i64 = 0
                let npw = workers[wi].pend_fn_sym.len()
                while pi < npw { tf_cnt[workers[wi].pend_fn_caller[pi]] += 1; pi += 1 }
                wi += 1
            }
            var tf_off = Vec[i64].zeroed(n_fns_wave + 1)
            var bfi: i64 = 0
            while bfi < n_fns_wave { tf_off[bfi + 1] = tf_off[bfi] + tf_cnt[bfi]; bfi += 1 }
            var tf_cur = Vec[i64].with_capacity(n_fns_wave)
            bfi = 0
            while bfi < n_fns_wave { tf_cur.push(tf_off[bfi]); bfi += 1 }
            var tf_w = Vec[i64].zeroed(n_tf)
            var tf_i = Vec[i64].zeroed(n_tf)
            var tf_q = Vec[i64].zeroed(n_tf)
            wi = 0
            while wi < w_nw {
                var pi: i64 = 0
                let npw = workers[wi].pend_fn_sym.len()
                while pi < npw {
                    let c = workers[wi].pend_fn_caller[pi]
                    let pos = tf_cur[c]
                    tf_cur[c] = pos + 1
                    tf_w[pos] = wi; tf_i[pos] = pi; tf_q[pos] = workers[wi].pend_fn_seq[pi]
                    pi += 1
                }
                wi += 1
            }
            bfi = 0
            while bfi < n_fns_wave {
                let lo = tf_off[bfi]
                let hi = tf_off[bfi + 1]
                if hi - lo > 1 {
                    var fi = lo + 1
                    while fi < hi {
                        let kw = tf_w[fi]; let ki = tf_i[fi]; let kq = tf_q[fi]
                        var fj = fi - 1
                        while fj >= lo && tf_q[fj] > kq {
                            tf_w[fj + 1] = tf_w[fj]; tf_i[fj + 1] = tf_i[fj]; tf_q[fj + 1] = tf_q[fj]
                            fj -= 1
                        }
                        tf_w[fj + 1] = kw; tf_i[fj + 1] = ki; tf_q[fj + 1] = kq
                        fi += 1
                    }
                }
                bfi += 1
            }
            var fi: i64 = 0
            while fi < n_tf {
                let ww = tf_w[fi]
                let ii = tf_i[fi]
                let sym = workers[ww].pend_fn_sym[ii]
                let gf = ml_queue_fn_sym(mut c0, mut master_m, sym)
                patches[ww].pfn_map[ii] = gf
                fi += 1
            }
        }

        // C. O(N) bucket-sort & materialize all pending globals in exact (caller_fid, seq) order
        var n_tg: i64 = 0
        wi = 0
        while wi < w_nw { n_tg += workers[wi].pend_glob_kind.len(); wi += 1 }
        if n_tg > 0 {
            var tg_cnt = Vec[i64].zeroed(n_fns_wave)
            wi = 0
            while wi < w_nw {
                var gi: i64 = 0
                let ngw = workers[wi].pend_glob_kind.len()
                while gi < ngw { tg_cnt[workers[wi].pend_glob_caller[gi]] += 1; gi += 1 }
                wi += 1
            }
            var tg_off = Vec[i64].zeroed(n_fns_wave + 1)
            var bgi: i64 = 0
            while bgi < n_fns_wave { tg_off[bgi + 1] = tg_off[bgi] + tg_cnt[bgi]; bgi += 1 }
            var tg_cur = Vec[i64].with_capacity(n_fns_wave)
            bgi = 0
            while bgi < n_fns_wave { tg_cur.push(tg_off[bgi]); bgi += 1 }
            var tg_w = Vec[i64].zeroed(n_tg)
            var tg_i = Vec[i64].zeroed(n_tg)
            var tg_q = Vec[i64].zeroed(n_tg)
            wi = 0
            while wi < w_nw {
                var gi: i64 = 0
                let ngw = workers[wi].pend_glob_kind.len()
                while gi < ngw {
                    let c = workers[wi].pend_glob_caller[gi]
                    let pos = tg_cur[c]
                    tg_cur[c] = pos + 1
                    tg_w[pos] = wi; tg_i[pos] = gi; tg_q[pos] = workers[wi].pend_glob_seq[gi]
                    gi += 1
                }
                wi += 1
            }
            bgi = 0
            while bgi < n_fns_wave {
                let lo = tg_off[bgi]
                let hi = tg_off[bgi + 1]
                if hi - lo > 1 {
                    var gi = lo + 1
                    while gi < hi {
                        let kw = tg_w[gi]; let ki = tg_i[gi]; let kq = tg_q[gi]
                        var gj = gi - 1
                        while gj >= lo && tg_q[gj] > kq {
                            tg_w[gj + 1] = tg_w[gj]; tg_i[gj + 1] = tg_i[gj]; tg_q[gj + 1] = tg_q[gj]
                            gj -= 1
                        }
                        tg_w[gj + 1] = kw; tg_i[gj + 1] = ki; tg_q[gj + 1] = kq
                        gi += 1
                    }
                }
                bgi += 1
            }
            var gi: i64 = 0
            while gi < n_tg {
                let ww = tg_w[gi]
                let ii = tg_i[gi]
                let gk = workers[ww].pend_glob_kind[ii]
                let gsym = workers[ww].pend_glob_sym[ii]
                var gid: i64 = -1
                if gk == PGLOB_STATIC {
                    gid = ml_static_id_sym(mut c0, mut master_m, gsym)
                } else if gk == PGLOB_THUNK {
                    gid = g_ml_fn_thunk_gid.get_or(gsym, -1)
                } else {
                    let hid = synth_hid_flat[sk_off[ww] + gsym]
                    gid = mir_add_global(mut master_m, str.concat("gcl_c", str.from_i64(hid)), 16, 0)
                }
                patches[ww].glob_map[ii] = gid
                gi += 1
            }
        }

        // D. Sort & register all pending extern syms in exact (caller_fid, seq) order
        var te_w = Vec[i64].with_capacity(32)
        var te_i = Vec[i64].with_capacity(32)
        var te_c = Vec[i64].with_capacity(32)
        var te_q = Vec[i64].with_capacity(32)
        wi = 0
        while wi < w_nw {
            var ei: i64 = 0
            while ei < workers[wi].pend_ext_name.len() {
                te_w.push(wi); te_i.push(ei)
                te_c.push(workers[wi].pend_ext_caller[ei])
                te_q.push(workers[wi].pend_ext_seq[ei])
                ei += 1
            }
            wi += 1
        }
        let n_te = te_w.len()
        var ei: i64 = 1
        while ei < n_te {
            let kw = te_w[ei]; let ki = te_i[ei]; let kc = te_c[ei]; let kq = te_q[ei]
            var ej = ei - 1
            while ej >= 0 && (te_c[ej] > kc || (te_c[ej] == kc && te_q[ej] > kq)) {
                te_w[ej + 1] = te_w[ej]; te_i[ej + 1] = te_i[ej]
                te_c[ej + 1] = te_c[ej]; te_q[ej + 1] = te_q[ej]
                ej -= 1
            }
            te_w[ej + 1] = kw; te_i[ej + 1] = ki; te_c[ej + 1] = kc; te_q[ej + 1] = kq
            ei += 1
        }
        ei = 0
        while ei < n_te {
            let ww = te_w[ei]
            let ii = te_i[ei]
            let eid = mir_add_ext_sym(mut master_m, workers[ww].pend_ext_name.get(ii))
            patches[ww].ext_map[ii] = eid
            ei += 1
        }

        // E. Relocate wave synths + patch wave instructions IN PARALLEL across active shards!
        if wave_cnt == 1 && prof { t_w1_mrg_done = time.now_ns() }
        if n_ts > 0 || n_tf > 0 || n_tg > 0 || n_te > 0 {
            if w_nw == 1 {
                sid_i = 0
                while sid_i < ns {
                    let sw = shard_w[sid_i]
                    if sw >= 0 {
                        let n_s = workers[sw].pend_synth_lfid.len()
                        if n_s > 0 {
                            var s_lf = Vec[i64].new()
                            var s_gf = Vec[i64].new()
                            var s_kp = Vec[i64].new()
                            let base_sk = sk_off[sw]
                            var k: i64 = 0
                            while k < n_s {
                                if workers[sw].pend_synth_sid[k] == sid_i {
                                    s_lf.push(workers[sw].pend_synth_lfid[k])
                                    s_gf.push(patches[sw].synth_map[k])
                                    s_kp.push(synth_keep_flat[base_sk + k])
                                }
                                k += 1
                            }
                            if s_lf.len() > 0 {
                                ml_relocate_shard_synths(mut shards[sid_i], n_fns_wave, master_m, s_lf, s_gf, s_kp)
                            }
                        }
                        if workers[sw].pend_fn_sym.len() > 0 || n_s > 0 || workers[sw].pend_glob_kind.len() > 0 || workers[sw].pend_ext_name.len() > 0 {
                            ml_patch_shard_range(mut shards[sid_i], s_inst_lo[sid_i], patches[sw])
                        }
                    }
                    sid_i += 1
                }
            } else {
                par_for(ns, |_wid: i64, sid: i64| {
                    let sw = shard_w[sid]
                    if sw >= 0 {
                        let n_s = workers[sw].pend_synth_lfid.len()
                        if n_s > 0 {
                            var s_lf = Vec[i64].new()
                            var s_gf = Vec[i64].new()
                            var s_kp = Vec[i64].new()
                            let base_sk = sk_off[sw]
                            var k: i64 = 0
                            while k < n_s {
                                if workers[sw].pend_synth_sid[k] == sid {
                                    s_lf.push(workers[sw].pend_synth_lfid[k])
                                    s_gf.push(patches[sw].synth_map[k])
                                    s_kp.push(synth_keep_flat[base_sk + k])
                                }
                                k += 1
                            }
                            if s_lf.len() > 0 {
                                ml_relocate_shard_synths(mut shards[sid], n_fns_wave, master_m, s_lf, s_gf, s_kp)
                            }
                        }
                        if workers[sw].pend_fn_sym.len() > 0 || n_s > 0 || workers[sw].pend_glob_kind.len() > 0 || workers[sw].pend_ext_name.len() > 0 {
                            ml_patch_shard_range(mut shards[sid], s_inst_lo[sid], patches[sw])
                        }
                    }
                })
            }
        }
        if wave_cnt == 1 && prof { t_w1_done = time.now_ns() }
    }

    let t3 = if prof { time.now_ns() } else { 0 }

    // Finalize:
    // 1. Deterministic rodata merge (group MOP_CONST_STR instructions by caller_fid using bucket-counting sort: O(N)!)
    let final_nfns = master_m.fn_entry_bb.len()
    var ro_cnt_per_fn = Vec[i64].zeroed(final_nfns)
    var tot_ro_insts: i64 = 0
    wi = 0
    while wi < nw {
        let nr = workers[wi].ro_inst_iid.len()
        tot_ro_insts += nr
        var ri: i64 = 0
        while ri < nr {
            let cf = workers[wi].ro_inst_caller[ri]
            if cf >= 0 && cf < final_nfns { ro_cnt_per_fn[cf] += 1 }
            ri += 1
        }
        wi += 1
    }
    var ro_fn_off = Vec[i64].zeroed(final_nfns + 1)
    var f_i: i64 = 0
    while f_i < final_nfns {
        ro_fn_off[f_i + 1] = ro_fn_off[f_i] + ro_cnt_per_fn[f_i]
        f_i += 1
    }
    var ro_fn_cur = Vec[i64].with_capacity(final_nfns)
    f_i = 0
    while f_i < final_nfns { ro_fn_cur.push(ro_fn_off[f_i]); f_i += 1 }
    var ord_ro_w = Vec[i64].zeroed(tot_ro_insts)
    var ord_ro_iid = Vec[i64].zeroed(tot_ro_insts)
    wi = 0
    while wi < nw {
        let nr = workers[wi].ro_inst_iid.len()
        var ri: i64 = 0
        while ri < nr {
            let cf = workers[wi].ro_inst_caller[ri]
            let pos = ro_fn_cur[cf]
            ro_fn_cur[cf] = pos + 1
            ord_ro_w[pos] = workers[wi].ro_inst_sid[ri]
            ord_ro_iid[pos] = workers[wi].ro_inst_iid[ri]
            ri += 1
        }
        wi += 1
    }
    // Per-shard local_ro -> global_ro cache + zero-alloc slice hash table (no slice_str allocs!)
    var w_ro_off = Vec[i64].with_capacity(ns)
    var w_ro_tot: i64 = 0
    si_init = 0
    while si_init < ns { w_ro_off.push(w_ro_tot); w_ro_tot += shards[si_init].ro_offs.len(); si_init += 1 }
    var ro_map_flat = Vec[i64].with_capacity(w_ro_tot)
    var rmi: i64 = 0
    while rmi < w_ro_tot { ro_map_flat.push(-1); rmi += 1 }

    let init_ro = master_m.ro_offs.len()
    var ht_cap: i64 = 256
    let want_ht = (init_ro + w_ro_tot) * 2 + 64
    while ht_cap < want_ht { ht_cap = ht_cap * 2 }
    var ro_ht = Vec[i64].zeroed(ht_cap)
    var ro_hashes = Vec[i64].with_capacity(init_ro + w_ro_tot + 64)
    let ht_mask0 = ht_cap - 1
    var eri: i64 = 0
    while eri < init_ro {
        let h0 = master_m.rodata.slice_hash(master_m.ro_offs[eri], master_m.ro_lens[eri])
        ro_hashes.push(h0)
        var sl0 = h0 & ht_mask0
        while ro_ht[sl0] != 0 { sl0 = (sl0 + 1) & ht_mask0 }
        ro_ht[sl0] = eri + 1
        eri += 1
    }

    var rki: i64 = 0
    while rki < tot_ro_insts {
        let ww = ord_ro_w[rki]
        let iid = ord_ro_iid[rki]
        let lro = shards[ww].in_imm[iid]
        if lro >= 0 {
            let slot = w_ro_off[ww] + lro
            var gro = ro_map_flat[slot]
            if gro < 0 {
                gro = mir_intern_ro_slice_fast(
                    mut master_m, shards[ww].rodata, shards[ww].ro_offs[lro], shards[ww].ro_lens[lro],
                    mut ro_ht, mut ro_hashes
                )
                ro_map_flat[slot] = gro
            }
            shards[ww].in_imm[iid] = gro
        }
        rki += 1
    }

    // 2. Sync MF_LEAF flags from owning shards back to master_m, and sync master_m headers -> all shards in parallel!
    f_i = 0
    while f_i < final_nfns {
        let ow = fn_owner[f_i]
        if ow >= 0 {
            master_m.fn_flags[f_i] = shards[ow].fn_flags[f_i]
        }
        f_i += 1
    }
    wi = 0
    while wi < nw {
        g_ml_elided_bounds += workers[wi].elided_bounds
        g_ml_elided_div0 += workers[wi].elided_div0
        wi += 1
    }
    let n_globs = master_m.glob_sizes.len()
    par_for(ns, |_wid: i64, sid: i64| {
        ml_shard_grow_fns(mut shards[sid], master_m)
        var fi2: i64 = 0
        while fi2 < final_nfns {
            shards[sid].fn_flags[fi2] = master_m.fn_flags[fi2]
            shards[sid].fn_nparams[fi2] = master_m.fn_nparams[fi2]
            shards[sid].fn_ret_ty[fi2] = master_m.fn_ret_ty[fi2]
            fi2 += 1
        }
        shards[sid].glob_sizes.clear()
        var gi2: i64 = 0
        while gi2 < n_globs { shards[sid].glob_sizes.push(master_m.glob_sizes[gi2]); gi2 += 1 }
        shards[sid].rodata.clear()
        shards[sid].ro_offs.clear()
        shards[sid].ro_lens.clear()
        shards[sid].ro_str_map.clear()
    })

    // 3. Emit any worker diagnostics in ascending fid order
    var tot_diags: i64 = 0
    wi = 0
    while wi < nw { tot_diags += workers[wi].diag_fid.len(); wi += 1 }
    if tot_diags > 0 {
        var dw = Vec[i64].with_capacity(tot_diags)
        var di = Vec[i64].with_capacity(tot_diags)
        var df = Vec[i64].with_capacity(tot_diags)
        wi = 0
        while wi < nw {
            var k: i64 = 0
            while k < workers[wi].diag_fid.len() {
                dw.push(wi); di.push(k); df.push(workers[wi].diag_fid[k])
                k += 1
            }
            wi += 1
        }
        var dsi: i64 = 1
        while dsi < tot_diags {
            let kw = dw[dsi]; let ki = di[dsi]; let kf = df[dsi]
            var dsj = dsi - 1
            while dsj >= 0 && (df[dsj] > kf || (df[dsj] == kf && di[dsj] > ki)) {
                dw[dsj + 1] = dw[dsj]; di[dsj + 1] = di[dsj]; df[dsj + 1] = df[dsj]
                dsj -= 1
            }
            dw[dsj + 1] = kw; di[dsj + 1] = ki; df[dsj + 1] = kf
            dsi += 1
        }
        var dk: i64 = 0
        while dk < tot_diags {
            let ww = dw[dk]; let ii = di[dk]
            diag_error(workers[ww].diag_code.get(ii), workers[ww].diag_msg.get(ii), workers[ww].diag_st[ii], workers[ww].diag_en[ii], workers[ww].diag_help.get(ii))
            dk += 1
        }
    }

    // 4. Publish exact declared export names on master_m
    i = 0
    while i < g_ml_exports.len() {
        let sym: i64 = g_ml_exports[i]
        let f = g_ml_defined_fns.get_or(sym, -1)
        let name = ast_str0(f)
        let id = g_ml_sym_to_fid.get_or(sym, -1)
        let prior = mir_find_fn(master_m, name)
        if prior >= 0 && prior != id {
            diag_error("duplicate_export", str.concat("duplicate exported function ", name), g_n_start[f], g_n_end[f], "")
        } else if id >= 0 {
            master_m.fn_names.set(id, name)
            master_m.fn_name_map.insert(name, id)
        }
        i += 1
    }

    if prof {
        let t4 = time.now_ns()
        var sb = StringBuilder.with_capacity(200)
        sb.push_str("  [LOWER-PAR nw=")
        sb.push_i64(nw)
        sb.push_str(" waves=")
        sb.push_i64(wave_cnt)
        sb.push_str(" preq=")
        sb.push_i64(n_init)
        sb.push_str("/")
        sb.push_i64(final_nfns)
        sb.push_str("] prescan=")
        sb.push_i64((t1 - t0) / 100000)
        sb.push_str(" preq=")
        sb.push_i64((t2 - t1) / 100000)
        sb.push_str(" body=")
        sb.push_i64((t3 - t2) / 100000)
        sb.push_str(" (init=")
        sb.push_i64((t2_init - t2) / 100000)
        sb.push_str(" w1=")
        sb.push_i64((t_w1_done - t2_init) / 100000)
        sb.push_str("[b=")
        var bmn = w1_dt[0]; var bmx = w1_dt[0]; var bsm: i64 = 0
        var bwi: i64 = 0
        while bwi < nw {
            let v = w1_dt[bwi]
            if v < bmn { bmn = v }
            if v > bmx { bmx = v }
            bsm += v
            bwi += 1
        }
        sb.push_i64(bmn); sb.push_str("/"); sb.push_i64(bsm / nw); sb.push_str("/"); sb.push_i64(bmx)
        sb.push_str(",m="); sb.push_i64((t_w1_mrg_done - t_w1_body_done) / 100000)
        sb.push_str(",p="); sb.push_i64((t_w1_done - t_w1_mrg_done) / 100000)
        sb.push_str("] rest=")
        sb.push_i64((t3 - t_w1_done) / 100000)
        sb.push_str(") fin=")
        sb.push_i64((t4 - t3) / 100000)
        sb.push_str(" (0.1ms)")
        io.eprintln(sb.finish())
    }
    true
}

pub fn mir_build_shard_index(
    fn_owner: Vec[i64],
    nw: i64,
    mut sfids: Vec[i64],
    mut sstarts: Vec[i64],
    mut slens: Vec[i64]
) {
    let nf = fn_owner.len()
    var w_cnts = Vec[i64].zeroed(nw)
    var fid: i64 = 0
    while fid < nf {
        let ow = fn_owner[fid]
        if ow >= 0 && ow < nw { w_cnts[ow] += 1 }
        fid += 1
    }
    sstarts.clear()
    slens.clear()
    var cur_p: i64 = 0
    var w: i64 = 0
    while w < nw {
        sstarts.push(cur_p)
        slens.push(w_cnts[w])
        cur_p += w_cnts[w]
        w += 1
    }
    var plan_cur = Vec[i64].with_capacity(nw)
    w = 0
    while w < nw { plan_cur.push(sstarts[w]); w += 1 }
    sfids.clear()
    sfids.reserve(cur_p)
    var z: i64 = 0
    while z < cur_p { sfids.push(0); z += 1 }
    fid = 0
    while fid < nf {
        let ow = fn_owner[fid]
        if ow >= 0 && ow < nw {
            let pos = plan_cur[ow]
            plan_cur[ow] = pos + 1
            sfids[pos] = fid
        }
        fid += 1
    }
}

pub fn mir_lower_module(mod_node: i64, checked_arith: bool, is_test_runner: bool) -> MirMod {
    var master_m = mir_new()
    var shards = Vec[MirMod].new()
    var fn_owner = Vec[i64].new()
    let is_sharded = mir_lower_module_sharded(mod_node, checked_arith, is_test_runner, mut master_m, mut shards, mut fn_owner)
    if !is_sharded { return master_m }
    var plan_fids = Vec[i64].new()
    var plan_starts = Vec[i64].new()
    var plan_lens = Vec[i64].new()
    mir_build_shard_index(fn_owner, shards.len(), mut plan_fids, mut plan_starts, mut plan_lens)
    let op_mask = mir_op_mask_table()
    mir_shards_merge_into(mut master_m, shards, plan_fids, plan_starts, plan_lens, op_mask)
    master_m
}

// ---------------------------------------------------------------------------
// Compile-Time `.rodata` Regex Bytecode Compiler (`re"...".is_match(s)`)
// ---------------------------------------------------------------------------
struct ReComp {
    pb: Bytes,
    pos: i64,
    end: i64,
    ops: Vec[i64], // packed (op | (a<<8) | (b<<16))
}

fn re_emit(mut rc: ReComp, op: i64, a: i64, b: i64) -> i64 {
    let idx = rc.ops.len()
    rc.ops.push((op & 255) | ((a & 255) << 8) | ((b & 255) << 16))
    idx
}

fn re_patch(mut rc: ReComp, idx: i64, tgt: i64) {
    let op = rc.ops[idx] & 255
    rc.ops[idx] = op | (((tgt >> 8) & 255) << 8) | ((tgt & 255) << 16)
}

fn re_comp_atom(mut rc: ReComp) {
    if rc.pos >= rc.end { return }
    let ch = rc.pb[rc.pos]
    if ch == 40 { // '('
        rc.pos += 1
        re_comp_alt(mut rc)
        if rc.pos < rc.end && rc.pb[rc.pos] == 41 { rc.pos += 1 }
        return
    }
    if ch == 91 { // '['
        rc.pos += 1
        var neg: i64 = 0
        if rc.pos < rc.end && rc.pb[rc.pos] == 94 { neg = 1; rc.pos += 1 }
        var los = Vec[i64].with_capacity(8)
        var his = Vec[i64].with_capacity(8)
        while rc.pos < rc.end && rc.pb[rc.pos] != 93 {
            var lo: i64 = rc.pb[rc.pos]
            rc.pos += 1
            if lo == 92 && rc.pos < rc.end {
                lo = rc.pb[rc.pos]
                rc.pos += 1
            }
            if rc.pos + 1 < rc.end && rc.pb[rc.pos] == 45 && rc.pb[rc.pos + 1] != 93 {
                rc.pos += 1
                var hi: i64 = rc.pb[rc.pos]
                rc.pos += 1
                if hi == 92 && rc.pos < rc.end { hi = rc.pb[rc.pos]; rc.pos += 1 }
                los.push(lo); his.push(hi)
            } else {
                los.push(lo); his.push(lo)
            }
        }
        if rc.pos < rc.end && rc.pb[rc.pos] == 93 { rc.pos += 1 }
        let _ = re_emit(mut rc, 8, neg, los.len())
        var ri: i64 = 0
        while ri < los.len() {
            let _ = re_emit(mut rc, 9, los[ri], his[ri])
            ri += 1
        }
        return
    }
    if ch == 46 { // '.'
        rc.pos += 1
        let _ = re_emit(mut rc, 2, 0, 0)
        return
    }
    if ch == 92 && rc.pos + 1 < rc.end { // '\'
        let nxt = rc.pb[rc.pos + 1]
        rc.pos += 2
        if nxt == 100 { let _ = re_emit(mut rc, 7, 1, 0); return } // \d
        if nxt == 119 { let _ = re_emit(mut rc, 7, 2, 0); return } // \w
        if nxt == 115 { let _ = re_emit(mut rc, 7, 3, 0); return } // \s
        if nxt == 68 { let _ = re_emit(mut rc, 7, 4, 0); return }  // \D
        if nxt == 87 { let _ = re_emit(mut rc, 7, 5, 0); return }  // \W
        if nxt == 83 { let _ = re_emit(mut rc, 7, 6, 0); return }  // \S
        let _ = re_emit(mut rc, 1, nxt, 0)
        return
    }
    rc.pos += 1
    let _ = re_emit(mut rc, 1, ch, 0)
}

fn re_comp_quant(mut rc: ReComp) {
    let start_pc = rc.ops.len()
    re_comp_atom(mut rc)
    if rc.pos >= rc.end { return }
    let q = rc.pb[rc.pos]
    if q == 42 || q == 43 || q == 63 { // '*' '+' '?'
        rc.pos += 1
        if q == 43 { // '+'
            let sp = re_emit(mut rc, 4, 0, 0)
            re_patch(mut rc, sp, start_pc)
            return
        }
        // Shift atom ops right by 1 to insert leading SPLIT at start_pc
        let old_len = rc.ops.len()
        rc.ops.push(0)
        var k = old_len
        while k > start_pc {
            let v: i64 = rc.ops[k - 1]
            let op = v & 255
            if op == 4 || op == 5 {
                let tgt = (((v >> 8) & 255) << 8) | ((v >> 16) & 255)
                let nt = tgt + 1
                rc.ops[k] = op | (((nt >> 8) & 255) << 8) | ((nt & 255) << 16)
            } else {
                rc.ops[k] = v
            }
            k -= 1
        }
        if q == 63 { // '?'
            let skip_tgt = rc.ops.len()
            rc.ops[start_pc] = 4 | (((skip_tgt >> 8) & 255) << 8) | ((skip_tgt & 255) << 16)
        } else { // '*'
            let back = re_emit(mut rc, 5, 0, 0)
            re_patch(mut rc, back, start_pc)
            let skip_tgt = rc.ops.len()
            rc.ops[start_pc] = 4 | (((skip_tgt >> 8) & 255) << 8) | ((skip_tgt & 255) << 16)
        }
    }
}

fn re_comp_concat(mut rc: ReComp) {
    while rc.pos < rc.end {
        let ch = rc.pb[rc.pos]
        if ch == 124 || ch == 41 { break } // '|' or ')'
        re_comp_quant(mut rc)
    }
}

fn re_comp_alt(mut rc: ReComp) {
    let first_start = rc.ops.len()
    re_comp_concat(mut rc)
    if rc.pos >= rc.end || rc.pb[rc.pos] != 124 { return }
    // General alternation: collect branches via leading SPLIT + trailing JMPs
    var jmps = Vec[i64].with_capacity(4)
    while rc.pos < rc.end && rc.pb[rc.pos] == 124 {
        rc.pos += 1
        // Shift current left branch right by 1 to insert SPLIT at first_start
        let old_len = rc.ops.len()
        rc.ops.push(0)
        var k = old_len
        while k > first_start {
            let v: i64 = rc.ops[k - 1]
            let op = v & 255
            if op == 4 || op == 5 {
                let tgt = (((v >> 8) & 255) << 8) | ((v >> 16) & 255)
                let nt = tgt + 1
                rc.ops[k] = op | (((nt >> 8) & 255) << 8) | ((nt & 255) << 16)
            } else {
                rc.ops[k] = v
            }
            k -= 1
        }
        var ji: i64 = 0
        while ji < jmps.len() { jmps[ji] = jmps[ji] + 1; ji += 1 }
        let jmp_end = re_emit(mut rc, 5, 0, 0)
        jmps.push(jmp_end)
        let rhs_start = rc.ops.len()
        rc.ops[first_start] = 4 | (((rhs_start >> 8) & 255) << 8) | ((rhs_start & 255) << 16)
        re_comp_concat(mut rc)
    }
    let done_pc = rc.ops.len()
    var ji: i64 = 0
    while ji < jmps.len() {
        re_patch(mut rc, jmps[ji], done_pc)
        ji += 1
    }
}

fn ml_compile_regex_ro(pat: str) -> Bytes {
    let pb = Bytes.from_str(pat)
    var st: i64 = 0
    var en = pb.len()
    var flags: i64 = 0
    if st < en && pb[st] == 94 { flags = flags | 1; st += 1 } // '^'
    if en > st && pb[en - 1] == 36 && !(en - 2 >= st && pb[en - 2] == 92) {
        flags = flags | 2
        en -= 1
    }
    var rc = ReComp { pb: pb, pos: st, end: en, ops: Vec[i64].with_capacity(32) }
    re_comp_alt(mut rc)
    let _ = re_emit(mut rc, 6, 0, 0) // MATCH
    let n = rc.ops.len()
    var out = Bytes.with_capacity(4 + n * 4)
    out.push(flags & 255)
    out.push(n & 255)
    out.push((n >> 8) & 255)
    out.push(0)
    var i: i64 = 0
    while i < n {
        let v: i64 = rc.ops[i]
        out.push(v & 255)
        out.push((v >> 8) & 255)
        out.push((v >> 16) & 255)
        out.push(0)
        i += 1
    }
    out
}
