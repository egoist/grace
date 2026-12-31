// compiler/checker.grace — High-Speed Symbol-Driven Semantic Checker,
// Borrow/Provenance/Effect/Must Verifier, Compile-Time Regex/SQL/HTML Validator,
// and Zero-Allocation Octagon/DBM Bounds & Div0 Prover.

use std.str
use std.bits
use std.collections.{HashMap, HashSet, StrMap}
use std.sync.AtomicI64
use std.time
use std.io
use std.sys
use compiler.par.*
use compiler.ast.*
use compiler.view_dsl.*

// ---------------------------------------------------------------------------
// Global Checker Symbol Tables (Integer-Keyed, Zero String Allocations!)
// ---------------------------------------------------------------------------
static mut g_chk_inited: i64 = 0

static mut g_eff_map: HashMap    = 0 // eff_sym -> 1
static mut g_global_mut: HashMap = 0 // (mid << 32) | sym -> 1 (const/static) | 2 (static mut)
static mut g_global_ty: HashMap  = 0 // (mid << 32) | sym -> TY_*
static mut g_global_tn: HashMap  = 0 // (mid << 32) | sym -> tname SymId
static mut g_global_tnode: HashMap = 0 // (mid << 32) | sym -> canonical tnode
static mut g_global_tup: HashMap = 0 // (mid << 32) | sym -> tuple signature SymId
static mut g_global_ity: HashMap = 0 // (mid << 32) | sym -> ITY_*
static mut g_impl_fn: HashMap    = 0 // (mid << 32) | sym_concat_dot(target, method) -> fn_node
static mut g_var_seen: HashMap   = 0 // (mid << 32) | vsym -> first enum node
static mut g_var_ambig: HashMap  = 0 // (mid << 32) | vsym -> 1 if ambiguous across enums in mid
static mut g_chk_has_alias: i64  = 0 // 1 if any NK_TYPE_ALIAS exists in the program
static mut g_struct_has_drop: HashSet  = 0 // NK_STRUCT node_id -> has fn __drop
static mut g_struct_is_copy: HashSet   = 0 // NK_STRUCT node_id -> valid `copy struct`
static mut g_enum_has_payload: HashSet = 0 // NK_ENUM node_id -> has >= 1 payload variant

// Static checker type tags
const TY_ANY: i64   = 0
const TY_INT: i64   = 1
const TY_FLOAT: i64 = 2
const TY_BOOL: i64  = 3
const TY_STR: i64   = 4
const TY_FN: i64    = 5
const TY_NAMED: i64 = 6
const TY_SIMD: i64  = 7

// Canonical nominal type IDs:
//   0         = unknown / generic / trait / unconstrained
//   >= 1      = AST node (tnode - 1) of NK_STRUCT or NK_ENUM
//   -1        = tuple type (structural signature in g_loc_tup / g_chk_last_tup)
//   <= -101   = ambient builtin concrete type (sym = -(tnode + 100))
const TNODE_NONE: i64  = 0
const TNODE_TUPLE: i64 = -1

// Narrow & unsigned integer subtype tags
const ITY_NONE: i64 = 0
const ITY_I8: i64   = 1
const ITY_U8: i64   = 2
const ITY_I16: i64  = 3
const ITY_U16: i64  = 4
const ITY_I32: i64  = 5
const ITY_U32: i64  = 6
const ITY_U64: i64  = 7

const LF_MUT: i64        = 1
const LF_MOVED: i64      = 2
const LF_REF: i64        = 4
const LF_PARAM: i64      = 8
const LF_NONNEG: i64     = 16
const LF_NONZERO: i64    = 32
const LF_POS: i64        = 64
const LF_HAS_CONST: i64  = 128
const LF_TAKE_PARAM: i64 = 256
const LF_BORROWED: i64   = 512
const LF_OWNED_VAL: i64  = 1024
const LF_SAFE_IDX: i64   = 2048 // i64 strictly in [0, SAFE_IDX_MAX] (overflow-free for `+ small_step`)
const LF_DBM_MASK: i64   = 2288 // LF_NONNEG | LF_NONZERO | LF_POS | LF_HAS_CONST | LF_SAFE_IDX

const SAFE_IDX_MAX: i64  = 0x00FFFFFFFFFFFFFF // 2^56 - 1
const SAFE_STEP_MAX: i64 = 1048576            // 2^20

// Encoded provenance origins (1..999999 = local/param slot index + 1; immune to shadowing!)
const PROV_SLOT_MAX: i64    = 999999
const PROV_TEMP: i64        = 1000001
const PROV_STATIC_OWN: i64  = 1000002
const PROV_ESCAPED_LOC: i64 = 1000003
const PROV_STATIC_REF: i64  = 1000004

// 3-valued static precondition verdict
const REQ_VIOLATED: i64 = -1
const REQ_UNKNOWN: i64  = 0
const REQ_PROVED: i64   = 1
static mut g_chk_mod_std_str: i64 = -2
static mut g_chk_mod_std_ui: i64 = -1

// Additional checker-specific well-known SymIds (cached once per process)
static mut g_chk_syms_inited: i64 = 0
static mut CS_FS_READ: i64 = 0
static mut CS_FS_WRITE: i64 = 0
static mut CS_CLOCK: i64 = 0
static mut CS_NET_HTTP: i64 = 0
static mut CS_FS_READ_TEXT: i64 = 0
static mut CS_FS_READ_BYTES: i64 = 0
static mut CS_FS_WRITE_TEXT: i64 = 0
static mut CS_FS_WRITE_BYTES: i64 = 0
static mut CS_CLOCK_NOW: i64 = 0
static mut CS_NET_GET: i64 = 0
static mut CS_NET_POST: i64 = 0
static mut CS_READ_U16_LE: i64 = 0
static mut CS_READ_U16_BE: i64 = 0
static mut CS_WRITE_U16_LE: i64 = 0
static mut CS_READ_U32_LE: i64 = 0
static mut CS_READ_U32_BE: i64 = 0
static mut CS_READ_I32_LE: i64 = 0
static mut CS_WRITE_U32_LE: i64 = 0
static mut CS_WRITE_F32_LE: i64 = 0
static mut CS_READ_U64_LE: i64 = 0
static mut CS_READ_U64_BE: i64 = 0
static mut CS_READ_I64_LE: i64 = 0
static mut CS_WRITE_U64_LE: i64 = 0
static mut CS_WRITE_F64_LE: i64 = 0
static mut CS_ANY: i64 = 0
static mut CS_ALL_L: i64 = 0
static mut CS_NONE: i64 = 0
static mut CS_BITMASK: i64 = 0
static mut CS_MOVEMASK: i64 = 0
static mut CS_COUNT_ONES: i64 = 0
static mut CS_FIRST_SET: i64 = 0
static mut CS_DOT_I8: i64 = 0
static mut CS_DOT_U8_I8: i64 = 0
static mut CS_SUM_I8: i64 = 0
static mut CS_DOT_I8_VEC: i64 = 0
static mut CS_DOT_U8_I8_VEC: i64 = 0
static mut CS_DOT_I8_VEC16: i64 = 0
static mut CS_DOT_U8_I8_VEC16: i64 = 0
static mut CS_REDUCE_ADD: i64 = 0
static mut CS_REDUCE_MIN: i64 = 0
static mut CS_REDUCE_MAX: i64 = 0
static mut CS_LANE: i64 = 0
static mut CS_TO_F32X8: i64 = 0
static mut CS_TO_F32X16: i64 = 0
static mut CS_TO_I32X8: i64 = 0
static mut CS_TO_I32X16: i64 = 0
static mut CS_AS_F32X8: i64 = 0
static mut CS_AS_F32X16: i64 = 0
static mut CS_AS_I32X4: i64 = 0
static mut CS_AS_U8X16: i64 = 0
static mut CS_AS_I32X8: i64 = 0
static mut CS_AS_U8X32: i64 = 0
static mut CS_CONCAT: i64 = 0
static mut CS_WINDOW_L: i64 = 0
static mut CS_ROUTER_L: i64 = 0
static mut CS_RESULT: i64 = 0
static mut CS_SELF_UPPER: i64 = 0
static mut CS_NAMED_STUB: i64 = 0
static mut CS_I8: i64 = 0
static mut CS_U8: i64 = 0
static mut CS_I16: i64 = 0
static mut CS_U16: i64 = 0
static mut CS_I32: i64 = 0
static mut CS_U32: i64 = 0
static mut CS_U64: i64 = 0
static mut CS_USIZE: i64 = 0
static mut CS_FROM_STR: i64 = 0

// RouteCtx & Router method return-type maps (SymId -> TY_*)
static mut g_rctx_mth_ty: HashMap = 0
static mut g_rtr_mth_ty: HashMap  = 0

fn chk_init_syms() {
    if g_chk_syms_inited == 1 { return }
    CS_FS_READ = sym_intern_str("fs.Read")
    CS_FS_WRITE = sym_intern_str("fs.Write")
    CS_CLOCK = sym_intern_str("Clock")
    CS_NET_HTTP = sym_intern_str("net.Http")
    CS_FS_READ_TEXT = sym_intern_str("read_text")
    CS_FS_READ_BYTES = sym_intern_str("read_bytes")
    CS_FS_WRITE_TEXT = sym_intern_str("write_text")
    CS_FS_WRITE_BYTES = sym_intern_str("write_bytes")
    CS_CLOCK_NOW = sym_intern_str("now")
    CS_NET_GET = sym_intern_str("get")
    CS_NET_POST = sym_intern_str("post")
    CS_READ_U16_LE = sym_intern_str("read_u16_le")
    CS_READ_U16_BE = sym_intern_str("read_u16_be")
    CS_WRITE_U16_LE = sym_intern_str("write_u16_le")
    CS_READ_U32_LE = sym_intern_str("read_u32_le")
    CS_READ_U32_BE = sym_intern_str("read_u32_be")
    CS_READ_I32_LE = sym_intern_str("read_i32_le")
    CS_WRITE_U32_LE = sym_intern_str("write_u32_le")
    CS_WRITE_F32_LE = sym_intern_str("write_f32_le")
    CS_READ_U64_LE = sym_intern_str("read_u64_le")
    CS_READ_U64_BE = sym_intern_str("read_u64_be")
    CS_READ_I64_LE = sym_intern_str("read_i64_le")
    CS_WRITE_U64_LE = sym_intern_str("write_u64_le")
    CS_WRITE_F64_LE = sym_intern_str("write_f64_le")
    CS_ANY = sym_intern_str("any")
    CS_ALL_L = sym_intern_str("all")
    CS_NONE = sym_intern_str("none")
    CS_BITMASK = sym_intern_str("bitmask")
    CS_MOVEMASK = sym_intern_str("movemask")
    CS_COUNT_ONES = sym_intern_str("count_ones")
    CS_FIRST_SET = sym_intern_str("first_set")
    CS_DOT_I8 = sym_intern_str("dot_i8")
    CS_DOT_U8_I8 = sym_intern_str("dot_u8_i8")
    CS_SUM_I8 = sym_intern_str("sum_i8")
    CS_DOT_I8_VEC = sym_intern_str("dot_i8_vec")
    CS_DOT_U8_I8_VEC = sym_intern_str("dot_u8_i8_vec")
    CS_DOT_I8_VEC16 = sym_intern_str("dot_i8_vec16")
    CS_DOT_U8_I8_VEC16 = sym_intern_str("dot_u8_i8_vec16")
    CS_REDUCE_ADD = sym_intern_str("reduce_add")
    CS_REDUCE_MIN = sym_intern_str("reduce_min")
    CS_REDUCE_MAX = sym_intern_str("reduce_max")
    CS_LANE = sym_intern_str("lane")
    CS_TO_F32X8 = sym_intern_str("to_f32x8")
    CS_TO_F32X16 = sym_intern_str("to_f32x16")
    CS_TO_I32X8 = sym_intern_str("to_i32x8")
    CS_TO_I32X16 = sym_intern_str("to_i32x16")
    CS_AS_F32X8 = sym_intern_str("as_f32x8")
    CS_AS_F32X16 = sym_intern_str("as_f32x16")
    CS_AS_I32X4 = sym_intern_str("as_i32x4")
    CS_AS_U8X16 = sym_intern_str("as_u8x16")
    CS_AS_I32X8 = sym_intern_str("as_i32x8")
    CS_AS_U8X32 = sym_intern_str("as_u8x32")
    CS_CONCAT = sym_intern_str("concat")
    CS_WINDOW_L = sym_intern_str("window")
    CS_ROUTER_L = sym_intern_str("router")
    CS_RESULT = sym_intern_str("result")
    CS_SELF_UPPER = sym_intern_str("Self")
    CS_NAMED_STUB = sym_intern_str("__named")
    CS_I8 = sym_intern_str("i8")
    CS_U8 = sym_intern_str("u8")
    CS_I16 = sym_intern_str("i16")
    CS_U16 = sym_intern_str("u16")
    CS_I32 = sym_intern_str("i32")
    CS_U32 = sym_intern_str("u32")
    CS_U64 = sym_intern_str("u64")
    CS_USIZE = sym_intern_str("usize")
    CS_FROM_STR = sym_intern_str("from_str")

    g_rctx_mth_ty = HashMap.with_capacity(64)
    g_rctx_mth_ty.insert(sym_intern_str("param_i64"), TY_INT)
    g_rctx_mth_ty.insert(sym_intern_str("search_i64"), TY_INT)
    g_rctx_mth_ty.insert(sym_intern_str("tab_count"), TY_INT)
    g_rctx_mth_ty.insert(sym_intern_str("stack_depth"), TY_INT)
    g_rctx_mth_ty.insert(sym_intern_str("param_f64"), TY_FLOAT)
    g_rctx_mth_ty.insert(sym_intern_str("param_bool"), TY_BOOL)
    g_rctx_mth_ty.insert(sym_intern_str("search_bool"), TY_BOOL)
    g_rctx_mth_ty.insert(sym_intern_str("is_pending"), TY_BOOL)
    g_rctx_mth_ty.insert(sym_intern_str("is_ssr"), TY_BOOL)
    g_rctx_mth_ty.insert(sym_intern_str("can_pop"), TY_BOOL)
    g_rctx_mth_ty.insert(sym_intern_str("is_modal"), TY_BOOL)
    g_rctx_mth_ty.insert(sym_intern_str("path"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("full_path"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("param"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("search"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("search_or"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("hash"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("data"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("error"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("active_tab"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("tab_id"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("tab_label"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("tab_icon"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("tab_href"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("presentation"), TY_STR)

    g_rtr_mth_ty = HashMap.with_capacity(32)
    g_rtr_mth_ty.insert(sym_intern_str("stack_depth"), TY_INT)
    g_rtr_mth_ty.insert(sym_intern_str("route_count"), TY_INT)
    g_rtr_mth_ty.insert(sym_intern_str("scroll_x"), TY_FLOAT)
    g_rtr_mth_ty.insert(sym_intern_str("scroll_y"), TY_FLOAT)
    g_rtr_mth_ty.insert(sym_intern_str("can_back"), TY_BOOL)
    g_rtr_mth_ty.insert(sym_intern_str("can_forward"), TY_BOOL)
    g_rtr_mth_ty.insert(sym_intern_str("matches"), TY_BOOL)
    g_rtr_mth_ty.insert(sym_intern_str("is_modal"), TY_BOOL)
    g_rtr_mth_ty.insert(sym_intern_str("path"), TY_STR)
    g_rtr_mth_ty.insert(sym_intern_str("peek_path"), TY_STR)
    g_rtr_mth_ty.insert(sym_intern_str("full_path"), TY_STR)
    g_rtr_mth_ty.insert(sym_intern_str("query_raw"), TY_STR)
    g_rtr_mth_ty.insert(sym_intern_str("query"), TY_STR)
    g_rtr_mth_ty.insert(sym_intern_str("hash"), TY_STR)
    g_rtr_mth_ty.insert(sym_intern_str("param"), TY_STR)
    g_rtr_mth_ty.insert(sym_intern_str("route_at"), TY_STR)
    g_rtr_mth_ty.insert(sym_intern_str("active_tab"), TY_STR)

    g_chk_syms_inited = 1
}

static mut g_chk_fn_count: i64 = 0

const C_EXTRA_SYM_BIT: i64 = 536870912 // 1 << 29

struct ChkCtx {
    is_par: i64,
    cur_task_idx: i64,

    // Per-worker local variable stack & symbol->slot map
    sym_to_loc: Vec[i64],
    loc_sym: Vec[i64],
    loc_prev: Vec[i64],
    loc_flags: Vec[i64],
    loc_prov: Vec[i64],
    loc_borrow: Vec[i64],
    loc_decl_end: Vec[i64],
    loc_last_use: Vec[i64],
    loc_lt_len: Vec[i64],
    loc_headroom: Vec[i64],
    loc_len_of: Vec[i64],
    loc_const: Vec[i64],
    loc_ty: Vec[i64],
    loc_tname: Vec[i64],
    loc_tnode: Vec[i64],
    loc_tup: Vec[i64],
    loc_ity: Vec[i64],
    loc_refine: Vec[i64],
    loc_velem: Vec[i64],
    loc_stmt_id: Vec[i64],
    loc_blk_depth: Vec[i64],
    loc_arena_src: Vec[i64],
    fn_has_velem: i64,

    str_pool: StrVec,
    snap_fl: Vec[i64],
    snap_lt: Vec[i64],
    snap_hr: Vec[i64],
    snap_lo: Vec[i64],
    snap_cv: Vec[i64],
    call_mproj_stk: Vec[i64],
    call_arg_provs: Vec[i64],
    call_arg_arenas: Vec[i64],
    arena_loc_marks: Vec[i64],

    ce_ok: i64,
    ce_ity: i64,
    ce_untyped: i64,
    param_ity: i64,
    init_cval: i64,

    cur_mod: i64,
    cur_fn_node: i64,
    cur_fn_has_ens: i64,
    cur_fn_body: i64,
    cur_fn_is_main_or_test: i64,
    cur_fn_ret_is_ref: i64,
    cur_fn_ret_is_mut_ref: i64,
    cur_fn_ret_prov: i64,
    cur_fn_ret_allows_static: i64,
    cur_fn_ret_has_prov: i64,
    cur_fn_is_drop: i64,
    cur_fn_is_generic_tmpl: i64,
    cur_fn_ret_ty: i64,
    cur_fn_ret_ty_node: i64,
    cur_fn_ret_tnode: i64,
    cur_fn_ret_tup: i64,
    cur_fn_ret_ity: i64,
    cur_fn_ret_refine: i64,
    cur_owner_sym: i64,
    cur_owner_tnode: i64,
    cur_blk_depth: i64,
    cur_arena_depth: i64,
    cur_fn_effs: Vec[i64],
    active_with_effs: Vec[i64],
    loop_starts: Vec[i64],
    active_ref_count: i64,
    fn_count: i64,
    cl_hint_p0: i64,
    cl_hint_p1: i64,
    cl_hint_tn0: i64,
    last_tn: i64,
    last_tnode: i64,
    last_tup: i64,
    last_ity: i64,
    last_field_ty: i64,
    last_prov: i64,
    last_arena: i64,
    last_is_ref_val: i64,
    last_is_mut: i64,
    last_escaped_name: str,
    checking_tail: i64,
    in_ret_pos: i64,
    bind_sym: i64,
    bind_expr: i64,
    bind_ity: i64,
    dbm_subst_from: i64,
    dbm_subst_to: i64,

    // Pure module resolution scratch (replaces g_res_mod/sym/pub)
    res_mod: i64,
    res_sym: i64,
    res_pub: i64,

    // Worker-local extra symbols (tuple sigs / borrow projections)
    extra_syms: StrVec,
    extra_ht: StrMap,

    // Worker-local proof/result accumulators (merged deterministically after Pass 2)
    out_proved_bounds: Vec[i64],
    out_proved_div0: Vec[i64],
    out_proved_preconds: i64,
    out_proved_refines: i64,
    out_req_unproved: Vec[i64],
    out_req_called: Vec[i64],
    out_ens_unproved: Vec[i64],
    out_refine_unproved: Vec[i64],
    out_refine_checked: Vec[i64],
    out_f64_vecs: Vec[i64],

    // Worker-local diagnostics tagged with task index for exact deterministic ordering
    diag_task: Vec[i64],
    diag_st: Vec[i64],
    diag_en: Vec[i64],
    diag_code: StrVec,
    diag_msg: StrVec,
    diag_help: StrVec,
}

fn chk_ctx_new(is_par: i64) -> ChkCtx {
    ChkCtx {
        is_par: is_par,
        cur_task_idx: 0,
        sym_to_loc: Vec[i64].new(),
        loc_sym: Vec[i64].with_capacity(64),
        loc_prev: Vec[i64].with_capacity(64),
        loc_flags: Vec[i64].with_capacity(64),
        loc_prov: Vec[i64].with_capacity(64),
        loc_borrow: Vec[i64].with_capacity(64),
        loc_decl_end: Vec[i64].with_capacity(64),
        loc_last_use: Vec[i64].with_capacity(64),
        loc_lt_len: Vec[i64].with_capacity(64),
        loc_headroom: Vec[i64].with_capacity(64),
        loc_len_of: Vec[i64].with_capacity(64),
        loc_const: Vec[i64].with_capacity(64),
        loc_ty: Vec[i64].with_capacity(64),
        loc_tname: Vec[i64].with_capacity(64),
        loc_tnode: Vec[i64].with_capacity(64),
        loc_tup: Vec[i64].with_capacity(64),
        loc_ity: Vec[i64].with_capacity(64),
        loc_refine: Vec[i64].with_capacity(64),
        loc_velem: Vec[i64].with_capacity(64),
        loc_stmt_id: Vec[i64].with_capacity(64),
        loc_blk_depth: Vec[i64].with_capacity(64),
        loc_arena_src: Vec[i64].with_capacity(64),
        fn_has_velem: 0,
        str_pool: StrVec.with_capacity(32),
        snap_fl: Vec[i64].with_capacity(256),
        snap_lt: Vec[i64].with_capacity(256),
        snap_hr: Vec[i64].with_capacity(256),
        snap_lo: Vec[i64].with_capacity(256),
        snap_cv: Vec[i64].with_capacity(256),
        call_mproj_stk: Vec[i64].with_capacity(16),
        call_arg_provs: Vec[i64].with_capacity(32),
        call_arg_arenas: Vec[i64].with_capacity(32),
        arena_loc_marks: Vec[i64].with_capacity(8),
        ce_ok: 0,
        ce_ity: 0,
        ce_untyped: 0,
        param_ity: 0,
        init_cval: 0,
        cur_mod: 0,
        cur_fn_node: -1,
        cur_fn_has_ens: 0,
        cur_fn_body: -1,
        cur_fn_is_main_or_test: 0,
        cur_fn_ret_is_ref: 0,
        cur_fn_ret_is_mut_ref: 0,
        cur_fn_ret_prov: 0,
        cur_fn_ret_allows_static: 0,
        cur_fn_ret_has_prov: 0,
        cur_fn_is_drop: 0,
        cur_fn_is_generic_tmpl: 0,
        cur_fn_ret_ty: TY_ANY,
        cur_fn_ret_ty_node: -1,
        cur_fn_ret_tnode: 0,
        cur_fn_ret_tup: 0,
        cur_fn_ret_ity: 0,
        cur_fn_ret_refine: -1,
        cur_owner_sym: 0,
        cur_owner_tnode: 0,
        cur_blk_depth: 0,
        cur_arena_depth: 0,
        cur_fn_effs: Vec[i64].with_capacity(8),
        active_with_effs: Vec[i64].with_capacity(8),
        loop_starts: Vec[i64].with_capacity(8),
        active_ref_count: 0,
        fn_count: 0,
        cl_hint_p0: TY_ANY,
        cl_hint_p1: TY_ANY,
        cl_hint_tn0: 0,
        last_tn: 0,
        last_tnode: 0,
        last_tup: 0,
        last_ity: 0,
        last_field_ty: -1,
        last_prov: 0,
        last_arena: 0,
        last_is_ref_val: 0,
        last_is_mut: 0,
        last_escaped_name: "",
        checking_tail: 0,
        in_ret_pos: 0,
        bind_sym: 0,
        bind_expr: -1,
        bind_ity: 0,
        dbm_subst_from: 0,
        dbm_subst_to: 0,
        res_mod: -1,
        res_sym: 0,
        res_pub: 0,
        extra_syms: StrVec.new(),
        extra_ht: StrMap.with_capacity(8),
        out_proved_bounds: Vec[i64].with_capacity(64),
        out_proved_div0: Vec[i64].with_capacity(16),
        out_proved_preconds: 0,
        out_proved_refines: 0,
        out_req_unproved: Vec[i64].new(),
        out_req_called: Vec[i64].new(),
        out_ens_unproved: Vec[i64].new(),
        out_refine_unproved: Vec[i64].new(),
        out_refine_checked: Vec[i64].new(),
        out_f64_vecs: Vec[i64].new(),
        diag_task: Vec[i64].new(),
        diag_st: Vec[i64].new(),
        diag_en: Vec[i64].new(),
        diag_code: StrVec.new(),
        diag_msg: StrVec.new(),
        diag_help: StrVec.new(),
    }
}

fn chk_ctx_init_sym_table(mut c: ChkCtx, n_syms: i64) {
    let cur = c.sym_to_loc.len()
    if cur < n_syms {
        c.sym_to_loc.reserve(n_syms - cur)
        var i = cur
        while i < n_syms {
            c.sym_to_loc.push(-1)
            i += 1
        }
    }
}

@inline
fn c_resolve_local_sym(mut c: ChkCtx, cur_mod: i64, sym: i64) -> i64 {
    let r = mod_resolve_local_pure(cur_mod, sym)
    c.res_mod = r.rmod
    c.res_sym = r.rsym
    c.res_pub = r.rpub
    r.nid
}

@inline
fn c_resolve_member_sym(mut c: ChkCtx, target_mod: i64, mem_sym: i64) -> i64 {
    let r = mod_resolve_member_pure(target_mod, mem_sym)
    c.res_mod = r.rmod
    c.res_sym = r.rsym
    c.res_pub = r.rpub
    r.nid
}

@inline
fn c_resolve_member(mut c: ChkCtx, target_mod: i64, member: str) -> i64 {
    let r = mod_resolve_member_str_pure(target_mod, member)
    c.res_mod = r.rmod
    c.res_sym = r.rsym
    c.res_pub = r.rpub
    r.nid
}

@inline
fn c_lookup_sym(s: str) -> i64 {
    let r = sym_lookup_str_ro(s)
    if r < 0 { return 0 }
    r
}

fn c_intern_local(mut c: ChkCtx, s: str) -> i64 {
    if str.len(s) == 0 { return 0 }
    if c.is_par == 0 { return sym_intern_str(s) }
    let ex = sym_lookup_str_ro(s)
    if ex >= 0 { return ex }
    let lex = c.extra_ht.get_or(s, -1)
    if lex >= 0 { return C_EXTRA_SYM_BIT | lex }
    let idx = c.extra_syms.len()
    c.extra_syms.push(s)
    c.extra_ht.insert(s, idx)
    C_EXTRA_SYM_BIT | idx
}

@inline
fn c_sym_str(c: ChkCtx, id: i64) -> str {
    if id >= C_EXTRA_SYM_BIT { return c.extra_syms.get(id & (C_EXTRA_SYM_BIT - 1)) }
    sym_str(id)
}

fn c_diag_error(mut c: ChkCtx, code: str, msg: str, start: i64, end_pos: i64, help: str) {
    if c.is_par == 0 {
        diag_error(code, msg, start, end_pos, help)
        return
    }
    c.diag_task.push(c.cur_task_idx)
    c.diag_st.push(start)
    c.diag_en.push(end_pos)
    c.diag_code.push(code)
    c.diag_msg.push(msg)
    c.diag_help.push(help)
}

fn chk_init() {
    chk_init_syms()
    g_proved_preconds = 0
    g_proved_refines = 0
    g_req_unproved_fns.clear()
    g_req_called_fns.clear()
    g_ens_unproved_fns.clear()
    g_refine_unproved.clear()
    g_refine_checked.clear()
    g_chk_f64_vecs.clear()
    g_chk_ran = 1
    g_chk_has_alias = 0
    g_chk_fn_count = 0
    g_chk_mod_std_str = g_mod_by_key.get_or("std.str", -2)
    g_chk_mod_std_ui = g_mod_by_key.get_or("std.ui", -1)
    if g_chk_inited == 1 {
        g_eff_map.clear()
        g_global_mut.clear()
        g_global_ty.clear()
        g_global_tn.clear()
        g_global_tnode.clear()
        g_global_tup.clear()
        g_global_ity.clear()
        g_impl_fn.clear()
        g_var_seen.clear()
        g_var_ambig.clear()
        g_struct_has_drop.clear()
        g_struct_is_copy.clear()
        g_enum_has_payload.clear()
        return
    }
    g_eff_map      = HashMap.with_capacity(32)
    g_global_mut   = HashMap.with_capacity(256)
    g_global_ty    = HashMap.with_capacity(256)
    g_global_tn    = HashMap.with_capacity(256)
    g_global_tnode = HashMap.with_capacity(256)
    g_global_tup   = HashMap.with_capacity(64)
    g_global_ity   = HashMap.with_capacity(64)
    g_impl_fn      = HashMap.with_capacity(256)
    g_var_seen     = HashMap.with_capacity(64)
    g_var_ambig    = HashMap.with_capacity(16)
    g_struct_has_drop  = HashSet.with_capacity(32)
    g_struct_is_copy   = HashSet.with_capacity(16)
    g_enum_has_payload = HashSet.with_capacity(32)
    g_chk_inited = 1
}

fn loc_find_sym(mut c: ChkCtx, sym: i64) -> i64 {
    if sym <= 0 || sym >= c.sym_to_loc.len() { return -1 }
    c.sym_to_loc[sym]
}

fn loc_push_ty(mut c: ChkCtx, sym: i64, flags: i64, prov: i64, lt_len: i64, len_of: i64, cval: i64, ty: i64, tname: i64) {
    let slot = c.loc_flags.len()
    var prev: i64 = -1
    if sym > 0 && sym < c.sym_to_loc.len() {
        prev = c.sym_to_loc[sym]
        c.sym_to_loc[sym] = slot
    }
    if (flags & LF_REF) != 0 { c.active_ref_count += 1 }
    c.loc_sym.push(sym)
    c.loc_prev.push(prev)
    c.loc_flags.push(flags)
    c.loc_prov.push(prov)
    c.loc_borrow.push(0)
    c.loc_decl_end.push(0)
    c.loc_last_use.push(0)
    c.loc_lt_len.push(lt_len)
    if lt_len != 0 { c.loc_headroom.push(1) } else { c.loc_headroom.push(0) }
    c.loc_len_of.push(len_of)
    c.loc_const.push(cval)
    c.loc_ty.push(ty)
    c.loc_tname.push(tname)
    c.loc_tnode.push(0)
    c.loc_tup.push(0)
    c.loc_ity.push(0)
    c.loc_refine.push(-1)
    c.loc_velem.push(TY_ANY)
    c.loc_stmt_id.push(-1)
    c.loc_blk_depth.push(c.cur_blk_depth)
    c.loc_arena_src.push(0)
}

fn loc_push_full(mut c: ChkCtx, sym: i64, flags: i64, prov: i64, lt_len: i64, len_of: i64, cval: i64, ty: i64, tname: i64, tnode: i64, tup: i64, ity: i64, refine: i64) {
    loc_push_ty(mut c, sym, flags, prov, lt_len, len_of, cval, ty, tname)
    let slot = c.loc_flags.len() - 1
    c.loc_tnode[slot] = tnode
    c.loc_tup[slot] = tup
    c.loc_ity[slot] = ity
    c.loc_refine[slot] = refine
}

fn loc_push(mut c: ChkCtx, sym: i64, flags: i64, prov: i64, lt_len: i64, len_of: i64, cval: i64) {
    loc_push_ty(mut c, sym, flags, prov, lt_len, len_of, cval, TY_ANY, 0)
}

fn loc_truncate(mut c: ChkCtx, mark: i64) {
    let cur = c.loc_flags.len()
    if cur <= mark { return }
    var i: i64 = cur - 1
    while i >= mark {
        if (c.loc_flags[i] & LF_REF) != 0 { c.active_ref_count -= 1 }
        let s: i64 = c.loc_sym[i]
        if s > 0 && s < c.sym_to_loc.len() { c.sym_to_loc[s] = c.loc_prev[i] }
        i -= 1
    }
    c.loc_sym.set_len(mark)
    c.loc_prev.set_len(mark)
    c.loc_flags.set_len(mark)
    c.loc_prov.set_len(mark)
    c.loc_borrow.set_len(mark)
    c.loc_decl_end.set_len(mark)
    c.loc_last_use.set_len(mark)
    c.loc_lt_len.set_len(mark)
    c.loc_headroom.set_len(mark)
    c.loc_len_of.set_len(mark)
    c.loc_const.set_len(mark)
    c.loc_ty.set_len(mark)
    c.loc_tname.set_len(mark)
    c.loc_tnode.set_len(mark)
    c.loc_tup.set_len(mark)
    c.loc_ity.set_len(mark)
    c.loc_refine.set_len(mark)
    c.loc_velem.set_len(mark)
    c.loc_stmt_id.set_len(mark)
    c.loc_blk_depth.set_len(mark)
    c.loc_arena_src.set_len(mark)
}

fn chk_pool_put(mut c: ChkCtx, s: str) -> i64 {
    if str.len(s) == 0 { return 0 }
    let idx = c.str_pool.len()
    c.str_pool.push(s)
    0 - idx - 1
}

fn chk_pool_str(mut c: ChkCtx, id: i64) -> str {
    if id == 0 { return "" }
    if id > 0 { return c_sym_str(c, id) }
    c.str_pool.get(0 - id - 1)
}

fn chk_vec_elem_ty_from_type(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return TY_ANY }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_REF { return chk_vec_elem_ty_from_type(mut c, g_n_i1[ty]) }
    if k == NK_TY_PATH && g_n_sym1[ty] == SYM_VEC && ast_clen(ty) > 0 {
        return chk_ty_from_type_node(mut c, ast_child(ty, 0))
    }
    TY_ANY
}

fn chk_vec_elem_ty_from_init(mut c: ChkCtx, e: i64) -> i64 {
    if e < 0 || g_n_kind[e] != NK_METHOD_CALL { return TY_ANY }
    let r: i64 = g_n_i0[e]
    let ms: i64 = g_n_sym0[e]
    if ms != SYM_NEW && ms != SYM_WITH_CAPACITY && ms != SYM_ZEROED { return TY_ANY }
    if r >= 0 && g_n_kind[r] == NK_INDEX {
        let b: i64 = g_n_i0[r]
        let idx: i64 = g_n_i1[r]
        if b >= 0 && g_n_kind[b] == NK_PATH && g_n_sym0[b] == SYM_VEC && idx >= 0 {
            if g_n_kind[idx] >= NK_TY_PATH && g_n_kind[idx] <= NK_TY_REFINED {
                return chk_ty_from_type_node(mut c, idx)
            }
            if g_n_kind[idx] == NK_PATH {
                let fl = sym_flags(g_n_sym0[idx])
                if (fl & SYMF_PRIM_INT) != 0 { return TY_INT }
                if (fl & SYMF_PRIM_FLOAT) != 0 { return TY_FLOAT }
                if (fl & SYMF_PRIM_BOOL) != 0 { return TY_BOOL }
                if (fl & SYMF_PRIM_STR) != 0 { return TY_STR }
                return TY_NAMED
            }
        }
    }
    TY_ANY
}

fn chk_is_vec_init(e: i64) -> bool {
    if e < 0 || g_n_kind[e] != NK_METHOD_CALL { return false }
    let r: i64 = g_n_i0[e]
    let ms: i64 = g_n_sym0[e]
    if ms != SYM_NEW && ms != SYM_WITH_CAPACITY && ms != SYM_ZEROED { return false }
    if r >= 0 && g_n_kind[r] == NK_PATH && g_n_sym0[r] == SYM_VEC { return true }
    if r >= 0 && g_n_kind[r] == NK_INDEX {
        let b: i64 = g_n_i0[r]
        if b >= 0 && g_n_kind[b] == NK_PATH && g_n_sym0[b] == SYM_VEC { return true }
    }
    false
}

@inline
fn chk_is_ambient_builtin_sym(sym: i64) -> bool {
    sym == SYM_VEC || sym == SYM_BYTES || sym == SYM_STRVEC || sym == SYM_SB || sym == SYM_ARENA
}

fn chk_resolve_type_path_def(mut c: ChkCtx, ty: i64) -> i64 {
    let full_sym: i64 = g_n_sym0[ty]
    let last_sym: i64 = g_n_sym1[ty]
    let tmod: i64 = g_n_mod[ty]
    if full_sym != last_sym {
        let dot = sym_find_dot(full_sym)
        if dot > 0 {
            let target = mod_resolve_alias_sym(tmod, sym_prefix_lookup_ro(full_sym, dot))
            if target >= 0 { return c_resolve_member_sym(mut c, target, last_sym) }
        }
        return -1
    }
    c_resolve_local_sym(mut c, tmod, last_sym)
}

fn chk_unwrap_type_alias(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 || g_chk_has_alias == 0 { return ty }
    var cur = ty
    var depth: i64 = 0
    while cur >= 0 && depth < 8 && g_n_kind[cur] == NK_TY_PATH {
        let last_sym: i64 = g_n_sym1[cur]
        if (sym_flags(last_sym) & (SYMF_PRIM_ANY | SYMF_SIMD)) != 0 { return cur }
        if chk_is_ambient_builtin_sym(last_sym) { return cur }
        let nid = chk_resolve_type_path_def(mut c, cur)
        if nid >= 0 && g_n_kind[nid] == NK_TYPE_ALIAS && g_n_i0[nid] >= 0 {
            cur = g_n_i0[nid]
            depth += 1
        } else {
            break
        }
    }
    cur
}

fn chk_ty_from_type_node(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return TY_ANY }
    let t = chk_unwrap_type_alias(mut c, ty)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_PATH {
        let last_sym: i64 = g_n_sym1[t]
        let fl = sym_flags(last_sym)
        if (fl & SYMF_PRIM_INT) != 0 { return TY_INT }
        if (fl & SYMF_PRIM_FLOAT) != 0 { return TY_FLOAT }
        if (fl & SYMF_PRIM_BOOL) != 0 { return TY_BOOL }
        if (fl & SYMF_PRIM_STR) != 0 { return TY_STR }
        if (fl & SYMF_SIMD) != 0 { return TY_SIMD }
        if chk_is_ambient_builtin_sym(last_sym) || (fl & SYMF_MOD_OWNED_RT) != 0 ||
            last_sym == CS_SELF_UPPER || last_sym == CS_NAMED_STUB {
            return TY_NAMED
        }
        let nid = chk_resolve_type_path_def(mut c, t)
        if nid >= 0 {
            let nk: i64 = g_n_kind[nid]
            if nk == NK_STRUCT || nk == NK_ENUM || nk == NK_TRAIT { return TY_NAMED }
        }
        return TY_ANY
    }
    if k == NK_TY_REF { return chk_ty_from_type_node(mut c, g_n_i1[t]) }
    if k == NK_TY_REFINED { return chk_ty_from_type_node(mut c, g_n_i0[t]) }
    if k == NK_TY_FN { return TY_FN }
    if k == NK_TY_SLICE || k == NK_TY_ARRAY { return TY_NAMED }
    if k == NK_TY_TUPLE { return if ast_clen(t) > 0 { TY_NAMED } else { TY_ANY } }
    TY_ANY
}

fn chk_tname_from_type_node(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return 0 }
    let t = chk_unwrap_type_alias(mut c, ty)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_PATH {
        let s: i64 = g_n_sym1[t]
        if s == CS_SELF_UPPER && c.cur_owner_sym > 0 { return c.cur_owner_sym }
        return s
    }
    if k == NK_TY_REF { return chk_tname_from_type_node(mut c, g_n_i1[t]) }
    if k == NK_TY_REFINED { return chk_tname_from_type_node(mut c, g_n_i0[t]) }
    if k == NK_TY_SLICE || k == NK_TY_ARRAY { return SYM_VEC }
    0
}

fn chk_tnode_from_type_node(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return TNODE_NONE }
    let t = chk_unwrap_type_alias(mut c, ty)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_REF { return chk_tnode_from_type_node(mut c, g_n_i1[t]) }
    if k == NK_TY_REFINED { return chk_tnode_from_type_node(mut c, g_n_i0[t]) }
    if k == NK_TY_TUPLE { return if ast_clen(t) > 0 { TNODE_TUPLE } else { TNODE_NONE } }
    if k == NK_TY_PATH {
        let last_sym: i64 = g_n_sym1[t]
        if last_sym == CS_SELF_UPPER && c.cur_owner_tnode != 0 { return c.cur_owner_tnode }
        if chk_is_ambient_builtin_sym(last_sym) { return 0 - last_sym - 100 }
        if (sym_flags(last_sym) & (SYMF_PRIM_ANY | SYMF_SIMD)) != 0 { return TNODE_NONE }
        let nid = chk_resolve_type_path_def(mut c, t)
        if nid >= 0 && (g_n_kind[nid] == NK_STRUCT || g_n_kind[nid] == NK_ENUM) {
            return nid + 1
        }
    }
    TNODE_NONE
}

fn chk_ity_from_sym(sym: i64) -> i64 {
    if sym <= 0 { return ITY_NONE }
    if sym == CS_U8 { return ITY_U8 }
    if sym == CS_I8 { return ITY_I8 }
    if sym == CS_U16 { return ITY_U16 }
    if sym == CS_I16 { return ITY_I16 }
    if sym == CS_U32 { return ITY_U32 }
    if sym == CS_I32 { return ITY_I32 }
    if sym == CS_U64 || sym == CS_USIZE { return ITY_U64 }
    ITY_NONE
}

fn chk_ity_from_type_node(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return ITY_NONE }
    let t = chk_unwrap_type_alias(mut c, ty)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_REF { return chk_ity_from_type_node(mut c, g_n_i1[t]) }
    if k == NK_TY_REFINED { return chk_ity_from_type_node(mut c, g_n_i0[t]) }
    if k == NK_TY_PATH { return chk_ity_from_sym(g_n_sym1[t]) }
    ITY_NONE
}

fn chk_ity_label(ity: i64) -> str {
    if ity == ITY_I8 { return "i8" }
    if ity == ITY_U8 { return "u8" }
    if ity == ITY_I16 { return "i16" }
    if ity == ITY_U16 { return "u16" }
    if ity == ITY_I32 { return "i32" }
    if ity == ITY_U32 { return "u32" }
    if ity == ITY_U64 { return "u64" }
    "i64"
}

@inline
fn chk_ity_is_unsigned(ity: i64) -> bool {
    ity == ITY_U8 || ity == ITY_U16 || ity == ITY_U32 || ity == ITY_U64
}

@inline
fn chk_ity_is_narrow(ity: i64) -> bool {
    ity >= ITY_I8 && ity <= ITY_U32
}

@inline
fn chk_ity_bits(ity: i64) -> i64 {
    if ity == ITY_I8 || ity == ITY_U8 { return 8 }
    if ity == ITY_I16 || ity == ITY_U16 { return 16 }
    if ity == ITY_I32 || ity == ITY_U32 { return 32 }
    64
}

@inline
fn chk_ity_narrow(v: i64, ity: i64) -> i64 {
    if ity == ITY_U8 { return v & 0xFF }
    if ity == ITY_U16 { return v & 0xFFFF }
    if ity == ITY_U32 { return v & 0xFFFFFFFF }
    if ity == ITY_I8 { return (v << 56) >> 56 }
    if ity == ITY_I16 { return (v << 48) >> 48 }
    if ity == ITY_I32 { return (v << 32) >> 32 }
    v
}

// Does value `v` (interpreted as `v_ity`, or untyped bare literal when `v_untyped != 0`)
// fit losslessly in integer type `dst_ity` without wrapping or sign flip?
fn chk_ity_val_fits(v: i64, v_ity: i64, v_untyped: i64, dst_ity: i64) -> bool {
    if dst_ity == ITY_U64 {
        if v_untyped != 0 || chk_ity_is_unsigned(v_ity) { return true }
        return v >= 0
    }
    if dst_ity == ITY_NONE {
        if v_ity == ITY_U64 { return v >= 0 }
        return true
    }
    if (v_untyped != 0 || v_ity == ITY_U64) && v < 0 { return false }
    if chk_ity_is_unsigned(dst_ity) && v < 0 { return false }
    v == chk_ity_narrow(v, dst_ity)
}

// Is casting `src_ity -> dst_ity` strictly value-preserving (injective and sign-preserving)?
fn chk_cast_is_widening(src_ity: i64, dst_ity: i64) -> bool {
    if src_ity == dst_ity { return true }
    let sb = chk_ity_bits(src_ity)
    let db = chk_ity_bits(dst_ity)
    let su = chk_ity_is_unsigned(src_ity)
    let du = chk_ity_is_unsigned(dst_ity)
    if su && db > sb { return true }
    if !su && !du && db > sb { return true }
    false
}

fn chk_refine_from_type_node(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return -1 }
    let t = chk_unwrap_type_alias(mut c, ty)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_REFINED { return t }
    if k == NK_TY_REF { return chk_refine_from_type_node(mut c, g_n_i1[t]) }
    -1
}

fn chk_tup_encode_elem(mut c: ChkCtx, ety: i64, etnode: i64, etup: i64, mut sb: StringBuilder) {
    if ety == TY_INT { sb.push_byte(105); return }
    if ety == TY_FLOAT { sb.push_byte(102); return }
    if ety == TY_BOOL { sb.push_byte(98); return }
    if ety == TY_STR { sb.push_byte(115); return }
    if ety == TY_FN { sb.push_str("fn"); return }
    if ety == TY_SIMD { sb.push_byte(118); return }
    if ety == TY_NAMED {
        if etup > 0 { sb.push_str(c_sym_str(c, etup)); return }
        if etnode != 0 {
            sb.push_byte(110)
            sb.push_i64(etnode)
            return
        }
        sb.push_str("n0")
        return
    }
    sb.push_byte(63)
}

fn chk_tup_from_type_node(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return 0 }
    let t = chk_unwrap_type_alias(mut c, ty)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_REF { return chk_tup_from_type_node(mut c, g_n_i1[t]) }
    if k == NK_TY_REFINED { return chk_tup_from_type_node(mut c, g_n_i0[t]) }
    if k != NK_TY_TUPLE { return 0 }
    let n = ast_clen(t)
    if n == 0 { return 0 }
    var sb = StringBuilder.with_capacity(n * 4 + 2)
    sb.push_byte(40)
    var i: i64 = 0
    while i < n {
        if i > 0 { sb.push_byte(44) }
        let et = ast_child(t, i)
        chk_tup_encode_elem(mut c, chk_ty_from_type_node(mut c, et), chk_tnode_from_type_node(mut c, et), chk_tup_from_type_node(mut c, et), mut sb)
        i += 1
    }
    sb.push_byte(41)
    c_intern_local(mut c, sb.finish())
}

fn chk_tup_scan_elem_end(s: str, pos: i64, end_pos: i64) -> i64 {
    var i = pos
    var depth: i64 = 0
    while i < end_pos {
        let c = str.byte_at(s, i)
        if c == 40 { depth += 1 }
        else if c == 41 { depth -= 1 }
        else if c == 44 && depth == 0 { return i }
        i += 1
    }
    end_pos
}

fn chk_tup_elem_slice(ts: str, idx: i64) -> str {
    let n = str.len(ts)
    if n < 2 || idx < 0 || str.byte_at(ts, 0) != 40 || str.byte_at(ts, n - 1) != 41 { return "" }
    var p: i64 = 1
    let end_p = n - 1
    var cur: i64 = 0
    while p < end_p {
        let ep = chk_tup_scan_elem_end(ts, p, end_p)
        if cur == idx { return str.slice(ts, p, ep) }
        cur += 1
        p = ep + 1
    }
    ""
}

fn chk_tup_arity(ts: str) -> i64 {
    let n = str.len(ts)
    if n < 2 || str.byte_at(ts, 0) != 40 || str.byte_at(ts, n - 1) != 41 { return 0 }
    if n == 2 { return 0 }
    var p: i64 = 1
    let end_p = n - 1
    var cnt: i64 = 0
    while p < end_p {
        let ep = chk_tup_scan_elem_end(ts, p, end_p)
        cnt += 1
        p = ep + 1
    }
    cnt
}

fn chk_tnodes_same(a: i64, b: i64) -> bool {
    if a == b { return true }
    if a >= 1 && b >= 1 {
        let na = a - 1
        let nb = b - 1
        if g_n_kind[na] == g_n_kind[nb] && g_n_sym0[na] == g_n_sym0[nb] {
            let ma: i64 = g_n_mod[na]
            let mb: i64 = g_n_mod[nb]
            if ma >= 0 && mb >= 0 && ma != mb {
                let fa = g_mod_fpath.get(ma)
                let fb = g_mod_fpath.get(mb)
                if str.len(fa) > 0 && str.len(fb) > 0 {
                    if str.eq(fa, fb) { return true }
                    if str.ends_with(fa, str.concat("/", fb)) || str.ends_with(fb, str.concat("/", fa)) {
                        return true
                    }
                }
                let ha = g_mod_src_hash.get(ma)
                let hb = g_mod_src_hash.get(mb)
                if str.len(ha) > 0 && str.eq(ha, hb) { return true }
            }
        }
    }
    false
}

fn chk_tup_str_compat(a: str, b: str) -> bool {
    if str.eq(a, b) { return true }
    let na = str.len(a)
    let nb = str.len(b)
    if na < 2 || nb < 2 || str.byte_at(a, 0) != 40 || str.byte_at(b, 0) != 40 { return true }
    var pa: i64 = 1
    var pb: i64 = 1
    let ea = na - 1
    let eb = nb - 1
    while pa < ea && pb < eb {
        let ena = chk_tup_scan_elem_end(a, pa, ea)
        let enb = chk_tup_scan_elem_end(b, pb, eb)
        let ta = str.slice(a, pa, ena)
        let tb = str.slice(b, pb, enb)
        if !str.eq(ta, "?") && !str.eq(tb, "?") && !str.eq(ta, tb) {
            let ca = if str.len(ta) > 0 { str.byte_at(ta, 0) } else { 0 }
            let cb = if str.len(tb) > 0 { str.byte_at(tb, 0) } else { 0 }
            if ca == 40 && cb == 40 {
                if !chk_tup_str_compat(ta, tb) { return false }
            } else if ca == 40 {
                if !str.eq(tb, "n0") { return false }
            } else if cb == 40 {
                if !str.eq(ta, "n0") { return false }
            } else if ca == 110 && cb == 110 {
                if !str.eq(ta, "n0") && !str.eq(tb, "n0") {
                    let tna = chk_tup_elem_tnode(ta)
                    let tnb = chk_tup_elem_tnode(tb)
                    if !chk_tnodes_same(tna, tnb) { return false }
                }
            } else {
                return false
            }
        }
        pa = ena + 1
        pb = enb + 1
    }
    pa >= ea && pb >= eb
}

@inline
fn chk_tup_compat(mut c: ChkCtx, exp_tup: i64, act_tup: i64) -> bool {
    if exp_tup == 0 || act_tup == 0 || exp_tup == act_tup { return true }
    chk_tup_str_compat(c_sym_str(c, exp_tup), c_sym_str(c, act_tup))
}

fn chk_tup_elem_ty(tok: str) -> i64 {
    let n = str.len(tok)
    if n == 0 { return TY_ANY }
    let c = str.byte_at(tok, 0)
    if c == 105 && n == 1 { return TY_INT }
    if c == 102 && n == 1 { return TY_FLOAT }
    if c == 98 && n == 1 { return TY_BOOL }
    if c == 115 && n == 1 { return TY_STR }
    if c == 118 && n == 1 { return TY_SIMD }
    if c == 102 && str.eq(tok, "fn") { return TY_FN }
    if c == 40 || c == 110 { return TY_NAMED }
    TY_ANY
}

fn chk_tup_elem_tnode(tok: str) -> i64 {
    let n = str.len(tok)
    if n == 0 { return TNODE_NONE }
    let c = str.byte_at(tok, 0)
    if c == 40 { return TNODE_TUPLE }
    if c == 110 && n > 1 { return str.parse_i64_or(str.slice(tok, 1, n), 0) }
    TNODE_NONE
}

fn chk_tup_elem_tup(mut c: ChkCtx, tok: str) -> i64 {
    if str.len(tok) >= 2 && str.byte_at(tok, 0) == 40 { return c_intern_local(mut c, tok) }
    0
}

fn chk_tup_elem_tname(tok: str) -> i64 {
    let tn = chk_tup_elem_tnode(tok)
    if tn >= 1 { return g_n_sym0[tn - 1] }
    if tn <= -101 { return 0 - tn - 100 }
    0
}

fn chk_tup_tok_label(tok: str) -> str {
    let n = str.len(tok)
    if n == 0 || str.eq(tok, "?") { return "unknown" }
    let c = str.byte_at(tok, 0)
    if c == 105 && n == 1 { return "i64" }
    if c == 102 && n == 1 { return "f64" }
    if c == 98 && n == 1 { return "bool" }
    if c == 115 && n == 1 { return "str" }
    if c == 118 && n == 1 { return "simd" }
    if str.eq(tok, "fn") { return "fn" }
    if c == 40 { return chk_tup_str_label(tok) }
    if c == 110 && n > 1 {
        let tn = str.parse_i64_or(str.slice(tok, 1, n), 0)
        if tn >= 1 { return sym_str(g_n_sym0[tn - 1]) }
        if tn <= -101 { return sym_str(0 - tn - 100) }
        return "struct/container"
    }
    "unknown"
}

fn chk_tup_str_label(s: str) -> str {
    let n = str.len(s)
    if n < 2 || str.byte_at(s, 0) != 40 || str.byte_at(s, n - 1) != 41 { return "tuple" }
    var sb = StringBuilder.with_capacity(n * 4)
    sb.push_byte(40)
    var p: i64 = 1
    let end_p = n - 1
    var first = true
    while p < end_p {
        let ep = chk_tup_scan_elem_end(s, p, end_p)
        if !first { sb.push_str(", ") }
        first = false
        sb.push_str(chk_tup_tok_label(str.slice(s, p, ep)))
        p = ep + 1
    }
    sb.push_byte(41)
    sb.finish()
}

fn chk_tup_label(mut c: ChkCtx, tup_sig: i64) -> str {
    if tup_sig <= 0 { return "tuple" }
    chk_tup_str_label(c_sym_str(c, tup_sig))
}

fn chk_ty_label(t: i64) -> str {
    if t == TY_INT { return "i64" }
    if t == TY_FLOAT { return "f64" }
    if t == TY_BOOL { return "bool" }
    if t == TY_STR { return "str" }
    if t == TY_FN { return "fn" }
    if t == TY_NAMED { return "struct/container" }
    if t == TY_SIMD { return "simd" }
    "unknown"
}

fn chk_type_label_full(mut c: ChkCtx, ty: i64, tnode: i64, tup: i64) -> str {
    if ty == TY_NAMED {
        if tup > 0 { return chk_tup_label(mut c, tup) }
        if tnode >= 1 { return c_sym_str(c, g_n_sym0[tnode - 1]) }
        if tnode <= -101 { return c_sym_str(c, 0 - tnode - 100) }
        if tnode == TNODE_TUPLE { return "tuple" }
    }
    chk_ty_label(ty)
}

@inline
fn chk_is_std_mod(mid: i64) -> bool {
    mid >= 0 && mid < g_mod_is_std.len() && g_mod_is_std[mid] != 0
}

fn check_type_node(mut c: ChkCtx, ty: i64) {
    if ty < 0 { return }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_PATH {
        let cl = ast_clen(ty)
        var i: i64 = 0
        while i < cl { check_type_node(mut c, ast_child(ty, i)); i += 1 }
        let full_sym: i64 = g_n_sym0[ty]
        let last_sym: i64 = g_n_sym1[ty]
        if full_sym != last_sym {
            let full = c_sym_str(c, full_sym)
            let dot = str.find(full, ".")
            if dot > 0 {
                let alias = str.slice(full, 0, dot)
                let tmod = mod_resolve_alias(c.cur_mod, alias)
                let st: i64 = g_n_start[ty]
                let en: i64 = g_n_end[ty]
                if tmod < 0 {
                    c_diag_error(mut c, 
                        "undefined_type",
                        str.concat("unknown module `", str.concat(alias, str.concat("` in type `", str.concat(full, "`")))),
                        st, en,
                        "import the module with `use`"
                    )
                } else {
                    let sym = c_resolve_member_sym(mut c, tmod, last_sym)
                    if sym < 0 {
                        c_diag_error(mut c, 
                            "unknown_module_item",
                            str.concat("module `", str.concat(g_mod_key.get(tmod), str.concat("` has no type `", str.concat(c_sym_str(c, last_sym), "`")))),
                            st, en, ""
                        )
                    } else if tmod != c.cur_mod && c.res_pub == 0 {
                        c_diag_error(mut c, 
                            "private_item",
                            str.concat("type `", str.concat(c_sym_str(c, last_sym), str.concat("` in module `", str.concat(g_mod_key.get(tmod), "` is private")))),
                            st, en, "mark it `pub` to access from another module"
                        )
                    }
                }
            }
        } else if (sym_flags(last_sym) & SYMF_MOD_OWNED_RT) != 0 {
            if c_resolve_local_sym(mut c, c.cur_mod, last_sym) < 0 {
                c_diag_error(mut c, 
                    "undefined_type",
                    str.concat("type `", str.concat(c_sym_str(c, last_sym), "` is not in scope")),
                    g_n_start[ty], g_n_end[ty],
                    "import it from its `std.*` module with `use`"
                )
            }
        }
        return
    }
    if k == NK_TY_REF { check_type_node(mut c, g_n_i1[ty]); return }
    if k == NK_TY_REFINED {
        let base_ty: i64 = g_n_i0[ty]
        let pred: i64 = g_n_i1[ty]
        let bsym: i64 = g_n_sym0[ty]
        check_type_node(mut c, base_ty)
        if pred >= 0 {
            let mark = c.loc_flags.len()
            let saved_tail = c.checking_tail
            c.checking_tail = 0
            loc_push_full(mut c, 
                bsym, 0, 0, 0, 0, 0,
                chk_ty_from_type_node(mut c, base_ty),
                chk_tname_from_type_node(mut c, base_ty),
                chk_tnode_from_type_node(mut c, base_ty),
                chk_tup_from_type_node(mut c, base_ty),
                chk_ity_from_type_node(mut c, base_ty),
                -1
            )
            let pty = check_expr(mut c, pred, false)
            c.checking_tail = saved_tail
            loc_truncate(mut c, mark)
            if pty != TY_ANY && pty != TY_BOOL {
                c_diag_error(mut c, 
                    "type_mismatch",
                    str.concat("refinement predicate must be `bool`, found `", str.concat(chk_ty_label(pty), "`")),
                    g_n_start[pred], g_n_end[pred], ""
                )
            }
        }
        return
    }
    if k == NK_TY_SLICE || k == NK_TY_ARRAY { check_type_node(mut c, g_n_i0[ty]); return }
    if k == NK_TY_TUPLE {
        var i: i64 = 0
        while i < ast_clen(ty) { check_type_node(mut c, ast_child(ty, i)); i += 1 }
        return
    }
    if k == NK_TY_FN {
        var i: i64 = 0
        while i < ast_clen(ty) { check_type_node(mut c, ast_child(ty, i)); i += 1 }
        check_type_node(mut c, g_n_i0[ty])
        return
    }
}

fn chk_resolve_struct_node(mut c: ChkCtx, tsym: i64) -> i64 {
    if tsym <= 0 { return -1 }
    if tsym == CS_SELF_UPPER && c.cur_owner_tnode >= 1 && g_n_kind[c.cur_owner_tnode - 1] == NK_STRUCT {
        return c.cur_owner_tnode - 1
    }
    let sym = c_resolve_local_sym(mut c, c.cur_mod, tsym)
    if sym >= 0 && g_n_kind[sym] == NK_STRUCT { return sym }
    if sym >= 0 && g_n_kind[sym] == NK_TYPE_ALIAS && g_n_i0[sym] >= 0 {
        let tn = chk_tnode_from_type_node(mut c, g_n_i0[sym])
        if tn >= 1 && g_n_kind[tn - 1] == NK_STRUCT { return tn - 1 }
    }
    // Handle module-qualified struct name `mod.Struct` if ever present
    let s = c_sym_str(c, tsym)
    let dot = str.find(s, ".")
    if dot > 0 {
        let alias = str.slice(s, 0, dot)
        let sname = str.slice(s, dot + 1, str.len(s))
        let tmod = mod_resolve_alias(c.cur_mod, alias)
        if tmod >= 0 {
            let ms = c_resolve_member(mut c, tmod, sname)
            if ms >= 0 && g_n_kind[ms] == NK_STRUCT { return ms }
        }
    }
    -1
}

fn chk_resolve_struct_lit(mut c: ChkCtx, e: i64) -> i64 {
    let ssym: i64 = g_n_sym0[e]
    let ms: i64 = g_n_sym1[e]
    if ms > 0 {
        let tmod = mod_resolve_alias_sym(c.cur_mod, ms)
        if tmod >= 0 {
            let nid = c_resolve_member_sym(mut c, tmod, ssym)
            if nid >= 0 && g_n_kind[nid] == NK_STRUCT { return nid }
        }
        return -1
    }
    chk_resolve_struct_node(mut c, ssym)
}

fn chk_resolve_enum_node(mut c: ChkCtx, tsym: i64) -> i64 {
    if tsym <= 0 { return -1 }
    if tsym == CS_SELF_UPPER && c.cur_owner_tnode >= 1 && g_n_kind[c.cur_owner_tnode - 1] == NK_ENUM {
        return c.cur_owner_tnode - 1
    }
    let sym = c_resolve_local_sym(mut c, c.cur_mod, tsym)
    if sym >= 0 && g_n_kind[sym] == NK_ENUM { return sym }
    if sym >= 0 && g_n_kind[sym] == NK_TYPE_ALIAS && g_n_i0[sym] >= 0 {
        let tn = chk_tnode_from_type_node(mut c, g_n_i0[sym])
        if tn >= 1 && g_n_kind[tn - 1] == NK_ENUM { return tn - 1 }
    }
    -1
}

fn chk_find_enum_variant(en_node: i64, vsym: i64) -> i64 {
    if en_node < 0 || g_n_kind[en_node] != NK_ENUM || vsym <= 0 { return -1 }
    let n = ast_clen(en_node)
    var i: i64 = 0
    while i < n {
        let v = ast_child(en_node, i)
        if g_n_kind[v] == NK_VARIANT && g_n_sym0[v] == vsym { return v }
        i += 1
    }
    -1
}

@inline
fn chk_is_var_ambig(mid: i64, vsym: i64) -> bool {
    g_var_ambig.contains((mid << 32) | (vsym & 0xFFFFFFFF))
}

fn chk_find_struct_field(snode: i64, fsym: i64) -> i64 {
    if snode < 0 || (g_n_kind[snode] != NK_STRUCT && g_n_kind[snode] != NK_VARIANT) { return -1 }
    let n = ast_clen(snode)
    var i: i64 = 0
    while i < n {
        let f = ast_child(snode, i)
        if g_n_kind[f] == NK_FIELD && g_n_sym0[f] == fsym { return f }
        i += 1
    }
    -1
}

fn chk_impl_method_by_tnode(tnode: i64, msym: i64) -> i64 {
    if tnode < 1 || msym <= 0 { return -1 }
    let owner = tnode - 1
    let pair = sym_concat_dot_ro(g_n_sym0[owner], msym)
    g_impl_fn.get_or((g_n_mod[owner] << 32) | (pair & 0xFFFFFFFF), -1)
}

fn chk_impl_method(mut c: ChkCtx, tsym: i64, msym: i64) -> i64 {
    var owner = chk_resolve_struct_node(mut c, tsym)
    if owner < 0 { owner = chk_resolve_enum_node(mut c, tsym) }
    if owner < 0 { return -1 }
    let pair = sym_concat_dot_ro(g_n_sym0[owner], msym)
    g_impl_fn.get_or((g_n_mod[owner] << 32) | (pair & 0xFFFFFFFF), -1)
}

fn chk_simd_method_ret_tname(rt_rec: i64, msym: i64) -> i64 {
    if msym == CS_TO_F32X8 || msym == CS_AS_F32X8 { return SYM_F32X8 }
    if msym == CS_TO_F32X16 || msym == CS_AS_F32X16 { return SYM_F32X16 }
    if msym == CS_TO_I32X8 || msym == CS_AS_I32X8 { return SYM_I32X8 }
    if msym == CS_TO_I32X16 { return SYM_I32X16 }
    if msym == CS_AS_I32X4 { return SYM_I32X4 }
    if msym == CS_AS_U8X16 { return SYM_U8X16 }
    if msym == CS_AS_U8X32 { return SYM_U8X32 }
    if msym == CS_CONCAT {
        if rt_rec == SYM_U8X16 { return SYM_U8X32 }
        if rt_rec == SYM_F32X8 { return SYM_F32X16 }
    }
    if msym != SYM_STORE && msym != SYM_STORE_VEC && msym != CS_REDUCE_ADD &&
       msym != CS_REDUCE_MIN && msym != CS_REDUCE_MAX && msym != CS_LANE &&
       msym != CS_DOT_I8 && msym != CS_DOT_U8_I8 && msym != CS_SUM_I8 &&
       msym != CS_DOT_I8_VEC && msym != CS_DOT_U8_I8_VEC &&
       msym != CS_DOT_I8_VEC16 && msym != CS_DOT_U8_I8_VEC16
    {
        return rt_rec
    }
    0
}

fn chk_method_ret_tname(mut c: ChkCtx, r: i64, msym: i64, r_tn: i64) -> i64 {
    if r >= 0 && g_n_kind[r] == NK_FIELD_ACCESS {
        let base = g_n_i0[r]
        if base >= 0 && g_n_kind[base] == NK_PATH && loc_find_sym(mut c, g_n_sym0[base]) < 0 {
            let mid = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[base])
            if mid >= 0 && mid == g_chk_mod_std_ui {
                let pair = sym_concat_dot_ro(g_n_sym0[r], msym)
                let method = g_impl_fn.get_or((mid << 32) | (pair & 0xFFFFFFFF), -1)
                if method >= 0 { return chk_tname_from_type_node(mut c, g_n_i1[method]) }
            }
        }
    }
    if r >= 0 && g_n_kind[r] == NK_PATH {
        let rsym: i64 = g_n_sym0[r]
        let rfl = sym_flags(rsym)
        if (rfl & SYMF_SIMD) != 0 { return rsym }
        if (rfl & SYMF_UI_CTOR_SELF) != 0 { return rsym }
        if loc_find_sym(mut c, rsym) < 0 {
            let tmod = mod_resolve_alias_sym(c.cur_mod, rsym)
            if tmod >= 0 {
                let sym = c_resolve_member_sym(mut c, tmod, msym)
                if sym >= 0 && g_n_kind[sym] == NK_FN {
                    return chk_tname_from_type_node(mut c, g_n_i1[sym])
                }
            } else {
                let method = chk_impl_method(mut c, rsym, msym)
                if method >= 0 { return chk_tname_from_type_node(mut c, g_n_i1[method]) }
            }
        }
    }
    if r_tn > 0 {
        if msym == CS_WINDOW_L && r_tn == SYM_APP { return SYM_WINDOW }
        if msym == CS_ROUTER_L && r_tn == SYM_ROUTE_CTX { return SYM_ROUTER }
        if msym == SYM_OUTLET && r_tn == SYM_ROUTE_CTX { return SYM_UINODE }
        if msym == SYM_RENDER_VIEW && r_tn == SYM_ROUTER { return SYM_UINODE }
        if r_tn == SYM_STYLE || r_tn == SYM_COLOR || r_tn == SYM_ROUTE { return r_tn }
        if (sym_flags(r_tn) & SYMF_SIMD) != 0 {
            return chk_simd_method_ret_tname(r_tn, msym)
        }
    }
    0
}

fn chk_method_ret_ty(mut c: ChkCtx, r: i64, msym: i64, recv_ty: i64, r_tn: i64, mod_fn_node: i64) -> i64 {
    if r >= 0 && g_n_kind[r] == NK_PATH {
        let rsym: i64 = g_n_sym0[r]
        if (sym_flags(rsym) & SYMF_SIMD) != 0 && (sym_flags(msym) & SYMF_SIMD_LOAD_MTH) != 0 {
            return TY_SIMD
        }
        if mod_fn_node >= 0 {
            return chk_ty_from_type_node(mut c, g_n_i1[mod_fn_node])
        }
    }
    if r_tn == SYM_ROUTE_CTX {
        let rt = g_rctx_mth_ty.get_or(msym, -1)
        if rt >= 0 { return rt }
    } else if r_tn == SYM_ROUTER {
        let rt = g_rtr_mth_ty.get_or(msym, -1)
        if rt >= 0 { return rt }
    }
    let mfl = sym_flags(msym)
    if recv_ty == TY_STR && (mfl & SYMF_STR_OWNED_MTH) != 0 { return TY_STR }
    if recv_ty == TY_SIMD {
        if msym == CS_ANY || msym == CS_ALL_L || msym == CS_NONE { return TY_BOOL }
        if msym == CS_BITMASK || msym == CS_MOVEMASK || msym == CS_COUNT_ONES ||
           msym == CS_FIRST_SET || msym == CS_DOT_I8 || msym == CS_DOT_U8_I8 || msym == CS_SUM_I8 { return TY_INT }
        if msym == CS_REDUCE_ADD || msym == CS_REDUCE_MIN || msym == CS_REDUCE_MAX ||
           msym == CS_LANE || msym == SYM_STORE || msym == SYM_STORE_VEC { return TY_ANY }
        return TY_SIMD
    }
    if (mfl & SYMF_MTH_RET_INT) != 0 { return TY_INT }
    if msym == SYM_STATUS {
        if r >= 0 && g_n_kind[r] == NK_PATH && g_n_sym0[r] == SYM_RESPONSE { return TY_NAMED }
        return TY_INT
    }
    if msym == SYM_FIND && (recv_ty == TY_STR || (r >= 0 && g_n_kind[r] == NK_PATH && g_n_sym0[r] == SYM_STR)) {
        return TY_INT
    }
    if (mfl & SYMF_MTH_RET_BOOL) != 0 { return TY_BOOL }
    if (mfl & SYMF_MTH_RET_STR) != 0 { return TY_STR }
    if (msym == SYM_QUERY || msym == SYM_QUERY_OR) && (r_tn == SYM_REQUEST || r_tn == SYM_ROUTER) {
        return TY_STR
    }
    if (mfl & SYMF_MTH_RET_FLOAT) != 0 { return TY_FLOAT }
    TY_ANY
}

// Standalone inference (only used for Pass 1 const/static initializers & field-assign target)
fn chk_infer_expr_tname(mut c: ChkCtx, e: i64) -> i64 {
    if e < 0 { return 0 }
    let k: i64 = g_n_kind[e]
    if k == NK_STRUCT_LIT { return g_n_sym0[e] }
    if k == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[e])
        if idx >= 0 { return c.loc_tname[idx] }
        return 0
    }
    if k == NK_IF {
        let tb: i64 = g_n_i1[e]
        if tb >= 0 && g_n_i0[tb] >= 0 { return chk_infer_expr_tname(mut c, g_n_i0[tb]) }
        return 0
    }
    if k == NK_BLOCK {
        let t: i64 = g_n_i0[e]
        if t >= 0 { return chk_infer_expr_tname(mut c, t) }
        return 0
    }
    if k == NK_UNARY && (g_n_i0[e] == UOP_MUT || g_n_i0[e] == UOP_TAKE) {
        return chk_infer_expr_tname(mut c, g_n_i1[e])
    }
    if k == NK_FIELD_ACCESS {
        let base_tn = chk_infer_expr_tname(mut c, g_n_i0[e])
        if base_tn > 0 {
            let snode = chk_resolve_struct_node(mut c, base_tn)
            let fnode = chk_find_struct_field(snode, g_n_sym0[e])
            if fnode >= 0 { return chk_tname_from_type_node(mut c, g_n_i0[fnode]) }
        }
        return 0
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let sym = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[cal])
            if sym >= 0 && g_n_kind[sym] == NK_FN {
                return chk_tname_from_type_node(mut c, g_n_i1[sym])
            }
        }
        return 0
    }
    if k == NK_BINARY {
        let lt = chk_infer_expr_tname(mut c, g_n_i1[e])
        if (sym_flags(lt) & SYMF_SIMD) != 0 { return lt }
        return chk_infer_expr_tname(mut c, g_n_i2[e])
    }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[e]
        let msym: i64 = g_n_sym0[e]
        return chk_method_ret_tname(mut c, r, msym, chk_infer_expr_tname(mut c, r))
    }
    0
}

fn chk_infer_expr_ty(mut c: ChkCtx, e: i64) -> i64 {
    if e < 0 { return TY_ANY }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT || k == NK_LIT_CHAR || k == NK_LIT_BYTE { return TY_INT }
    if k == NK_LIT_FLOAT { return TY_FLOAT }
    if k == NK_LIT_BOOL || k == NK_IS { return TY_BOOL }
    if k == NK_LIT_STR || k == NK_LIT_CSTR || k == NK_LIT_TAGSTR || k == NK_INTERP_STR { return TY_STR }
    if k == NK_VIEW { return if g_n_i0[e] == VIEW_UI { TY_NAMED } else { TY_STR } }
    if k == NK_CLOSURE { return TY_FN }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_LIT_BSTR { return TY_NAMED }
    if k == NK_CAST { return chk_ty_from_type_node(mut c, g_n_i1[e]) }
    if k == NK_PATH {
        let nsym: i64 = g_n_sym0[e]
        let idx = loc_find_sym(mut c, nsym)
        if idx >= 0 { return c.loc_ty[idx] }
        let sym = c_resolve_local_sym(mut c, c.cur_mod, nsym)
        if sym >= 0 {
            let sk: i64 = g_n_kind[sym]
            if sk == NK_FN {
                if (g_n_i0[sym] & FN_HAS_REQ) != 0 { c.out_req_unproved.push(sym) }
                return TY_FN
            }
            if sk == NK_CONST || sk == NK_STATIC {
                return g_global_ty.get_or((c.res_mod << 32) | (c.res_sym & 0xFFFFFFFF), TY_ANY)
            }
        }
        return TY_ANY
    }
    if k == NK_UNARY {
        let op: i64 = g_n_i0[e]
        let it = chk_infer_expr_ty(mut c, g_n_i1[e])
        if op == UOP_NOT { return TY_BOOL }
        if op == UOP_BITNOT { return if it == TY_SIMD { TY_SIMD } else { TY_INT } }
        return it
    }
    if k == NK_FIELD_ACCESS {
        let base_tn = chk_infer_expr_tname(mut c, g_n_i0[e])
        if base_tn > 0 {
            let snode = chk_resolve_struct_node(mut c, base_tn)
            let fnode = chk_find_struct_field(snode, g_n_sym0[e])
            if fnode >= 0 { return chk_ty_from_type_node(mut c, g_n_i0[fnode]) }
        }
        return TY_ANY
    }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        if op == BOP_COALESCE { return chk_infer_expr_ty(mut c, g_n_i1[e]) }
        if op >= BOP_EQ && op <= BOP_OR { return TY_BOOL }
        let lt = chk_infer_expr_ty(mut c, g_n_i1[e])
        let rt = chk_infer_expr_ty(mut c, g_n_i2[e])
        if lt == TY_SIMD || rt == TY_SIMD { return TY_SIMD }
        if op == BOP_ADD && lt == TY_STR && rt == TY_STR { return TY_STR }
        if lt == TY_FLOAT || rt == TY_FLOAT { return TY_FLOAT }
        if lt == TY_INT && rt == TY_INT { return TY_INT }
        return TY_ANY
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let csym: i64 = g_n_sym0[cal]
            if csym == SYM_SIZEOF || csym == SYM_ALIGNOF { return TY_INT }
            let sym = c_resolve_local_sym(mut c, c.cur_mod, csym)
            if sym >= 0 && g_n_kind[sym] == NK_FN {
                return chk_ty_from_type_node(mut c, g_n_i1[sym])
            }
        }
        return TY_ANY
    }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[e]
        let msym: i64 = g_n_sym0[e]
        var mod_fn_node: i64 = -1
        if r >= 0 && g_n_kind[r] == NK_PATH && loc_find_sym(mut c, g_n_sym0[r]) < 0 {
            let tmod = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[r])
            if tmod >= 0 {
                let sym = c_resolve_member_sym(mut c, tmod, msym)
                if sym >= 0 && g_n_kind[sym] == NK_FN { mod_fn_node = sym }
            }
        }
        let r_tn = chk_infer_expr_tname(mut c, r)
        let recv_ty = chk_infer_expr_ty(mut c, r)
        return chk_method_ret_ty(mut c, r, msym, recv_ty, r_tn, mod_fn_node)
    }
    if k == NK_IF {
        let tb: i64 = g_n_i1[e]
        if tb >= 0 && g_n_i0[tb] >= 0 { return chk_infer_expr_ty(mut c, g_n_i0[tb]) }
    }
    if k == NK_BLOCK {
        if g_n_i0[e] >= 0 { return chk_infer_expr_ty(mut c, g_n_i0[e]) }
    }
    if k == NK_COMPTIME || k == NK_TRY {
        return chk_infer_expr_ty(mut c, g_n_i0[e])
    }
    TY_ANY
}

@inline
fn chk_types_compat(expected: i64, actual: i64) -> bool {
    expected == TY_ANY || actual == TY_ANY || expected == actual
}

fn has_effect_in_scope(mut c: ChkCtx, eff_sym: i64) -> bool {
    if c.cur_fn_is_main_or_test != 0 { return true }
    var i: i64 = 0
    let n = c.cur_fn_effs.len()
    while i < n {
        let e: i64 = c.cur_fn_effs[i]
        if e == eff_sym || e == SYM_IO || e == SYM_ALL { return true }
        i += 1
    }
    i = 0
    let m = c.active_with_effs.len()
    while i < m {
        let e: i64 = c.active_with_effs[i]
        if e == eff_sym || e == SYM_IO || e == SYM_ALL { return true }
        i += 1
    }
    false
}

// ---------------------------------------------------------------------------
// Compile-Time Tagged String Validation (`re"..."`, `sql"..."`)
// ---------------------------------------------------------------------------
fn check_regex_literal(mut c: ChkCtx, pat: str, st: i64, en: i64) {
    let pb = Bytes.from_str(pat)
    let n = pb.len()
    var paren: i64 = 0
    var in_class = false
    var i: i64 = 0
    while i < n {
        let ch = pb[i]
        if ch == 92 {
            if i + 1 >= n {
                c_diag_error(mut c, "invalid_regex", "trailing escape `\\` in regex literal", st, en, "")
                return
            }
            i += 2
            continue
        }
        if in_class {
            if ch == 93 { in_class = false }
        } else {
            if ch == 91 { in_class = true }
            else if ch == 40 { paren += 1 }
            else if ch == 41 {
                paren -= 1
                if paren < 0 {
                    c_diag_error(mut c, "invalid_regex", "unmatched `)` in regex literal", st, en, "")
                    return
                }
            }
        }
        i += 1
    }
    if in_class {
        c_diag_error(mut c, "invalid_regex", "unclosed character class `[` in regex literal", st, en, "")
    }
    if paren != 0 {
        c_diag_error(mut c, "invalid_regex", "unclosed group `(` in regex literal", st, en, "")
    }
}

fn check_sql_literal(mut c: ChkCtx, query: str, has_interp: i64, st: i64, en: i64) {
    if has_interp != 0 {
        let qb = Bytes.from_str(query)
        let n = qb.len()
        var in_sq = false
        var i: i64 = 0
        while i < n {
            let ch = qb[i]
            if ch == 39 { in_sq = !in_sq }
            if in_sq && ch == 36 {
                c_diag_error(mut c, "sql_injection", "interpolated variable inside SQL string quote risks SQL injection", st, en, "use parameterized `$$var` outside single quotes")
                return
            }
            i += 1
        }
    }
}

// ---------------------------------------------------------------------------
// Place Mutability, Borrow Root, and DBM Helpers
// ---------------------------------------------------------------------------
fn root_place_sym(e: i64) -> i64 {
    if e < 0 { return 0 }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH { return g_n_sym0[e] }
    if k == NK_FIELD_ACCESS || k == NK_INDEX { return root_place_sym(g_n_i0[e]) }
    if k == NK_UNARY && (g_n_i0[e] == UOP_MUT || g_n_i0[e] == UOP_TAKE) {
        return root_place_sym(g_n_i1[e])
    }
    0
}

fn place_proj_key(e: i64) -> str {
    if e < 0 { return "" }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH { return sym_str(g_n_sym0[e]) }
    if k == NK_FIELD_ACCESS {
        let base = place_proj_key(g_n_i0[e])
        if str.len(base) == 0 { return "" }
        return str.concat(base, str.concat(".", sym_str(g_n_sym0[e])))
    }
    if k == NK_INDEX { return place_proj_key(g_n_i0[e]) }
    if k == NK_UNARY && (g_n_i0[e] == UOP_MUT || g_n_i0[e] == UOP_TAKE) {
        return place_proj_key(g_n_i1[e])
    }
    ""
}

fn collect_ref_borrow_projs(mut c: ChkCtx, init_e: i64) -> i64 {
    if init_e < 0 { return 0 }
    let k: i64 = g_n_kind[init_e]
    if k == NK_UNARY && g_n_i0[init_e] == UOP_MUT {
        return collect_ref_borrow_projs(mut c, g_n_i1[init_e])
    }
    if k == NK_PATH {
        let psym: i64 = g_n_sym0[init_e]
        let idx = loc_find_sym(mut c, psym)
        if idx >= 0 && (c.loc_flags[idx] & LF_REF) != 0 {
            let bp: i64 = c.loc_borrow[idx]
            if bp != 0 { return bp }
        }
        return psym
    }
    let pk = place_proj_key(init_e)
    if str.len(pk) > 0 { return chk_pool_put(mut c, pk) }
    if k == NK_CALL || k == NK_METHOD_CALL {
        var sb = StringBuilder.with_capacity(32)
        if k == NK_METHOD_CALL {
            let rp = place_proj_key(g_n_i0[init_e])
            if str.len(rp) > 0 && loc_find_sym(mut c, root_place_sym(g_n_i0[init_e])) >= 0 {
                sb.push_str(rp)
            }
        }
        let n = ast_clen(init_e)
        var i: i64 = 0
        while i < n {
            let av: i64 = g_n_i0[ast_child(init_e, i)]
            let ap = place_proj_key(av)
            if str.len(ap) > 0 && loc_find_sym(mut c, root_place_sym(av)) >= 0 {
                if sb.len() > 0 { sb.push_byte(44) }
                sb.push_str(ap)
            }
            i += 1
        }
        return chk_pool_put(mut c, sb.finish())
    }
    0
}

fn places_overlap(a: str, b: str) -> bool {
    if str.len(a) == 0 || str.len(b) == 0 { return false }
    if str.eq(a, b) { return true }
    let ap = str.concat(a, ".")
    if str.starts_with(b, ap) { return true }
    let bp = str.concat(b, ".")
    if str.starts_with(a, bp) { return true }
    false
}

fn borrow_list_overlaps(proj_list: str, target_proj: str) -> bool {
    if str.len(proj_list) == 0 || str.len(target_proj) == 0 { return false }
    if str.find(proj_list, ",") < 0 {
        return places_overlap(proj_list, target_proj)
    }
    let parts = str.split(proj_list, ",")
    var i: i64 = 0
    while i < parts.len() {
        if places_overlap(parts.get(i), target_proj) { return true }
        i += 1
    }
    false
}

fn find_last_use_after(node: i64, name_sym: i64, decl_end: i64) -> i64 {
    if node < 0 { return 0 }
    let k: i64 = g_n_kind[node]
    if k == NK_PATH {
        if g_n_start[node] > decl_end && g_n_sym0[node] == name_sym {
            return g_n_end[node]
        }
        return 0
    }
    var best: i64 = 0
    if k == NK_BLOCK {
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let st = ast_child(node, i)
            let sk: i64 = g_n_kind[st]
            if (sk == NK_STMT_LET || sk == NK_STMT_VAR) && g_n_start[st] > decl_end && g_n_sym0[st] == name_sym {
                let u0 = find_last_use_after(g_n_i1[st], name_sym, decl_end)
                if u0 > best { best = u0 }
                return best
            }
            let u = find_last_use_after(st, name_sym, decl_end)
            if u > best { best = u }
            i += 1
        }
        let tu = find_last_use_after(g_n_i0[node], name_sym, decl_end)
        if tu > best { best = tu }
        return best
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        return find_last_use_after(g_n_i1[node], name_sym, decl_end)
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW ||
       k == NK_BECOME || k == NK_BREAK || k == NK_TRY || k == NK_COMPTIME ||
       k == NK_LOOP || k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS ||
       k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP ||
       k == NK_VNODE_STMT || k == NK_VNODE_CODE || k == NK_VATTR
    {
        return find_last_use_after(g_n_i0[node], name_sym, decl_end)
    }
    if k == NK_STMT_ASSERT || k == NK_STMT_CHECK || k == NK_INDEX || k == NK_WHILE || k == NK_RANGE || k == NK_CATCH {
        let u0 = find_last_use_after(g_n_i0[node], name_sym, decl_end)
        let u1 = find_last_use_after(g_n_i1[node], name_sym, decl_end)
        return if u0 > u1 { u0 } else { u1 }
    }
    if k == NK_FOR {
        let u0 = find_last_use_after(g_n_i0[node], name_sym, decl_end)
        if g_n_start[node] > decl_end && g_n_sym0[node] == name_sym { return u0 }
        let u1 = find_last_use_after(g_n_i1[node], name_sym, decl_end)
        return if u0 > u1 { u0 } else { u1 }
    }
    if k == NK_UNARY {
        return find_last_use_after(g_n_i1[node], name_sym, decl_end)
    }
    if k == NK_BINARY || k == NK_ASSIGN {
        let u1 = find_last_use_after(g_n_i1[node], name_sym, decl_end)
        let u2 = find_last_use_after(g_n_i2[node], name_sym, decl_end)
        return if u1 > u2 { u1 } else { u2 }
    }
    if k == NK_IF {
        let u0 = find_last_use_after(g_n_i0[node], name_sym, decl_end)
        let u1 = find_last_use_after(g_n_i1[node], name_sym, decl_end)
        let u2 = find_last_use_after(g_n_i2[node], name_sym, decl_end)
        best = u0
        if u1 > best { best = u1 }
        if u2 > best { best = u2 }
        return best
    }
    if k == NK_MATCH {
        best = find_last_use_after(g_n_i0[node], name_sym, decl_end)
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let arm = ast_child(node, i)
            let ug = find_last_use_after(g_n_i1[arm], name_sym, decl_end)
            let ub = find_last_use_after(g_n_i2[arm], name_sym, decl_end)
            if ug > best { best = ug }
            if ub > best { best = ub }
            i += 1
        }
        return best
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        best = find_last_use_after(g_n_i0[node], name_sym, decl_end)
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let u = find_last_use_after(g_n_i0[ast_child(node, i)], name_sym, decl_end)
            if u > best { best = u }
            i += 1
        }
        return best
    }
    if k == NK_WITH || k == NK_HANDLE {
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let u = find_last_use_after(ast_child(node, i), name_sym, decl_end)
            if u > best { best = u }
            i += 1
        }
        let ub = find_last_use_after(g_n_i0[node], name_sym, decl_end)
        if ub > best { best = ub }
        return best
    }
    if k == NK_CLOSURE {
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let p = ast_child(node, i)
            if g_n_kind[p] == NK_PARAM && g_n_sym0[p] == name_sym { return 0 }
            i += 1
        }
        return find_last_use_after(g_n_i0[node], name_sym, decl_end)
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR ||
       k == NK_VIEW || k == NK_VNODE_ELEM || k == NK_VNODE_IF || k == NK_VNODE_FOR
    {
        if k == NK_VNODE_IF || k == NK_VNODE_FOR {
            let u0 = find_last_use_after(g_n_i0[node], name_sym, decl_end)
            if u0 > best { best = u0 }
        }
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let ch = ast_child(node, i)
            var u: i64 = 0
            if k == NK_STRUCT_LIT && g_n_kind[ch] == NK_ARG {
                u = find_last_use_after(g_n_i0[ch], name_sym, decl_end)
            } else {
                u = find_last_use_after(ch, name_sym, decl_end)
            }
            if u > best { best = u }
            i += 1
        }
        return best
    }
    0
}

fn ref_is_live_at(mut c: ChkCtx, idx: i64, site_st: i64) -> bool {
    let lu: i64 = c.loc_last_use[idx]
    if lu <= 0 { return false }
    if site_st < lu { return true }
    let de: i64 = c.loc_decl_end[idx]
    var li: i64 = 0
    while li < c.loop_starts.len() {
        let lst: i64 = c.loop_starts[li]
        if de < lst && lu >= lst { return true }
        li += 1
    }
    false
}

fn check_active_borrows(mut c: ChkCtx, target: i64, only_mut_refs: bool, st: i64, en: i64) {
    if c.active_ref_count == 0 { return }
    let proj = place_proj_key(target)
    if str.len(proj) == 0 { return }
    let rroot_sym = root_place_sym(target)
    var i: i64 = 0
    let n = c.loc_flags.len()
    while i < n {
        let fl: i64 = c.loc_flags[i]
        if (fl & LF_REF) != 0 {
            let rsym: i64 = c.loc_sym[i]
            if rsym != rroot_sym {
                if !only_mut_refs || (fl & LF_MUT) != 0 {
                    let bproj = chk_pool_str(mut c, c.loc_borrow[i])
                    if borrow_list_overlaps(bproj, proj) && ref_is_live_at(mut c, i, st) {
                        c_diag_error(mut c, 
                            "borrow_conflict",
                            str.concat("cannot mutate or re-borrow `", str.concat(proj, str.concat("` while reference `", str.concat(c_sym_str(c, rsym), "` is still live")))),
                            st, en,
                            "finish using the reference before mutating the borrowed value, or copy the value out first"
                        )
                        return
                    }
                }
            }
        }
        i += 1
    }
}

// ---------------------------------------------------------------------------
// Unified Modular Provenance, Ownership, Copy-Struct & Arena Safety Helpers
// ---------------------------------------------------------------------------
fn prov_has(mut c: ChkCtx, pset: i64, orig: i64) -> bool {
    if pset == 0 || orig <= 0 { return false }
    if pset > 0 { return pset == orig }
    let s = c.str_pool.get(0 - pset - 1)
    let hay = str.concat(",", str.concat(s, ","))
    let ned = str.concat(",", str.concat(str.from_i64(orig), ","))
    str.find(hay, ned) >= 0
}

fn prov_add(mut c: ChkCtx, pset: i64, orig: i64) -> i64 {
    if orig <= 0 { return pset }
    if pset == 0 { return orig }
    if pset == orig { return pset }
    if prov_has(mut c, pset, orig) { return pset }
    if pset > 0 {
        return chk_pool_put(mut c, str.concat(str.from_i64(pset), str.concat(",", str.from_i64(orig))))
    }
    chk_pool_put(mut c, str.concat(c.str_pool.get(0 - pset - 1), str.concat(",", str.from_i64(orig))))
}

fn prov_union(mut c: ChkCtx, a: i64, b: i64) -> i64 {
    if a == 0 { return b }
    if b == 0 || a == b { return a }
    if b > 0 { return prov_add(mut c, a, b) }
    if a > 0 { return prov_add(mut c, b, a) }
    var res = a
    let parts = str.split(c.str_pool.get(0 - b - 1), ",")
    var i: i64 = 0
    while i < parts.len() {
        let v = str.parse_i64_or(parts.get(i), 0)
        if v > 0 { res = prov_add(mut c, res, v) }
        i += 1
    }
    res
}

fn prov_escape_inner_locals(mut c: ChkCtx, pset: i64, mark: i64) -> i64 {
    if pset == 0 { return 0 }
    if pset > 0 {
        if pset <= PROV_SLOT_MAX && (pset - 1) >= mark {
            let slot = pset - 1
            if slot < c.loc_sym.len() { c.last_escaped_name = c_sym_str(c, c.loc_sym[slot]) }
            return PROV_ESCAPED_LOC
        }
        return pset
    }
    let parts = str.split(c.str_pool.get(0 - pset - 1), ",")
    var res: i64 = 0
    var i: i64 = 0
    while i < parts.len() {
        let v = str.parse_i64_or(parts.get(i), 0)
        if v > 0 && v <= PROV_SLOT_MAX && (v - 1) >= mark {
            let slot = v - 1
            if slot < c.loc_sym.len() { c.last_escaped_name = c_sym_str(c, c.loc_sym[slot]) }
            res = prov_add(mut c, res, PROV_ESCAPED_LOC)
        } else if v > 0 {
            res = prov_add(mut c, res, v)
        }
        i += 1
    }
    res
}

fn prov_to_borrow_projs(mut c: ChkCtx, pset: i64) -> i64 {
    if pset == 0 { return 0 }
    if pset > 0 {
        if pset <= PROV_SLOT_MAX {
            let slot = pset - 1
            if slot >= 0 && slot < c.loc_sym.len() {
                if (c.loc_flags[slot] & LF_REF) != 0 && c.loc_borrow[slot] != 0 {
                    return c.loc_borrow[slot]
                }
                return c.loc_sym[slot]
            }
        }
        return 0
    }
    var sb = StringBuilder.with_capacity(32)
    let parts = str.split(c.str_pool.get(0 - pset - 1), ",")
    var i: i64 = 0
    while i < parts.len() {
        let v = str.parse_i64_or(parts.get(i), 0)
        if v > 0 && v <= PROV_SLOT_MAX {
            let slot = v - 1
            if slot >= 0 && slot < c.loc_sym.len() {
                let s = if (c.loc_flags[slot] & LF_REF) != 0 && c.loc_borrow[slot] != 0 {
                    chk_pool_str(mut c, c.loc_borrow[slot])
                } else {
                    c_sym_str(c, c.loc_sym[slot])
                }
                if str.len(s) > 0 {
                    if sb.len() > 0 { sb.push_byte(44) }
                    sb.push_str(s)
                }
            }
        }
        i += 1
    }
    let out = sb.finish()
    if str.len(out) == 0 { return 0 }
    chk_pool_put(mut c, out)
}

fn chk_is_droppable_builtin_sym(sym: i64) -> bool {
    if sym <= 0 { return false }
    if sym == SYM_VEC || sym == SYM_BYTES || sym == SYM_STRVEC || sym == SYM_SB || sym == SYM_ARENA {
        return true
    }
    let s = sym_str(sym)
    str.eq(s, "HashMap") || str.eq(s, "HashSet") || str.eq(s, "StrMap") ||
        str.eq(s, "BitSet") || str.eq(s, "Deque") || str.eq(s, "Heap") ||
        str.eq(s, "Dict") || str.eq(s, "Html") || str.eq(s, "UiNode") ||
        str.eq(s, "HttpServer") || str.eq(s, "HttpResponse") || str.eq(s, "HttpClientResp") ||
        str.eq(s, "JsonDoc") || str.eq(s, "JsonBuilder") || str.eq(s, "Rng") ||
        str.eq(s, "Atomic") || str.eq(s, "Mutex") || str.eq(s, "Regex") ||
        str.eq(s, "Cli") || str.eq(s, "EventLoop")
}

fn chk_is_len_container_sym(sym: i64) -> bool {
    if sym <= 0 { return false }
    if sym == SYM_VEC || sym == SYM_BYTES || sym == SYM_STRVEC || sym == SYM_SB { return true }
    let s = sym_str(sym)
    str.eq(s, "HashMap") || str.eq(s, "HashSet") || str.eq(s, "StrMap") ||
        str.eq(s, "BitSet") || str.eq(s, "Deque") || str.eq(s, "Heap") ||
        str.eq(s, "Dict") || str.eq(s, "str")
}

fn chk_is_builtin_len_call(mut c: ChkCtx, e: i64) -> bool {
    if e < 0 || g_n_kind[e] != NK_METHOD_CALL || g_n_sym0[e] != SYM_LEN { return false }
    let r: i64 = g_n_i0[e]
    let cl = ast_clen(e)
    if cl == 1 {
        return r >= 0 && g_n_kind[r] == NK_PATH && loc_find_sym(mut c, g_n_sym0[r]) < 0 &&
            mod_resolve_alias_sym(c.cur_mod, g_n_sym0[r]) == g_chk_mod_std_str
    }
    if cl != 0 || r < 0 { return false }
    let rk: i64 = g_n_kind[r]
    if rk == NK_LIT_STR || rk == NK_LIT_CSTR || rk == NK_INTERP_STR || rk == NK_LIT_BSTR || rk == NK_ARRAY_LIT {
        return true
    }
    if rk == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[r])
        if idx >= 0 {
            if c.loc_ty[idx] == TY_STR { return true }
            if chk_is_len_container_sym(c.loc_tname[idx]) { return true }
            return false
        }
        let gsym = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[r])
        if gsym >= 0 && (g_n_kind[gsym] == NK_STATIC || g_n_kind[gsym] == NK_CONST) {
            let gk = (c.res_mod << 32) | (c.res_sym & 0xFFFFFFFF)
            if g_global_ty.get_or(gk, TY_ANY) == TY_STR { return true }
            return chk_is_len_container_sym(g_global_tn.get_or(gk, 0))
        }
        return false
    }
    let rt = chk_infer_expr_ty(mut c, r)
    if rt == TY_STR { return true }
    chk_is_len_container_sym(chk_infer_expr_tname(mut c, r))
}

fn chk_is_droppable_type(ty: i64, tname: i64, tnode: i64) -> bool {
    if tnode >= 1 && g_n_kind[tnode - 1] == NK_STRUCT {
        if g_struct_has_drop.contains(tnode - 1) { return true }
    }
    if tnode <= -101 { return chk_is_droppable_builtin_sym(0 - tnode - 100) }
    if ty == TY_NAMED && tname > 0 { return chk_is_droppable_builtin_sym(tname) }
    false
}

fn chk_is_noncopy_type(ty: i64, tname: i64, tnode: i64, tup: i64) -> bool {
    if ty == TY_INT || ty == TY_FLOAT || ty == TY_BOOL || ty == TY_SIMD || ty == TY_ANY { return false }
    if ty == TY_STR { return true }
    if ty == TY_FN { return false }
    if tnode >= 1 {
        let def = tnode - 1
        let dk: i64 = g_n_kind[def]
        if dk == NK_STRUCT {
            return !g_struct_is_copy.contains(def)
        }
        if dk == NK_ENUM {
            return g_enum_has_payload.contains(def)
        }
        return false
    }
    if tnode <= -101 {
        return chk_is_droppable_builtin_sym(0 - tnode - 100)
    }
    if tnode == TNODE_TUPLE || tup > 0 {
        return true
    }
    if tname > 0 && chk_is_droppable_builtin_sym(tname) { return true }
    if ty == TY_NAMED && tnode == 0 { return true }
    false
}

fn chk_is_arena_alloc_type(ty: i64, tname: i64, tnode: i64, tup: i64) -> bool {
    if ty == TY_INT || ty == TY_FLOAT || ty == TY_BOOL || ty == TY_SIMD || ty == TY_STR || ty == TY_ANY {
        return false
    }
    if ty == TY_FN { return true }
    if tnode >= 1 {
        let def = tnode - 1
        let dk: i64 = g_n_kind[def]
        if dk == NK_STRUCT {
            return !g_struct_has_drop.contains(def) && !chk_is_droppable_builtin_sym(g_n_sym0[def])
        }
        if dk == NK_ENUM {
            return g_enum_has_payload.contains(def)
        }
        return false
    }
    if tnode == TNODE_TUPLE || tup > 0 { return true }
    false
}

fn chk_is_copy_type_node(mut c: ChkCtx, ty_n: i64) -> bool {
    if ty_n < 0 { return true }
    let t = chk_unwrap_type_alias(mut c, ty_n)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_REF || k == NK_TY_FN || k == NK_TY_SLICE { return false }
    if k == NK_TY_REFINED { return chk_is_copy_type_node(mut c, g_n_i0[t]) }
    if k == NK_TY_UNIT || k == NK_TY_NEVER { return true }
    let ty = chk_ty_from_type_node(mut c, t)
    if ty == TY_INT || ty == TY_FLOAT || ty == TY_BOOL || ty == TY_SIMD { return true }
    if ty == TY_STR { return false }
    let tn = chk_tnode_from_type_node(mut c, t)
    if tn >= 1 {
        let def = tn - 1
        if g_n_kind[def] == NK_STRUCT { return g_struct_is_copy.contains(def) }
        if g_n_kind[def] == NK_ENUM { return !g_enum_has_payload.contains(def) }
    }
    false
}

fn chk_expr_is_static_str(e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    k == NK_LIT_STR || k == NK_LIT_CSTR || k == NK_LIT_TAGSTR
}

fn chk_expr_may_mutate(e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT || k == NK_LIT_FLOAT || k == NK_LIT_BOOL || k == NK_LIT_CHAR ||
        k == NK_LIT_BYTE || k == NK_LIT_STR || k == NK_LIT_CSTR || k == NK_LIT_BSTR ||
        k == NK_LIT_TAGSTR || k == NK_PATH
    {
        return false
    }
    if k == NK_ASSIGN { return true }
    if k == NK_BINARY {
        return chk_expr_may_mutate(g_n_i1[e]) || chk_expr_may_mutate(g_n_i2[e])
    }
    if k == NK_UNARY {
        return g_n_i0[e] == UOP_MUT || g_n_i0[e] == UOP_TAKE || chk_expr_may_mutate(g_n_i1[e])
    }
    if k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS || k == NK_TRY || k == NK_COMPTIME {
        return chk_expr_may_mutate(g_n_i0[e])
    }
    if k == NK_INDEX || k == NK_RANGE {
        return chk_expr_may_mutate(g_n_i0[e]) || chk_expr_may_mutate(g_n_i1[e])
    }
    if k == NK_BLOCK {
        if ast_clen(e) > 0 { return true }
        return chk_expr_may_mutate(g_n_i0[e])
    }
    if k == NK_METHOD_CALL {
        let mfl = sym_flags(g_n_sym0[e])
        if (mfl & SYMF_MUTATING_MTH) != 0 { return true }
        if chk_expr_may_mutate(g_n_i0[e]) { return true }
        var i: i64 = 0
        while i < ast_clen(e) {
            let a = ast_child(e, i)
            if g_n_i1[a] != PM_READ || chk_expr_may_mutate(g_n_i0[a]) { return true }
            i += 1
        }
        return false
    }
    if k == NK_CALL {
        var i: i64 = 0
        while i < ast_clen(e) {
            let a = ast_child(e, i)
            if g_n_i1[a] != PM_READ || chk_expr_may_mutate(g_n_i0[a]) { return true }
            i += 1
        }
        return false
    }
    true
}

// Resolve declared provenance for a function signature `fn_node`.
// When `in_cur_fn` is true, maps names into current function's `slot + 1` origins and validates them;
// also sets `g_cur_fn_ret_allows_static` and `g_cur_fn_ret_has_prov`.
fn chk_setup_cur_fn_ret_prov(mut c: ChkCtx, f: i64) {
    c.cur_fn_ret_prov = 0
    c.cur_fn_ret_allows_static = 0
    c.cur_fn_ret_has_prov = 0
    let rty: i64 = g_n_i1[f]
    if rty < 0 { return }
    let is_ref = g_n_kind[rty] == NK_TY_REF
    let psym = ast_ty_prov_sym(rty)
    if psym > 0 {
        c.cur_fn_ret_has_prov = 1
        let parts = str.split(c_sym_str(c, psym), ",")
        var i: i64 = 0
        while i < parts.len() {
            let raw = str.trim(parts.get(i))
            if str.len(raw) > 0 {
                if str.eq(raw, "static") {
                    c.cur_fn_ret_allows_static = 1
                } else {
                    let tsym = c_lookup_sym(raw)
                    let idx = loc_find_sym(mut c, tsym)
                    if idx < 0 || (c.loc_flags[idx] & LF_PARAM) == 0 {
                        c_diag_error(mut c, 
                            "invalid_provenance",
                            str.concat("provenance `of(", str.concat(raw, ")` does not match any parameter of this function")),
                            g_n_start[rty], g_n_end[rty],
                            "list borrowing parameter names (e.g. `of(self)` or `of(a, b)`) or `of(static)`"
                        )
                    } else if (c.loc_flags[idx] & LF_TAKE_PARAM) != 0 {
                        c_diag_error(mut c, 
                            "invalid_provenance",
                            str.concat("cannot return borrow `of(", str.concat(raw, ")` from consuming `take` parameter")),
                            g_n_start[rty], g_n_end[rty],
                            "borrow the parameter instead of using `take`, or return an owned value"
                        )
                    } else {
                        c.cur_fn_ret_prov = prov_add(mut c, c.cur_fn_ret_prov, idx + 1)
                    }
                }
            }
            i += 1
        }
        return
    }
    if !is_ref { return }
    // Elided `-> ref T`: apply single-source elision rules (self, then ref params, then borrowing params)
    c.cur_fn_ret_has_prov = 1
    let n = ast_clen(f)
    var i: i64 = 0
    while i < n {
        let ch = ast_child(f, i)
        if g_n_kind[ch] == NK_PARAM && g_n_i2[ch] != 0 {
            if g_n_i0[ch] != PM_TAKE {
                let sidx = loc_find_sym(mut c, g_n_sym0[ch])
                if sidx >= 0 { c.cur_fn_ret_prov = prov_add(mut c, 0, sidx + 1) }
            }
            return
        }
        i += 1
    }
    var ref_prov: i64 = 0
    var borrow_prov: i64 = 0
    i = 0
    while i < n {
        let ch = ast_child(f, i)
        if g_n_kind[ch] == NK_PARAM && g_n_i0[ch] != PM_TAKE {
            let pidx = loc_find_sym(mut c, g_n_sym0[ch])
            if pidx >= 0 {
                let pty: i64 = g_n_i1[ch]
                if (pty >= 0 && g_n_kind[pty] == NK_TY_REF) || g_n_i0[ch] == PM_MUT {
                    ref_prov = prov_add(mut c, ref_prov, pidx + 1)
                }
                borrow_prov = prov_add(mut c, borrow_prov, pidx + 1)
            }
        }
        i += 1
    }
    if ref_prov != 0 { c.cur_fn_ret_prov = ref_prov }
    else { c.cur_fn_ret_prov = borrow_prov }
}

// Compute the caller-side provenance origin contributed by actual argument `arg_e` with `arg_prov`.
fn chk_arg_borrow_origin(mut c: ChkCtx, arg_e: i64, arg_prov: i64) -> i64 {
    if arg_e < 0 { return arg_prov }
    if chk_expr_is_static_str(arg_e) { return PROV_STATIC_REF }
    var res = arg_prov
    let rsym = root_place_sym(arg_e)
    if rsym > 0 {
        let idx = loc_find_sym(mut c, rsym)
        if idx >= 0 {
            if (c.loc_flags[idx] & (LF_REF | LF_BORROWED)) != 0 {
                if c.loc_prov[idx] != 0 { res = prov_union(mut c, res, c.loc_prov[idx]) }
                else { res = prov_add(mut c, res, idx + 1) }
            } else {
                res = prov_add(mut c, res, idx + 1)
            }
            return res
        }
        let gsym = c_resolve_local_sym(mut c, c.cur_mod, rsym)
        if gsym >= 0 && (g_n_kind[gsym] == NK_STATIC || g_n_kind[gsym] == NK_CONST) {
            if res == PROV_STATIC_OWN || res == PROV_STATIC_REF { return res }
            return prov_add(mut c, res, PROV_STATIC_REF)
        }
    }
    if res != 0 { return res }
    PROV_TEMP
}

// Substitute callee `fn_node`'s signature provenance (`of(...)` or elided `-> ref T`)
// with caller actual arguments stored in `c.call_arg_provs[arg_base .. arg_base + nargs]`.
fn chk_call_subst_ret_prov(mut c: ChkCtx, fn_node: i64, call_e: i64, recv_e: i64, recv_prov: i64, arg_base: i64, nargs: i64) -> i64 {
    if fn_node < 0 { return 0 }
    let rty: i64 = g_n_i1[fn_node]
    if rty < 0 { return 0 }
    let is_ref = g_n_kind[rty] == NK_TY_REF
    let psym = ast_ty_prov_sym(rty)
    if psym <= 0 && !is_ref { return 0 }

    var res: i64 = 0
    if psym > 0 {
        let parts = str.split(c_sym_str(c, psym), ",")
        var pi: i64 = 0
        while pi < parts.len() {
            let raw = str.trim(parts.get(pi))
            if str.len(raw) > 0 {
                if str.eq(raw, "static") {
                    res = prov_add(mut c, res, PROV_STATIC_REF)
                } else {
                    let tsym = c_lookup_sym(raw)
                    var p_idx: i64 = 0
                    var has_self = false
                    var fi: i64 = 0
                    let fcl = ast_clen(fn_node)
                    while fi < fcl {
                        let ch = ast_child(fn_node, fi)
                        if g_n_kind[ch] == NK_PARAM {
                            if p_idx == 0 && g_n_i2[ch] != 0 && recv_e >= 0 {
                                has_self = true
                                if g_n_sym0[ch] == tsym || str.eq(raw, "self") {
                                    res = prov_union(mut c, res, chk_arg_borrow_origin(mut c, recv_e, recv_prov))
                                    break
                                }
                            } else if g_n_sym0[ch] == tsym {
                                let ai = if has_self { p_idx - 1 } else { p_idx }
                                if ai >= 0 && ai < nargs {
                                    let ae: i64 = g_n_i0[ast_child(call_e, ai)]
                                    res = prov_union(mut c, res, chk_arg_borrow_origin(mut c, ae, c.call_arg_provs[arg_base + ai]))
                                }
                                break
                            }
                            p_idx += 1
                        }
                        fi += 1
                    }
                }
            }
            pi += 1
        }
        return res
    }
    // Elided `-> ref T`: mirror elision rules
    let fcl = ast_clen(fn_node)
    var p_idx: i64 = 0
    var has_self = false
    var fi: i64 = 0
    while fi < fcl {
        let ch = ast_child(fn_node, fi)
        if g_n_kind[ch] == NK_PARAM {
            if p_idx == 0 && g_n_i2[ch] != 0 && recv_e >= 0 {
                if g_n_i0[ch] != PM_TAKE {
                    return chk_arg_borrow_origin(mut c, recv_e, recv_prov)
                }
                return 0
            }
            break
        }
        fi += 1
    }
    var ref_res: i64 = 0
    var all_res: i64 = 0
    p_idx = 0
    fi = 0
    while fi < fcl {
        let ch = ast_child(fn_node, fi)
        if g_n_kind[ch] == NK_PARAM {
            if p_idx == 0 && g_n_i2[ch] != 0 && recv_e >= 0 {
                has_self = true
            } else if g_n_i0[ch] != PM_TAKE {
                let ai = if has_self { p_idx - 1 } else { p_idx }
                if ai >= 0 && ai < nargs {
                    let ae: i64 = g_n_i0[ast_child(call_e, ai)]
                    let ao = chk_arg_borrow_origin(mut c, ae, c.call_arg_provs[arg_base + ai])
                    let pty: i64 = g_n_i1[ch]
                    if (pty >= 0 && g_n_kind[pty] == NK_TY_REF) || g_n_i0[ch] == PM_MUT {
                        ref_res = prov_union(mut c, ref_res, ao)
                    }
                    all_res = prov_union(mut c, all_res, ao)
                }
            }
            p_idx += 1
        }
        fi += 1
    }
    if ref_res != 0 { return ref_res }
    all_res
}

fn check_take_source(mut c: ChkCtx, aval: i64, st: i64, en: i64) {
    if aval < 0 { return }
    let k: i64 = g_n_kind[aval]
    if k == NK_UNARY && g_n_i0[aval] == UOP_TAKE {
        check_take_source(mut c, g_n_i1[aval], st, en)
        return
    }
    if k == NK_PATH {
        let nsym: i64 = g_n_sym0[aval]
        let idx = loc_find_sym(mut c, nsym)
        if idx >= 0 {
            let fl: i64 = c.loc_flags[idx]
            let is_nc = chk_is_noncopy_type(c.loc_ty[idx], c.loc_tname[idx], c.loc_tnode[idx], c.loc_tup[idx])
            if (fl & LF_REF) != 0 {
                c_diag_error(mut c, 
                    "cannot_move_borrowed",
                    str.concat("cannot move out of borrowed reference `", str.concat(c_sym_str(c, nsym), "`")),
                    st, en,
                    "pass an owned value or clone explicitly"
                )
            } else if is_nc && (fl & LF_PARAM) != 0 && (fl & LF_TAKE_PARAM) == 0 {
                c_diag_error(mut c, 
                    "cannot_move_borrowed",
                    str.concat("cannot move out of borrowed parameter `", str.concat(c_sym_str(c, nsym), "`")),
                    st, en,
                    "declare the parameter with `take` to transfer ownership"
                )
            } else if is_nc && (fl & LF_BORROWED) != 0 {
                c_diag_error(mut c, 
                    "cannot_move_borrowed",
                    str.concat("cannot move out of borrowed alias `", str.concat(c_sym_str(c, nsym), "`")),
                    st, en,
                    "move the owning binding with `take` or clone explicitly"
                )
            }
        }
        return
    }
    if k == NK_FIELD_ACCESS && c.cur_fn_is_drop == 0 {
        let rsym = root_place_sym(aval)
        if rsym > 0 {
            let idx = loc_find_sym(mut c, rsym)
            if idx >= 0 {
                let fl: i64 = c.loc_flags[idx]
                if ((fl & LF_PARAM) != 0 && (fl & LF_TAKE_PARAM) == 0) || (fl & LF_REF) != 0 || (fl & LF_BORROWED) != 0 {
                    c_diag_error(mut c, 
                        "cannot_move_borrowed",
                        str.concat("cannot move field out of borrowed value `", str.concat(c_sym_str(c, rsym), "`")),
                        st, en,
                        "accept ownership with `take` or clone the field explicitly"
                    )
                }
            }
        }
    }
}

fn chk_origin_label(mut c: ChkCtx, orig: i64) -> str {
    if orig == PROV_TEMP { return "<temporary>" }
    if orig == PROV_STATIC_OWN { return "static" }
    if orig == PROV_ESCAPED_LOC {
        if str.len(c.last_escaped_name) > 0 { return str.concat("", c.last_escaped_name) }
        return "<local>"
    }
    if orig == PROV_STATIC_REF { return "static" }
    if orig > 0 && orig <= PROV_SLOT_MAX {
        let slot = orig - 1
        if slot >= 0 && slot < c.loc_sym.len() { return c_sym_str(c, c.loc_sym[slot]) }
    }
    "<local>"
}

fn chk_check_single_ret_origin(mut c: ChkCtx, orig: i64, rv: i64, st: i64, en: i64) -> bool {
    if orig <= 0 { return true }
    if orig == PROV_STATIC_REF {
        if c.cur_fn_ret_is_ref != 0 && c.cur_fn_ret_has_prov != 0 && c.cur_fn_ret_prov != 0 && c.cur_fn_ret_allows_static == 0 {
            // Static literals outlive every scope; allow returning static into any `ref` return
            return true
        }
        return true
    }
    if orig == PROV_STATIC_OWN {
        if c.cur_fn_ret_is_ref != 0 || c.cur_fn_ret_allows_static != 0 { return true }
        c_diag_error(mut c, 
            "borrowed_value_escape",
            "cannot return `static` owned value by value",
            st, en,
            "return a borrow (`-> ref T of(static)`) or clone the value explicitly"
        )
        return false
    }
    if orig == PROV_TEMP {
        if c.cur_fn_ret_is_ref != 0 || c.cur_fn_ret_has_prov != 0 {
            c_diag_error(mut c, 
                "dangling_ref_escape",
                "cannot return reference borrowing a temporary value",
                st, en,
                "return an owned value or borrow from a function parameter"
            )
            return false
        }
        return true
    }
    if orig == PROV_ESCAPED_LOC {
        c_diag_error(mut c, 
            "dangling_ref_escape",
            str.concat("cannot return value borrowing local `", str.concat(chk_origin_label(mut c, orig), "`")),
            st, en,
            "return an owned value or borrow from a function parameter"
        )
        return false
    }
    if orig <= PROV_SLOT_MAX {
        let slot = orig - 1
        if slot < 0 || slot >= c.loc_flags.len() {
            c_diag_error(mut c, "dangling_ref_escape", "cannot return value borrowing a local variable", st, en, "return an owned value instead")
            return false
        }
        let fl: i64 = c.loc_flags[slot]
        let nm = c_sym_str(c, c.loc_sym[slot])
        let is_borrow_param = (fl & LF_PARAM) != 0 && (fl & LF_TAKE_PARAM) == 0
        if !is_borrow_param {
            c_diag_error(mut c, 
                "dangling_ref_escape",
                str.concat("cannot return reference or borrowed value pointing to local `", str.concat(nm, "`")),
                st, en,
                "return an owned value (or transfer ownership with `take`) instead"
            )
            return false
        }
        // Origin is a borrowing parameter (`PM_READ` / `PM_MUT` / `ref`)
        if prov_has(mut c, c.cur_fn_ret_prov, orig) { return true }
        if c.cur_fn_ret_is_ref != 0 || c.cur_fn_ret_has_prov != 0 {
            c_diag_error(mut c, 
                "provenance_mismatch",
                str.concat("cannot return borrow of parameter `", str.concat(nm, "` not listed in return provenance `of(...)`")),
                st, en,
                str.concat("add `", str.concat(nm, "` to the return type's `of(...)` clause"))
            )
            return false
        }
        c_diag_error(mut c, 
            "borrowed_value_escape",
            str.concat("cannot return borrowed parameter `", str.concat(nm, "` as an owned value")),
            st, en,
            str.concat("take ownership with `take ", str.concat(nm, str.concat("`, return a borrow with `ref ... of(", str.concat(nm, ")`, or construct/clone a fresh value"))))
        )
        return false
    }
    true
}

fn check_return_ownership_and_escape(mut c: ChkCtx, rv: i64, rty: i64, rtn: i64, rtnode: i64, rtup: i64, rprov: i64, rarena: i64, ris_mut: i64, st: i64, en: i64) {
    if rv < 0 { return }
    if c.cur_fn_is_generic_tmpl != 0 { return }
    // 1. Arena escape check: returning an arena-allocated value from inside `with Arena.new()`
    if c.cur_arena_depth > 0 {
        if rarena > 0 || chk_is_arena_alloc_type(rty, rtn, rtnode, rtup) || chk_is_arena_alloc_type(c.cur_fn_ret_ty, 0, c.cur_fn_ret_tnode, c.cur_fn_ret_tup) {
            if !chk_is_droppable_type(rty, rtn, rtnode) && !chk_is_droppable_type(c.cur_fn_ret_ty, 0, c.cur_fn_ret_tnode) {
                c_diag_error(mut c, 
                    "arena_escape",
                    "cannot return arena-allocated value out of `with Arena.new()` scope",
                    st, en,
                    "return a scalar/heap-owned value or allocate outside `with Arena.new()`"
                )
                return
            }
        }
    }
    // 2. If returning `ref T` / `ref mut T`: compute full borrow origin of `rv`
    if expr_always_exits(rv) { return }
    var check_p = rprov
    if c.cur_fn_ret_is_ref != 0 {
        if check_p == 0 { check_p = chk_arg_borrow_origin(mut c, rv, rprov) }
        if c.cur_fn_ret_is_mut_ref != 0 && ris_mut == 0 {
            let rs = root_place_sym(rv)
            let ridx = if rs > 0 { loc_find_sym(mut c, rs) } else { -1 }
            if ridx >= 0 && (c.loc_flags[ridx] & LF_MUT) == 0 {
                c_diag_error(mut c, 
                    "cannot_mutate_ref",
                    str.concat("cannot return immutable binding `", str.concat(c_sym_str(c, rs), "` as `ref mut`")),
                    st, en,
                    "declare the source `mut` or return an immutable `ref`"
                )
            }
        }
    } else if c.cur_fn_ret_has_prov == 0 && !chk_is_noncopy_type(rty, rtn, rtnode, rtup) &&
        !chk_is_noncopy_type(c.cur_fn_ret_ty, 0, c.cur_fn_ret_tnode, c.cur_fn_ret_tup) && rty != TY_FN
    {
        // Returning a pure Copy primitive (`i64`, `f64`, `bool`, unit enum, `copy struct`) by value
        return
    }
    if check_p == 0 { return }
    if check_p > 0 {
        let _ = chk_check_single_ret_origin(mut c, check_p, rv, st, en)
        return
    }
    let parts = str.split(c.str_pool.get(0 - check_p - 1), ",")
    var i: i64 = 0
    while i < parts.len() {
        let v = str.parse_i64_or(parts.get(i), 0)
        if v > 0 && !chk_check_single_ret_origin(mut c, v, rv, st, en) { return }
        i += 1
    }
}

fn chk_prov_has_local_at_or_above(mut c: ChkCtx, pset: i64, min_blk_depth: i64) -> i64 {
    if pset == 0 { return 0 }
    if pset > 0 {
        if pset == PROV_TEMP || pset == PROV_ESCAPED_LOC { return pset }
        if pset <= PROV_SLOT_MAX {
            let slot = pset - 1
            if slot >= 0 && slot < c.loc_blk_depth.len() && c.loc_blk_depth[slot] >= min_blk_depth && (c.loc_flags[slot] & LF_PARAM) == 0 {
                return pset
            }
        }
        return 0
    }
    let parts = str.split(c.str_pool.get(0 - pset - 1), ",")
    var i: i64 = 0
    while i < parts.len() {
        let v = str.parse_i64_or(parts.get(i), 0)
        if v > 0 {
            let hit = chk_prov_has_local_at_or_above(mut c, v, min_blk_depth)
            if hit > 0 { return hit }
        }
        i += 1
    }
    0
}

fn chk_prov_has_non_self_origin(mut c: ChkCtx, pset: i64, allowed_slot: i64) -> i64 {
    if pset == 0 { return 0 }
    if pset > 0 {
        if pset == PROV_STATIC_REF { return 0 }
        if allowed_slot >= 0 && pset == allowed_slot + 1 { return 0 }
        return pset
    }
    let parts = str.split(c.str_pool.get(0 - pset - 1), ",")
    var i: i64 = 0
    while i < parts.len() {
        let v = str.parse_i64_or(parts.get(i), 0)
        if v > 0 {
            let hit = chk_prov_has_non_self_origin(mut c, v, allowed_slot)
            if hit > 0 { return hit }
        }
        i += 1
    }
    0
}

fn chk_scan_closure_free_prov(mut c: ChkCtx, node: i64, param_mark: i64) -> i64 {
    if node < 0 { return 0 }
    let k: i64 = g_n_kind[node]
    if k == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[node])
        if idx >= 0 && idx < param_mark {
            let fl: i64 = c.loc_flags[idx]
            if (fl & LF_REF) != 0 {
                if c.loc_prov[idx] != 0 { return c.loc_prov[idx] }
                return idx + 1
            }
            if chk_is_noncopy_type(c.loc_ty[idx], c.loc_tname[idx], c.loc_tnode[idx], c.loc_tup[idx]) {
                if c.loc_prov[idx] != 0 { return c.loc_prov[idx] }
                if (fl & LF_PARAM) != 0 && (fl & LF_TAKE_PARAM) == 0 { return idx + 1 }
                if (fl & LF_OWNED_VAL) != 0 || (fl & LF_TAKE_PARAM) != 0 { return idx + 1 }
            }
        }
        return 0
    }
    if k == NK_LIT_INT || k == NK_LIT_FLOAT || k == NK_LIT_BOOL || k == NK_LIT_CHAR ||
        k == NK_LIT_BYTE || k == NK_LIT_STR || k == NK_LIT_CSTR || k == NK_LIT_BSTR ||
        k == NK_LIT_TAGSTR || k == NK_CONTINUE
    {
        return 0
    }
    var res: i64 = 0
    if k == NK_BLOCK {
        var i: i64 = 0
        while i < ast_clen(node) {
            res = prov_union(mut c, res, chk_scan_closure_free_prov(mut c, ast_child(node, i), param_mark))
            i += 1
        }
        return prov_union(mut c, res, chk_scan_closure_free_prov(mut c, g_n_i0[node], param_mark))
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR { return chk_scan_closure_free_prov(mut c, g_n_i1[node], param_mark) }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW ||
        k == NK_BECOME || k == NK_BREAK || k == NK_TRY || k == NK_COMPTIME ||
        k == NK_LOOP || k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS
    {
        return chk_scan_closure_free_prov(mut c, g_n_i0[node], param_mark)
    }
    if k == NK_UNARY { return chk_scan_closure_free_prov(mut c, g_n_i1[node], param_mark) }
    if k == NK_BINARY || k == NK_ASSIGN {
        return prov_union(mut c, chk_scan_closure_free_prov(mut c, g_n_i1[node], param_mark), chk_scan_closure_free_prov(mut c, g_n_i2[node], param_mark))
    }
    if k == NK_INDEX || k == NK_WHILE || k == NK_FOR || k == NK_RANGE || k == NK_CATCH ||
        k == NK_STMT_CHECK || k == NK_STMT_ASSERT
    {
        return prov_union(mut c, chk_scan_closure_free_prov(mut c, g_n_i0[node], param_mark), chk_scan_closure_free_prov(mut c, g_n_i1[node], param_mark))
    }
    if k == NK_IF {
        res = chk_scan_closure_free_prov(mut c, g_n_i0[node], param_mark)
        res = prov_union(mut c, res, chk_scan_closure_free_prov(mut c, g_n_i1[node], param_mark))
        return prov_union(mut c, res, chk_scan_closure_free_prov(mut c, g_n_i2[node], param_mark))
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        res = chk_scan_closure_free_prov(mut c, g_n_i0[node], param_mark)
        var i: i64 = 0
        while i < ast_clen(node) {
            res = prov_union(mut c, res, chk_scan_closure_free_prov(mut c, g_n_i0[ast_child(node, i)], param_mark))
            i += 1
        }
        return res
    }
    if k == NK_MATCH {
        res = chk_scan_closure_free_prov(mut c, g_n_i0[node], param_mark)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arm = ast_child(node, i)
            res = prov_union(mut c, res, chk_scan_closure_free_prov(mut c, g_n_i1[arm], param_mark))
            res = prov_union(mut c, res, chk_scan_closure_free_prov(mut c, g_n_i2[arm], param_mark))
            i += 1
        }
        return res
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR {
        var i: i64 = 0
        while i < ast_clen(node) {
            let ch = ast_child(node, i)
            let ev = if g_n_kind[ch] == NK_ARG { g_n_i0[ch] } else { ch }
            res = prov_union(mut c, res, chk_scan_closure_free_prov(mut c, ev, param_mark))
            i += 1
        }
        return res
    }
    if k == NK_CLOSURE { return chk_scan_closure_free_prov(mut c, g_n_i0[node], param_mark) }
    0
}

// ---------------------------------------------------------------------------
// Zero-Allocation Sound DBM Fact Helpers (Integer SymIds for single vecs!)
// ---------------------------------------------------------------------------
@inline
fn dbm_id_has(mut c: ChkCtx, id: i64, vsym: i64) -> bool {
    if id == 0 || vsym <= 0 { return false }
    if id > 0 { return id == vsym }
    let list = c.str_pool.get(0 - id - 1)
    let hay = str.concat("|", str.concat(list, "|"))
    let ned = str.concat("|", str.concat(c_sym_str(c, vsym), "|"))
    str.find(hay, ned) >= 0
}

fn dbm_id_add(mut c: ChkCtx, id: i64, vsym: i64) -> i64 {
    if vsym <= 0 { return id }
    if id == 0 { return vsym }
    if id == vsym { return id }
    if dbm_id_has(mut c, id, vsym) { return id }
    chk_pool_put(mut c, str.concat(chk_pool_str(mut c, id), str.concat("|", c_sym_str(c, vsym))))
}

@inline
fn dbm_id_eq(mut c: ChkCtx, a: i64, b: i64) -> bool {
    if a == b { return true }
    if a < 0 && b < 0 { return str.eq(c.str_pool.get(0 - a - 1), c.str_pool.get(0 - b - 1)) }
    false
}

fn dbm_record_lt_len(mut c: ChkCtx, lidx: i64, vsym: i64, span_w: i64) {
    let cur: i64 = c.loc_lt_len[lidx]
    if cur == 0 || cur == vsym {
        c.loc_lt_len[lidx] = vsym
        if span_w > c.loc_headroom[lidx] { c.loc_headroom[lidx] = span_w }
    } else {
        c.loc_lt_len[lidx] = dbm_id_add(mut c, cur, vsym)
        if span_w < c.loc_headroom[lidx] { c.loc_headroom[lidx] = span_w }
    }
}

fn dbm_invalidate_vec_len(mut c: ChkCtx, vsym: i64) {
    if vsym <= 0 { return }
    var i: i64 = 0
    let n = c.loc_flags.len()
    while i < n {
        if dbm_id_has(mut c, c.loc_lt_len[i], vsym) {
            c.loc_lt_len[i] = 0
            c.loc_headroom[i] = 0
        }
        if dbm_id_has(mut c, c.loc_len_of[i], vsym) { c.loc_len_of[i] = 0 }
        i += 1
    }
}

fn dbm_invalidate_vec_len_eq(mut c: ChkCtx, vsym: i64) {
    if vsym <= 0 { return }
    var i: i64 = 0
    let n = c.loc_flags.len()
    while i < n {
        if dbm_id_has(mut c, c.loc_len_of[i], vsym) { c.loc_len_of[i] = 0 }
        i += 1
    }
}

fn dbm_invalidate_var_slot(mut c: ChkCtx, idx: i64) {
    if idx < 0 || idx >= c.loc_flags.len() { return }
    c.loc_flags[idx] = c.loc_flags[idx] & ~LF_DBM_MASK
    c.loc_lt_len[idx] = 0
    c.loc_headroom[idx] = 0
    c.loc_len_of[idx] = 0
    dbm_invalidate_vec_len(mut c, c.loc_sym[idx])
}

fn dbm_invalidate_borrowed_targets(mut c: ChkCtx, ref_idx: i64) {
    if c.active_ref_count == 0 { return }
    if ref_idx < 0 || ref_idx >= c.loc_flags.len() { return }
    if (c.loc_flags[ref_idx] & LF_REF) == 0 { return }
    let bid: i64 = c.loc_borrow[ref_idx]
    if bid == 0 { return }
    if bid > 0 {
        let tidx = loc_find_sym(mut c, bid)
        if tidx >= 0 && tidx != ref_idx { dbm_invalidate_var_slot(mut c, tidx) }
        return
    }
    let bproj = c.str_pool.get(0 - bid - 1)
    let parts = str.split(bproj, ",")
    var i: i64 = 0
    while i < parts.len() {
        let p = parts.get(i)
        let dot = str.find(p, ".")
        let rn = if dot > 0 { str.slice(p, 0, dot) } else { p }
        let tidx = loc_find_sym(mut c, c_lookup_sym(rn))
        if tidx >= 0 && tidx != ref_idx {
            dbm_invalidate_var_slot(mut c, tidx)
        }
        i += 1
    }
}

fn dbm_invalidate_var(mut c: ChkCtx, vsym: i64) {
    if vsym <= 0 { return }
    let idx = loc_find_sym(mut c, vsym)
    if idx >= 0 {
        dbm_invalidate_var_slot(mut c, idx)
        dbm_invalidate_borrowed_targets(mut c, idx)
    } else {
        dbm_invalidate_vec_len(mut c, vsym)
    }
}

fn dbm_has_any_facts(mut c: ChkCtx, limit: i64) -> bool {
    var i: i64 = 0
    while i < limit {
        if (c.loc_flags[i] & LF_DBM_MASK) != 0 || c.loc_lt_len[i] != 0 || c.loc_len_of[i] != 0 {
            return true
        }
        i += 1
    }
    false
}

@inline
fn dbm_is_int_loc(mut c: ChkCtx, idx: i64) -> bool {
    idx >= 0 && (c.loc_ty[idx] == TY_INT || c.loc_ty[idx] == TY_ANY)
}

fn dbm_cond_upper_bounds_sym(mut c: ChkCtx, cond: i64, sym: i64) -> bool {
    if cond < 0 || sym <= 0 { return false }
    let k: i64 = g_n_kind[cond]
    if k == NK_METHOD_CALL && ast_clen(cond) == 1 {
        let ms: i64 = g_n_sym0[cond]
        if ms == SYM_LIKELY || ms == SYM_UNLIKELY {
            return dbm_cond_upper_bounds_sym(mut c, g_n_i0[ast_child(cond, 0)], sym)
        }
    }
    if k == NK_CALL && ast_clen(cond) == 1 {
        let cal: i64 = g_n_i0[cond]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let cs: i64 = g_n_sym0[cal]
            if cs == SYM_LIKELY || cs == SYM_UNLIKELY {
                return dbm_cond_upper_bounds_sym(mut c, g_n_i0[ast_child(cond, 0)], sym)
            }
        }
    }
    if k != NK_BINARY { return false }
    let op: i64 = g_n_i0[cond]
    let lhs: i64 = g_n_i1[cond]
    let rhs: i64 = g_n_i2[cond]
    if op == BOP_AND {
        return dbm_cond_upper_bounds_sym(mut c, lhs, sym) || dbm_cond_upper_bounds_sym(mut c, rhs, sym)
    }
    if lhs < 0 || rhs < 0 { return false }
    var target: i64 = -1
    var bound: i64 = -1
    if op == BOP_LT || op == BOP_LE {
        target = lhs
        bound = rhs
    } else if op == BOP_GT || op == BOP_GE {
        target = rhs
        bound = lhs
    } else {
        return false
    }
    var matches = false
    let tk: i64 = g_n_kind[target]
    if tk == NK_PATH && g_n_sym0[target] == sym {
        matches = true
    } else if tk == NK_BINARY && g_n_i0[target] == BOP_ADD {
        let bl: i64 = g_n_i1[target]
        let br: i64 = g_n_i2[target]
        if bl >= 0 && br >= 0 && g_n_kind[bl] == NK_PATH && g_n_sym0[bl] == sym &&
           g_n_kind[br] == NK_LIT_INT && g_n_i0[br] >= 0 && g_n_i0[br] <= SAFE_STEP_MAX
        {
            matches = true
        }
    }
    if !matches { return false }
    if expr_len_of_vec(mut c, bound) != 0 { return true }
    let bk: i64 = g_n_kind[bound]
    if bk == NK_LIT_INT && g_n_i0[bound] >= 0 && g_n_i0[bound] <= SAFE_IDX_MAX { return true }
    if bk == NK_PATH {
        let ridx = loc_find_sym(mut c, g_n_sym0[bound])
        if ridx >= 0 && (c.loc_flags[ridx] & LF_MUT) == 0 &&
           ((c.loc_flags[ridx] & LF_SAFE_IDX) != 0 || c.loc_len_of[ridx] != 0)
        {
            return true
        }
    }
    false
}

fn dbm_prescan_loop_mutations_ctx(mut c: ChkCtx, node: i64, limit: i64, loop_cond: i64) {
    if node < 0 { return }
    let k: i64 = g_n_kind[node]
    if k == NK_ASSIGN {
        let target: i64 = g_n_i1[node]
        let aop: i64 = g_n_i0[node]
        let val: i64 = g_n_i2[node]
        let rsym = root_place_sym(target)
        let idx = loc_find_sym(mut c, rsym)
        if idx >= 0 && idx < limit {
            let is_small_step = val >= 0 && g_n_kind[val] == NK_LIT_INT &&
                g_n_i0[val] >= 0 && g_n_i0[val] <= SAFE_STEP_MAX
            if aop == AOP_ADD && g_n_kind[target] == NK_PATH && is_small_step &&
               c.loc_ity[idx] == ITY_NONE && (c.loc_flags[idx] & LF_SAFE_IDX) != 0 &&
               loop_cond >= 0 && dbm_cond_upper_bounds_sym(mut c, loop_cond, c.loc_sym[idx])
            {
                c.loc_flags[idx] = c.loc_flags[idx] & ~(LF_NONZERO | LF_POS | LF_HAS_CONST)
                c.loc_lt_len[idx] = 0
                c.loc_headroom[idx] = 0
                c.loc_len_of[idx] = 0
            } else if g_n_kind[target] == NK_INDEX {
                dbm_invalidate_borrowed_targets(mut c, idx)
            } else {
                dbm_invalidate_var_slot(mut c, idx)
                dbm_invalidate_borrowed_targets(mut c, idx)
            }
        }
        dbm_prescan_loop_mutations_ctx(mut c, val, limit, loop_cond)
        return
    }
    if k == NK_METHOD_CALL {
        let recv: i64 = g_n_i0[node]
        let msym: i64 = g_n_sym0[node]
        let mfl = sym_flags(msym)
        let rsym = root_place_sym(recv)
        if rsym > 0 {
            if (mfl & SYMF_SHRINKING_MTH) != 0 {
                dbm_invalidate_vec_len(mut c, rsym)
            } else if (mfl & SYMF_MUTATING_MTH) != 0 {
                dbm_invalidate_vec_len_eq(mut c, rsym)
            }
        }
        dbm_prescan_loop_mutations_ctx(mut c, recv, limit, loop_cond)
        let is_simd_inplace_store = (msym == SYM_STORE || msym == SYM_STORE_VEC) &&
            (sym_flags(chk_infer_expr_tname(mut c, recv)) & SYMF_SIMD) != 0
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let arg = ast_child(node, i)
            let av: i64 = g_n_i0[arg]
            if g_n_i1[arg] == PM_MUT && !is_simd_inplace_store {
                let aidx = loc_find_sym(mut c, root_place_sym(av))
                if aidx >= 0 && aidx < limit {
                    dbm_invalidate_var_slot(mut c, aidx)
                    dbm_invalidate_borrowed_targets(mut c, aidx)
                }
            }
            dbm_prescan_loop_mutations_ctx(mut c, av, limit, loop_cond)
            i += 1
        }
        return
    }
    if k == NK_CALL {
        var fn_node: i64 = -1
        let cal: i64 = g_n_i0[node]
        dbm_prescan_loop_mutations_ctx(mut c, cal, limit, loop_cond)
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let sym = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[cal])
            if sym >= 0 && g_n_kind[sym] == NK_FN { fn_node = sym }
        }
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let arg = ast_child(node, i)
            let av: i64 = g_n_i0[arg]
            var is_mut_arg = g_n_i1[arg] == PM_MUT
            if !is_mut_arg && fn_node >= 0 {
                var pi: i64 = 0
                var pcnt: i64 = 0
                let fcl = ast_clen(fn_node)
                while pi < fcl {
                    let ch = ast_child(fn_node, pi)
                    if g_n_kind[ch] == NK_PARAM {
                        if pcnt == i {
                            if g_n_i0[ch] == PM_MUT { is_mut_arg = true }
                            break
                        }
                        pcnt += 1
                    }
                    pi += 1
                }
            }
            if is_mut_arg {
                let aidx = loc_find_sym(mut c, root_place_sym(av))
                if aidx >= 0 && aidx < limit {
                    dbm_invalidate_var_slot(mut c, aidx)
                    dbm_invalidate_borrowed_targets(mut c, aidx)
                }
            }
            dbm_prescan_loop_mutations_ctx(mut c, av, limit, loop_cond)
            i += 1
        }
        return
    }
    if k == NK_BLOCK {
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n { dbm_prescan_loop_mutations_ctx(mut c, ast_child(node, i), limit, loop_cond); i += 1 }
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i0[node], limit, loop_cond)
        return
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR { dbm_prescan_loop_mutations_ctx(mut c, g_n_i1[node], limit, loop_cond); return }
    if k == NK_WITH || k == NK_HANDLE {
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n { dbm_prescan_loop_mutations_ctx(mut c, ast_child(node, i), limit, loop_cond); i += 1 }
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i0[node], limit, loop_cond)
        return
    }
    if k == NK_LOOP {
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i0[node], limit, -1)
        return
    }
    if k == NK_CLOSURE {
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i0[node], limit, -1)
        return
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW ||
       k == NK_BECOME || k == NK_BREAK || k == NK_TRY
    {
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i0[node], limit, loop_cond)
        return
    }
    if k == NK_WHILE {
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i0[node], limit, -1)
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i1[node], limit, g_n_i0[node])
        return
    }
    if k == NK_FOR {
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i0[node], limit, loop_cond)
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i1[node], limit, -1)
        return
    }
    if k == NK_CATCH || k == NK_STMT_CHECK || k == NK_STMT_ASSERT {
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i0[node], limit, loop_cond)
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i1[node], limit, loop_cond)
        return
    }
    if k == NK_IF {
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i0[node], limit, loop_cond)
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i1[node], limit, loop_cond)
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i2[node], limit, loop_cond)
        return
    }
    if k == NK_MATCH {
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i0[node], limit, loop_cond)
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let arm = ast_child(node, i)
            dbm_prescan_loop_mutations_ctx(mut c, g_n_i1[arm], limit, loop_cond)
            dbm_prescan_loop_mutations_ctx(mut c, g_n_i2[arm], limit, loop_cond)
            i += 1
        }
        return
    }
    if k == NK_BINARY {
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i1[node], limit, loop_cond)
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i2[node], limit, loop_cond)
        return
    }
    if k == NK_UNARY { dbm_prescan_loop_mutations_ctx(mut c, g_n_i1[node], limit, loop_cond); return }
    if k == NK_INDEX || k == NK_RANGE {
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i0[node], limit, loop_cond)
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i1[node], limit, loop_cond)
        return
    }
    if k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS {
        dbm_prescan_loop_mutations_ctx(mut c, g_n_i0[node], limit, loop_cond)
        return
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR {
        var i: i64 = 0
        while i < ast_clen(node) {
            let ch = ast_child(node, i)
            dbm_prescan_loop_mutations_ctx(mut c, if g_n_kind[ch] == NK_ARG { g_n_i0[ch] } else { ch }, limit, loop_cond)
            i += 1
        }
    }
}

@inline
fn dbm_prescan_loop_mutations(mut c: ChkCtx, node: i64, limit: i64) {
    dbm_prescan_loop_mutations_ctx(mut c, node, limit, -1)
}

fn check_place_mutable(mut c: ChkCtx, e: i64, st: i64, en: i64) {
    let rsym = root_place_sym(e)
    if rsym <= 0 { return }
    let idx = loc_find_sym(mut c, rsym)
    if idx >= 0 {
        let fl: i64 = c.loc_flags[idx]
        if (fl & LF_MUT) == 0 {
            let rname = c_sym_str(c, rsym)
            if (fl & LF_REF) != 0 {
                c_diag_error(mut c, 
                    "cannot_mutate_ref",
                    str.concat("cannot mutate through immutable reference `", str.concat(rname, "`")),
                    st, en,
                    "bind a mutable reference (`var &r = mut place`) or clone explicitly"
                )
            } else {
                c_diag_error(mut c, 
                    "cannot_mutate_immutable",
                    str.concat("cannot mutate immutable binding `", str.concat(rname, "` (declared with `let` or read-borrow parameter)")),
                    st, en,
                    str.concat("declare `", str.concat(rname, "` with `var` or take `mut`"))
                )
            }
        }
        return
    }
    let gsym = c_resolve_local_sym(mut c, c.cur_mod, rsym)
    if gsym >= 0 {
        let gm = g_global_mut.get_or((c.res_mod << 32) | (c.res_sym & 0xFFFFFFFF), 0)
        if gm == 1 {
            c_diag_error(mut c, 
                "cannot_mutate_immutable",
                str.concat("cannot mutate immutable global `", str.concat(c_sym_str(c, rsym), "`")),
                st, en,
                "declare with `static mut`"
            )
        }
    }
}

fn mark_moved(mut c: ChkCtx, e: i64, st: i64, en: i64) {
    if e < 0 { return }
    if g_n_kind[e] == NK_PATH {
        let nsym: i64 = g_n_sym0[e]
        let idx = loc_find_sym(mut c, nsym)
        if idx >= 0 {
            let fl: i64 = c.loc_flags[idx]
            if (fl & LF_MOVED) != 0 {
                c_diag_error(mut c, "use_after_move", str.concat("use of moved value `", str.concat(c_sym_str(c, nsym), "`")), st, en, "")
            } else {
                c.loc_flags[idx] = fl | LF_MOVED
            }
        }
    }
}

// Check if `e` is `<vec>.len()` and return `<vec>` SymId (or pooled multi-vec id), else `0`
fn expr_len_of_vec(mut c: ChkCtx, e: i64) -> i64 {
    if e < 0 { return 0 }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[e])
        if idx >= 0 { return c.loc_len_of[idx] }
        return 0
    }
    if k == NK_METHOD_CALL && g_n_sym0[e] == SYM_LEN {
        if !chk_is_builtin_len_call(mut c, e) { return 0 }
        let cl = ast_clen(e)
        if cl == 0 {
            let r: i64 = g_n_i0[e]
            if r >= 0 && g_n_kind[r] == NK_PATH { return g_n_sym0[r] }
        } else if cl == 1 {
            let r = g_n_i0[e]
            let base = g_n_i0[ast_child(e, 0)]
            if r >= 0 && g_n_kind[r] == NK_PATH && loc_find_sym(mut c, g_n_sym0[r]) < 0 &&
                mod_resolve_alias_sym(c.cur_mod, g_n_sym0[r]) == g_chk_mod_std_str &&
                base >= 0 && g_n_kind[base] == NK_PATH
            {
                return g_n_sym0[base]
            }
        }
    }
    0
}

fn dbm_record_lt_len_id(mut c: ChkCtx, lidx: i64, vid: i64, span_w: i64) {
    if vid == 0 { return }
    if vid > 0 {
        dbm_record_lt_len(mut c, lidx, vid, span_w)
        return
    }
    // Multi-vec `len_of` alias (`a|b`): merge each name
    let cur: i64 = c.loc_lt_len[lidx]
    let s = c.str_pool.get(0 - vid - 1)
    if cur == 0 {
        c.loc_lt_len[lidx] = vid
        if span_w > c.loc_headroom[lidx] { c.loc_headroom[lidx] = span_w }
    } else if dbm_id_eq(mut c, cur, vid) {
        if span_w > c.loc_headroom[lidx] { c.loc_headroom[lidx] = span_w }
    } else {
        c.loc_lt_len[lidx] = chk_pool_put(mut c, str.concat(chk_pool_str(mut c, cur), str.concat("|", s)))
        if span_w < c.loc_headroom[lidx] { c.loc_headroom[lidx] = span_w }
    }
}

fn dbm_add_len_of_id(mut c: ChkCtx, lidx: i64, vid: i64) {
    if vid == 0 { return }
    if vid > 0 {
        c.loc_len_of[lidx] = dbm_id_add(mut c, c.loc_len_of[lidx], vid)
        return
    }
    let cur: i64 = c.loc_len_of[lidx]
    if cur == 0 { c.loc_len_of[lidx] = vid }
    else if !dbm_id_eq(mut c, cur, vid) {
        c.loc_len_of[lidx] = chk_pool_put(mut c, str.concat(chk_pool_str(mut c, cur), str.concat("|", c.str_pool.get(0 - vid - 1))))
    }
}

fn cond_can_narrow_or_bind(cond: i64) -> bool {
    if cond < 0 { return false }
    let k: i64 = g_n_kind[cond]
    if k == NK_IS { return true }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[cond]
        return op == BOP_AND || op == BOP_LT || op == BOP_LE || op == BOP_GT || op == BOP_GE || op == BOP_NE
    }
    if k == NK_METHOD_CALL {
        let ms: i64 = g_n_sym0[cond]
        return ast_clen(cond) == 1 && (ms == SYM_LIKELY || ms == SYM_UNLIKELY)
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[cond]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let cs: i64 = g_n_sym0[cal]
            return ast_clen(cond) == 1 && (cs == SYM_LIKELY || cs == SYM_UNLIKELY)
        }
    }
    false
}

@inline
fn dbm_loc_for_path(mut c: ChkCtx, e: i64) -> i64 {
    var s: i64 = g_n_sym0[e]
    if c.dbm_subst_from > 0 && s == c.dbm_subst_from { s = c.dbm_subst_to }
    loc_find_sym(mut c, s)
}

fn apply_dbm_guard_subst(mut c: ChkCtx, cond: i64, from_sym: i64, to_sym: i64) {
    if cond < 0 || from_sym <= 0 || to_sym <= 0 { return }
    let sf = c.dbm_subst_from
    let st = c.dbm_subst_to
    c.dbm_subst_from = from_sym
    c.dbm_subst_to = to_sym
    apply_dbm_guard(mut c, cond)
    c.dbm_subst_from = sf
    c.dbm_subst_to = st
}

fn apply_dbm_guard(mut c: ChkCtx, cond: i64) {
    if cond < 0 { return }
    let k: i64 = g_n_kind[cond]
    if k == NK_METHOD_CALL && ast_clen(cond) == 1 {
        let ms: i64 = g_n_sym0[cond]
        if ms == SYM_LIKELY || ms == SYM_UNLIKELY {
            apply_dbm_guard(mut c, g_n_i0[ast_child(cond, 0)])
            return
        }
    }
    if k == NK_CALL && ast_clen(cond) == 1 {
        let cal: i64 = g_n_i0[cond]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let cs: i64 = g_n_sym0[cal]
            if cs == SYM_LIKELY || cs == SYM_UNLIKELY {
                apply_dbm_guard(mut c, g_n_i0[ast_child(cond, 0)])
                return
            }
        }
    }
    if k != NK_BINARY { return }
    let op: i64 = g_n_i0[cond]
    let lhs: i64 = g_n_i1[cond]
    let rhs: i64 = g_n_i2[cond]

    if op == BOP_AND {
        apply_dbm_guard(mut c, lhs)
        dbm_prescan_loop_mutations(mut c, rhs, c.loc_sym.len())
        apply_dbm_guard(mut c, rhs)
        return
    }
    if lhs < 0 || rhs < 0 { return }

    let lk: i64 = g_n_kind[lhs]
    let rk: i64 = g_n_kind[rhs]

    if (op == BOP_LT || op == BOP_LE) && lk == NK_PATH {
        let lidx = dbm_loc_for_path(mut c, lhs)
        if dbm_is_int_loc(mut c, lidx) && c.loc_ity[lidx] != ITY_U64 {
            let vid = expr_len_of_vec(mut c, rhs)
            if vid != 0 {
                if op == BOP_LT { dbm_record_lt_len_id(mut c, lidx, vid, 1) }
                else { dbm_add_len_of_id(mut c, lidx, vid) }
                if c.loc_ity[lidx] == ITY_NONE && (c.loc_flags[lidx] & LF_NONNEG) != 0 {
                    c.loc_flags[lidx] = c.loc_flags[lidx] | LF_SAFE_IDX
                }
            } else if rk == NK_LIT_INT && g_n_i0[rhs] >= 0 && g_n_i0[rhs] <= SAFE_IDX_MAX &&
                      c.loc_ity[lidx] == ITY_NONE && (c.loc_flags[lidx] & LF_NONNEG) != 0
            {
                c.loc_flags[lidx] = c.loc_flags[lidx] | LF_SAFE_IDX
            }
        }
    }
    if (op == BOP_LE || op == BOP_LT) && lk == NK_BINARY && g_n_i0[lhs] == BOP_ADD {
        let bl: i64 = g_n_i1[lhs]
        let br: i64 = g_n_i2[lhs]
        if bl >= 0 && br >= 0 && g_n_kind[bl] == NK_PATH && g_n_kind[br] == NK_LIT_INT &&
           g_n_i0[br] >= 0 && g_n_i0[br] <= SAFE_STEP_MAX
        {
            var span_w: i64 = g_n_i0[br]
            if op == BOP_LT { span_w += 1 }
            if span_w >= 1 {
                let lidx = dbm_loc_for_path(mut c, bl)
                // Require `bl` to be an i64 already proven in [0, SAFE_IDX_MAX] so `bl + br` cannot overflow!
                if dbm_is_int_loc(mut c, lidx) && c.loc_ity[lidx] == ITY_NONE && (c.loc_flags[lidx] & LF_SAFE_IDX) != 0 {
                    let vid = expr_len_of_vec(mut c, rhs)
                    if vid != 0 { dbm_record_lt_len_id(mut c, lidx, vid, span_w) }
                }
            }
        }
    }
    if op == BOP_GE && lk == NK_PATH && rk == NK_LIT_INT {
        let lidx = dbm_loc_for_path(mut c, lhs)
        if dbm_is_int_loc(mut c, lidx) {
            let lity: i64 = c.loc_ity[lidx]
            let cv: i64 = g_n_i0[rhs]
            if lity == ITY_U64 {
                if cv != 0 { c.loc_flags[lidx] = c.loc_flags[lidx] | LF_NONZERO }
            } else if cv >= 0 {
                var fl: i64 = c.loc_flags[lidx] | LF_NONNEG
                if cv > 0 { fl = fl | LF_POS | LF_NONZERO }
                if lity == ITY_NONE && (c.loc_lt_len[lidx] != 0 || c.loc_len_of[lidx] != 0) { fl = fl | LF_SAFE_IDX }
                c.loc_flags[lidx] = fl
            }
        }
    }
    if op == BOP_GT && lk == NK_PATH && rk == NK_LIT_INT {
        let lidx = dbm_loc_for_path(mut c, lhs)
        if dbm_is_int_loc(mut c, lidx) {
            let lity: i64 = c.loc_ity[lidx]
            let cv: i64 = g_n_i0[rhs]
            if lity == ITY_U64 {
                c.loc_flags[lidx] = c.loc_flags[lidx] | LF_NONZERO
            } else if cv >= 0 {
                var fl: i64 = c.loc_flags[lidx] | LF_NONNEG | LF_POS | LF_NONZERO
                if lity == ITY_NONE && (c.loc_lt_len[lidx] != 0 || c.loc_len_of[lidx] != 0) { fl = fl | LF_SAFE_IDX }
                c.loc_flags[lidx] = fl
            }
        }
    }
    if op == BOP_NE && lk == NK_PATH && rk == NK_LIT_INT && g_n_i0[rhs] == 0 {
        let lidx = dbm_loc_for_path(mut c, lhs)
        if dbm_is_int_loc(mut c, lidx) { c.loc_flags[lidx] = c.loc_flags[lidx] | LF_NONZERO }
    }
    if op == BOP_NE && lk == NK_LIT_INT && g_n_i0[lhs] == 0 && rk == NK_PATH {
        let ridx = dbm_loc_for_path(mut c, rhs)
        if dbm_is_int_loc(mut c, ridx) { c.loc_flags[ridx] = c.loc_flags[ridx] | LF_NONZERO }
    }
    if (op == BOP_LE || op == BOP_LT) && lk == NK_LIT_INT && rk == NK_PATH {
        let ridx = dbm_loc_for_path(mut c, rhs)
        if dbm_is_int_loc(mut c, ridx) {
            let rity: i64 = c.loc_ity[ridx]
            let cv: i64 = g_n_i0[lhs]
            if rity == ITY_U64 {
                if op == BOP_LT || cv != 0 { c.loc_flags[ridx] = c.loc_flags[ridx] | LF_NONZERO }
            } else if cv >= 0 {
                var fl: i64 = c.loc_flags[ridx] | LF_NONNEG
                if op == BOP_LT || cv > 0 { fl = fl | LF_POS | LF_NONZERO }
                if rity == ITY_NONE && (c.loc_lt_len[ridx] != 0 || c.loc_len_of[ridx] != 0) { fl = fl | LF_SAFE_IDX }
                c.loc_flags[ridx] = fl
            }
        }
    }
}

fn apply_dbm_neg_guard(mut c: ChkCtx, cond: i64) {
    if cond < 0 { return }
    let k: i64 = g_n_kind[cond]
    if k == NK_METHOD_CALL && ast_clen(cond) == 1 {
        let ms: i64 = g_n_sym0[cond]
        if ms == SYM_LIKELY || ms == SYM_UNLIKELY {
            apply_dbm_neg_guard(mut c, g_n_i0[ast_child(cond, 0)])
            return
        }
    }
    if k == NK_UNARY && g_n_i0[cond] == UOP_NOT {
        apply_dbm_guard(mut c, g_n_i1[cond])
        return
    }
    if k != NK_BINARY { return }
    let op: i64 = g_n_i0[cond]
    let lhs: i64 = g_n_i1[cond]
    let rhs: i64 = g_n_i2[cond]
    if op == BOP_OR {
        apply_dbm_neg_guard(mut c, lhs)
        dbm_prescan_loop_mutations(mut c, rhs, c.loc_sym.len())
        apply_dbm_neg_guard(mut c, rhs)
        return
    }
    if lhs < 0 || rhs < 0 { return }
    let lk: i64 = g_n_kind[lhs]
    let rk: i64 = g_n_kind[rhs]
    if (op == BOP_GE || op == BOP_GT) && lk == NK_PATH {
        let lidx = dbm_loc_for_path(mut c, lhs)
        if dbm_is_int_loc(mut c, lidx) && c.loc_ity[lidx] != ITY_U64 {
            let vid = expr_len_of_vec(mut c, rhs)
            if vid != 0 {
                if op == BOP_GE { dbm_record_lt_len_id(mut c, lidx, vid, 1) }
                else { dbm_add_len_of_id(mut c, lidx, vid) }
                if c.loc_ity[lidx] == ITY_NONE && (c.loc_flags[lidx] & LF_NONNEG) != 0 {
                    c.loc_flags[lidx] = c.loc_flags[lidx] | LF_SAFE_IDX
                }
            } else if rk == NK_LIT_INT && g_n_i0[rhs] >= 0 && g_n_i0[rhs] <= SAFE_IDX_MAX &&
                      c.loc_ity[lidx] == ITY_NONE && (c.loc_flags[lidx] & LF_NONNEG) != 0
            {
                c.loc_flags[lidx] = c.loc_flags[lidx] | LF_SAFE_IDX
            }
        }
    }
    if (op == BOP_GT || op == BOP_GE) && lk == NK_BINARY && g_n_i0[lhs] == BOP_ADD {
        let bl: i64 = g_n_i1[lhs]
        let br: i64 = g_n_i2[lhs]
        if bl >= 0 && br >= 0 && g_n_kind[bl] == NK_PATH && g_n_kind[br] == NK_LIT_INT &&
           g_n_i0[br] >= 0 && g_n_i0[br] <= SAFE_STEP_MAX
        {
            var span_w: i64 = g_n_i0[br]
            if op == BOP_GE { span_w += 1 }
            if span_w >= 1 {
                let lidx = dbm_loc_for_path(mut c, bl)
                if dbm_is_int_loc(mut c, lidx) && c.loc_ity[lidx] == ITY_NONE && (c.loc_flags[lidx] & LF_SAFE_IDX) != 0 {
                    let vid = expr_len_of_vec(mut c, rhs)
                    if vid != 0 { dbm_record_lt_len_id(mut c, lidx, vid, span_w) }
                }
            }
        }
    }
    if (op == BOP_LT || op == BOP_LE) && lk == NK_PATH && rk == NK_LIT_INT {
        let lidx = dbm_loc_for_path(mut c, lhs)
        if dbm_is_int_loc(mut c, lidx) {
            let lity: i64 = c.loc_ity[lidx]
            let cv: i64 = g_n_i0[rhs]
            if lity == ITY_U64 {
                if op == BOP_LE || cv != 0 { c.loc_flags[lidx] = c.loc_flags[lidx] | LF_NONZERO }
            } else if cv >= 0 {
                var fl: i64 = c.loc_flags[lidx] | LF_NONNEG
                if op == BOP_LE || cv > 0 { fl = fl | LF_POS | LF_NONZERO }
                if lity == ITY_NONE && (c.loc_lt_len[lidx] != 0 || c.loc_len_of[lidx] != 0) { fl = fl | LF_SAFE_IDX }
                c.loc_flags[lidx] = fl
            }
        }
    }
    if op == BOP_EQ && lk == NK_PATH && rk == NK_LIT_INT && g_n_i0[rhs] == 0 {
        let lidx = dbm_loc_for_path(mut c, lhs)
        if dbm_is_int_loc(mut c, lidx) { c.loc_flags[lidx] = c.loc_flags[lidx] | LF_NONZERO }
    }
    if op == BOP_EQ && lk == NK_LIT_INT && g_n_i0[lhs] == 0 && rk == NK_PATH {
        let ridx = dbm_loc_for_path(mut c, rhs)
        if dbm_is_int_loc(mut c, ridx) { c.loc_flags[ridx] = c.loc_flags[ridx] | LF_NONZERO }
    }
}

fn expr_always_exits(e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_RETURN || k == NK_BREAK || k == NK_CONTINUE || k == NK_THROW || k == NK_BECOME { return true }
    if k == NK_STMT_EXPR { return expr_always_exits(g_n_i0[e]) }
    if k == NK_BLOCK {
        let n = ast_clen(e)
        var i: i64 = 0
        while i < n {
            if expr_always_exits(ast_child(e, i)) { return true }
            i += 1
        }
        return expr_always_exits(g_n_i0[e])
    }
    false
}

fn is_expr_nonneg(mut c: ChkCtx, e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT {
        let raw: i64 = g_n_i0[e]
        if raw < 0 { return false }
        let sf: i64 = g_n_sym1[e]
        if sf > 0 {
            let ity = chk_ity_from_sym(sf)
            if ity != ITY_NONE && ity != ITY_U64 { return chk_ity_narrow(raw, ity) >= 0 }
        }
        return true
    }
    if k == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[e])
        if idx >= 0 { return (c.loc_flags[idx] & LF_NONNEG) != 0 }
        return false
    }
    if k == NK_METHOD_CALL && g_n_sym0[e] == SYM_LEN { return chk_is_builtin_len_call(mut c, e) }
    false
}

fn is_expr_nonzero(mut c: ChkCtx, e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT {
        let raw: i64 = g_n_i0[e]
        let sf: i64 = g_n_sym1[e]
        if sf > 0 {
            let ity = chk_ity_from_sym(sf)
            if ity != ITY_NONE && ity != ITY_U64 { return chk_ity_narrow(raw, ity) != 0 }
        }
        return raw != 0
    }
    if k == NK_UNARY && g_n_i0[e] == UOP_NEG {
        let inner: i64 = g_n_i1[e]
        if inner >= 0 && g_n_kind[inner] == NK_LIT_INT {
            let raw: i64 = g_n_i0[inner]
            let sf: i64 = g_n_sym1[inner]
            if sf > 0 {
                let ity = chk_ity_from_sym(sf)
                if ity != ITY_NONE && ity != ITY_U64 { return chk_ity_narrow(0 - raw, ity) != 0 }
            }
            return raw != 0
        }
    }
    if k == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[e])
        if idx >= 0 { return (c.loc_flags[idx] & LF_NONZERO) != 0 }
    }
    false
}

fn try_prove_span(mut c: ChkCtx, id: i64, base: i64, index: i64, width: i64) {
    if base < 0 || index < 0 || width <= 0 { return }
    var b: i64 = base
    if g_n_kind[b] == NK_UNARY && g_n_i0[b] == UOP_MUT { b = g_n_i1[b] }
    if b < 0 || g_n_kind[b] != NK_PATH { return }
    let vsym: i64 = g_n_sym0[b]
    let ik: i64 = g_n_kind[index]
    if ik == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[index])
        if idx >= 0 && c.loc_ity[idx] != ITY_U64 {
            if (c.loc_flags[idx] & LF_NONNEG) != 0 && c.loc_headroom[idx] >= width && dbm_id_has(mut c, c.loc_lt_len[idx], vsym) {
                c.out_proved_bounds.push(ast_span_key(id))
            }
        }
        return
    }
    if ik == NK_BINARY && g_n_i0[index] == BOP_ADD {
        let il: i64 = g_n_i1[index]
        let ir: i64 = g_n_i2[index]
        if il >= 0 && ir >= 0 && g_n_kind[il] == NK_PATH && g_n_kind[ir] == NK_LIT_INT &&
           g_n_i0[ir] >= 0 && g_n_i0[ir] <= SAFE_STEP_MAX
        {
            if g_n_i0[ir] > 0x7FFFFFFFFFFFFFFF - width { return }
            let need: i64 = g_n_i0[ir] + width
            let idx = loc_find_sym(mut c, g_n_sym0[il])
            if idx >= 0 && c.loc_ity[idx] == ITY_NONE {
                if (c.loc_flags[idx] & LF_NONNEG) != 0 && c.loc_headroom[idx] >= need && dbm_id_has(mut c, c.loc_lt_len[idx], vsym) {
                    c.out_proved_bounds.push(ast_span_key(id))
                }
            }
        }
    }
}

@inline
fn try_prove_index(mut c: ChkCtx, id: i64, base: i64, index: i64) {
    try_prove_span(mut c, id, base, index, 1)
}

// ---------------------------------------------------------------------------
// Static Precondition (`requires`), Refinement & Postcondition Verifier
// ---------------------------------------------------------------------------
fn chk_find_param_arg(mut c: ChkCtx, psym: i64, fn_node: i64, call_e: i64, recv: i64) -> i64 {
    c.param_ity = ITY_NONE
    if fn_node < 0 || psym <= 0 { return -1 }
    let fcl = ast_clen(fn_node)
    let nargs = if call_e >= 0 { ast_clen(call_e) } else { 0 }
    var p_idx: i64 = 0
    var has_self = false
    var i: i64 = 0
    while i < fcl {
        let ch = ast_child(fn_node, i)
        if g_n_kind[ch] == NK_PARAM {
            if p_idx == 0 && g_n_i2[ch] != 0 && recv >= 0 {
                has_self = true
                if g_n_sym0[ch] == psym {
                    c.param_ity = chk_ity_from_type_node(mut c, g_n_i1[ch])
                    return recv
                }
            } else if g_n_sym0[ch] == psym {
                c.param_ity = chk_ity_from_type_node(mut c, g_n_i1[ch])
                if call_e < 0 { return -1 }
                let ai = if has_self { p_idx - 1 } else { p_idx }
                if ai >= 0 && ai < nargs { return g_n_i0[ast_child(call_e, ai)] }
                return -1
            }
            p_idx += 1
        }
        i += 1
    }
    -1
}

fn chk_find_param_ity(mut c: ChkCtx, psym: i64, fn_node: i64) -> i64 {
    if fn_node < 0 || psym <= 0 { return -1 }
    let fcl = ast_clen(fn_node)
    var i: i64 = 0
    while i < fcl {
        let ch = ast_child(fn_node, i)
        if g_n_kind[ch] == NK_PARAM && g_n_sym0[ch] == psym {
            return chk_ity_from_type_node(mut c, g_n_i1[ch])
        }
        i += 1
    }
    -1
}

fn chk_subst_req_expr(mut c: ChkCtx, e: i64, fn_node: i64, call_e: i64, recv: i64) -> i64 {
    if e >= 0 && g_n_kind[e] == NK_PATH {
        if fn_node >= 0 {
            let arg = chk_find_param_arg(mut c, g_n_sym0[e], fn_node, call_e, recv)
            if arg >= 0 { return arg }
        } else if c.bind_sym > 0 && g_n_sym0[e] == c.bind_sym && c.bind_expr >= 0 {
            return c.bind_expr
        }
    }
    e
}

// Combines operand integer types matching `mir_lower.grace:ml_bin_combine_ftag`.
// Returns `-1` on mixed `u64` vs non-literal signed operands so the prover stays conservative (`REQ_UNKNOWN`).
fn chk_combine_req_ity(op: i64, le: i64, lity: i64, luntyped: i64, re: i64, rity: i64, runtyped: i64) -> i64 {
    if op == BOP_SHL || op == BOP_SHR { return lity }
    if lity == rity { return lity }
    if lity != ITY_NONE && runtyped != 0 {
        if lity != ITY_U64 && chk_ity_is_unsigned(lity) && re >= 0 && g_n_kind[re] == NK_LIT_INT && g_n_i0[re] < 0 {
            return -1
        }
        return lity
    }
    if rity != ITY_NONE && luntyped != 0 {
        if rity != ITY_U64 && chk_ity_is_unsigned(rity) && le >= 0 && g_n_kind[le] == NK_LIT_INT && g_n_i0[le] < 0 {
            return -1
        }
        return rity
    }
    if chk_ity_is_unsigned(lity) && chk_ity_is_unsigned(rity) { return ITY_U64 }
    if lity == ITY_U64 || rity == ITY_U64 { return -1 }
    ITY_NONE
}

fn chk_infer_req_ity(mut c: ChkCtx, e: i64, fn_node: i64, depth: i64) -> i64 {
    if e < 0 || depth > 16 { return ITY_NONE }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT {
        let sf: i64 = g_n_sym1[e]
        return if sf > 0 { chk_ity_from_sym(sf) } else { ITY_NONE }
    }
    if k == NK_CAST {
        return chk_ity_from_type_node(mut c, g_n_i1[e])
    }
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        if fn_node >= 0 {
            let pity = chk_find_param_ity(mut c, sym, fn_node)
            if pity >= 0 { return pity }
            let saved_mod = c.cur_mod
            c.cur_mod = g_n_mod[fn_node]
            let nid = c_resolve_local_sym(mut c, c.cur_mod, sym)
            let rmod = c.res_mod
            c.cur_mod = saved_mod
            if nid >= 0 && (g_n_kind[nid] == NK_CONST || g_n_kind[nid] == NK_STATIC) {
                let s2 = c.cur_mod
                c.cur_mod = rmod
                let city = chk_ity_from_type_node(mut c, g_n_i0[nid])
                c.cur_mod = s2
                return city
            }
            return ITY_NONE
        }
        if c.bind_sym > 0 && sym == c.bind_sym { return c.bind_ity }
        let idx = loc_find_sym(mut c, sym)
        if idx >= 0 { return c.loc_ity[idx] }
        let nid = c_resolve_local_sym(mut c, c.cur_mod, sym)
        if nid >= 0 && (g_n_kind[nid] == NK_CONST || g_n_kind[nid] == NK_STATIC) {
            let gk = (c.res_mod << 32) | (c.res_sym & 0xFFFFFFFF)
            return g_global_ity.get_or(gk, ITY_NONE)
        }
        return ITY_NONE
    }
    if k == NK_UNARY {
        let op: i64 = g_n_i0[e]
        if op == UOP_NEG || op == UOP_BITNOT || op == UOP_MUT || op == UOP_TAKE {
            return chk_infer_req_ity(mut c, g_n_i1[e], fn_node, depth + 1)
        }
        return ITY_NONE
    }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        if op >= BOP_EQ && op <= BOP_OR { return ITY_NONE }
        let le: i64 = g_n_i1[e]
        let re: i64 = g_n_i2[e]
        let lity = chk_infer_req_ity(mut c, le, fn_node, depth + 1)
        let rity = chk_infer_req_ity(mut c, re, fn_node, depth + 1)
        let lu: i64 = if le >= 0 && g_n_kind[le] == NK_LIT_INT && g_n_sym1[le] == 0 { 1 } else { 0 }
        let ru: i64 = if re >= 0 && g_n_kind[re] == NK_LIT_INT && g_n_sym1[re] == 0 { 1 } else { 0 }
        let c = chk_combine_req_ity(op, le, lity, lu, re, rity, ru)
        return if c >= 0 { c } else { ITY_NONE }
    }
    if k == NK_COMPTIME {
        let inner: i64 = g_n_i0[e]
        if inner >= 0 && g_n_kind[inner] == NK_BLOCK && ast_clen(inner) == 0 {
            return chk_infer_req_ity(mut c, g_n_i0[inner], fn_node, depth + 1)
        }
        return chk_infer_req_ity(mut c, inner, fn_node, depth + 1)
    }
    if k == NK_CALL && fn_node < 0 {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH && loc_find_sym(mut c, g_n_sym0[cal]) < 0 {
            let nid = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[cal])
            if nid >= 0 && g_n_kind[nid] == NK_FN {
                let s2 = c.cur_mod
                c.cur_mod = c.res_mod
                let rity = chk_ity_from_type_node(mut c, g_n_i1[nid])
                c.cur_mod = s2
                return rity
            }
        }
    }
    ITY_NONE
}

fn chk_eval_req_int(mut c: ChkCtx, e: i64, fn_node: i64, call_e: i64, recv: i64, depth: i64) -> i64 {
    c.ce_ok = 0
    c.ce_ity = ITY_NONE
    c.ce_untyped = 0
    if e < 0 || depth > 24 { return 0 }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT {
        let sf: i64 = g_n_sym1[e]
        let raw: i64 = g_n_i0[e]
        if sf > 0 {
            let ity = chk_ity_from_sym(sf)
            if ity != ITY_NONE && ity != ITY_U64 {
                if raw < 0 || raw != chk_ity_narrow(raw, ity) { return 0 }
            }
            c.ce_ity = ity
            c.ce_untyped = 0
            c.ce_ok = 1
            return raw
        }
        c.ce_ity = ITY_NONE
        c.ce_untyped = 1
        c.ce_ok = 1
        return raw
    }
    if k == NK_LIT_CHAR || k == NK_LIT_BYTE || k == NK_LIT_BOOL {
        c.ce_ity = ITY_NONE
        c.ce_untyped = 0
        c.ce_ok = 1
        return g_n_i0[e]
    }
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        if fn_node >= 0 {
            let arg = chk_find_param_arg(mut c, sym, fn_node, call_e, recv)
            let pity = c.param_ity
            if arg >= 0 {
                let v = chk_eval_req_int(mut c, arg, -1, -1, -1, depth + 1)
                if c.ce_ok == 0 { return 0 }
                if !chk_ity_val_fits(v, c.ce_ity, c.ce_untyped, pity) {
                    c.ce_ok = 0
                    return 0
                }
                c.ce_ity = pity
                c.ce_untyped = 0
                return chk_ity_narrow(v, pity)
            }
            // Callee-module constant reference
            let saved_mod = c.cur_mod
            c.cur_mod = g_n_mod[fn_node]
            let nid = c_resolve_local_sym(mut c, c.cur_mod, sym)
            let rmod = c.res_mod
            c.cur_mod = saved_mod
            if nid >= 0 && g_n_kind[nid] == NK_CONST {
                let s2 = c.cur_mod
                c.cur_mod = rmod
                let city = chk_ity_from_type_node(mut c, g_n_i0[nid])
                let v = chk_eval_req_int(mut c, g_n_i1[nid], -1, -1, -1, depth + 1)
                c.cur_mod = s2
                if c.ce_ok == 0 { return 0 }
                if city != ITY_NONE {
                    if !chk_ity_val_fits(v, c.ce_ity, c.ce_untyped, city) {
                        c.ce_ok = 0
                        return 0
                    }
                    c.ce_ity = city
                    c.ce_untyped = 0
                    return chk_ity_narrow(v, city)
                }
                return v
            }
            return 0
        }
        if c.bind_sym > 0 && sym == c.bind_sym && c.bind_expr >= 0 {
            let saved_sym = c.bind_sym
            let saved_expr = c.bind_expr
            let saved_ity = c.bind_ity
            c.bind_sym = 0
            c.bind_expr = -1
            c.bind_ity = ITY_NONE
            let v = chk_eval_req_int(mut c, saved_expr, -1, -1, -1, depth + 1)
            c.bind_sym = saved_sym
            c.bind_expr = saved_expr
            c.bind_ity = saved_ity
            if c.ce_ok == 0 { return 0 }
            if !chk_ity_val_fits(v, c.ce_ity, c.ce_untyped, saved_ity) {
                c.ce_ok = 0
                return 0
            }
            c.ce_ity = saved_ity
            c.ce_untyped = 0
            return chk_ity_narrow(v, saved_ity)
        }
        let idx = loc_find_sym(mut c, sym)
        if idx >= 0 {
            if (c.loc_flags[idx] & LF_HAS_CONST) != 0 {
                c.ce_ok = 1
                c.ce_ity = c.loc_ity[idx]
                c.ce_untyped = 0
                return c.loc_const[idx]
            }
            return 0
        }
        let nid = c_resolve_local_sym(mut c, c.cur_mod, sym)
        if nid >= 0 && g_n_kind[nid] == NK_CONST {
            let saved_mod = c.cur_mod
            c.cur_mod = c.res_mod
            let city = chk_ity_from_type_node(mut c, g_n_i0[nid])
            let v = chk_eval_req_int(mut c, g_n_i1[nid], -1, -1, -1, depth + 1)
            c.cur_mod = saved_mod
            if c.ce_ok == 0 { return 0 }
            if city != ITY_NONE {
                if !chk_ity_val_fits(v, c.ce_ity, c.ce_untyped, city) {
                    c.ce_ok = 0
                    return 0
                }
                c.ce_ity = city
                c.ce_untyped = 0
                return chk_ity_narrow(v, city)
            }
            return v
        }
        return 0
    }
    if k == NK_CAST {
        let dst_ty_node: i64 = g_n_i1[e]
        if chk_ty_from_type_node(mut c, dst_ty_node) != TY_INT { return 0 }
        let v = chk_eval_req_int(mut c, g_n_i0[e], fn_node, call_e, recv, depth + 1)
        if c.ce_ok == 0 { return 0 }
        let dity = chk_ity_from_type_node(mut c, dst_ty_node)
        c.ce_ity = dity
        c.ce_untyped = 0
        return chk_ity_narrow(v, dity)
    }
    if k == NK_COMPTIME {
        let inner: i64 = g_n_i0[e]
        if inner >= 0 && g_n_kind[inner] == NK_BLOCK && ast_clen(inner) == 0 {
            return chk_eval_req_int(mut c, g_n_i0[inner], fn_node, call_e, recv, depth + 1)
        }
        return chk_eval_req_int(mut c, inner, fn_node, call_e, recv, depth + 1)
    }
    if k == NK_UNARY {
        let op: i64 = g_n_i0[e]
        let inner: i64 = g_n_i1[e]
        let i64_min: i64 = -9223372036854775807 - 1
        if op == UOP_NEG && inner >= 0 && g_n_kind[inner] == NK_LIT_INT {
            let sf: i64 = g_n_sym1[inner]
            let ity = if sf > 0 { chk_ity_from_sym(sf) } else { ITY_NONE }
            let mag: i64 = g_n_i0[inner]
            if chk_ity_is_unsigned(ity) {
                if mag != 0 { return 0 }
                c.ce_ok = 1; c.ce_ity = ity; c.ce_untyped = 0; return 0
            }
            if mag == 0 {
                c.ce_ok = 1; c.ce_ity = ity; c.ce_untyped = 0; return 0
            }
            if ity == ITY_NONE {
                if mag == i64_min { c.ce_ok = 1; c.ce_ity = ITY_NONE; c.ce_untyped = 0; return i64_min }
                if mag < 0 { return 0 }
                c.ce_ok = 1; c.ce_ity = ITY_NONE; c.ce_untyped = 0; return 0 - mag
            }
            if mag < 0 { return 0 }
            var ok = false
            if ity == ITY_I8 { ok = mag <= 128 }
            else if ity == ITY_I16 { ok = mag <= 32768 }
            else if ity == ITY_I32 { ok = mag <= 2147483648 }
            if !ok { return 0 }
            c.ce_ok = 1; c.ce_ity = ity; c.ce_untyped = 0; return 0 - mag
        }
        if op != UOP_NEG && op != UOP_BITNOT { return 0 }
        let v = chk_eval_req_int(mut c, inner, fn_node, call_e, recv, depth + 1)
        if c.ce_ok == 0 { return 0 }
        let ity = c.ce_ity
        if op == UOP_NEG {
            if chk_ity_is_unsigned(ity) {
                if v != 0 { c.ce_ok = 0; return 0 }
                c.ce_untyped = 0
                return 0
            }
            if v == i64_min { c.ce_ok = 0; return 0 }
            let res = 0 - v
            if ity != ITY_NONE && res != chk_ity_narrow(res, ity) { c.ce_ok = 0; return 0 }
            c.ce_untyped = 0
            return res
        }
        // UOP_BITNOT
        c.ce_untyped = 0
        return chk_ity_narrow(~v, ity)
    }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        let le: i64 = g_n_i1[e]
        let re: i64 = g_n_i2[e]
        let lv = chk_eval_req_int(mut c, le, fn_node, call_e, recv, depth + 1)
        if c.ce_ok == 0 { return 0 }
        let lity = c.ce_ity
        let luntyped = c.ce_untyped
        let rv = chk_eval_req_int(mut c, re, fn_node, call_e, recv, depth + 1)
        if c.ce_ok == 0 { return 0 }
        let rity = c.ce_ity
        let runtyped = c.ce_untyped
        let ity = chk_combine_req_ity(op, le, lity, luntyped, re, rity, runtyped)
        if ity < 0 { c.ce_ok = 0; return 0 }
        if luntyped != 0 && !chk_ity_val_fits(lv, lity, luntyped, ity) { c.ce_ok = 0; return 0 }
        if op != BOP_SHL && op != BOP_SHR && runtyped != 0 && !chk_ity_val_fits(rv, rity, runtyped, ity) {
            c.ce_ok = 0
            return 0
        }
        let is_u = chk_ity_is_unsigned(ity)
        let i64_min: i64 = -9223372036854775807 - 1
        let i64_max: i64 = 0x7FFFFFFFFFFFFFFF
        var res: i64 = 0
        if op == BOP_ADD {
            if ity == ITY_U64 {
                res = bits.add_wrap(lv, rv)
                if bits.ult(res, lv) { c.ce_ok = 0; return 0 }
            } else {
                if (lv > 0 && rv > i64_max - lv) || (lv < 0 && rv < i64_min - lv) { c.ce_ok = 0; return 0 }
                res = lv + rv
                if ity != ITY_NONE && res != chk_ity_narrow(res, ity) { c.ce_ok = 0; return 0 }
            }
        } else if op == BOP_SUB {
            if ity == ITY_U64 {
                if bits.ult(lv, rv) { c.ce_ok = 0; return 0 }
                res = bits.sub_wrap(lv, rv)
            } else {
                if (rv < 0 && lv > i64_max + rv) || (rv > 0 && lv < i64_min + rv) { c.ce_ok = 0; return 0 }
                res = lv - rv
                if ity != ITY_NONE && res != chk_ity_narrow(res, ity) { c.ce_ok = 0; return 0 }
            }
        } else if op == BOP_MUL {
            if ity == ITY_U64 {
                if bits.mul_u128_hi(lv, rv) != 0 { c.ce_ok = 0; return 0 }
                res = bits.mul_wrap(lv, rv)
            } else {
                res = bits.mul_wrap(lv, rv)
                if lv != 0 && ((lv == -1 && rv == i64_min) || (rv == -1 && lv == i64_min) || (res / lv != rv)) {
                    c.ce_ok = 0
                    return 0
                }
                if ity != ITY_NONE && res != chk_ity_narrow(res, ity) { c.ce_ok = 0; return 0 }
            }
        } else if op == BOP_DIV {
            if rv == 0 { c.ce_ok = 0; return 0 }
            if is_u {
                res = bits.udiv(lv, rv)
            } else {
                let tmin: i64 = if ity == ITY_I8 { -128 }
                    else if ity == ITY_I16 { -32768 }
                    else if ity == ITY_I32 { -2147483648 }
                    else { i64_min }
                if lv == tmin && rv == -1 { c.ce_ok = 0; return 0 }
                res = lv / rv
            }
        } else if op == BOP_MOD {
            if rv == 0 { c.ce_ok = 0; return 0 }
            if is_u {
                res = bits.urem(lv, rv)
            } else {
                let tmin: i64 = if ity == ITY_I8 { -128 }
                    else if ity == ITY_I16 { -32768 }
                    else if ity == ITY_I32 { -2147483648 }
                    else { i64_min }
                if lv == tmin && rv == -1 { c.ce_ok = 0; return 0 }
                res = lv % rv
            }
        } else if op == BOP_SHL {
            let w = chk_ity_bits(ity)
            if (rity == ITY_U64 && !bits.ult(rv, w)) || (rity != ITY_U64 && (rv < 0 || rv >= w)) {
                c.ce_ok = 0
                return 0
            }
            res = chk_ity_narrow(lv << rv, ity)
        } else if op == BOP_SHR {
            let w = chk_ity_bits(ity)
            if (rity == ITY_U64 && !bits.ult(rv, w)) || (rity != ITY_U64 && (rv < 0 || rv >= w)) {
                c.ce_ok = 0
                return 0
            }
            res = if is_u { bits.lshr(lv, rv) } else { lv >> rv }
            res = chk_ity_narrow(res, ity)
        } else if op == BOP_BITAND {
            res = chk_ity_narrow(lv & rv, ity)
        } else if op == BOP_BITOR {
            res = chk_ity_narrow(lv | rv, ity)
        } else if op == BOP_BITXOR {
            res = chk_ity_narrow(lv ^ rv, ity)
        } else {
            c.ce_ok = 0
            return 0
        }
        c.ce_ity = ity
        c.ce_untyped = 0
        c.ce_ok = 1
        return res
    }
    0
}

fn chk_req_expr_flags(mut c: ChkCtx, e: i64, depth: i64) -> i64 {
    if e < 0 || depth > 12 { return 0 }
    let cv = chk_eval_req_int(mut c, e, -1, -1, -1, depth)
    if c.ce_ok != 0 {
        if c.ce_ity == ITY_U64 {
            if cv == 0 { return LF_NONNEG }
            if cv > 0 { return LF_NONNEG | LF_POS | LF_NONZERO }
            return LF_NONZERO
        }
        if cv > 0 { return LF_NONNEG | LF_POS | LF_NONZERO }
        if cv == 0 { return LF_NONNEG }
        return LF_NONZERO
    }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[e])
        if idx >= 0 {
            var fl: i64 = c.loc_flags[idx] & (LF_NONNEG | LF_POS | LF_NONZERO)
            let lity: i64 = c.loc_ity[idx]
            if lity == ITY_U8 || lity == ITY_U16 || lity == ITY_U32 { fl = fl | LF_NONNEG }
            return fl
        }
        return 0
    }
    if k == NK_METHOD_CALL && g_n_sym0[e] == SYM_LEN {
        if chk_is_builtin_len_call(mut c, e) { return LF_NONNEG }
        return 0
    }
    if k == NK_CAST {
        let dst_ty_node: i64 = g_n_i1[e]
        if chk_ty_from_type_node(mut c, dst_ty_node) != TY_INT { return 0 }
        let dity = chk_ity_from_type_node(mut c, dst_ty_node)
        var fl: i64 = 0
        if dity == ITY_U8 || dity == ITY_U16 || dity == ITY_U32 { fl = LF_NONNEG }
        let src_e: i64 = g_n_i0[e]
        if chk_infer_expr_ty(mut c, src_e) != TY_INT { return fl }
        let sity = chk_infer_req_ity(mut c, src_e, -1, depth + 1)
        if chk_cast_is_widening(sity, dity) {
            return fl | chk_req_expr_flags(mut c, src_e, depth + 1)
        }
        if (sity == ITY_NONE && dity == ITY_U64) || (sity == ITY_U64 && dity == ITY_NONE) {
            let sfl = chk_req_expr_flags(mut c, src_e, depth + 1)
            if (sfl & LF_NONNEG) != 0 { return fl | sfl }
            if (sfl & LF_NONZERO) != 0 { return fl | LF_NONZERO }
        }
        return fl
    }
    if k == NK_BINARY && g_n_i0[e] == BOP_ADD {
        let bl: i64 = g_n_i1[e]
        let br: i64 = g_n_i2[e]
        // Only prove positive sum when overflow is impossible (e.g. builtin container `.len() + small_pos_const`)
        let lc = chk_eval_req_int(mut c, bl, -1, -1, -1, depth + 1)
        let lok = c.ce_ok
        let lity = c.ce_ity
        let rc = chk_eval_req_int(mut c, br, -1, -1, -1, depth + 1)
        let rok = c.ce_ok
        let rity = c.ce_ity
        if chk_is_builtin_len_call(mut c, bl) && rok != 0 && rity != ITY_U64 && rc >= 1 && rc <= SAFE_STEP_MAX {
            return LF_NONNEG | LF_POS | LF_NONZERO
        }
        if chk_is_builtin_len_call(mut c, br) && lok != 0 && lity != ITY_U64 && lc >= 1 && lc <= SAFE_STEP_MAX {
            return LF_NONNEG | LF_POS | LF_NONZERO
        }
    }
    0
}

fn chk_adapt_flags_for_ity(fl: i64, src_ity: i64, dst_ity: i64) -> i64 {
    var base: i64 = if dst_ity == ITY_U8 || dst_ity == ITY_U16 || dst_ity == ITY_U32 { LF_NONNEG } else { 0 }
    if chk_cast_is_widening(src_ity, dst_ity) { return base | fl }
    if (src_ity == ITY_NONE && dst_ity == ITY_U64) || (src_ity == ITY_U64 && dst_ity == ITY_NONE) {
        if (fl & LF_NONNEG) != 0 { return base | fl }
        if (fl & LF_NONZERO) != 0 { return base | LF_NONZERO }
    }
    base
}

fn chk_eval_precond(mut c: ChkCtx, req: i64, fn_node: i64, call_e: i64, recv: i64) -> i64 {
    if req < 0 { return REQ_UNKNOWN }
    let k: i64 = g_n_kind[req]
    if k == NK_LIT_BOOL {
        return if g_n_i0[req] != 0 { REQ_PROVED } else { REQ_VIOLATED }
    }
    if k == NK_PATH {
        let s = chk_subst_req_expr(mut c, req, fn_node, call_e, recv)
        if s >= 0 && g_n_kind[s] == NK_LIT_BOOL {
            return if g_n_i0[s] != 0 { REQ_PROVED } else { REQ_VIOLATED }
        }
        return REQ_UNKNOWN
    }
    if k == NK_UNARY && g_n_i0[req] == UOP_NOT {
        let r = chk_eval_precond(mut c, g_n_i1[req], fn_node, call_e, recv)
        if r == REQ_PROVED { return REQ_VIOLATED }
        if r == REQ_VIOLATED { return REQ_PROVED }
        return REQ_UNKNOWN
    }
    if k != NK_BINARY { return REQ_UNKNOWN }
    let op: i64 = g_n_i0[req]
    let lhs: i64 = g_n_i1[req]
    let rhs: i64 = g_n_i2[req]
    if op == BOP_AND {
        let lv = chk_eval_precond(mut c, lhs, fn_node, call_e, recv)
        let rv = chk_eval_precond(mut c, rhs, fn_node, call_e, recv)
        if lv == REQ_VIOLATED || rv == REQ_VIOLATED { return REQ_VIOLATED }
        if lv == REQ_PROVED && rv == REQ_PROVED { return REQ_PROVED }
        return REQ_UNKNOWN
    }
    if op == BOP_OR {
        let lv = chk_eval_precond(mut c, lhs, fn_node, call_e, recv)
        let rv = chk_eval_precond(mut c, rhs, fn_node, call_e, recv)
        if lv == REQ_PROVED || rv == REQ_PROVED { return REQ_PROVED }
        if lv == REQ_VIOLATED && rv == REQ_VIOLATED { return REQ_VIOLATED }
        return REQ_UNKNOWN
    }
    if op < BOP_EQ || op > BOP_GE { return REQ_UNKNOWN }

    let lv = chk_eval_req_int(mut c, lhs, fn_node, call_e, recv, 0)
    let lok = c.ce_ok
    let lity = c.ce_ity
    let luntyped = c.ce_untyped
    let rv = chk_eval_req_int(mut c, rhs, fn_node, call_e, recv, 0)
    let rok = c.ce_ok
    let rity = c.ce_ity
    let runtyped = c.ce_untyped
    if lok != 0 && rok != 0 {
        let cmp_ity = chk_combine_req_ity(op, lhs, lity, luntyped, rhs, rity, runtyped)
        if cmp_ity < 0 { return REQ_UNKNOWN }
        if luntyped != 0 && !chk_ity_val_fits(lv, lity, luntyped, cmp_ity) { return REQ_UNKNOWN }
        if runtyped != 0 && !chk_ity_val_fits(rv, rity, runtyped, cmp_ity) { return REQ_UNKNOWN }
        var sat = false
        if op == BOP_EQ { sat = lv == rv }
        else if op == BOP_NE { sat = lv != rv }
        else if chk_ity_is_unsigned(cmp_ity) {
            let i64_min: i64 = -9223372036854775807 - 1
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
        return if sat { REQ_PROVED } else { REQ_VIOLATED }
    }

    let sl = chk_subst_req_expr(mut c, lhs, fn_node, call_e, recv)
    let sr = chk_subst_req_expr(mut c, rhs, fn_node, call_e, recv)
    let pred_lity = if lok != 0 { lity } else { chk_infer_req_ity(mut c, lhs, fn_node, 0) }
    let pred_rity = if rok != 0 { rity } else { chk_infer_req_ity(mut c, rhs, fn_node, 0) }
    if sl >= 0 && sr >= 0 && g_n_kind[sl] == NK_PATH && g_n_kind[sr] == NK_PATH && g_n_sym0[sl] == g_n_sym0[sr] &&
       pred_lity == pred_rity
    {
        let sidx = loc_find_sym(mut c, g_n_sym0[sl])
        if sidx < 0 || c.loc_ty[sidx] != TY_FLOAT {
            if op == BOP_EQ || op == BOP_LE || op == BOP_GE { return REQ_PROVED }
            return REQ_VIOLATED
        }
    }

    let cmp_ity = chk_combine_req_ity(
        op, lhs, pred_lity, if lok != 0 { luntyped } else { 0 },
        rhs, pred_rity, if rok != 0 { runtyped } else { 0 }
    )
    if cmp_ity < 0 { return REQ_UNKNOWN }

    let saved_bsym = c.bind_sym
    let saved_bexpr = c.bind_expr
    let saved_bity = c.bind_ity
    c.bind_sym = 0
    c.bind_expr = -1
    c.bind_ity = ITY_NONE
    var lfl: i64 = 0
    if sl >= 0 && (sl != lhs || (fn_node < 0 && saved_bsym == 0)) {
        lfl = chk_req_expr_flags(mut c, sl, 0)
        if sl != lhs {
            let sl_ity = chk_infer_req_ity(mut c, sl, -1, 0)
            lfl = chk_adapt_flags_for_ity(lfl, sl_ity, pred_lity)
        }
    }
    var rfl: i64 = 0
    if sr >= 0 && (sr != rhs || (fn_node < 0 && saved_bsym == 0)) {
        rfl = chk_req_expr_flags(mut c, sr, 0)
        if sr != rhs {
            let sr_ity = chk_infer_req_ity(mut c, sr, -1, 0)
            rfl = chk_adapt_flags_for_ity(rfl, sr_ity, pred_rity)
        }
    }
    c.bind_sym = saved_bsym
    c.bind_expr = saved_bexpr
    c.bind_ity = saved_bity

    if chk_ity_is_unsigned(cmp_ity) {
        if rok != 0 {
            if runtyped != 0 && !chk_ity_val_fits(rv, rity, runtyped, cmp_ity) { return REQ_UNKNOWN }
            if rv == 0 {
                if op == BOP_GE && chk_ity_is_unsigned(pred_lity) { return REQ_PROVED }
                if op == BOP_LT && chk_ity_is_unsigned(pred_lity) { return REQ_VIOLATED }
                if (op == BOP_NE || op == BOP_GT) && (lfl & LF_NONZERO) != 0 { return REQ_PROVED }
                if (op == BOP_EQ || op == BOP_LE) && (lfl & LF_NONZERO) != 0 { return REQ_VIOLATED }
            } else if rv == 1 {
                if op == BOP_GE && (lfl & LF_NONZERO) != 0 { return REQ_PROVED }
                if op == BOP_LT && (lfl & LF_NONZERO) != 0 { return REQ_VIOLATED }
            }
        }
        if lok != 0 {
            if luntyped != 0 && !chk_ity_val_fits(lv, lity, luntyped, cmp_ity) { return REQ_UNKNOWN }
            if lv == 0 {
                if op == BOP_LE && chk_ity_is_unsigned(pred_rity) { return REQ_PROVED }
                if op == BOP_GT && chk_ity_is_unsigned(pred_rity) { return REQ_VIOLATED }
                if (op == BOP_NE || op == BOP_LT) && (rfl & LF_NONZERO) != 0 { return REQ_PROVED }
                if (op == BOP_EQ || op == BOP_GE) && (rfl & LF_NONZERO) != 0 { return REQ_VIOLATED }
            } else if lv == 1 {
                if op == BOP_LE && (rfl & LF_NONZERO) != 0 { return REQ_PROVED }
                if op == BOP_GT && (rfl & LF_NONZERO) != 0 { return REQ_VIOLATED }
            }
        }
    } else {
        if rok != 0 {
            if runtyped != 0 && !chk_ity_val_fits(rv, rity, runtyped, cmp_ity) { return REQ_UNKNOWN }
            if rv == 0 {
                if op == BOP_NE && (lfl & LF_NONZERO) != 0 { return REQ_PROVED }
                if op == BOP_EQ && (lfl & LF_NONZERO) != 0 { return REQ_VIOLATED }
                if op == BOP_GE && (lfl & LF_NONNEG) != 0 { return REQ_PROVED }
                if op == BOP_GT && (lfl & LF_POS) != 0 { return REQ_PROVED }
                if op == BOP_LT && (lfl & LF_NONNEG) != 0 { return REQ_VIOLATED }
                if op == BOP_LE && (lfl & LF_POS) != 0 { return REQ_VIOLATED }
            } else if rv == 1 {
                if op == BOP_GE && (lfl & LF_POS) != 0 { return REQ_PROVED }
                if op == BOP_LT && (lfl & LF_POS) != 0 { return REQ_VIOLATED }
            } else if rv < 0 {
                if (op == BOP_GT || op == BOP_GE || op == BOP_NE) && (lfl & LF_NONNEG) != 0 { return REQ_PROVED }
                if (op == BOP_LT || op == BOP_LE || op == BOP_EQ) && (lfl & LF_NONNEG) != 0 { return REQ_VIOLATED }
            }
        }
        if lok != 0 {
            if luntyped != 0 && !chk_ity_val_fits(lv, lity, luntyped, cmp_ity) { return REQ_UNKNOWN }
            if lv == 0 {
                if op == BOP_NE && (rfl & LF_NONZERO) != 0 { return REQ_PROVED }
                if op == BOP_EQ && (rfl & LF_NONZERO) != 0 { return REQ_VIOLATED }
                if op == BOP_LE && (rfl & LF_NONNEG) != 0 { return REQ_PROVED }
                if op == BOP_LT && (rfl & LF_POS) != 0 { return REQ_PROVED }
                if op == BOP_GT && (rfl & LF_NONNEG) != 0 { return REQ_VIOLATED }
                if op == BOP_GE && (rfl & LF_POS) != 0 { return REQ_VIOLATED }
            } else if lv == 1 {
                if op == BOP_LE && (rfl & LF_POS) != 0 { return REQ_PROVED }
                if op == BOP_GT && (rfl & LF_POS) != 0 { return REQ_VIOLATED }
            } else if lv < 0 {
                if (op == BOP_LT || op == BOP_LE || op == BOP_NE) && (rfl & LF_NONNEG) != 0 { return REQ_PROVED }
                if (op == BOP_GT || op == BOP_GE || op == BOP_EQ) && (rfl & LF_NONNEG) != 0 { return REQ_VIOLATED }
            }
        }
    }
    if (op == BOP_LT || op == BOP_LE) && sl >= 0 && g_n_kind[sl] == NK_PATH && sr >= 0 && cmp_ity != ITY_U64 {
        let lidx = loc_find_sym(mut c, g_n_sym0[sl])
        if lidx >= 0 && c.loc_ity[lidx] != ITY_U64 {
            let vid = expr_len_of_vec(mut c, sr)
            if vid != 0 {
                if dbm_id_has(mut c, c.loc_lt_len[lidx], vid) { return REQ_PROVED }
                if op == BOP_LE && dbm_id_has(mut c, c.loc_len_of[lidx], vid) { return REQ_PROVED }
            }
        }
    }
    REQ_UNKNOWN
}

fn check_call_preconds(mut c: ChkCtx, fn_node: i64, call_e: i64, recv: i64, callee_label: str) {
    if fn_node < 0 { return }
    c.out_req_called.push(fn_node)
    let fcl = ast_clen(fn_node)
    var ci: i64 = 0
    while ci < fcl {
        let ch = ast_child(fn_node, ci)
        if g_n_kind[ch] == NK_CLAUSE_REQ {
            let res = chk_eval_precond(mut c, g_n_i0[ch], fn_node, call_e, recv)
            if res == REQ_PROVED {
                c.out_proved_preconds += 1
            } else if res == REQ_VIOLATED {
                c.out_req_unproved.push(fn_node)
                c_diag_error(mut c, 
                    "precondition_violated",
                    str.concat("call to `", str.concat(callee_label, "` violates `requires` precondition")),
                    g_n_start[call_e], g_n_end[call_e],
                    "ensure arguments satisfy the function's `requires` clause"
                )
            } else {
                c.out_req_unproved.push(fn_node)
            }
        }
        ci += 1
    }
}

fn chk_eval_pred_with_bind(mut c: ChkCtx, pred: i64, bsym: i64, bity: i64, val_e: i64) -> i64 {
    if pred < 0 || bsym <= 0 || val_e < 0 { return REQ_UNKNOWN }
    let saved_sym = c.bind_sym
    let saved_expr = c.bind_expr
    let saved_ity = c.bind_ity
    c.bind_sym = bsym
    c.bind_expr = val_e
    c.bind_ity = bity
    let res = chk_eval_precond(mut c, pred, -1, -1, -1)
    c.bind_sym = saved_sym
    c.bind_expr = saved_expr
    c.bind_ity = saved_ity
    res
}

fn chk_check_int_lit_range_ity(mut c: ChkCtx, ity: i64, val_e: i64, err_st: i64, err_en: i64) {
    if ity == ITY_NONE || val_e < 0 { return }
    let k: i64 = g_n_kind[val_e]
    if k == NK_LIT_INT {
        if ity == ITY_U64 { return }
        let raw: i64 = g_n_i0[val_e]
        var ok = false
        if raw >= 0 {
            if ity == ITY_I8 { ok = raw <= 127 }
            else if ity == ITY_U8 { ok = raw <= 255 }
            else if ity == ITY_I16 { ok = raw <= 32767 }
            else if ity == ITY_U16 { ok = raw <= 65535 }
            else if ity == ITY_I32 { ok = raw <= 2147483647 }
            else if ity == ITY_U32 { ok = raw <= 4294967295 }
            else { ok = true }
        }
        if !ok {
            let vlbl = if raw >= 0 { str.from_i64(raw) } else { "integer" }
            let st: i64 = if g_n_start[val_e] > 0 || g_n_end[val_e] > 0 { g_n_start[val_e] } else { err_st }
            let en: i64 = if g_n_start[val_e] > 0 || g_n_end[val_e] > 0 { g_n_end[val_e] } else { err_en }
            c_diag_error(mut c, 
                "int_literal_overflow",
                str.concat("integer literal `", str.concat(vlbl, str.concat("` is out of range for `", str.concat(chk_ity_label(ity), "`")))),
                st, en,
                "use a value in range or an explicit cast with `as`"
            )
        }
        return
    }
    if k == NK_UNARY && g_n_i0[val_e] == UOP_NEG {
        let inner: i64 = g_n_i1[val_e]
        if inner >= 0 && g_n_kind[inner] == NK_LIT_INT {
            let mag: i64 = g_n_i0[inner]
            if mag == 0 { return }
            var ok = false
            if mag > 0 {
                if ity == ITY_I8 { ok = mag <= 128 }
                else if ity == ITY_I16 { ok = mag <= 32768 }
                else if ity == ITY_I32 { ok = mag <= 2147483648 }
            }
            if !ok {
                let vlbl = if mag > 0 { str.concat("-", str.from_i64(mag)) } else { "negative integer" }
                let st: i64 = if g_n_start[val_e] > 0 || g_n_end[val_e] > 0 { g_n_start[val_e] } else { err_st }
                let en: i64 = if g_n_start[val_e] > 0 || g_n_end[val_e] > 0 { g_n_end[val_e] } else { err_en }
                c_diag_error(mut c, 
                    "int_literal_overflow",
                    str.concat("integer literal `", str.concat(vlbl, str.concat("` is out of range for `", str.concat(chk_ity_label(ity), "`")))),
                    st, en,
                    "use a value in range or an explicit cast with `as`"
                )
            }
        }
        return
    }
    if k == NK_IF {
        let tb: i64 = g_n_i1[val_e]
        if tb >= 0 && g_n_i0[tb] >= 0 { chk_check_int_lit_range_ity(mut c, ity, g_n_i0[tb], err_st, err_en) }
        let eb: i64 = g_n_i2[val_e]
        if eb >= 0 { chk_check_int_lit_range_ity(mut c, ity, eb, err_st, err_en) }
        return
    }
    if k == NK_BLOCK {
        if g_n_i0[val_e] >= 0 { chk_check_int_lit_range_ity(mut c, ity, g_n_i0[val_e], err_st, err_en) }
    }
}

fn chk_check_int_lit_range_ty(mut c: ChkCtx, ty_node: i64, val_e: i64, err_st: i64, err_en: i64) {
    if ty_node < 0 || val_e < 0 { return }
    let t = chk_unwrap_type_alias(mut c, ty_node)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_REF { chk_check_int_lit_range_ty(mut c, g_n_i1[t], val_e, err_st, err_en); return }
    if k == NK_TY_REFINED { chk_check_int_lit_range_ty(mut c, g_n_i0[t], val_e, err_st, err_en); return }
    if k == NK_TY_TUPLE && g_n_kind[val_e] == NK_TUPLE {
        let n = ast_clen(t)
        let m = ast_clen(val_e)
        var i: i64 = 0
        while i < n && i < m {
            chk_check_int_lit_range_ty(mut c, ast_child(t, i), ast_child(val_e, i), err_st, err_en)
            i += 1
        }
        return
    }
    let ity = chk_ity_from_type_node(mut c, t)
    if ity != ITY_NONE {
        chk_check_int_lit_range_ity(mut c, ity, val_e, err_st, err_en)
    }
}

fn chk_check_refinement(mut c: ChkCtx, rty: i64, val_e: i64, site_node: i64, ctx_prefix: str) {
    if rty < 0 || val_e < 0 { return }
    let pred: i64 = g_n_i1[rty]
    if pred < 0 { return }
    c.out_refine_checked.push(rty)
    let bsym: i64 = g_n_sym0[rty]
    let bity: i64 = chk_ity_from_type_node(mut c, g_n_i0[rty])
    var res: i64 = REQ_UNKNOWN
    if g_n_kind[val_e] == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[val_e])
        if idx >= 0 && c.loc_refine[idx] == rty {
            res = REQ_PROVED
        }
    }
    if res == REQ_UNKNOWN {
        res = chk_eval_pred_with_bind(mut c, pred, bsym, bity, val_e)
    }
    if res == REQ_PROVED {
        c.out_proved_refines += 1
    } else if res == REQ_VIOLATED {
        c.out_refine_unproved.push(rty)
        if site_node >= 0 { c.out_refine_unproved.push(site_node) }
        c_diag_error(mut c, 
            "refinement_violated",
            str.concat(ctx_prefix, "value violates refinement type predicate"),
            g_n_start[val_e], g_n_end[val_e],
            "ensure the value satisfies the refinement predicate"
        )
    } else {
        c.out_refine_unproved.push(rty)
        if site_node >= 0 { c.out_refine_unproved.push(site_node) }
    }
}

fn chk_mark_fn_refines_unproved(mut c: ChkCtx, fn_node: i64) {
    if fn_node < 0 || g_n_kind[fn_node] != NK_FN { return }
    let fcl = ast_clen(fn_node)
    var i: i64 = 0
    while i < fcl {
        let ch = ast_child(fn_node, i)
        if g_n_kind[ch] == NK_PARAM {
            let rty = chk_refine_from_type_node(mut c, g_n_i1[ch])
            if rty >= 0 {
                c.out_refine_unproved.push(rty)
                c.out_refine_unproved.push(ch)
            }
        }
        i += 1
    }
}

const CHK_CTX_ASSIGN: i64       = 1
const CHK_CTX_FIELD_ASSIGN: i64 = 2
const CHK_CTX_ARG: i64          = 3
const CHK_CTX_MARG: i64         = 4
const CHK_CTX_FIELD_INIT: i64   = 5

@cold
fn chk_fmt_ctx(kind: i64, s0: i64, s1: i64) -> str {
    if kind == CHK_CTX_ASSIGN {
        return str.concat("assignment to `", str.concat(sym_str(s0), "`: "))
    }
    if kind == CHK_CTX_FIELD_ASSIGN {
        return str.concat("assignment to field `", str.concat(sym_str(s0), "`: "))
    }
    if kind == CHK_CTX_ARG {
        return str.concat("argument type mismatch for `", str.concat(sym_str(s0), "`: "))
    }
    if kind == CHK_CTX_MARG {
        let lbl = if s0 > 0 { str.concat(sym_str(s0), str.concat(".", sym_str(s1))) } else { sym_str(s1) }
        return str.concat("argument type mismatch for `", str.concat(lbl, "`: "))
    }
    if kind == CHK_CTX_FIELD_INIT {
        return str.concat("field `", str.concat(sym_str(s0), str.concat("` of struct `", str.concat(sym_str(s1), "`: "))))
    }
    "type mismatch: "
}

fn chk_check_value_lazy(mut c: ChkCtx, 
    exp_ty: i64, exp_tnode: i64, exp_tup: i64, exp_ity: i64, exp_ty_node: i64,
    act_ty: i64, act_tnode: i64, act_tup: i64, act_ity: i64, val_e: i64,
    site_node: i64, ctx_kind: i64, ctx_s0: i64, ctx_s1: i64, err_st: i64, err_en: i64
) {
    if exp_ty_node >= 0 && g_n_kind[exp_ty_node] == NK_TY_FN && g_n_i1[exp_ty_node] != 0 && val_e >= 0 {
        if g_n_kind[val_e] == NK_CLOSURE {
            let pfx = chk_fmt_ctx(ctx_kind, ctx_s0, ctx_s1)
            c_diag_error(mut c,
                "c_fn_ptr_closure",
                str.concat(pfx, "cannot use a closure where `extern \"C\" fn` is expected"),
                err_st, err_en,
                "pass a top-level function or `0` (null) instead of a closure"
            )
            return
        }
        if g_n_kind[val_e] == NK_LIT_INT && g_n_i0[val_e] == 0 {
            return
        }
    }
    if exp_ty_node >= 0 && g_n_kind[exp_ty_node] == NK_TY_ARRAY && val_e >= 0 {
        let vk = g_n_kind[val_e]
        if vk == NK_LIT_BSTR { return }
        if vk == NK_LIT_INT && g_n_i0[val_e] == 0 { return }
    }
    if exp_ty != TY_ANY && act_ty != TY_ANY {
        if exp_ty != act_ty {
            let pfx = chk_fmt_ctx(ctx_kind, ctx_s0, ctx_s1)
            c_diag_error(mut c, 
                "type_mismatch",
                str.concat(pfx, str.concat("expected `", str.concat(chk_type_label_full(mut c, exp_ty, exp_tnode, exp_tup), str.concat("`, found `", str.concat(chk_type_label_full(mut c, act_ty, act_tnode, act_tup), "`"))))),
                err_st, err_en, ""
            )
            return
        }
        if exp_ty == TY_INT && exp_ity != ITY_NONE && act_ity != ITY_NONE && exp_ity != act_ity {
            let pfx = chk_fmt_ctx(ctx_kind, ctx_s0, ctx_s1)
            c_diag_error(mut c, 
                "type_mismatch",
                str.concat(pfx, str.concat("expected `", str.concat(chk_ity_label(exp_ity), str.concat("`, found `", str.concat(chk_ity_label(act_ity), "`"))))),
                err_st, err_en,
                "use an explicit cast with `as`"
            )
            return
        }
        if exp_ty == TY_NAMED {
            if exp_tnode != TNODE_NONE && act_tnode != TNODE_NONE && !chk_tnodes_same(exp_tnode, act_tnode) {
                let pfx = chk_fmt_ctx(ctx_kind, ctx_s0, ctx_s1)
                c_diag_error(mut c, 
                    "type_mismatch",
                    str.concat(pfx, str.concat("expected `", str.concat(chk_type_label_full(mut c, exp_ty, exp_tnode, exp_tup), str.concat("`, found `", str.concat(chk_type_label_full(mut c, act_ty, act_tnode, act_tup), "`"))))),
                    err_st, err_en, ""
                )
                return
            }
            if exp_tup > 0 && act_tup > 0 && !chk_tup_compat(mut c, exp_tup, act_tup) {
                let pfx = chk_fmt_ctx(ctx_kind, ctx_s0, ctx_s1)
                c_diag_error(mut c, 
                    "type_mismatch",
                    str.concat(pfx, str.concat("expected `", str.concat(chk_tup_label(mut c, exp_tup), str.concat("`, found `", str.concat(chk_tup_label(mut c, act_tup), "`"))))),
                    err_st, err_en, ""
                )
                return
            }
        }
    }
    if val_e >= 0 {
        if exp_ty_node >= 0 {
            chk_check_int_lit_range_ty(mut c, exp_ty_node, val_e, err_st, err_en)
            let rty = chk_refine_from_type_node(mut c, exp_ty_node)
            if rty >= 0 {
                chk_check_refinement(mut c, rty, val_e, site_node, chk_fmt_ctx(ctx_kind, ctx_s0, ctx_s1))
            }
        } else if exp_ity != ITY_NONE {
            chk_check_int_lit_range_ity(mut c, exp_ity, val_e, err_st, err_en)
        }
    }
}

fn chk_check_value_against_type(mut c: ChkCtx, 
    exp_ty: i64, exp_tnode: i64, exp_tup: i64, exp_ity: i64, exp_ty_node: i64,
    act_ty: i64, act_tnode: i64, act_tup: i64, act_ity: i64, val_e: i64,
    site_node: i64, msg_prefix: str, err_st: i64, err_en: i64
) {
    if exp_ty_node >= 0 && g_n_kind[exp_ty_node] == NK_TY_ARRAY && val_e >= 0 {
        let vk = g_n_kind[val_e]
        if vk == NK_LIT_BSTR { return }
        if vk == NK_LIT_INT && g_n_i0[val_e] == 0 { return }
    }
    if exp_ty != TY_ANY && act_ty != TY_ANY {
        if exp_ty != act_ty {
            c_diag_error(mut c, 
                "type_mismatch",
                str.concat(msg_prefix, str.concat("expected `", str.concat(chk_type_label_full(mut c, exp_ty, exp_tnode, exp_tup), str.concat("`, found `", str.concat(chk_type_label_full(mut c, act_ty, act_tnode, act_tup), "`"))))),
                err_st, err_en, ""
            )
            return
        }
        if exp_ty == TY_INT && exp_ity != ITY_NONE && act_ity != ITY_NONE && exp_ity != act_ity {
            c_diag_error(mut c, 
                "type_mismatch",
                str.concat(msg_prefix, str.concat("expected `", str.concat(chk_ity_label(exp_ity), str.concat("`, found `", str.concat(chk_ity_label(act_ity), "`"))))),
                err_st, err_en,
                "use an explicit cast with `as`"
            )
            return
        }
        if exp_ty == TY_NAMED {
            if exp_tnode != TNODE_NONE && act_tnode != TNODE_NONE && !chk_tnodes_same(exp_tnode, act_tnode) {
                c_diag_error(mut c, 
                    "type_mismatch",
                    str.concat(msg_prefix, str.concat("expected `", str.concat(chk_type_label_full(mut c, exp_ty, exp_tnode, exp_tup), str.concat("`, found `", str.concat(chk_type_label_full(mut c, act_ty, act_tnode, act_tup), "`"))))),
                    err_st, err_en, ""
                )
                return
            }
            if exp_tup > 0 && act_tup > 0 && !chk_tup_compat(mut c, exp_tup, act_tup) {
                c_diag_error(mut c, 
                    "type_mismatch",
                    str.concat(msg_prefix, str.concat("expected `", str.concat(chk_tup_label(mut c, exp_tup), str.concat("`, found `", str.concat(chk_tup_label(mut c, act_tup), "`"))))),
                    err_st, err_en, ""
                )
                return
            }
        }
    }
    if val_e >= 0 {
        if exp_ty_node >= 0 {
            chk_check_int_lit_range_ty(mut c, exp_ty_node, val_e, err_st, err_en)
            let rty = chk_refine_from_type_node(mut c, exp_ty_node)
            if rty >= 0 {
                chk_check_refinement(mut c, rty, val_e, site_node, msg_prefix)
            }
        } else if exp_ity != ITY_NONE {
            chk_check_int_lit_range_ity(mut c, exp_ity, val_e, err_st, err_en)
        }
    }
}

fn chk_check_variant_call(mut c: ChkCtx, en_node: i64, vnode: i64, call_e: i64, label: str) {
    let expected: i64 = g_n_i0[vnode]
    let nargs = ast_clen(call_e)
    if nargs != expected {
        c_diag_error(mut c, 
            "arity_mismatch",
            str.concat("enum variant `", str.concat(label, str.concat("` expects ", str.concat(str.from_i64(expected), str.concat(" argument(s), got ", str.from_i64(nargs)))))),
            g_n_start[call_e], g_n_end[call_e], ""
        )
    }
    let nf = ast_clen(vnode)
    var vprov: i64 = 0
    var varena: i64 = if c.cur_arena_depth > 0 && expected > 0 { c.cur_arena_depth } else { 0 }
    var i: i64 = 0
    while i < nargs {
        let arg = ast_child(call_e, i)
        let aval: i64 = g_n_i0[arg]
        let aty = check_expr(mut c, aval, false)
        let atnode = c.last_tnode
        let atup = c.last_tup
        let aity = c.last_ity
        let aprov = c.last_prov
        let aarena = c.last_arena
        if aprov != 0 { vprov = prov_union(mut c, vprov, aprov) }
        if aarena > varena { varena = aarena }
        if i < nf {
            let fnode = ast_child(vnode, i)
            let fty: i64 = g_n_i0[fnode]
            chk_check_value_against_type(mut c, 
                chk_ty_from_type_node(mut c, fty), chk_tnode_from_type_node(mut c, fty),
                chk_tup_from_type_node(mut c, fty), chk_ity_from_type_node(mut c, fty), fty,
                aty, atnode, atup, aity, aval, arg,
                str.concat("payload argument type mismatch for `", str.concat(label, "`: ")),
                g_n_start[aval], g_n_end[aval]
            )
        }
        i += 1
    }
    c.last_prov = vprov
    c.last_arena = varena
}

fn chk_pat_is_irrefutable(mut c: ChkCtx, pat: i64) -> bool {
    if pat < 0 { return true }
    let pk: i64 = g_n_kind[pat]
    if pk == NK_PAT_WILD { return true }
    if pk == NK_PAT_IDENT {
        let sym: i64 = g_n_sym0[pat]
        if sym == SYM_UNDERSCORE { return true }
        let id = c_resolve_local_sym(mut c, c.cur_mod, sym)
        if id >= 0 && g_n_kind[id] == NK_CONST { return false }
        if mod_resolve_variant_sym(c.cur_mod, sym) >= 0 { return false }
        return true
    }
    if pk == NK_PAT_TUPLE {
        let n = ast_clen(pat)
        var i: i64 = 0
        while i < n {
            if !chk_pat_is_irrefutable(mut c, ast_child(pat, i)) { return false }
            i += 1
        }
        return true
    }
    false
}

fn chk_mark_enum_pat(mut c: ChkCtx, pat: i64, en_node: i64, mut covered: Vec) -> bool {
    if pat < 0 { return false }
    let pk: i64 = g_n_kind[pat]
    if pk == NK_PAT_WILD { return true }
    if pk == NK_PAT_OR {
        let n = ast_clen(pat)
        var i: i64 = 0
        var catch_all = false
        while i < n {
            if chk_mark_enum_pat(mut c, ast_child(pat, i), en_node, mut covered) { catch_all = true }
            i += 1
        }
        return catch_all
    }
    if pk == NK_PAT_IDENT {
        let sym: i64 = g_n_sym0[pat]
        if sym == SYM_UNDERSCORE { return true }
        let id = c_resolve_local_sym(mut c, c.cur_mod, sym)
        if id >= 0 && g_n_kind[id] == NK_CONST { return false }
        let nv = ast_clen(en_node)
        var vi: i64 = 0
        while vi < nv {
            if g_n_sym0[ast_child(en_node, vi)] == sym {
                covered[vi] = 1
                return false
            }
            vi += 1
        }
        if mod_resolve_variant_sym(c.cur_mod, sym) >= 0 { return false }
        return true
    }
    if pk == NK_PAT_VARIANT {
        let vsym: i64 = g_n_sym0[pat]
        let full_sym: i64 = g_n_sym1[pat]
        if full_sym != vsym && full_sym > 0 {
            let full = c_sym_str(c, full_sym)
            let d1 = str.find(full, ".")
            if d1 > 0 {
                let seg0 = c_lookup_sym(str.slice(full, 0, d1))
                let rest = str.slice(full, d1 + 1, str.len(full))
                let d2 = str.find(rest, ".")
                var pat_en: i64 = -1
                if d2 > 0 {
                    let tmod = mod_resolve_alias_sym(c.cur_mod, seg0)
                    if tmod >= 0 {
                        let m = c_resolve_member_sym(mut c, tmod, c_lookup_sym(str.slice(rest, 0, d2)))
                        if m >= 0 && g_n_kind[m] == NK_ENUM { pat_en = m }
                    }
                } else {
                    let m = c_resolve_local_sym(mut c, c.cur_mod, seg0)
                    if m >= 0 && g_n_kind[m] == NK_ENUM { pat_en = m }
                }
                if pat_en >= 0 && pat_en != en_node { return false }
            }
        }
        let nsub = ast_clen(pat)
        var si: i64 = 0
        while si < nsub {
            if !chk_pat_is_irrefutable(mut c, ast_child(pat, si)) { return false }
            si += 1
        }
        let nv = ast_clen(en_node)
        var vi: i64 = 0
        while vi < nv {
            if g_n_sym0[ast_child(en_node, vi)] == vsym {
                covered[vi] = 1
                return false
            }
            vi += 1
        }
    }
    false
}

fn chk_check_enum_exhaustiveness(mut c: ChkCtx, match_e: i64, en_node: i64) {
    let nv = ast_clen(en_node)
    if nv <= 0 { return }
    var covered = Vec.with_capacity(nv)
    var vi: i64 = 0
    while vi < nv { covered.push(0); vi += 1 }
    let narms = ast_clen(match_e)
    var ai: i64 = 0
    var has_catch_all = false
    while ai < narms {
        let arm = ast_child(match_e, ai)
        if g_n_i1[arm] < 0 {
            if chk_mark_enum_pat(mut c, g_n_i0[arm], en_node, mut covered) {
                has_catch_all = true
                break
            }
        }
        ai += 1
    }
    if has_catch_all { return }
    var sb = StringBuilder.with_capacity(64)
    var missing: i64 = 0
    let ename = c_sym_str(c, g_n_sym0[en_node])
    vi = 0
    while vi < nv {
        if covered[vi] == 0 {
            if missing > 0 { sb.push_str(", ") }
            sb.push_byte(96)
            sb.push_str(ename)
            sb.push_byte(46)
            sb.push_str(c_sym_str(c, g_n_sym0[ast_child(en_node, vi)]))
            sb.push_byte(96)
            missing += 1
        }
        vi += 1
    }
    if missing > 0 {
        c_diag_error(mut c, 
            "non_exhaustive_match",
            str.concat("non-exhaustive `match` on enum `", str.concat(ename, str.concat("`: missing variant(s) ", sb.finish()))),
            g_n_start[match_e], g_n_end[match_e],
            "cover all enum variants or add a wildcard `_` arm"
        )
    }
}

fn chk_check_fn_ensures(mut c: ChkCtx, rv: i64, st: i64, en: i64) {
    if c.cur_fn_has_ens == 0 || c.cur_fn_node < 0 { return }
    if rv < 0 {
        c.out_ens_unproved.push(c.cur_fn_node)
        return
    }
    let fcl = ast_clen(c.cur_fn_node)
    var ci: i64 = 0
    while ci < fcl {
        let ch = ast_child(c.cur_fn_node, ci)
        if g_n_kind[ch] == NK_CLAUSE_ENS {
            let res = chk_eval_pred_with_bind(mut c, g_n_i0[ch], CS_RESULT, c.cur_fn_ret_ity, rv)
            if res == REQ_VIOLATED {
                c.out_ens_unproved.push(c.cur_fn_node)
                c_diag_error(mut c, 
                    "postcondition_violated",
                    str.concat("return value in `", str.concat(c_sym_str(c, g_n_sym0[c.cur_fn_node]), "` violates `ensures` postcondition")),
                    st, en,
                    "ensure every return path satisfies the function's `ensures` clause"
                )
            } else if res == REQ_UNKNOWN {
                c.out_ens_unproved.push(c.cur_fn_node)
            }
        }
        ci += 1
    }
}

// ---------------------------------------------------------------------------
// Statement & Expression Checking (Single-Pass Bottom-Up Type Propagation!)
// ---------------------------------------------------------------------------
fn check_block_with_void(mut c: ChkCtx, blk: i64, discard_tail: bool) -> i64 {
    let is_tail = c.checking_tail
    let in_ret = c.in_ret_pos
    if is_tail != 0 { c.checking_tail = 0 }
    if in_ret != 0 { c.in_ret_pos = 0 }
    c.last_tn = 0
    c.last_tnode = 0
    c.last_tup = 0
    c.last_ity = 0
    c.last_prov = 0
    c.last_arena = 0
    c.last_is_ref_val = 0
    c.last_is_mut = 0
    if blk < 0 { return TY_ANY }
    let mark = c.loc_flags.len()
    c.cur_blk_depth += 1
    let n = ast_clen(blk)
    var i: i64 = 0
    while i < n {
        check_stmt(mut c, ast_child(blk, i))
        i += 1
    }
    var tail_ty: i64 = TY_ANY
    var tail_tn: i64 = 0
    var tail_tnode: i64 = 0
    var tail_tup: i64 = 0
    var tail_ity: i64 = 0
    var tail_prov: i64 = 0
    var tail_arena: i64 = 0
    var tail_is_ref: i64 = 0
    var tail_is_mut: i64 = 0
    let tail: i64 = g_n_i0[blk]
    if tail >= 0 {
        c.checking_tail = is_tail
        c.in_ret_pos = if !discard_tail { in_ret } else { 0 }
        tail_ty = check_expr(mut c, tail, discard_tail)
        c.checking_tail = 0
        c.in_ret_pos = 0
        tail_tn = c.last_tn
        tail_tnode = c.last_tnode
        tail_tup = c.last_tup
        tail_ity = c.last_ity
        tail_prov = c.last_prov
        tail_arena = c.last_arena
        tail_is_ref = c.last_is_ref_val
        tail_is_mut = c.last_is_mut
        if !discard_tail && tail_prov != 0 {
            tail_prov = prov_escape_inner_locals(mut c, tail_prov, mark)
        }
    }
    c.cur_blk_depth -= 1
    loc_truncate(mut c, mark)
    c.last_tn = tail_tn
    c.last_tnode = tail_tnode
    c.last_tup = tail_tup
    c.last_ity = tail_ity
    c.last_prov = tail_prov
    c.last_arena = tail_arena
    c.last_is_ref_val = tail_is_ref
    c.last_is_mut = tail_is_mut
    tail_ty
}

@inline
fn check_block(mut c: ChkCtx, blk: i64) -> i64 {
    check_block_with_void(mut c, blk, false)
}

fn chk_init_dbm_flags(mut c: ChkCtx, val_e: i64, var_ty: i64, var_ity: i64, base_fl: i64) -> i64 {
    c.init_cval = 0
    if var_ty != TY_INT && var_ty != TY_ANY { return base_fl }
    var fl: i64 = base_fl
    if var_ity == ITY_U8 || var_ity == ITY_U16 || var_ity == ITY_U32 {
        fl = fl | LF_NONNEG
    }
    if val_e < 0 { return fl }
    let vk: i64 = g_n_kind[val_e]
    if vk == NK_LIT_INT || (vk == NK_UNARY && g_n_i0[val_e] == UOP_NEG) || vk == NK_CAST {
        let cv = chk_eval_req_int(mut c, val_e, -1, -1, -1, 0)
        if c.ce_ok != 0 && chk_ity_val_fits(cv, c.ce_ity, c.ce_untyped, var_ity) {
            let nv = chk_ity_narrow(cv, var_ity)
            c.init_cval = nv
            fl = fl | LF_HAS_CONST
            if var_ity == ITY_U64 {
                if nv == 0 { fl = fl | LF_NONNEG }
                else if nv > 0 { fl = fl | LF_NONNEG | LF_POS | LF_NONZERO }
                else { fl = fl | LF_NONZERO }
            } else {
                if nv > 0 { fl = fl | LF_NONNEG | LF_POS | LF_NONZERO }
                else if nv == 0 { fl = fl | LF_NONNEG }
                else { fl = fl | LF_NONZERO }
                if var_ity == ITY_NONE && nv >= 0 && nv <= SAFE_IDX_MAX { fl = fl | LF_SAFE_IDX }
            }
            return fl
        }
        if vk == NK_CAST {
            let cfl = chk_req_expr_flags(mut c, val_e, 0)
            let city = chk_infer_req_ity(mut c, val_e, -1, 0)
            fl = fl | chk_adapt_flags_for_ity(cfl, city, var_ity)
        }
        return fl
    }
    if vk == NK_PATH {
        let sidx = loc_find_sym(mut c, g_n_sym0[val_e])
        if dbm_is_int_loc(mut c, sidx) {
            let sfl = c.loc_flags[sidx]
            let sity = c.loc_ity[sidx]
            if (sfl & LF_HAS_CONST) != 0 && chk_ity_val_fits(c.loc_const[sidx], sity, 0, var_ity) {
                let nv = chk_ity_narrow(c.loc_const[sidx], var_ity)
                c.init_cval = nv
                fl = fl | LF_HAS_CONST
                if var_ity == ITY_U64 {
                    if nv == 0 { fl = fl | LF_NONNEG }
                    else if nv > 0 { fl = fl | LF_NONNEG | LF_POS | LF_NONZERO }
                    else { fl = fl | LF_NONZERO }
                } else {
                    if nv > 0 { fl = fl | LF_NONNEG | LF_POS | LF_NONZERO }
                    else if nv == 0 { fl = fl | LF_NONNEG }
                    else { fl = fl | LF_NONZERO }
                    if var_ity == ITY_NONE && nv >= 0 && nv <= SAFE_IDX_MAX { fl = fl | LF_SAFE_IDX }
                }
                return fl
            }
            fl = fl | chk_adapt_flags_for_ity(sfl & (LF_NONNEG | LF_POS | LF_NONZERO), sity, var_ity)
            if var_ity == ITY_NONE && sity == ITY_NONE && (sfl & LF_SAFE_IDX) != 0 {
                fl = fl | LF_SAFE_IDX
            }
        }
        return fl
    }
    if vk == NK_METHOD_CALL && g_n_sym0[val_e] == SYM_LEN && chk_is_builtin_len_call(mut c, val_e) {
        if var_ity == ITY_NONE { fl = fl | LF_NONNEG | LF_SAFE_IDX }
        else if var_ity == ITY_U64 { fl = fl | LF_NONNEG }
        return fl
    }
    fl
}

fn check_stmt(mut c: ChkCtx, st_id: i64) {
    if st_id < 0 { return }
    let k: i64 = g_n_kind[st_id]
    if k == NK_STMT_EXPR {
        let _ = check_expr(mut c, g_n_i0[st_id], true)
        return
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        let init_e: i64 = g_n_i1[st_id]
        var init_ty: i64 = TY_ANY
        var init_tn: i64 = 0
        var init_tnode: i64 = 0
        var init_tup: i64 = 0
        var init_ity: i64 = 0
        var init_prov: i64 = 0
        var init_arena: i64 = 0
        var init_is_ref_val: i64 = 0
        if init_e >= 0 {
            init_ty = check_expr(mut c, init_e, false)
            init_tn = c.last_tn
            init_tnode = c.last_tnode
            init_tup = c.last_tup
            init_ity = c.last_ity
            init_prov = c.last_prov
            init_arena = c.last_arena
            init_is_ref_val = c.last_is_ref_val
        }

        let bsym: i64 = g_n_sym0[st_id]
        let is_ref: i64 = g_n_i2[st_id]
        let ty_node: i64 = g_n_i0[st_id]
        if ty_node >= 0 { check_type_node(mut c, ty_node) }
        var fl: i64 = 0
        if k == NK_STMT_VAR { fl = fl | LF_MUT }
        let decl_is_ref = is_ref != 0 || (ty_node >= 0 && g_n_kind[ty_node] == NK_TY_REF)
        if decl_is_ref { fl = fl | LF_REF }

        let decl_ty = chk_ty_from_type_node(mut c, ty_node)
        let decl_tnode = chk_tnode_from_type_node(mut c, ty_node)
        let decl_tup = chk_tup_from_type_node(mut c, ty_node)
        let decl_ity = chk_ity_from_type_node(mut c, ty_node)
        let decl_refine = chk_refine_from_type_node(mut c, ty_node)
        if ty_node >= 0 {
            chk_check_value_against_type(mut c, 
                decl_ty, decl_tnode, decl_tup, decl_ity, ty_node,
                init_ty, init_tnode, init_tup, init_ity, init_e, st_id,
                "type mismatch: ", g_n_start[st_id], g_n_end[st_id]
            )
        }
        let final_ty = if decl_ty != TY_ANY { decl_ty } else { init_ty }
        var final_tn = chk_tname_from_type_node(mut c, ty_node)
        if final_tn == 0 { final_tn = init_tn }
        var final_tnode = if decl_tnode != TNODE_NONE { decl_tnode } else { init_tnode }
        let final_tup = if decl_tup > 0 { decl_tup } else { init_tup }
        let final_ity = if decl_ity != ITY_NONE { decl_ity } else { init_ity }

        var prov: i64 = 0
        var len_of: i64 = 0
        var cval: i64 = 0
        if init_e >= 0 {
            fl = chk_init_dbm_flags(mut c, init_e, final_ty, final_ity, fl)
            cval = c.init_cval
            if final_ity != ITY_U64 && !chk_ity_is_narrow(final_ity) {
                len_of = expr_len_of_vec(mut c, init_e)
            }
            if decl_is_ref {
                check_active_borrows(mut c, init_e, k == NK_STMT_LET, g_n_start[st_id], g_n_end[st_id])
                prov = chk_arg_borrow_origin(mut c, init_e, init_prov)
            }
        }
        if final_tn == 0 && init_e >= 0 && g_n_kind[init_e] == NK_METHOD_CALL && chk_is_vec_init(init_e) {
            final_tn = SYM_VEC
            if final_tnode == TNODE_NONE { final_tnode = 0 - SYM_VEC - 100 }
        }
        if !decl_is_ref && init_e >= 0 &&
            (chk_is_noncopy_type(final_ty, final_tn, final_tnode, final_tup) || final_ty == TY_FN ||
             (final_ty == TY_ANY && init_prov != 0))
        {
            if init_prov != 0 {
                prov = init_prov
                fl = fl | LF_BORROWED
            } else if init_is_ref_val != 0 {
                fl = fl | LF_BORROWED
            } else if g_n_kind[init_e] == NK_PATH {
                let sidx = loc_find_sym(mut c, g_n_sym0[init_e])
                if sidx >= 0 && ((c.loc_flags[sidx] & LF_OWNED_VAL) != 0 || (c.loc_flags[sidx] & LF_TAKE_PARAM) != 0) {
                    if chk_is_droppable_type(c.loc_ty[sidx], c.loc_tname[sidx], c.loc_tnode[sidx]) ||
                        c.loc_ty[sidx] == TY_STR || c.loc_arena_src[sidx] > 0
                    {
                        // Aliasing a droppable/heap-str/arena local (`let t = s` without `take`) borrows `s`
                        prov = sidx + 1
                        fl = fl | LF_BORROWED
                    }
                }
            } else if g_n_kind[init_e] == NK_FIELD_ACCESS {
                let rsym = root_place_sym(init_e)
                let ridx = if rsym > 0 { loc_find_sym(mut c, rsym) } else { -1 }
                if ridx >= 0 && (c.loc_flags[ridx] & LF_OWNED_VAL) != 0 &&
                    chk_is_droppable_type(c.loc_ty[ridx], c.loc_tname[ridx], c.loc_tnode[ridx])
                {
                    prov = ridx + 1
                    fl = fl | LF_BORROWED
                }
            } else if !chk_expr_is_static_str(init_e) {
                fl = fl | LF_OWNED_VAL
            }
        }
        let pat_node: i64 = g_n_i3[st_id]
        if pat_node >= 0 && g_n_kind[pat_node] == NK_PAT_TUPLE {
            bind_tuple_pat_locals(mut c, pat_node, final_tup, k == NK_STMT_VAR)
        } else if bsym > 0 {
            loc_push_full(mut c, bsym, fl, prov, 0, len_of, cval, final_ty, final_tn, final_tnode, final_tup, final_ity, decl_refine)
            let lidx = c.loc_flags.len() - 1
            if init_arena > 0 { c.loc_arena_src[lidx] = init_arena }
            else if c.cur_arena_depth > 0 && chk_is_arena_alloc_type(final_ty, final_tn, final_tnode, final_tup) && init_e >= 0 && g_n_kind[init_e] != NK_PATH {
                c.loc_arena_src[lidx] = c.cur_arena_depth
            }
            if decl_refine >= 0 {
                apply_dbm_guard_subst(mut c, g_n_i1[decl_refine], g_n_sym0[decl_refine], bsym)
            }
            if final_tn == SYM_VEC {
                var ve_ty = chk_vec_elem_ty_from_type(mut c, ty_node)
                if ve_ty == TY_ANY { ve_ty = chk_vec_elem_ty_from_init(mut c, init_e) }
                c.loc_velem[lidx] = ve_ty
                if ve_ty != TY_ANY { c.fn_has_velem = 1 }
                else if ty_node < 0 { c.loc_stmt_id[lidx] = st_id }
            }
            if (fl & LF_REF) != 0 && init_e >= 0 {
                var bprojs: i64 = 0
                let ik2: i64 = g_n_kind[init_e]
                if ik2 == NK_CALL || ik2 == NK_METHOD_CALL {
                    bprojs = prov_to_borrow_projs(mut c, prov)
                } else {
                    bprojs = collect_ref_borrow_projs(mut c, init_e)
                    if bprojs == 0 && prov != 0 { bprojs = prov_to_borrow_projs(mut c, prov) }
                }
                let de: i64 = g_n_end[st_id]
                let lu = find_last_use_after(c.cur_fn_body, bsym, de)
                c.loc_borrow[lidx] = bprojs
                c.loc_decl_end[lidx] = de
                c.loc_last_use[lidx] = lu
            }
        }
        return
    }
    if k == NK_STMT_DEFER {
        let _ = check_expr(mut c, g_n_i0[st_id], true)
        return
    }
    if k == NK_STMT_CHECK {
        let cond: i64 = g_n_i0[st_id]
        let else_e: i64 = g_n_i1[st_id]
        let _ = check_expr(mut c, cond, false)
        let nloc = c.loc_flags.len()
        let smark = c.snap_fl.len()
        var si: i64 = 0
        while si < nloc {
            c.snap_fl.push(c.loc_flags[si])
            c.snap_lt.push(c.loc_lt_len[si])
            c.snap_hr.push(c.loc_headroom[si])
            c.snap_lo.push(c.loc_len_of[si])
            c.snap_cv.push(c.loc_const[si])
            si += 1
        }
        apply_dbm_neg_guard(mut c, cond)
        let _ = check_expr(mut c, else_e, false)
        if expr_always_exits(else_e) {
            si = 0
            while si < nloc {
                let pi = smark + si
                c.loc_flags[si] = c.snap_fl[pi]
                c.loc_lt_len[si] = c.snap_lt[pi]
                c.loc_headroom[si] = c.snap_hr[pi]
                c.loc_len_of[si] = c.snap_lo[pi]
                c.loc_const[si] = c.snap_cv[pi]
                si += 1
            }
            apply_dbm_guard(mut c, cond)
        } else {
            // Non-diverging `check cond else { ... }` falls through: join DBM states!
            si = 0
            while si < nloc {
                let efl: i64 = c.loc_flags[si]
                let pfl: i64 = c.snap_fl[smark + si]
                var joined_dbm = (pfl & efl) & LF_DBM_MASK
                if (joined_dbm & LF_HAS_CONST) != 0 && c.snap_cv[smark + si] != c.loc_const[si] {
                    joined_dbm = joined_dbm & ~LF_HAS_CONST
                }
                c.loc_flags[si] = (pfl & ~LF_DBM_MASK) | ((pfl | efl) & LF_MOVED) | joined_dbm
                if !dbm_id_eq(mut c, c.snap_lt[smark + si], c.loc_lt_len[si]) {
                    c.loc_lt_len[si] = 0
                    c.loc_headroom[si] = 0
                } else if c.snap_hr[smark + si] < c.loc_headroom[si] {
                    c.loc_headroom[si] = c.snap_hr[smark + si]
                }
                if !dbm_id_eq(mut c, c.snap_lo[smark + si], c.loc_len_of[si]) { c.loc_len_of[si] = 0 }
                si += 1
            }
        }
        c.snap_fl.set_len(smark)
        c.snap_lt.set_len(smark)
        c.snap_hr.set_len(smark)
        c.snap_lo.set_len(smark)
        c.snap_cv.set_len(smark)
        return
    }
    if k == NK_STMT_ASSERT {
        let cond: i64 = g_n_i0[st_id]
        let _ = check_expr(mut c, cond, false)
        let msg: i64 = g_n_i1[st_id]
        if msg >= 0 { let _ = check_expr(mut c, msg, false) }
        apply_dbm_guard(mut c, cond)
        return
    }
}

fn check_view_node(mut c: ChkCtx, vn: i64, is_html: bool) {
    if vn < 0 { return }
    let k: i64 = g_n_kind[vn]
    if k == NK_VNODE_ELEM {
        let nattr: i64 = g_n_i0[vn]
        let total = ast_clen(vn)
        if is_html && total > nattr {
            let tag = ast_str0(vn)
            if is_void_html_tag(tag) {
                c_diag_error(mut c, 
                    "void_html_children",
                    str.concat("HTML void element `<", str.concat(tag, ">` cannot have child nodes")),
                    g_n_start[vn], g_n_end[vn],
                    "remove the `{ ... }` body on void elements"
                )
            }
        }
        var i: i64 = 0
        while i < nattr {
            let attr = ast_child(vn, i)
            let av: i64 = g_n_i0[attr]
            if av >= 0 { let _ = check_expr(mut c, av, false) }
            i += 1
        }
        while i < total {
            check_view_node(mut c, ast_child(vn, i), is_html)
            i += 1
        }
        return
    }
    if k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP || k == NK_VNODE_CODE {
        let _ = check_expr(mut c, g_n_i0[vn], false)
        return
    }
    if k == NK_VNODE_IF {
        let _ = check_expr(mut c, g_n_i0[vn], false)
        let total = ast_clen(vn)
        var i: i64 = 0
        while i < total {
            check_view_node(mut c, ast_child(vn, i), is_html)
            i += 1
        }
        return
    }
    if k == NK_VNODE_FOR {
        let _ = check_expr(mut c, g_n_i0[vn], false)
        let mark = c.loc_flags.len()
        loc_push(mut c, g_n_sym0[vn], LF_NONNEG, 0, 0, 0, 0)
        let total = ast_clen(vn)
        var i: i64 = 0
        while i < total {
            check_view_node(mut c, ast_child(vn, i), is_html)
            i += 1
        }
        loc_truncate(mut c, mark)
        return
    }
    if k == NK_VNODE_STMT {
        check_stmt(mut c, g_n_i0[vn])
        return
    }
}

fn check_effect_requirement(mut c: ChkCtx, eff_sym: i64, who: str, st: i64, en: i64) {
    if !has_effect_in_scope(mut c, eff_sym) {
        let eff = c_sym_str(c, eff_sym)
        c_diag_error(mut c, 
            "unhandled_effect",
            str.concat("calling `", str.concat(who, str.concat("` requires effect `", str.concat(eff, "`, which is not in scope")))),
            st, en,
            str.concat("add `with ", str.concat(eff, "` to this function or handle it in a `with ... { ... }` block"))
        )
    }
}

fn check_builtin_effect_call_sym(mut c: ChkCtx, rsym: i64, msym: i64, st: i64, en: i64) {
    if rsym == SYM_FS {
        if msym == CS_FS_READ_TEXT || msym == CS_FS_READ_BYTES {
            check_effect_requirement(mut c, CS_FS_READ, str.concat("fs.", c_sym_str(c, msym)), st, en)
        } else if msym == CS_FS_WRITE_TEXT || msym == CS_FS_WRITE_BYTES {
            check_effect_requirement(mut c, CS_FS_WRITE, str.concat("fs.", c_sym_str(c, msym)), st, en)
        }
    } else if rsym == CS_CLOCK && msym == CS_CLOCK_NOW {
        check_effect_requirement(mut c, CS_CLOCK, "Clock.now", st, en)
    } else if (msym == CS_NET_GET || msym == CS_NET_POST) && str.eq(c_sym_str(c, rsym), "net") {
        check_effect_requirement(mut c, CS_NET_HTTP, str.concat("net.", c_sym_str(c, msym)), st, en)
    }
}

fn check_expr(mut c: ChkCtx, e: i64, discarded: bool) -> i64 {
    if c.checking_tail == 0 && c.in_ret_pos == 0 { return check_expr_inner(mut c, e, discarded) }
    let k: i64 = if e >= 0 { g_n_kind[e] } else { 0 }
    if k == NK_BLOCK || k == NK_IF || k == NK_MATCH {
        return check_expr_inner(mut c, e, discarded)
    }
    let was_tail = c.checking_tail
    let was_ret = c.in_ret_pos
    c.checking_tail = 0
    c.in_ret_pos = 0
    let ty = check_expr_inner(mut c, e, discarded)
    if e >= 0 && k != NK_RETURN && k != NK_THROW && k != NK_BECOME && k != NK_BREAK && k != NK_CONTINUE {
        if was_ret != 0 && c.cur_fn_ret_is_ref != 0 {
            c.last_prov = chk_arg_borrow_origin(mut c, e, c.last_prov)
            if c.cur_fn_ret_is_mut_ref != 0 && c.last_is_mut == 0 {
                let rs = root_place_sym(e)
                let ridx = if rs > 0 { loc_find_sym(mut c, rs) } else { -1 }
                if ridx >= 0 && (c.loc_flags[ridx] & LF_MUT) == 0 {
                    c_diag_error(mut c, 
                        "cannot_mutate_ref",
                        str.concat("cannot return immutable binding `", str.concat(c_sym_str(c, rs), "` as `ref mut`")),
                        g_n_start[e], g_n_end[e],
                        "declare the source `mut` or return an immutable `ref`"
                    )
                    c.last_is_mut = 1
                }
            }
        }
        if was_tail != 0 {
            if c.cur_fn_ret_refine >= 0 {
                chk_check_refinement(mut c, c.cur_fn_ret_refine, e, c.cur_fn_node, "return value: ")
            }
            if c.cur_fn_has_ens != 0 {
                chk_check_fn_ensures(mut c, e, g_n_start[e], g_n_end[e])
            }
        }
    }
    ty
}

fn check_expr_inner(mut c: ChkCtx, e: i64, discarded: bool) -> i64 {
    c.last_tn = 0
    c.last_tnode = 0
    c.last_tup = 0
    c.last_ity = 0
    c.last_field_ty = -1
    c.last_prov = 0
    c.last_arena = 0
    c.last_is_ref_val = 0
    c.last_is_mut = 0
    if e < 0 { return TY_ANY }
    let k: i64 = g_n_kind[e]

    // Fast literal returns (no recursion, no allocations!)
    if k == NK_LIT_INT {
        let sf: i64 = g_n_sym1[e]
        if sf > 0 {
            let sity = chk_ity_from_sym(sf)
            if sity != ITY_NONE {
                chk_check_int_lit_range_ity(mut c, sity, e, g_n_start[e], g_n_end[e])
                c.last_ity = sity
            }
        }
        return TY_INT
    }
    if k == NK_LIT_CHAR || k == NK_LIT_BYTE { return TY_INT }
    if k == NK_LIT_STR || k == NK_LIT_CSTR { return TY_STR }
    if k == NK_LIT_BOOL { return TY_BOOL }
    if k == NK_LIT_FLOAT { return TY_FLOAT }
    if k == NK_LIT_BSTR {
        c.last_tn = SYM_BYTES
        c.last_tnode = 0 - SYM_BYTES - 100
        return TY_NAMED
    }

    if k == NK_PATH {
        let nsym: i64 = g_n_sym0[e]
        let idx = loc_find_sym(mut c, nsym)
        if idx >= 0 {
            let fl: i64 = c.loc_flags[idx]
            if (fl & LF_MOVED) != 0 {
                c_diag_error(mut c, "use_after_move", str.concat("use of moved value `", str.concat(c_sym_str(c, nsym), "`")), g_n_start[e], g_n_end[e], "")
            }
            let lty: i64 = c.loc_ty[idx]
            let ltn: i64 = c.loc_tname[idx]
            let ltnode: i64 = c.loc_tnode[idx]
            let ltup: i64 = c.loc_tup[idx]
            c.last_tn = ltn
            c.last_tnode = ltnode
            c.last_tup = ltup
            c.last_ity = c.loc_ity[idx]
            c.last_arena = c.loc_arena_src[idx]
            c.last_is_mut = if (fl & LF_MUT) != 0 { 1 } else { 0 }
            if (fl & LF_REF) != 0 {
                c.last_is_ref_val = 1
                c.last_prov = if c.loc_prov[idx] != 0 { c.loc_prov[idx] } else { idx + 1 }
            } else if c.loc_prov[idx] != 0 {
                c.last_prov = c.loc_prov[idx]
                if (fl & LF_BORROWED) != 0 { c.last_is_ref_val = 1 }
            } else if (fl & LF_PARAM) != 0 && (fl & LF_TAKE_PARAM) == 0 && chk_is_noncopy_type(lty, ltn, ltnode, ltup) {
                c.last_prov = idx + 1
            }
            return lty
        }
        let sym = c_resolve_local_sym(mut c, c.cur_mod, nsym)
        if sym >= 0 {
            let sk: i64 = g_n_kind[sym]
            if sk == NK_FN {
                if (g_n_i0[sym] & FN_HAS_REQ) != 0 { c.out_req_unproved.push(sym) }
                chk_mark_fn_refines_unproved(mut c, sym)
                return TY_FN
            }
            if sk == NK_CONST || sk == NK_STATIC {
                let gk = (c.res_mod << 32) | (c.res_sym & 0xFFFFFFFF)
                let gty = g_global_ty.get_or(gk, TY_ANY)
                let gtn = g_global_tn.get_or(gk, 0)
                let gtnode = g_global_tnode.get_or(gk, 0)
                c.last_tn = gtn
                c.last_tnode = gtnode
                c.last_tup = g_global_tup.get_or(gk, 0)
                c.last_ity = g_global_ity.get_or(gk, 0)
                if sk == NK_STATIC && chk_is_droppable_type(gty, gtn, gtnode) {
                    c.last_prov = PROV_STATIC_OWN
                }
                if sk == NK_STATIC && g_n_i2[sym] != 0 { c.last_is_mut = 1 }
                return gty
            }
            return TY_ANY
        }
        if mod_resolve_alias_sym(c.cur_mod, nsym) >= 0 { return TY_ANY }
        let var_en = mod_resolve_variant_sym(c.cur_mod, nsym)
        if var_en >= 0 {
            if !chk_is_var_ambig(c.cur_mod, nsym) {
                c.last_tn = g_n_sym0[var_en]
                c.last_tnode = var_en + 1
                return TY_NAMED
            }
            return TY_ANY
        }
        let nfl = sym_flags(nsym)
        if (nfl & SYMF_STD_INTRINSIC) != 0 {
            if chk_is_std_mod(c.cur_mod) || mod_has_intrinsic(c.cur_mod, nsym) { return TY_ANY }
            if mod_intrinsic_bit(nsym) != 0 {
                let iname = c_sym_str(c, nsym)
                c_diag_error(mut c,
                    "intrinsic_not_imported",
                    str.concat("compiler intrinsic `", str.concat(iname, "` is not in scope")),
                    g_n_start[e], g_n_end[e],
                    str.concat("add `use ", str.concat(iname, "` at the top of the module to explicitly opt in"))
                )
                return TY_ANY
            }
        }
        if (nfl & SYMF_BUILTIN_NS) != 0 { return TY_ANY }
        var hint: str = "declare it locally or import it with `use`"
        if (nfl & SYMF_MOD_OWNED_RT) != 0 {
            hint = "import it from its `std.*` module with `use`"
        }
        c_diag_error(mut c, 
            "undefined_name",
            str.concat("undefined identifier `", str.concat(c_sym_str(c, nsym), "`")),
            g_n_start[e], g_n_end[e],
            hint
        )
        return TY_ANY
    }

    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        let lhs: i64 = g_n_i1[e]
        let rhs: i64 = g_n_i2[e]
        let lt = check_expr(mut c, lhs, false)
        let ltn = c.last_tn
        let ltnode = c.last_tnode
        let ltup = c.last_tup
        let lity = c.last_ity
        let lprov = c.last_prov
        let larena = c.last_arena
        var rt: i64 = TY_ANY
        var rtn: i64 = 0
        var rity: i64 = 0
        var rprov: i64 = 0
        var rarena: i64 = 0
        if op == BOP_AND || op == BOP_OR {
            let nloc = c.loc_flags.len()
            let smark = c.snap_fl.len()
            var si: i64 = 0
            while si < nloc {
                c.snap_fl.push(c.loc_flags[si])
                c.snap_lt.push(c.loc_lt_len[si])
                c.snap_hr.push(c.loc_headroom[si])
                c.snap_lo.push(c.loc_len_of[si])
                c.snap_cv.push(c.loc_const[si])
                si += 1
            }
            if op == BOP_AND {
                apply_dbm_guard(mut c, lhs)
                bind_condition_locals(mut c, lhs)
            } else {
                apply_dbm_neg_guard(mut c, lhs)
            }
            rt = check_expr(mut c, rhs, false)
            rtn = c.last_tn
            rity = c.last_ity
            rprov = c.last_prov
            rarena = c.last_arena
            loc_truncate(mut c, nloc)
            // Sound join: rhs may or may not execute, so intersect pre-rhs and post-rhs DBM facts!
            si = 0
            while si < nloc {
                let sidx = smark + si
                let pfl: i64 = c.snap_fl[sidx]
                let rfl: i64 = c.loc_flags[si]
                var joined_dbm = (pfl & rfl) & LF_DBM_MASK
                if (joined_dbm & LF_HAS_CONST) != 0 && c.snap_cv[sidx] != c.loc_const[si] {
                    joined_dbm = joined_dbm & ~LF_HAS_CONST
                }
                c.loc_flags[si] = (pfl & ~LF_DBM_MASK) | ((pfl | rfl) & LF_MOVED) | joined_dbm
                c.loc_const[si] = c.snap_cv[sidx]
                if !dbm_id_eq(mut c, c.snap_lt[sidx], c.loc_lt_len[si]) {
                    c.loc_lt_len[si] = 0
                    c.loc_headroom[si] = 0
                } else if c.snap_hr[sidx] < c.loc_headroom[si] {
                    c.loc_headroom[si] = c.snap_hr[sidx]
                }
                if !dbm_id_eq(mut c, c.snap_lo[sidx], c.loc_len_of[si]) { c.loc_len_of[si] = 0 }
                si += 1
            }
            c.snap_fl.set_len(smark)
            c.snap_lt.set_len(smark)
            c.snap_hr.set_len(smark)
            c.snap_lo.set_len(smark)
            c.snap_cv.set_len(smark)
        } else {
            rt = check_expr(mut c, rhs, false)
            rtn = c.last_tn
            rity = c.last_ity
            rprov = c.last_prov
            rarena = c.last_arena
        }
        if op == BOP_ADD {
            if lt != TY_ANY && rt != TY_ANY && lt != TY_SIMD && rt != TY_SIMD {
                let both_str = lt == TY_STR && rt == TY_STR
                let both_num = (lt == TY_INT || lt == TY_FLOAT) && (rt == TY_INT || rt == TY_FLOAT)
                if !both_str && !both_num {
                    c_diag_error(mut c, "type_mismatch", str.concat("cannot apply `+` to `", str.concat(chk_ty_label(lt), str.concat("` and `", str.concat(chk_ty_label(rt), "`")))), g_n_start[e], g_n_end[e], "")
                }
            }
        } else if op == BOP_SUB || op == BOP_MUL || op == BOP_DIV || op == BOP_MOD {
            if lt != TY_SIMD && rt != TY_SIMD &&
                ((lt != TY_ANY && lt != TY_INT && lt != TY_FLOAT) || (rt != TY_ANY && rt != TY_INT && rt != TY_FLOAT))
            {
                c_diag_error(mut c, "type_mismatch", str.concat("arithmetic operator requires numeric operands, found `", str.concat(chk_ty_label(lt), str.concat("` and `", str.concat(chk_ty_label(rt), "`")))), g_n_start[e], g_n_end[e], "")
            }
            if (op == BOP_DIV || op == BOP_MOD) && is_expr_nonzero(mut c, rhs) {
                c.out_proved_div0.push(ast_span_key(e))
            }
        }
        if op == BOP_COALESCE {
            c.last_tn = if (sym_flags(ltn) & SYMF_SIMD) != 0 { ltn } else { rtn }
            c.last_tnode = ltnode
            c.last_tup = ltup
            c.last_ity = 0
            c.last_prov = prov_union(mut c, lprov, rprov)
            c.last_arena = if larena > rarena { larena } else { rarena }
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            return lt
        }
        if op >= BOP_EQ && op <= BOP_OR {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            return TY_BOOL
        }
        c.last_tn = if (sym_flags(ltn) & SYMF_SIMD) != 0 { ltn } else { rtn }
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = if lity != ITY_NONE && lity == rity { lity } else { ITY_NONE }
        c.last_prov = 0
        c.last_arena = 0
        c.last_is_ref_val = 0
        c.last_is_mut = 0
        if lt == TY_SIMD || rt == TY_SIMD { return TY_SIMD }
        if op == BOP_ADD && lt == TY_STR && rt == TY_STR { return TY_STR }
        if lt == TY_FLOAT || rt == TY_FLOAT { return TY_FLOAT }
        if lt == TY_INT && rt == TY_INT { return TY_INT }
        return TY_ANY
    }

    if k == NK_INDEX {
        let base: i64 = g_n_i0[e]
        let idx_e: i64 = g_n_i1[e]
        if base >= 0 && g_n_kind[base] == NK_PATH && g_n_sym0[base] == SYM_VEC && loc_find_sym(mut c, SYM_VEC) < 0 {
            if idx_e >= 0 && g_n_kind[idx_e] >= NK_TY_PATH && g_n_kind[idx_e] <= NK_TY_REFINED {
                check_type_node(mut c, idx_e)
                return TY_ANY
            }
            if idx_e >= 0 && g_n_kind[idx_e] == NK_PATH && (sym_flags(g_n_sym0[idx_e]) & SYMF_PRIM_ANY) != 0 {
                return TY_ANY
            }
            let _ = check_expr(mut c, idx_e, false)
            return TY_ANY
        }
        let _ = check_expr(mut c, base, false)
        let b_tn = c.last_tn
        let b_prov = c.last_prov
        let b_arena = c.last_arena
        let b_is_mut = c.last_is_mut
        let _ = check_expr(mut c, idx_e, false)
        try_prove_index(mut c, e, base, idx_e)
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_is_ref_val = 0
        c.last_is_mut = b_is_mut
        // StrVec / Dict indexing allocates a fresh owned `str` copy
        if b_tn == SYM_STRVEC || (b_tn > 0 && str.eq(c_sym_str(c, b_tn), "Dict")) {
            c.last_prov = 0
            c.last_arena = 0
            return TY_STR
        }
        c.last_prov = b_prov
        c.last_arena = b_arena
        if c.fn_has_velem != 0 && base >= 0 && g_n_kind[base] == NK_PATH {
            let bi = loc_find_sym(mut c, g_n_sym0[base])
            if bi >= 0 && c.loc_velem[bi] != TY_ANY {
                if c.loc_velem[bi] == TY_INT || c.loc_velem[bi] == TY_FLOAT || c.loc_velem[bi] == TY_BOOL {
                    c.last_prov = 0
                    c.last_arena = 0
                }
                return c.loc_velem[bi]
            }
        }
        return TY_ANY
    }

    if k == NK_ASSIGN {
        let target: i64 = g_n_i1[e]
        let val: i64 = g_n_i2[e]
        let aop: i64 = g_n_i0[e]
        let vt = check_expr(mut c, val, false)
        let vtn = c.last_tn
        let vtnode = c.last_tnode
        let vtup = c.last_tup
        let vity = c.last_ity
        let vprov = c.last_prov
        let varena = c.last_arena
        check_place_mutable(mut c, target, g_n_start[target], g_n_end[target])
        check_active_borrows(mut c, target, false, g_n_start[target], g_n_end[target])
        if aop == AOP_ASSIGN && c.cur_fn_is_generic_tmpl == 0 {
            let trs = root_place_sym(target)
            let tidx = if trs > 0 { loc_find_sym(mut c, trs) } else { -1 }
            let val_is_arena = varena > 0 || (c.cur_arena_depth > 0 && chk_is_arena_alloc_type(vt, vtn, vtnode, vtup))
            let val_is_nc = chk_is_noncopy_type(vt, vtn, vtnode, vtup) || vt == TY_FN
            if tidx < 0 && trs > 0 {
                // Target is a `static mut` global!
                if val_is_arena {
                    c_diag_error(mut c, "arena_escape", "cannot store arena-allocated value into `static mut`", g_n_start[e], g_n_end[e], "allocate outside `with Arena.new()`")
                } else if val_is_nc && vprov != 0 && vprov != PROV_STATIC_REF &&
                    !(vprov == PROV_STATIC_OWN && !chk_is_droppable_type(vt, vtn, vtnode))
                {
                    c_diag_error(mut c, "borrowed_value_escape", "cannot store borrowed value into `static mut`", g_n_start[e], g_n_end[e], "pass ownership with `take` or clone/construct a fresh value")
                }
            } else if tidx >= 0 {
                let tfl: i64 = c.loc_flags[tidx]
                // Outer arena escape check
                if val_is_arena && c.arena_loc_marks.len() > 0 {
                    let top_amark: i64 = c.arena_loc_marks[c.arena_loc_marks.len() - 1]
                    if tidx < top_amark {
                        c_diag_error(mut c, "arena_escape", str.concat("cannot store arena-allocated value into outer variable `", str.concat(c_sym_str(c, trs), "`")), g_n_start[e], g_n_end[e], "keep arena-allocated values within `with Arena.new()`")
                    }
                }
                if (tfl & LF_PARAM) != 0 && (tfl & LF_TAKE_PARAM) == 0 && (tfl & LF_MUT) != 0 {
                    // Assigning into a `mut` parameter (`out = val` or `out.field = val`)!
                    if val_is_nc && vprov != 0 {
                        let bad_o = chk_prov_has_non_self_origin(mut c, vprov, tidx)
                        if bad_o > 0 {
                            let is_local_o = bad_o == PROV_TEMP || bad_o == PROV_ESCAPED_LOC ||
                                (bad_o <= PROV_SLOT_MAX && (c.loc_flags[bad_o - 1] & LF_PARAM) == 0)
                            let is_drop_val = chk_is_droppable_type(vt, vtn, vtnode) ||
                                (bad_o <= PROV_SLOT_MAX && chk_is_droppable_type(c.loc_ty[bad_o - 1], c.loc_tname[bad_o - 1], c.loc_tnode[bad_o - 1]))
                            if is_local_o || (target >= 0 && g_n_kind[target] == NK_PATH) || is_drop_val || vt != TY_STR {
                                c_diag_error(mut c, 
                                    "borrowed_value_escape",
                                    str.concat("cannot store borrowed value `", str.concat(chk_origin_label(mut c, bad_o), str.concat("` into `mut` parameter `", str.concat(c_sym_str(c, trs), "`")))),
                                    g_n_start[e], g_n_end[e],
                                    "take ownership with `take` or clone/construct a fresh value"
                                )
                            }
                        }
                    } else if val_is_nc && val >= 0 && g_n_kind[val] == NK_PATH {
                        let vidx = loc_find_sym(mut c, g_n_sym0[val])
                        if vidx >= 0 && (c.loc_flags[vidx] & LF_OWNED_VAL) != 0 && chk_is_droppable_type(c.loc_ty[vidx], c.loc_tname[vidx], c.loc_tnode[vidx]) {
                            c_diag_error(mut c, 
                                "borrowed_value_escape",
                                str.concat("cannot store local owned value `", str.concat(c_sym_str(c, g_n_sym0[val]), str.concat("` into `mut` parameter `", str.concat(c_sym_str(c, trs), "` without `take`")))),
                                g_n_start[e], g_n_end[e],
                                str.concat("transfer ownership explicitly with `take ", str.concat(c_sym_str(c, g_n_sym0[val]), "`"))
                            )
                        }
                    }
                } else if val_is_nc {
                    // Assigning into a local `var`: check inner-block borrow escape & propagate provenance!
                    let bad_inner = chk_prov_has_local_at_or_above(mut c, vprov, c.loc_blk_depth[tidx] + 1)
                    if bad_inner > 0 {
                        c_diag_error(mut c, 
                            "dangling_ref_escape",
                            str.concat("cannot store value borrowing inner local `", str.concat(chk_origin_label(mut c, bad_inner), str.concat("` into outer variable `", str.concat(c_sym_str(c, trs), "`")))),
                            g_n_start[e], g_n_end[e],
                            "declare the value in the outer scope or clone it"
                        )
                    } else if vprov != 0 {
                        c.loc_prov[tidx] = prov_union(mut c, c.loc_prov[tidx], vprov)
                        c.loc_flags[tidx] = c.loc_flags[tidx] | LF_BORROWED
                    }
                    if val_is_arena && c.loc_arena_src[tidx] < c.cur_arena_depth {
                        c.loc_arena_src[tidx] = if varena > 0 { varena } else { c.cur_arena_depth }
                    }
                }
            }
        }
        if target >= 0 && g_n_kind[target] == NK_PATH {
            let vsym: i64 = g_n_sym0[target]
            let idx = loc_find_sym(mut c, vsym)
            if idx >= 0 {
                let tt: i64 = c.loc_ty[idx]
                let tref: i64 = c.loc_refine[idx]
                if aop == AOP_ADD && vt != TY_ANY && tt != TY_ANY && (tt == TY_STR) != (vt == TY_STR) {
                    c_diag_error(mut c, "type_mismatch", "string addition requires two string operands", g_n_start[e], g_n_end[e], "")
                }
                if aop == AOP_ASSIGN {
                    chk_check_value_lazy(mut c, 
                        tt, c.loc_tnode[idx], c.loc_tup[idx], c.loc_ity[idx], tref,
                        vt, vtnode, vtup, vity, val, e,
                        CHK_CTX_ASSIGN, vsym, 0,
                        g_n_start[e], g_n_end[e]
                    )
                    var fl: i64 = c.loc_flags[idx] & ~(LF_MOVED | LF_DBM_MASK)
                    if vprov == 0 && (fl & LF_REF) == 0 {
                        c.loc_prov[idx] = 0
                        fl = fl & ~LF_BORROWED
                    }
                    let tgt_ity: i64 = c.loc_ity[idx]
                    fl = chk_init_dbm_flags(mut c, val, tt, tgt_ity, fl)
                    c.loc_const[idx] = c.init_cval
                    c.loc_flags[idx] = fl
                    c.loc_lt_len[idx] = 0
                    c.loc_headroom[idx] = 0
                    c.loc_len_of[idx] = if tgt_ity != ITY_U64 && !chk_ity_is_narrow(tgt_ity) { expr_len_of_vec(mut c, val) } else { 0 }
                    dbm_invalidate_vec_len(mut c, vsym)
                    if tref >= 0 {
                        apply_dbm_guard_subst(mut c, g_n_i1[tref], g_n_sym0[tref], vsym)
                    }
                } else if aop == AOP_ADD {
                    let tgt_ity: i64 = c.loc_ity[idx]
                    let is_small_step = val >= 0 && g_n_kind[val] == NK_LIT_INT &&
                        g_n_i0[val] >= 0 && g_n_i0[val] <= SAFE_STEP_MAX
                    var fl: i64 = c.loc_flags[idx] & ~(LF_NONZERO | LF_POS | LF_HAS_CONST)
                    if tgt_ity == ITY_NONE {
                        if !is_small_step || ((c.loc_flags[idx] & LF_SAFE_IDX) == 0 && c.loc_lt_len[idx] == 0 && c.loc_len_of[idx] == 0) {
                            fl = fl & ~(LF_NONNEG | LF_SAFE_IDX)
                        }
                    } else if tgt_ity == ITY_U8 || tgt_ity == ITY_U16 || tgt_ity == ITY_U32 {
                        fl = (fl & ~LF_SAFE_IDX) | LF_NONNEG
                    } else {
                        fl = fl & ~(LF_NONNEG | LF_SAFE_IDX)
                    }
                    c.loc_flags[idx] = fl
                    c.loc_lt_len[idx] = 0
                    c.loc_headroom[idx] = 0
                    c.loc_len_of[idx] = 0
                    if tref >= 0 {
                        c.out_refine_unproved.push(tref)
                        c.out_refine_unproved.push(e)
                    }
                } else {
                    c.loc_flags[idx] = c.loc_flags[idx] & ~LF_DBM_MASK
                    c.loc_lt_len[idx] = 0
                    c.loc_headroom[idx] = 0
                    c.loc_len_of[idx] = 0
                    if tref >= 0 {
                        c.out_refine_unproved.push(tref)
                        c.out_refine_unproved.push(e)
                    }
                }
                dbm_invalidate_borrowed_targets(mut c, idx)
            } else {
                let gsym = c_resolve_local_sym(mut c, c.cur_mod, vsym)
                if gsym >= 0 && (g_n_kind[gsym] == NK_STATIC || g_n_kind[gsym] == NK_CONST) {
                    let gk = (c.res_mod << 32) | (c.res_sym & 0xFFFFFFFF)
                    let gty = g_global_ty.get_or(gk, TY_ANY)
                    if aop == AOP_ADD && vt != TY_ANY && gty != TY_ANY && (gty == TY_STR) != (vt == TY_STR) {
                        c_diag_error(mut c, "type_mismatch", "string addition requires two string operands", g_n_start[e], g_n_end[e], "")
                    } else if aop == AOP_ASSIGN {
                        let is_zero_handle = gty == TY_NAMED && g_n_kind[val] == NK_LIT_INT && g_n_i0[val] == 0
                        if !is_zero_handle {
                            chk_check_value_lazy(mut c, 
                                gty, g_global_tnode.get_or(gk, 0), g_global_tup.get_or(gk, 0),
                                g_global_ity.get_or(gk, 0), g_n_i0[gsym],
                                vt, vtnode, vtup, vity, val, e,
                                CHK_CTX_ASSIGN, vsym, 0,
                                g_n_start[e], g_n_end[e]
                            )
                        }
                    }
                } else if aop == AOP_ADD && vt != TY_ANY {
                    let tt = chk_infer_expr_ty(mut c, target)
                    if tt != TY_ANY && (tt == TY_STR) != (vt == TY_STR) {
                        c_diag_error(mut c, "type_mismatch", "string addition requires two string operands", g_n_start[e], g_n_end[e], "")
                    }
                }
            }
        } else {
            let tt = check_expr(mut c, target, false)
            let ttnode = c.last_tnode
            let ttup = c.last_tup
            let tity = c.last_ity
            let tfty = c.last_field_ty
            if aop == AOP_ADD && vt != TY_ANY && tt != TY_ANY && (tt == TY_STR) != (vt == TY_STR) {
                c_diag_error(mut c, "type_mismatch", "string addition requires two string operands", g_n_start[e], g_n_end[e], "")
            }
            if target >= 0 && g_n_kind[target] == NK_FIELD_ACCESS && aop == AOP_ASSIGN {
                chk_check_value_lazy(mut c, 
                    tt, ttnode, ttup, tity, tfty,
                    vt, vtnode, vtup, vity, val, e,
                    CHK_CTX_FIELD_ASSIGN, g_n_sym0[target], 0,
                    g_n_start[e], g_n_end[e]
                )
            }
        }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        return TY_ANY
    }

    if k == NK_CALL {
        let callee: i64 = g_n_i0[e]
        let nargs = ast_clen(e)
        var fn_node: i64 = -1
        var var_en_node: i64 = -1
        var csym: i64 = 0
        var is_known_callable = false
        if callee >= 0 && g_n_kind[callee] == NK_PATH {
            csym = g_n_sym0[callee]
            if csym == SYM_SIZEOF || csym == SYM_ALIGNOF {
                if nargs >= 1 {
                    let a0: i64 = g_n_i0[ast_child(e, 0)]
                    if a0 >= 0 && g_n_kind[a0] == NK_PATH && (sym_flags(g_n_sym0[a0]) & (SYMF_PRIM_ANY | SYMF_SIMD)) != 0 {
                        c.last_tn = 0
                        c.last_tnode = 0
                        c.last_tup = 0
                        return TY_INT
                    }
                    let _ = check_expr(mut c, a0, false)
                }
                c.last_tn = 0
                c.last_tnode = 0
                c.last_tup = 0
                return TY_INT
            }
            if csym == SYM_PRINTLN || csym == SYM_PRINT || csym == SYM_EPRINTLN || csym == SYM_EPRINT {
                is_known_callable = true
            } else if loc_find_sym(mut c, csym) >= 0 {
                is_known_callable = true
                let _ = check_expr(mut c, callee, false)
            } else {
                let sym = c_resolve_local_sym(mut c, c.cur_mod, csym)
                if sym >= 0 {
                    is_known_callable = true
                    if g_n_kind[sym] == NK_FN { fn_node = sym }
                } else {
                    let ven = mod_resolve_variant_sym(c.cur_mod, csym)
                    if ven >= 0 {
                        is_known_callable = true
                        if !chk_is_var_ambig(c.cur_mod, csym) { var_en_node = ven }
                    }
                }
            }
            if !is_known_callable {
                c_diag_error(mut c, 
                    "undefined_function",
                    str.concat("undefined function `", str.concat(c_sym_str(c, csym), "`")),
                    g_n_start[e], g_n_end[e],
                    "define it or import it with `use`"
                )
            }
        } else {
            let _ = check_expr(mut c, callee, false)
        }

        if var_en_node >= 0 {
            let vnode = chk_find_enum_variant(var_en_node, csym)
            if vnode >= 0 {
                chk_check_variant_call(mut c, var_en_node, vnode, e, c_sym_str(c, csym))
                c.last_tn = g_n_sym0[var_en_node]
                c.last_tnode = var_en_node + 1
                c.last_tup = 0
                c.last_ity = 0
                return TY_NAMED
            }
        }

        if fn_node >= 0 {
            var expected_params: i64 = 0
            var pi: i64 = 0
            let fcl = ast_clen(fn_node)
            while pi < fcl {
                if g_n_kind[ast_child(fn_node, pi)] == NK_PARAM { expected_params += 1 }
                pi += 1
            }
            let is_var = (g_n_i0[fn_node] & FN_VARIADIC) != 0
            if (is_var && nargs < expected_params) || (!is_var && nargs != expected_params) {
                let quant = if is_var { "at least " } else { "" }
                c_diag_error(mut c, 
                    "arity_mismatch",
                    str.concat("function `", str.concat(c_sym_str(c, csym), str.concat("` expects ", str.concat(quant, str.concat(str.from_i64(expected_params), str.concat(" argument(s), got ", str.from_i64(nargs))))))),
                    g_n_start[e], g_n_end[e], ""
                )
            }
        }

        let mproj_mark: i64 = c.call_mproj_stk.len()
        let aprov_mark: i64 = c.call_arg_provs.len()
        var args_may_mutate = false
        var fcl_cached: i64 = if fn_node >= 0 { ast_clen(fn_node) } else { 0 }
        var p_cursor: i64 = 0
        var p_idx: i64 = 0
        var i: i64 = 0
        while i < nargs {
            let arg = ast_child(e, i)
            let aval: i64 = g_n_i0[arg]
            var amode: i64 = g_n_i1[arg]
            var param_node: i64 = -1
            var param_ty_node: i64 = -1
            if fn_node >= 0 {
                while p_cursor < fcl_cached {
                    let ch = ast_child(fn_node, p_cursor)
                    p_cursor += 1
                    if g_n_kind[ch] == NK_PARAM {
                        if p_idx == i {
                            let pm: i64 = g_n_i0[ch]
                            if pm != PM_READ { amode = pm }
                            param_node = ch
                            param_ty_node = g_n_i1[ch]
                            p_idx += 1
                            break
                        }
                        p_idx += 1
                    }
                }
            }
            if fn_node >= 0 && (g_n_i0[fn_node] & FN_HAS_REQ) != 0 && !args_may_mutate && chk_expr_may_mutate(aval) {
                args_may_mutate = true
            }
            let aty = check_expr(mut c, aval, false)
            let atnode = c.last_tnode
            let atup = c.last_tup
            let aity = c.last_ity
            c.call_arg_provs.push(c.last_prov)
            c.call_arg_arenas.push(c.last_arena)
            if param_ty_node >= 0 {
                let ptk: i64 = g_n_kind[param_ty_node]
                let pty_c = chk_ty_from_type_node(mut c, param_ty_node)
                let p_may_alias = g_chk_has_alias != 0 && ptk == NK_TY_PATH && (sym_flags(g_n_sym1[param_ty_node]) & SYMF_PRIM_ANY) == 0
                if !(!p_may_alias && ptk == NK_TY_PATH && pty_c == aty && pty_c != TY_NAMED && (pty_c != TY_INT || chk_ity_from_sym(g_n_sym1[param_ty_node]) == ITY_NONE)) {
                    chk_check_value_lazy(mut c, 
                        pty_c,
                        chk_tnode_from_type_node(mut c, param_ty_node),
                        chk_tup_from_type_node(mut c, param_ty_node),
                        chk_ity_from_type_node(mut c, param_ty_node),
                        param_ty_node,
                        aty, atnode, atup, aity, aval, param_node,
                        CHK_CTX_ARG, csym, 0,
                        g_n_start[aval], g_n_end[aval]
                    )
                }
            }
            if amode == PM_MUT {
                check_place_mutable(mut c, aval, g_n_start[aval], g_n_end[aval])
                check_active_borrows(mut c, aval, false, g_n_start[aval], g_n_end[aval])
                dbm_invalidate_var(mut c, root_place_sym(aval))
                let proj = place_proj_key(aval)
                if str.len(proj) > 0 {
                    let psym = c_intern_local(mut c, proj)
                    var j: i64 = mproj_mark
                    let mlen = c.call_mproj_stk.len()
                    while j < mlen {
                        let prev_psym = c.call_mproj_stk[j]
                        if prev_psym == psym || places_overlap(c_sym_str(c, prev_psym), proj) {
                            c_diag_error(mut c, 
                                "conflicting_mut_borrow",
                                str.concat("cannot mutably borrow `", str.concat(proj, "` more than once at a time")),
                                g_n_start[aval], g_n_end[aval],
                                "use disjoint struct fields or separate statements"
                            )
                        }
                        j += 1
                    }
                    c.call_mproj_stk.push(psym)
                }
            } else if amode == PM_TAKE {
                check_take_source(mut c, aval, g_n_start[aval], g_n_end[aval])
                check_active_borrows(mut c, aval, false, g_n_start[aval], g_n_end[aval])
                dbm_invalidate_var(mut c, root_place_sym(aval))
                mark_moved(mut c, aval, g_n_start[aval], g_n_end[aval])
            }
            i += 1
        }
        if c.call_mproj_stk.len() > mproj_mark { c.call_mproj_stk.set_len(mproj_mark) }

        if fn_node >= 0 {
            let fflags: i64 = g_n_i0[fn_node]
            if discarded && (fflags & FN_MUST) != 0 {
                c_diag_error(mut c, 
                    "unused_must",
                    str.concat("unused `must` return value from `", str.concat(c_sym_str(c, csym), "`")),
                    g_n_start[e], g_n_end[e],
                    "bind, return, or handle the returned value"
                )
            }
            var ci: i64 = p_cursor
            while ci < fcl_cached {
                let ch = ast_child(fn_node, ci)
                let ck: i64 = g_n_kind[ch]
                if ck == NK_CLAUSE_EFF {
                    check_effect_requirement(mut c, g_n_sym0[ch], c_sym_str(c, csym), g_n_start[e], g_n_end[e])
                }
                ci += 1
            }
            if (g_n_i0[fn_node] & FN_HAS_REQ) != 0 {
                if args_may_mutate {
                    c.out_req_called.push(fn_node)
                    c.out_req_unproved.push(fn_node)
                } else {
                    check_call_preconds(mut c, fn_node, e, -1, c_sym_str(c, csym))
                }
            }
            let rty_n: i64 = g_n_i1[fn_node]
            let rprov = chk_call_subst_ret_prov(mut c, fn_node, e, -1, 0, aprov_mark, nargs)
            c.call_arg_provs.set_len(aprov_mark)
            c.call_arg_arenas.set_len(aprov_mark)
            let res_ty = chk_ty_from_type_node(mut c, rty_n)
            let res_tn = chk_tname_from_type_node(mut c, rty_n)
            let res_tnode = chk_tnode_from_type_node(mut c, rty_n)
            let res_tup = chk_tup_from_type_node(mut c, rty_n)
            c.last_tn = res_tn
            c.last_tnode = res_tnode
            c.last_tup = res_tup
            c.last_ity = chk_ity_from_type_node(mut c, rty_n)
            c.last_prov = rprov
            c.last_is_ref_val = if rty_n >= 0 && g_n_kind[rty_n] == NK_TY_REF { 1 } else { 0 }
            c.last_is_mut = if rty_n >= 0 && g_n_kind[rty_n] == NK_TY_REF && g_n_i0[rty_n] != 0 { 1 } else { 0 }
            c.last_arena = if c.cur_arena_depth > 0 && chk_is_arena_alloc_type(res_ty, res_tn, res_tnode, res_tup) { c.cur_arena_depth } else { 0 }
            return res_ty
        }
        c.call_arg_provs.set_len(aprov_mark)
        c.call_arg_arenas.set_len(aprov_mark)
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        c.last_is_ref_val = 0
        c.last_is_mut = 0
        return TY_ANY
    }

    if k == NK_METHOD_CALL {
        let recv: i64 = g_n_i0[e]
        let msym: i64 = g_n_sym0[e]
        let nargs = ast_clen(e)

        // First-class typed `@server fn` RPC call
        if msym == SYM_RPC || msym == SYM_RPC_WITH_STATUS {
            var sfn: i64 = -1
            if recv >= 0 && g_n_kind[recv] == NK_PATH {
                let rsym: i64 = g_n_sym0[recv]
                if loc_find_sym(mut c, rsym) < 0 {
                    let sym = c_resolve_local_sym(mut c, c.cur_mod, rsym)
                    if sym >= 0 && g_n_kind[sym] == NK_FN { sfn = sym }
                }
            } else if recv >= 0 && g_n_kind[recv] == NK_FIELD_ACCESS {
                let base: i64 = g_n_i0[recv]
                let fsym: i64 = g_n_sym0[recv]
                if base >= 0 && g_n_kind[base] == NK_PATH && loc_find_sym(mut c, g_n_sym0[base]) < 0 {
                    let tmod = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[base])
                    if tmod >= 0 {
                        let sym = c_resolve_member_sym(mut c, tmod, fsym)
                        if sym >= 0 && g_n_kind[sym] == NK_FN {
                            if tmod != c.cur_mod && c.res_pub == 0 {
                                c_diag_error(mut c, "private_item", str.concat("item `", str.concat(c_sym_str(c, fsym), "` is private")), g_n_start[e], g_n_end[e], "mark it `pub`")
                            }
                            sfn = sym
                        }
                    }
                }
            }
            if sfn >= 0 {
                let sname = c_sym_str(c, g_n_sym0[sfn])
                if (g_n_i0[sfn] & FN_SERVER) == 0 {
                    c_diag_error(mut c, 
                        "not_server_fn",
                        str.concat("function `", str.concat(sname, "` is not a `@server` function and cannot be called via `.rpc(...)`")),
                        g_n_start[e], g_n_end[e],
                        "annotate the function with `@server`"
                    )
                }
                var expected_params: i64 = 0
                var pi: i64 = 0
                let fcl = ast_clen(sfn)
                while pi < fcl {
                    if g_n_kind[ast_child(sfn, pi)] == NK_PARAM { expected_params += 1 }
                    pi += 1
                }
                let ret_ty = chk_ty_from_type_node(mut c, g_n_i1[sfn])
                let allow_no_cb = msym == SYM_RPC && g_n_i1[sfn] < 0
                if nargs != expected_params + 1 && !(allow_no_cb && nargs == expected_params) {
                    c_diag_error(mut c, 
                        "arity_mismatch",
                        str.concat("RPC call `", str.concat(sname, str.concat(".", str.concat(c_sym_str(c, msym), str.concat("` expects ", str.concat(str.from_i64(expected_params), str.concat(" argument(s) plus a callback closure, got ", str.from_i64(nargs)))))))),
                        g_n_start[e], g_n_end[e], ""
                    )
                }
                var ai: i64 = 0
                while ai < nargs {
                    let arg = ast_child(e, ai)
                    let aval: i64 = g_n_i0[arg]
                    if ai < expected_params {
                        var pcnt: i64 = 0
                        var pty: i64 = TY_ANY
                        var pj: i64 = 0
                        while pj < fcl {
                            let ch = ast_child(sfn, pj)
                            if g_n_kind[ch] == NK_PARAM {
                                if pcnt == ai { pty = chk_ty_from_type_node(mut c, g_n_i1[ch]); break }
                                pcnt += 1
                            }
                            pj += 1
                        }
                        let aty = check_expr(mut c, aval, false)
                        if pty != TY_ANY && aty != TY_ANY && pty != aty {
                            c_diag_error(mut c, 
                                "type_mismatch",
                                str.concat("RPC argument type mismatch for `", str.concat(sname, str.concat("`: expected `", str.concat(chk_ty_label(pty), str.concat("`, found `", str.concat(chk_ty_label(aty), "`")))))),
                                g_n_start[aval], g_n_end[aval], ""
                            )
                        }
                    } else {
                        let sh0 = c.cl_hint_p0
                        let sh1 = c.cl_hint_p1
                        if msym == SYM_RPC_WITH_STATUS {
                            c.cl_hint_p0 = TY_INT
                            c.cl_hint_p1 = ret_ty
                        } else {
                            c.cl_hint_p0 = ret_ty
                            c.cl_hint_p1 = TY_ANY
                        }
                        let _ = check_expr(mut c, aval, false)
                        c.cl_hint_p0 = sh0
                        c.cl_hint_p1 = sh1
                    }
                    ai += 1
                }
                c.last_tn = 0
                return TY_ANY
            }
        }

        let recv_ty = check_expr(mut c, recv, false)
        let r_tn = c.last_tn
        let r_tnode = c.last_tnode
        let r_prov = c.last_prov
        let r_arena = c.last_arena
        let r_is_ref = c.last_is_ref_val
        let r_is_mut = c.last_is_mut
        var mod_fn_node: i64 = -1
        var static_impl_fn: i64 = -1
        var is_mod_call = false
        var recv_is_path = recv >= 0 && g_n_kind[recv] == NK_PATH
        var recv_sym: i64 = if recv_is_path { g_n_sym0[recv] } else { 0 }

        // Enum variant payload construction: `E.Int(...)` or `mod.E.Int(...)`
        if recv_is_path && loc_find_sym(mut c, recv_sym) < 0 {
            let en = chk_resolve_enum_node(mut c, recv_sym)
            if en >= 0 {
                let vnode = chk_find_enum_variant(en, msym)
                if vnode >= 0 {
                    chk_check_variant_call(mut c, en, vnode, e, str.concat(c_sym_str(c, recv_sym), str.concat(".", c_sym_str(c, msym))))
                    c.last_tn = g_n_sym0[en]
                    c.last_tnode = en + 1
                    c.last_tup = 0
                    c.last_ity = 0
                    return TY_NAMED
                }
                if chk_impl_method_by_tnode(en + 1, msym) < 0 {
                    c_diag_error(mut c, 
                        "unknown_variant",
                        str.concat("enum `", str.concat(c_sym_str(c, recv_sym), str.concat("` has no variant `", str.concat(c_sym_str(c, msym), "`")))),
                        g_n_start[e], g_n_end[e], ""
                    )
                    c.last_tn = g_n_sym0[en]
                    c.last_tnode = en + 1
                    c.last_tup = 0
                    c.last_ity = 0
                    return TY_NAMED
                }
            }
        } else if recv >= 0 && g_n_kind[recv] == NK_FIELD_ACCESS {
            let rbase: i64 = g_n_i0[recv]
            if rbase >= 0 && g_n_kind[rbase] == NK_PATH && loc_find_sym(mut c, g_n_sym0[rbase]) < 0 {
                let tmod = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[rbase])
                if tmod >= 0 {
                    let mem = c_resolve_member_sym(mut c, tmod, g_n_sym0[recv])
                    if mem >= 0 && g_n_kind[mem] == NK_ENUM {
                        let vnode = chk_find_enum_variant(mem, msym)
                        if vnode >= 0 {
                            chk_check_variant_call(mut c, mem, vnode, e, str.concat(c_sym_str(c, g_n_sym0[mem]), str.concat(".", c_sym_str(c, msym))))
                            c.last_tn = g_n_sym0[mem]
                            c.last_tnode = mem + 1
                            c.last_tup = 0
                            c.last_ity = 0
                            return TY_NAMED
                        }
                        if chk_impl_method_by_tnode(mem + 1, msym) < 0 {
                            c_diag_error(mut c, 
                                "unknown_variant",
                                str.concat("enum `", str.concat(c_sym_str(c, g_n_sym0[mem]), str.concat("` has no variant `", str.concat(c_sym_str(c, msym), "`")))),
                                g_n_start[e], g_n_end[e], ""
                            )
                            c.last_tn = g_n_sym0[mem]
                            c.last_tnode = mem + 1
                            c.last_tup = 0
                            c.last_ity = 0
                            return TY_NAMED
                        }
                    }
                    if mem >= 0 && (g_n_kind[mem] == NK_STRUCT || g_n_kind[mem] == NK_ENUM) {
                        static_impl_fn = chk_impl_method_by_tnode(mem + 1, msym)
                    }
                }
            }
        }

        if recv_is_path && loc_find_sym(mut c, recv_sym) < 0 {
            let tmod = mod_resolve_alias_sym(c.cur_mod, recv_sym)
            if tmod >= 0 {
                is_mod_call = true
                let sym = c_resolve_member_sym(mut c, tmod, msym)
                if sym < 0 {
                    c_diag_error(mut c, 
                        "unknown_module_item",
                        str.concat("module `", str.concat(g_mod_key.get(tmod), str.concat("` has no item `", str.concat(c_sym_str(c, msym), "`")))),
                        g_n_start[e], g_n_end[e], ""
                    )
                } else if tmod != c.cur_mod && c.res_pub == 0 {
                    c_diag_error(mut c, 
                        "private_item",
                        str.concat("item `", str.concat(c_sym_str(c, msym), str.concat("` in module `", str.concat(g_mod_key.get(tmod), "` is private")))),
                        g_n_start[e], g_n_end[e], "mark it `pub` to access from another module"
                    )
                } else if g_n_kind[sym] == NK_FN {
                    mod_fn_node = sym
                }
            } else {
                check_builtin_effect_call_sym(mut c, recv_sym, msym, g_n_start[e], g_n_end[e])
                if g_eff_map.contains(recv_sym) {
                    check_effect_requirement(mut c, recv_sym, str.concat(c_sym_str(c, recv_sym), str.concat(".", c_sym_str(c, msym))), g_n_start[e], g_n_end[e])
                }
                let sd = chk_resolve_struct_node(mut c, recv_sym)
                let ed = if sd < 0 { chk_resolve_enum_node(mut c, recv_sym) } else { sd }
                if ed >= 0 {
                    static_impl_fn = chk_impl_method_by_tnode(ed + 1, msym)
                }
            }
        }
        if msym == SYM_BYTE_AT {
            if is_mod_call && nargs == 2 && mod_fn_node >= 0 && g_n_mod[mod_fn_node] == g_chk_mod_std_str {
                try_prove_index(mut c, e, g_n_i0[ast_child(e, 0)], g_n_i0[ast_child(e, 1)])
            } else if !is_mod_call && nargs == 1 && recv_ty == TY_STR {
                try_prove_index(mut c, e, recv, g_n_i0[ast_child(e, 0)])
            }
        }
        if recv_is_path && nargs >= 2 && (sym_flags(recv_sym) & SYMF_SIMD) != 0 {
            if msym == SYM_LOAD {
                let bw = sym_simd_w(recv_sym)
                if bw > 0 { try_prove_span(mut c, e, g_n_i0[ast_child(e, 0)], g_n_i0[ast_child(e, 1)], bw) }
            } else if msym == SYM_LOAD_VEC || msym == SYM_LOAD_I8 || msym == SYM_LOAD_U8 {
                let ln = sym_simd_ln(recv_sym)
                if ln > 0 { try_prove_span(mut c, e, g_n_i0[ast_child(e, 0)], g_n_i0[ast_child(e, 1)], ln) }
            } else if msym == SYM_LOAD_I16 || msym == SYM_LOAD_U16 {
                let ln = sym_simd_ln(recv_sym)
                if ln > 0 { try_prove_span(mut c, e, g_n_i0[ast_child(e, 0)], g_n_i0[ast_child(e, 1)], ln * 2) }
            }
        }
        if nargs >= 1 {
            if msym == CS_READ_U16_LE || msym == CS_READ_U16_BE || msym == CS_WRITE_U16_LE {
                try_prove_span(mut c, e, recv, g_n_i0[ast_child(e, 0)], 2)
            } else if msym == CS_READ_U32_LE || msym == CS_READ_U32_BE || msym == CS_READ_I32_LE ||
                msym == SYM_READ_F32_LE || msym == CS_WRITE_U32_LE || msym == CS_WRITE_F32_LE {
                try_prove_span(mut c, e, recv, g_n_i0[ast_child(e, 0)], 4)
            } else if msym == CS_READ_U64_LE || msym == CS_READ_U64_BE || msym == CS_READ_I64_LE ||
                msym == SYM_READ_F64_LE || msym == CS_WRITE_U64_LE || msym == CS_WRITE_F64_LE {
                try_prove_span(mut c, e, recv, g_n_i0[ast_child(e, 0)], 8)
            }
        }
        if nargs >= 2 && (msym == SYM_STORE || msym == SYM_STORE_VEC) && (sym_flags(r_tn) & SYMF_SIMD) != 0 {
            if msym == SYM_STORE {
                let bw = sym_simd_w(r_tn)
                if bw > 0 { try_prove_span(mut c, e, g_n_i0[ast_child(e, 0)], g_n_i0[ast_child(e, 1)], bw) }
            } else {
                let ln = sym_simd_ln(r_tn)
                if ln > 0 { try_prove_span(mut c, e, g_n_i0[ast_child(e, 0)], g_n_i0[ast_child(e, 1)], ln) }
            }
        }
        var is_user_mut_self = false
        var is_user_take_self = false
        var declared_read = false
        var is_ui_handle = false
        var ui_method: i64 = -1
        var impl_fn_node: i64 = -1
        if !is_mod_call && (r_tn > 0 || r_tnode >= 1) {
            is_ui_handle = r_tn > 0 && (sym_flags(r_tn) & SYMF_UI_HANDLE) != 0
            var imf: i64 = -1
            if r_tnode >= 1 { imf = chk_impl_method_by_tnode(r_tnode, msym) }
            if imf < 0 && r_tn > 0 { imf = chk_impl_method(mut c, r_tn, msym) }
            impl_fn_node = imf
            if is_ui_handle {
                ui_method = imf
                if ui_method < 0 && g_chk_mod_std_ui >= 0 {
                    let pair = sym_concat_dot_ro(r_tn, msym)
                    ui_method = g_impl_fn.get_or((g_chk_mod_std_ui << 32) | (pair & 0xFFFFFFFF), -1)
                }
            }
            if imf >= 0 && ast_clen(imf) > 0 {
                let p0 = ast_child(imf, 0)
                if g_n_kind[p0] == NK_PARAM && g_n_i2[p0] != 0 {
                    is_user_mut_self = g_n_i0[p0] == PM_MUT
                    is_user_take_self = g_n_i0[p0] == PM_TAKE
                    declared_read = g_n_i0[p0] == PM_READ
                }
            }
        }
        let mfl = sym_flags(msym)
        let is_readonly_overload = declared_read || (msym == SYM_KEY && nargs == 0) ||
            (msym == SYM_TEXT && nargs == 0) || (msym == SYM_CLEAR && nargs == 1)
        if is_user_take_self {
            check_take_source(mut c, recv, g_n_start[recv], g_n_end[recv])
            check_active_borrows(mut c, recv, false, g_n_start[recv], g_n_end[recv])
            dbm_invalidate_var(mut c, root_place_sym(recv))
            mark_moved(mut c, recv, g_n_start[recv], g_n_end[recv])
        } else if !is_mod_call && !is_ui_handle && !is_readonly_overload && recv_ty != TY_SIMD &&
            ((mfl & SYMF_MUTATING_MTH) != 0 || is_user_mut_self)
        {
            if r_is_ref != 0 && r_is_mut == 0 {
                c_diag_error(mut c, 
                    "cannot_mutate_ref",
                    str.concat("cannot call mutating method `", str.concat(c_sym_str(c, msym), "` on immutable reference")),
                    g_n_start[recv], g_n_end[recv],
                    "return or bind a `ref mut` instead"
                )
            } else {
                check_place_mutable(mut c, recv, g_n_start[recv], g_n_end[recv])
            }
            check_active_borrows(mut c, recv, false, g_n_start[recv], g_n_end[recv])
            let rroot = root_place_sym(recv)
            if (mfl & SYMF_SHRINKING_MTH) != 0 || is_user_mut_self {
                dbm_invalidate_vec_len(mut c, rroot)
            } else {
                dbm_invalidate_vec_len_eq(mut c, rroot)
            }
        }
        var chk_fn_node: i64 = mod_fn_node
        var chk_fn_skip_self: i64 = 0
        if chk_fn_node < 0 && static_impl_fn >= 0 && g_n_i2[static_impl_fn] >= 0 {
            chk_fn_node = static_impl_fn
        } else if chk_fn_node < 0 && impl_fn_node >= 0 && g_n_i2[impl_fn_node] >= 0 && !is_ui_handle && r_tnode >= 1 {
            chk_fn_node = impl_fn_node
            if ast_clen(impl_fn_node) > 0 {
                let p0 = ast_child(impl_fn_node, 0)
                if g_n_kind[p0] == NK_PARAM && g_n_i2[p0] != 0 { chk_fn_skip_self = 1 }
            }
        }
        var mfcl: i64 = if chk_fn_node >= 0 { ast_clen(chk_fn_node) } else { 0 }
        if chk_fn_node >= 0 {
            var expected_params: i64 = 0
            var pi: i64 = 0
            while pi < mfcl {
                if g_n_kind[ast_child(chk_fn_node, pi)] == NK_PARAM { expected_params += 1 }
                pi += 1
            }
            expected_params -= chk_fn_skip_self
            let is_var = (g_n_i0[chk_fn_node] & FN_VARIADIC) != 0
            if (is_var && nargs < expected_params) || (!is_var && nargs != expected_params) {
                let lbl = if recv_is_path { str.concat(c_sym_str(c, recv_sym), str.concat(".", c_sym_str(c, msym))) } else { c_sym_str(c, msym) }
                let quant = if is_var { "at least " } else { "" }
                c_diag_error(mut c, 
                    "arity_mismatch",
                    str.concat("function `", str.concat(lbl, str.concat("` expects ", str.concat(quant, str.concat(str.from_i64(expected_params), str.concat(" argument(s), got ", str.from_i64(nargs))))))),
                    g_n_start[e], g_n_end[e], ""
                )
            }
        }
        let maprov_mark: i64 = c.call_arg_provs.len()
        var margs_may_mutate = false
        var mp_cursor: i64 = 0
        var mp_idx: i64 = 0
        var i: i64 = 0
        while i < nargs {
            let arg = ast_child(e, i)
            let aval: i64 = g_n_i0[arg]
            var amode: i64 = g_n_i1[arg]
            var param_node: i64 = -1
            var param_ty_node: i64 = -1
            if chk_fn_node >= 0 {
                let want_idx = i + chk_fn_skip_self
                while mp_cursor < mfcl {
                    let ch = ast_child(chk_fn_node, mp_cursor)
                    mp_cursor += 1
                    if g_n_kind[ch] == NK_PARAM {
                        if mp_idx == want_idx {
                            if g_n_i0[ch] != PM_READ { amode = g_n_i0[ch] }
                            param_node = ch
                            param_ty_node = g_n_i1[ch]
                            mp_idx += 1
                            break
                        }
                        mp_idx += 1
                    }
                }
            }
            if chk_fn_node >= 0 && (g_n_i0[chk_fn_node] & FN_HAS_REQ) != 0 && !margs_may_mutate && chk_expr_may_mutate(aval) {
                margs_may_mutate = true
            }
            let sh0 = c.cl_hint_p0
            let sh1 = c.cl_hint_p1
            let stn0 = c.cl_hint_tn0
            if ui_method >= 0 && i + 1 < ast_clen(ui_method) && g_n_kind[aval] == NK_CLOSURE {
                let callback = g_n_i1[ast_child(ui_method, i + 1)]
                if callback >= 0 && g_n_kind[callback] == NK_TY_FN {
                    let p0 = if ast_clen(callback) > 0 { ast_child(callback, 0) } else { -1 }
                    let p1 = if ast_clen(callback) > 1 { ast_child(callback, 1) } else { -1 }
                    c.cl_hint_p0 = chk_ty_from_type_node(mut c, p0)
                    c.cl_hint_p1 = chk_ty_from_type_node(mut c, p1)
                    c.cl_hint_tn0 = if c.cl_hint_p0 == TY_NAMED { chk_tname_from_type_node(mut c, p0) } else { 0 }
                }
            }
            let aty = check_expr(mut c, aval, false)
            let atn = c.last_tn
            let atnode = c.last_tnode
            let atup = c.last_tup
            let aity = c.last_ity
            let aprov = c.last_prov
            let aarena = c.last_arena
            c.call_arg_provs.push(aprov)
            c.call_arg_arenas.push(aarena)
            c.cl_hint_p0 = sh0
            c.cl_hint_p1 = sh1
            c.cl_hint_tn0 = stn0
            if param_ty_node >= 0 {
                let ptk: i64 = g_n_kind[param_ty_node]
                let pty_m = chk_ty_from_type_node(mut c, param_ty_node)
                let p_may_alias = g_chk_has_alias != 0 && ptk == NK_TY_PATH && (sym_flags(g_n_sym1[param_ty_node]) & SYMF_PRIM_ANY) == 0
                if !(!p_may_alias && ptk == NK_TY_PATH && pty_m == aty && pty_m != TY_NAMED && (pty_m != TY_INT || chk_ity_from_sym(g_n_sym1[param_ty_node]) == ITY_NONE)) {
                    let saved_osym = c.cur_owner_sym
                    let saved_otn = c.cur_owner_tnode
                    if chk_fn_node == impl_fn_node && r_tnode >= 1 {
                        c.cur_owner_sym = g_n_sym0[r_tnode - 1]
                        c.cur_owner_tnode = r_tnode
                    } else if chk_fn_node == static_impl_fn {
                        let osym = g_n_sym1[static_impl_fn]
                        if osym > 0 {
                            c.cur_owner_sym = osym
                            var od = c_resolve_local_sym(mut c, g_n_mod[static_impl_fn], osym)
                            if od >= 0 && (g_n_kind[od] == NK_STRUCT || g_n_kind[od] == NK_ENUM) { c.cur_owner_tnode = od + 1 }
                        }
                    }
                    chk_check_value_lazy(mut c, 
                        pty_m,
                        chk_tnode_from_type_node(mut c, param_ty_node),
                        chk_tup_from_type_node(mut c, param_ty_node),
                        chk_ity_from_type_node(mut c, param_ty_node),
                        param_ty_node,
                        aty, atnode, atup, aity, aval, param_node,
                        CHK_CTX_MARG, if recv_is_path { recv_sym } else { 0 }, msym,
                        g_n_start[aval], g_n_end[aval]
                    )
                    c.cur_owner_sym = saved_osym
                    c.cur_owner_tnode = saved_otn
                }
            }
            if !is_mod_call && msym == SYM_PUSH && i == 0 && recv_is_path && r_tn == SYM_VEC {
                let rli = loc_find_sym(mut c, recv_sym)
                if rli >= 0 && aty != TY_ANY {
                    let cur_ve: i64 = c.loc_velem[rli]
                    if cur_ve == TY_ANY {
                        c.loc_velem[rli] = aty
                        c.fn_has_velem = 1
                        if aty == TY_FLOAT && c.loc_stmt_id[rli] >= 0 {
                            c.out_f64_vecs.push(c.loc_stmt_id[rli])
                        }
                    } else if cur_ve != aty && ((cur_ve == TY_FLOAT) != (aty == TY_FLOAT)) {
                        c_diag_error(mut c, 
                            "type_mismatch",
                            str.concat("argument type mismatch for `Vec.push`: expected `", str.concat(chk_ty_label(cur_ve), str.concat("`, found `", str.concat(chk_ty_label(aty), "`")))),
                            g_n_start[aval], g_n_end[aval],
                            "use `Vec[f64].new()` for floats or keep element types consistent"
                        )
                    }
                }
                // Guard against pushing arena-allocated or escaping borrowed/local values into outer Vec
                if c.cur_fn_is_generic_tmpl == 0 {
                    if (aarena > 0 || (c.cur_arena_depth > 0 && chk_is_arena_alloc_type(aty, atn, atnode, atup))) && c.arena_loc_marks.len() > 0 {
                        if rli < 0 || rli < c.arena_loc_marks[c.arena_loc_marks.len() - 1] {
                            c_diag_error(mut c, "arena_escape", "cannot push arena-allocated value into outer `Vec`", g_n_start[aval], g_n_end[aval], "allocate outside `with Arena.new()`")
                        }
                    }
                    if amode != PM_TAKE && chk_is_noncopy_type(aty, atn, atnode, atup) {
                        var aorig: i64 = aprov
                        if aorig == 0 && aval >= 0 && g_n_kind[aval] == NK_PATH &&
                            (chk_is_droppable_type(aty, atn, atnode) || aty == TY_STR)
                        {
                            let alidx = loc_find_sym(mut c, g_n_sym0[aval])
                            if alidx >= 0 && ((c.loc_flags[alidx] & LF_OWNED_VAL) != 0 || (c.loc_flags[alidx] & LF_TAKE_PARAM) != 0) {
                                aorig = alidx + 1
                            }
                        }
                        if aorig != 0 && aorig != PROV_STATIC_REF {
                            if rli < 0 {
                                c_diag_error(mut c, "borrowed_value_escape", "cannot push borrowed or local value into `static mut` `Vec`", g_n_start[aval], g_n_end[aval], "transfer ownership with `take` or clone it")
                            } else if (c.loc_flags[rli] & LF_PARAM) != 0 && (c.loc_flags[rli] & LF_TAKE_PARAM) == 0 {
                                let bad_o = chk_prov_has_non_self_origin(mut c, aorig, rli)
                                if bad_o > 0 {
                                    c_diag_error(mut c, "borrowed_value_escape", "cannot push borrowed or local value into `mut` parameter `Vec`", g_n_start[aval], g_n_end[aval], "transfer ownership with `take` or clone it")
                                }
                            } else {
                                let bad_inner = chk_prov_has_local_at_or_above(mut c, aorig, c.loc_blk_depth[rli] + 1)
                                if bad_inner > 0 {
                                    c_diag_error(mut c, 
                                        "dangling_ref_escape",
                                        str.concat("cannot push value borrowing inner local `", str.concat(chk_origin_label(mut c, bad_inner), "` into outer `Vec`")),
                                        g_n_start[aval], g_n_end[aval],
                                        "declare the value in the outer scope or clone it"
                                    )
                                } else {
                                    c.loc_prov[rli] = prov_union(mut c, c.loc_prov[rli], aorig)
                                }
                            }
                        }
                    }
                }
            }
            if amode == PM_TAKE {
                check_take_source(mut c, aval, g_n_start[aval], g_n_end[aval])
                check_active_borrows(mut c, aval, false, g_n_start[aval], g_n_end[aval])
                dbm_invalidate_var(mut c, root_place_sym(aval))
                mark_moved(mut c, aval, g_n_start[aval], g_n_end[aval])
            } else if amode == PM_MUT {
                check_place_mutable(mut c, aval, g_n_start[aval], g_n_end[aval])
                check_active_borrows(mut c, aval, false, g_n_start[aval], g_n_end[aval])
                if !(recv_ty == TY_SIMD && (msym == SYM_STORE || msym == SYM_STORE_VEC)) {
                    dbm_invalidate_var(mut c, root_place_sym(aval))
                }
            }
            i += 1
        }
        if mod_fn_node >= 0 {
            let fflags: i64 = g_n_i0[mod_fn_node]
            if discarded && (fflags & FN_MUST) != 0 {
                let lbl = if recv_is_path { str.concat(c_sym_str(c, recv_sym), str.concat(".", c_sym_str(c, msym))) } else { c_sym_str(c, msym) }
                c_diag_error(mut c, "unused_must", str.concat("unused `must` return value from `", str.concat(lbl, "`")), g_n_start[e], g_n_end[e], "bind, return, or handle the returned value")
            }
            var ci: i64 = mp_cursor
            while ci < mfcl {
                let ch = ast_child(mod_fn_node, ci)
                let ck: i64 = g_n_kind[ch]
                if ck == NK_CLAUSE_EFF {
                    let lbl = if recv_is_path { str.concat(c_sym_str(c, recv_sym), str.concat(".", c_sym_str(c, msym))) } else { c_sym_str(c, msym) }
                    check_effect_requirement(mut c, g_n_sym0[ch], lbl, g_n_start[e], g_n_end[e])
                }
                ci += 1
            }
            if (g_n_i0[mod_fn_node] & FN_HAS_REQ) != 0 {
                if margs_may_mutate {
                    c.out_req_called.push(mod_fn_node)
                    c.out_req_unproved.push(mod_fn_node)
                } else {
                    let lbl = if recv_is_path { str.concat(c_sym_str(c, recv_sym), str.concat(".", c_sym_str(c, msym))) } else { c_sym_str(c, msym) }
                    check_call_preconds(mut c, mod_fn_node, e, -1, lbl)
                }
            }
            let rty_n: i64 = g_n_i1[mod_fn_node]
            let rprov = chk_call_subst_ret_prov(mut c, mod_fn_node, e, -1, 0, maprov_mark, nargs)
            c.call_arg_provs.set_len(maprov_mark)
            c.call_arg_arenas.set_len(maprov_mark)
            let res_ty = chk_ty_from_type_node(mut c, rty_n)
            let res_tn = chk_tname_from_type_node(mut c, rty_n)
            let res_tnode = chk_tnode_from_type_node(mut c, rty_n)
            let res_tup = chk_tup_from_type_node(mut c, rty_n)
            c.last_tn = res_tn
            c.last_tnode = res_tnode
            c.last_tup = res_tup
            c.last_ity = chk_ity_from_type_node(mut c, rty_n)
            c.last_prov = rprov
            c.last_is_ref_val = if rty_n >= 0 && g_n_kind[rty_n] == NK_TY_REF { 1 } else { 0 }
            c.last_is_mut = if rty_n >= 0 && g_n_kind[rty_n] == NK_TY_REF && g_n_i0[rty_n] != 0 { 1 } else { 0 }
            c.last_arena = if c.cur_arena_depth > 0 && chk_is_arena_alloc_type(res_ty, res_tn, res_tnode, res_tup) { c.cur_arena_depth } else { 0 }
            return res_ty
        } else if static_impl_fn >= 0 {
            if (g_n_i0[static_impl_fn] & FN_HAS_REQ) != 0 {
                if margs_may_mutate {
                    c.out_req_called.push(static_impl_fn)
                    c.out_req_unproved.push(static_impl_fn)
                } else {
                    check_call_preconds(mut c, static_impl_fn, e, -1, c_sym_str(c, msym))
                }
            }
            let rty_n: i64 = g_n_i1[static_impl_fn]
            let rprov = chk_call_subst_ret_prov(mut c, static_impl_fn, e, -1, 0, maprov_mark, nargs)
            c.call_arg_provs.set_len(maprov_mark)
            c.call_arg_arenas.set_len(maprov_mark)
            if rty_n >= 0 {
                let saved_osym = c.cur_owner_sym
                let saved_otn = c.cur_owner_tnode
                let osym = g_n_sym1[static_impl_fn]
                if osym > 0 {
                    c.cur_owner_sym = osym
                    let od = c_resolve_local_sym(mut c, g_n_mod[static_impl_fn], osym)
                    if od >= 0 && (g_n_kind[od] == NK_STRUCT || g_n_kind[od] == NK_ENUM) { c.cur_owner_tnode = od + 1 }
                }
                let res_tn = chk_tname_from_type_node(mut c, rty_n)
                let res_tnode = chk_tnode_from_type_node(mut c, rty_n)
                let res_tup = chk_tup_from_type_node(mut c, rty_n)
                c.last_tn = res_tn
                c.last_tnode = res_tnode
                c.last_tup = res_tup
                c.last_ity = chk_ity_from_type_node(mut c, rty_n)
                let res_ty = chk_ty_from_type_node(mut c, rty_n)
                c.cur_owner_sym = saved_osym
                c.cur_owner_tnode = saved_otn
                c.last_prov = rprov
                c.last_is_ref_val = if g_n_kind[rty_n] == NK_TY_REF { 1 } else { 0 }
                c.last_is_mut = if g_n_kind[rty_n] == NK_TY_REF && g_n_i0[rty_n] != 0 { 1 } else { 0 }
                c.last_arena = if c.cur_arena_depth > 0 && chk_is_arena_alloc_type(res_ty, res_tn, res_tnode, res_tup) { c.cur_arena_depth } else { 0 }
                return res_ty
            }
        } else if impl_fn_node >= 0 {
            if (g_n_i0[impl_fn_node] & FN_HAS_REQ) != 0 {
                if margs_may_mutate {
                    c.out_req_called.push(impl_fn_node)
                    c.out_req_unproved.push(impl_fn_node)
                } else {
                    check_call_preconds(mut c, impl_fn_node, e, recv, c_sym_str(c, msym))
                }
            }
            let rprov = chk_call_subst_ret_prov(mut c, impl_fn_node, e, recv, r_prov, maprov_mark, nargs)
            c.call_arg_provs.set_len(maprov_mark)
            c.call_arg_arenas.set_len(maprov_mark)
            if r_tnode >= 1 && !is_ui_handle {
                let rty_n: i64 = g_n_i1[impl_fn_node]
                if rty_n >= 0 {
                    let saved_osym = c.cur_owner_sym
                    let saved_otn = c.cur_owner_tnode
                    c.cur_owner_sym = g_n_sym0[r_tnode - 1]
                    c.cur_owner_tnode = r_tnode
                    let res_tn = chk_tname_from_type_node(mut c, rty_n)
                    let res_tnode = chk_tnode_from_type_node(mut c, rty_n)
                    let res_tup = chk_tup_from_type_node(mut c, rty_n)
                    c.last_tn = res_tn
                    c.last_tnode = res_tnode
                    c.last_tup = res_tup
                    c.last_ity = chk_ity_from_type_node(mut c, rty_n)
                    let res_ty = chk_ty_from_type_node(mut c, rty_n)
                    c.cur_owner_sym = saved_osym
                    c.cur_owner_tnode = saved_otn
                    c.last_prov = rprov
                    c.last_is_ref_val = if g_n_kind[rty_n] == NK_TY_REF { 1 } else { 0 }
                    c.last_is_mut = if g_n_kind[rty_n] == NK_TY_REF && g_n_i0[rty_n] != 0 { 1 } else { 0 }
                    c.last_arena = if c.cur_arena_depth > 0 && chk_is_arena_alloc_type(res_ty, res_tn, res_tnode, res_tup) { c.cur_arena_depth } else if rprov != 0 { r_arena } else { 0 }
                    return res_ty
                }
            }
        } else {
            c.call_arg_provs.set_len(maprov_mark)
            c.call_arg_arenas.set_len(maprov_mark)
        }
        // Ambient builtin constructors (`Vec.new()`, `Bytes.new()`, `StrVec.new()`, `StringBuilder.new()`, `Arena.new()`)
        if chk_is_vec_init(e) {
            c.last_tn = SYM_VEC
            c.last_tnode = 0 - SYM_VEC - 100
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            return TY_NAMED
        }
        if recv_is_path && loc_find_sym(mut c, recv_sym) < 0 {
            if recv_sym == SYM_BYTES && (msym == SYM_NEW || msym == SYM_WITH_CAPACITY || msym == SYM_ZEROED || msym == CS_FROM_STR) {
                c.last_tn = SYM_BYTES
                c.last_tnode = 0 - SYM_BYTES - 100
                c.last_prov = 0
                c.last_arena = 0
                c.last_is_ref_val = 0
                c.last_is_mut = 0
                return TY_NAMED
            }
            if recv_sym == SYM_STRVEC && (msym == SYM_NEW || msym == SYM_WITH_CAPACITY) {
                c.last_tn = SYM_STRVEC
                c.last_tnode = 0 - SYM_STRVEC - 100
                c.last_prov = 0
                c.last_arena = 0
                c.last_is_ref_val = 0
                c.last_is_mut = 0
                return TY_NAMED
            }
            if recv_sym == SYM_SB && (msym == SYM_NEW || msym == SYM_WITH_CAPACITY) {
                c.last_tn = SYM_SB
                c.last_tnode = 0 - SYM_SB - 100
                c.last_prov = 0
                c.last_arena = 0
                c.last_is_ref_val = 0
                c.last_is_mut = 0
                return TY_NAMED
            }
            if recv_sym == SYM_ARENA && msym == SYM_NEW {
                c.last_tn = SYM_ARENA
                c.last_tnode = 0 - SYM_ARENA - 100
                c.last_prov = 0
                c.last_arena = 0
                c.last_is_ref_val = 0
                c.last_is_mut = 0
                return TY_NAMED
            }
        }
        let ret_tn = chk_method_ret_tname(mut c, recv, msym, r_tn)
        c.last_tn = ret_tn
        c.last_tnode = if ret_tn > 0 && chk_is_ambient_builtin_sym(ret_tn) { 0 - ret_tn - 100 } else { TNODE_NONE }
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        c.last_is_ref_val = 0
        c.last_is_mut = 0
        return chk_method_ret_ty(mut c, recv, msym, recv_ty, r_tn, mod_fn_node)
    }

    if k == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[e]
        let fsym: i64 = g_n_sym0[e]
        let _ = check_expr(mut c, base, false)
        let base_tn = c.last_tn
        let base_tnode = c.last_tnode
        let base_tup = c.last_tup
        let base_prov = c.last_prov
        let base_arena = c.last_arena
        let base_is_mut = c.last_is_mut
        if base >= 0 && g_n_kind[base] == NK_PATH {
            let bsym: i64 = g_n_sym0[base]
            if loc_find_sym(mut c, bsym) < 0 {
                let tmod = mod_resolve_alias_sym(c.cur_mod, bsym)
                if tmod >= 0 {
                    let sym = c_resolve_member_sym(mut c, tmod, fsym)
                    if sym < 0 {
                        c_diag_error(mut c, 
                            "unknown_module_item",
                            str.concat("module `", str.concat(g_mod_key.get(tmod), str.concat("` has no item `", str.concat(c_sym_str(c, fsym), "`")))),
                            g_n_start[e], g_n_end[e], ""
                        )
                    } else if tmod != c.cur_mod && c.res_pub == 0 {
                        c_diag_error(mut c, 
                            "private_item",
                            str.concat("item `", str.concat(c_sym_str(c, fsym), str.concat("` in module `", str.concat(g_mod_key.get(tmod), "` is private")))),
                            g_n_start[e], g_n_end[e], "mark it `pub` to access from another module"
                        )
                    } else if g_n_kind[sym] == NK_FN {
                        if (g_n_i0[sym] & FN_HAS_REQ) != 0 { c.out_req_unproved.push(sym) }
                        chk_mark_fn_refines_unproved(mut c, sym)
                        c.last_tn = 0
                        c.last_tnode = 0
                        c.last_tup = 0
                        c.last_ity = 0
                        return TY_FN
                    } else if g_n_kind[sym] == NK_CONST || g_n_kind[sym] == NK_STATIC {
                        let gk = (tmod << 32) | (c.res_sym & 0xFFFFFFFF)
                        c.last_tn = g_global_tn.get_or(gk, 0)
                        c.last_tnode = g_global_tnode.get_or(gk, 0)
                        c.last_tup = g_global_tup.get_or(gk, 0)
                        c.last_ity = g_global_ity.get_or(gk, 0)
                        return g_global_ty.get_or(gk, TY_ANY)
                    }
                    c.last_tn = 0
                    c.last_tnode = 0
                    c.last_tup = 0
                    c.last_ity = 0
                    return TY_ANY
                }
                // Enum unit variant access `Color.Red`
                let en = chk_resolve_enum_node(mut c, bsym)
                if en >= 0 {
                    let vnode = chk_find_enum_variant(en, fsym)
                    if vnode >= 0 {
                        if g_n_i0[vnode] > 0 {
                            c_diag_error(mut c, 
                                "arity_mismatch",
                                str.concat("enum variant `", str.concat(c_sym_str(c, bsym), str.concat(".", str.concat(c_sym_str(c, fsym), str.concat("` expects ", str.concat(str.from_i64(g_n_i0[vnode]), " argument(s), got 0")))))),
                                g_n_start[e], g_n_end[e], ""
                            )
                        }
                        c.last_tn = g_n_sym0[en]
                        c.last_tnode = en + 1
                        c.last_tup = 0
                        c.last_ity = 0
                        return TY_NAMED
                    }
                    c_diag_error(mut c, 
                        "unknown_variant",
                        str.concat("enum `", str.concat(c_sym_str(c, bsym), str.concat("` has no variant `", str.concat(c_sym_str(c, fsym), "`")))),
                        g_n_start[e], g_n_end[e], ""
                    )
                    c.last_tn = g_n_sym0[en]
                    c.last_tnode = en + 1
                    c.last_tup = 0
                    c.last_ity = 0
                    return TY_NAMED
                }
            }
        } else if base >= 0 && g_n_kind[base] == NK_FIELD_ACCESS {
            // Module-qualified enum unit variant `mod.Color.Red`
            let b0: i64 = g_n_i0[base]
            if b0 >= 0 && g_n_kind[b0] == NK_PATH && loc_find_sym(mut c, g_n_sym0[b0]) < 0 {
                let tmod = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[b0])
                if tmod >= 0 {
                    let en = c_resolve_member_sym(mut c, tmod, g_n_sym0[base])
                    if en >= 0 && g_n_kind[en] == NK_ENUM {
                        let vnode = chk_find_enum_variant(en, fsym)
                        if vnode >= 0 {
                            if g_n_i0[vnode] > 0 {
                                c_diag_error(mut c, 
                                    "arity_mismatch",
                                    str.concat("enum variant `", str.concat(c_sym_str(c, g_n_sym0[en]), str.concat(".", str.concat(c_sym_str(c, fsym), str.concat("` expects ", str.concat(str.from_i64(g_n_i0[vnode]), " argument(s), got 0")))))),
                                    g_n_start[e], g_n_end[e], ""
                                )
                            }
                            c.last_tn = g_n_sym0[en]
                            c.last_tnode = en + 1
                            c.last_tup = 0
                            c.last_ity = 0
                            return TY_NAMED
                        }
                    }
                }
            }
        }
        // Tuple element projection `t.0`, `t.1`, ...
        if base_tup > 0 {
            let tidx = sym_parse_tuple_idx(fsym)
            if tidx >= 0 {
                let tok = chk_tup_elem_slice(c_sym_str(c, base_tup), tidx)
                if str.len(tok) > 0 {
                    let fty = chk_tup_elem_ty(tok)
                    let ftn = chk_tup_elem_tname(tok)
                    let ftnode = chk_tup_elem_tnode(tok)
                    let ftup = chk_tup_elem_tup(mut c, tok)
                    c.last_tn = ftn
                    c.last_tnode = ftnode
                    c.last_tup = ftup
                    c.last_ity = ITY_NONE
                    c.last_is_mut = base_is_mut
                    if chk_is_noncopy_type(fty, ftn, ftnode, ftup) {
                        c.last_prov = base_prov
                        c.last_arena = base_arena
                    } else {
                        c.last_prov = 0
                        c.last_arena = 0
                    }
                    return fty
                }
            }
        }
        var snode: i64 = -1
        if base_tnode >= 1 && g_n_kind[base_tnode - 1] == NK_STRUCT {
            snode = base_tnode - 1
        } else if base_tn > 0 {
            snode = chk_resolve_struct_node(mut c, base_tn)
        }
        if snode >= 0 {
            let fnode = chk_find_struct_field(snode, fsym)
            if fnode >= 0 {
                let fty: i64 = g_n_i0[fnode]
                let rft = chk_ty_from_type_node(mut c, fty)
                let rftn = chk_tname_from_type_node(mut c, fty)
                let rftnode = chk_tnode_from_type_node(mut c, fty)
                let rftup = chk_tup_from_type_node(mut c, fty)
                c.last_tn = rftn
                c.last_tnode = rftnode
                c.last_tup = rftup
                c.last_ity = chk_ity_from_type_node(mut c, fty)
                c.last_field_ty = fty
                c.last_is_mut = base_is_mut
                if chk_is_noncopy_type(rft, rftn, rftnode, rftup) {
                    var fp = base_prov
                    if fp == 0 && base >= 0 && g_n_kind[base] == NK_PATH && g_struct_has_drop.contains(snode) {
                        let bidx = loc_find_sym(mut c, g_n_sym0[base])
                        if bidx >= 0 { fp = bidx + 1 }
                    }
                    c.last_prov = fp
                    c.last_arena = base_arena
                } else {
                    c.last_prov = 0
                    c.last_arena = 0
                }
                return rft
            }
        }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        c.last_is_mut = base_is_mut
        return TY_ANY
    }

    if k == NK_UNARY {
        let op: i64 = g_n_i0[e]
        let inner: i64 = g_n_i1[e]
        if op == UOP_NEG && inner >= 0 && g_n_kind[inner] == NK_LIT_INT && g_n_sym1[inner] > 0 {
            let sity = chk_ity_from_sym(g_n_sym1[inner])
            if sity != ITY_NONE {
                chk_check_int_lit_range_ity(mut c, sity, e, g_n_start[e], g_n_end[e])
                c.last_ity = sity
                return TY_INT
            }
        }
        let it = check_expr(mut c, inner, false)
        let itn = c.last_tn
        let itnode = c.last_tnode
        let itup = c.last_tup
        let iity = c.last_ity
        let iprov = c.last_prov
        let iarena = c.last_arena
        if op == UOP_TAKE {
            check_take_source(mut c, inner, g_n_start[e], g_n_end[e])
            check_active_borrows(mut c, inner, false, g_n_start[e], g_n_end[e])
            mark_moved(mut c, inner, g_n_start[e], g_n_end[e])
        } else if op == UOP_MUT {
            check_place_mutable(mut c, inner, g_n_start[e], g_n_end[e])
        } else if op == UOP_NOT {
            if it != TY_ANY && it != TY_BOOL {
                c_diag_error(mut c, "type_mismatch", str.concat("cannot apply `!` to `", str.concat(chk_ty_label(it), "`")), g_n_start[e], g_n_end[e], "")
            }
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            return TY_BOOL
        } else if op == UOP_BITNOT {
            c.last_tn = if it == TY_SIMD { itn } else { 0 }
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            return if it == TY_SIMD { TY_SIMD } else { TY_INT }
        }
        if op == UOP_MUT || op == UOP_TAKE {
            c.last_tn = itn
            c.last_tnode = itnode
            c.last_tup = itup
            c.last_ity = iity
            c.last_prov = if op == UOP_TAKE { 0 } else { iprov }
            c.last_arena = iarena
            c.last_is_mut = if op == UOP_MUT { 1 } else { 0 }
        } else {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
        }
        return it
    }

    if k == NK_IF {
        let is_tail = c.checking_tail
        let in_ret = c.in_ret_pos
        if is_tail != 0 { c.checking_tail = 0 }
        if in_ret != 0 { c.in_ret_pos = 0 }
        let cond: i64 = g_n_i0[e]
        let then_b: i64 = g_n_i1[e]
        let else_e: i64 = g_n_i2[e]
        let ct = check_expr(mut c, cond, false)
        if ct != TY_ANY && ct != TY_BOOL {
            c_diag_error(mut c, "type_mismatch", str.concat("`if` condition must be `bool`, found `", str.concat(chk_ty_label(ct), "`")), g_n_start[cond], g_n_end[cond], "")
        }
        let nloc = c.loc_flags.len()
        let pre_mark = c.snap_fl.len()
        var i: i64 = 0
        while i < nloc {
            c.snap_fl.push(c.loc_flags[i])
            c.snap_lt.push(c.loc_lt_len[i])
            c.snap_hr.push(c.loc_headroom[i])
            c.snap_lo.push(c.loc_len_of[i])
            c.snap_cv.push(c.loc_const[i])
            i += 1
        }
        apply_dbm_guard(mut c, cond)
        bind_condition_locals(mut c, cond)
        if else_e >= 0 {
            c.checking_tail = is_tail
            c.in_ret_pos = in_ret
        }
        let then_ty = check_block_with_void(mut c, then_b, discarded)
        c.checking_tail = 0
        c.in_ret_pos = 0
        let then_tn = c.last_tn
        let then_tnode = c.last_tnode
        let then_tup = c.last_tup
        let then_ity = c.last_ity
        let then_prov = c.last_prov
        let then_arena = c.last_arena
        let then_is_ref = c.last_is_ref_val
        let then_is_mut = c.last_is_mut
        loc_truncate(mut c, nloc)
        let then_mark = c.snap_fl.len()
        i = 0
        while i < nloc {
            c.snap_fl.push(c.loc_flags[i])
            c.snap_lt.push(c.loc_lt_len[i])
            c.snap_hr.push(c.loc_headroom[i])
            c.snap_lo.push(c.loc_len_of[i])
            c.snap_cv.push(c.loc_const[i])
            let pi = pre_mark + i
            c.loc_flags[i] = c.snap_fl[pi]
            c.loc_lt_len[i] = c.snap_lt[pi]
            c.loc_headroom[i] = c.snap_hr[pi]
            c.loc_len_of[i] = c.snap_lo[pi]
            c.loc_const[i] = c.snap_cv[pi]
            i += 1
        }
        let then_exits = expr_always_exits(then_b)
        if else_e < 0 && then_exits {
            c.snap_fl.set_len(pre_mark)
            c.snap_lt.set_len(pre_mark)
            c.snap_hr.set_len(pre_mark)
            c.snap_lo.set_len(pre_mark)
            c.snap_cv.set_len(pre_mark)
            apply_dbm_neg_guard(mut c, cond)
            c.last_tn = then_tn
            c.last_tnode = then_tnode
            c.last_tup = then_tup
            c.last_ity = then_ity
            c.last_prov = then_prov
            c.last_arena = then_arena
            c.last_is_ref_val = then_is_ref
            c.last_is_mut = then_is_mut
            return then_ty
        }
        if else_e < 0 && is_tail != 0 {
            if c.cur_fn_has_ens != 0 && c.cur_fn_node >= 0 { c.out_ens_unproved.push(c.cur_fn_node) }
            if c.cur_fn_ret_refine >= 0 {
                c.out_refine_unproved.push(c.cur_fn_ret_refine)
                if c.cur_fn_node >= 0 { c.out_refine_unproved.push(c.cur_fn_node) }
            }
        }
        var else_ty: i64 = TY_ANY
        var else_tn: i64 = 0
        var else_tnode: i64 = 0
        var else_tup: i64 = 0
        var else_ity: i64 = 0
        var else_prov: i64 = 0
        var else_arena: i64 = 0
        var else_is_ref: i64 = 0
        var else_is_mut: i64 = 0
        if else_e >= 0 {
            apply_dbm_neg_guard(mut c, cond)
            c.checking_tail = is_tail
            c.in_ret_pos = in_ret
            else_ty = check_expr(mut c, else_e, discarded)
            c.checking_tail = 0
            c.in_ret_pos = 0
            else_tn = c.last_tn
            else_tnode = c.last_tnode
            else_tup = c.last_tup
            else_ity = c.last_ity
            else_prov = c.last_prov
            else_arena = c.last_arena
            else_is_ref = c.last_is_ref_val
            else_is_mut = c.last_is_mut
        }
        i = 0
        while i < nloc {
            let efl: i64 = c.loc_flags[i]
            let tfl: i64 = c.snap_fl[then_mark + i]
            let pfl: i64 = c.snap_fl[pre_mark + i]
            var joined_dbm = (tfl & efl) & LF_DBM_MASK
            if (joined_dbm & LF_HAS_CONST) != 0 && c.snap_cv[then_mark + i] != c.loc_const[i] {
                joined_dbm = joined_dbm & ~LF_HAS_CONST
            }
            let base_fl = (pfl & ~LF_DBM_MASK) | ((tfl | efl) & LF_MOVED)
            c.loc_flags[i] = base_fl | joined_dbm
            let tlt: i64 = c.snap_lt[then_mark + i]
            if !dbm_id_eq(mut c, tlt, c.loc_lt_len[i]) {
                c.loc_lt_len[i] = 0
                c.loc_headroom[i] = 0
            } else {
                let thr: i64 = c.snap_hr[then_mark + i]
                if thr < c.loc_headroom[i] { c.loc_headroom[i] = thr }
            }
            if !dbm_id_eq(mut c, c.snap_lo[then_mark + i], c.loc_len_of[i]) { c.loc_len_of[i] = 0 }
            i += 1
        }
        c.snap_fl.set_len(pre_mark)
        c.snap_lt.set_len(pre_mark)
        c.snap_hr.set_len(pre_mark)
        c.snap_lo.set_len(pre_mark)
        c.snap_cv.set_len(pre_mark)
        let else_exits = else_e >= 0 && expr_always_exits(else_e)
        if then_exits && else_e >= 0 {
            c.last_tn = else_tn
            c.last_tnode = else_tnode
            c.last_tup = else_tup
            c.last_ity = else_ity
            c.last_prov = else_prov
            c.last_arena = else_arena
            c.last_is_ref_val = else_is_ref
            c.last_is_mut = else_is_mut
            return else_ty
        }
        if !discarded && else_e >= 0 && !then_exits && !else_exits {
            chk_check_value_against_type(mut c, 
                then_ty, then_tnode, then_tup, then_ity, -1,
                else_ty, else_tnode, else_tup, else_ity, -1,
                e, "`if`/`else` branch type mismatch: ", g_n_start[else_e], g_n_end[else_e]
            )
        }
        c.last_tn = then_tn
        c.last_tnode = then_tnode
        c.last_tup = then_tup
        c.last_ity = then_ity
        c.last_prov = if else_e >= 0 && !else_exits { prov_union(mut c, then_prov, else_prov) } else { then_prov }
        c.last_arena = if else_e >= 0 && !else_exits && else_arena > then_arena { else_arena } else { then_arena }
        c.last_is_ref_val = if then_is_ref != 0 || (else_e >= 0 && !else_exits && else_is_ref != 0) { 1 } else { 0 }
        c.last_is_mut = if then_is_mut != 0 && (else_e < 0 || else_exits || else_is_mut != 0) { 1 } else { 0 }
        return then_ty
    }

    if k == NK_RETURN {
        let rv: i64 = g_n_i0[e]
        if rv >= 0 {
            let need_tail = if c.cur_fn_has_ens != 0 || c.cur_fn_ret_refine >= 0 { 1 } else { 0 }
            c.checking_tail = need_tail
            c.in_ret_pos = 1
            let rty = check_expr(mut c, rv, false)
            c.checking_tail = 0
            c.in_ret_pos = 0
            let rtn = c.last_tn
            let rtnode = c.last_tnode
            let rtup = c.last_tup
            let rity = c.last_ity
            let rprov = c.last_prov
            let rarena = c.last_arena
            let ris_mut = c.last_is_mut
            check_return_ownership_and_escape(mut c, rv, rty, rtn, rtnode, rtup, rprov, rarena, ris_mut, g_n_start[e], g_n_end[e])
            let pass_ty_node: i64 = if c.cur_fn_ret_refine >= 0 { -1 } else { c.cur_fn_ret_ty_node }
            chk_check_value_against_type(mut c, 
                c.cur_fn_ret_ty, c.cur_fn_ret_tnode, c.cur_fn_ret_tup, c.cur_fn_ret_ity, pass_ty_node,
                rty, rtnode, rtup, rity, rv, e,
                "return type mismatch: ", g_n_start[e], g_n_end[e]
            )
            if c.cur_fn_ret_refine >= 0 && c.cur_fn_ret_ty_node >= 0 {
                chk_check_int_lit_range_ty(mut c, c.cur_fn_ret_ty_node, rv, g_n_start[e], g_n_end[e])
            }
        } else {
            if c.cur_fn_has_ens != 0 && c.cur_fn_node >= 0 { c.out_ens_unproved.push(c.cur_fn_node) }
            if c.cur_fn_ret_refine >= 0 {
                c.out_refine_unproved.push(c.cur_fn_ret_refine)
                if c.cur_fn_node >= 0 { c.out_refine_unproved.push(c.cur_fn_node) }
            }
        }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        return TY_ANY
    }

    if k == NK_BLOCK { return check_block(mut c, e) }

    if k == NK_WHILE {
        let cond: i64 = g_n_i0[e]
        let body: i64 = g_n_i1[e]
        let nloc = c.loc_flags.len()
        if dbm_has_any_facts(mut c, nloc) {
            dbm_prescan_loop_mutations_ctx(mut c, cond, nloc, -1)
            dbm_prescan_loop_mutations_ctx(mut c, body, nloc, cond)
        }
        let ct = check_expr(mut c, cond, false)
        if ct != TY_ANY && ct != TY_BOOL {
            c_diag_error(mut c, "type_mismatch", str.concat("`while` condition must be `bool`, found `", str.concat(chk_ty_label(ct), "`")), g_n_start[cond], g_n_end[cond], "")
        }
        let smark = c.snap_fl.len()
        var i: i64 = 0
        while i < nloc {
            c.snap_fl.push(c.loc_flags[i])
            c.snap_lt.push(c.loc_lt_len[i])
            c.snap_hr.push(c.loc_headroom[i])
            c.snap_lo.push(c.loc_len_of[i])
            c.snap_cv.push(c.loc_const[i])
            i += 1
        }
        c.loop_starts.push(g_n_start[e])
        apply_dbm_guard(mut c, cond)
        bind_condition_locals(mut c, cond)
        let _ = check_block(mut c, body)
        loc_truncate(mut c, nloc)
        let _ = c.loop_starts.pop()
        i = 0
        while i < nloc {
            let bfl: i64 = c.loc_flags[i]
            let sfl: i64 = c.snap_fl[smark + i]
            var joined_dbm = (bfl & sfl) & LF_DBM_MASK
            if (joined_dbm & LF_HAS_CONST) != 0 && c.snap_cv[smark + i] != c.loc_const[i] {
                joined_dbm = joined_dbm & ~LF_HAS_CONST
            }
            let base_fl = (sfl & ~LF_DBM_MASK) | (bfl & LF_MOVED)
            c.loc_flags[i] = base_fl | joined_dbm
            c.loc_const[i] = c.snap_cv[smark + i]
            let slt: i64 = c.snap_lt[smark + i]
            if !dbm_id_eq(mut c, slt, c.loc_lt_len[i]) {
                c.loc_lt_len[i] = 0
                c.loc_headroom[i] = 0
            } else {
                let shr: i64 = c.snap_hr[smark + i]
                if shr < c.loc_headroom[i] { c.loc_headroom[i] = shr }
            }
            if !dbm_id_eq(mut c, c.snap_lo[smark + i], c.loc_len_of[i]) { c.loc_len_of[i] = 0 }
            i += 1
        }
        c.snap_fl.set_len(smark)
        c.snap_lt.set_len(smark)
        c.snap_hr.set_len(smark)
        c.snap_lo.set_len(smark)
        c.snap_cv.set_len(smark)
        c.last_tn = 0
        return TY_ANY
    }

    if k == NK_LOOP {
        let body: i64 = g_n_i0[e]
        let nloc = c.loc_flags.len()
        if dbm_has_any_facts(mut c, nloc) { dbm_prescan_loop_mutations(mut c, body, nloc) }
        c.loop_starts.push(g_n_start[e])
        let _ = check_block(mut c, body)
        let _ = c.loop_starts.pop()
        c.last_tn = 0
        return TY_ANY
    }

    if k == NK_FOR {
        let iter_e: i64 = g_n_i0[e]
        let body: i64 = g_n_i1[e]
        let vsym: i64 = g_n_sym0[e]
        let _ = check_expr(mut c, iter_e, false)
        let mark = c.loc_flags.len()
        var fl: i64 = 0
        var lt_vec: i64 = 0
        if iter_e >= 0 && g_n_kind[iter_e] == NK_RANGE {
            let rlo: i64 = g_n_i0[iter_e]
            let rhi: i64 = g_n_i1[iter_e]
            let incl: i64 = g_n_i2[iter_e]
            if is_expr_nonneg(mut c, rlo) { fl = fl | LF_NONNEG }
            if incl == 0 && rhi >= 0 {
                lt_vec = expr_len_of_vec(mut c, rhi)
            }
            if (fl & LF_NONNEG) != 0 && rhi >= 0 {
                if lt_vec != 0 || expr_len_of_vec(mut c, rhi) != 0 ||
                   (g_n_kind[rhi] == NK_LIT_INT && g_n_i0[rhi] >= 0 && g_n_i0[rhi] <= SAFE_IDX_MAX)
                {
                    fl = fl | LF_SAFE_IDX
                }
            }
        }
        loc_push(mut c, vsym, fl, 0, lt_vec, 0, 0)
        if dbm_has_any_facts(mut c, mark + 1) { dbm_prescan_loop_mutations(mut c, body, mark + 1) }
        c.loop_starts.push(g_n_start[e])
        let _ = check_block(mut c, body)
        let _ = c.loop_starts.pop()
        loc_truncate(mut c, mark)
        c.last_tn = 0
        return TY_ANY
    }

    if k == NK_MATCH {
        let is_tail = c.checking_tail
        let in_ret = c.in_ret_pos
        if is_tail != 0 { c.checking_tail = 0 }
        if in_ret != 0 { c.in_ret_pos = 0 }
        let _ = check_expr(mut c, g_n_i0[e], false)
        let scrut_tnode = c.last_tnode
        let scrut_tup = c.last_tup
        var scrut_en: i64 = -1
        if scrut_tnode >= 1 && g_n_kind[scrut_tnode - 1] == NK_ENUM {
            scrut_en = scrut_tnode - 1
            chk_check_enum_exhaustiveness(mut c, e, scrut_en)
        }
        let nloc = c.loc_flags.len()
        let pre_mark = c.snap_fl.len()
        var si: i64 = 0
        while si < nloc {
            c.snap_fl.push(c.loc_flags[si])
            c.snap_lt.push(c.loc_lt_len[si])
            c.snap_hr.push(c.loc_headroom[si])
            c.snap_lo.push(c.loc_len_of[si])
            c.snap_cv.push(c.loc_const[si])
            si += 1
        }
        // Accumulator slice in g_snap_* for sound pointwise-intersection across arms
        let acc_mark = c.snap_fl.len()
        si = 0
        while si < nloc {
            c.snap_fl.push(c.snap_fl[pre_mark + si])
            c.snap_lt.push(c.snap_lt[pre_mark + si])
            c.snap_hr.push(c.snap_hr[pre_mark + si])
            c.snap_lo.push(c.snap_lo[pre_mark + si])
            c.snap_cv.push(c.snap_cv[pre_mark + si])
            si += 1
        }
        var acc_inited = false
        let n = ast_clen(e)
        var res_ty: i64 = TY_ANY
        var res_tn: i64 = 0
        var res_tnode: i64 = 0
        var res_tup: i64 = 0
        var res_prov: i64 = 0
        var res_arena: i64 = 0
        var res_is_ref: i64 = 0
        var res_is_mut: i64 = 1
        var res_set = false
        var res_mixed = false
        var has_irrefut = scrut_en >= 0
        var i: i64 = 0
        while i < n {
            // Restore pre-match DBM state before EVERY arm!
            si = 0
            while si < nloc {
                let pi = pre_mark + si
                c.loc_flags[si] = c.snap_fl[pi]
                c.loc_lt_len[si] = c.snap_lt[pi]
                c.loc_headroom[si] = c.snap_hr[pi]
                c.loc_len_of[si] = c.snap_lo[pi]
                c.loc_const[si] = c.snap_cv[pi]
                si += 1
            }
            let arm = ast_child(e, i)
            let mark = c.loc_flags.len()
            c.cur_blk_depth += 1
            let gd: i64 = g_n_i1[arm]
            if gd < 0 && chk_pat_is_irrefutable(mut c, g_n_i0[arm]) { has_irrefut = true }
            bind_match_pat_locals(mut c, g_n_i0[arm], scrut_en, scrut_tup)
            if gd >= 0 { let _ = check_expr(mut c, gd, false) }
            let abody: i64 = g_n_i2[arm]
            c.checking_tail = is_tail
            c.in_ret_pos = in_ret
            let aty = check_expr(mut c, abody, false)
            c.checking_tail = 0
            c.in_ret_pos = 0
            let atn = c.last_tn
            let atnode = c.last_tnode
            let atup = c.last_tup
            let arm_exits = expr_always_exits(abody)
            var aprov = c.last_prov
            let aarena = c.last_arena
            let ais_ref = c.last_is_ref_val
            let ais_mut = c.last_is_mut
            if !arm_exits {
                if aprov != 0 { aprov = prov_escape_inner_locals(mut c, aprov, mark) }
                if c.cur_fn_ret_is_ref != 0 {
                    let ars = root_place_sym(abody)
                    if ars > 0 && loc_find_sym(mut c, ars) >= mark {
                        c.last_escaped_name = c_sym_str(c, ars)
                        aprov = prov_add(mut c, aprov, PROV_ESCAPED_LOC)
                    }
                }
                res_prov = prov_union(mut c, res_prov, aprov)
                if aarena > res_arena { res_arena = aarena }
                if ais_ref != 0 { res_is_ref = 1 }
                if ais_mut == 0 { res_is_mut = 0 }
                // Join this arm's DBM state into accumulator
                if !acc_inited {
                    si = 0
                    while si < nloc {
                        let ai = acc_mark + si
                        c.snap_fl[ai] = c.loc_flags[si]
                        c.snap_lt[ai] = c.loc_lt_len[si]
                        c.snap_hr[ai] = c.loc_headroom[si]
                        c.snap_lo[ai] = c.loc_len_of[si]
                        c.snap_cv[ai] = c.loc_const[si]
                        si += 1
                    }
                    acc_inited = true
                } else {
                    si = 0
                    while si < nloc {
                        let ai = acc_mark + si
                        let afl: i64 = c.snap_fl[ai]
                        let bfl: i64 = c.loc_flags[si]
                        var joined_dbm = (afl & bfl) & LF_DBM_MASK
                        if (joined_dbm & LF_HAS_CONST) != 0 && c.snap_cv[ai] != c.loc_const[si] {
                            joined_dbm = joined_dbm & ~LF_HAS_CONST
                        }
                        c.snap_fl[ai] = (afl & ~LF_DBM_MASK) | ((afl | bfl) & LF_MOVED) | joined_dbm
                        if !dbm_id_eq(mut c, c.snap_lt[ai], c.loc_lt_len[si]) {
                            c.snap_lt[ai] = 0
                            c.snap_hr[ai] = 0
                        } else if c.loc_headroom[si] < c.snap_hr[ai] {
                            c.snap_hr[ai] = c.loc_headroom[si]
                        }
                        if !dbm_id_eq(mut c, c.snap_lo[ai], c.loc_len_of[si]) { c.snap_lo[ai] = 0 }
                        si += 1
                    }
                }
            }
            if !arm_exits && aty != TY_ANY {
                if !res_set {
                    res_ty = aty
                    res_tn = atn
                    res_tnode = atnode
                    res_tup = atup
                    res_set = true
                } else {
                    let mism = res_ty != aty ||
                        (res_ty == TY_NAMED && res_tnode != 0 && atnode != 0 && !chk_tnodes_same(res_tnode, atnode)) ||
                        (res_ty == TY_NAMED && res_tup > 0 && atup > 0 && !chk_tup_compat(mut c, res_tup, atup))
                    if mism {
                        res_mixed = true
                        if !discarded {
                            chk_check_value_against_type(mut c, 
                                res_ty, res_tnode, res_tup, ITY_NONE, -1,
                                aty, atnode, atup, ITY_NONE, -1,
                                arm, "`match` arm type mismatch: ", g_n_start[abody], g_n_end[abody]
                            )
                        }
                    }
                }
            }
            c.cur_blk_depth -= 1
            loc_truncate(mut c, mark)
            i += 1
        }
        if is_tail != 0 && !has_irrefut {
            if c.cur_fn_has_ens != 0 && c.cur_fn_node >= 0 { c.out_ens_unproved.push(c.cur_fn_node) }
            if c.cur_fn_ret_refine >= 0 {
                c.out_refine_unproved.push(c.cur_fn_ret_refine)
                if c.cur_fn_node >= 0 { c.out_refine_unproved.push(c.cur_fn_node) }
            }
        }
        // Install joined DBM state (if non-exhaustive, also intersect with pre-match state!)
        si = 0
        while si < nloc {
            if acc_inited {
                let ai = acc_mark + si
                if !has_irrefut {
                    let pi = pre_mark + si
                    let afl: i64 = c.snap_fl[ai]
                    let pfl: i64 = c.snap_fl[pi]
                    var joined_dbm = (afl & pfl) & LF_DBM_MASK
                    if (joined_dbm & LF_HAS_CONST) != 0 && c.snap_cv[ai] != c.snap_cv[pi] {
                        joined_dbm = joined_dbm & ~LF_HAS_CONST
                    }
                    c.loc_flags[si] = (pfl & ~LF_DBM_MASK) | ((afl | pfl) & LF_MOVED) | joined_dbm
                    c.loc_const[si] = c.snap_cv[pi]
                    if !dbm_id_eq(mut c, c.snap_lt[ai], c.snap_lt[pi]) {
                        c.loc_lt_len[si] = 0
                        c.loc_headroom[si] = 0
                    } else {
                        c.loc_lt_len[si] = c.snap_lt[ai]
                        c.loc_headroom[si] = if c.snap_hr[ai] < c.snap_hr[pi] { c.snap_hr[ai] } else { c.snap_hr[pi] }
                    }
                    c.loc_len_of[si] = if dbm_id_eq(mut c, c.snap_lo[ai], c.snap_lo[pi]) { c.snap_lo[ai] } else { 0 }
                } else {
                    c.loc_flags[si] = c.snap_fl[ai]
                    c.loc_lt_len[si] = c.snap_lt[ai]
                    c.loc_headroom[si] = c.snap_hr[ai]
                    c.loc_len_of[si] = c.snap_lo[ai]
                    c.loc_const[si] = c.snap_cv[ai]
                }
            } else {
                let pi = pre_mark + si
                c.loc_flags[si] = c.snap_fl[pi]
                c.loc_lt_len[si] = c.snap_lt[pi]
                c.loc_headroom[si] = c.snap_hr[pi]
                c.loc_len_of[si] = c.snap_lo[pi]
                c.loc_const[si] = c.snap_cv[pi]
            }
            si += 1
        }
        c.snap_fl.set_len(pre_mark)
        c.snap_lt.set_len(pre_mark)
        c.snap_hr.set_len(pre_mark)
        c.snap_lo.set_len(pre_mark)
        c.snap_cv.set_len(pre_mark)
        c.last_prov = res_prov
        c.last_arena = res_arena
        c.last_is_ref_val = res_is_ref
        c.last_is_mut = if res_set { res_is_mut } else { 0 }
        if res_set && !res_mixed {
            c.last_tn = res_tn
            c.last_tnode = res_tnode
            c.last_tup = res_tup
            c.last_ity = 0
            return res_ty
        }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        return TY_ANY
    }

    if k == NK_STRUCT_LIT {
        let ssym: i64 = g_n_sym0[e]
        let ms: i64 = g_n_sym1[e]
        var snode = chk_resolve_struct_lit(mut c, e)
        var enum_owner: i64 = -1
        if snode < 0 && ms > 0 {
            let en = chk_resolve_enum_node(mut c, ms)
            if en >= 0 {
                let vn = chk_find_enum_variant(en, ssym)
                if vn >= 0 {
                    snode = vn
                    enum_owner = en
                }
            }
        }
        let n = ast_clen(e)
        var seen_syms = Vec.with_capacity(n)
        var lit_prov: i64 = 0
        var lit_arena: i64 = 0
        var i: i64 = 0
        while i < n {
            let ch = ast_child(e, i)
            if g_n_kind[ch] == NK_ARG {
                let fsym: i64 = g_n_sym0[ch]
                let fval: i64 = g_n_i0[ch]
                let act_ty = check_expr(mut c, fval, false)
                let act_tn = c.last_tn
                let act_tnode = c.last_tnode
                let act_tup = c.last_tup
                let act_ity = c.last_ity
                let act_prov = c.last_prov
                let act_arena = c.last_arena
                if act_prov != 0 && chk_is_noncopy_type(act_ty, act_tn, act_tnode, act_tup) {
                    lit_prov = prov_union(mut c, lit_prov, act_prov)
                }
                if act_arena > lit_arena { lit_arena = act_arena }
                if snode >= 0 && ast_clen(snode) > 0 && fsym > 0 {
                    var dup = false
                    var si: i64 = 0
                    while si < seen_syms.len() {
                        if seen_syms[si] == fsym { dup = true; break }
                        si += 1
                    }
                    if dup {
                        c_diag_error(mut c, 
                            "duplicate_field",
                            str.concat("duplicate field `", str.concat(c_sym_str(c, fsym), str.concat("` in struct literal `", str.concat(c_sym_str(c, ssym), "`")))),
                            g_n_start[ch], g_n_end[ch], ""
                        )
                    } else {
                        seen_syms.push(fsym)
                    }
                    let fnode = chk_find_struct_field(snode, fsym)
                    if fnode < 0 {
                        c_diag_error(mut c, 
                            "unknown_field",
                            str.concat("struct `", str.concat(c_sym_str(c, ssym), str.concat("` has no field `", str.concat(c_sym_str(c, fsym), "`")))),
                            g_n_start[ch], g_n_end[ch], ""
                        )
                    } else {
                        let fty_node: i64 = g_n_i0[fnode]
                        chk_check_value_lazy(mut c, 
                            chk_ty_from_type_node(mut c, fty_node),
                            chk_tnode_from_type_node(mut c, fty_node),
                            chk_tup_from_type_node(mut c, fty_node),
                            chk_ity_from_type_node(mut c, fty_node),
                            fty_node,
                            act_ty, act_tnode, act_tup, act_ity, fval, ch,
                            CHK_CTX_FIELD_INIT, fsym, ssym,
                            g_n_start[fval], g_n_end[fval]
                        )
                    }
                }
            } else {
                let _ = check_expr(mut c, ch, false)
            }
            i += 1
        }
        if snode >= 0 && ast_clen(snode) > 0 {
            let nf = ast_clen(snode)
            var fi: i64 = 0
            while fi < nf {
                let f = ast_child(snode, fi)
                if g_n_kind[f] == NK_FIELD {
                    let req: i64 = g_n_sym0[f]
                    var found = false
                    var si: i64 = 0
                    while si < seen_syms.len() {
                        if seen_syms[si] == req { found = true; break }
                        si += 1
                    }
                    if !found {
                        c_diag_error(mut c, 
                            "missing_field",
                            str.concat("missing field `", str.concat(c_sym_str(c, req), str.concat("` in initializer of struct `", str.concat(c_sym_str(c, ssym), "`")))),
                            g_n_start[e], g_n_end[e], ""
                        )
                    }
                }
                fi += 1
            }
        }
        if enum_owner >= 0 {
            c.last_tn = g_n_sym0[enum_owner]
            c.last_tnode = enum_owner + 1
            if c.cur_arena_depth > 0 { lit_arena = c.cur_arena_depth }
        } else if snode >= 0 {
            c.last_tn = g_n_sym0[snode]
            c.last_tnode = snode + 1
            if c.cur_arena_depth > 0 && !g_struct_has_drop.contains(snode) { lit_arena = c.cur_arena_depth }
        } else {
            c.last_tn = ssym
            c.last_tnode = TNODE_NONE
            if c.cur_arena_depth > 0 { lit_arena = c.cur_arena_depth }
        }
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = lit_prov
        c.last_arena = lit_arena
        c.last_is_ref_val = 0
        c.last_is_mut = 0
        return TY_NAMED
    }

    if k == NK_VIEW {
        let is_html = g_n_i0[e] == VIEW_HTML
        let n = ast_clen(e)
        var i: i64 = 0
        while i < n { check_view_node(mut c, ast_child(e, i), is_html); i += 1 }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        return if is_html { TY_STR } else { TY_NAMED }
    }

    if k == NK_ARRAY_LIT {
        let n = ast_clen(e)
        var aprov: i64 = 0
        var aarena: i64 = 0
        var i: i64 = 0
        while i < n {
            let et = check_expr(mut c, ast_child(e, i), false)
            if c.last_prov != 0 && chk_is_noncopy_type(et, c.last_tn, c.last_tnode, c.last_tup) {
                aprov = prov_union(mut c, aprov, c.last_prov)
            }
            if c.last_arena > aarena { aarena = c.last_arena }
            i += 1
        }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = aprov
        c.last_arena = aarena
        return TY_NAMED
    }

    if k == NK_TUPLE {
        let n = ast_clen(e)
        if n == 0 {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            return TY_ANY
        }
        var sb = StringBuilder.with_capacity(n * 4 + 2)
        sb.push_byte(40)
        var tprov: i64 = 0
        var tarena: i64 = if c.cur_arena_depth > 0 { c.cur_arena_depth } else { 0 }
        var i: i64 = 0
        while i < n {
            if i > 0 { sb.push_byte(44) }
            let ety = check_expr(mut c, ast_child(e, i), false)
            if c.last_prov != 0 && chk_is_noncopy_type(ety, c.last_tn, c.last_tnode, c.last_tup) {
                tprov = prov_union(mut c, tprov, c.last_prov)
            }
            if c.last_arena > tarena { tarena = c.last_arena }
            chk_tup_encode_elem(mut c, ety, c.last_tnode, c.last_tup, mut sb)
            i += 1
        }
        sb.push_byte(41)
        c.last_tn = 0
        c.last_tnode = TNODE_TUPLE
        c.last_tup = c_intern_local(mut c, sb.finish())
        c.last_ity = 0
        c.last_prov = tprov
        c.last_arena = tarena
        return TY_NAMED
    }

    if k == NK_CAST {
        let _ = check_expr(mut c, g_n_i0[e], false)
        let ty: i64 = g_n_i1[e]
        check_type_node(mut c, ty)
        c.last_tn = chk_tname_from_type_node(mut c, ty)
        c.last_tnode = chk_tnode_from_type_node(mut c, ty)
        c.last_tup = chk_tup_from_type_node(mut c, ty)
        c.last_ity = chk_ity_from_type_node(mut c, ty)
        return chk_ty_from_type_node(mut c, ty)
    }

    if k == NK_IS {
        let _ = check_expr(mut c, g_n_i0[e], false)
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        return TY_BOOL
    }

    if k == NK_TRY || k == NK_COMPTIME {
        let inner_ty = check_expr(mut c, g_n_i0[e], false)
        return inner_ty
    }

    if k == NK_THROW || k == NK_BECOME || k == NK_HANDLE {
        if k == NK_BECOME {
            if c.cur_fn_has_ens != 0 && c.cur_fn_node >= 0 { c.out_ens_unproved.push(c.cur_fn_node) }
            if c.cur_fn_ret_refine >= 0 {
                c.out_refine_unproved.push(c.cur_fn_ret_refine)
                if c.cur_fn_node >= 0 { c.out_refine_unproved.push(c.cur_fn_node) }
            }
        }
        let _ = check_expr(mut c, g_n_i0[e], false)
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        return TY_ANY
    }

    if k == NK_CATCH {
        let nloc = c.loc_flags.len()
        let smark = c.snap_fl.len()
        var si: i64 = 0
        while si < nloc {
            c.snap_fl.push(c.loc_flags[si])
            c.snap_lt.push(c.loc_lt_len[si])
            c.snap_hr.push(c.loc_headroom[si])
            c.snap_lo.push(c.loc_len_of[si])
            c.snap_cv.push(c.loc_const[si])
            si += 1
        }
        let ok_ty = check_expr(mut c, g_n_i0[e], false)
        let ok_tn = c.last_tn
        let ok_tnode = c.last_tnode
        let ok_tup = c.last_tup
        let ok_prov = c.last_prov
        let ok_arena = c.last_arena
        let post_mark = c.snap_fl.len()
        si = 0
        while si < nloc {
            c.snap_fl.push(c.loc_flags[si])
            c.snap_lt.push(c.loc_lt_len[si])
            c.snap_hr.push(c.loc_headroom[si])
            c.snap_lo.push(c.loc_len_of[si])
            c.snap_cv.push(c.loc_const[si])
            let pi = smark + si
            c.loc_flags[si] = c.snap_fl[pi]
            c.loc_lt_len[si] = c.snap_lt[pi]
            c.loc_headroom[si] = c.snap_hr[pi]
            c.loc_len_of[si] = c.snap_lo[pi]
            c.loc_const[si] = c.snap_cv[pi]
            si += 1
        }
        if dbm_has_any_facts(mut c, nloc) { dbm_prescan_loop_mutations(mut c, g_n_i0[e], nloc) }
        let mark = c.loc_flags.len()
        let bsym: i64 = g_n_sym0[e]
        if bsym > 0 { loc_push(mut c, bsym, 0, 0, 0, 0, 0) }
        let _ = check_expr(mut c, g_n_i1[e], false)
        let c_prov = c.last_prov
        let c_arena = c.last_arena
        loc_truncate(mut c, mark)
        si = 0
        while si < nloc {
            let afl: i64 = c.snap_fl[post_mark + si]
            let bfl: i64 = c.loc_flags[si]
            var joined_dbm = (afl & bfl) & LF_DBM_MASK
            if (joined_dbm & LF_HAS_CONST) != 0 && c.snap_cv[post_mark + si] != c.loc_const[si] {
                joined_dbm = joined_dbm & ~LF_HAS_CONST
            }
            c.loc_flags[si] = (c.snap_fl[smark + si] & ~LF_DBM_MASK) | ((afl | bfl) & LF_MOVED) | joined_dbm
            if !dbm_id_eq(mut c, c.snap_lt[post_mark + si], c.loc_lt_len[si]) {
                c.loc_lt_len[si] = 0
                c.loc_headroom[si] = 0
            } else if c.snap_hr[post_mark + si] < c.loc_headroom[si] {
                c.loc_headroom[si] = c.snap_hr[post_mark + si]
            }
            if !dbm_id_eq(mut c, c.snap_lo[post_mark + si], c.loc_len_of[si]) { c.loc_len_of[si] = 0 }
            si += 1
        }
        c.snap_fl.set_len(smark)
        c.snap_lt.set_len(smark)
        c.snap_hr.set_len(smark)
        c.snap_lo.set_len(smark)
        c.snap_cv.set_len(smark)
        c.last_tn = ok_tn
        c.last_tnode = ok_tnode
        c.last_tup = ok_tup
        c.last_ity = 0
        c.last_prov = prov_union(mut c, ok_prov, c_prov)
        c.last_arena = if c_arena > ok_arena { c_arena } else { ok_arena }
        return ok_ty
    }

    if k == NK_RANGE {
        let _ = check_expr(mut c, g_n_i0[e], false)
        let _ = check_expr(mut c, g_n_i1[e], false)
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        return TY_ANY
    }

    if k == NK_CLOSURE {
        let mark = c.loc_flags.len()
        let saved_fn_node = c.cur_fn_node
        let saved_has_ens = c.cur_fn_has_ens
        let saved_ret_is_ref = c.cur_fn_ret_is_ref
        let saved_ret_is_mut_ref = c.cur_fn_ret_is_mut_ref
        let saved_ret_prov = c.cur_fn_ret_prov
        let saved_ret_allows_static = c.cur_fn_ret_allows_static
        let saved_ret_has_prov = c.cur_fn_ret_has_prov
        let saved_is_drop = c.cur_fn_is_drop
        let saved_ret_ty = c.cur_fn_ret_ty
        let saved_ret_ty_node = c.cur_fn_ret_ty_node
        let saved_ret_tnode = c.cur_fn_ret_tnode
        let saved_ret_tup = c.cur_fn_ret_tup
        let saved_ret_ity = c.cur_fn_ret_ity
        let saved_ret_refine = c.cur_fn_ret_refine
        let saved_tail = c.checking_tail
        let saved_in_ret = c.in_ret_pos
        let hp0 = c.cl_hint_p0
        let hp1 = c.cl_hint_p1
        let htn0 = c.cl_hint_tn0
        c.cl_hint_p0 = TY_ANY
        c.cl_hint_p1 = TY_ANY
        c.cl_hint_tn0 = 0
        let cl_rty_raw: i64 = g_n_i1[e]
        let cl_rty: i64 = if cl_rty_raw > 0 && g_n_kind[cl_rty_raw] >= NK_TY_PATH && g_n_kind[cl_rty_raw] <= NK_TY_REFINED { cl_rty_raw } else { -1 }
        if cl_rty >= 0 { check_type_node(mut c, cl_rty) }
        c.cur_fn_node = -1
        c.cur_fn_has_ens = 0
        c.cur_fn_ret_is_ref = if cl_rty >= 0 && g_n_kind[cl_rty] == NK_TY_REF { 1 } else { 0 }
        c.cur_fn_ret_is_mut_ref = if c.cur_fn_ret_is_ref != 0 && g_n_i0[cl_rty] != 0 { 1 } else { 0 }
        c.cur_fn_ret_prov = 0
        c.cur_fn_ret_allows_static = 0
        c.cur_fn_ret_has_prov = c.cur_fn_ret_is_ref
        c.cur_fn_is_drop = 0
        c.cur_fn_ret_ty = chk_ty_from_type_node(mut c, cl_rty)
        c.cur_fn_ret_ty_node = cl_rty
        c.cur_fn_ret_tnode = chk_tnode_from_type_node(mut c, cl_rty)
        c.cur_fn_ret_tup = chk_tup_from_type_node(mut c, cl_rty)
        c.cur_fn_ret_ity = chk_ity_from_type_node(mut c, cl_rty)
        c.cur_fn_ret_refine = chk_refine_from_type_node(mut c, cl_rty)
        c.checking_tail = 0
        c.in_ret_pos = 0
        let n = ast_clen(e)
        var i: i64 = 0
        while i < n {
            let p = ast_child(e, i)
            var fl: i64 = LF_PARAM
            if g_n_i0[p] == PM_MUT || g_n_i0[p] == PM_TAKE { fl = fl | LF_MUT }
            if g_n_i0[p] == PM_TAKE { fl = fl | LF_TAKE_PARAM }
            let pty: i64 = g_n_i1[p]
            if pty >= 0 {
                check_type_node(mut c, pty)
                if g_n_kind[pty] == NK_TY_REF {
                    fl = fl | LF_REF
                    if g_n_i0[pty] != 0 { fl = fl | LF_MUT }
                }
            }
            var cty = chk_ty_from_type_node(mut c, pty)
            var ctn = chk_tname_from_type_node(mut c, pty)
            let ctnode = chk_tnode_from_type_node(mut c, pty)
            let ctup = chk_tup_from_type_node(mut c, pty)
            let city = chk_ity_from_type_node(mut c, pty)
            let cref = chk_refine_from_type_node(mut c, pty)
            if city == ITY_U8 || city == ITY_U16 || city == ITY_U32 { fl = fl | LF_NONNEG }
            if cty == TY_ANY {
                if i == 0 && hp0 != TY_ANY { cty = hp0 }
                else if i == 1 && hp1 != TY_ANY { cty = hp1 }
            }
            if ctn == 0 && i == 0 && htn0 > 0 { ctn = htn0 }
            loc_push_full(mut c, g_n_sym0[p], fl, 0, 0, 0, 0, cty, ctn, ctnode, ctup, city, cref)
            if cref >= 0 {
                apply_dbm_guard_subst(mut c, g_n_i1[cref], g_n_sym0[cref], g_n_sym0[p])
                c.out_refine_unproved.push(cref)
                c.out_refine_unproved.push(p)
            }
            i += 1
        }
        if c.cur_fn_ret_refine >= 0 { c.out_refine_unproved.push(c.cur_fn_ret_refine) }
        let cl_body: i64 = g_n_i0[e]
        c.in_ret_pos = 1
        let cl_bty = check_expr(mut c, cl_body, false)
        c.in_ret_pos = 0
        let cl_btn = c.last_tn
        let cl_btnode = c.last_tnode
        let cl_btup = c.last_tup
        let cl_bprov = c.last_prov
        let cl_barena = c.last_arena
        let cl_bmut = c.last_is_mut
        if cl_body >= 0 && !expr_always_exits(cl_body) {
            check_return_ownership_and_escape(mut c, cl_body, cl_bty, cl_btn, cl_btnode, cl_btup, cl_bprov, cl_barena, cl_bmut, g_n_start[cl_body], g_n_end[cl_body])
        }
        let cap_prov = chk_scan_closure_free_prov(mut c, cl_body, mark)
        c.cur_fn_node = saved_fn_node
        c.cur_fn_has_ens = saved_has_ens
        c.cur_fn_ret_is_ref = saved_ret_is_ref
        c.cur_fn_ret_is_mut_ref = saved_ret_is_mut_ref
        c.cur_fn_ret_prov = saved_ret_prov
        c.cur_fn_ret_allows_static = saved_ret_allows_static
        c.cur_fn_ret_has_prov = saved_ret_has_prov
        c.cur_fn_is_drop = saved_is_drop
        c.cur_fn_ret_ty = saved_ret_ty
        c.cur_fn_ret_ty_node = saved_ret_ty_node
        c.cur_fn_ret_tnode = saved_ret_tnode
        c.cur_fn_ret_tup = saved_ret_tup
        c.cur_fn_ret_ity = saved_ret_ity
        c.cur_fn_ret_refine = saved_ret_refine
        c.checking_tail = saved_tail
        c.in_ret_pos = saved_in_ret
        loc_truncate(mut c, mark)
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = cap_prov
        c.last_arena = if c.cur_arena_depth > 0 { c.cur_arena_depth } else { 0 }
        return TY_FN
    }

    if k == NK_WITH {
        let nh = ast_clen(e)
        let mark = c.active_with_effs.len()
        var is_arena_with = false
        var i: i64 = 0
        while i < nh {
            let h = ast_child(e, i)
            let _ = check_expr(mut c, h, false)
            if g_n_kind[h] == NK_METHOD_CALL {
                let r: i64 = g_n_i0[h]
                if r >= 0 && g_n_kind[r] == NK_PATH {
                    let rsym: i64 = g_n_sym0[r]
                    if rsym == SYM_ARENA { is_arena_with = true }
                    if rsym == SYM_FS {
                        c.active_with_effs.push(CS_FS_READ)
                        c.active_with_effs.push(CS_FS_WRITE)
                    } else {
                        c.active_with_effs.push(rsym)
                    }
                }
            } else if g_n_kind[h] == NK_PATH || g_n_kind[h] == NK_CALL {
                c.active_with_effs.push(SYM_ALL)
            }
            i += 1
        }
        if is_arena_with {
            c.cur_arena_depth += 1
            c.arena_loc_marks.push(c.loc_flags.len())
        }
        let wblk: i64 = g_n_i0[e]
        let wty = check_block_with_void(mut c, wblk, discarded)
        let wtn = c.last_tn
        let wtnode = c.last_tnode
        let wtup = c.last_tup
        let wity = c.last_ity
        let wprov = c.last_prov
        var warena = c.last_arena
        if is_arena_with {
            let this_depth = c.cur_arena_depth
            if !discarded && wblk >= 0 && g_n_i0[wblk] >= 0 && !expr_always_exits(wblk) {
                if warena >= this_depth || chk_is_arena_alloc_type(wty, wtn, wtnode, wtup) {
                    if !chk_is_droppable_type(wty, wtn, wtnode) {
                        c_diag_error(mut c, 
                            "arena_escape",
                            "cannot return arena-allocated value from `with Arena.new()` block",
                            g_n_start[e], g_n_end[e],
                            "return a scalar/heap-owned value or allocate outside `with Arena.new()`"
                        )
                    }
                }
            }
            let _ = c.arena_loc_marks.pop()
            c.cur_arena_depth -= 1
            if warena >= this_depth { warena = 0 }
        }
        c.active_with_effs.set_len(mark)
        c.last_tn = wtn
        c.last_tnode = wtnode
        c.last_tup = wtup
        c.last_ity = wity
        c.last_prov = wprov
        c.last_arena = warena
        return wty
    }

    if k == NK_INTERP_STR {
        let n = ast_clen(e)
        var i: i64 = 0
        while i < n { let _ = check_expr(mut c, ast_child(e, i), false); i += 1 }
        c.last_tn = 0
        return TY_STR
    }

    if k == NK_LIT_TAGSTR {
        let tsym: i64 = g_n_sym1[e]
        let body = ast_str0(e)
        if tsym == SYM_RE { check_regex_literal(mut c, body, g_n_start[e], g_n_end[e]) }
        else if tsym == SYM_SQL { check_sql_literal(mut c, body, g_n_i0[e], g_n_start[e], g_n_end[e]) }
        else {
            let tname = sym_str(tsym)
            if !g_tag_literal_tag_idx.contains(tname) {
                diag_error("unknown_tag_literal", str.concat("no @tag_literal handler for tag ", tname), g_n_start[e], g_n_end[e], "")
            } else if g_n_i0[e] != 0 {
                diag_error("tag_literal_interp", "custom tagged literals do not support string interpolation", g_n_start[e], g_n_end[e], "")
            }
        }
        c.last_tn = 0
        return TY_STR
    }

    TY_ANY
}

fn bind_condition_locals(mut c: ChkCtx, cond: i64) {
    if cond < 0 { return }
    let k: i64 = g_n_kind[cond]
    if k == NK_IS { bind_pattern_locals(mut c, g_n_i1[cond]); return }
    if k == NK_BINARY && g_n_i0[cond] == BOP_AND {
        bind_condition_locals(mut c, g_n_i1[cond])
        bind_condition_locals(mut c, g_n_i2[cond])
    }
}

fn bind_tuple_pat_locals(mut c: ChkCtx, pat: i64, tup_sig: i64, force_mut: bool) {
    if pat < 0 { return }
    let k: i64 = g_n_kind[pat]
    if k == NK_PAT_WILD { return }
    if k == NK_PAT_IDENT {
        let nsym: i64 = g_n_sym0[pat]
        if nsym != SYM_UNDERSCORE && nsym > 0 {
            let fl = if force_mut || g_n_i0[pat] != 0 { LF_MUT } else { 0 }
            let tnode = if tup_sig > 0 { TNODE_TUPLE } else { TNODE_NONE }
            let ty = if tup_sig > 0 { TY_NAMED } else { TY_ANY }
            loc_push_full(mut c, nsym, fl, 0, 0, 0, 0, ty, 0, tnode, tup_sig, ITY_NONE, -1)
        }
        return
    }
    if k == NK_PAT_TUPLE {
        let n = ast_clen(pat)
        let ts = if tup_sig > 0 { c_sym_str(c, tup_sig) } else { "" }
        if tup_sig > 0 {
            let ar = chk_tup_arity(ts)
            if ar > 0 && ar != n {
                c_diag_error(mut c, 
                    "type_mismatch",
                    str.concat("tuple pattern arity mismatch: expected ", str.concat(str.from_i64(ar), str.concat(" element(s), found ", str.from_i64(n)))),
                    g_n_start[pat], g_n_end[pat], ""
                )
            }
        }
        var i: i64 = 0
        while i < n {
            let sub = ast_child(pat, i)
            let tok = if tup_sig > 0 { chk_tup_elem_slice(ts, i) } else { "" }
            if str.len(tok) > 0 {
                let sk: i64 = g_n_kind[sub]
                if sk == NK_PAT_IDENT {
                    let nsym: i64 = g_n_sym0[sub]
                    if nsym != SYM_UNDERSCORE && nsym > 0 {
                        let fl = if force_mut || g_n_i0[sub] != 0 { LF_MUT } else { 0 }
                        loc_push_full(mut c, 
                            nsym, fl, 0, 0, 0, 0,
                            chk_tup_elem_ty(tok), chk_tup_elem_tname(tok),
                            chk_tup_elem_tnode(tok), chk_tup_elem_tup(mut c, tok),
                            ITY_NONE, -1
                        )
                    }
                } else if sk == NK_PAT_TUPLE {
                    bind_tuple_pat_locals(mut c, sub, chk_tup_elem_tup(mut c, tok), force_mut)
                } else {
                    bind_pattern_locals(mut c, sub)
                }
            } else {
                bind_tuple_pat_locals(mut c, sub, 0, force_mut)
            }
            i += 1
        }
        return
    }
    bind_pattern_locals(mut c, pat)
}

fn bind_match_pat_locals(mut c: ChkCtx, pat: i64, scrut_en: i64, scrut_tup: i64) {
    if pat < 0 { return }
    let k: i64 = g_n_kind[pat]
    if k == NK_PAT_WILD { return }
    if k == NK_PAT_TUPLE && scrut_tup > 0 {
        bind_tuple_pat_locals(mut c, pat, scrut_tup, false)
        return
    }
    if k == NK_PAT_OR {
        let n = ast_clen(pat)
        var i: i64 = 0
        while i < n { bind_match_pat_locals(mut c, ast_child(pat, i), scrut_en, scrut_tup); i += 1 }
        return
    }
    if k == NK_PAT_VARIANT {
        let vsym: i64 = g_n_sym0[pat]
        var en = scrut_en
        if en < 0 {
            let ven = mod_resolve_variant_sym(c.cur_mod, vsym)
            if ven >= 0 && !chk_is_var_ambig(c.cur_mod, vsym) { en = ven }
        }
        let vnode = if en >= 0 { chk_find_enum_variant(en, vsym) } else { -1 }
        let n = ast_clen(pat)
        let nf = if vnode >= 0 { ast_clen(vnode) } else { 0 }
        var i: i64 = 0
        while i < n {
            let sub = ast_child(pat, i)
            if i < nf {
                let fty: i64 = g_n_i0[ast_child(vnode, i)]
                let sk: i64 = g_n_kind[sub]
                if sk == NK_PAT_IDENT {
                    let nsym: i64 = g_n_sym0[sub]
                    if nsym != SYM_UNDERSCORE && nsym > 0 {
                        let fl = if g_n_i0[sub] != 0 { LF_MUT } else { 0 }
                        loc_push_full(mut c, 
                            nsym, fl, 0, 0, 0, 0,
                            chk_ty_from_type_node(mut c, fty), chk_tname_from_type_node(mut c, fty),
                            chk_tnode_from_type_node(mut c, fty), chk_tup_from_type_node(mut c, fty),
                            chk_ity_from_type_node(mut c, fty), chk_refine_from_type_node(mut c, fty)
                        )
                    }
                } else {
                    let sub_tn = chk_tnode_from_type_node(mut c, fty)
                    let sub_en = if sub_tn >= 1 && g_n_kind[sub_tn - 1] == NK_ENUM { sub_tn - 1 } else { -1 }
                    bind_match_pat_locals(mut c, sub, sub_en, chk_tup_from_type_node(mut c, fty))
                }
            } else {
                bind_pattern_locals(mut c, sub)
            }
            i += 1
        }
        return
    }
    if k == NK_PAT_IDENT {
        let nsym: i64 = g_n_sym0[pat]
        if nsym != SYM_UNDERSCORE && nsym > 0 {
            let fl = if g_n_i0[pat] != 0 { LF_MUT } else { 0 }
            if scrut_en >= 0 && chk_find_enum_variant(scrut_en, nsym) < 0 {
                loc_push_full(mut c, nsym, fl, 0, 0, 0, 0, TY_NAMED, g_n_sym0[scrut_en], scrut_en + 1, 0, ITY_NONE, -1)
            } else if scrut_tup > 0 {
                loc_push_full(mut c, nsym, fl, 0, 0, 0, 0, TY_NAMED, 0, TNODE_TUPLE, scrut_tup, ITY_NONE, -1)
            } else {
                loc_push(mut c, nsym, fl, 0, 0, 0, 0)
            }
        }
        return
    }
    bind_pattern_locals(mut c, pat)
}

fn bind_pattern_locals(mut c: ChkCtx, pat: i64) {
    if pat < 0 { return }
    let k: i64 = g_n_kind[pat]
    if k == NK_PAT_IDENT {
        let nsym: i64 = g_n_sym0[pat]
        if nsym != SYM_UNDERSCORE && nsym > 0 {
            let fl = if g_n_i0[pat] != 0 { LF_MUT } else { 0 }
            loc_push(mut c, nsym, fl, 0, 0, 0, 0)
        }
        return
    }
    let n = ast_clen(pat)
    var i: i64 = 0
    while i < n { bind_pattern_locals(mut c, ast_child(pat, i)); i += 1 }
}

// ---------------------------------------------------------------------------
// Function & Module Driver
// ---------------------------------------------------------------------------
fn check_fn_node(mut c: ChkCtx, f: i64, owner_sym: i64) {
    let body: i64 = g_n_i2[f]
    if body < 0 { return }
    c.fn_count += 1
    c.cur_mod = g_n_mod[f]
    c.cur_fn_node = f
    c.cur_fn_has_ens = if (g_n_i0[f] & FN_HAS_ENS) != 0 { 1 } else { 0 }
    c.cur_fn_body = body
    c.cur_owner_sym = owner_sym
    c.cur_owner_tnode = TNODE_NONE
    if owner_sym > 0 {
        if chk_is_ambient_builtin_sym(owner_sym) {
            c.cur_owner_tnode = 0 - owner_sym - 100
        } else {
            var od = chk_resolve_struct_node(mut c, owner_sym)
            if od < 0 { od = chk_resolve_enum_node(mut c, owner_sym) }
            if od >= 0 { c.cur_owner_tnode = od + 1 }
        }
    }
    c.cur_fn_is_drop = if g_n_sym0[f] == SYM_DROP { 1 } else { 0 }
    c.cur_fn_is_generic_tmpl = if g_gp_map.contains(f) || (c.cur_owner_tnode >= 1 && g_gp_map.contains(c.cur_owner_tnode - 1)) { 1 } else { 0 }
    c.cur_blk_depth = 0
    c.cur_arena_depth = 0
    c.arena_loc_marks.clear()
    c.fn_has_velem = 0
    c.loop_starts.clear()

    c.cur_fn_is_main_or_test = if c.cur_mod == 0 && g_n_sym0[f] == SYM_MAIN { 1 } else { 0 }

    let ret_ty: i64 = g_n_i1[f]
    if ret_ty >= 0 { check_type_node(mut c, ret_ty) }
    c.cur_fn_ret_is_ref = if ret_ty >= 0 && g_n_kind[ret_ty] == NK_TY_REF { 1 } else { 0 }
    c.cur_fn_ret_is_mut_ref = if c.cur_fn_ret_is_ref != 0 && g_n_i0[ret_ty] != 0 { 1 } else { 0 }
    c.cur_fn_ret_ty_node = ret_ty
    c.cur_fn_ret_ty = chk_ty_from_type_node(mut c, ret_ty)
    c.cur_fn_ret_tnode = chk_tnode_from_type_node(mut c, ret_ty)
    c.cur_fn_ret_tup = chk_tup_from_type_node(mut c, ret_ty)
    c.cur_fn_ret_ity = chk_ity_from_type_node(mut c, ret_ty)
    c.cur_fn_ret_refine = chk_refine_from_type_node(mut c, ret_ty)

    c.cur_fn_effs.clear()
    c.active_with_effs.clear()
    let mark = c.loc_flags.len()
    let is_pub_fn = (g_n_i0[f] & (FN_PUB | FN_EXPORT)) != 0

    let n = ast_clen(f)
    var i: i64 = 0
    while i < n {
        let ch = ast_child(f, i)
        if g_n_kind[ch] == NK_PARAM {
            let psym: i64 = g_n_sym0[ch]
            var fl: i64 = LF_PARAM
            if g_n_i0[ch] == PM_MUT || g_n_i0[ch] == PM_TAKE { fl = fl | LF_MUT }
            if g_n_i0[ch] == PM_TAKE { fl = fl | LF_TAKE_PARAM }
            let pty: i64 = g_n_i1[ch]
            if pty >= 0 {
                check_type_node(mut c, pty)
                if g_n_kind[pty] == NK_TY_REF {
                    fl = fl | LF_REF
                    if g_n_i0[pty] != 0 { fl = fl | LF_MUT }
                }
            }
            var pt = chk_ty_from_type_node(mut c, pty)
            var ptn = chk_tname_from_type_node(mut c, pty)
            var ptnode = chk_tnode_from_type_node(mut c, pty)
            let ptup = chk_tup_from_type_node(mut c, pty)
            let pity = chk_ity_from_type_node(mut c, pty)
            let prefine = chk_refine_from_type_node(mut c, pty)
            if pity == ITY_U8 || pity == ITY_U16 || pity == ITY_U32 { fl = fl | LF_NONNEG }
            if g_n_i2[ch] != 0 && owner_sym > 0 {
                pt = TY_NAMED
                ptn = owner_sym
                ptnode = c.cur_owner_tnode
            }
            loc_push_full(mut c, psym, fl, 0, 0, 0, 0, pt, ptn, ptnode, ptup, pity, prefine)
            if prefine >= 0 {
                apply_dbm_guard_subst(mut c, g_n_i1[prefine], g_n_sym0[prefine], psym)
                if is_pub_fn || owner_sym > 0 {
                    c.out_refine_unproved.push(prefine)
                    c.out_refine_unproved.push(ch)
                }
            }
            if ptn == SYM_VEC {
                let pve = chk_vec_elem_ty_from_type(mut c, pty)
                if pve != TY_ANY {
                    c.loc_velem[c.loc_flags.len() - 1] = pve
                    c.fn_has_velem = 1
                }
            }
        }
        i += 1
    }
    chk_setup_cur_fn_ret_prov(mut c, f)

    i = 0
    while i < n {
        let ch = ast_child(f, i)
        let ck: i64 = g_n_kind[ch]
        if ck == NK_CLAUSE_EFF {
            c.cur_fn_effs.push(g_n_sym0[ch])
        } else if ck == NK_CLAUSE_REQ {
            let req_e: i64 = g_n_i0[ch]
            let rty = check_expr(mut c, req_e, false)
            if rty != TY_ANY && rty != TY_BOOL {
                c_diag_error(mut c, 
                    "type_mismatch",
                    str.concat("`requires` condition must be `bool`, found `", str.concat(chk_ty_label(rty), "`")),
                    g_n_start[req_e], g_n_end[req_e], ""
                )
            }
            apply_dbm_guard(mut c, req_e)
        } else if ck == NK_CLAUSE_ENS {
            let ens_e: i64 = g_n_i0[ch]
            let emark = c.loc_flags.len()
            loc_push_full(mut c, 
                CS_RESULT, 0, 0, 0, 0, 0,
                c.cur_fn_ret_ty, chk_tname_from_type_node(mut c, ret_ty),
                c.cur_fn_ret_tnode, c.cur_fn_ret_tup, c.cur_fn_ret_ity, c.cur_fn_ret_refine
            )
            let ety = check_expr(mut c, ens_e, false)
            loc_truncate(mut c, emark)
            if ety != TY_ANY && ety != TY_BOOL {
                c_diag_error(mut c, 
                    "type_mismatch",
                    str.concat("`ensures` condition must be `bool`, found `", str.concat(chk_ty_label(ety), "`")),
                    g_n_start[ens_e], g_n_end[ens_e], ""
                )
            }
        }
        i += 1
    }

    let need_tail = if c.cur_fn_has_ens != 0 || c.cur_fn_ret_refine >= 0 { 1 } else { 0 }
    if (g_n_i0[f] & FN_EXPR_BODY) != 0 {
        c.checking_tail = need_tail
        c.in_ret_pos = if ret_ty >= 0 { 1 } else { 0 }
        let bt = check_expr(mut c, body, ret_ty < 0)
        c.checking_tail = 0
        c.in_ret_pos = 0
        let btn = c.last_tn
        let btnode = c.last_tnode
        let btup = c.last_tup
        let bity = c.last_ity
        let bprov = c.last_prov
        let barena = c.last_arena
        let bmut = c.last_is_mut
        if ret_ty >= 0 {
            check_return_ownership_and_escape(mut c, body, bt, btn, btnode, btup, bprov, barena, bmut, g_n_start[body], g_n_end[body])
        }
        let pass_ty_node: i64 = if c.cur_fn_ret_refine >= 0 { -1 } else { ret_ty }
        chk_check_value_against_type(mut c, 
            c.cur_fn_ret_ty, c.cur_fn_ret_tnode, c.cur_fn_ret_tup, c.cur_fn_ret_ity, pass_ty_node,
            bt, btnode, btup, bity, body, f,
            "return type mismatch: ", g_n_start[body], g_n_end[body]
        )
        if c.cur_fn_ret_refine >= 0 && ret_ty >= 0 {
            chk_check_int_lit_range_ty(mut c, ret_ty, body, g_n_start[body], g_n_end[body])
        }
    } else {
        c.checking_tail = need_tail
        c.in_ret_pos = if ret_ty >= 0 { 1 } else { 0 }
        let tt = check_block_with_void(mut c, body, ret_ty < 0)
        c.checking_tail = 0
        c.in_ret_pos = 0
        let ttn = c.last_tn
        let ttnode = c.last_tnode
        let ttup = c.last_tup
        let tity = c.last_ity
        let tprov = c.last_prov
        let tarena = c.last_arena
        let tmut = c.last_is_mut
        let tail: i64 = g_n_i0[body]
        if tail >= 0 {
            if ret_ty >= 0 {
                check_return_ownership_and_escape(mut c, tail, tt, ttn, ttnode, ttup, tprov, tarena, tmut, g_n_start[tail], g_n_end[tail])
            }
            let pass_ty_node: i64 = if c.cur_fn_ret_refine >= 0 { -1 } else { ret_ty }
            chk_check_value_against_type(mut c, 
                c.cur_fn_ret_ty, c.cur_fn_ret_tnode, c.cur_fn_ret_tup, c.cur_fn_ret_ity, pass_ty_node,
                tt, ttnode, ttup, tity, tail, f,
                "return type mismatch: ", g_n_start[tail], g_n_end[tail]
            )
            if c.cur_fn_ret_refine >= 0 && ret_ty >= 0 {
                chk_check_int_lit_range_ty(mut c, ret_ty, tail, g_n_start[tail], g_n_end[tail])
            }
        } else if need_tail != 0 && !expr_always_exits(body) {
            if c.cur_fn_has_ens != 0 { c.out_ens_unproved.push(f) }
            if c.cur_fn_ret_refine >= 0 {
                c.out_refine_unproved.push(c.cur_fn_ret_refine)
                c.out_refine_unproved.push(f)
            }
        }
    }
    loc_truncate(mut c, mark)
    c.cur_fn_node = -1
    c.cur_fn_has_ens = 0
    c.cur_fn_body = -1
    c.cur_fn_ret_is_ref = 0
    c.cur_fn_ret_is_mut_ref = 0
    c.cur_fn_ret_prov = 0
    c.cur_fn_ret_allows_static = 0
    c.cur_fn_ret_has_prov = 0
    c.cur_fn_is_drop = 0
    c.cur_fn_is_generic_tmpl = 0
    c.cur_fn_ret_ty_node = -1
    c.cur_fn_ret_tnode = 0
    c.cur_fn_ret_tup = 0
    c.cur_fn_ret_ity = 0
    c.cur_fn_ret_refine = -1
    c.cur_owner_sym = 0
    c.cur_owner_tnode = 0
    c.cur_blk_depth = 0
    c.cur_arena_depth = 0
    c.arena_loc_marks.clear()
    c.checking_tail = 0
    c.in_ret_pos = 0
    c.loop_starts.clear()
}

// Pass 2 task kinds
const CTASK_FN: i64     = 1
const CTASK_STRUCT: i64 = 2
const CTASK_ENUM: i64   = 3
const CTASK_ALIAS: i64  = 4
const CTASK_GLOBAL: i64 = 5
const CTASK_TEST: i64   = 6

fn chk_run_task(mut c: ChkCtx, task_idx: i64, tk: i64, nid: i64, owner: i64) {
    c.cur_task_idx = task_idx
    if tk == CTASK_FN {
        check_fn_node(mut c, nid, owner)
        return
    }
    if tk == CTASK_STRUCT {
        c.cur_mod = g_n_mod[nid]
        var fi: i64 = 0
        while fi < ast_clen(nid) {
            check_type_node(mut c, g_n_i0[ast_child(nid, fi)])
            fi += 1
        }
        return
    }
    if tk == CTASK_ENUM {
        c.cur_mod = g_n_mod[nid]
        var vi: i64 = 0
        while vi < ast_clen(nid) {
            let vn = ast_child(nid, vi)
            var fi: i64 = 0
            while fi < ast_clen(vn) {
                check_type_node(mut c, g_n_i0[ast_child(vn, fi)])
                fi += 1
            }
            vi += 1
        }
        return
    }
    if tk == CTASK_ALIAS {
        c.cur_mod = g_n_mod[nid]
        check_type_node(mut c, g_n_i0[nid])
        return
    }
    if tk == CTASK_GLOBAL {
        c.cur_mod = g_n_mod[nid]
        c.cur_fn_node = -1
        c.cur_fn_has_ens = 0
        c.cur_fn_is_main_or_test = 0
        c.cur_fn_effs.clear()
        c.active_with_effs.clear()
        let ty_n: i64 = g_n_i0[nid]
        let init_e: i64 = g_n_i1[nid]
        check_type_node(mut c, ty_n)
        if init_e >= 0 {
            let _ = check_expr(mut c, init_e, false)
            if g_n_kind[nid] == NK_CONST {
                let ik: i64 = g_n_kind[init_e]
                if ik == NK_STRUCT_LIT || ik == NK_TUPLE || ik == NK_CLOSURE || ik == NK_INTERP_STR || ik == NK_VIEW {
                    c_diag_error(mut c,
                        "const_eval",
                        str.concat("constant `", str.concat(c_sym_str(c, g_n_sym0[nid]), "` initializer cannot be evaluated at compile time")),
                        g_n_start[nid], g_n_end[nid],
                        "use a scalar, string, byte-string (`b\"...\"`), or fixed array literal of constant expressions"
                    )
                } else if ty_n >= 0 && g_n_kind[ty_n] == NK_TY_ARRAY && (ik == NK_ARRAY_LIT || ik == NK_LIT_BSTR) {
                    let len_e = g_n_i1[ty_n]
                    if len_e >= 0 {
                        let decl_len = chk_eval_req_int(mut c, len_e, -1, -1, -1, 0)
                        if c.ce_ok != 0 {
                            let actual_len = if ik == NK_LIT_BSTR { ast_blit_len(g_n_i0[init_e]) } else { ast_clen(init_e) }
                            if actual_len != decl_len {
                                c_diag_error(mut c,
                                    "const_array_len",
                                    str.concat("constant array length mismatch: declared ", str.concat(str.from_i64(decl_len), str.concat(", got ", str.from_i64(actual_len)))),
                                    g_n_start[init_e], g_n_end[init_e],
                                    "match the array literal length to the declared `[T; N]` size"
                                )
                            }
                        }
                    }
                }
            }
            if ty_n >= 0 {
                chk_check_int_lit_range_ty(mut c, ty_n, init_e, g_n_start[nid], g_n_end[nid])
                let rty = chk_refine_from_type_node(mut c, ty_n)
                if rty >= 0 {
                    chk_check_refinement(mut c, rty, init_e, nid, "initializer: ")
                }
            }
        }
        return
    }
    if tk == CTASK_TEST {
        c.fn_count += 1
        c.cur_mod = g_n_mod[nid]
        c.cur_fn_node = -1
        c.cur_fn_has_ens = 0
        c.cur_fn_body = g_n_i0[nid]
        c.fn_has_velem = 0
        c.loop_starts.clear()
        c.cur_fn_is_main_or_test = 1
        c.cur_fn_ret_is_ref = 0
        c.cur_fn_ret_is_mut_ref = 0
        c.cur_fn_ret_prov = 0
        c.cur_fn_ret_allows_static = 0
        c.cur_fn_ret_has_prov = 0
        c.cur_fn_is_drop = 0
        c.cur_fn_is_generic_tmpl = 0
        c.cur_fn_ret_ty = TY_ANY
        c.cur_fn_ret_ty_node = -1
        c.cur_fn_ret_tnode = 0
        c.cur_fn_ret_tup = 0
        c.cur_fn_ret_ity = 0
        c.cur_fn_ret_refine = -1
        c.cur_owner_sym = 0
        c.cur_owner_tnode = 0
        c.cur_blk_depth = 0
        c.cur_arena_depth = 0
        c.arena_loc_marks.clear()
        c.checking_tail = 0
        c.in_ret_pos = 0
        c.cur_fn_effs.clear()
        c.active_with_effs.clear()
        let _ = check_block(mut c, g_n_i0[nid])
        c.cur_fn_body = -1
        c.loop_starts.clear()
    }
}

fn chk_merge_worker_outputs(c: ChkCtx) {
    g_chk_fn_count += c.fn_count
    g_proved_preconds += c.out_proved_preconds
    g_proved_refines += c.out_proved_refines
    var i: i64 = 0
    while i < c.out_proved_bounds.len() { g_proved_bounds.insert(c.out_proved_bounds[i]); i += 1 }
    i = 0
    while i < c.out_proved_div0.len() { g_proved_div0.insert(c.out_proved_div0[i]); i += 1 }
    i = 0
    while i < c.out_req_unproved.len() { g_req_unproved_fns.insert(c.out_req_unproved[i]); i += 1 }
    i = 0
    while i < c.out_req_called.len() { g_req_called_fns.insert(c.out_req_called[i]); i += 1 }
    i = 0
    while i < c.out_ens_unproved.len() { g_ens_unproved_fns.insert(c.out_ens_unproved[i]); i += 1 }
    i = 0
    while i < c.out_refine_unproved.len() { g_refine_unproved.insert(c.out_refine_unproved[i]); i += 1 }
    i = 0
    while i < c.out_refine_checked.len() { g_refine_checked.insert(c.out_refine_checked[i]); i += 1 }
    i = 0
    while i < c.out_f64_vecs.len() { g_chk_f64_vecs.insert(c.out_f64_vecs[i]); i += 1 }
}

pub fn check_module(mod_node: i64) -> i64 {
    let prof = sys.has_env("GRACE_PROFILE")
    let tc0 = if prof { time.now_ns() } else { 0 }
    chk_init()
    let n = ast_clen(mod_node)
    var c0 = chk_ctx_new(0)
    chk_ctx_init_sym_table(mut c0, sym_count())

    // Pass 1: register top-level effects, type aliases, enum variant ambiguity, globals, drop/copy metadata, and impl methods
    var i: i64 = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let k: i64 = g_n_kind[it]
        if k == NK_TYPE_ALIAS { g_chk_has_alias = 1 }
        else if k == NK_ENUM {
            let mid: i64 = g_n_mod[it]
            let nv = ast_clen(it)
            var has_pl = false
            var vi: i64 = 0
            while vi < nv {
                let vn = ast_child(it, vi)
                if g_n_i0[vn] > 0 { has_pl = true }
                let vsym: i64 = g_n_sym0[vn]
                let vk = (mid << 32) | (vsym & 0xFFFFFFFF)
                let prev = g_var_seen.get_or(vk, -1)
                if prev >= 0 && prev != it { g_var_ambig.insert(vk, 1) }
                else { g_var_seen.insert(vk, it) }
                vi += 1
            }
            if has_pl { g_enum_has_payload.insert(it) }
        }
        i += 1
    }
    i = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let k: i64 = g_n_kind[it]
        let mid: i64 = g_n_mod[it]
        if k == NK_EFFECT {
            g_eff_map.insert(g_n_sym0[it], 1)
        } else if k == NK_CONST {
            let mk = (mid << 32) | (g_n_sym0[it] & 0xFFFFFFFF)
            g_global_mut.insert(mk, 1)
            let ty_n: i64 = g_n_i0[it]
            var cty = chk_ty_from_type_node(mut c0, ty_n)
            if cty == TY_ANY { cty = chk_infer_expr_ty(mut c0, g_n_i1[it]) }
            g_global_ty.insert(mk, cty)
            var ctn = chk_tname_from_type_node(mut c0, ty_n)
            if ctn == 0 && g_n_i1[it] >= 0 {
                let iek = g_n_kind[g_n_i1[it]]
                if iek == NK_ARRAY_LIT || iek == NK_LIT_BSTR { ctn = SYM_VEC }
            }
            if ctn > 0 { g_global_tn.insert(mk, ctn) }
            let ctnode = chk_tnode_from_type_node(mut c0, ty_n)
            if ctnode != TNODE_NONE { g_global_tnode.insert(mk, ctnode) }
            let ctup = chk_tup_from_type_node(mut c0, ty_n)
            if ctup > 0 { g_global_tup.insert(mk, ctup) }
            let city = chk_ity_from_type_node(mut c0, ty_n)
            if city != ITY_NONE { g_global_ity.insert(mk, city) }
        } else if k == NK_STATIC {
            let mk = (mid << 32) | (g_n_sym0[it] & 0xFFFFFFFF)
            g_global_mut.insert(mk, if g_n_i2[it] != 0 { 2 } else { 1 })
            let ty_n: i64 = g_n_i0[it]
            var sty = chk_ty_from_type_node(mut c0, ty_n)
            if sty == TY_ANY { sty = chk_infer_expr_ty(mut c0, g_n_i1[it]) }
            g_global_ty.insert(mk, sty)
            let stn = chk_tname_from_type_node(mut c0, ty_n)
            if stn > 0 { g_global_tn.insert(mk, stn) }
            let stnode = chk_tnode_from_type_node(mut c0, ty_n)
            if stnode != TNODE_NONE { g_global_tnode.insert(mk, stnode) }
            let stup = chk_tup_from_type_node(mut c0, ty_n)
            if stup > 0 { g_global_tup.insert(mk, stup) }
            let sity = chk_ity_from_type_node(mut c0, ty_n)
            if sity != ITY_NONE { g_global_ity.insert(mk, sity) }
        } else if k == NK_IMPL {
            let target_sym: i64 = g_n_sym0[it]
            let mn = ast_clen(it)
            var has_drop = false
            var j: i64 = 0
            while j < mn {
                let mf = ast_child(it, j)
                let msym: i64 = g_n_sym0[mf]
                if msym == SYM_DROP { has_drop = true }
                let pair = sym_concat_dot(target_sym, msym)
                g_impl_fn.insert((mid << 32) | (pair & 0xFFFFFFFF), mf)
                j += 1
            }
            if has_drop {
                let snode = mod_resolve_local_sym(mid, target_sym)
                if snode >= 0 && g_n_kind[snode] == NK_STRUCT {
                    g_struct_has_drop.insert(snode)
                }
            }
        }
        i += 1
    }

    // Pass 1.5: resolve and validate `copy struct` declarations
    var cp_iter: i64 = 0
    var cp_changed = true
    while cp_changed && cp_iter < 8 {
        cp_changed = false
        cp_iter += 1
        i = 0
        while i < n {
            let it = ast_child(mod_node, i)
            if g_n_kind[it] == NK_STRUCT && (g_n_i0[it] & STRUCT_COPY) != 0 && !g_struct_is_copy.contains(it) {
                if !g_struct_has_drop.contains(it) {
                    var all_copy = true
                    var fi: i64 = 0
                    while fi < ast_clen(it) {
                        if !chk_is_copy_type_node(mut c0, g_n_i0[ast_child(it, fi)]) { all_copy = false; break }
                        fi += 1
                    }
                    if all_copy {
                        g_struct_is_copy.insert(it)
                        cp_changed = true
                    }
                }
            }
            i += 1
        }
    }
    i = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let mid: i64 = g_n_mod[it]
        if g_n_kind[it] == NK_STRUCT && (g_n_i0[it] & STRUCT_COPY) != 0 && g_mod_from_gmeta[mid] == 0 {
            if g_struct_has_drop.contains(it) {
                diag_error(
                    "invalid_copy_struct",
                    str.concat("`copy struct ", str.concat(sym_str(g_n_sym0[it]), "` cannot implement `__drop`")),
                    g_n_start[it], g_n_end[it],
                    "remove `copy` or remove `fn __drop`"
                )
            } else if !g_struct_is_copy.contains(it) {
                diag_error(
                    "invalid_copy_struct",
                    str.concat("`copy struct ", str.concat(sym_str(g_n_sym0[it]), "` contains a non-copy field")),
                    g_n_start[it], g_n_end[it],
                    "every field of a `copy struct` must be a primitive, unit enum, or another `copy struct`"
                )
            }
        }
        i += 1
    }

    // Merge any rare Pass 1 outputs (e.g. from chk_infer_expr_ty on const/static)
    chk_merge_worker_outputs(c0)

    let tc1 = if prof { time.now_ns() } else { 0 }

    // Pass 2: build flat list of independent checking tasks (splitting impls per method)
    var t_kind = Vec[i64].with_capacity(n + 256)
    var t_nid = Vec[i64].with_capacity(n + 256)
    var t_owner = Vec[i64].with_capacity(n + 256)
    var t_wt = Vec[i64].with_capacity(n + 256)
    var total_wt: i64 = 0
    i = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let k: i64 = g_n_kind[it]
        let mid: i64 = g_n_mod[it]
        if k == NK_FN {
            let w = g_n_end[it] - g_n_start[it] + 1
            t_kind.push(CTASK_FN); t_nid.push(it); t_owner.push(0); t_wt.push(w)
            total_wt += w
        } else if k == NK_IMPL {
            let target_sym: i64 = g_n_sym0[it]
            let mn = ast_clen(it)
            var j: i64 = 0
            while j < mn {
                let mf = ast_child(it, j)
                let w = g_n_end[mf] - g_n_start[mf] + 1
                t_kind.push(CTASK_FN); t_nid.push(mf); t_owner.push(target_sym); t_wt.push(w)
                total_wt += w
                j += 1
            }
        } else if k == NK_STRUCT && g_mod_from_gmeta[mid] == 0 {
            let w = g_n_end[it] - g_n_start[it] + 1
            t_kind.push(CTASK_STRUCT); t_nid.push(it); t_owner.push(0); t_wt.push(w)
            total_wt += w
        } else if k == NK_ENUM && g_mod_from_gmeta[mid] == 0 {
            let w = g_n_end[it] - g_n_start[it] + 1
            t_kind.push(CTASK_ENUM); t_nid.push(it); t_owner.push(0); t_wt.push(w)
            total_wt += w
        } else if k == NK_TYPE_ALIAS && g_mod_from_gmeta[mid] == 0 {
            t_kind.push(CTASK_ALIAS); t_nid.push(it); t_owner.push(0); t_wt.push(32)
            total_wt += 32
        } else if (k == NK_CONST || k == NK_STATIC) && g_mod_from_gmeta[mid] == 0 {
            let w = g_n_end[it] - g_n_start[it] + 1
            t_kind.push(CTASK_GLOBAL); t_nid.push(it); t_owner.push(0); t_wt.push(w)
            total_wt += w
        } else if k == NK_TEST {
            let w = g_n_end[it] - g_n_start[it] + 1
            t_kind.push(CTASK_TEST); t_nid.push(it); t_owner.push(0); t_wt.push(w)
            total_wt += w
        }
        i += 1
    }

    let n_tasks = t_kind.len()
    let nw = if n_tasks < 16 || total_wt < 16384 { 1 } else {
        let ww = par_worker_count(total_wt, 65536)
        let wt = par_worker_count(n_tasks, 16)
        if ww < wt { ww } else { wt }
    }

    if nw <= 1 {
        // Zero-overhead sequential path for tiny programs
        var c1 = chk_ctx_new(0)
        chk_ctx_init_sym_table(mut c1, sym_count())
        var ti: i64 = 0
        while ti < n_tasks {
            chk_run_task(mut c1, ti, t_kind[ti], t_nid[ti], t_owner[ti])
            ti += 1
        }
        chk_merge_worker_outputs(c1)
    } else {
        // 3-bucket LPT dispatch: huge items (>= 4096B) sorted descending first,
        // then medium (>= 512B) chunk=1, then small (< 512B) chunk=8.
        var big_q = Vec[i64].with_capacity(128)
        var med_q = Vec[i64].with_capacity(n_tasks / 2 + 16)
        var sml_q = Vec[i64].with_capacity(n_tasks)
        var ti: i64 = 0
        while ti < n_tasks {
            let w = t_wt[ti]
            if w >= 4096 { big_q.push(ti) }
            else if w >= 512 { med_q.push(ti) }
            else { sml_q.push(ti) }
            ti += 1
        }
        // Sort big_q descending by weight so monster functions (e.g. check_expr_inner) start at t=0
        let nb = big_q.len()
        var bi: i64 = 1
        while bi < nb {
            let key = big_q[bi]
            let kw = t_wt[key]
            var bj = bi - 1
            while bj >= 0 && t_wt[big_q[bj]] < kw {
                big_q[bj + 1] = big_q[bj]
                bj -= 1
            }
            big_q[bj + 1] = key
            bi += 1
        }
        let nm = med_q.len()
        let ns = sml_q.len()
        let n_syms = sym_count()

        var workers = Vec[ChkCtx].with_capacity(nw)
        var wi: i64 = 0
        while wi < nw {
            workers.push(chk_ctx_new(1))
            wi += 1
        }

        let next_big = AtomicI64.new(0)
        let next_med = AtomicI64.new(0)
        let next_sml = AtomicI64.new(0)
        par_run(nw, |wid: i64| {
            chk_ctx_init_sym_table(mut workers[wid], n_syms)
            while true {
                let s = next_big.fetch_add(1)
                if s >= nb { break }
                let tid = big_q[s]
                chk_run_task(mut workers[wid], tid, t_kind[tid], t_nid[tid], t_owner[tid])
            }
            while true {
                let s = next_med.fetch_add(1)
                if s >= nm { break }
                let tid = med_q[s]
                chk_run_task(mut workers[wid], tid, t_kind[tid], t_nid[tid], t_owner[tid])
            }
            while true {
                let s = next_sml.fetch_add(8)
                if s >= ns { break }
                var en = s + 8
                if en > ns { en = ns }
                var k = s
                while k < en {
                    let tid = sml_q[k]
                    chk_run_task(mut workers[wid], tid, t_kind[tid], t_nid[tid], t_owner[tid])
                    k += 1
                }
            }
        })
        next_big.free()
        next_med.free()
        next_sml.free()

        // Merge proof/result outputs & emit any diagnostics in exact original task order
        var total_diags: i64 = 0
        wi = 0
        while wi < nw {
            chk_merge_worker_outputs(workers[wi])
            total_diags += workers[wi].diag_task.len()
            wi += 1
        }
        if total_diags > 0 {
            var d_w = Vec[i64].with_capacity(total_diags)
            var d_i = Vec[i64].with_capacity(total_diags)
            var d_t = Vec[i64].with_capacity(total_diags)
            wi = 0
            while wi < nw {
                let nd = workers[wi].diag_task.len()
                var di: i64 = 0
                while di < nd {
                    d_w.push(wi)
                    d_i.push(di)
                    d_t.push(workers[wi].diag_task[di])
                    di += 1
                }
                wi += 1
            }
            // Stable sort by (task_idx, original_seq_in_worker)
            var si: i64 = 1
            while si < total_diags {
                let kw = d_w[si]
                let ki = d_i[si]
                let kt = d_t[si]
                var sj = si - 1
                while sj >= 0 && (d_t[sj] > kt || (d_t[sj] == kt && d_i[sj] > ki)) {
                    d_w[sj + 1] = d_w[sj]
                    d_i[sj + 1] = d_i[sj]
                    d_t[sj + 1] = d_t[sj]
                    sj -= 1
                }
                d_w[sj + 1] = kw
                d_i[sj + 1] = ki
                d_t[sj + 1] = kt
                si += 1
            }
            var dk: i64 = 0
            while dk < total_diags {
                let ww = d_w[dk]
                let ii = d_i[dk]
                diag_error(
                    workers[ww].diag_code.get(ii),
                    workers[ww].diag_msg.get(ii),
                    workers[ww].diag_st[ii],
                    workers[ww].diag_en[ii],
                    workers[ww].diag_help.get(ii)
                )
                dk += 1
            }
        }
    }

    if prof {
        let tc2 = time.now_ns()
        var sb = StringBuilder.with_capacity(128)
        sb.push_str("  [CHECK-PAR nw=")
        sb.push_i64(nw)
        sb.push_str(" tasks=")
        sb.push_i64(n_tasks)
        sb.push_str("] p1=")
        sb.push_i64((tc1 - tc0) / 100000)
        sb.push_str(" p2=")
        sb.push_i64((tc2 - tc1) / 100000)
        sb.push_str(" (0.1ms)")
        io.eprintln(sb.finish())
    }
    diag_error_count()
}

pub fn chk_checked_fn_count() -> i64 { g_chk_fn_count }
