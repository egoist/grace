// compiler/relprove.grace — Relational Bounds / Div0 / Contract Prover.
//
// This module is the ONLY place that decides a runtime check may be removed.
//
// It is an abstract interpreter over the typechecked AST. Every assignment, loop entry and
// control-flow join gives a variable a fresh immutable *value id*, and facts are only ever
// stated about value ids:
//
//     val(a) - val(b) <= w        (difference constraints, `RpCtx.e_*`)
//     lo <= val(a) <= hi          (intervals, `RpCtx.v_lo` / `v_hi`)
//     val(a) != 0                 (`RPF_NZ`)
//
// A fact about a value id can never become stale, so there is no per-mutation invalidation to
// forget: a mutation just points the variable at a new id. Container lengths are values too
// (slot `2 * binding + 1`), renewed whenever the container (or a possible alias) may be resized.
//
// Names are never looked up here. The checker stamps each `NK_PATH` with the binding it
// resolved to (`g_rp_a`), so shadowing cannot confuse two variables. A node without a stamp
// makes the prover give up on the whole function (checks stay in).
//
// Values are the 64-bit register contents read as a signed integer. `a + k` is only related to
// `a` after the prover has shown that the addition cannot wrap.

use std.collections.{HashMap, HashSet}
use std.sys
use std.str
use compiler.ast.*

// ---------------------------------------------------------------------------
// Node annotations written by the checker (one writer per node; see `rp_begin`)
// ---------------------------------------------------------------------------
//   NK_PATH                    a = binding uid (> 0) | -(global decl node + 2) | -1 other
//   NK_STMT_LET/VAR, NK_PARAM, NK_FOR
//                              a = binding uid introduced by the node
//   NK_ARG                     a = 1 + effective PM_* mode
//   NK_CALL/NK_METHOD_CALL     a = callee NK_FN + 1 | -1 known-pure builtin | 0 unknown
//   NK_INDEX / NK_BINARY       a = resolved user operator method + 1
//   NK_CAST / NK_FIELD_ACCESS / NK_INDEX
//                              b = (RT_* of the result type + 1) << RPB_ETY_SHIFT
//   NK_FIELD_ACCESS            a = -(global decl node + 2) for `module.NAME`
//   NK_FN                      a = refined return type node + 1, b = RT_* of the return type + 1
pub static mut g_rp_a: Vec[i64] = 0
pub static mut g_rp_b: Vec[i64] = 0
pub static mut g_rp_gone: Vec[i64] = 0 // (use, call, changed argument, aliased place, GONE_*)
pub const GONE_AGAIN: i64 = 1 // the use is in the next iteration
pub const GONE_VIEW: i64 = 2 // a plain struct in a container's buffer
pub const GONE_ITEM: i64 = 4 // an element of the aliased place
pub const GONE_COPY: i64 = 8 // copying it will do
pub const GONE_PART: i64 = 16 // (use, call, type, element type, GONE_*): any value of that type

pub const RPB_LEN: i64      = 1   // builtin length query
pub const RPB_CONT: i64     = 2   // receiver is a builtin Vec / Bytes / StrVec, builtin method
pub const RPB_BOUNDS: i64   = 4   // bounds obligation (width in bits 8..)
pub const RPB_DIV: i64      = 8   // integer division obligation
pub const RPB_OTHER: i64    = 16  // receiver is some other builtin type, builtin method
pub const RPB_ARGBASE: i64  = 32  // bounds obligation: base = arg0, index = arg1
pub const RPB_REQ: i64      = 64  // `requires` of the callee still has to be discharged
pub const RPB_REFINE: i64   = 128 // value node has pending refinement predicates
pub const RPB_SELF: i64     = 65536 // user method called as `x.f()`: the receiver is argument 0
pub const RPB_ETY_SHIFT: i64 = 20   // RT_* + 1 of the element / field / result type

// Static integer type of an expression, as far as the prover can be *certain* about it.
// 0..7 mirror the checker's ITY_* tags.
pub const RT_I64: i64    = 0
const RT_I8: i64         = 1
pub const RT_U8: i64         = 2
const RT_I16: i64        = 3
const RT_U16: i64        = 4
const RT_I32: i64        = 5
const RT_U32: i64        = 6
pub const RT_U64: i64    = 7
const RT_LIT: i64        = 8  // unsuffixed literal: takes the other operand's type
pub const RT_UNK: i64    = 9  // maybe an integer, signedness / width unknown
pub const RT_OTHER: i64  = 10 // not an integer (and cannot carry a container handle)
pub const RT_NEVER: i64  = 11
pub const RT_OPAQUE: i64 = 12 // may carry a container handle
pub const RT_REF: i64    = 13
pub const RT_INFER: i64  = 14 // (bindings only) whatever the initializer turns out to be

pub const RC_OTHER: i64 = 0
pub const RC_INT: i64   = 1
pub const RC_CONT: i64  = 2
pub const RC_STR: i64   = 3
pub const RB_GLOBAL: i64 = 2 // `mutv` of a global container: others can replace or resize it
pub const RC_BYTES: i64 = 4 // RC_CONT whose elements are bytes

// Binding tables (one contiguous range per checker task)
static mut g_rp_cls: Vec[i64] = 0
static mut g_rp_ity: Vec[i64] = 0
static mut g_rp_mut: Vec[i64] = 0
static mut g_rp_ref: Vec[i64] = 0
static mut g_rp_task_base: Vec[i64] = 0
static mut g_rp_task_cnt: Vec[i64] = 0
static mut g_rp_task_ob: Vec[i64] = 0 // 1 when the function has anything to prove

// Pending contract obligations (sorted by task)
static mut g_rp_pq_call: Vec[i64] = 0
static mut g_rp_pq_fn: Vec[i64] = 0
static mut g_rp_pr_task: Vec[i64] = 0
static mut g_rp_pr_val: Vec[i64] = 0
static mut g_rp_pr_rty: Vec[i64] = 0
static mut g_rp_pr_site: Vec[i64] = 0

// How much a function may change containers the caller can also see:
// 0 = not at all, 1 = only grow, 2 = anything. Indexed by NK_FN node.
static mut g_rp_lvl: Vec[i64] = 0
// The same for containers the caller passed as `mut` arguments: 0 / 1 / 2, known by argument
static mut g_rp_plv: Vec[i64] = 0
static mut g_rp_implicit: i64 = 0
// Struct fields by name (SymId): RPO_* evidence on whether the containers stored in them can be
// known under any other name. Resizing an owned field's container concerns nobody else.
static mut g_rp_fown: Vec[i64] = 0
const RPO_CTOR: i64 = 1 // initialised with a fresh container somewhere
const RPO_LEAK: i64 = 2 // initialised from, or copied to, something else
// Level of the user `eq` / `hash_u64` methods that `__mem.eq_val` / `hash_val` may dispatch to
static mut g_rp_eqlvl: i64 = 0
// Cached `rp_intrin` classification + 1, by SymId, one table per intrinsic namespace
static mut g_rp_irt: Vec[i64] = 0
static mut g_rp_imem: Vec[i64] = 0
// Builtin Vec/Bytes/StrVec method classification by SymId: 1 = keeps length, 2 = grows
static mut g_rp_mcat: Vec[i64] = 0
static mut g_rp_ptys: Vec[i64] = 0
// SymIds the program uses as names of its own methods, functions or fields
static mut g_rp_user: Vec[i64] = 0
static mut g_rp_simd_m: HashSet = 0
// Integer type names in RT_* order, then `isize` and `usize`
static mut g_rp_int_syms: Vec[i64] = 0
static mut RPS_ZEROED: i64 = 0
static mut RPS_RESULT: i64 = 0
static mut RPS_EQ: i64 = 0
static mut RPS_SET: i64 = 0
static mut RPS_FILL: i64 = 0
static mut RPS_HASH: i64 = 0
static mut RPS_PUSH_BYTE: i64 = 0

const I64_MAX: i64  = 9223372036854775807
const I64_MIN: i64  = -9223372036854775807 - 1
const RP_INF: i64   = 4611686018427387904 // 2^62: "no bound known"
const RP_LENMAX: i64 = 0x00FFFFFFFFFFFFFF // 2^56 - 1: no container is ever this long
const RP_UID_BITS: i64 = 20
const RP_UID_MASK: i64 = 1048575

// Per-value flags
const RPF_NZ: i64  = 1 // value != 0
const RPF_GEU: i64 = 2 // `v >= 0` held, but possibly as an unsigned comparison
const RPF_LTU: i64 = 4 // `v < k` (k >= 0) held, but possibly as an unsigned comparison

// Value definitions kept for `lo + (hi - lo) / 2` style reasoning
const RPD_SUB: i64 = 1
const RPD_ADD: i64 = 2

// Binding facts from the whole-function scan
const RBF_VOL: i64  = 1 // changed behind our back (closure / defer / `ref mut`): never tracked
const RBF_ESC: i64  = 2 // container handle copied somewhere else
const RBF_CTOR: i64 = 4 // container created by a constructor in this function
const RBF_HDR: i64  = 8 // raw address of a container header (`__mem.ptr_of(v)`)
const RBF_PARAM: i64 = 32 // `mut` parameter of the function itself
const RBF_GLOB: i64 = 64 // global container
const RBF_PART: i64 = 128 // names a part of a `mut` parameter
const RBF_HESC: i64 = 16 // ... used for more than loading from it

// Effect classes of the raw-memory / runtime intrinsics: a level (0..2) or'ed with these.
// Levels in `g_rp_lvl` use RPI_SYNC / RPI_EQ too until `rp_solve_levels` has folded them away.
const RPI_SYNC: i64  = 4   // other threads' changes may become visible
const RPI_EQ: i64    = 8   // may call a user `eq` / `hash_u64`
const RPI_NONE: i64  = 1 << 20 // the scan gave up on this function
const RPI_SEEN: i64  = 1 << 21 // a level was computed; without it nothing is known about the function
const RPI_FR: i64    = 1 << 10 // resizes a container held in an owned field
const RPI_PSH: i64   = 8       // shift of the level on the function's own `mut` parameters
const RPI_PMASK: i64 = 3 << 8
const RPI_LOAD: i64  = 16  // reads through its first argument only
const RPI_PTR: i64   = 32  // `__mem.ptr_of`
const RPI_ADDR: i64  = 64  // `__mem.addr_of`
const RPI_STORE: i64 = 128 // `__mem.store_i64(p, off, v)`

// Trail record kinds
const TR_ENV: i64  = 1
const TR_LO: i64   = 2
const TR_HI: i64   = 3
const TR_FL: i64   = 4
const TR_EDGE: i64 = 5

// Loop invariant candidate kinds (about the value of slot `s`)
const CK_GE: i64  = 1 // s >= w
const CK_LE: i64  = 2 // s <= w
const CK_LEV: i64 = 3 // s - val(t) <= w
const CK_GEV: i64 = 4 // val(t) - s <= w
const CK_SS: i64  = 5 // s - t <= w  (t is a slot)
const CK_NZ: i64  = 6 // s != 0

const RP_PSEUDO: i64      = 64      // pseudo slots for the values of `if` / `match` expressions
const RP_MAX_STEPS: i64   = 400000  // after this much work, stop looking for loop invariants
const RP_REACH_MAX: i64   = 40

pub struct RpCtx {
    task: i64,
    base: i64,
    nb: i64,
    bad: i64,
    badn: i64,
    steps: i64,
    dead: i64,

    // values
    nv: i64,
    v_lo: Vec[i64],
    v_hi: Vec[i64],
    v_fl: Vec[i64],
    v_fh: Vec[i64],
    v_bh: Vec[i64],
    v_st: Vec[i64],
    v_dist: Vec[i64],
    // `rp_hi` / `rp_lo` of a value, valid while the graph is still at version `*v`
    v_hc: Vec[i64],
    v_hv: Vec[i64],
    v_lc: Vec[i64],
    v_lv: Vec[i64],
    ver: i64,
    v_def: Vec[i64],
    v_d0: Vec[i64],
    v_d1: Vec[i64],
    v_d2: Vec[i64],
    v_d3: Vec[i64],
    stamp: i64,
    q: Vec[i64],

    // edges: val(a) - val(b) <= w
    e_a: Vec[i64],
    e_b: Vec[i64],
    e_w: Vec[i64],
    e_fn: Vec[i64],
    e_bn: Vec[i64],

    // environment: slot -> value + constant
    nslot: i64,
    env_v: Vec[i64],
    env_c: Vec[i64],
    pseudo: i64,

    // undo trail
    t_k: Vec[i64],
    t_i: Vec[i64],
    t_x: Vec[i64],
    t_y: Vec[i64],

    // saved branches (forward copies of trail suffixes)
    s_k: Vec[i64],
    s_i: Vec[i64],
    s_x: Vec[i64],
    s_y: Vec[i64],
    br_s: Vec[i64],
    br_e: Vec[i64],

    // bindings
    bf: Vec[i64],
    bd: Vec[i64],
    bity: Vec[i64],
    shared: Vec[i64],

    // scan state
    sc_mark: Vec[i64],
    sc_stamp: i64,
    sc_out: Vec[i64],
    sc_lvl: i64,
    sc_dlvl: i64,
    sc_depth: i64,
    sc_fn: i64,
    sc_graph: i64,
    fl_sym: Vec[i64],
    fl_bit: Vec[i64],
    fr_fn: Vec[i64],
    fr_sym: Vec[i64],
    fr_lvl: Vec[i64],
    fa_fn: Vec[i64],
    fa_sym: Vec[i64],
    fa_to: Vec[i64],
    fa_mut: Vec[i64],
    rw_fn: Vec[i64], // `rw_fn` gives field `rw_sym` a new value, or drops elements of the container in it
    rw_sym: Vec[i64], // (RW_ELEM: of a container it was passed)
    rw_kind: Vec[i64], // RW_*
    ra_fn: Vec[i64], // `ra_fn` passes field `ra_sym` (RW_ELEM: a parameter) to `ra_to`, which may change it
    ra_sym: Vec[i64],
    ra_to: Vec[i64],
    pr_s: i64,
    pr_e: i64,
    lp_node: Vec[i64],
    lp_s: Vec[i64],
    lp_e: Vec[i64],
    lp_lvl: Vec[i64],
    lp_dlvl: Vec[i64],
    lp_as: Vec[i64],  // comparisons in the loop: range in `ca`, -1 before the first visit
    lp_ae: Vec[i64],
    ca: Vec[i64],
    // Candidates an earlier visit of the loop refuted (loop, kind, slot, other slot, bound)
    rf_lp: Vec[i64],
    rf_k: Vec[i64],
    rf_s: Vec[i64],
    rf_t: Vec[i64],
    rf_w: Vec[i64],

    // loop frames & candidates
    lf_m0: Vec[i64],
    lf_cs: Vec[i64],
    lf_ce: Vec[i64],
    lf_chg: Vec[i64],
    lf_brk: Vec[i64],
    lf_over: Vec[i64],
    lf_inc: Vec[i64],
    lf_base: i64,
    bs_k: Vec[i64],
    bs_i: Vec[i64],
    bs_x: Vec[i64],
    bs_y: Vec[i64],
    bb_s: Vec[i64],
    bb_e: Vec[i64],
    cd_k: Vec[i64],
    cd_s: Vec[i64],
    cd_t: Vec[i64],
    cd_w: Vec[i64],
    cd_on: Vec[i64],
    at: Vec[i64],

    // join scratch
    j_slot: Vec[i64],
    j_v: Vec[i64],
    j_c: Vec[i64],
    j_es: Vec[i64],
    j_ev: Vec[i64],
    j_ec: Vec[i64],
    j_ph: Vec[i64],
    j_fa: Vec[i64],
    j_fb: Vec[i64],
    j_fw: Vec[i64],
    j_tg: Vec[i64],
    j_tw: Vec[i64],
    j_td: Vec[i64],
    j_lo: Vec[i64],
    j_hi: Vec[i64],
    j_nz: Vec[i64],
    j_pr: Vec[i64],

    // expression result
    rv: i64,
    rc: i64,
    rt: i64,
    ln_v: i64, // length of the last evaluated container / string, -1 when unknown
    ln_c: i64,
    tl: i64,   // the expression being evaluated is the function's result

    // contract clause substitution (active while `sub_on != 0`)
    sub_on: i64,
    sub_sym: Vec[i64],
    sub_v: Vec[i64],
    sub_c: Vec[i64],
    sub_t: Vec[i64],  // RT_*, or -1 for "length of a container / str parameter"
    astk: Vec[i64],

    // function context
    fn_node: i64,
    fn_ens: i64,
    ens_bad: i64,
    in_cl: i64,
    nolog: i64,

    // proof log of the current function: key, kind (1 bounds, 2 div0, 3 requires, 4 refine), ok
    lg_key: Vec[i64],
    lg_kind: Vec[i64],
    lg_ok: Vec[i64],

    // worker outputs
    o_key: Vec[i64],
    o_kind: Vec[i64],
    o_ok: Vec[i64],
    o_bad_s: Vec[i64],
    o_bad_e: Vec[i64],
    g_from: Vec[i64],
    g_to: Vec[i64],
    g_kind: Vec[i64],
    g_node: Vec[i64],
    g_lvl: Vec[i64],
}

pub fn rp_ctx_new() -> RpCtx {
    RpCtx {
        task: -1, base: 0, nb: 0, bad: 0, badn: 0, steps: 0, dead: 0,
        nv: 0,
        v_lo: Vec.new(), v_hi: Vec.new(), v_fl: Vec.new(), v_fh: Vec.new(), v_bh: Vec.new(),
        v_st: Vec.new(), v_dist: Vec.new(), v_hc: Vec.new(), v_hv: Vec.new(), v_lc: Vec.new(), v_lv: Vec.new(), ver: 0, v_def: Vec.new(),
        v_d0: Vec.new(), v_d1: Vec.new(), v_d2: Vec.new(), v_d3: Vec.new(),
        stamp: 0, q: Vec.new(),
        e_a: Vec.new(), e_b: Vec.new(), e_w: Vec.new(), e_fn: Vec.new(), e_bn: Vec.new(),
        nslot: 0, env_v: Vec.new(), env_c: Vec.new(), pseudo: 0,
        t_k: Vec.new(), t_i: Vec.new(), t_x: Vec.new(), t_y: Vec.new(),
        s_k: Vec.new(), s_i: Vec.new(), s_x: Vec.new(), s_y: Vec.new(),
        br_s: Vec.new(), br_e: Vec.new(),
        bf: Vec.new(), bd: Vec.new(), bity: Vec.new(), shared: Vec.new(),
        sc_mark: Vec.new(), sc_stamp: 0, sc_out: Vec.new(), sc_lvl: 0, sc_dlvl: 0,
        sc_depth: 0, sc_fn: 0, sc_graph: 0, fl_sym: Vec.new(), fl_bit: Vec.new(), fr_fn: Vec.new(), fr_sym: Vec.new(), fr_lvl: Vec.new(), fa_fn: Vec.new(), fa_sym: Vec.new(), fa_to: Vec.new(), fa_mut: Vec.new(), rw_fn: Vec.new(), rw_sym: Vec.new(), rw_kind: Vec.new(), ra_fn: Vec.new(), ra_sym: Vec.new(), ra_to: Vec.new(), pr_s: 0, pr_e: 0,
        lp_node: Vec.new(), lp_s: Vec.new(), lp_e: Vec.new(), lp_lvl: Vec.new(), lp_dlvl: Vec.new(), lp_as: Vec.new(), lp_ae: Vec.new(), ca: Vec.new(), rf_lp: Vec.new(), rf_k: Vec.new(), rf_s: Vec.new(), rf_t: Vec.new(), rf_w: Vec.new(),
        lf_m0: Vec.new(), lf_cs: Vec.new(), lf_ce: Vec.new(), lf_chg: Vec.new(),
        lf_brk: Vec.new(), lf_over: Vec.new(), lf_inc: Vec.new(), lf_base: 0,
        bs_k: Vec.new(), bs_i: Vec.new(), bs_x: Vec.new(), bs_y: Vec.new(), bb_s: Vec.new(), bb_e: Vec.new(),
        cd_k: Vec.new(), cd_s: Vec.new(), cd_t: Vec.new(), cd_w: Vec.new(), cd_on: Vec.new(),
        at: Vec.new(),
        j_slot: Vec.new(), j_v: Vec.new(), j_c: Vec.new(),
        j_es: Vec.new(), j_ev: Vec.new(), j_ec: Vec.new(), j_ph: Vec.new(), j_fa: Vec.new(), j_fb: Vec.new(), j_fw: Vec.new(), j_tg: Vec.new(), j_tw: Vec.new(), j_td: Vec.new(), j_lo: Vec.new(), j_hi: Vec.new(), j_nz: Vec.new(), j_pr: Vec.new(),
        rv: 0, rc: 0, rt: 0, ln_v: -1, ln_c: 0, tl: 0,
        sub_on: 0, sub_sym: Vec.new(), sub_v: Vec.new(), sub_c: Vec.new(), sub_t: Vec.new(),
        astk: Vec.new(),
        fn_node: -1, fn_ens: 0, ens_bad: 0, in_cl: 0, nolog: 0,
        lg_key: Vec.new(), lg_kind: Vec.new(), lg_ok: Vec.new(),
        o_key: Vec.new(), o_kind: Vec.new(), o_ok: Vec.new(),
        o_bad_s: Vec.new(), o_bad_e: Vec.new(),
        g_from: Vec.new(), g_to: Vec.new(), g_kind: Vec.new(), g_node: Vec.new(), g_lvl: Vec.new(),
    }
}

// ---------------------------------------------------------------------------
// Checker-side interface
// ---------------------------------------------------------------------------
pub fn rp_begin(n_tasks: i64) {
    rp_init_syms()
    let n = g_n_kind.len()
    g_rp_a = Vec[i64].zeroed(n)
    g_rp_b = Vec[i64].zeroed(n)
    g_rp_cls = Vec[i64].new()
    g_rp_ity = Vec[i64].new()
    g_rp_mut = Vec[i64].new()
    g_rp_ref = Vec[i64].new()
    g_rp_lvl = Vec[i64].new()
    g_rp_plv = Vec[i64].new()
    g_rp_fown = Vec[i64].new()
    g_rp_irt = Vec[i64].zeroed(sym_count())
    g_rp_user = Vec[i64].zeroed(sym_count())
    g_rp_imem = Vec[i64].zeroed(sym_count())
    g_rp_task_base = Vec[i64].zeroed(n_tasks + 1)
    g_rp_task_cnt = Vec[i64].zeroed(n_tasks + 1)
    g_rp_task_ob = Vec[i64].zeroed(n_tasks + 1)
    g_rp_pq_call = Vec[i64].new()
    g_rp_pq_fn = Vec[i64].new()
    g_rp_pr_task = Vec[i64].new()
    g_rp_pr_val = Vec[i64].new()
    g_rp_pr_rty = Vec[i64].new()
    g_rp_pr_site = Vec[i64].new()
}

// Something in function `task` has a check that the prover may remove
@inline
pub fn rp_obligation(n: i64, bits: i64, task: i64) {
    g_rp_b[n] = g_rp_b[n] | bits
    g_rp_task_ob[task] = 1
}

@inline
pub fn rp_uid(task: i64, idx: i64) -> i64 {
    if idx >= RP_UID_MASK { return 0 }
    ((task << RP_UID_BITS) | idx) + 1
}

pub fn rp_add_task(task: i64, cls: Vec[i64], ity: Vec[i64], mutv: Vec[i64], refine: Vec[i64], s: i64, e: i64) {
    g_rp_task_base[task] = g_rp_cls.len()
    g_rp_task_cnt[task] = e - s
    var i = s
    while i < e {
        g_rp_cls.push(cls[i])
        g_rp_ity.push(ity[i])
        g_rp_mut.push(mutv[i])
        g_rp_ref.push(refine[i])
        i += 1
    }
}

pub fn rp_add_req(call_e: i64, fn_node: i64) {
    g_rp_pq_call.push(call_e)
    g_rp_pq_fn.push(fn_node)
}

pub fn rp_add_refine(task: i64, val_e: i64, rty: i64, site: i64) {
    g_rp_pr_task.push(task)
    g_rp_pr_val.push(val_e)
    g_rp_pr_rty.push(rty)
    g_rp_pr_site.push(site)
}

fn rp_cat(name: str, cat: i64) {
    let s = sym_intern_str(name)
    while g_rp_mcat.len() <= s { g_rp_mcat.push(0) }
    g_rp_mcat[s] = cat
}

// Native std types whose methods touch only the receiver: no callbacks, no waiting, and no
// container handles kept
pub fn rp_pure_type(s: i64) -> bool {
    if s <= 0 { return false }
    if (sym_flags(s) & (SYMF_SIMD | SYMF_PRIM_ANY)) != 0 || s == SYM_SB { return true }
    for t in g_rp_ptys { if t == s { return true } }
    false
}

fn rp_init_syms() {
    g_rp_ptys = Vec[i64].new()
    g_rp_simd_m = HashSet.new()
    let sms = ["shuffle", "bitmask", "as_u8x16", "as_i32x4", "as_u8x32", "as_i32x8", "as_f32x16", "shl", "shr", "concat",
               "ne", "lt", "le", "gt", "ge", "select", "any", "all", "none", "first_set", "count_ones", "min", "max", "abs",
               "reduce_add", "reduce_min", "reduce_max", "sat_add", "sat_sub", "lane", "with_lane", "movemask", "fma", "sqrt"]
    for t in sms { let _ = g_rp_simd_m.insert(sym_intern_str(t)) }
    let pts = ["BitSet", "HashMap", "SecureMap", "HashSet", "StrMap", "Dict", "Deque", "BinaryHeap", "Rng",
               "Regex", "JsonDoc", "JsonBuilder", "Html", "HttpResp"]
    for t in pts { g_rp_ptys.push(sym_intern_str(t)) }
    RPS_ZEROED = sym_intern_str("zeroed")
    RPS_RESULT = sym_intern_str("result")
    RPS_EQ = sym_intern_str("eq")
    RPS_SET = sym_intern_str("set")
    RPS_FILL = sym_intern_str("fill")
    RPS_HASH = sym_intern_str("hash_u64")
    RPS_PUSH_BYTE = sym_intern_str("push_byte")
    g_rp_int_syms = Vec[i64].new()
    let tys = ["i64", "i8", "u8", "i16", "u16", "i32", "u32", "u64", "isize", "usize"]
    for t in tys { g_rp_int_syms.push(sym_intern_str(t)) }
    g_rp_mcat = Vec[i64].new()
    // Builtin container methods that never change the length
    rp_cat("len", 1); rp_cat("get", 1); rp_cat("is_empty", 1); rp_cat("cap", 1); rp_cat("capacity", 1)
    rp_cat("reserve", 1); rp_cat("fill", 1); rp_cat("copy_from", 1); rp_cat("find_byte", 1)
    rp_cat("count_byte", 1); rp_cat("eq", 1); rp_cat("to_str", 1); rp_cat("slice_str", 1)
    rp_cat("slice_eq", 1); rp_cat("slice_eq_str", 1); rp_cat("slice_copy", 1); rp_cat("slice_hash", 1)
    rp_cat("slice_parse_i64", 1); rp_cat("set", 1); rp_cat("clone", 1)
    rp_cat("read_u16_le", 1); rp_cat("read_u16_be", 1); rp_cat("read_u32_le", 1); rp_cat("read_u32_be", 1)
    rp_cat("read_u64_le", 1); rp_cat("read_u64_be", 1); rp_cat("read_i16_le", 1); rp_cat("read_i32_le", 1)
    rp_cat("read_i64_le", 1); rp_cat("read_f32_le", 1); rp_cat("read_f64_le", 1)
    rp_cat("write_u16_le", 1); rp_cat("write_u32_le", 1); rp_cat("write_u64_le", 1)
    rp_cat("write_f32_le", 1); rp_cat("write_f64_le", 1)
    // ... and those that can only make it larger
    rp_cat("push", 2); rp_cat("push_byte", 2); rp_cat("push_str", 2); rp_cat("push_bytes", 2)
    rp_cat("push_bytes_slice", 2); rp_cat("push_slice", 2); rp_cat("push_zeroed", 2)
    rp_cat("push_u16_le", 2); rp_cat("push_u16_be", 2); rp_cat("push_u24_be", 2)
    // ... and those that can also shrink it, but never hand out the container itself
    rp_cat("pop", 3); rp_cat("clear", 3); rp_cat("set_len", 3); rp_cat("truncate", 3)
    rp_cat("remove", 3); rp_cat("swap_remove", 3); rp_cat("shift_front", 3); rp_cat("resize_zeroed", 3)
    rp_cat("push_u32_le", 2); rp_cat("push_u32_be", 2); rp_cat("push_u64_le", 2); rp_cat("push_u64_be", 2)
}

fn rp_has_prefix(s: str, ps: Vec[str]) -> bool {
    for p in ps { if str.starts_with(s, p) { return true } }
    false
}

fn rp_classify_rt(s: str) -> i64 {
    // Freeing storage that is still in use elsewhere is a use-after-free with or without checks
    if str.ends_with(s, "_free") || str.eq(s, "free") || str.eq(s, "alloc") || str.eq(s, "realloc") { return 0 }
    if str.ends_with(s, "_into") { return 2 }
    if str.eq(s, "bytes_count_byte") || str.eq(s, "bytes_eq") || str.eq(s, "bytes_fill") || str.eq(s, "bytes_find_byte") { return 0 }
    if rp_has_prefix(s, ["str_", "math_", "bits_", "hash_", "hint_", "fs_", "sys_", "time_", "io_",
                         "web_", "term_", "tls_cache_", "json_", "sandbox_", "regex_", "mt_", "crypto_", "net_"]) { return 0 }
    2
}

// Level of a `std.rt_*` function that is known by contract rather than by its raw-memory code,
// -1 for everything else
fn rp_rt_fn_lvl(f: i64) -> i64 {
    let mid: i64 = g_n_mod[f]
    if mid < 0 || mid >= g_mod_is_rt.len() || g_mod_is_rt[mid] == 0 { return -1 }
    let s = sym_str(g_n_sym0[f])
    if !str.starts_with(s, "grace_") { return -1 }
    let b = str.slice(s, 6, str.len(s))
    if str.ends_with(b, "_unlock") || str.eq(b, "thread_join") || str.starts_with(b, "atomic_") ||
       str.eq(b, "channel_close") || str.starts_with(b, "condvar_notify") { return RPI_SYNC }
    if str.eq(b, "calloc") || rp_classify_rt(b) == 0 { return 0 }
    -1
}

fn rp_classify_mem(s: str) -> i64 {
    if str.starts_with(s, "load_") { return RPI_LOAD }
    if str.eq(s, "ptr_of") { return RPI_PTR }
    if str.eq(s, "addr_of") { return RPI_ADDR }
    if str.eq(s, "store_i64") { return RPI_STORE }
    if str.eq(s, "eq_val") || str.eq(s, "hash_val") { return RPI_EQ }
    // `drop_*` run destructors, which `g_rp_implicit` accounts for
    if rp_has_prefix(s, ["store_", "drop_", "mem", "stack_alloc", "str_from_ptr", "dup_if_str", "own_if_str", "foreign_", "prefetch", "closure_size"]) { return 0 }
    2
}

// A method call the checker could not resolve because the receiver's type is unknown. When nothing
// in the program defines a method or field of that name it must be a builtin one.
fn rp_unk_known(m: i64) -> bool {
    m > 0 && m < g_rp_user.len() && g_rp_user[m] == 0 && (rp_mknown(m) || g_rp_simd_m.contains(m))
}

fn rp_unk_lvl(m: i64) -> i64 {
    if !rp_unk_known(m) { return 2 }
    if rp_mknown(m) { rp_mcat(m) } else { 0 }
}

// Record every method, function and field name of module item `it`
pub fn rp_note_names(it: i64) {
    let k: i64 = g_n_kind[it]
    if k == NK_FN { if g_n_i2[it] >= 0 { rp_user_name(g_n_sym0[it]) } }
    else if k == NK_IMPL || k == NK_STRUCT || k == NK_TRAIT || k == NK_EFFECT {
        let n = ast_clen(it)
        var i: i64 = 0
        while i < n {
            let ch = ast_child(it, i)
            if g_n_kind[ch] != NK_FN || g_n_i2[ch] >= 0 || k == NK_TRAIT || k == NK_EFFECT { rp_user_name(g_n_sym0[ch]) }
            i += 1
        }
    }
}

fn rp_user_name(s: i64) { if s > 0 && s < g_rp_user.len() { g_rp_user[s] = 1 } }

fn rp_intrin_name(ns: i64, m: i64) -> i64 {
    let s = sym_str(m)
    if ns == SYM_MEM { return rp_classify_mem(s) }
    if ns == SYM_RT { return rp_classify_rt(s) }
    if ns == SYM_ATOMIC { return if str.eq(s, "store") || str.eq(s, "pause") { 0 } else { RPI_SYNC } }
    if ns == SYM_CPU { return if str.eq(s, "fiber_swap") || str.eq(s, "set_thread_ptr") { 2 } else { 0 } }
    if str.eq(s, "clone") { 2 } else { 0 }
}

// Class of the method call `n` if it is `__mem.f(..)`, `__rt.f(..)`, ..., else -1.
// Raw stores are trusted to leave container headers alone unless they write at offset 8 (the
// length) or go through an address obtained from `__mem.ptr_of(container)`.
fn rp_intrin(n: i64) -> i64 {
    if g_rp_a[n] > 0 { return -1 }
    let r: i64 = g_n_i0[n]
    if r < 0 || g_n_kind[r] != NK_PATH || g_rp_a[r] > 0 { return -1 }
    let ns: i64 = g_n_sym0[r]
    if (sym_flags(ns) & SYMF_STD_INTRINSIC) == 0 { return -1 }
    let m: i64 = g_n_sym0[n]
    if m < 0 { return 2 }
    if ns == SYM_RT || ns == SYM_MEM {
        let tab = if ns == SYM_RT { g_rp_irt } else { g_rp_imem }
        if m >= tab.len() { return rp_intrin_name(ns, m) }
        let hit: i64 = tab[m]
        if hit > 0 { return hit - 1 }
        let v = rp_intrin_name(ns, m)
        var t2 = tab
        t2[m] = v + 1
        return v
    }
    rp_intrin_name(ns, m)
}

// How the intrinsic call `n` of class `cl` affects containers known under another name
fn rp_intrin_lvl(mut c: RpCtx, n: i64, cl: i64) -> i64 {
    if (cl & RPI_STORE) != 0 {
        if ast_clen(n) < 3 { return 2 }
        let off: i64 = rp_strip(g_n_i0[ast_child(n, 1)])
        if off >= 0 && g_n_kind[off] == NK_LIT_INT { return if g_n_i0[off] == 8 { 2 } else { 0 } }
        let p = rp_local_opt(mut c, rp_strip(g_n_i0[ast_child(n, 0)]))
        return if p >= 0 && (c.bf[p] & RBF_HDR) == 0 { 0 } else if p >= 0 { 2 } else { 0 }
    }
    if c.sc_graph != 0 { return cl & (3 | RPI_SYNC | RPI_EQ) }
    if (cl & RPI_SYNC) != 0 { return 2 }
    if (cl & RPI_EQ) != 0 { return g_rp_eqlvl }
    cl & 3
}

// Is `n` `__mem.ptr_of(x)` where `x` may be a container (not a string)?
fn rp_ptr_of_arg(mut c: RpCtx, n: i64) -> i64 {
    if n < 0 || g_n_kind[n] != NK_METHOD_CALL || ast_clen(n) != 1 || rp_intrin(n) != RPI_PTR { return -1 }
    let x = rp_strip(g_n_i0[ast_child(n, 0)])
    let li = rp_local_opt(mut c, x)
    if li >= 0 && rp_cls(c, li) == RC_STR { return -1 }
    x
}

fn rp_is_clone(f: i64) -> bool { g_n_sym0[f] == SYM_CLONE || str.ends_with(sym_str(g_n_sym0[f]), "__clone") }

// Effect of a builtin container method on the receiver's length: 0 keep, 1 grow, 2 anything
@inline
fn rp_mcat(msym: i64) -> i64 {
    if msym <= 0 || msym >= g_rp_mcat.len() { return 2 }
    let k: i64 = g_rp_mcat[msym]
    if k == 0 { 2 } else { k - 1 }
}

@inline
fn rp_mknown(msym: i64) -> bool { msym > 0 && msym < g_rp_mcat.len() && g_rp_mcat[msym] != 0 }

// ---------------------------------------------------------------------------
// Saturating arithmetic
// ---------------------------------------------------------------------------
@inline
fn sadd(a: i64, b: i64) -> i64 {
    if b > 0 && a > I64_MAX - b { return I64_MAX }
    if b < 0 && a < I64_MIN - b { return I64_MIN }
    a + b
}

@inline
fn sneg(a: i64) -> i64 {
    if a == I64_MIN { return I64_MAX }
    0 - a
}

@inline
fn add_fits(a: i64, b: i64) -> bool {
    if b > 0 { return a <= I64_MAX - b }
    a >= I64_MIN - b
}

@inline
fn rp_small(w: i64) -> bool { w < RP_INF && w > 0 - RP_INF }

fn rt_lo(t: i64) -> i64 {
    if t == RT_I8 { return -128 }
    if t == RT_I16 { return -32768 }
    if t == RT_I32 { return -2147483648 }
    if t == RT_U8 || t == RT_U16 || t == RT_U32 { return 0 }
    I64_MIN
}

fn rt_hi(t: i64) -> i64 {
    if t == RT_I8 { return 127 }
    if t == RT_U8 { return 255 }
    if t == RT_I16 { return 32767 }
    if t == RT_U16 { return 65535 }
    if t == RT_I32 { return 2147483647 }
    if t == RT_U32 { return 4294967295 }
    I64_MAX
}

@inline
fn rt_is_narrow(t: i64) -> bool { t >= RT_I8 && t <= RT_U32 }

@inline
fn rt_is_unsigned(t: i64) -> bool { t == RT_U8 || t == RT_U16 || t == RT_U32 || t == RT_U64 }

// `k` truncated to the narrow type `t`
fn rt_wrap(k: i64, t: i64) -> i64 {
    let span = rt_hi(t) - rt_lo(t) + 1 // a power of two
    let low = k & (span - 1)
    if low > rt_hi(t) { low - span } else { low }
}

@inline
fn rt_is_int(t: i64) -> bool { t <= RT_LIT }

// ---------------------------------------------------------------------------
// Values, trail and edges
// ---------------------------------------------------------------------------
fn rp_new(mut c: RpCtx, lo: i64, hi: i64) -> i64 {
    let v = c.nv
    c.nv += 1
    if v < c.v_lo.len() {
        c.v_lo[v] = lo
        c.v_hi[v] = hi
        c.v_fl[v] = 0
        c.v_fh[v] = -1
        c.v_bh[v] = -1
        c.v_st[v] = 0
        c.v_hv[v] = -1
        c.v_lv[v] = -1
        c.v_def[v] = 0
        return v
    }
    c.v_lo.push(lo)
    c.v_hi.push(hi)
    c.v_fl.push(0)
    c.v_fh.push(-1)
    c.v_bh.push(-1)
    c.v_st.push(0)
    c.v_dist.push(0)
    c.v_hc.push(0)
    c.v_hv.push(-1)
    c.v_lc.push(0)
    c.v_lv.push(-1)
    c.v_def.push(0)
    c.v_d0.push(0)
    c.v_d1.push(0)
    c.v_d2.push(0)
    c.v_d3.push(0)
    v
}

@inline
fn rp_trail(mut c: RpCtx, k: i64, i: i64, x: i64, y: i64) {
    c.t_k.push(k)
    c.t_i.push(i)
    c.t_x.push(x)
    c.t_y.push(y)
}

fn rp_set_env(mut c: RpCtx, slot: i64, v: i64, k: i64) {
    rp_trail(mut c, TR_ENV, slot, c.env_v[slot], c.env_c[slot])
    c.env_v[slot] = v
    c.env_c[slot] = k
}

fn rp_set_fl(mut c: RpCtx, v: i64, f: i64) {
    if v == 0 || (c.v_fl[v] & f) == f { return }
    rp_trail(mut c, TR_FL, v, c.v_fl[v], 0)
    c.v_fl[v] = c.v_fl[v] | f
}

fn rp_set_lo(mut c: RpCtx, v: i64, x: i64) {
    if x <= c.v_lo[v] { return }
    if v == 0 { c.dead = 1; return }
    rp_trail(mut c, TR_LO, v, c.v_lo[v], 0)
    c.v_lo[v] = x
    c.ver += 1
    if x > c.v_hi[v] { c.dead = 1 }
}

fn rp_set_hi(mut c: RpCtx, v: i64, x: i64) {
    if x >= c.v_hi[v] { return }
    if v == 0 { c.dead = 1; return }
    rp_trail(mut c, TR_HI, v, c.v_hi[v], 0)
    c.v_hi[v] = x
    c.ver += 1
    if x < c.v_lo[v] { c.dead = 1 }
}

fn rp_push_edge(mut c: RpCtx, a: i64, b: i64, w: i64) {
    let e = c.e_a.len()
    c.e_a.push(a)
    c.e_b.push(b)
    c.e_w.push(w)
    c.e_fn.push(c.v_fh[a])
    c.e_bn.push(c.v_bh[b])
    c.v_fh[a] = e
    c.v_bh[b] = e
    c.ver += 1
    rp_trail(mut c, TR_EDGE, e, 0, 0)
}

fn rp_undo(mut c: RpCtx, m: i64) {
    var i = c.t_k.len() - 1
    if i < m { return }
    c.ver += 1
    while i >= m {
        let k: i64 = c.t_k[i]
        let x: i64 = c.t_i[i]
        if k == TR_ENV {
            c.env_v[x] = c.t_x[i]
            c.env_c[x] = c.t_y[i]
        } else if k == TR_EDGE {
            c.v_fh[c.e_a[x]] = c.e_fn[x]
            c.v_bh[c.e_b[x]] = c.e_bn[x]
            c.e_a.set_len(x)
            c.e_b.set_len(x)
            c.e_w.set_len(x)
            c.e_fn.set_len(x)
            c.e_bn.set_len(x)
        } else if k == TR_LO { c.v_lo[x] = c.t_x[i] }
        else if k == TR_HI { c.v_hi[x] = c.t_x[i] }
        else { c.v_fl[x] = c.t_x[i] }
        i -= 1
    }
    c.t_k.set_len(m)
    c.t_i.set_len(m)
    c.t_x.set_len(m)
    c.t_y.set_len(m)
}

// Nodes reachable from `a` over `<=` edges (`fwd`) or from which `a` is reachable, with the
// tightest distance found in `c.v_dist`. Bounded: giving up early only loses precision.
fn rp_reach(mut c: RpCtx, a: i64, fwd: bool) {
    c.stamp += 1
    let st = c.stamp
    c.q.clear()
    c.q.push(a)
    c.v_st[a] = st
    c.v_dist[a] = 0
    if a == 0 { return }
    var round: i64 = 0
    var changed = true
    while changed && round < 6 {
        changed = false
        var qi: i64 = 0
        while qi < c.q.len() {
            let u: i64 = c.q[qi]
            let du: i64 = c.v_dist[u]
            var e: i64 = if fwd { c.v_fh[u] } else { c.v_bh[u] }
            while e >= 0 {
                let y: i64 = if fwd { c.e_b[e] } else { c.e_a[e] }
                let nd = du + c.e_w[e]
                if rp_small(nd) {
                    if c.v_st[y] != st {
                        if c.q.len() < RP_REACH_MAX {
                            c.v_st[y] = st
                            c.v_dist[y] = nd
                            c.q.push(y)
                        }
                    } else if nd < c.v_dist[y] {
                        c.v_dist[y] = nd
                        changed = true
                    }
                }
                e = if fwd { c.e_fn[e] } else { c.e_bn[e] }
            }
            qi += 1
        }
        round += 1
    }
    c.steps += c.q.len()
}

fn rp_hi(mut c: RpCtx, v: i64) -> i64 {
    if c.v_fh[v] < 0 { return c.v_hi[v] }
    if c.v_hv[v] == c.ver { return c.v_hc[v] }
    rp_reach_hi(mut c, v)
}

fn rp_lo(mut c: RpCtx, v: i64) -> i64 {
    if c.v_bh[v] < 0 { return c.v_lo[v] }
    if c.v_lv[v] == c.ver { return c.v_lc[v] }
    rp_reach_lo(mut c, v)
}

// `rp_reach` forwards, plus the upper bound it implies
fn rp_reach_hi(mut c: RpCtx, v: i64) -> i64 {
    rp_reach(mut c, v, true)
    var h: i64 = c.v_hi[v]
    var i: i64 = 1
    while i < c.q.len() {
        let u: i64 = c.q[i]
        let x = sadd(c.v_hi[u], c.v_dist[u])
        if x < h { h = x }
        i += 1
    }
    c.v_hc[v] = h
    c.v_hv[v] = c.ver
    h
}

// `rp_reach` backwards, plus the lower bound it implies
fn rp_reach_lo(mut c: RpCtx, v: i64) -> i64 {
    rp_reach(mut c, v, false)
    var l: i64 = c.v_lo[v]
    var i: i64 = 1
    while i < c.q.len() {
        let u: i64 = c.q[i]
        let x = sadd(c.v_lo[u], 0 - c.v_dist[u])
        if x > l { l = x }
        i += 1
    }
    c.v_lc[v] = l
    c.v_lv[v] = c.ver
    l
}

// Best known upper bound of val(a) - val(b); RP_INF when nothing is known
fn rp_dist(mut c: RpCtx, a: i64, b: i64) -> i64 {
    if a == b { return 0 }
    if b == 0 {
        let h = rp_hi(mut c, a)
        return if h < RP_INF { h } else { RP_INF }
    }
    if a == 0 {
        let l = rp_lo(mut c, b)
        return if l > 0 - RP_INF { 0 - l } else { RP_INF }
    }
    let h = rp_reach_hi(mut c, a)
    let e = if c.v_st[b] == c.stamp { c.v_dist[b] } else { RP_INF }
    rp_dist_min(e, h, rp_lo(mut c, b))
}

// val(a) - val(b) <= `e` by a path; a <= `h` and b >= `l` by their intervals
@inline
fn rp_dist_min(e: i64, h: i64, l: i64) -> i64 {
    if h < RP_INF && h > 0 - RP_INF && l > 0 - RP_INF && h - l < e { return h - l }
    e
}

// `rp_dist(a, b)` right after `rp_reach(a, true)`; `h` is the upper bound of `a`, and the
// bounds of `b` must still be cached
fn rp_dist_from(mut c: RpCtx, a: i64, h: i64, b: i64) -> i64 {
    if a == b { return 0 }
    rp_dist_min(if a != 0 && b != 0 && c.v_st[b] == c.stamp { c.v_dist[b] } else { RP_INF }, h, rp_lo(mut c, b))
}

// `rp_dist(b, a)` right after `rp_reach(a, false)`; `l` is the lower bound of `a`
fn rp_dist_to(mut c: RpCtx, a: i64, l: i64, b: i64) -> i64 {
    if a == b { return 0 }
    rp_dist_min(if a != 0 && b != 0 && c.v_st[b] == c.stamp { c.v_dist[b] } else { RP_INF }, rp_hi(mut c, b), l)
}

// Is  a + ac <= b + bc + w  certain?
fn rp_le(mut c: RpCtx, a: i64, ac: i64, b: i64, bc: i64, w: i64) -> bool {
    if !rp_small(ac) || !rp_small(bc) || !rp_small(w) {
        // Constants near the edge of the i64 range: only decide constant / interval cases
        if w != 0 && w != -1 { return false }
        let h = sadd(rp_hi(mut c, a), ac)
        let l = sadd(rp_lo(mut c, b), bc)
        return if w == 0 { h <= l && h < I64_MAX && l > I64_MIN } else { h < l }
    }
    let k = bc - ac + w
    let d = rp_dist(mut c, a, b)
    d < RP_INF && d <= k
}

fn rp_set_lo_def(mut c: RpCtx, v: i64, x: i64) {
    rp_set_lo(mut c, v, x)
    // v = A - B and v >= x  ==>  B <= A - x
    if c.v_def[v] == RPD_SUB && rp_small(x) {
        rp_assume_le(mut c, c.v_d2[v], c.v_d3[v], c.v_d0[v], c.v_d1[v], 0 - x)
    }
}

fn rp_set_hi_def(mut c: RpCtx, v: i64, x: i64) {
    rp_set_hi(mut c, v, x)
    // v = A - B and v <= x  ==>  A <= B + x
    if c.v_def[v] == RPD_SUB && rp_small(x) {
        rp_assume_le(mut c, c.v_d0[v], c.v_d1[v], c.v_d2[v], c.v_d3[v], x)
    }
}

// Record  a + ac <= b + bc + w
fn rp_assume_le(mut c: RpCtx, a: i64, ac: i64, b: i64, bc: i64, w: i64) {
    if !rp_small(ac) || !rp_small(bc) || !rp_small(w) { return }
    let k = bc - ac + w
    if !rp_small(k) { return }
    if a == b {
        if k < 0 { c.dead = 1 }
        return
    }
    if b == 0 { rp_set_hi_def(mut c, a, k); return }
    if a == 0 { rp_set_lo_def(mut c, b, 0 - k); return }
    // The plain intervals already say so: another edge would only slow down every search
    if c.v_hi[a] < RP_INF && c.v_lo[b] > 0 - RP_INF && c.v_hi[a] - c.v_lo[b] <= k { return }
    var e: i64 = c.v_fh[a]
    while e >= 0 {
        if c.e_b[e] == b && c.e_w[e] <= k { return }
        e = c.e_fn[e]
    }
    rp_push_edge(mut c, a, b, k)
}

// Record  a + ac != b + bc
fn rp_assume_ne(mut c: RpCtx, a: i64, ac: i64, b: i64, bc: i64) {
    if !rp_small(ac) || !rp_small(bc) { return }
    if a == b {
        if ac == bc { c.dead = 1 }
        return
    }
    if a == 0 { rp_assume_ne(mut c, b, bc, a, ac); return }
    if b == 0 {
        let k = bc - ac
        if k == 0 {
            rp_set_fl(mut c, a, RPF_NZ)
            if c.v_def[a] == RPD_SUB {
                rp_assume_ne(mut c, c.v_d0[a], c.v_d1[a], c.v_d2[a], c.v_d3[a])
            }
        }
        if rp_lo(mut c, a) == k { rp_set_lo_def(mut c, a, k + 1) }
        if rp_hi(mut c, a) == k { rp_set_hi_def(mut c, a, k - 1) }
        return
    }
    if rp_le(mut c, a, ac, b, bc, 0) { rp_assume_le(mut c, a, ac, b, bc, -1) }
    if rp_le(mut c, b, bc, a, ac, 0) { rp_assume_le(mut c, b, bc, a, ac, -1) }
}

fn rp_nonzero(mut c: RpCtx, v: i64, k: i64) -> bool {
    if v == 0 { return k != 0 }
    if k == 0 && (c.v_fl[v] & RPF_NZ) != 0 { return true }
    let l = rp_lo(mut c, v)
    if l > 0 - RP_INF && sadd(l, k) > 0 { return true }
    let h = rp_hi(mut c, v)
    h < RP_INF && sadd(h, k) < 0
}

// ---------------------------------------------------------------------------
// AST helpers
// ---------------------------------------------------------------------------
// Binding index of a local variable path, -1 for anything else. An unstamped path means the
// checker never resolved this node: refuse to reason about the function at all.
fn rp_local(mut c: RpCtx, n: i64) -> i64 {
    if n < 0 || g_n_kind[n] != NK_PATH { return -1 }
    let a: i64 = g_rp_a[n]
    if a == 0 { c.bad = 1; c.badn = n; return -1 }
    if a < 0 { return -1 }
    let u = a - 1
    if (u >> RP_UID_BITS) != c.task { c.bad = 1; return -1 }
    let i = u & RP_UID_MASK
    if i >= c.nb { c.bad = 1; return -1 }
    i
}

fn rp_strip(n: i64) -> i64 {
    if n >= 0 && g_n_kind[n] == NK_UNARY && (g_n_i0[n] == UOP_MUT || g_n_i0[n] == UOP_TAKE) { return rp_strip(g_n_i1[n]) }
    n
}

fn rp_handler_name(n: i64) -> bool { n >= 0 && g_n_kind[n] == NK_PATH && g_rp_a[n] == 0 }

// Binding introduced by `let` / `var` / `for` / parameter node `n`
fn rp_bound(mut c: RpCtx, n: i64) -> i64 {
    let a: i64 = g_rp_a[n]
    if a <= 0 { return -1 }
    let u = a - 1
    if (u >> RP_UID_BITS) != c.task { c.bad = 1; return -1 }
    let i = u & RP_UID_MASK
    if i >= c.nb { c.bad = 1; return -1 }
    i
}

@inline
fn rp_cls(c: RpCtx, i: i64) -> i64 {
    let k: i64 = g_rp_cls[c.base + i]
    if k == RC_BYTES { RC_CONT } else { k }
}

fn rp_is_likely(n: i64) -> bool {
    if n < 0 || ast_clen(n) != 1 { return false }
    let k: i64 = g_n_kind[n]
    if k == NK_METHOD_CALL { return g_n_sym0[n] == SYM_LIKELY || g_n_sym0[n] == SYM_UNLIKELY }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[n]
        return cal >= 0 && g_n_kind[cal] == NK_PATH && (g_n_sym0[cal] == SYM_LIKELY || g_n_sym0[cal] == SYM_UNLIKELY)
    }
    false
}

fn rp_ty_is_node(n: i64) -> bool { n >= 0 && g_n_kind[n] >= NK_TY_PATH && g_n_kind[n] <= NK_TY_UNION }

// `Vec.new()`, `Vec[T].with_capacity(n)`, `Bytes.zeroed(n)`, `[a, b]`:
// 0 = no, 1 = empty, 2 = zeroed(arg0), 3 = array literal
fn rp_ctor_kind(n: i64) -> i64 {
    if n < 0 { return 0 }
    let k: i64 = g_n_kind[n]
    if k == NK_ARRAY_LIT { return 3 }
    if k != NK_METHOD_CALL || g_rp_a[n] > 0 { return 0 }
    var r: i64 = g_n_i0[n]
    if r >= 0 && g_n_kind[r] == NK_INDEX { r = g_n_i0[r] }
    if r < 0 || g_n_kind[r] != NK_PATH || g_rp_a[r] > 0 || g_rp_a[r] < -1 { return 0 }
    let s: i64 = g_n_sym0[r]
    if s != SYM_VEC && s != SYM_BYTES && s != SYM_STRVEC { return 0 }
    let m: i64 = g_n_sym0[n]
    if m == SYM_NEW || m == SYM_WITH_CAPACITY { return 1 }
    if m == RPS_ZEROED && ast_clen(n) == 1 { return 2 }
    0
}

fn rp_ret_rt(f: i64) -> i64 {
    if f < 0 { return RT_OPAQUE }
    let b: i64 = g_rp_b[f]
    if b == 0 { return RT_OPAQUE }
    b - 1
}

@inline
fn rp_ret_scalar(f: i64) -> bool { rp_ret_rt(f) <= RT_NEVER && rp_ret_rt(f) != RT_UNK }

fn rp_fn_lvl(f: i64) -> i64 {
    if f < 0 || f >= g_rp_lvl.len() || g_n_kind[f] != NK_FN || g_n_i2[f] < 0 || (g_rp_lvl[f] & RPI_SEEN) == 0 { return 2 }
    g_rp_lvl[f] & 3
}

// ---------------------------------------------------------------------------
// Effect scan: which slots can a subtree change?
//
//  * `sc_out`   slots (values and lengths) assigned or resized by name
//  * `sc_lvl`   worst effect on containers we might only know under another name
//  * `sc_dlvl`  the same, restricted to `defer` bodies (they run at scope exit)
//
// With `sc_fn` set it also classifies bindings (`RBF_*`) for the whole function, and with
// `sc_graph` it records call-graph edges instead of using callee summaries.
// An unknown node kind sets `bad`.
// ---------------------------------------------------------------------------
fn rp_sc_slot(mut c: RpCtx, s: i64) {
    if c.sc_mark[s] == c.sc_stamp { return }
    c.sc_mark[s] = c.sc_stamp
    c.sc_out.push(s)
}

fn rp_sc_mut(mut c: RpCtx, i: i64) {
    if i < 0 { return }
    rp_sc_slot(mut c, i * 2)
    rp_sc_slot(mut c, i * 2 + 1)
    if c.sc_depth > c.bd[i] { c.bf[i] = c.bf[i] | RBF_VOL }
}

@inline
fn rp_sc_raise(mut c: RpCtx, l: i64) { c.sc_lvl = rp_lvl_max(c.sc_lvl, l) }

@inline
fn rp_lvl_max(a: i64, b: i64) -> i64 {
    let hi = (a | b) & (RPI_SYNC | RPI_EQ | RPI_FR | RPI_SEEN)
    let x = a & 3
    let y = b & 3
    let px = a & RPI_PMASK
    let py = b & RPI_PMASK
    (if x > y { x } else { y }) | (if px > py { px } else { py }) | hi
}

fn rp_sc_callee(mut c: RpCtx, f: i64) {
    if c.sc_graph != 0 {
        if f < 0 || g_n_kind[f] != NK_FN || g_n_i2[f] < 0 { rp_sc_raise(mut c, 2) }
        else {
            c.g_from.push(c.fn_node)
            c.g_to.push(f)
            c.g_kind.push(2)
        }
        return
    }
    rp_sc_raise(mut c, rp_lvl_max(rp_fn_lvl(f), rp_fn_plv(f)))
}

fn rp_fn_plv(f: i64) -> i64 {
    if f < 0 || f >= g_rp_plv.len() || g_n_kind[f] != NK_FN { return 2 }
    g_rp_plv[f]
}

// Who notices when a callee resizes the container behind argument `x`: 0 = nobody else,
// 1 = whoever passed it to us as a `mut` parameter, 2 = anybody
fn rp_arg_scope(mut c: RpCtx, x0: i64, f: i64) -> i64 {
    let x = rp_strip(x0)
    if x < 0 { return 0 }
    let k: i64 = g_n_kind[x]
    if k == NK_FIELD_ACCESS {
        // While the call graph is built nobody knows who owns fields yet: `rp_f_arg` noted this one
        if c.sc_graph != 0 { return if rp_ret_scalar(f) { 0 } else { 2 } }
        return if rp_f_owned(x) { 0 } else { 2 }
    }
    if k != NK_PATH { return 2 }
    let li = rp_local_opt(mut c, x)
    if li < 0 { return 2 }
    let cl = rp_cls(c, li)
    if cl == RC_INT || cl == RC_STR { return 0 }
    if cl != RC_CONT { return 2 }
    if rp_exclusive(c, li) { return 0 }
    if (c.bf[li] & (RBF_PARAM | RBF_VOL)) == RBF_PARAM { return 1 }
    2
}

// Worst `rp_arg_scope` over the containers `f` may resize through its parameters
fn rp_call_scope(mut c: RpCtx, n: i64, f: i64, self_arg: bool, root: i64) -> i64 {
    let fc = ast_clen(f)
    let cnt = ast_clen(n)
    let off: i64 = if self_arg { 1 } else { 0 }
    var w: i64 = 0
    var i: i64 = 0
    while i < fc {
        let p = ast_child(f, i)
        if g_n_kind[p] != NK_PARAM { break }
        if g_n_i0[p] == PM_MUT {
            let x = if self_arg && i == 0 { root } else if i - off < cnt { g_n_i0[ast_child(n, i - off)] } else { -1 }
            let sc = rp_arg_scope(mut c, x, f)
            if sc > w { w = sc }
        }
        i += 1
    }
    w
}

// Effect of calling `f` at `n` on containers known under other names
fn rp_call_lvl(mut c: RpCtx, n: i64, f: i64, self_arg: bool, root: i64) -> i64 {
    let l = rp_fn_lvl(f)
    let p = rp_fn_plv(f)
    if p <= l || rp_call_scope(mut c, n, f, self_arg, root) == 0 { return l }
    p
}

fn rp_sc_call(mut c: RpCtx, n: i64, f: i64, self_arg: bool, root: i64) {
    if c.sc_graph == 0 { rp_sc_raise(mut c, rp_call_lvl(mut c, n, f, self_arg, root)); return }
    if f < 0 || g_n_kind[f] != NK_FN || g_n_i2[f] < 0 { rp_sc_raise(mut c, 2); return }
    c.g_from.push(c.fn_node)
    c.g_to.push(f)
    c.g_kind.push(rp_call_scope(mut c, n, f, self_arg, root))
}

fn rp_f_note(mut c: RpCtx, sym: i64, bit: i64) {
    if sym <= 0 { return }
    c.fl_sym.push(sym)
    c.fl_bit.push(bit)
}

// The value of `n` ends up under another name: note the fields it may have come from
fn rp_f_leak(mut c: RpCtx, n0: i64) {
    let n = rp_strip(n0)
    if c.sc_graph == 0 || n < 0 { return }
    let k: i64 = g_n_kind[n]
    if k == NK_FIELD_ACCESS {
        if rp_node_rt(n) >= RT_UNK { rp_f_note(mut c, g_n_sym0[n], RPO_LEAK) }
    } else if k == NK_BLOCK || k == NK_TRY || k == NK_CAST { rp_f_leak(mut c, g_n_i0[n]) }
    else if k == NK_IF { rp_f_leak(mut c, g_n_i1[n]); rp_f_leak(mut c, g_n_i2[n]) }
    else if k == NK_CATCH { rp_f_leak(mut c, g_n_i0[n]); rp_f_leak(mut c, g_n_i1[n]) }
    else if k == NK_WITH { rp_f_leak(mut c, g_n_i0[n]) }
    else if k == NK_BINARY { rp_f_leak(mut c, g_n_i1[n]); rp_f_leak(mut c, g_n_i2[n]) }
    else if k == NK_MATCH {
        let cnt = ast_clen(n)
        var i: i64 = 0
        while i < cnt { rp_f_leak(mut c, g_n_i2[ast_child(n, i)]); i += 1 }
    }
}

// `x.sym = val` or `S { sym: val }`
fn rp_f_store(mut c: RpCtx, sym: i64, val: i64) {
    if c.sc_graph == 0 || val < 0 { return }
    if rp_ctor_kind(val) != 0 { rp_f_note(mut c, sym, RPO_CTOR); return }
    let k: i64 = g_n_kind[val]
    if k == NK_LIT_INT || k == NK_LIT_BOOL || k == NK_LIT_FLOAT || k == NK_LIT_STR { return }
    let li = rp_local_opt(mut c, val)
    if li >= 0 && (rp_cls(c, li) == RC_INT || rp_cls(c, li) == RC_STR) { return }
    if k == NK_CALL && g_rp_a[val] > 0 && rp_ret_scalar(g_rp_a[val] - 1) { return }
    rp_f_note(mut c, sym, RPO_LEAK)
}

// ---------------------------------------------------------------------------
// What a call may replace: a caller that gave a part of its argument another name must not use that name after
// ---------------------------------------------------------------------------
pub const RW_ELEM: i64 = -1
// Kinds of change, as masks
pub const RW_SET: i64 = 1 // a new value
const RW_PUT: i64 = 2 // a new value for an element
pub const RW_DROP: i64 = 4 // elements go
pub const RW_ADD: i64 = 8 // elements are added, which may move the others
pub const RW_ALL: i64 = 15
pub const RW_VIEW: i64 = 11 // what a name for an element without anything to free does not survive

// The field that `place` ends in, looking through indexing, or RW_ELEM for a parameter. 0 when the caller
// cannot see it.
fn rp_rw_sym(mut c: RpCtx, place: i64) -> i64 {
    var b = rp_strip(place)
    while b >= 0 && g_n_kind[b] == NK_INDEX { b = g_n_i0[b] }
    if b < 0 || !rp_rw_ours(mut c, b) { return 0 }
    if g_n_kind[b] == NK_FIELD_ACCESS { g_n_sym0[b] } else { RW_ELEM }
}

// Whether `place` is inside something the caller passed to be changed
fn rp_rw_ours(mut c: RpCtx, place: i64) -> bool {
    var b = rp_strip(place)
    while b >= 0 && (g_n_kind[b] == NK_INDEX || g_n_kind[b] == NK_FIELD_ACCESS) { b = g_n_i0[b] }
    let li = rp_local_opt(mut c, b)
    li >= 0 && (c.bf[li] & (RBF_PARAM | RBF_PART)) != 0
}

fn rp_rw_note(mut c: RpCtx, place: i64, kind: i64) {
    let s = rp_rw_sym(mut c, place)
    if s == 0 { return }
    c.rw_fn.push(c.fn_node)
    c.rw_sym.push(s)
    c.rw_kind.push(kind)
}

fn rp_rw_arg(mut c: RpCtx, place: i64, f: i64) {
    let s = rp_rw_sym(mut c, place)
    if s == 0 { return }
    c.ra_fn.push(c.fn_node)
    c.ra_sym.push(s)
    c.ra_to.push(f)
}

fn rp_rw_call(mut c: RpCtx, n: i64, recv: i64, m: i64, f: i64) {
    if f < 0 {
        let fl = if m > 0 { sym_flags(m) } else { 0 }
        if recv >= 0 && (fl & (SYMF_SHRINKING_MTH | SYMF_MUTATING_MTH)) != 0 { rp_rw_note(mut c, recv, if (fl & SYMF_SHRINKING_MTH) != 0 { RW_DROP } else { RW_ADD | RW_PUT }) }
        return
    }
    if g_n_kind[f] != NK_FN { return }
    if recv >= 0 && ast_clen(f) > 0 && g_n_kind[ast_child(f, 0)] == NK_PARAM && g_n_i0[ast_child(f, 0)] == PM_MUT { rp_rw_arg(mut c, recv, f) }
    var i: i64 = 0
    while i < ast_clen(n) {
        let a = ast_child(n, i)
        if g_n_i1[a] == PM_MUT { rp_rw_arg(mut c, g_n_i0[a], f) }
        i += 1
    }
}

struct RpReach {
    idx: HashMap, // function -> dense number + 1
    fns: Vec[i64],
    start: Vec[i64], // who passes its own parameters on to function i: `from[start[i]..start[i + 1]]`
    from: Vec[i64],
    sets: HashMap, // (symbol, kinds) -> number of a set in `bits`
    bits: Bytes,
    via: Vec[i64], // for each function in a set the one it calls that got it there, or -1
    pub path: Vec[i64], // how the last `rp_may_replace` came to its answer: functions, outermost first
}

fn rp_rc_id(mut q: RpReach, f: i64) -> i64 {
    let i = q.idx.get_or(f, 0)
    if i > 0 { return i - 1 }
    q.fns.push(f)
    q.idx.insert(f, q.fns.len())
    q.fns.len() - 1
}

pub fn rp_reach_new(ctxs: Vec[RpCtx]) -> RpReach {
    var q = RpReach { idx: HashMap.with_capacity(1024), fns: Vec.new(), start: Vec.new(), from: Vec.new(), sets: HashMap.with_capacity(16), bits: Bytes.new(), via: Vec.new(), path: Vec.new() }
    var cnt = Vec[i64].new()
    for c in ctxs {
        for f in c.g_node { let _ = rp_rc_id(mut q, f) }
        var i: i64 = 0
        while i < c.ra_to.len() {
            let t = rp_rc_id(mut q, c.ra_to[i])
            let _ = rp_rc_id(mut q, c.ra_fn[i])
            while cnt.len() <= t { cnt.push(0) }
            cnt[t] = cnt[t] + 1
            i += 1
        }
        for f in c.rw_fn { let _ = rp_rc_id(mut q, f) }
    }
    while cnt.len() < q.fns.len() { cnt.push(0) }
    var at: i64 = 0
    for n in cnt { q.start.push(at); at += n }
    q.start.push(at)
    q.from = Vec[i64].zeroed(at)
    var i: i64 = 0
    while i < cnt.len() { cnt[i] = q.start[i]; i += 1 }
    for c in ctxs {
        i = 0
        while i < c.ra_to.len() {
            let t = rp_rc_id(mut q, c.ra_to[i])
            q.from[cnt[t]] = rp_rc_id(mut q, c.ra_fn[i])
            cnt[t] = cnt[t] + 1
            i += 1
        }
    }
    q
}

// Offset in `bits` of the set of functions that may do one of `kinds` to `sym`
fn rp_reach_set(mut q: RpReach, ctxs: Vec[RpCtx], sym: i64, kinds: i64) -> i64 {
    let key = (sym + 1) * 16 + kinds
    let have = q.sets.get_or(key, -1)
    if have >= 0 { return have }
    let n = q.fns.len()
    let elem = if sym == RW_ELEM || kinds == RW_SET { -1 } else { rp_reach_set(mut q, ctxs, RW_ELEM, kinds & ~RW_SET) }
    let at = q.bits.len()
    for _i in 0..n { q.bits.push(0); q.via.push(-1) }
    q.sets.insert(key, at)
    var todo = Vec[i64].new()
    for c in ctxs {
        var i: i64 = 0
        while i < c.rw_fn.len() {
            if c.rw_sym[i] == sym && (c.rw_kind[i] & kinds) != 0 { todo.push(rp_rc_id(mut q, c.rw_fn[i])) }
            i += 1
        }
        i = 0
        while i < c.ra_fn.len() && elem >= 0 {
            let t = if c.ra_sym[i] == sym { q.idx.get_or(c.ra_to[i], 0) } else { 0 }
            if t > 0 && q.bits[elem + t - 1] != 0 {
                let f = rp_rc_id(mut q, c.ra_fn[i])
                todo.push(f)
                if q.via[at + f] < 0 { q.via[at + f] = t - 1 }
            }
            i += 1
        }
    }
    if sym == RW_ELEM {
        // A parameter handed on, as often as it takes
        var more = true
        for f in todo { q.bits[at + f] = 1 }
        while more {
            more = false
            for c in ctxs {
                var i: i64 = 0
                while i < c.ra_fn.len() {
                    let t = if c.ra_sym[i] == RW_ELEM { q.idx.get_or(c.ra_to[i], 0) } else { 0 }
                    if t > 0 && q.bits[at + t - 1] != 0 {
                        let f = rp_rc_id(mut q, c.ra_fn[i])
                        if q.bits[at + f] == 0 { q.bits[at + f] = 1; q.via[at + f] = t - 1; more = true }
                    }
                    i += 1
                }
            }
        }
        return at
    }
    while todo.len() > 0 {
        let f = todo.pop()
        if q.bits[at + f] == 0 {
            q.bits[at + f] = 1
            var i: i64 = q.start[f]
            while i < q.start[f + 1] {
                let g: i64 = q.from[i]
                if q.bits[at + g] == 0 && q.via[at + g] < 0 { q.via[at + g] = f }
                todo.push(g)
                i += 1
            }
        }
    }
    at
}

fn rp_chain_len(e: i64) -> i64 {
    var n: i64 = 0
    var b = rp_strip(e)
    while b >= 0 && (g_n_kind[b] == NK_FIELD_ACCESS || g_n_kind[b] == NK_INDEX) { n += 1; b = g_n_i0[b] }
    n
}

fn rp_rc_path(mut q: RpReach, at: i64, f: i64) {
    q.path.clear()
    var g = f
    while g >= 0 && q.path.len() < 32 { q.path.push(q.fns[g]); g = q.via[at + g] }
}

fn rp_reach_has(mut q: RpReach, ctxs: Vec[RpCtx], call: i64, sym: i64, kinds: i64) -> bool {
    let at = rp_reach_set(mut q, ctxs, sym, kinds)
    if g_rp_a[call] > 0 {
        let i = q.idx.get_or(g_rp_a[call] - 1, 0)
        if i == 0 || q.bits[at + i - 1] == 0 { return false }
        rp_rc_path(mut q, at, i - 1)
        return true
    }
    if g_n_kind[call] != NK_METHOD_CALL { return false }
    // A trait object: any method of that name
    let m: i64 = g_n_sym0[call]
    var i: i64 = 0
    while i < q.fns.len() {
        if q.bits[at + i] != 0 && g_n_sym0[q.fns[i]] == m { rp_rc_path(mut q, at, i); return true }
        i += 1
    }
    false
}

fn rp_last_field(e: i64) -> i64 {
    var r = rp_strip(e)
    while r >= 0 && g_n_kind[r] == NK_INDEX { r = rp_strip(g_n_i0[r]) }
    if r >= 0 && g_n_kind[r] == NK_FIELD_ACCESS { g_n_sym0[r] } else { RW_ELEM }
}

/// Whether `call`, which may change `arg`, can replace or free `part`, a place inside it (`item`: an element of `part`)
pub fn rp_may_replace(mut q: RpReach, ctxs: Vec[RpCtx], call: i64, arg: i64, part: i64, item: bool, kinds: i64) -> bool {
    let na = rp_chain_len(arg)
    var left = rp_chain_len(part)
    var b = rp_strip(part)
    if item && rp_reach_has(mut q, ctxs, call, if left > na { rp_last_field(b) } else { RW_ELEM }, kinds) { return true }
    while b >= 0 && left > na {
        if g_n_kind[b] == NK_FIELD_ACCESS {
            if rp_reach_has(mut q, ctxs, call, g_n_sym0[b], RW_SET) { return true }
        } else {
            // Adding elements moves those that are stored inline
            let s: i64 = if left - 1 > na { rp_last_field(g_n_i0[b]) } else { RW_ELEM }
            if rp_reach_has(mut q, ctxs, call, s, kinds) { return true }
        }
        b = rp_strip(g_n_i0[b])
        left -= 1
    }
    false
}

/// Whether `call` can set one of `fields`: symbols, each with 1 when it counts too if the field loses an element
pub fn rp_may_set(mut q: RpReach, ctxs: Vec[RpCtx], call: i64, fields: Vec[i64]) -> bool {
    for i in 0..fields.len() / 2 {
        if rp_reach_has(mut q, ctxs, call, fields[i * 2], if fields[i * 2 + 1] != 0 { RW_ALL } else { RW_SET }) { return true }
    }
    false
}

// Field passed to a function that cannot keep it: only an alias while the call runs
fn rp_f_arg(mut c: RpCtx, n: i64, callee: i64, md: i64) {
    if c.sc_graph == 0 || rp_node_rt(n) < RT_UNK || g_n_sym0[n] <= 0 { return }
    c.fa_fn.push(c.fn_node)
    c.fa_sym.push(g_n_sym0[n])
    c.fa_to.push(callee)
    c.fa_mut.push(if md == PM_READ { 0 } else { 1 })
}

fn rp_f_owned(n: i64) -> bool {
    if n < 0 || g_n_kind[n] != NK_FIELD_ACCESS { return false }
    let s: i64 = g_n_sym0[n]
    s > 0 && s < g_rp_fown.len() && g_rp_fown[s] == RPO_CTOR
}

// A container that is not a plain variable (`root`) gets resized
fn rp_sc_raise_at(mut c: RpCtx, root: i64, l: i64) {
    if l <= 0 || rp_f_owned(root) { return }
    if c.sc_graph != 0 && root >= 0 && g_n_kind[root] == NK_FIELD_ACCESS && g_n_sym0[root] > 0 {
        c.fr_fn.push(c.fn_node)
        c.fr_sym.push(g_n_sym0[root])
        c.fr_lvl.push(l)
        return
    }
    rp_sc_raise(mut c, l)
}

// Builtin container methods store element values, never the handles of other arguments
fn rp_m_keeps(m: i64) -> bool {
    rp_mknown(m) && m != SYM_PUSH && m != RPS_SET && m != RPS_FILL
}

// Is `n` a builtin method call on a scalar / string / SIMD value or type? Those look at the
// containers they are given but neither keep nor resize them.
fn rp_b_scalar(n: i64) -> bool {
    if g_rp_a[n] > 0 { return false }
    if (g_rp_b[n] & RPB_OTHER) != 0 { return true }
    let r: i64 = g_n_i0[n]
    g_rp_a[n] < 0 && r >= 0 && g_n_kind[r] == NK_PATH && g_rp_a[r] <= 0 && rp_pure_type(g_n_sym0[r])
}

fn rp_b_keeps(n: i64) -> bool {
    let m: i64 = g_n_sym0[n]
    if g_rp_a[n] == 0 && (g_rp_b[n] & (RPB_CONT | RPB_OTHER)) == 0 && rp_unk_known(m) { return !rp_mknown(m) || rp_m_keeps(m) }
    if (g_rp_b[n] & RPB_CONT) != 0 { return rp_m_keeps(g_n_sym0[n]) }
    rp_b_scalar(n)
}

// `x.store_vec(mut v, i)` overwrites elements of `v` and nothing else
fn rp_elem_store(n: i64) -> bool {
    g_n_kind[n] == NK_METHOD_CALL && (g_n_sym0[n] == SYM_STORE || g_n_sym0[n] == SYM_STORE_VEC) && rp_b_scalar(n)
}

// Every variable mentioned in `n` becomes untracked (a `ref` may point at it from now on)
fn rp_sc_vol_all(mut c: RpCtx, n: i64) {
    if n < 0 { return }
    let k: i64 = g_n_kind[n]
    if k == NK_PATH {
        if g_rp_a[n] > 0 {
            let i = rp_local(mut c, n)
            if i >= 0 { c.bf[i] = c.bf[i] | RBF_VOL }
        }
        return
    }
    if k == NK_UNARY { rp_sc_vol_all(mut c, g_n_i1[n]); return }
    if k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_TRY { rp_sc_vol_all(mut c, g_n_i0[n]); return }
    if k == NK_INDEX { rp_sc_vol_all(mut c, g_n_i0[n]); return }
    if k == NK_BINARY { rp_sc_vol_all(mut c, g_n_i1[n]); rp_sc_vol_all(mut c, g_n_i2[n]); return }
    if k == NK_CALL || k == NK_METHOD_CALL {
        rp_sc_vol_all(mut c, g_n_i0[n])
        var i: i64 = 0
        while i < ast_clen(n) { rp_sc_vol_all(mut c, g_n_i0[ast_child(n, i)]); i += 1 }
        return
    }
    if k == NK_IF { rp_sc_vol_all(mut c, g_n_i1[n]); rp_sc_vol_all(mut c, g_n_i2[n]); return }
    if k == NK_MATCH {
        rp_sc_vol_all(mut c, g_n_i0[n])
        var i: i64 = 0
        while i < ast_clen(n) { rp_sc_vol_all(mut c, g_n_i2[ast_child(n, i)]); i += 1 }
        return
    }
    if k == NK_BLOCK { rp_sc_vol_all(mut c, g_n_i0[n]); return }
    if k == NK_CLOSURE { return } // captures are copies; its body is scanned on its own
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE {
        var i: i64 = 0
        while i < ast_clen(n) {
            let ch = ast_child(n, i)
            rp_sc_vol_all(mut c, if g_n_kind[ch] == NK_ARG { g_n_i0[ch] } else { ch })
            i += 1
        }
        return
    }
    if k >= NK_LIT_INT && k <= NK_INTERP_STR { return }
    c.bad = 2
    c.badn = n
}

// A read-only container argument can still be resized through an alias made by the callee
@inline
fn rp_arg_may_resize(c: RpCtx, li: i64, callee: i64, builtin: bool) -> bool {
    if rp_cls(c, li) != RC_CONT { return false }
    if callee >= 0 { return rp_fn_lvl(callee) > 0 }
    !builtin
}

// A container header address used for more than a load: anything may be written there
@inline
fn rp_sc_hdr_use(mut c: RpCtx, i: i64) {
    if (c.bf[i] & RBF_HDR) != 0 {
        c.bf[i] = c.bf[i] | RBF_HESC
        rp_sc_raise(mut c, 2)
    }
}

fn rp_sc_intrin(mut c: RpCtx, n: i64, cl: i64) {
    let cnt = ast_clen(n)
    if (cl & RPI_LOAD) != 0 {
        var i: i64 = 0
        while i < cnt {
            let x = rp_strip(g_n_i0[ast_child(n, i)])
            let p = if i == 0 { rp_ptr_of_arg(mut c, x) } else { -1 }
            if p >= 0 { rp_scan(mut c, p, true) }
            else if i > 0 || rp_local_opt(mut c, x) < 0 { rp_scan(mut c, x, true) }
            i += 1
        }
        return
    }
    if (cl & RPI_PTR) != 0 {
        let p = rp_ptr_of_arg(mut c, n)
        if p >= 0 { rp_sc_raise(mut c, 2); rp_sc_vol_all(mut c, p) }
        rp_sc_args(mut c, n, -1, false)
        return
    }
    if (cl & RPI_ADDR) != 0 && cnt == 1 { rp_sc_vol_all(mut c, rp_strip(g_n_i0[ast_child(n, 0)])) }
    rp_sc_raise(mut c, rp_intrin_lvl(mut c, n, cl))
    rp_sc_args(mut c, n, -1, (cl & 3) == 0)
}

// `keep`: the call neither returns nor stores a handle to its arguments
fn rp_sc_args(mut c: RpCtx, n: i64, callee: i64, keep: bool) {
    let cnt = ast_clen(n)
    let es = callee < 0 && rp_elem_store(n)
    var i: i64 = 0
    while i < cnt {
        let arg = ast_child(n, i)
        let av: i64 = g_n_i0[arg]
        let inner = rp_strip(av)
        let am: i64 = if es { PM_READ + 1 } else { g_rp_a[arg] }
        let md = if am == 0 { PM_MUT } else { am - 1 }
        if inner >= 0 && g_n_kind[inner] == NK_PATH {
            let li = rp_local(mut c, inner)
            if li >= 0 {
                rp_sc_hdr_use(mut c, li)
                if md == PM_MUT {
                    rp_sc_mut(mut c, li)
                    if am == 0 || callee < 0 || rp_ret_rt(callee) == RT_REF { c.bf[li] = c.bf[li] | RBF_VOL }
                } else if md == PM_TAKE { rp_sc_mut(mut c, li) }
                else if rp_arg_may_resize(c, li, callee, keep) { rp_sc_mut(mut c, li) }
                if !keep && md != PM_TAKE { c.bf[li] = c.bf[li] | RBF_ESC }
            }
        } else if inner >= 0 {
            if md == PM_MUT && (am == 0 || callee < 0 || rp_ret_rt(callee) == RT_REF) { rp_sc_vol_all(mut c, inner) }
            if callee >= 0 && keep && g_n_kind[inner] == NK_FIELD_ACCESS { rp_f_arg(mut c, inner, callee, md) }
            else if !keep || callee >= 0 { rp_f_leak(mut c, inner) }
            rp_scan(mut c, inner, true)
        }
        i += 1
    }
}

fn rp_has_fn_arg(mut c: RpCtx, n: i64) -> bool {
    let cnt = ast_clen(n)
    var i: i64 = 0
    while i < cnt {
        let av = rp_strip(g_n_i0[ast_child(n, i)])
        if av >= 0 {
            let k: i64 = g_n_kind[av]
            if k == NK_CLOSURE { return true }
            if k == NK_PATH {
                let a: i64 = g_rp_a[av]
                if a < -1 && g_n_kind[0 - a - 2] == NK_FN { return true }
                let li = rp_local(mut c, av)
                if li >= 0 && rp_cls(c, li) == RC_OTHER { return true }
            }
        }
        i += 1
    }
    false
}

fn rp_sc_block_kids(mut c: RpCtx, n: i64) {
    let cnt = ast_clen(n)
    var i: i64 = 0
    while i < cnt { rp_scan(mut c, ast_child(n, i), false); i += 1 }
}

// `ben`: the value of `n` is only looked at, not stored anywhere a handle could survive
fn rp_scan(mut c: RpCtx, n: i64, ben: bool) {
    if n < 0 { return }
    let k: i64 = g_n_kind[n]
    if k == NK_PATH {
        let i = rp_local(mut c, n)
        if i >= 0 { rp_sc_hdr_use(mut c, i) }
        if i >= 0 && !ben { c.bf[i] = c.bf[i] | RBF_ESC }
        return
    }
    if (k >= NK_LIT_INT && k <= NK_LIT_TAGSTR) || k == NK_LIT_BYTES { return }
    if k == NK_BLOCK {
        let cnt = ast_clen(n)
        var i: i64 = 0
        while i < cnt { rp_scan(mut c, ast_child(n, i), true); i += 1 }
        rp_scan(mut c, g_n_i0[n], ben)
        return
    }
    if k == NK_STMT_EXPR { rp_scan(mut c, g_n_i0[n], true); return }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        let init: i64 = g_n_i1[n]
        let ty: i64 = g_n_i0[n]
        let i = rp_bound(mut c, n)
        if i >= 0 {
            c.bd[i] = c.sc_depth
            if rp_rw_ours(mut c, init) { c.bf[i] = c.bf[i] | RBF_PART }
            if rp_ctor_kind(init) != 0 { c.bf[i] = c.bf[i] | RBF_CTOR }
        }
        if g_n_i2[n] != 0 || (ty >= 0 && g_n_kind[ty] == NK_TY_REF) {
            if i >= 0 { c.bf[i] = c.bf[i] | RBF_VOL | RBF_ESC }
            rp_sc_vol_all(mut c, init)
        }
        let hp = if i >= 0 && k == NK_STMT_LET { rp_ptr_of_arg(mut c, init) } else { -1 }
        if hp >= 0 {
            c.bf[i] = c.bf[i] | RBF_HDR
            if (c.bf[i] & RBF_HESC) != 0 { rp_sc_vol_all(mut c, hp) }
            rp_scan(mut c, hp, true)
        } else { rp_scan(mut c, init, false) }
        rp_sc_block_kids(mut c, n)
        return
    }
    if k == NK_ASSIGN {
        let tgt: i64 = g_n_i1[n]
        let val: i64 = g_n_i2[n]
        if c.sc_graph != 0 && g_n_i0[n] == AOP_ASSIGN && tgt >= 0 && g_n_kind[tgt] != NK_PATH { rp_rw_note(mut c, if g_n_kind[tgt] == NK_INDEX { g_n_i0[tgt] } else { tgt }, if g_n_kind[tgt] == NK_INDEX { RW_PUT } else { RW_SET }) }
        if tgt >= 0 && g_n_kind[tgt] == NK_PATH {
            let i = rp_local(mut c, tgt)
            if i >= 0 {
                rp_sc_mut(mut c, i)
                if rp_ctor_kind(val) == 0 { c.bf[i] = c.bf[i] | RBF_ESC }
                if (c.bf[i] & RBF_GLOB) != 0 { rp_sc_raise(mut c, 2) }
            }
        } else {
            if tgt >= 0 && g_n_kind[tgt] == NK_FIELD_ACCESS { rp_f_store(mut c, g_n_sym0[tgt], val) }
            rp_scan(mut c, tgt, true)
        }
        if g_rp_a[n] > 0 { rp_sc_callee(mut c, g_rp_a[n] - 1) }
        rp_scan(mut c, val, false)
        return
    }
    if k == NK_CALL {
        let a: i64 = g_rp_a[n]
        if rp_is_likely(n) { rp_scan(mut c, g_n_i0[ast_child(n, 0)], true); return }
        if a == 0 {
            let cal: i64 = g_n_i0[n]
            if cal < 0 || g_n_kind[cal] != NK_PATH || g_rp_a[cal] != 0 { rp_scan(mut c, cal, true) }
            rp_sc_raise(mut c, 2)
            rp_sc_args(mut c, n, -1, false)
            return
        }
        if a < 0 { rp_sc_args(mut c, n, -1, false); return }
        if c.sc_graph != 0 { rp_rw_call(mut c, n, -1, 0, a - 1) }
        rp_sc_call(mut c, n, a - 1, false, -1)
        rp_sc_args(mut c, n, a - 1, rp_ret_scalar(a - 1))
        return
    }
    if k == NK_METHOD_CALL {
        if rp_is_likely(n) { rp_scan(mut c, g_n_i0[ast_child(n, 0)], true); return }
        let r: i64 = g_n_i0[n]
        let m: i64 = g_n_sym0[n]
        let a: i64 = g_rp_a[n]
        let b: i64 = g_rp_b[n]
        let cl = rp_intrin(n)
        if cl >= 0 { rp_sc_intrin(mut c, n, cl); return }
        let root = rp_strip(r)
        if c.sc_graph != 0 { rp_rw_call(mut c, n, root, m, a - 1) }
        var li: i64 = -1
        var is_ns = false
        if root >= 0 && g_n_kind[root] == NK_PATH {
            if g_rp_a[root] == 0 { is_ns = true }
            else { li = rp_local(mut c, root); is_ns = li < 0 }
        }
        if (b & RPB_LEN) != 0 { rp_scan(mut c, rp_strip(rp_len_base(n)), true); return }
        if rp_ctor_kind(n) != 0 {
            rp_sc_args(mut c, n, -1, false)
            return
        }
        if a > 0 {
            let f = a - 1
            let scalar = rp_ret_scalar(f)
            let fp0 = if ast_clen(f) > 0 { ast_child(f, 0) } else { -1 }
            let sarg = (b & RPB_SELF) != 0 && fp0 >= 0 && g_n_kind[fp0] == NK_PARAM
            rp_sc_call(mut c, n, f, sarg, root)
            if li >= 0 {
                let p0 = if ast_clen(f) > 0 { ast_child(f, 0) } else { -1 }
                if p0 < 0 || g_n_kind[p0] != NK_PARAM || g_n_i0[p0] != PM_READ {
                    rp_sc_mut(mut c, li)
                    if rp_ret_rt(f) == RT_REF { c.bf[li] = c.bf[li] | RBF_VOL }
                }
                else if rp_arg_may_resize(c, li, f, scalar) { rp_sc_mut(mut c, li) }
                if !scalar { c.bf[li] = c.bf[li] | RBF_ESC }
            } else if !is_ns {
                if scalar && sarg && g_n_kind[root] == NK_FIELD_ACCESS { rp_f_arg(mut c, root, f, g_n_i0[fp0]) } else { rp_f_leak(mut c, root) }
                rp_scan(mut c, root, true)
            }
            rp_sc_args(mut c, n, f, scalar)
            return
        }
        if (b & RPB_CONT) != 0 {
            let cat = rp_mcat(m)
            if li >= 0 {
                if cat > 0 { rp_sc_mut(mut c, li) }
                if !rp_mknown(m) { c.bf[li] = c.bf[li] | RBF_ESC }
                // Resizing our own unaliased container is invisible to everybody else
                if cat > 0 && !rp_exclusive(c, li) {
                    rp_sc_raise(mut c, if c.sc_graph != 0 && (c.bf[li] & (RBF_PARAM | RBF_VOL)) == RBF_PARAM { cat << RPI_PSH } else { cat })
                }
            } else {
                if !is_ns { rp_scan(mut c, root, true) }
                if !rp_mknown(m) { rp_f_leak(mut c, root) }
                rp_sc_raise_at(mut c, root, cat)
            }
            if cat == 2 && rp_has_fn_arg(mut c, n) { rp_sc_raise(mut c, 2) }
            rp_sc_args(mut c, n, -1, rp_m_keeps(m))
            return
        }
        if (b & RPB_OTHER) != 0 {
            if li >= 0 {
                if (sym_flags(m) & (SYMF_MUTATING_MTH | SYMF_SHRINKING_MTH)) != 0 { rp_sc_mut(mut c, li) }
            } else if !is_ns { rp_scan(mut c, root, true) }
            rp_sc_args(mut c, n, -1, true)
            return
        }
        if li >= 0 { if a == 0 && rp_unk_lvl(m) > 0 { rp_sc_mut(mut c, li) }; c.bf[li] = c.bf[li] | RBF_ESC }
        else if !is_ns { if !rp_unk_known(m) { rp_f_leak(mut c, root) }; rp_scan(mut c, root, true) }
        if a == 0 { rp_sc_raise_at(mut c, root, rp_unk_lvl(m)) }
        rp_sc_args(mut c, n, -1, rp_b_keeps(n))
        return
    }
    if k == NK_UNARY {
        let op: i64 = g_n_i0[n]
        if op == UOP_MUT { rp_sc_vol_all(mut c, g_n_i1[n]) }
        if op == UOP_TAKE { rp_f_leak(mut c, g_n_i1[n]); rp_sc_mut(mut c, rp_local_opt(mut c, g_n_i1[n])); rp_scan(mut c, g_n_i1[n], true); return }
        if g_rp_a[n] > 0 { rp_sc_callee(mut c, g_rp_a[n] - 1) }
        if g_rp_a[n] > 0 || op == UOP_MUT { rp_f_leak(mut c, g_n_i1[n]) }
        rp_scan(mut c, g_n_i1[n], op != UOP_MUT)
        return
    }
    if k == NK_BINARY {
        if g_rp_a[n] > 0 { rp_sc_callee(mut c, g_rp_a[n] - 1) }
        if g_rp_a[n] > 0 || g_n_i0[n] == BOP_COALESCE { rp_f_leak(mut c, n) }
        let b2 = if g_n_i0[n] == BOP_COALESCE { ben } else { true }
        rp_scan(mut c, g_n_i1[n], b2)
        rp_scan(mut c, g_n_i2[n], b2)
        return
    }
    if k == NK_INDEX {
        let bs: i64 = g_n_i0[n]
        if bs >= 0 && g_n_kind[bs] == NK_PATH && g_n_sym0[bs] == SYM_VEC && g_rp_a[bs] == 0 { return }
        if g_rp_a[n] > 0 {
            rp_sc_callee(mut c, g_rp_a[n] - 1)
            rp_f_leak(mut c, bs)
            rp_f_leak(mut c, g_n_i1[n])
        }
        rp_scan(mut c, bs, true)
        rp_scan(mut c, g_n_i1[n], true)
        return
    }
    if k == NK_RANGE { rp_scan(mut c, g_n_i0[n], true); rp_scan(mut c, g_n_i1[n], true); return }
    if k == NK_FIELD_ACCESS {
        let bs: i64 = g_n_i0[n]
        if bs >= 0 && g_n_kind[bs] == NK_PATH && g_rp_a[bs] <= 0 { return }
        if !ben { rp_f_leak(mut c, n) }
        rp_scan(mut c, bs, true)
        return
    }
    if k == NK_CAST || k == NK_IS {
        rp_f_leak(mut c, g_n_i0[n])
        // `v as i64` hands out the container's address: from now on it may have a second name
        let li = if k == NK_CAST { rp_local_opt(mut c, rp_strip(g_n_i0[n])) } else { -1 }
        rp_scan(mut c, g_n_i0[n], li < 0 || rp_cls(c, li) != RC_CONT)
        return
    }
    if k == NK_TRY { rp_scan(mut c, g_n_i0[n], ben); return }
    if k == NK_STMT_CHECK || k == NK_STMT_ASSERT || k == NK_CATCH {
        rp_scan(mut c, g_n_i0[n], ben || k != NK_CATCH)
        rp_scan(mut c, g_n_i1[n], ben || k != NK_CATCH)
        return
    }
    if k == NK_IF {
        rp_scan(mut c, g_n_i0[n], true)
        rp_scan(mut c, g_n_i1[n], ben)
        rp_scan(mut c, g_n_i2[n], ben)
        return
    }
    if k == NK_MATCH {
        rp_scan(mut c, g_n_i0[n], false)
        let cnt = ast_clen(n)
        var i: i64 = 0
        while i < cnt {
            let arm = ast_child(n, i)
            rp_scan(mut c, g_n_i1[arm], true)
            rp_scan(mut c, g_n_i2[arm], ben)
            i += 1
        }
        return
    }
    if k == NK_WHILE {
        rp_scan(mut c, g_n_i0[n], true)
        rp_scan(mut c, g_n_i1[n], true)
        return
    }
    if k == NK_LOOP { rp_scan(mut c, g_n_i0[n], true); return }
    if k == NK_FOR {
        let it: i64 = g_n_i0[n]
        let i = rp_bound(mut c, n)
        if i >= 0 { c.bd[i] = c.sc_depth }
        rp_scan(mut c, it, true)
        if it >= 0 && g_n_kind[it] != NK_RANGE {
            let li = rp_local_opt(mut c, it)
            if li < 0 || (rp_cls(c, li) != RC_CONT && rp_cls(c, li) != RC_STR) { rp_sc_raise(mut c, 2) }
            if g_ast_for_take.len() > 0 && g_ast_for_take.contains(n) {
                rp_sc_mut(mut c, li)
                rp_sc_raise(mut c, 2)
            }
        }
        rp_scan(mut c, g_n_i1[n], true)
        return
    }
    if k == NK_RETURN { rp_f_leak(mut c, g_n_i0[n]); rp_scan(mut c, g_n_i0[n], c.sc_depth == 0); return }
    if k == NK_BREAK || k == NK_THROW { rp_scan(mut c, g_n_i0[n], false); return }
    if k == NK_BECOME { rp_f_leak(mut c, g_n_i0[n]); rp_scan(mut c, g_n_i0[n], true); return }
    if k == NK_CONTINUE { return }
    if k == NK_CLOSURE {
        c.sc_depth += 1
        let cnt = ast_clen(n)
        var i: i64 = 0
        while i < cnt {
            let pi = rp_bound(mut c, ast_child(n, i))
            if pi >= 0 { c.bd[pi] = c.sc_depth }
            i += 1
        }
        rp_scan(mut c, g_n_i0[n], false)
        c.sc_depth -= 1
        return
    }
    if k == NK_STMT_DEFER {
        let sl = c.sc_lvl
        c.sc_lvl = 0
        c.sc_depth += 1
        rp_scan(mut c, g_n_i0[n], true)
        c.sc_depth -= 1
        c.sc_dlvl = rp_lvl_max(c.sc_dlvl, c.sc_lvl)
        c.sc_lvl = rp_lvl_max(c.sc_lvl, sl)
        return
    }
    if k == NK_STRUCT_LIT {
        let cnt = ast_clen(n)
        var i: i64 = 0
        while i < cnt {
            let ch = ast_child(n, i)
            if g_n_kind[ch] == NK_ARG {
                if g_n_i1[ch] == PM_MUT { rp_sc_vol_all(mut c, g_n_i0[ch]) }
                rp_f_store(mut c, g_n_sym0[ch], g_n_i0[ch])
                rp_scan(mut c, g_n_i0[ch], false)
            } else { rp_scan(mut c, ch, false) }
            i += 1
        }
        return
    }
    if k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_VIEW || k == NK_INTERP_STR { rp_sc_block_kids(mut c, n); return }
    if k == NK_WITH {
        let cnt = ast_clen(n)
        var i: i64 = 0
        while i < cnt {
            // `with Handler { .. }` names a type
            if !rp_handler_name(ast_child(n, i)) { rp_scan(mut c, ast_child(n, i), false) }
            i += 1
        }
        rp_scan(mut c, g_n_i0[n], ben)
        return
    }
    if k == NK_COMPTIME { return }
    if k == NK_VNODE_ELEM || k == NK_VNODE_IF {
        if k == NK_VNODE_IF { rp_scan(mut c, g_n_i0[n], true) }
        rp_sc_block_kids(mut c, n)
        return
    }
    if k == NK_VNODE_FOR {
        let i = rp_bound(mut c, n)
        if i >= 0 { c.bd[i] = c.sc_depth }
        rp_scan(mut c, g_n_i0[n], true)
        rp_sc_raise(mut c, 2)
        rp_sc_block_kids(mut c, n)
        return
    }
    if k == NK_VATTR || k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP || k == NK_VNODE_CODE || k == NK_VNODE_STMT {
        rp_scan(mut c, g_n_i0[n], false)
        return
    }
    c.bad = 2
    c.badn = n
}

fn rp_local_opt(mut c: RpCtx, n: i64) -> i64 {
    if n < 0 || g_n_kind[n] != NK_PATH || g_rp_a[n] <= 0 { return -1 }
    rp_local(mut c, n)
}

// The only handle to this container is the variable itself
@inline
fn rp_exclusive(c: RpCtx, i: i64) -> bool {
    (c.bf[i] & RBF_CTOR) != 0 && (c.bf[i] & (RBF_ESC | RBF_VOL)) == 0
}

// Cached mutation summary of a loop (index into c.lp_*)
fn rp_loop_info(mut c: RpCtx, n: i64) -> i64 {
    var i = c.lp_node.len() - 1
    while i >= 0 {
        if c.lp_node[i] == n { return i }
        i -= 1
    }
    rp_collect(mut c, n)
    c.lp_node.push(n)
    c.lp_lvl.push(c.sc_lvl)
    c.lp_dlvl.push(c.sc_dlvl)
    c.lp_as.push(-1)
    c.lp_ae.push(-1)
    c.lp_s.push(c.at.len())
    var j: i64 = 0
    while j < c.sc_out.len() { c.at.push(c.sc_out[j]); j += 1 }
    c.lp_e.push(c.at.len())
    c.lp_node.len() - 1
}

// Mutated slots of `n` into c.sc_out / c.sc_lvl / c.sc_dlvl
fn rp_collect(mut c: RpCtx, n: i64) {
    c.sc_stamp += 1
    c.sc_out.clear()
    c.sc_lvl = 0
    c.sc_dlvl = 0
    rp_scan(mut c, n, true)
}

// ---------------------------------------------------------------------------
// Saved branches and joins
// ---------------------------------------------------------------------------
// Save everything that happened since trail mark `m` as a replayable branch
fn rp_save(mut c: RpCtx, m: i64) {
    c.br_s.push(c.s_k.len())
    let n = c.t_k.len()
    var i = m
    while i < n {
        let k: i64 = c.t_k[i]
        let x: i64 = c.t_i[i]
        c.s_k.push(k)
        if k == TR_ENV { c.s_i.push(x); c.s_x.push(c.env_v[x]); c.s_y.push(c.env_c[x]) }
        else if k == TR_EDGE { c.s_i.push(c.e_a[x]); c.s_x.push(c.e_b[x]); c.s_y.push(c.e_w[x]) }
        else if k == TR_LO { c.s_i.push(x); c.s_x.push(c.v_lo[x]); c.s_y.push(0) }
        else if k == TR_HI { c.s_i.push(x); c.s_x.push(c.v_hi[x]); c.s_y.push(0) }
        else { c.s_i.push(x); c.s_x.push(c.v_fl[x]); c.s_y.push(0) }
        i += 1
    }
    c.br_e.push(c.s_k.len())
    c.steps += n - m
}

fn rp_replay(mut c: RpCtx, b: i64) {
    var i: i64 = c.br_s[b]
    let e: i64 = c.br_e[b]
    while i < e {
        let k: i64 = c.s_k[i]
        let x: i64 = c.s_i[i]
        if k == TR_ENV { rp_set_env(mut c, x, c.s_x[i], c.s_y[i]) }
        else if k == TR_EDGE { rp_push_edge(mut c, x, c.s_x[i], c.s_y[i]) }
        else if k == TR_LO { rp_set_lo(mut c, x, c.s_x[i]) }
        else if k == TR_HI { rp_set_hi(mut c, x, c.s_x[i]) }
        else { rp_set_fl(mut c, x, c.s_x[i]) }
        i += 1
    }
    c.steps += e - c.br_s[b]
}

fn rp_drop_branches(mut c: RpCtx, b0: i64) {
    if c.br_s.len() <= b0 { return }
    let s: i64 = c.br_s[b0]
    c.br_s.set_len(b0)
    c.br_e.set_len(b0)
    c.s_k.set_len(s)
    c.s_i.set_len(s)
    c.s_x.set_len(s)
    c.s_y.set_len(s)
}

fn rp_slot_rt(c: RpCtx, s: i64) -> i64 {
    if s >= c.nslot { return RT_UNK }
    if (s & 1) != 0 { return -1 }
    c.bity[s >> 1]
}

fn rp_slot_new(mut c: RpCtx, s: i64) -> i64 {
    let t = rp_slot_rt(c, s)
    if t < 0 { return rp_new(mut c, 0, RP_LENMAX) }
    rp_new(mut c, rt_lo(t), rt_hi(t))
}

fn rp_set_equal(mut c: RpCtx) {
    var i: i64 = 0
    while i < c.j_es.len() { rp_set_env(mut c, c.j_es[i], c.j_ev[i], c.j_ec[i]); i += 1 }
}

// Current state = state at trail mark `m` (already undone). Branches b0.. were saved relative
// to `m`; value ids below `vb` existed at `m`. Produces the strongest cheap common state.
fn rp_join(mut c: RpCtx, m: i64, b0: i64, vb: i64) {
    let k = c.br_s.len() - b0
    if k <= 0 { c.dead = 1; return }
    c.dead = 0
    if k == 1 {
        rp_replay(mut c, b0)
        rp_drop_branches(mut c, b0)
        return
    }
    // Slots changed by any branch and defined in all of them
    c.sc_stamp += 1
    let st = c.sc_stamp
    c.j_slot.clear()
    var b = b0
    while b < b0 + k {
        var i: i64 = c.br_s[b]
        while i < c.br_e[b] {
            if c.s_k[i] == TR_ENV {
                let s: i64 = c.s_i[i]
                if c.sc_mark[s] != st && (c.env_v[s] >= 0 || s >= c.nslot) {
                    c.sc_mark[s] = st
                    c.j_slot.push(s)
                }
            }
            i += 1
        }
        b += 1
    }
    let ns = c.j_slot.len()
    c.j_v.clear()
    c.j_c.clear()
    let w0 = c.at.len()
    b = b0
    while b < b0 + k {
        rp_replay(mut c, b)
        var i: i64 = 0
        while i < ns {
            c.j_v.push(c.env_v[c.j_slot[i]])
            c.j_c.push(c.env_c[c.j_slot[i]])
            i += 1
        }
        rp_undo(mut c, m)
        b += 1
    }
    // Split into slots that end up equal everywhere and phis
    c.j_es.clear()
    c.j_ev.clear()
    c.j_ec.clear()
    c.j_ph.clear()
    var i: i64 = 0
    while i < ns {
        let v0: i64 = c.j_v[i]
        let c0: i64 = c.j_c[i]
        var same = true
        var unset = v0 < 0
        b = 1
        while b < k {
            let v: i64 = c.j_v[b * ns + i]
            if v < 0 { unset = true }
            if v != v0 || c.j_c[b * ns + i] != c0 { same = false }
            b += 1
        }
        // Applied below: looking into the branches undoes everything back to `m`
        if unset { c.j_es.push(c.j_slot[i]); c.j_ev.push(-1); c.j_ec.push(0) }
        else if same { c.j_es.push(c.j_slot[i]); c.j_ev.push(v0); c.j_ec.push(c0) }
        else { c.j_ph.push(i) }
        i += 1
    }
    let np = c.j_ph.len()
    let nrel = if np > 8 { 8 } else { np }
    let simple = c.steps > RP_MAX_STEPS
    // Facts about values older than the branch point that the first branch learned
    c.j_fa.clear()
    c.j_fb.clear()
    c.j_fw.clear()
    if !simple {
        i = c.br_s[b0]
        while i < c.br_e[b0] && c.j_fa.len() < 12 {
            let kk: i64 = c.s_k[i]
            let x: i64 = c.s_i[i]
            if x < vb {
                if kk == TR_EDGE && c.s_x[i] < vb { c.j_fa.push(x); c.j_fb.push(c.s_x[i]); c.j_fw.push(c.s_y[i]) }
                else if kk == TR_LO { c.j_fa.push(0); c.j_fb.push(x); c.j_fw.push(0) }
                else if kk == TR_HI { c.j_fa.push(x); c.j_fb.push(0); c.j_fw.push(0) }
            }
            i += 1
        }
    }
    let nf = c.j_fa.len()
    if np == 0 && nf == 0 {
        rp_drop_branches(mut c, b0)
        rp_set_equal(mut c)
        return
    }
    // Relation targets per phi (flat, 8 per c.j_ph)
    c.j_tg.clear()
    c.j_tw.clear()
    c.j_td.clear()
    i = 0
    while i < nrel * 8 { c.j_tg.push(-1); c.j_tw.push(0 - I64_MAX); c.j_td.push(0 - I64_MAX); i += 1 }
    c.j_lo.clear()
    c.j_hi.clear()
    c.j_nz.clear()
    i = 0
    while i < np { c.j_lo.push(I64_MAX); c.j_hi.push(I64_MIN); c.j_nz.push(1); i += 1 }
    c.j_pr.clear()
    i = 0
    while i < nrel * nrel { c.j_pr.push(0 - I64_MAX); i += 1 }
    i = 0
    while i < nf { c.j_fw[i] = 0 - I64_MAX; i += 1 }
    b = 0
    while b < k {
        rp_replay(mut c, b0 + b)
        var p: i64 = 0
        while p < np {
            let v: i64 = c.j_v[b * ns + c.j_ph[p]]
            let kc: i64 = c.j_c[b * ns + c.j_ph[p]]
            if p < nrel && !simple {
                if v != 0 && v < vb { rp_add_target(mut c, p, v) }
                if c.v_fh[v] >= 0 {
                    let _ = rp_reach_hi(mut c, v)
                    rp_add_targets(mut c, p, vb)
                }
                if c.v_bh[v] >= 0 && c.env_v[c.j_slot[c.j_ph[p]]] >= 0 {
                    let _ = rp_reach_lo(mut c, v)
                    rp_add_targets(mut c, p, vb)
                }
            }
            let l = sadd(rp_lo(mut c, v), kc)
            if l < c.j_lo[p] { c.j_lo[p] = l }
            if c.j_nz[p] != 0 && !rp_nonzero(mut c, v, kc) { c.j_nz[p] = 0 }
            let h = sadd(rp_hi(mut c, v), kc)
            if h > c.j_hi[p] { c.j_hi[p] = h }
            p += 1
        }
        rp_undo(mut c, m)
        c.dead = 0
        b += 1
    }
    if !simple && (nrel > 0 || nf > 0) {
        b = 0
        while b < k {
            rp_replay(mut c, b0 + b)
            // One search per phi answers every question about it; the bounds come first because
            // they are searches of their own (and stay cached: nothing changes in between)
            var p: i64 = 0
            while p < nrel {
                let v: i64 = c.j_v[b * ns + c.j_ph[p]]
                let _ = rp_hi(mut c, v)
                let _ = rp_lo(mut c, v)
                var t: i64 = 0
                while t < 8 {
                    let y: i64 = c.j_tg[p * 8 + t]
                    if y < 0 { break }
                    let _ = rp_hi(mut c, y)
                    let _ = rp_lo(mut c, y)
                    t += 1
                }
                p += 1
            }
            p = 0
            while p < nrel {
                let v: i64 = c.j_v[b * ns + c.j_ph[p]]
                let kc: i64 = c.j_c[b * ns + c.j_ph[p]]
                let small = rp_small(kc)
                let vh = rp_hi(mut c, v)
                rp_reach(mut c, v, true)
                var t: i64 = 0
                while t < 8 {
                    let y: i64 = c.j_tg[p * 8 + t]
                    if y < 0 { break }
                    if c.j_tw[p * 8 + t] < RP_INF {
                        let d = rp_dist_from(mut c, v, vh, y)
                        let dd = if d >= RP_INF || !small || !rp_small(d + kc) { RP_INF } else { d + kc }
                        if dd > c.j_tw[p * 8 + t] { c.j_tw[p * 8 + t] = dd }
                    }
                    t += 1
                }
                var q: i64 = 0
                while q < nrel {
                    if q != p && c.j_pr[p * nrel + q] < RP_INF {
                        let v2: i64 = c.j_v[b * ns + c.j_ph[q]]
                        let k2: i64 = c.j_c[b * ns + c.j_ph[q]]
                        let d = rp_dist_from(mut c, v, vh, v2)
                        let dd = if d >= RP_INF || !small || !rp_small(k2) || !rp_small(d + kc - k2) { RP_INF } else { d + kc - k2 }
                        if dd > c.j_pr[p * nrel + q] { c.j_pr[p * nrel + q] = dd }
                    }
                    q += 1
                }
                let vl = rp_lo(mut c, v)
                rp_reach(mut c, v, false)
                t = 0
                while t < 8 {
                    let y: i64 = c.j_tg[p * 8 + t]
                    if y < 0 { break }
                    if c.j_td[p * 8 + t] < RP_INF {
                        let d = rp_dist_to(mut c, v, vl, y)
                        let dd = if d >= RP_INF || !small || !rp_small(d - kc) { RP_INF } else { d - kc }
                        if dd > c.j_td[p * 8 + t] { c.j_td[p * 8 + t] = dd }
                    }
                    t += 1
                }
                p += 1
            }
            var f: i64 = 0
            while f < nf {
                if c.j_fw[f] < RP_INF {
                    let d = rp_dist(mut c, c.j_fa[f], c.j_fb[f])
                    if d > c.j_fw[f] { c.j_fw[f] = d }
                }
                f += 1
            }
            rp_undo(mut c, m)
            c.dead = 0
            b += 1
        }
    }
    rp_drop_branches(mut c, b0)
    rp_set_equal(mut c)
    var f: i64 = 0
    while f < nf && !simple {
        if rp_small(c.j_fw[f]) { rp_assume_le(mut c, c.j_fa[f], 0, c.j_fb[f], 0, c.j_fw[f]) }
        f += 1
    }
    let pv0 = c.nv
    var p: i64 = 0
    while p < np {
        let v = rp_new(mut c, c.j_lo[p], c.j_hi[p])
        if c.j_nz[p] != 0 { c.v_fl[v] = RPF_NZ }
        rp_set_env(mut c, c.j_slot[c.j_ph[p]], v, 0)
        p += 1
    }
    if !simple {
        p = 0
        while p < nrel {
            var t: i64 = 0
            while t < 8 {
                let y: i64 = c.j_tg[p * 8 + t]
                if y < 0 { break }
                if rp_small(c.j_tw[p * 8 + t]) { rp_assume_le(mut c, pv0 + p, 0, y, 0, c.j_tw[p * 8 + t]) }
                if rp_small(c.j_td[p * 8 + t]) { rp_assume_le(mut c, y, 0, pv0 + p, 0, c.j_td[p * 8 + t]) }
                t += 1
            }
            var q: i64 = 0
            while q < nrel {
                if q != p && rp_small(c.j_pr[p * nrel + q]) { rp_assume_le(mut c, pv0 + p, 0, pv0 + q, 0, c.j_pr[p * nrel + q]) }
                q += 1
            }
            p += 1
        }
    }
    c.at.set_len(w0)
}

// Everything the last search found that is older than the branch point
fn rp_add_targets(mut c: RpCtx, p: i64, vb: i64) {
    var i: i64 = 1
    while i < c.q.len() {
        let y: i64 = c.q[i]
        if y < vb && y != 0 { rp_add_target(mut c, p, y) }
        i += 1
    }
}

fn rp_add_target(mut c: RpCtx, p: i64, y: i64) {
    var t: i64 = 0
    while t < 8 {
        let x: i64 = c.j_tg[p * 8 + t]
        if x == y { return }
        if x < 0 { c.j_tg[p * 8 + t] = y; return }
        t += 1
    }
}

// ---------------------------------------------------------------------------
// Reading and changing variables
// ---------------------------------------------------------------------------
fn rp_res(mut c: RpCtx, v: i64, k: i64, t: i64) {
    c.rv = v
    c.rc = k
    c.rt = t
}

fn rp_opaque(mut c: RpCtx, t: i64) {
    let v = rp_new(mut c, rt_lo(t), rt_hi(t))
    rp_res(mut c, v, 0, t)
}

fn rp_range_res(mut c: RpCtx, lo: i64, hi: i64, t: i64) {
    let v = rp_new(mut c, lo, hi)
    rp_res(mut c, v, 0, t)
}

fn rp_read_val(mut c: RpCtx, i: i64) {
    let t: i64 = c.bity[i]
    if (c.bf[i] & RBF_VOL) != 0 || rp_cls(c, i) != RC_INT { rp_opaque(mut c, t); return }
    let s = i * 2
    if c.env_v[s] < 0 { rp_set_env(mut c, s, rp_slot_new(mut c, s), 0) }
    rp_res(mut c, c.env_v[s], c.env_c[s], t)
}

// Length of the container / string in variable `i`; false when it is not tracked
fn rp_read_len(mut c: RpCtx, i: i64) -> bool {
    if i < 0 || (c.bf[i] & RBF_VOL) != 0 { return false }
    let k = rp_cls(c, i)
    if k != RC_CONT && k != RC_STR { return false }
    let s = i * 2 + 1
    if c.env_v[s] < 0 { rp_set_env(mut c, s, rp_slot_new(mut c, s), 0) }
    rp_res(mut c, c.env_v[s], c.env_c[s], RT_I64)
    true
}

fn rp_havoc_slot(mut c: RpCtx, s: i64) {
    if c.env_v[s] >= 0 { rp_set_env(mut c, s, rp_slot_new(mut c, s), 0) }
}

fn rp_havoc(mut c: RpCtx, i: i64) {
    if i < 0 { return }
    rp_havoc_slot(mut c, i * 2)
    rp_havoc_slot(mut c, i * 2 + 1)
}

// The container length in slot `s` may have grown
fn rp_grow_slot(mut c: RpCtx, s: i64) {
    let v: i64 = c.env_v[s]
    if v < 0 { return }
    let k: i64 = c.env_c[s]
    let n = rp_slot_new(mut c, s)
    rp_assume_le(mut c, v, k, n, 0, 0)
    rp_set_env(mut c, s, n, 0)
}

// Something ran that may resize containers we also know (level: 1 grow only, 2 anything)
fn rp_resize_shared(mut c: RpCtx, lvl: i64) {
    if lvl <= 0 { return }
    var i: i64 = 0
    while i < c.shared.len() {
        let s = c.shared[i] * 2 + 1
        if c.env_v[s] >= 0 {
            if lvl == 1 { rp_grow_slot(mut c, s) } else { rp_havoc_slot(mut c, s) }
        }
        i += 1
    }
}

fn rp_havoc_collected(mut c: RpCtx, n: i64) {
    rp_collect(mut c, n)
    let lvl = c.sc_lvl
    var i: i64 = 0
    while i < c.sc_out.len() { rp_havoc_slot(mut c, c.sc_out[i]); i += 1 }
    rp_resize_shared(mut c, lvl)
}

// (v + k) of type `t` stored into an integer variable of certain type `to`
fn rp_convert(mut c: RpCtx, v: i64, k: i64, t: i64, to: i64) {
    if to > RT_UNK || t > RT_UNK { rp_opaque(mut c, if to > RT_UNK { to } else { to }); return }
    if to == RT_UNK {
        // The variable may be narrower than we know: only keep what every width can hold
        if sadd(rp_lo(mut c, v), k) >= 0 && sadd(rp_hi(mut c, v), k) <= 127 { rp_res(mut c, v, k, RT_UNK) }
        else { rp_opaque(mut c, RT_UNK) }
        return
    }
    if rt_is_narrow(to) {
        if t == to { rp_res(mut c, v, k, to); return }
        if t == RT_UNK || sadd(rp_lo(mut c, v), k) < rt_lo(to) || sadd(rp_hi(mut c, v), k) > rt_hi(to) {
            // A constant keeps its low bits
            if v == 0 && t != RT_UNK { rp_res(mut c, 0, rt_wrap(k, to), to) } else { rp_opaque(mut c, to) }
            return
        }
    }
    rp_res(mut c, v, k, to)
}

fn rp_log(mut c: RpCtx, key: i64, kind: i64, ok: bool) {
    if c.nolog != 0 || c.sub_on != 0 { return }
    c.lg_key.push(key)
    c.lg_kind.push(kind)
    c.lg_ok.push(if ok { 1 } else { 0 })
}

// Bounds obligation: 0 <= idx and idx + width <= len(base)
fn rp_bounds(mut c: RpCtx, base: i64, iv: i64, ic: i64, it: i64, width: i64) -> bool {
    let bi = rp_local_opt(mut c, rp_strip(base))
    if it > RT_UNK || width <= 0 { return false }
    if bi < 0 {
        let n = rp_const_len(rp_strip(base))
        return n >= 0 && rp_le(mut c, 0, 0, iv, ic, 0) && rp_le(mut c, iv, ic, 0, n, 0 - width)
    }
    if !rp_read_len(mut c, bi) { return false }
    let lv = c.rv
    let lc = c.rc
    rp_le(mut c, 0, 0, iv, ic, 0) && rp_le(mut c, iv, ic, lv, lc, 0 - width)
}

// ---------------------------------------------------------------------------
// Arithmetic
// ---------------------------------------------------------------------------
// Mirrors `ml_bin_combine_ftag` (the type codegen uses for a binary operation)
fn rp_combine(op: i64, a: i64, ac: i64, b: i64, bc: i64) -> i64 {
    if a >= RT_OTHER || b >= RT_OTHER { return RT_OTHER }
    if op == BOP_SHL || op == BOP_SHR { return if a == RT_LIT { RT_I64 } else { a } }
    if a == RT_UNK || b == RT_UNK { return RT_UNK }
    if a == RT_LIT && b == RT_LIT { return RT_I64 }
    if a == b { return a }
    if b == RT_LIT && a != RT_I64 && (a == RT_U64 || !rt_is_unsigned(a) || bc >= 0) { return a }
    if a == RT_LIT && b != RT_I64 && (b == RT_U64 || !rt_is_unsigned(b) || ac >= 0) { return b }
    if rt_is_unsigned(a) && rt_is_unsigned(b) { return RT_U64 }
    RT_I64
}

// Result `v + k` if it is certainly representable in `t`, otherwise an unrelated value
fn rp_offset(mut c: RpCtx, v: i64, k: i64, add: i64, t: i64) {
    let l = sadd(rp_lo(mut c, v), k)
    let h = sadd(rp_hi(mut c, v), k)
    if add_fits(l, add) && add_fits(h, add) && l + add >= rt_lo(t) && h + add <= rt_hi(t) && add_fits(k, add) {
        rp_res(mut c, v, k + add, t)
        return
    }
    if v == 0 && (t == RT_I64 || t == RT_U64) {
        // Two constants: 64-bit arithmetic wraps, so the sum is still exact
        rp_res(mut c, 0, k + add, t)
        return
    }
    rp_opaque(mut c, t)
}

fn rp_add(mut c: RpCtx, av: i64, ac: i64, bv: i64, bc: i64, t: i64) {
    if bv == 0 { rp_offset(mut c, av, ac, bc, t); return }
    if av == 0 { rp_offset(mut c, bv, bc, ac, t); return }
    let al = sadd(rp_lo(mut c, av), ac)
    let ah = sadd(rp_hi(mut c, av), ac)
    let bl = sadd(rp_lo(mut c, bv), bc)
    let bh = sadd(rp_hi(mut c, bv), bc)
    // a + b where b <= X - a + w  (b is, or is bounded by, a difference `X - a`)
    var uv: i64 = -1
    var uc: i64 = 0
    var pass: i64 = 0
    while pass < 2 && uv < 0 {
        let xv = if pass == 0 { av } else { bv }
        let xc = if pass == 0 { ac } else { bc }
        let yv = if pass == 0 { bv } else { av }
        let yc = if pass == 0 { bc } else { ac }
        rp_reach(mut c, yv, true)
        var i: i64 = 0
        while i < c.q.len() {
            let u: i64 = c.q[i]
            if c.v_def[u] == RPD_SUB && c.v_d2[u] == xv && u != 0 {
                let d0: i64 = c.v_d0[u]
                let d1: i64 = c.v_d1[u]
                let d3: i64 = c.v_d3[u]
                if rp_small(d1) && rp_small(d3) && rp_small(xc) && rp_small(yc) && rp_small(c.v_dist[u]) {
                    // sum = x + y + xc + yc <= x + xc + yc + dist + (d0 + d1 - x - d3)
                    let k = d1 - d3 + c.v_dist[u]
                    if rp_small(k) && rp_small(xc + yc) && rp_small(k + xc + yc) {
                        uv = d0
                        uc = k + xc + yc
                        break
                    }
                }
            }
            i += 1
        }
        pass += 1
    }
    var h = sadd(ah, bh)
    let fits_hi = add_fits(ah, bh)
    var ok_hi = fits_hi && h <= rt_hi(t)
    if uv >= 0 {
        let uh0 = rp_hi(mut c, uv)
        if add_fits(uh0, uc) {
            let uh = uh0 + uc
            if uh <= rt_hi(t) { ok_hi = true }
            if uh < h { h = uh }
        }
    }
    if !ok_hi || !add_fits(al, bl) || al + bl < rt_lo(t) { rp_opaque(mut c, t); return }
    let r = rp_new(mut c, al + bl, h)
    if rp_small(ac) && rp_small(bc) {
        if rp_small(bl) { rp_assume_le(mut c, av, ac, r, 0, 0 - bl) }
        if rp_small(bh) { rp_assume_le(mut c, r, 0, av, ac, bh) }
        if rp_small(al) { rp_assume_le(mut c, bv, bc, r, 0, 0 - al) }
        if rp_small(ah) { rp_assume_le(mut c, r, 0, bv, bc, ah) }
        if uv >= 0 { rp_assume_le(mut c, r, 0, uv, 0, uc) }
        c.v_def[r] = RPD_ADD
        c.v_d0[r] = av
        c.v_d1[r] = ac
        c.v_d2[r] = bv
        c.v_d3[r] = bc
    }
    rp_res(mut c, r, 0, t)
}

fn rp_sub(mut c: RpCtx, av: i64, ac: i64, bv: i64, bc: i64, t: i64) {
    if bv == 0 {
        if bc == I64_MIN { rp_opaque(mut c, t); return }
        rp_offset(mut c, av, ac, 0 - bc, t)
        return
    }
    if av == bv && rp_small(ac) && rp_small(bc) {
        let d = ac - bc
        if d >= rt_lo(t) && d <= rt_hi(t) { rp_res(mut c, 0, d, t) } else { rp_opaque(mut c, t) }
        return
    }
    let al = sadd(rp_lo(mut c, av), ac)
    let ah = sadd(rp_hi(mut c, av), ac)
    let bl = sadd(rp_lo(mut c, bv), bc)
    let bh = sadd(rp_hi(mut c, bv), bc)
    var lo = I64_MIN
    var hi = I64_MAX
    var lo_ok = false
    var hi_ok = false
    if bh != I64_MIN && add_fits(al, sneg(bh)) && bh > I64_MIN { lo = al + sneg(bh); lo_ok = bh < I64_MAX || al >= 0 }
    if bl > I64_MIN && add_fits(ah, 0 - bl) { hi = ah - bl; hi_ok = true }
    if rp_small(ac) && rp_small(bc) {
        let d = rp_dist(mut c, av, bv) // a - b <= d
        if d < RP_INF && rp_small(d + ac - bc) {
            if !hi_ok || d + ac - bc < hi { hi = d + ac - bc }
            hi_ok = true
        }
        let e = rp_dist(mut c, bv, av) // b - a <= e
        if e < RP_INF && rp_small(0 - e + ac - bc) {
            if !lo_ok || 0 - e + ac - bc > lo { lo = 0 - e + ac - bc }
            lo_ok = true
        }
    }
    if !lo_ok || !hi_ok || lo < rt_lo(t) || hi > rt_hi(t) { rp_opaque(mut c, t); return }
    let r = rp_new(mut c, lo, hi)
    if rp_small(ac) && rp_small(bc) {
        if rp_small(bl) { rp_assume_le(mut c, r, 0, av, ac, 0 - bl) }
        if rp_small(bh) { rp_assume_le(mut c, av, ac, r, 0, bh) }
        c.v_def[r] = RPD_SUB
        c.v_d0[r] = av
        c.v_d1[r] = ac
        c.v_d2[r] = bv
        c.v_d3[r] = bc
    }
    rp_res(mut c, r, 0, t)
}

fn rp_low_mask(h: i64) -> i64 {
    var m: i64 = 1
    while m - 1 < h && m < RP_INF { m = m * 2 }
    if m - 1 >= h { m - 1 } else { I64_MAX }
}

// Is this the sum of two ordered values (`(lo + hi) / 2`)? Adds lo <= q <= hi.
fn rp_midpoint(mut c: RpCtx, q: i64, sv: i64, sc: i64) {
    if sc != 0 || sv == 0 || c.v_def[sv] != RPD_ADD { return }
    let a: i64 = c.v_d0[sv]
    let ac: i64 = c.v_d1[sv]
    let b: i64 = c.v_d2[sv]
    let bc: i64 = c.v_d3[sv]
    if rp_le(mut c, a, ac, b, bc, 0) {
        let strict = rp_le(mut c, a, ac, b, bc, -1)
        rp_assume_le(mut c, a, ac, q, 0, 0)
        rp_assume_le(mut c, q, 0, b, bc, if strict { -1 } else { 0 })
    } else if rp_le(mut c, b, bc, a, ac, 0) {
        let strict = rp_le(mut c, b, bc, a, ac, -1)
        rp_assume_le(mut c, b, bc, q, 0, 0)
        rp_assume_le(mut c, q, 0, a, ac, if strict { -1 } else { 0 })
    }
}

fn rp_arith(mut c: RpCtx, op: i64, av: i64, ac: i64, at: i64, bv: i64, bc: i64, bt: i64) {
    let t = rp_combine(op, at, ac, bt, bc)
    if t == RT_OTHER { rp_opaque(mut c, RT_OTHER); return }
    let al = sadd(rp_lo(mut c, av), ac)
    let ah = sadd(rp_hi(mut c, av), ac)
    let bl = sadd(rp_lo(mut c, bv), bc)
    let bh = sadd(rp_hi(mut c, bv), bc)
    if op == BOP_BITAND {
        // Works on the raw register, so signedness does not matter
        if al >= 0 || bl >= 0 {
            var h = I64_MAX
            if al >= 0 && ah < h { h = ah }
            if bl >= 0 && bh < h { h = bh }
            // The result is wrapped to `t` afterwards: only claim what no wrapping can change
            if h > (if t == RT_UNK { 127 } else { rt_hi(t) }) { rp_opaque(mut c, t); return }
            let r = rp_new(mut c, 0, h)
            if al >= 0 { rp_assume_le(mut c, r, 0, av, ac, 0) }
            if bl >= 0 { rp_assume_le(mut c, r, 0, bv, bc, 0) }
            rp_res(mut c, r, 0, t)
            return
        }
        rp_opaque(mut c, t)
        return
    }
    if t == RT_UNK { rp_opaque(mut c, t); return }
    if op == BOP_ADD { rp_add(mut c, av, ac, bv, bc, t); return }
    if op == BOP_SUB { rp_sub(mut c, av, ac, bv, bc, t); return }
    if op == BOP_BITOR || op == BOP_BITXOR {
        if al >= 0 && bl >= 0 {
            let m = rp_low_mask(if ah > bh { ah } else { bh })
            if m > rt_hi(t) { rp_opaque(mut c, t); return }
            rp_range_res(mut c, if op == BOP_BITOR { if al > bl { al } else { bl } } else { 0 }, m, t)
            return
        }
        rp_opaque(mut c, t)
        return
    }
    if op == BOP_MUL {
        if av == 0 && ac == 1 { rp_convert(mut c, bv, bc, if bt == RT_LIT { RT_I64 } else { bt }, t); return }
        if bv == 0 && bc == 1 { rp_convert(mut c, av, ac, if at == RT_LIT { RT_I64 } else { at }, t); return }
        if al >= 0 && bl >= 0 && (ah == 0 || bh <= rt_hi(t) / ah) {
            let r = rp_new(mut c, al * bl, ah * bh)
            if bl >= 1 { rp_assume_le(mut c, av, ac, r, 0, 0) }
            if al >= 1 { rp_assume_le(mut c, bv, bc, r, 0, 0) }
            rp_res(mut c, r, 0, t)
            return
        }
        rp_opaque(mut c, t)
        return
    }
    if op == BOP_DIV {
        // Code that cannot run may leave `bh < bl`
        if al >= 0 && bl >= 1 && bh >= bl {
            let q = rp_new(mut c, al / bh, ah / bl)
            rp_assume_le(mut c, q, 0, av, ac, if bl >= 2 && al >= 1 { -1 } else { 0 })
            if bv == 0 && bc == 2 { rp_midpoint(mut c, q, av, ac) }
            rp_res(mut c, q, 0, t)
            return
        }
        rp_opaque(mut c, t)
        return
    }
    if op == BOP_MOD {
        if bl >= 1 && al >= 0 {
            let r = rp_new(mut c, 0, if bh - 1 < ah { bh - 1 } else { ah })
            rp_assume_le(mut c, r, 0, bv, bc, -1)
            rp_assume_le(mut c, r, 0, av, ac, 0)
            rp_res(mut c, r, 0, t)
            return
        }
        if bl >= 1 && !rt_is_unsigned(t) {
            let r = rp_new(mut c, 1 - bh, bh - 1)
            rp_assume_le(mut c, r, 0, bv, bc, -1)
            rp_res(mut c, r, 0, t)
            return
        }
        rp_opaque(mut c, t)
        return
    }
    if op == BOP_SHR {
        if bv == 0 && bc >= 0 && bc <= 62 && al >= 0 {
            let q = rp_new(mut c, al >> bc, ah >> bc)
            rp_assume_le(mut c, q, 0, av, ac, 0)
            if bc == 1 { rp_midpoint(mut c, q, av, ac) }
            rp_res(mut c, q, 0, t)
            return
        }
        rp_opaque(mut c, t)
        return
    }
    if op == BOP_SHL {
        if bv == 0 && bc >= 0 && bc <= 62 && al >= 0 && ah <= (rt_hi(t) >> bc) {
            let q = rp_new(mut c, al << bc, ah << bc)
            rp_assume_le(mut c, av, ac, q, 0, 0)
            rp_res(mut c, q, 0, t)
            return
        }
        rp_opaque(mut c, t)
        return
    }
    rp_opaque(mut c, t)
}

// ---------------------------------------------------------------------------
// Comparisons
// ---------------------------------------------------------------------------
fn rp_cmp_inv(op: i64) -> i64 {
    if op == BOP_LT { return BOP_GE }
    if op == BOP_LE { return BOP_GT }
    if op == BOP_GT { return BOP_LE }
    if op == BOP_GE { return BOP_LT }
    if op == BOP_EQ { return BOP_NE }
    BOP_EQ
}

// The comparison is certainly a signed one (or both readings agree)
@inline
fn rp_signed_cmp(a: i64, b: i64) -> bool {
    a != RT_U64 && b != RT_U64 && a != RT_UNK && b != RT_UNK
}

// The comparison is certainly an unsigned one
@inline
fn rp_unsigned_cmp(a: i64, b: i64) -> bool {
    (a == RT_U64 && (b == RT_LIT || rt_is_unsigned(b))) || (b == RT_U64 && (a == RT_LIT || rt_is_unsigned(a)))
}

fn rp_assume_cmp(mut c: RpCtx, op0: i64, av: i64, ac: i64, at: i64, bv: i64, bc: i64, bt: i64) {
    if at >= RT_OTHER || bt >= RT_OTHER { return }
    if op0 == BOP_EQ {
        rp_assume_le(mut c, av, ac, bv, bc, 0)
        rp_assume_le(mut c, bv, bc, av, ac, 0)
        return
    }
    if op0 == BOP_NE { rp_assume_ne(mut c, av, ac, bv, bc); return }
    if op0 == BOP_GT { rp_assume_cmp(mut c, BOP_LT, bv, bc, bt, av, ac, at); return }
    if op0 == BOP_GE { rp_assume_cmp(mut c, BOP_LE, bv, bc, bt, av, ac, at); return }
    // a < b  or  a <= b
    let w: i64 = if op0 == BOP_LT { -1 } else { 0 }
    if rp_signed_cmp(at, bt) { rp_assume_le(mut c, av, ac, bv, bc, w); return }
    let uns = rp_unsigned_cmp(at, bt)
    if sadd(rp_lo(mut c, bv), bc) >= 0 {
        // Signed reading: a < b. Unsigned reading with b >= 0: 0 <= a < b.
        rp_assume_le(mut c, av, ac, bv, bc, w)
        if uns { rp_assume_le(mut c, 0, 0, av, ac, 0) }
        else if ac == 0 && av != 0 {
            if (c.v_fl[av] & RPF_GEU) != 0 { rp_set_lo_def(mut c, av, 0) }
            rp_set_fl(mut c, av, RPF_LTU)
        }
        return
    }
    if av == 0 && bv != 0 && bc == 0 {
        // constant k < b / k <= b
        if ac > 0 || (ac == 0 && op0 == BOP_LT) { rp_set_fl(mut c, bv, RPF_NZ) }
        if ac >= 0 && !uns {
            if (c.v_fl[bv] & RPF_LTU) != 0 { rp_assume_le(mut c, 0, ac, bv, 0, w) }
            rp_set_fl(mut c, bv, RPF_GEU)
        }
    }
}

// Is  a op b  certain?
fn rp_prove_cmp(mut c: RpCtx, op: i64, av: i64, ac: i64, at: i64, bv: i64, bc: i64, bt: i64) -> bool {
    if at >= RT_OTHER || bt >= RT_OTHER { return false }
    if op == BOP_EQ { return rp_le(mut c, av, ac, bv, bc, 0) && rp_le(mut c, bv, bc, av, ac, 0) }
    if op == BOP_NE {
        if bv == 0 && bc == 0 && rp_nonzero(mut c, av, ac) { return true }
        if av == 0 && ac == 0 && rp_nonzero(mut c, bv, bc) { return true }
        return rp_le(mut c, av, ac, bv, bc, -1) || rp_le(mut c, bv, bc, av, ac, -1)
    }
    if op == BOP_GT { return rp_prove_cmp(mut c, BOP_LT, bv, bc, bt, av, ac, at) }
    if op == BOP_GE { return rp_prove_cmp(mut c, BOP_LE, bv, bc, bt, av, ac, at) }
    let w: i64 = if op == BOP_LT { -1 } else { 0 }
    if rp_signed_cmp(at, bt) { return rp_le(mut c, av, ac, bv, bc, w) }
    if rp_unsigned_cmp(at, bt) && av == 0 {
        if ac == 0 && op == BOP_LE { return true }
        if bv == 0 && (ac < 0) != (bc < 0) { return bc < 0 } // unsigned: the top bit decides
        if ((ac == 0 && op == BOP_LT) || (ac == 1 && op == BOP_LE)) && rp_nonzero(mut c, bv, bc) { return true }
    }
    rp_le(mut c, 0, 0, av, ac, 0) && rp_le(mut c, 0, 0, bv, bc, 0) && rp_le(mut c, av, ac, bv, bc, w)
}

// ---------------------------------------------------------------------------
// Contract clauses: evaluated over values, never over the caller's or callee's names
// ---------------------------------------------------------------------------
fn rp_sub_clear(mut c: RpCtx) {
    c.sub_sym.clear()
    c.sub_v.clear()
    c.sub_c.clear()
    c.sub_t.clear()
}

fn rp_sub_add(mut c: RpCtx, sym: i64, v: i64, k: i64, t: i64) {
    c.sub_sym.push(sym)
    c.sub_v.push(v)
    c.sub_c.push(k)
    c.sub_t.push(t)
}

// Result of looking up `sym` in the clause environment (`want_len`: its length)
fn rp_sub_find(mut c: RpCtx, sym: i64, want_len: bool) -> bool {
    var i = c.sub_sym.len() - 1
    while i >= 0 {
        if c.sub_sym[i] == sym && (c.sub_t[i] == -1) == want_len {
            rp_res(mut c, c.sub_v[i], c.sub_c[i], if want_len { RT_I64 } else { c.sub_t[i] })
            return true
        }
        i -= 1
    }
    false
}

fn rp_cls_of_uid(a: i64) -> i64 {
    if a <= 0 { return RC_OTHER }
    let i = g_rp_task_base[(a - 1) >> RP_UID_BITS] + ((a - 1) & RP_UID_MASK)
    let k: i64 = g_rp_cls[i]
    if k == RC_BYTES { RC_CONT } else { k }
}

fn rp_ity_of_uid(a: i64) -> i64 {
    if a <= 0 { return RT_UNK }
    g_rp_ity[g_rp_task_base[(a - 1) >> RP_UID_BITS] + ((a - 1) & RP_UID_MASK)]
}

// RT_* of a type node naming a builtin integer type directly
fn rp_ty_rt(ty: i64) -> i64 {
    if ty < 0 { return RT_UNK }
    if g_n_kind[ty] == NK_TY_REFINED { return rp_ty_rt(g_n_i0[ty]) }
    if g_n_kind[ty] != NK_TY_PATH { return RT_UNK }
    rp_sym_rt(g_n_sym1[ty])
}

pub fn rp_sym_rt(s: i64) -> i64 {
    if s <= 0 { return RT_UNK }
    var i: i64 = 0
    while i < g_rp_int_syms.len() {
        if g_rp_int_syms[i] == s { return if i == 8 { RT_I64 } else if i == 9 { RT_U64 } else { i } }
        i += 1
    }
    RT_UNK
}

// Value of an integer constant declaration
fn rp_const_val(mut c: RpCtx, decl: i64, depth: i64) {
    if decl < 0 || g_n_kind[decl] != NK_CONST || depth > 8 { rp_opaque(mut c, RT_UNK); return }
    rp_const_expr(mut c, g_n_i1[decl], depth)
    let t = rp_ty_rt(g_n_i0[decl])
    if c.rt > RT_LIT { rp_opaque(mut c, t); return }
    rp_convert(mut c, c.rv, c.rc, c.rt, t)
}

fn rp_const_expr(mut c: RpCtx, n: i64, depth: i64) {
    if n < 0 || depth > 8 { rp_opaque(mut c, RT_UNK); return }
    let k: i64 = g_n_kind[n]
    if k == NK_LIT_INT {
        let sf: i64 = g_n_sym1[n]
        rp_res(mut c, 0, g_n_i0[n], if sf > 0 { rp_sym_rt(sf) } else { RT_LIT })
        return
    }
    if k == NK_LIT_BYTE || k == NK_LIT_CHAR { rp_res(mut c, 0, g_n_i0[n], RT_I64); return }
    if k == NK_UNARY && g_n_i0[n] == UOP_NEG {
        rp_const_expr(mut c, g_n_i1[n], depth + 1)
        let t = if c.rt == RT_LIT { RT_I64 } else { c.rt }
        rp_sub(mut c, 0, 0, c.rv, c.rc, t)
        return
    }
    if k == NK_BINARY && g_n_i0[n] <= BOP_SHR {
        rp_const_expr(mut c, g_n_i1[n], depth + 1)
        let av = c.rv
        let ac = c.rc
        let at = c.rt
        rp_const_expr(mut c, g_n_i2[n], depth + 1)
        if at > RT_LIT || c.rt > RT_LIT { rp_opaque(mut c, RT_UNK); return }
        rp_arith(mut c, g_n_i0[n], av, ac, at, c.rv, c.rc, c.rt)
        return
    }
    if k == NK_PATH && g_rp_a[n] < -1 { rp_const_val(mut c, 0 - g_rp_a[n] - 2, depth + 1); return }
    rp_opaque(mut c, RT_UNK)
}

// Bind the parameters of `f` for clause evaluation. `args` is where the argument values of the
// call start in `c.astk` (3 entries each, receiver first when `self_arg`), or -1 to use the
// parameters' own current values (we are inside `f`).
fn rp_sub_params(mut c: RpCtx, f: i64, call: i64, self_arg: bool, args: i64) {
    rp_sub_clear(mut c)
    let n = ast_clen(f)
    var pi: i64 = 0
    var i: i64 = 0
    while i < n {
        let p = ast_child(f, i)
        if g_n_kind[p] != NK_PARAM { break }
        let uid: i64 = g_rp_a[p]
        let cls = rp_cls_of_uid(uid)
        let sym: i64 = g_n_sym0[p]
        if args < 0 {
            let li = rp_bound(mut c, p)
            if li >= 0 {
                if cls == RC_INT {
                    rp_read_val(mut c, li)
                    rp_sub_add(mut c, sym, c.rv, c.rc, c.rt)
                } else if (cls == RC_CONT || cls == RC_STR) && rp_read_len(mut c, li) {
                    rp_sub_add(mut c, sym, c.rv, c.rc, -1)
                }
            }
        } else {
            var node: i64 = -1
            var slot: i64 = -1
            if self_arg && pi == 0 { node = rp_strip(g_n_i0[call]); slot = 0 }
            else {
                let ai = if self_arg { pi - 1 } else { pi }
                if ai < ast_clen(call) {
                    node = rp_strip(g_n_i0[ast_child(call, ai)])
                    slot = pi
                }
            }
            if slot >= 0 {
                let q = args + slot * 3
                if cls == RC_INT {
                    let to = rp_ity_of_uid(uid)
                    if c.astk[q + 2] <= RT_UNK {
                        rp_convert(mut c, c.astk[q], c.astk[q + 1], c.astk[q + 2], to)
                        rp_sub_add(mut c, sym, c.rv, c.rc, c.rt)
                    }
                } else if cls == RC_CONT || cls == RC_STR {
                    let li = rp_local_opt(mut c, node)
                    if li >= 0 && rp_read_len(mut c, li) { rp_sub_add(mut c, sym, c.rv, c.rc, -1) }
                    else if node >= 0 && g_n_kind[node] == NK_ARRAY_LIT { rp_sub_add(mut c, sym, 0, ast_clen(node), -1) }
                    else {
                        let fl = rp_const_len(node)
                        if fl >= 0 { rp_sub_add(mut c, sym, 0, fl, -1) }
                    }
                }
            }
        }
        pi += 1
        i += 1
    }
}

// Is the (pure) clause expression `e` certainly `sense`? Runs with `sub_on` set.
fn rp_prove(mut c: RpCtx, e: i64, sense: bool) -> bool {
    if e < 0 || c.bad != 0 { return false }
    if c.dead != 0 { return true }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_BOOL { return (g_n_i0[e] != 0) == sense }
    if k == NK_UNARY && g_n_i0[e] == UOP_NOT { return rp_prove(mut c, g_n_i1[e], !sense) }
    if k == NK_BLOCK && ast_clen(e) == 0 { return rp_prove(mut c, g_n_i0[e], sense) }
    if k == NK_METHOD_CALL && g_n_sym0[e] == SYM_IS_EMPTY && g_rp_a[e] <= 0 {
        if !rp_len_of(mut c, g_n_i0[e]) { return false }
        let v = c.rv
        let kc = c.rc
        return if sense { rp_le(mut c, v, kc, 0, 0, 0) } else { rp_le(mut c, 0, 1, v, kc, 0) }
    }
    if k == NK_BINARY && g_rp_a[e] <= 0 {
        let op: i64 = g_n_i0[e]
        if (op == BOP_AND && sense) || (op == BOP_OR && !sense) {
            if !rp_prove(mut c, g_n_i1[e], sense) { return false }
            return rp_prove(mut c, g_n_i2[e], sense)
        }
        if op == BOP_AND || op == BOP_OR {
            if rp_prove(mut c, g_n_i1[e], sense) { return true }
            // a || b: b only has to hold when a does not
            let m = c.t_k.len()
            rp_cond(mut c, g_n_i1[e], !sense)
            let ok = rp_prove(mut c, g_n_i2[e], sense)
            rp_undo(mut c, m)
            c.dead = 0
            return ok
        }
        if op >= BOP_EQ && op <= BOP_GE {
            rp_eval(mut c, g_n_i1[e])
            let av = c.rv
            let ac = c.rc
            let at = c.rt
            rp_eval(mut c, g_n_i2[e])
            return rp_prove_cmp(mut c, if sense { op } else { rp_cmp_inv(op) }, av, ac, at, c.rv, c.rc, c.rt)
        }
    }
    false
}

// Number of elements of the `const` table that `n` names, -1 for anything else
fn rp_const_len(n: i64) -> i64 {
    if n < 0 || g_n_kind[n] != NK_PATH || g_rp_a[n] > -2 { return -1 }
    let decl = 0 - g_rp_a[n] - 2
    if g_n_kind[decl] != NK_CONST || g_n_i1[decl] < 0 || g_n_kind[g_n_i1[decl]] != NK_ARRAY_LIT { return -1 }
    ast_clen(g_n_i1[decl])
}

// Length of expression `n` when it names a tracked container / string (or a clause parameter)
fn rp_len_of(mut c: RpCtx, n0: i64) -> bool {
    let n = rp_strip(n0)
    if n < 0 || g_n_kind[n] != NK_PATH { return false }
    if c.sub_on != 0 { return rp_sub_find(mut c, g_n_sym0[n], true) }
    let fixed = rp_const_len(n)
    if fixed >= 0 { rp_res(mut c, 0, fixed, RT_I64); return true }
    rp_read_len(mut c, rp_local_opt(mut c, n))
}

fn rp_assume_clause(mut c: RpCtx, e: i64) {
    let so = c.sub_on
    c.sub_on = 1
    rp_cond(mut c, e, true)
    c.sub_on = so
}

fn rp_prove_clause(mut c: RpCtx, e: i64) -> bool {
    let so = c.sub_on
    c.sub_on = 1
    let r = rp_prove(mut c, e, true)
    c.sub_on = so
    r
}

// Predicate of refinement type node `rty` over the value (v + k): assume or prove it
fn rp_refine_bind(mut c: RpCtx, rty: i64, v: i64, k: i64, t: i64, lv: i64, lc: i64) {
    rp_sub_clear(mut c)
    let sym: i64 = g_n_sym0[rty]
    if t <= RT_UNK {
        rp_convert(mut c, v, k, t, rp_ty_rt(rty))
        rp_sub_add(mut c, sym, c.rv, c.rc, c.rt)
    }
    if lv >= 0 { rp_sub_add(mut c, sym, lv, lc, -1) }
}

fn rp_refine_assume(mut c: RpCtx, rty: i64, v: i64, k: i64, t: i64, lv: i64, lc: i64) {
    if rty < 0 || g_n_kind[rty] != NK_TY_REFINED || c.dead != 0 { return }
    // `rp_convert` may have produced a fresh value: then nothing is learned about `v`
    rp_refine_bind(mut c, rty, v, k, t, lv, lc)
    rp_assume_clause(mut c, g_n_i1[rty])
}

// ---------------------------------------------------------------------------
// Calls
// ---------------------------------------------------------------------------
fn rp_push_arg(mut c: RpCtx) {
    c.astk.push(c.rv)
    c.astk.push(c.rc)
    c.astk.push(c.rt)
}

// Evaluate the arguments of `n` in order. Afterwards re-check plain variables: a later argument
// may have changed an earlier one.
fn rp_eval_args(mut c: RpCtx, n: i64) -> i64 {
    let s = c.astk.len()
    let cnt = ast_clen(n)
    var i: i64 = 0
    while i < cnt {
        rp_eval(mut c, rp_strip(g_n_i0[ast_child(n, i)]))
        rp_push_arg(mut c)
        i += 1
    }
    i = 0
    while i < cnt {
        let li = rp_local_opt(mut c, rp_strip(g_n_i0[ast_child(n, i)]))
        if li >= 0 && rp_cls(c, li) == RC_INT && (c.env_v[li * 2] != c.astk[s + i * 3] || c.env_c[li * 2] != c.astk[s + i * 3 + 1]) {
            rp_opaque(mut c, c.bity[li])
            c.astk[s + i * 3] = c.rv
            c.astk[s + i * 3 + 1] = c.rc
        }
        i += 1
    }
    s
}

// Mirrors `rp_sc_args`: what the callee may do to the argument variables themselves
fn rp_arg_effects(mut c: RpCtx, n: i64, callee: i64, keep: bool) {
    let cnt = ast_clen(n)
    let es = callee < 0 && rp_elem_store(n)
    var i: i64 = 0
    while i < cnt {
        let arg = ast_child(n, i)
        let li = rp_local_opt(mut c, rp_strip(g_n_i0[arg]))
        if li >= 0 {
            let am: i64 = if es { PM_READ + 1 } else { g_rp_a[arg] }
            let md = if am == 0 { PM_MUT } else { am - 1 }
            if md == PM_MUT || md == PM_TAKE || rp_arg_may_resize(c, li, callee, keep) { rp_havoc(mut c, li) }
        }
        i += 1
    }
}

fn rp_call_result(mut c: RpCtx, f: i64) {
    let t = rp_ret_rt(f)
    c.ln_v = -1
    if t == RT_NEVER { c.dead = 1; rp_res(mut c, 0, 0, RT_OTHER); return }
    // Foreign code may leave garbage above a narrow result
    if f >= 0 && g_n_i2[f] < 0 && t <= RT_UNK {
        let v = rp_new(mut c, I64_MIN, I64_MAX)
        rp_res(mut c, v, 0, t)
        return
    }
    rp_opaque(mut c, t)
}

// Call of a Grace function whose arguments are on `astk` from `s`
fn rp_finish_call(mut c: RpCtx, n: i64, f: i64, self_arg: bool, self_li: i64, s: i64) {
    let scalar = rp_ret_scalar(f)
    if (g_rp_b[n] & RPB_REQ) != 0 {
        rp_sub_params(mut c, f, n, self_arg, s)
        var ok = true
        let fc = ast_clen(f)
        var i: i64 = 0
        while i < fc {
            let ch = ast_child(f, i)
            if g_n_kind[ch] == NK_CLAUSE_REQ && !rp_prove_clause(mut c, g_n_i0[ch]) { ok = false }
            i += 1
        }
        rp_log(mut c, n, 3, ok)
    }
    if self_li >= 0 {
        let p0 = if ast_clen(f) > 0 { ast_child(f, 0) } else { -1 }
        if p0 < 0 || g_n_kind[p0] != NK_PARAM || g_n_i0[p0] != PM_READ || rp_arg_may_resize(c, self_li, f, scalar) {
            rp_havoc(mut c, self_li)
        }
    }
    rp_arg_effects(mut c, n, f, scalar)
    rp_resize_shared(mut c, rp_call_lvl(mut c, n, f, self_arg, if g_n_kind[n] == NK_METHOD_CALL { rp_strip(g_n_i0[n]) } else { -1 }))
    rp_call_result(mut c, f)
    if c.dead == 0 && g_n_i2[f] >= 0 && g_n_i3[f] < 0 {
        let rty: i64 = g_rp_a[f] - 1
        let has_ens = (g_n_i0[f] & FN_HAS_ENS) != 0
        if has_ens || rty >= 0 {
            let v = c.rv
            let k = c.rc
            let t = c.rt
            let lv = rp_new(mut c, 0, RP_LENMAX)
            if has_ens {
                // Scalars changed through `mut` parameters have new values now
                rp_sub_params(mut c, f, n, self_arg, s)
                rp_sub_drop_mut(mut c, f)
                if t <= RT_UNK { rp_sub_add(mut c, RPS_RESULT, v, k, t) }
                rp_sub_add(mut c, RPS_RESULT, lv, 0, -1)
                let fc = ast_clen(f)
                var i: i64 = 0
                while i < fc {
                    let ch = ast_child(f, i)
                    if g_n_kind[ch] == NK_CLAUSE_ENS { rp_assume_clause(mut c, g_n_i0[ch]) }
                    i += 1
                }
            }
            rp_refine_assume(mut c, rty, v, k, t, lv, 0)
            rp_res(mut c, v, k, t)
            c.ln_v = lv
            c.ln_c = 0
        }
    }
    c.astk.set_len(s)
}

// Forget the values of parameters the callee may have changed
fn rp_sub_drop_mut(mut c: RpCtx, f: i64) {
    let n = ast_clen(f)
    var i: i64 = 0
    while i < n {
        let p = ast_child(f, i)
        if g_n_kind[p] != NK_PARAM { return }
        if g_n_i0[p] != PM_READ {
            var j: i64 = 0
            while j < c.sub_sym.len() {
                if c.sub_sym[j] == g_n_sym0[p] && c.sub_t[j] >= 0 {
                    c.sub_v[j] = rp_new(mut c, I64_MIN, I64_MAX)
                    c.sub_c[j] = 0
                }
                j += 1
            }
        }
        i += 1
    }
}

fn rp_eval_call(mut c: RpCtx, n: i64) {
    let a: i64 = g_rp_a[n]
    if rp_is_likely(n) { rp_eval(mut c, g_n_i0[ast_child(n, 0)]); return }
    if c.sub_on != 0 { rp_opaque(mut c, RT_UNK); return }
    if a == 0 {
        let cal: i64 = g_n_i0[n]
        if cal >= 0 && g_n_kind[cal] != NK_PATH { rp_eval(mut c, cal) }
    }
    let s = rp_eval_args(mut c, n)
    if c.dead != 0 { c.astk.set_len(s); return }
    if (g_rp_b[n] & RPB_BOUNDS) != 0 { rp_method_bounds(mut c, n, s) }
    if a > 0 { rp_finish_call(mut c, n, a - 1, false, -1, s); return }
    rp_arg_effects(mut c, n, -1, false)
    if a == 0 { rp_resize_shared(mut c, 2) }
    c.astk.set_len(s)
    c.ln_v = -1
    rp_opaque(mut c, RT_UNK)
}

// Bounds obligation carried by a call node
fn rp_method_bounds(mut c: RpCtx, n: i64, s: i64) {
    let b: i64 = g_rp_b[n]
    let w = (b >> 8) & 255
    let on_arg = (b & RPB_ARGBASE) != 0
    let base = if on_arg { if ast_clen(n) > 0 { g_n_i0[ast_child(n, 0)] } else { -1 } } else { g_n_i0[n] }
    let ix: i64 = if on_arg { 1 } else { 0 }
    var ok = false
    if ix < ast_clen(n) {
        let q = s + ix * 3
        ok = rp_bounds(mut c, base, c.astk[q], c.astk[q + 1], c.astk[q + 2], if w == 0 { 1 } else { w })
    }
    rp_log(mut c, ast_span_key(n), 1, ok)
}

// `v.len()` or `str.len(v)`
fn rp_len_base(n: i64) -> i64 {
    if ast_clen(n) > 0 { g_n_i0[ast_child(n, 0)] } else { g_n_i0[n] }
}

fn rp_eval_method(mut c: RpCtx, n: i64) {
    let r: i64 = g_n_i0[n]
    let m: i64 = g_n_sym0[n]
    let a: i64 = g_rp_a[n]
    let b: i64 = g_rp_b[n]
    if rp_is_likely(n) { rp_eval(mut c, g_n_i0[ast_child(n, 0)]); return }
    if (b & RPB_LEN) != 0 || (c.sub_on != 0 && m == SYM_LEN && a <= 0 && ast_clen(n) == 0) {
        let lb = rp_len_base(n)
        if rp_len_of(mut c, lb) { return }
        if c.sub_on == 0 { rp_eval_recv(mut c, lb) }
        rp_range_res(mut c, 0, RP_LENMAX, if c.sub_on != 0 { RT_UNK } else { RT_I64 })
        return
    }
    if c.sub_on != 0 { rp_opaque(mut c, RT_UNK); return }
    let cl = rp_intrin(n)
    if cl >= 0 {
        let s = rp_eval_args(mut c, n)
        if c.dead != 0 { c.astk.set_len(s); return }
        rp_arg_effects(mut c, n, -1, (cl & 3) == 0)
        rp_resize_shared(mut c, rp_intrin_lvl(mut c, n, cl))
        c.ln_v = -1
        c.astk.set_len(s)
        rp_opaque(mut c, rp_node_rt(n))
        return
    }
    let root = rp_strip(r)
    let ck = rp_ctor_kind(n)
    if ck != 0 {
        let s = rp_eval_args(mut c, n)
        c.ln_v = -1
        if ck == 1 { c.ln_v = 0; c.ln_c = 0 }
        else if ck == 2 && c.astk[s + 2] <= RT_LIT && c.astk[s + 2] != RT_U64 {
            let v: i64 = c.astk[s]
            let k: i64 = c.astk[s + 1]
            if rp_le(mut c, 0, 0, v, k, 0) { c.ln_v = v; c.ln_c = k }
        }
        rp_arg_effects(mut c, n, -1, false)
        c.astk.set_len(s)
        let v = rp_new(mut c, I64_MIN, I64_MAX)
        rp_res(mut c, v, 0, RT_OPAQUE)
        return
    }
    var li: i64 = -1
    var is_ns = false
    if root >= 0 && g_n_kind[root] == NK_PATH {
        if g_rp_a[root] == 0 { is_ns = true }
        else { li = rp_local(mut c, root); is_ns = li < 0 }
    }
    if a > 0 {
        let f = a - 1
        // `Type.f(x)` and `mod.f(x)` have no receiver argument; `x.f()` does
        let p0 = if ast_clen(f) > 0 { ast_child(f, 0) } else { -1 }
        let self_arg = (b & RPB_SELF) != 0 && p0 >= 0 && g_n_kind[p0] == NK_PARAM
        let s = c.astk.len()
        if self_arg {
            if li >= 0 { rp_read_val(mut c, li) } else { rp_eval_recv(mut c, root) }
            rp_push_arg(mut c)
        } else if !is_ns && li < 0 { rp_eval_recv(mut c, root) }
        let s2 = rp_eval_args(mut c, n)
        if c.dead != 0 { c.astk.set_len(s); return }
        if self_arg && li >= 0 && rp_cls(c, li) == RC_INT && (c.env_v[li * 2] != c.astk[s] || c.env_c[li * 2] != c.astk[s + 1]) {
            rp_opaque(mut c, c.bity[li])
            c.astk[s] = c.rv
            c.astk[s + 1] = c.rc
        }
        if (b & RPB_BOUNDS) != 0 { rp_method_bounds(mut c, n, s2) }
        rp_finish_call(mut c, n, f, self_arg, li, s)
        return
    }
    if li < 0 && !is_ns { rp_eval_recv(mut c, root) }
    let s = rp_eval_args(mut c, n)
    if c.dead != 0 { c.astk.set_len(s); return }
    if (b & RPB_BOUNDS) != 0 { rp_method_bounds(mut c, n, s) }
    rp_arg_effects(mut c, n, -1, rp_b_keeps(n))
    c.ln_v = -1
    if (b & RPB_CONT) != 0 {
        let cat = rp_mcat(m)
        if li >= 0 && rp_read_len(mut c, li) {
            let ov = c.rv
            let ok = c.rc
            if cat > 0 {
                if !rp_exclusive(c, li) { rp_resize_shared(mut c, cat) }
                let sl = li * 2 + 1
                if m == SYM_PUSH || m == RPS_PUSH_BYTE {
                    rp_offset(mut c, ov, ok, 1, RT_I64)
                    rp_set_env(mut c, sl, c.rv, c.rc)
                } else if cat == 1 {
                    let nv = rp_new(mut c, 0, RP_LENMAX)
                    rp_assume_le(mut c, ov, ok, nv, 0, 0)
                    rp_set_env(mut c, sl, nv, 0)
                } else if m == SYM_CLEAR { rp_set_env(mut c, sl, 0, 0) }
                else if m == SYM_POP {
                    if rp_le(mut c, 0, 1, ov, ok, 0) { rp_set_env(mut c, sl, ov, ok - 1) }
                    else {
                        let nv = rp_new(mut c, 0, RP_LENMAX)
                        rp_assume_le(mut c, nv, 0, ov, ok, 0)
                        rp_assume_le(mut c, ov, ok, nv, 0, 1)
                        rp_set_env(mut c, sl, nv, 0)
                    }
                } else { rp_set_env(mut c, sl, rp_new(mut c, 0, RP_LENMAX), 0) }
            }
        } else if cat > 0 {
            if li >= 0 { rp_havoc(mut c, li) }
            if !rp_f_owned(root) { rp_resize_shared(mut c, cat) }
        }
        if cat == 2 && rp_has_fn_arg(mut c, n) { rp_resize_shared(mut c, 2) }
        c.astk.set_len(s)
        rp_opaque(mut c, rp_node_rt(n))
        return
    }
    if (b & RPB_OTHER) != 0 {
        if li >= 0 && (sym_flags(m) & (SYMF_MUTATING_MTH | SYMF_SHRINKING_MTH)) != 0 { rp_havoc(mut c, li) }
        c.astk.set_len(s)
        rp_opaque(mut c, RT_UNK)
        return
    }
    if li >= 0 && a == 0 && rp_unk_lvl(m) > 0 { rp_havoc(mut c, li) }
    if a == 0 && !rp_f_owned(root) { rp_resize_shared(mut c, rp_unk_lvl(m)) }
    c.astk.set_len(s)
    rp_opaque(mut c, rp_node_rt(n))
}

// A receiver / base expression: plain names and module paths have no effects of their own
fn rp_eval_recv(mut c: RpCtx, n0: i64) {
    let n = rp_strip(n0)
    if n < 0 || g_n_kind[n] == NK_PATH { return }
    rp_eval(mut c, n)
}

// Element / field type stamped on the node, if the checker was certain
fn rp_node_rt(n: i64) -> i64 {
    let t = (g_rp_b[n] >> RPB_ETY_SHIFT) & 15
    if t == 0 { RT_UNK } else { t - 1 }
}

// ---------------------------------------------------------------------------
// Conditions
// ---------------------------------------------------------------------------
// Evaluate `n` and continue only with the executions where it is `sense`
fn rp_cond(mut c: RpCtx, n: i64, sense: bool) {
    if n < 0 || c.dead != 0 || c.bad != 0 { return }
    let k: i64 = g_n_kind[n]
    if rp_is_likely(n) { rp_cond(mut c, g_n_i0[ast_child(n, 0)], sense); return }
    if k == NK_LIT_BOOL { if (g_n_i0[n] != 0) != sense { c.dead = 1 }; return }
    if k == NK_UNARY && g_n_i0[n] == UOP_NOT { rp_cond(mut c, g_n_i1[n], !sense); return }
    if k == NK_BLOCK && ast_clen(n) == 0 && g_n_i0[n] >= 0 { rp_cond(mut c, g_n_i0[n], sense); return }
    if k == NK_METHOD_CALL && g_n_sym0[n] == SYM_IS_EMPTY && g_rp_a[n] <= 0 && ((g_rp_b[n] & (RPB_CONT | RPB_OTHER)) != 0 || c.sub_on != 0) {
        if rp_len_of(mut c, g_n_i0[n]) {
            let v = c.rv
            let kc = c.rc
            if sense { rp_assume_le(mut c, v, kc, 0, 0, 0) } else { rp_assume_le(mut c, 0, 1, v, kc, 0) }
            return
        }
    }
    if k == NK_BINARY && g_rp_a[n] <= 0 {
        let op: i64 = g_n_i0[n]
        if op == BOP_AND || op == BOP_OR {
            let all = (op == BOP_AND) == sense
            if all {
                rp_cond(mut c, g_n_i1[n], sense)
                rp_cond(mut c, g_n_i2[n], sense)
                return
            }
            let m = c.t_k.len()
            let b0 = c.br_s.len()
            let vb = c.nv
            rp_cond(mut c, g_n_i1[n], sense)
            if c.dead == 0 { rp_save(mut c, m) }
            rp_undo(mut c, m)
            c.dead = 0
            rp_cond(mut c, g_n_i1[n], !sense)
            rp_cond(mut c, g_n_i2[n], sense)
            if c.dead == 0 { rp_save(mut c, m) }
            rp_undo(mut c, m)
            rp_join(mut c, m, b0, vb)
            return
        }
        if op >= BOP_EQ && op <= BOP_GE {
            rp_operands(mut c, n)
            if c.dead != 0 { return }
            let s = c.astk.len() - 6
            let av: i64 = c.astk[s]
            let ac: i64 = c.astk[s + 1]
            let at: i64 = c.astk[s + 2]
            let bv: i64 = c.astk[s + 3]
            let bc: i64 = c.astk[s + 4]
            let bt: i64 = c.astk[s + 5]
            c.astk.set_len(s)
            rp_assume_cmp(mut c, if sense { op } else { rp_cmp_inv(op) }, av, ac, at, bv, bc, bt)
            return
        }
    }
    rp_eval(mut c, n)
}

// Evaluate both operands left to right and leave (v, c, t) twice on `astk`
// (nothing is pushed when evaluation cannot complete)
fn rp_operands(mut c: RpCtx, n: i64) {
    let l: i64 = g_n_i1[n]
    rp_eval(mut c, l)
    if c.dead != 0 { return }
    rp_push_arg(mut c)
    rp_eval(mut c, g_n_i2[n])
    if c.dead != 0 { c.astk.set_len(c.astk.len() - 3); return }
    let s = c.astk.len() - 3
    rp_push_arg(mut c)
    // The right operand changed the left one: do not guess which value is used
    if c.sub_on == 0 {
        let li = rp_local_opt(mut c, l)
        if li >= 0 && rp_cls(c, li) == RC_INT && (c.env_v[li * 2] != c.astk[s] || c.env_c[li * 2] != c.astk[s + 1]) {
            rp_opaque(mut c, c.bity[li])
            c.astk[s] = c.rv
            c.astk[s + 1] = c.rc
        }
    }
}

// ---------------------------------------------------------------------------
// Loops
// ---------------------------------------------------------------------------
fn rp_add_cand(mut c: RpCtx, k: i64, s: i64, t: i64, w: i64, cs: i64) {
    if !rp_small(w) && k != CK_NZ { return }
    var i = cs
    while i < c.cd_k.len() {
        if c.cd_k[i] == k && c.cd_s[i] == s && c.cd_t[i] == t && c.cd_w[i] == w { return }
        i += 1
    }
    c.cd_k.push(k)
    c.cd_s.push(s)
    c.cd_t.push(t)
    c.cd_w.push(w)
    c.cd_on.push(1)
}

fn rp_cand_holds(mut c: RpCtx, i: i64) -> bool {
    let s: i64 = c.cd_s[i]
    let v: i64 = c.env_v[s]
    if v < 0 { return false }
    let kc: i64 = c.env_c[s]
    let k: i64 = c.cd_k[i]
    let w: i64 = c.cd_w[i]
    if k == CK_GE { return rp_le(mut c, 0, w, v, kc, 0) }
    if k == CK_LE { return rp_le(mut c, v, kc, 0, w, 0) }
    if k == CK_LEV { return rp_le(mut c, v, kc, c.cd_t[i], 0, w) }
    if k == CK_GEV { return rp_le(mut c, c.cd_t[i], 0, v, kc, w) }
    if k == CK_NZ { return rp_nonzero(mut c, v, kc) }
    let t: i64 = c.cd_t[i]
    if c.env_v[t] < 0 { return false }
    rp_le(mut c, v, kc, c.env_v[t], c.env_c[t], w)
}

fn rp_cand_assume(mut c: RpCtx, i: i64) {
    let v: i64 = c.env_v[c.cd_s[i]]
    let k: i64 = c.cd_k[i]
    let w: i64 = c.cd_w[i]
    if k == CK_GE { rp_assume_le(mut c, 0, w, v, 0, 0) }
    else if k == CK_LE { rp_assume_le(mut c, v, 0, 0, w, 0) }
    else if k == CK_LEV { rp_assume_le(mut c, v, 0, c.cd_t[i], 0, w) }
    else if k == CK_GEV { rp_assume_le(mut c, c.cd_t[i], 0, v, 0, w) }
    else if k == CK_NZ { rp_set_fl(mut c, v, RPF_NZ) }
    else { rp_assume_le(mut c, v, 0, c.env_v[c.cd_t[i]], 0, w) }
}

// `local`, `local.len()`, a constant, or one of those +/- a literal: (slot or -1, constant)
fn rp_atom_term(mut c: RpCtx, n: i64) -> bool {
    if n < 0 { return false }
    let k: i64 = g_n_kind[n]
    if k == NK_LIT_INT { c.rv = -1; c.rc = g_n_i0[n]; return rp_small(c.rc) }
    if k == NK_LIT_BYTE || k == NK_LIT_CHAR { c.rv = -1; c.rc = g_n_i0[n]; return true }
    if k == NK_PATH {
        if g_rp_a[n] < -1 {
            rp_const_val(mut c, 0 - g_rp_a[n] - 2, 0)
            if c.rv != 0 || !rp_small(c.rc) { return false }
            c.rv = -1
            return true
        }
        let i = rp_local_opt(mut c, n)
        if i < 0 || rp_cls(c, i) != RC_INT || (c.bf[i] & RBF_VOL) != 0 { return false }
        c.rv = i * 2
        c.rc = 0
        return true
    }
    if k == NK_METHOD_CALL && (g_rp_b[n] & RPB_LEN) != 0 {
        let i = rp_local_opt(mut c, rp_strip(rp_len_base(n)))
        if i < 0 || (c.bf[i] & RBF_VOL) != 0 || (rp_cls(c, i) != RC_CONT && rp_cls(c, i) != RC_STR) { return false }
        c.rv = i * 2 + 1
        c.rc = 0
        return true
    }
    if k == NK_BINARY && g_rp_a[n] <= 0 && (g_n_i0[n] == BOP_ADD || g_n_i0[n] == BOP_SUB) {
        if !rp_atom_term(mut c, g_n_i2[n]) || c.rv >= 0 { return false }
        let kc = if g_n_i0[n] == BOP_ADD { c.rc } else { 0 - c.rc }
        if !rp_atom_term(mut c, g_n_i1[n]) || c.rv < 0 { return false }
        c.rc = c.rc + kc
        return rp_small(c.rc)
    }
    false
}

// Collect comparisons between simple terms: (slot, const, slot, const) onto `c.astk`
fn rp_atoms(mut c: RpCtx, n: i64, depth: i64) {
    if n < 0 || depth > 24 || c.astk.len() > 4096 { return }
    let k: i64 = g_n_kind[n]
    if k == NK_BINARY {
        let op: i64 = g_n_i0[n]
        if op == BOP_AND || op == BOP_OR { rp_atoms(mut c, g_n_i1[n], depth + 1); rp_atoms(mut c, g_n_i2[n], depth + 1); return }
        if op < BOP_EQ || op > BOP_GE || g_rp_a[n] > 0 { return }
        if !rp_atom_term(mut c, g_n_i1[n]) { return }
        let s = c.rv
        let kc = c.rc
        if !rp_atom_term(mut c, g_n_i2[n]) || (s < 0 && c.rv < 0) { return }
        c.astk.push(s)
        c.astk.push(kc)
        c.astk.push(c.rv)
        c.astk.push(c.rc)
        return
    }
    if k == NK_UNARY { rp_atoms(mut c, g_n_i1[n], depth + 1); return }
    if k == NK_BLOCK {
        let cnt = ast_clen(n)
        var i: i64 = 0
        while i < cnt { rp_atoms(mut c, ast_child(n, i), depth + 1); i += 1 }
        rp_atoms(mut c, g_n_i0[n], depth + 1)
        return
    }
    if k == NK_STMT_EXPR || k == NK_LOOP || k == NK_STMT_CHECK || k == NK_STMT_ASSERT { rp_atoms(mut c, g_n_i0[n], depth + 1); return }
    if k == NK_IF {
        rp_atoms(mut c, g_n_i0[n], depth + 1)
        rp_atoms(mut c, g_n_i1[n], depth + 1)
        rp_atoms(mut c, g_n_i2[n], depth + 1)
        return
    }
    if k == NK_WHILE { rp_atoms(mut c, g_n_i0[n], depth + 1); rp_atoms(mut c, g_n_i1[n], depth + 1); return }
    if k == NK_FOR { rp_atoms(mut c, g_n_i1[n], depth + 1); return }
    if (k == NK_CALL || k == NK_METHOD_CALL) && rp_is_likely(n) { rp_atoms(mut c, g_n_i0[ast_child(n, 0)], depth + 1) }
}

// Candidate  (slot a) + ac <= (slot b) + bc + w ; slot -1 is the constant 0
fn rp_cand_diff(mut c: RpCtx, a: i64, ac: i64, b: i64, bc: i64, w0: i64, st: i64, cs: i64) {
    let w = bc - ac + w0
    if a == b { return }
    let am = a >= 0 && c.sc_mark[a] == st
    let bm = b >= 0 && c.sc_mark[b] == st
    if am && bm { rp_add_cand(mut c, CK_SS, a, b, w, cs); return }
    if am {
        if b < 0 { rp_add_cand(mut c, CK_LE, a, 0, w, cs) }
        else if c.env_v[b] >= 0 {
            // `b` may be below the start value, but whatever bounds it bounds `a` after a step
            let h = sadd(rp_hi(mut c, c.env_v[b]), c.env_c[b])
            if h < RP_INF { rp_add_cand(mut c, CK_LE, a, 0, h, cs) }
        }
        if b >= 0 && c.env_v[b] >= 0 && rp_small(c.env_c[b]) { rp_add_cand(mut c, CK_LEV, a, c.env_v[b], w + c.env_c[b], cs) }
        return
    }
    if bm {
        if a < 0 { rp_add_cand(mut c, CK_GE, b, 0, 0 - w, cs) }
        else if c.env_v[a] >= 0 && rp_small(c.env_c[a]) { rp_add_cand(mut c, CK_GEV, b, c.env_v[a], w - c.env_c[a], cs) }
    }
}

fn rp_ensure_slot(mut c: RpCtx, s: i64) {
    if s >= 0 && c.env_v[s] < 0 && (c.bf[s >> 1] & RBF_VOL) == 0 { rp_set_env(mut c, s, rp_slot_new(mut c, s), 0) }
}

// End of an iteration: step the hidden counter and drop every candidate that is not preserved
fn rp_back_edge(mut c: RpCtx) {
    let f = c.lf_m0.len() - 1
    let inc: i64 = c.lf_inc[f]
    if inc >= 0 && c.env_v[inc] >= 0 {
        let v: i64 = c.env_v[inc]
        let kc: i64 = c.env_c[inc]
        if sadd(rp_hi(mut c, v), kc) < I64_MAX && kc < RP_INF { rp_set_env(mut c, inc, v, kc + 1) }
        else { rp_set_env(mut c, inc, rp_new(mut c, I64_MIN, I64_MAX), 0) }
    }
    var i: i64 = c.lf_cs[f]
    let e: i64 = c.lf_ce[f]
    while i < e {
        if c.cd_on[i] == 1 && !rp_cand_holds(mut c, i) {
            c.cd_on[i] = 2
            c.lf_chg[f] = 1
        }
        i += 1
    }
}

// An enclosing loop visits us once per round, each time knowing less than before. What failed
// once will fail again: remembering it saves rounds here, and only ever costs precision.
fn rp_note_refuted(mut c: RpCtx, info: i64, cs: i64, ce: i64) {
    var i = cs
    while i < ce && c.rf_k.len() < 4096 {
        if c.cd_on[i] == 2 {
            let k: i64 = c.cd_k[i]
            c.rf_lp.push(info)
            c.rf_k.push(k)
            c.rf_s.push(c.cd_s[i])
            c.rf_t.push(if k == CK_LEV || k == CK_GEV { -1 } else { c.cd_t[i] })
            c.rf_w.push(c.cd_w[i])
        }
        i += 1
    }
}

fn rp_skip_refuted(mut c: RpCtx, info: i64, cs: i64) {
    var j: i64 = 0
    while j < c.rf_k.len() {
        if c.rf_lp[j] == info {
            let k: i64 = c.rf_k[j]
            let t: i64 = c.rf_t[j]
            var i = cs
            while i < c.cd_k.len() {
                if c.cd_k[i] == k && c.cd_s[i] == c.rf_s[j] && c.cd_w[i] == c.rf_w[j] && (t < 0 || c.cd_t[i] == t) { c.cd_on[i] = 0 }
                i += 1
            }
        }
        j += 1
    }
}

fn rp_loop(mut c: RpCtx, n: i64) {
    let kind: i64 = g_n_kind[n]
    let info = rp_loop_info(mut c, n)
    var cond: i64 = -1
    var body: i64 = -1
    var fs: i64 = -1
    var has_range = false
    var hv: i64 = 0
    var hc: i64 = 0
    var incl = false
    if kind == NK_WHILE { cond = g_n_i0[n]; body = g_n_i1[n] }
    else if kind == NK_LOOP { body = g_n_i0[n] }
    else {
        body = g_n_i1[n]
        let it: i64 = g_n_i0[n]
        let bi = rp_bound(mut c, n)
        if it >= 0 && g_n_kind[it] == NK_RANGE {
            has_range = true
            incl = g_n_i2[it] != 0
            let sl = rp_local_opt(mut c, g_n_i0[it])
            rp_eval(mut c, g_n_i0[it])
            var sv = c.rv
            var sc = c.rc
            let stt = c.rt
            rp_eval(mut c, g_n_i1[it])
            hv = c.rv
            hc = c.rc
            if c.rt > RT_LIT && c.rt != RT_UNK { hv = rp_new(mut c, I64_MIN, I64_MAX); hc = 0 }
            if stt > RT_LIT && stt != RT_UNK { sv = rp_new(mut c, I64_MIN, I64_MAX); sc = 0 }
            if sl >= 0 && (c.env_v[sl * 2] != sv || c.env_c[sl * 2] != sc) { sv = rp_new(mut c, I64_MIN, I64_MAX); sc = 0 }
            if bi >= 0 && rp_cls(c, bi) == RC_INT && (c.bf[bi] & RBF_VOL) == 0 && c.bity[bi] == RT_I64 {
                fs = bi * 2
                rp_set_env(mut c, fs, sv, sc)
            }
        } else { rp_eval(mut c, it) }
        if c.dead != 0 || c.bad != 0 { return }
    }
    let lvl: i64 = c.lp_lvl[info]
    let quick = c.steps > RP_MAX_STEPS

    // Read everything the comparisons in the loop talk about, so that the facts about those
    // variables survive the loop entry.
    if !quick && c.lp_as[info] < 0 {
        let a0 = c.astk.len()
        rp_atoms(mut c, n, 0)
        c.lp_as[info] = c.ca.len()
        var i = a0
        while i < c.astk.len() { c.ca.push(c.astk[i]); i += 1 }
        c.lp_ae[info] = c.ca.len()
        c.astk.set_len(a0)
    }
    let a0: i64 = c.lp_as[info]
    let ae: i64 = c.lp_ae[info]
    if !quick {
        var i = a0
        while i + 3 < ae {
            rp_ensure_slot(mut c, c.ca[i])
            rp_ensure_slot(mut c, c.ca[i + 2])
            i += 4
        }
    }
    // Loop-carried slots
    c.sc_stamp += 1
    let st = c.sc_stamp
    var ps = Vec[i64].with_capacity(16)
    if fs >= 0 { ps.push(fs); c.sc_mark[fs] = st }
    var i: i64 = c.lp_s[info]
    while i < c.lp_e[info] {
        let s: i64 = c.at[i]
        if c.env_v[s] >= 0 && c.sc_mark[s] != st { c.sc_mark[s] = st; ps.push(s) }
        i += 1
    }
    let named = ps.len()
    if lvl > 0 {
        i = 0
        while i < c.shared.len() {
            let s = c.shared[i] * 2 + 1
            if c.env_v[s] >= 0 && c.sc_mark[s] != st { c.sc_mark[s] = st; ps.push(s) }
            i += 1
        }
    }
    let np = ps.len()
    let ncand = if lvl == 1 { np } else { named }
    // Candidate invariants: whatever already holds on entry and has a chance to be preserved
    let cs = c.cd_k.len()
    if !quick {
        i = 0
        while i < ncand && i < 24 {
            let s: i64 = ps[i]
            let v: i64 = c.env_v[s]
            let kc: i64 = c.env_c[s]
            let l = sadd(rp_lo(mut c, v), kc)
            let h = sadd(rp_hi(mut c, v), kc)
            if l > rt_lo(RT_I64) { rp_add_cand(mut c, CK_GE, s, 0, l, cs) }
            if l > 0 && rp_small(l) { rp_add_cand(mut c, CK_GE, s, 0, 0, cs) }
            if h < I64_MAX { rp_add_cand(mut c, CK_LE, s, 0, h, cs) }
            if v != 0 && rp_small(kc) {
                rp_add_cand(mut c, CK_GEV, s, v, 0 - kc, cs)
                rp_add_cand(mut c, CK_LEV, s, v, kc, cs)
            }
            if l <= 0 && rp_nonzero(mut c, v, kc) { rp_add_cand(mut c, CK_NZ, s, 0, 0, cs) }
            i += 1
        }
        i = a0
        while i + 3 < ae && c.cd_k.len() - cs < 72 {
            let a: i64 = c.ca[i]
            let ac: i64 = c.ca[i + 1]
            let b: i64 = c.ca[i + 2]
            let bc: i64 = c.ca[i + 3]
            var w: i64 = -1
            while w <= 1 {
                rp_cand_diff(mut c, a, ac, b, bc, w, st, cs)
                rp_cand_diff(mut c, b, bc, a, ac, w, st, cs)
                w += 1
            }
            if ac != 0 || bc != 0 {
                // `while i + 4 <= n`: also try plain `i <= n` / `n <= i`
                rp_cand_diff(mut c, a, 0, b, 0, 0, st, cs)
                rp_cand_diff(mut c, b, 0, a, 0, 0, st, cs)
            }
            i += 4
        }
        if fs >= 0 {
            // i <= hi once the range is known not to start beyond its end
            if rp_small(hc) { rp_add_cand(mut c, if hv == 0 { CK_LE } else { CK_LEV }, fs, hv, if incl { hc + 1 } else { hc }, cs) }
        }
        i = 0
        while i < ncand && i < 6 {
            var j: i64 = 0
            while j < ncand && j < 6 {
                if i != j && rp_small(c.env_c[ps[i]]) && rp_small(c.env_c[ps[j]]) {
                    let d = rp_dist(mut c, c.env_v[ps[i]], c.env_v[ps[j]])
                    if d < RP_INF && rp_small(d + c.env_c[ps[i]] - c.env_c[ps[j]]) {
                        rp_add_cand(mut c, CK_SS, ps[i], ps[j], d + c.env_c[ps[i]] - c.env_c[ps[j]], cs)
                    }
                }
                j += 1
            }
            i += 1
        }
        i = cs
        while i < c.cd_k.len() {
            if !rp_cand_holds(mut c, i) { c.cd_on[i] = 0 }
            i += 1
        }
        rp_skip_refuted(mut c, info, cs)
    }
    let ce = c.cd_k.len()
    var pv = Vec[i64].with_capacity(np)
    i = 0
    while i < np { pv.push(rp_slot_new(mut c, ps[i])); i += 1 }

    let me = c.t_k.len()
    let vb = c.nv
    let b0 = c.br_s.len()
    let bb0 = c.bb_s.len()
    let lg0 = c.lg_key.len()
    let f = c.lf_m0.len()
    c.lf_m0.push(me)
    c.lf_cs.push(cs)
    c.lf_ce.push(ce)
    c.lf_chg.push(0)
    c.lf_brk.push(0)
    c.lf_over.push(0)
    c.lf_inc.push(fs)
    var round: i64 = 0
    while true {
        rp_undo(mut c, me)
        c.dead = 0
        c.lg_key.set_len(lg0)
        c.lg_kind.set_len(lg0)
        c.lg_ok.set_len(lg0)
        rp_drop_breaks(mut c, bb0)
        c.lf_chg[f] = 0
        c.lf_brk[f] = 0
        c.lf_over[f] = 0
        i = 0
        while i < np { rp_set_env(mut c, ps[i], pv[i], 0); i += 1 }
        i = cs
        while i < ce {
            if c.cd_on[i] == 1 { rp_cand_assume(mut c, i) }
            i += 1
        }
        // The head state is reachable: the loop was entered, so it cannot be contradictory
        c.lf_m0[f] = c.t_k.len()
        if cond >= 0 { rp_cond(mut c, cond, true) }
        else if fs >= 0 { rp_assume_le(mut c, c.env_v[fs], 0, hv, hc, if incl { 0 } else { -1 }) }
        if c.dead == 0 { rp_eval(mut c, body) }
        if c.dead == 0 { rp_back_edge(mut c) }
        if c.bad != 0 { break }
        if c.lf_chg[f] == 0 { break }
        round += 1
        if round >= 5 {
            i = cs
            while i < ce { c.cd_on[i] = 0; i += 1 }
        }
    }
    if !quick && round > 0 && c.lf_m0.len() > 1 { rp_note_refuted(mut c, info, cs, ce) }
    let m0: i64 = c.lf_m0[f]
    rp_undo(mut c, m0)
    c.dead = 0
    let over = c.lf_over[f] != 0
    c.lf_m0.set_len(f)
    c.lf_cs.set_len(f)
    c.lf_ce.set_len(f)
    c.lf_chg.set_len(f)
    c.lf_brk.set_len(f)
    c.lf_over.set_len(f)
    c.lf_inc.set_len(f)
    c.cd_k.set_len(cs)
    c.cd_s.set_len(cs)
    c.cd_t.set_len(cs)
    c.cd_w.set_len(cs)
    c.cd_on.set_len(cs)
    if c.bad != 0 { return }
    // Normal exit
    if kind != NK_LOOP {
        if cond >= 0 { rp_cond(mut c, cond, false) }
        else if fs >= 0 && sadd(rp_hi(mut c, hv), hc) < I64_MAX {
            rp_assume_le(mut c, hv, hc, c.env_v[fs], 0, if incl { -1 } else { 0 })
        }
        if c.dead == 0 { rp_save(mut c, m0) }
        rp_undo(mut c, m0)
        c.dead = 0
    }
    if over {
        // Too many `break`s to follow one by one
        i = 0
        while i < np { rp_set_env(mut c, ps[i], rp_slot_new(mut c, ps[i]), 0); i += 1 }
        rp_save(mut c, m0)
        rp_undo(mut c, m0)
    }
    rp_take_breaks(mut c, bb0)
    rp_join(mut c, m0, b0, vb)
    c.ln_v = -1
}

// `break` branches live on their own stack: they are joined by the loop, not by the `if`
// statements they are nested in.
fn rp_save_break(mut c: RpCtx) {
    let f = c.lf_m0.len() - 1
    if c.lf_brk[f] >= 12 { c.lf_over[f] = 1; return }
    c.lf_brk[f] = c.lf_brk[f] + 1
    let b = c.br_s.len()
    rp_save(mut c, c.lf_m0[f])
    c.bb_s.push(c.bs_k.len())
    var i: i64 = c.br_s[b]
    while i < c.br_e[b] {
        c.bs_k.push(c.s_k[i])
        c.bs_i.push(c.s_i[i])
        c.bs_x.push(c.s_x[i])
        c.bs_y.push(c.s_y[i])
        i += 1
    }
    c.bb_e.push(c.bs_k.len())
    rp_drop_branches(mut c, b)
}

fn rp_drop_breaks(mut c: RpCtx, bb0: i64) {
    if c.bb_s.len() <= bb0 { return }
    let s: i64 = c.bb_s[bb0]
    c.bb_s.set_len(bb0)
    c.bb_e.set_len(bb0)
    c.bs_k.set_len(s)
    c.bs_i.set_len(s)
    c.bs_x.set_len(s)
    c.bs_y.set_len(s)
}

fn rp_take_breaks(mut c: RpCtx, bb0: i64) {
    var b = bb0
    while b < c.bb_s.len() {
        c.br_s.push(c.s_k.len())
        var i: i64 = c.bb_s[b]
        while i < c.bb_e[b] {
            c.s_k.push(c.bs_k[i])
            c.s_i.push(c.bs_i[i])
            c.s_x.push(c.bs_x[i])
            c.s_y.push(c.bs_y[i])
            i += 1
        }
        c.br_e.push(c.s_k.len())
        b += 1
    }
    rp_drop_breaks(mut c, bb0)
}

// ---------------------------------------------------------------------------
// Statements and expressions
// ---------------------------------------------------------------------------
fn rp_ps_alloc(mut c: RpCtx) -> i64 {
    if c.pseudo >= RP_PSEUDO { return -1 }
    let s = c.nslot + c.pseudo
    c.pseudo += 1
    rp_set_env(mut c, s, -1, 0)
    s
}

// Remember the value of a finished branch
fn rp_ps_put(mut c: RpCtx, s: i64) {
    if s < 0 { return }
    if c.rt <= RT_UNK { rp_set_env(mut c, s, c.rv, c.rc) }
}

fn rp_ty_merge(a: i64, b0: i64) -> i64 {
    let b = if b0 == RT_LIT { RT_I64 } else { b0 }
    if a == RT_NEVER { return b }
    if a == b { a } else { RT_UNK }
}

fn rp_ps_take(mut c: RpCtx, s: i64, t: i64) {
    let tt = if t == RT_NEVER { RT_UNK } else { t }
    if s >= 0 {
        c.pseudo = s - c.nslot
        if c.dead == 0 && tt <= RT_UNK && c.env_v[s] >= 0 {
            rp_res(mut c, c.env_v[s], c.env_c[s], tt)
            return
        }
    }
    // Values from different branches may be anything once their types differ
    let v = rp_new(mut c, if tt <= RT_UNK { rt_lo(tt) } else { I64_MIN }, if tt <= RT_UNK { rt_hi(tt) } else { I64_MAX })
    rp_res(mut c, v, 0, tt)
}

fn rp_if(mut c: RpCtx, n: i64, tl: i64) {
    let els: i64 = g_n_i2[n]
    let ps = rp_ps_alloc(mut c)
    let m = c.t_k.len()
    let b0 = c.br_s.len()
    let vb = c.nv
    var t = RT_NEVER
    rp_cond(mut c, g_n_i0[n], true)
    if c.dead == 0 {
        c.tl = tl
        rp_eval(mut c, g_n_i1[n])
        c.tl = 0
        if c.dead == 0 {
            t = rp_ty_merge(t, c.rt)
            rp_ps_put(mut c, ps)
            rp_save(mut c, m)
        }
    }
    rp_undo(mut c, m)
    c.dead = 0
    rp_cond(mut c, g_n_i0[n], false)
    if c.dead == 0 {
        if els >= 0 {
            c.tl = tl
            rp_eval(mut c, els)
            c.tl = 0
            if c.dead == 0 {
                t = rp_ty_merge(t, c.rt)
                rp_ps_put(mut c, ps)
            }
        } else {
            t = RT_OTHER
            if tl != 0 { rp_opaque(mut c, RT_OTHER); rp_check_ens(mut c) }
        }
        if c.dead == 0 { rp_save(mut c, m) }
    }
    rp_undo(mut c, m)
    rp_join(mut c, m, b0, vb)
    rp_ps_take(mut c, ps, t)
    c.ln_v = -1
}

// 1 = always matches, 2 = names an enum variant somewhere (the checker demands exhaustiveness)
fn rp_pat_kind(p: i64) -> i64 {
    if p < 0 { return 0 }
    let k: i64 = g_n_kind[p]
    if k == NK_PAT_WILD || k == NK_PAT_IDENT { return 1 }
    if k == NK_PAT_VARIANT { return 2 }
    if k == NK_PAT_OR {
        var r: i64 = 0
        var i: i64 = 0
        while i < ast_clen(p) {
            let x = rp_pat_kind(ast_child(p, i))
            if x == 1 { return 1 }
            if x > r { r = x }
            i += 1
        }
        return r
    }
    0
}

fn rp_match(mut c: RpCtx, n: i64, tl: i64) {
    let scr: i64 = g_n_i0[n]
    rp_eval(mut c, scr)
    if c.dead != 0 { return }
    var sv = c.rv
    var sc = c.rc
    let stt = c.rt
    let cnt = ast_clen(n)
    // A guard that fails still had its side effects: account for all of them up front
    var i: i64 = 0
    while i < cnt {
        let g: i64 = g_n_i1[ast_child(n, i)]
        if g >= 0 { rp_havoc_collected(mut c, g) }
        i += 1
    }
    let ps = rp_ps_alloc(mut c)
    let m = c.t_k.len()
    let b0 = c.br_s.len()
    let vb = c.nv
    var t = RT_NEVER
    var all = false
    i = 0
    while i < cnt {
        let arm = ast_child(n, i)
        let pat: i64 = g_n_i0[arm]
        let guard: i64 = g_n_i1[arm]
        let pk = rp_pat_kind(pat)
        if (pk == 1 && guard < 0) || pk == 2 { all = true }
        if pat >= 0 && g_n_kind[pat] == NK_PAT_LIT && stt <= RT_LIT {
            let lit: i64 = g_n_i0[pat]
            if lit >= 0 && (g_n_kind[lit] == NK_LIT_INT || g_n_kind[lit] == NK_LIT_BYTE || g_n_kind[lit] == NK_LIT_CHAR) {
                rp_assume_cmp(mut c, BOP_EQ, sv, sc, stt, 0, g_n_i0[lit], RT_LIT)
            }
        }
        if guard >= 0 { rp_cond(mut c, guard, true) }
        if c.dead == 0 {
            c.tl = tl
            rp_eval(mut c, g_n_i2[arm])
            c.tl = 0
            if c.dead == 0 {
                t = rp_ty_merge(t, c.rt)
                rp_ps_put(mut c, ps)
                rp_save(mut c, m)
            }
        }
        rp_undo(mut c, m)
        c.dead = 0
        i += 1
    }
    if !all {
        // No arm matched
        t = RT_OTHER
        if tl != 0 { rp_opaque(mut c, RT_OTHER); rp_check_ens(mut c) }
        rp_save(mut c, m)
        rp_undo(mut c, m)
    }
    rp_join(mut c, m, b0, vb)
    rp_ps_take(mut c, ps, t)
    c.ln_v = -1
}

// Store the last evaluated expression into variable `i`
fn rp_store(mut c: RpCtx, i: i64) {
    let k = rp_cls(c, i)
    if (c.bf[i] & RBF_VOL) != 0 { return }
    if k == RC_INT {
        rp_convert(mut c, c.rv, c.rc, c.rt, c.bity[i])
        rp_set_env(mut c, i * 2, c.rv, c.rc)
        let rty: i64 = g_rp_ref[c.base + i]
        if rty >= 0 {
            let v = c.rv
            let kc = c.rc
            rp_refine_assume(mut c, rty, v, kc, c.bity[i], -1, 0)
        }
    } else if k == RC_CONT || k == RC_STR {
        if c.ln_v >= 0 { rp_set_env(mut c, i * 2 + 1, c.ln_v, c.ln_c) }
        else { rp_set_env(mut c, i * 2 + 1, rp_new(mut c, 0, RP_LENMAX), 0) }
        let rty: i64 = g_rp_ref[c.base + i]
        if rty >= 0 {
            let lv = c.env_v[i * 2 + 1]
            let lc = c.env_c[i * 2 + 1]
            rp_refine_assume(mut c, rty, 0, 0, RT_OPAQUE, lv, lc)
        }
    }
}

fn rp_stmt(mut c: RpCtx, n: i64) {
    let k: i64 = g_n_kind[n]
    if k == NK_STMT_EXPR { rp_eval(mut c, g_n_i0[n]); return }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        let bi = rp_bound(mut c, n)
        let init: i64 = g_n_i1[n]
        rp_eval(mut c, init)
        if c.dead != 0 { return }
        let cnt = ast_clen(n)
        if cnt > 0 {
            // `let pat = e else { ... }`: the block runs when the pattern does not match
            let m = c.t_k.len()
            let rv = c.rv
            let rc = c.rc
            let rt = c.rt
            var i: i64 = 0
            while i < cnt && c.dead == 0 { rp_eval(mut c, ast_child(n, i)); i += 1 }
            rp_undo(mut c, m)
            c.dead = 0
            rp_res(mut c, rv, rc, rt)
            c.ln_v = -1
        }
        if bi >= 0 {
            if g_rp_ity[c.base + bi] == RT_INFER && g_rp_cls[c.base + bi] == RC_INT {
                c.bity[bi] = if c.rt == RT_LIT { RT_I64 } else if c.rt < RT_LIT { c.rt } else { RT_UNK }
            }
            rp_store(mut c, bi)
        }
        return
    }
    if k == NK_STMT_DEFER { rp_deferred(mut c, n, g_n_i0[n]); return }
    if k == NK_STMT_CHECK {
        let m = c.t_k.len()
        let b0 = c.br_s.len()
        let vb = c.nv
        rp_cond(mut c, g_n_i0[n], false)
        if c.dead == 0 { rp_eval(mut c, g_n_i1[n]) }
        if c.dead == 0 { rp_save(mut c, m) }
        rp_undo(mut c, m)
        c.dead = 0
        rp_cond(mut c, g_n_i0[n], true)
        if c.dead == 0 { rp_save(mut c, m) }
        rp_undo(mut c, m)
        rp_join(mut c, m, b0, vb)
        return
    }
    if k == NK_STMT_ASSERT { rp_cond(mut c, g_n_i0[n], true); return }
    rp_eval(mut c, n)
}

// Body of a closure or `defer`: it runs at some later time, so only facts about variables that
// never change may be used inside it, and nothing it does is visible here (`RBF_VOL`).
fn rp_deferred(mut c: RpCtx, n: i64, body: i64) {
    let m = c.t_k.len()
    var i: i64 = 0
    while i < c.nb {
        if c.env_v[i * 2] >= 0 && g_rp_mut[c.base + i] != 0 { rp_set_env(mut c, i * 2, -1, 0) }
        if c.env_v[i * 2 + 1] >= 0 && (g_rp_mut[c.base + i] != 0 || rp_cls(c, i) != RC_STR) { rp_set_env(mut c, i * 2 + 1, -1, 0) }
        i += 1
    }
    let lb = c.lf_base
    let tl = c.tl
    c.tl = 0
    c.lf_base = c.lf_m0.len()
    c.in_cl += 1
    rp_eval(mut c, body)
    c.in_cl -= 1
    c.lf_base = lb
    c.tl = tl
    rp_undo(mut c, m)
    c.dead = 0
}

// The function returns the last evaluated expression
fn rp_check_ens(mut c: RpCtx) {
    if c.fn_ens == 0 || c.dead != 0 || c.nolog != 0 { return }
    let v = c.rv
    let k = c.rc
    let t = c.rt
    let lv = c.ln_v
    let lc = c.ln_c
    rp_sub_params(mut c, c.fn_node, -1, false, -1)
    if t <= RT_UNK {
        rp_convert(mut c, v, k, t, rp_ret_rt(c.fn_node))
        rp_sub_add(mut c, RPS_RESULT, c.rv, c.rc, c.rt)
    }
    if lv >= 0 { rp_sub_add(mut c, RPS_RESULT, lv, lc, -1) }
    var ok = true
    let fc = ast_clen(c.fn_node)
    var i: i64 = 0
    while i < fc {
        let ch = ast_child(c.fn_node, i)
        if g_n_kind[ch] == NK_CLAUSE_ENS && !rp_prove_clause(mut c, g_n_i0[ch]) { ok = false }
        i += 1
    }
    rp_log(mut c, c.fn_node, 5, ok)
    rp_res(mut c, v, k, t)
    c.ln_v = lv
    c.ln_c = lc
}

fn rp_check_refines(mut c: RpCtx, n: i64) {
    if c.dead != 0 || c.nolog != 0 { return }
    let v = c.rv
    let k = c.rc
    let t = c.rt
    let lv = c.ln_v
    let lc = c.ln_c
    var i = c.pr_s
    while i < c.pr_e {
        if g_rp_pr_val[i] == n {
            let rty: i64 = g_rp_pr_rty[i]
            rp_refine_bind(mut c, rty, v, k, t, lv, lc)
            let ok = rp_prove_clause(mut c, g_n_i1[rty])
            rp_log(mut c, i, 4, ok)
        }
        i += 1
    }
    rp_res(mut c, v, k, t)
    c.ln_v = lv
    c.ln_c = lc
}

fn rp_assign(mut c: RpCtx, n: i64) {
    let aop: i64 = g_n_i0[n]
    let tgt: i64 = g_n_i1[n]
    let val: i64 = g_n_i2[n]
    rp_eval(mut c, val)
    if c.dead != 0 { return }
    if g_rp_a[n] > 0 { rp_resize_shared(mut c, rp_lvl_max(rp_fn_lvl(g_rp_a[n] - 1), rp_fn_plv(g_rp_a[n] - 1))) }
    if tgt >= 0 && g_n_kind[tgt] == NK_PATH {
        let i = rp_local_opt(mut c, tgt)
        if aop != AOP_ASSIGN {
            let bv = c.rv
            let bc = c.rc
            let bt = c.rt
            if (g_rp_b[n] & RPB_DIV) != 0 { rp_log(mut c, ast_span_key(n), 2, bt <= RT_UNK && rp_nonzero(mut c, bv, bc)) }
            if i < 0 { return }
            if rp_cls(c, i) == RC_INT && g_rp_a[n] <= 0 {
                rp_read_val(mut c, i)
                rp_arith(mut c, aop - 1, c.rv, c.rc, c.rt, bv, bc, bt)
            } else {
                c.ln_v = -1
                rp_opaque(mut c, RT_OPAQUE)
            }
        }
        if i >= 0 { rp_store(mut c, i) }
        return
    }
    // `a.b = x`, `v[i] = x`, `v[i] += x`
    if tgt >= 0 { rp_eval(mut c, tgt) }
}

fn rp_eval(mut c: RpCtx, n: i64) {
    c.ln_v = -1
    if c.bad != 0 || c.dead != 0 || n < 0 {
        c.rv = 0
        c.rc = 0
        c.rt = RT_OTHER
        if n < 0 { rp_opaque(mut c, RT_UNK) }
        return
    }
    let tl = c.tl
    c.tl = 0
    c.steps += 1
    rp_eval1(mut c, n, tl)
    if c.dead == 0 && (g_rp_b[n] & RPB_REFINE) != 0 && c.sub_on == 0 { rp_check_refines(mut c, n) }
    // Blocks and branches hand the "function result" role down to their own tails
    if tl != 0 && c.dead == 0 {
        let k: i64 = g_n_kind[n]
        if k != NK_BLOCK && k != NK_IF && k != NK_MATCH { rp_check_ens(mut c) }
    }
}

fn rp_eval1(mut c: RpCtx, n: i64, tl: i64) {
    let k: i64 = g_n_kind[n]
    if k == NK_LIT_INT {
        let sf: i64 = g_n_sym1[n]
        rp_res(mut c, 0, g_n_i0[n], if sf > 0 { rp_sym_rt(sf) } else { RT_LIT })
        return
    }
    if k == NK_LIT_CHAR || k == NK_LIT_BYTE { rp_res(mut c, 0, g_n_i0[n], RT_I64); return }
    if k == NK_LIT_BOOL || k == NK_LIT_FLOAT { rp_opaque(mut c, RT_OTHER); return }
    if (k >= NK_LIT_STR && k <= NK_LIT_TAGSTR) || k == NK_LIT_BYTES { rp_opaque(mut c, RT_OPAQUE); return }
    if k == NK_PATH {
        if c.sub_on != 0 {
            if rp_sub_find(mut c, g_n_sym0[n], false) { return }
            if g_rp_a[n] < -1 { rp_const_val(mut c, 0 - g_rp_a[n] - 2, 0); return }
            rp_opaque(mut c, RT_UNK)
            return
        }
        let i = rp_local(mut c, n)
        if i >= 0 {
            if rp_cls(c, i) == RC_INT { rp_read_val(mut c, i); return }
            if rp_read_len(mut c, i) { c.ln_v = c.rv; c.ln_c = c.rc }
            let v = rp_new(mut c, I64_MIN, I64_MAX)
            rp_res(mut c, v, 0, RT_OPAQUE)
            return
        }
        if g_rp_a[n] < -1 {
            rp_const_val(mut c, 0 - g_rp_a[n] - 2, 0)
            let fl = rp_const_len(n)
            if fl >= 0 { c.ln_v = 0; c.ln_c = fl }
            return
        }
        rp_opaque(mut c, RT_UNK)
        return
    }
    if k == NK_BLOCK {
        let ps0 = c.pseudo
        let cnt = ast_clen(n)
        var i: i64 = 0
        while i < cnt {
            rp_stmt(mut c, ast_child(n, i))
            if c.dead != 0 || c.bad != 0 { return }
            c.pseudo = ps0
            i += 1
        }
        let tail: i64 = g_n_i0[n]
        if tail < 0 {
            rp_opaque(mut c, RT_OTHER)
            c.ln_v = -1
            if tl != 0 { rp_check_ens(mut c) }
            return
        }
        c.tl = tl
        rp_eval(mut c, tail)
        c.tl = 0
        if c.rt == RT_LIT { c.rt = RT_I64 }
        return
    }
    if k == NK_IF { rp_if(mut c, n, tl); return }
    if k == NK_MATCH { rp_match(mut c, n, tl); return }
    if k == NK_CALL { rp_eval_call(mut c, n); return }
    if k == NK_METHOD_CALL { rp_eval_method(mut c, n); return }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[n]
        if g_rp_a[n] > 0 && c.sub_on == 0 {
            let f = g_rp_a[n] - 1
            rp_eval(mut c, g_n_i1[n])
            rp_eval(mut c, g_n_i2[n])
            if c.dead != 0 { return }
            rp_resize_shared(mut c, rp_lvl_max(rp_fn_lvl(f), rp_fn_plv(f)))
            rp_call_result(mut c, f)
            return
        }
        if op == BOP_AND || op == BOP_OR || op == BOP_COALESCE {
            // The right side only runs sometimes
            let m = c.t_k.len()
            let b0 = c.br_s.len()
            var vb = c.nv
            if op == BOP_COALESCE {
                rp_eval(mut c, g_n_i1[n])
                if c.dead != 0 { return }
                let m1 = c.t_k.len()
                vb = c.nv
                rp_eval(mut c, g_n_i2[n])
                if c.dead == 0 { rp_save(mut c, m1) }
                rp_undo(mut c, m1)
                c.dead = 0
                rp_save(mut c, m1)
                rp_join(mut c, m1, b0, vb)
                rp_opaque(mut c, RT_UNK)
                return
            }
            rp_cond(mut c, g_n_i1[n], op == BOP_AND)
            if c.dead == 0 { rp_eval(mut c, g_n_i2[n]) }
            if c.dead == 0 { rp_save(mut c, m) }
            rp_undo(mut c, m)
            c.dead = 0
            rp_cond(mut c, g_n_i1[n], op != BOP_AND)
            if c.dead == 0 { rp_save(mut c, m) }
            rp_undo(mut c, m)
            rp_join(mut c, m, b0, vb)
            rp_opaque(mut c, RT_OTHER)
            return
        }
        rp_operands(mut c, n)
        if c.dead != 0 { return }
        let s = c.astk.len() - 6
        let av: i64 = c.astk[s]
        let ac: i64 = c.astk[s + 1]
        let at: i64 = c.astk[s + 2]
        let bv: i64 = c.astk[s + 3]
        let bc: i64 = c.astk[s + 4]
        let bt: i64 = c.astk[s + 5]
        c.astk.set_len(s)
        if (g_rp_b[n] & RPB_DIV) != 0 { rp_log(mut c, ast_span_key(n), 2, bt <= RT_UNK && rp_nonzero(mut c, bv, bc)) }
        if op >= BOP_EQ { rp_opaque(mut c, RT_OTHER); return }
        rp_arith(mut c, op, av, ac, at, bv, bc, bt)
        return
    }
    if k == NK_UNARY {
        let op: i64 = g_n_i0[n]
        rp_eval(mut c, g_n_i1[n])
        if c.dead != 0 { return }
        if op == UOP_MUT { return }
        if op == UOP_TAKE {
            let lv = c.ln_v
            let lc = c.ln_c
            let rv = c.rv
            let rc = c.rc
            let rt = c.rt
            if c.sub_on == 0 { rp_havoc(mut c, rp_local_opt(mut c, g_n_i1[n])) }
            rp_res(mut c, rv, rc, rt)
            c.ln_v = lv
            c.ln_c = lc
            return
        }
        c.ln_v = -1
        if g_rp_a[n] > 0 {
            rp_resize_shared(mut c, rp_lvl_max(rp_fn_lvl(g_rp_a[n] - 1), rp_fn_plv(g_rp_a[n] - 1)))
            rp_call_result(mut c, g_rp_a[n] - 1)
            return
        }
        if op == UOP_NEG && c.rt <= RT_LIT {
            rp_sub(mut c, 0, 0, c.rv, c.rc, if c.rt == RT_LIT { RT_I64 } else { c.rt })
            return
        }
        rp_opaque(mut c, if op == UOP_NOT { RT_OTHER } else if c.rt == RT_LIT { RT_I64 } else { c.rt })
        return
    }
    if k == NK_CAST {
        rp_eval(mut c, g_n_i0[n])
        if c.dead != 0 { return }
        c.ln_v = -1
        let to = if c.sub_on != 0 { rp_ty_rt(g_n_i1[n]) } else { rp_node_rt(n) }
        if c.rt > RT_LIT || to > RT_LIT { rp_opaque(mut c, to); return }
        rp_convert(mut c, c.rv, c.rc, c.rt, to)
        return
    }
    if c.sub_on != 0 {
        // Anything else has no place in a clause we want to reason about
        rp_opaque(mut c, RT_UNK)
        return
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR || k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_STMT_CHECK || k == NK_STMT_ASSERT {
        rp_stmt(mut c, n)
        return
    }
    if k == NK_ASSIGN { rp_assign(mut c, n); c.ln_v = -1; c.rt = RT_OTHER; return }
    if k == NK_INDEX {
        let bs: i64 = g_n_i0[n]
        let ix: i64 = g_n_i1[n]
        // `Vec[T]` used as a value is a type application, not an index
        if bs >= 0 && g_n_kind[bs] == NK_PATH && g_n_sym0[bs] == SYM_VEC && g_rp_a[bs] == 0 { rp_opaque(mut c, RT_UNK); return }
        rp_eval_recv(mut c, bs)
        let bi = rp_local_opt(mut c, rp_strip(bs))
        let l0: i64 = if bi >= 0 { c.env_v[bi * 2 + 1] } else { -1 }
        let l1: i64 = if bi >= 0 { c.env_c[bi * 2 + 1] } else { 0 }
        rp_eval(mut c, ix)
        if c.dead != 0 { return }
        let iv = c.rv
        let ic = c.rc
        let it = c.rt
        if (g_rp_b[n] & RPB_BOUNDS) != 0 {
            // The container itself may have been replaced while the index was computed
            let same = bi < 0 || l0 < 0 || (c.env_v[bi * 2 + 1] == l0 && c.env_c[bi * 2 + 1] == l1)
            let ok = same && rp_bounds(mut c, bs, iv, ic, it, 1)
            rp_log(mut c, ast_span_key(n), 1, ok)
        }
        if g_rp_a[n] > 0 {
            let f = g_rp_a[n] - 1
            rp_resize_shared(mut c, rp_lvl_max(rp_fn_lvl(f), rp_fn_plv(f)))
            rp_call_result(mut c, f)
            return
        }
        c.ln_v = -1
        rp_opaque(mut c, rp_node_rt(n))
        return
    }
    if k == NK_FIELD_ACCESS {
        if g_rp_a[n] < -1 { rp_const_val(mut c, 0 - g_rp_a[n] - 2, 0); return }
        rp_eval_recv(mut c, g_n_i0[n])
        c.ln_v = -1
        rp_opaque(mut c, rp_node_rt(n))
        return
    }
    if k == NK_WHILE || k == NK_LOOP || k == NK_FOR {
        rp_loop(mut c, n)
        rp_opaque(mut c, RT_UNK)
        return
    }
    if k == NK_RETURN {
        let v: i64 = g_n_i0[n]
        if v >= 0 { rp_eval(mut c, v) } else { rp_opaque(mut c, RT_OTHER) }
        if c.dead == 0 && c.in_cl == 0 { rp_check_ens(mut c) }
        c.dead = 1
        return
    }
    if k == NK_BREAK || k == NK_CONTINUE {
        if k == NK_BREAK && g_n_i0[n] >= 0 { rp_eval(mut c, g_n_i0[n]) }
        if c.dead != 0 { return }
        if c.lf_m0.len() <= c.lf_base { c.bad = 1; return }
        if k == NK_BREAK { rp_save_break(mut c) } else { rp_back_edge(mut c) }
        c.dead = 1
        return
    }
    if k == NK_THROW { rp_eval(mut c, g_n_i0[n]); c.dead = 1; return }
    if k == NK_BECOME {
        rp_eval(mut c, g_n_i0[n])
        // The callee's own frame replaces ours: nobody re-checks our `ensures`
        if c.dead == 0 && c.in_cl == 0 && c.fn_ens != 0 { rp_log(mut c, c.fn_node, 5, false) }
        c.dead = 1
        return
    }
    if k == NK_TRY { rp_eval(mut c, g_n_i0[n]); return }
    if k == NK_CATCH {
        let m = c.t_k.len()
        let b0 = c.br_s.len()
        let vb = c.nv
        rp_eval(mut c, g_n_i0[n])
        if c.dead == 0 { rp_save(mut c, m) }
        rp_undo(mut c, m)
        c.dead = 0
        // The handler runs after an unknown prefix of the tried expression
        rp_havoc_collected(mut c, g_n_i0[n])
        rp_eval(mut c, g_n_i1[n])
        if c.dead == 0 { rp_save(mut c, m) }
        rp_undo(mut c, m)
        rp_join(mut c, m, b0, vb)
        c.ln_v = -1
        rp_opaque(mut c, RT_UNK)
        return
    }
    if k == NK_CLOSURE { rp_deferred(mut c, n, g_n_i0[n]); c.ln_v = -1; rp_opaque(mut c, RT_OPAQUE); return }
    if k == NK_IS { rp_eval(mut c, g_n_i0[n]); c.ln_v = -1; rp_opaque(mut c, RT_OTHER); return }
    if k == NK_RANGE {
        rp_eval(mut c, g_n_i0[n])
        rp_eval(mut c, g_n_i1[n])
        c.ln_v = -1
        rp_opaque(mut c, RT_OPAQUE)
        return
    }
    if k == NK_COMPTIME { rp_opaque(mut c, RT_UNK); return }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR || k == NK_VIEW || k == NK_WITH || k == NK_VNODE_ELEM {
        let cnt = ast_clen(n)
        var i: i64 = 0
        while i < cnt {
            var ch = ast_child(n, i)
            if g_n_kind[ch] == NK_ARG {
                if g_rp_b[ch] != 0 && (g_rp_b[ch] & RPB_REFINE) != 0 { c.bad = 1 }
                ch = g_n_i0[ch]
            }
            if k != NK_WITH || !rp_handler_name(ch) { rp_eval(mut c, ch) }
            i += 1
        }
        if k == NK_WITH { rp_eval(mut c, g_n_i0[n]); return }
        if c.dead != 0 { return }
        rp_opaque(mut c, RT_OPAQUE)
        c.ln_v = -1
        if k == NK_ARRAY_LIT { c.ln_v = 0; c.ln_c = cnt }
        return
    }
    if k == NK_VATTR || k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP || k == NK_VNODE_CODE || k == NK_VNODE_STMT {
        if g_n_i0[n] >= 0 { rp_eval(mut c, g_n_i0[n]) }
        return
    }
    if k == NK_VNODE_IF {
        let m = c.t_k.len()
        let b0 = c.br_s.len()
        let vb = c.nv
        let tc: i64 = g_n_i1[n]
        let cnt = ast_clen(n)
        rp_cond(mut c, g_n_i0[n], true)
        var i: i64 = 0
        while i < tc && i < cnt { rp_eval(mut c, ast_child(n, i)); i += 1 }
        if c.dead == 0 { rp_save(mut c, m) }
        rp_undo(mut c, m)
        c.dead = 0
        rp_cond(mut c, g_n_i0[n], false)
        i = tc
        while i < cnt { rp_eval(mut c, ast_child(n, i)); i += 1 }
        if c.dead == 0 { rp_save(mut c, m) }
        rp_undo(mut c, m)
        rp_join(mut c, m, b0, vb)
        return
    }
    if k == NK_VNODE_FOR {
        rp_eval(mut c, g_n_i0[n])
        if c.dead != 0 { return }
        rp_havoc_collected(mut c, n)
        rp_resize_shared(mut c, 2)
        let m = c.t_k.len()
        let cnt = ast_clen(n)
        var i: i64 = 0
        while i < cnt { rp_eval(mut c, ast_child(n, i)); i += 1 }
        rp_undo(mut c, m)
        c.dead = 0
        return
    }
    c.bad = 2
    c.badn = n
}

// ---------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------
fn rp_fn_body(n: i64) -> i64 {
    if g_n_kind[n] == NK_FN { return g_n_i2[n] }
    if g_n_kind[n] == NK_TEST { return g_n_i0[n] }
    -1
}

// Reset per-function state and classify the bindings
fn rp_enter(mut c: RpCtx, task: i64, n: i64) {
    c.task = task
    c.base = g_rp_task_base[task]
    c.nb = g_rp_task_cnt[task]
    c.bad = 0
    c.steps = 0
    c.dead = 0
    c.nv = 0
    c.e_a.clear()
    c.e_b.clear()
    c.e_w.clear()
    c.e_fn.clear()
    c.e_bn.clear()
    c.t_k.clear()
    c.t_i.clear()
    c.t_x.clear()
    c.t_y.clear()
    c.br_s.clear()
    c.br_e.clear()
    c.s_k.clear()
    c.s_i.clear()
    c.s_x.clear()
    c.s_y.clear()
    c.bb_s.clear()
    c.bb_e.clear()
    c.bs_k.clear()
    c.bs_i.clear()
    c.bs_x.clear()
    c.bs_y.clear()
    c.lp_node.clear()
    c.lp_s.clear()
    c.lp_e.clear()
    c.lp_lvl.clear()
    c.lp_dlvl.clear()
    c.lp_as.clear()
    c.lp_ae.clear()
    c.ca.clear()
    c.rf_lp.clear()
    c.rf_k.clear()
    c.rf_s.clear()
    c.rf_t.clear()
    c.rf_w.clear()
    c.at.clear()
    c.lf_m0.clear()
    c.lf_cs.clear()
    c.lf_ce.clear()
    c.lf_chg.clear()
    c.lf_brk.clear()
    c.lf_over.clear()
    c.lf_inc.clear()
    c.lf_base = 0
    c.cd_k.clear()
    c.cd_s.clear()
    c.cd_t.clear()
    c.cd_w.clear()
    c.cd_on.clear()
    c.astk.clear()
    c.lg_key.clear()
    c.lg_kind.clear()
    c.lg_ok.clear()
    c.shared.clear()
    c.sub_on = 0
    c.in_cl = 0
    c.nolog = 0
    c.pseudo = 0
    c.tl = 0
    c.ln_v = -1
    c.sc_depth = 0
    c.sc_stamp = 0
    c.fn_node = n
    c.nslot = c.nb * 2
    let ns = c.nslot + RP_PSEUDO
    c.env_v.clear()
    c.env_c.clear()
    c.sc_mark.clear()
    var i: i64 = 0
    while i < ns { c.env_v.push(-1); c.env_c.push(0); c.sc_mark.push(0); i += 1 }
    c.bf.clear()
    c.bd.clear()
    c.bity.clear()
    i = 0
    while i < c.nb {
        c.bf.push(if g_rp_mut[c.base + i] == RB_GLOBAL { RBF_GLOB | RBF_ESC } else { 0 })
        c.bd.push(0)
        let t: i64 = g_rp_ity[c.base + i]
        c.bity.push(if g_rp_cls[c.base + i] != RC_INT { RT_OPAQUE } else if t == RT_INFER { RT_UNK } else { t })
        i += 1
    }
    let _ = rp_new(mut c, 0, 0)
    if g_n_kind[n] == NK_FN {
        i = 0
        while i < ast_clen(n) {
            let p = ast_child(n, i)
            if g_n_kind[p] != NK_PARAM { break }
            let bi = if g_n_i0[p] == PM_MUT { rp_bound(mut c, p) } else { -1 }
            if bi >= 0 { c.bf[bi] = c.bf[bi] | RBF_PARAM }
            i += 1
        }
    }
    // Twice: whether a container is exclusively ours depends on the whole body
    rp_collect(mut c, rp_fn_body(n))
    rp_collect(mut c, rp_fn_body(n))
}

// Pass A: call graph edges and local effect level of one function
pub fn rp_graph_fn(mut c: RpCtx, task: i64, n: i64) {
    if rp_fn_body(n) < 0 { return }
    rp_enter(mut c, task, n)
    c.sc_graph = 1
    let g0 = c.g_from.len()
    rp_collect(mut c, rp_fn_body(n))
    rp_f_leak(mut c, rp_fn_body(n))
    c.sc_graph = 0
    let l = rp_lvl_max(c.sc_dlvl, c.sc_lvl)
    if c.bad != 0 {
        c.g_from.set_len(g0)
        c.g_to.set_len(g0)
        c.g_kind.set_len(g0)
    }
    if g_n_kind[n] != NK_FN {
        c.g_from.set_len(g0)
        c.g_to.set_len(g0)
        c.g_kind.set_len(g0)
        if c.bad == 0 { return }
    }
    c.g_node.push(n)
    let known = if g_n_kind[n] == NK_FN { rp_rt_fn_lvl(n) } else { -1 }
    if known >= 0 {
        c.g_from.set_len(g0)
        c.g_to.set_len(g0)
        c.g_kind.set_len(g0)
    }
    c.g_lvl.push(if c.bad != 0 { RPI_NONE | 2 } else if known >= 0 { known } else { l })
}

// Between the passes: effect level of every function = worst of everything it may call
pub fn rp_solve_levels(ctxs: Vec[RpCtx]) {
    let nn = g_n_kind.len()
    g_rp_lvl = Vec[i64].zeroed(nn)
    g_rp_plv = Vec[i64].zeroed(nn)
    // A function the scan did not understand, or never saw, may copy any field anywhere
    var blind = false
    for c in ctxs {
        var i: i64 = 0
        while i < c.g_node.len() {
            g_rp_lvl[c.g_node[i]] = (c.g_lvl[i] & (RPI_NONE - 1)) | RPI_SEEN
            if (c.g_lvl[i] & RPI_NONE) != 0 { blind = true }
            i += 1
        }
    }
    for c in ctxs {
        for f in c.g_to {
            if g_rp_lvl[f] == 0 { g_rp_lvl[f] = 2; if g_n_i2[f] >= 0 { blind = true } }
        }
    }
    let debug = sys.has_env("GRACE_RP_DEBUG")
    if debug && blind { eprintln("rp-blind") }
    g_rp_fown = Vec[i64].zeroed(sym_count())
    if !blind {
        for c in ctxs {
            var i: i64 = 0
            while i < c.fl_sym.len() {
                let fs: i64 = c.fl_sym[i]
                g_rp_fown[fs] = g_rp_fown[fs] | c.fl_bit[i]
                i += 1
            }
        }
    }
    var changed = true
    var dropfr = false
    g_rp_eqlvl = 0
    while changed {
        changed = false
        for c in ctxs {
            var i: i64 = 0
            while i < c.fr_fn.len() {
                let f: i64 = c.fr_fn[i]
                let x = if g_rp_fown[c.fr_sym[i]] == RPO_CTOR { RPI_FR } else { c.fr_lvl[i] }
                let l = rp_lvl_max(g_rp_lvl[f], x)
                if l != g_rp_lvl[f] { g_rp_lvl[f] = l; changed = true }
                i += 1
            }
            i = 0
            while i < c.fa_fn.len() {
                let f: i64 = c.fa_fn[i]
                let fs: i64 = c.fa_sym[i]
                let t: i64 = g_rp_lvl[c.fa_to[i]]
                // The callee's parameter is another name for the field's container: that is only
                // harmless if nothing in there can reach the same container through the field
                if g_rp_fown[fs] == RPO_CTOR && (t & (3 | RPI_SYNC | RPI_FR)) != 0 { g_rp_fown[fs] = RPO_LEAK; changed = true }
                let pl = (t & RPI_PMASK) >> RPI_PSH
                if c.fa_mut[i] != 0 && pl != 0 {
                    let l = rp_lvl_max(g_rp_lvl[f], if g_rp_fown[fs] == RPO_CTOR { RPI_FR } else { pl })
                    if l != g_rp_lvl[f] { g_rp_lvl[f] = l; changed = true }
                }
                i += 1
            }
            i = 0
            while i < c.g_from.len() {
                let f: i64 = c.g_from[i]
                let t: i64 = g_rp_lvl[c.g_to[i]]
                let kd: i64 = c.g_kind[i]
                let pl = t & RPI_PMASK
                let up = (t - pl) | (if kd == 1 { pl } else { 0 })
                let l = rp_lvl_max(rp_lvl_max(g_rp_lvl[f], up), if kd == 2 { pl >> RPI_PSH } else { 0 })
                if l != g_rp_lvl[f] { g_rp_lvl[f] = l; changed = true }
                i += 1
            }
        }
        if changed { continue }
        // Container lookups by value may run user-written comparison and hash methods
        let e0 = g_rp_eqlvl
        for c in ctxs {
            for f in c.g_node {
                let s: i64 = g_n_sym0[f]
                if s == RPS_EQ || s == RPS_HASH { g_rp_eqlvl = rp_lvl_max(g_rp_eqlvl, g_rp_lvl[f] & (3 | RPI_SYNC | RPI_FR)) }
                // A destructor can run inside any call
                if (g_rp_lvl[f] & RPI_FR) != 0 && (s == SYM_DROP || (g_clone_runs != 0 && rp_is_clone(f))) { dropfr = true }
            }
        }
        if g_rp_eqlvl != e0 {
            for c in ctxs {
                for f in c.g_node {
                    if (g_rp_lvl[f] & RPI_EQ) != 0 { g_rp_lvl[f] = rp_lvl_max(g_rp_lvl[f], g_rp_eqlvl) }
                }
            }
            changed = true
        }
        if dropfr && !changed {
            dropfr = false
            for c in ctxs {
                for fs in c.fa_sym {
                    if g_rp_fown[fs] == RPO_CTOR { g_rp_fown[fs] = RPO_LEAK; changed = true }
                }
            }
        }
    }
    // Destructors, and each `clone` that copying a vector may run, run at places that have no call in the source. What another thread did becomes
    // visible at a lock or join, but facts about memory shared with a running thread can only have
    // been established while holding its lock, so releasing one in a destructor is harmless.
    g_rp_implicit = 0
    for c in ctxs {
        for f in c.g_node {
            let l: i64 = g_rp_lvl[f]
            if (l & 3) != 0 && (g_n_sym0[f] == SYM_DROP || (g_clone_runs != 0 && rp_is_clone(f))) {
                g_rp_implicit = 1
                if debug { eprintln(str.concat("rp-drop ", ast_format_loc_ro(g_n_start[f]))) }
            }
            g_rp_lvl[f] = (if (l & RPI_SYNC) != 0 { 2 } else { l & 3 }) | RPI_SEEN
            g_rp_plv[f] = (l & RPI_PMASK) >> RPI_PSH
        }
    }
    g_rp_eqlvl = if (g_rp_eqlvl & RPI_SYNC) != 0 { 2 } else { g_rp_eqlvl & 3 }
}

// Pass B: prove what can be proved in one function
pub fn rp_prove_fn(mut c: RpCtx, task: i64, n: i64) {
    let body = rp_fn_body(n)
    if body < 0 { return }
    // Nothing to prove here: leave early, this is most functions
    if g_rp_task_ob[task] == 0 && (g_n_kind[n] != NK_FN || (g_n_i0[n] & FN_HAS_ENS) == 0) { return }
    rp_enter(mut c, task, n)
    let hidden = g_rp_implicit != 0 || c.sc_dlvl > 0
    var i: i64 = 0
    while i < c.nb {
        if rp_cls(c, i) == RC_CONT && (c.bf[i] & RBF_VOL) == 0 && !rp_exclusive(c, i) {
            if hidden { c.bf[i] = c.bf[i] | RBF_VOL } else { c.shared.push(i) }
        }
        i += 1
    }
    c.pr_s = rp_first_refine(task)
    c.pr_e = c.pr_s
    while c.pr_e < g_rp_pr_task.len() && g_rp_pr_task[c.pr_e] == task { c.pr_e += 1 }
    c.fn_ens = 0
    if g_n_kind[n] == NK_FN {
        c.fn_ens = if (g_n_i0[n] & FN_HAS_ENS) != 0 { 1 } else { 0 }
        let fc = ast_clen(n)
        i = 0
        while i < fc {
            let p = ast_child(n, i)
            if g_n_kind[p] == NK_PARAM {
                let bi = rp_bound(mut c, p)
                if bi >= 0 {
                    rp_ensure_slot(mut c, bi * 2)
                    rp_ensure_slot(mut c, bi * 2 + 1)
                    let rty: i64 = g_rp_ref[c.base + bi]
                    if rty >= 0 {
                        if rp_cls(c, bi) == RC_INT {
                            rp_read_val(mut c, bi)
                            let v = c.rv
                            let k = c.rc
                            rp_refine_assume(mut c, rty, v, k, c.rt, -1, 0)
                        } else if rp_read_len(mut c, bi) {
                            let v = c.rv
                            let k = c.rc
                            rp_refine_assume(mut c, rty, 0, 0, RT_OPAQUE, v, k)
                        }
                    }
                }
            }
            i += 1
        }
        if (g_n_i0[n] & FN_HAS_REQ) != 0 {
            rp_sub_params(mut c, n, -1, false, -1)
            i = 0
            while i < fc {
                let ch = ast_child(n, i)
                if g_n_kind[ch] == NK_CLAUSE_REQ { rp_assume_clause(mut c, g_n_i0[ch]) }
                i += 1
            }
        }
    }
    c.tl = c.fn_ens
    rp_eval(mut c, body)
    c.tl = 0
    if c.bad != 0 {
        if sys.has_env("GRACE_RP_DEBUG") { eprintln(str.concat("rp-bad ", str.concat(sym_str(g_n_sym0[n]), str.concat(" ", str.concat(str.from_i64(c.bad), str.concat(" k", str.concat(str.from_i64(g_n_kind[c.badn]), str.concat(" ", ast_format_loc_ro(g_n_start[c.badn]))))))))) }
        c.o_bad_s.push(g_n_start[n])
        c.o_bad_e.push(g_n_end[n])
        return
    }
    i = 0
    while i < c.lg_key.len() {
        c.o_key.push(c.lg_key[i])
        c.o_kind.push(c.lg_kind[i])
        c.o_ok.push(c.lg_ok[i])
        i += 1
    }
}

fn rp_first_refine(task: i64) -> i64 {
    var lo: i64 = 0
    var hi = g_rp_pr_task.len()
    while lo < hi {
        let m = lo + (hi - lo) / 2
        if g_rp_pr_task[m] < task { lo = m + 1 } else { hi = m }
    }
    lo
}

// Keys of kind `k` that were proved on every visit
fn rp_proved_keys(ctxs: Vec[RpCtx], k: i64) -> HashSet {
    var bad = HashSet.with_capacity(64)
    var good = HashSet.with_capacity(256)
    for c in ctxs {
        var i: i64 = 0
        while i < c.o_key.len() {
            if c.o_kind[i] == k && c.o_ok[i] == 0 { bad.insert(c.o_key[i]) }
            i += 1
        }
    }
    for c in ctxs {
        var i: i64 = 0
        while i < c.o_key.len() {
            let key: i64 = c.o_key[i]
            if c.o_kind[i] == k && c.o_ok[i] != 0 && !bad.contains(key) {
                if k > 2 || !rp_in_bad(ctxs, key >> 32) { good.insert(key) }
            }
            i += 1
        }
    }
    good
}

// Publish the results. A check is removed only if it was visited, every visit of its source
// span proved it (generic instances share spans), and no function covering the span was given
// up on. Anything not seen here stays checked.
pub fn rp_finish(ctxs: Vec[RpCtx]) {
    g_proved_bounds = rp_proved_keys(ctxs, 1)
    g_proved_div0 = rp_proved_keys(ctxs, 2)
    let req = rp_proved_keys(ctxs, 3)
    let refs = rp_proved_keys(ctxs, 4)
    g_ens_proved_fns = rp_proved_keys(ctxs, 5)
    var i: i64 = 0
    while i < g_rp_pq_call.len() {
        if req.contains(g_rp_pq_call[i]) { g_proved_preconds += 1 }
        else { g_req_unproved_fns.insert(g_rp_pq_fn[i]) }
        i += 1
    }
    i = 0
    while i < g_rp_pr_val.len() {
        if refs.contains(i) { g_proved_refines += 1 }
        else {
            g_refine_unproved.insert(g_rp_pr_rty[i])
            if g_rp_pr_site[i] >= 0 { g_refine_unproved.insert(g_rp_pr_site[i]) }
        }
        i += 1
    }
}

// Is source offset `p` inside a function the prover gave up on?
fn rp_in_bad(ctxs: Vec[RpCtx], p: i64) -> bool {
    for c in ctxs {
        var i: i64 = 0
        while i < c.o_bad_s.len() {
            if p >= c.o_bad_s[i] && p < c.o_bad_e[i] { return true }
            i += 1
        }
    }
    false
}
