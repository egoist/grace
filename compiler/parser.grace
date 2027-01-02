// compiler/parser.grace — Full Recursive-Descent + Pratt Grace Parser,
// Unified View DSL (`html { ... }` & `ui { ... }`) Parser, Module Linker,
// and Compile-Time `include_str(...)` Expander.

use std.str
use std.io
use std.fs
use std.sys
use std.time
use std.crypto
use std.sync.AtomicI64
use compiler.embedded.*
use compiler.native_target.*
use compiler.tokens.*
use compiler.lexer.*
use compiler.ast.*
use compiler.gmeta.*
use compiler.pkg.*
use compiler.par.*

// Global parser flags merged from parsed modules/chunks
static mut g_p_has_include: i64 = 0
static mut g_p_has_view: i64 = 0
static mut g_p_has_server: i64 = 0
pub static mut g_p_has_user_effects: i64 = 0
pub static mut g_p_has_memfs: i64 = 0

// Tag bits for chunk-local extra symbols and extra literals created during parallel parse
const P_EXTRA_SYM_BIT: i64 = 536870912 // 1 << 29
const P_EXTRA_LIT_OFF: i64 = 536870912 // extra lit idx i -> -(P_EXTRA_LIT_OFF + i)

struct ParseCtx {
    lx: LexBuf,
    pos: i64,
    no_struct: i64,
    no_pipe_type: i64,
    span_base: i64,
    cur_mod: i64,
    is_std_mod: i64,
    in_handler: i64,
    has_include: i64,
    has_view: i64,
    has_server: i64,
    has_user_effects: i64,
    has_memfs: i64,
    has_generic: i64,
    has_trait: i64,
    has_derive_json: i64,
    has_comptime_for: i64,
    has_checked_conv: i64,
    has_err_union: i64,
    has_tag_lit: i64,
    pending_budget_steps: i64,
    pending_budget_allocs: i64,
    pending_tag_lit: str,
    dep_bind_stk: Vec[i64],
    become_cnt: i64,
    last_link_lib_sym: i64,
    pending_defer: i64,

    // Disjoint slice in global g_n_* and g_ch when node_end > 0 (parallel mode);
    // when node_end == 0, appends directly to global g_n_* / g_ch (sequential mode).
    node_base: i64,
    node_cur: i64,
    node_end: i64,
    ch_base: i64,
    ch_cur: i64,
    ch_end: i64,
    overflow: i64,

    kid_stk: Vec[i64],
    extra_syms: StrVec,
    extra_lits: StrVec,
    extra_blits: Bytes, // contents of `b"..."` inside interpolated strings, back to back
    extra_blit_off: Vec[i64],
    extra_blit_len: Vec[i64],
    extra_blit_nid: Vec[i64], // the literals that refer to them
    fix_nodes: Vec[i64],

    gp_name: Vec[i64],
    gp_bstart: Vec[i64],
    gp_blen: Vec[i64],
    gp_bounds: Vec[i64],
    gp_nid: Vec[i64],
    gp_st: Vec[i64],
    gp_cnt: Vec[i64],

    targ_nodes: Vec[i64],
    targ_nid: Vec[i64],
    targ_st: Vec[i64],
    targ_cnt: Vec[i64],

    drv_syms: Vec[i64],
    drv_st: Vec[i64],
    drv_en: Vec[i64],
    dep_nid: Vec[i64],
    dep_reason: StrVec,
    dep_st: Vec[i64],
    dep_en: Vec[i64],
    tier_nid: Vec[i64],
    tier_kind: StrVec,
    tier_st: Vec[i64],
    tier_en: Vec[i64],
    tier_bind_stk: Vec[i64],
    eff_params: Vec[i64],
    origin_params: Vec[i64],
    for_take_nodes: Vec[i64],
    budget_fn: Vec[i64],
    budget_steps: Vec[i64],
    budget_allocs: Vec[i64],
    tag_lit_fn: Vec[i64],
    tag_lit_tag: StrVec,
    drv_nid: Vec[i64],
    drv_idx: Vec[i64],
    drv_cnt: Vec[i64],

    impl_tgt_nid: Vec[i64],
    impl_tgt_ty: Vec[i64],
    impl_trt_nid: Vec[i64],
    impl_trt_ty: Vec[i64],
    dyn_tys: Vec[i64],
    ty_prov_nid: Vec[i64],
    ty_prov_sym: Vec[i64],
    tail_fns: Vec[i64],

    diag_st: Vec[i64],
    diag_en: Vec[i64],
    diag_code: StrVec,
    diag_msg: StrVec,
    diag_help: StrVec,
}

fn p_ctx_new_empty(span_base: i64, cur_mod: i64, is_std_mod: i64) -> ParseCtx {
    ParseCtx {
        lx: LexBuf {
            tok_kind: Vec[i64].new(),
            tok_start: Vec[i64].new(),
            tok_end: Vec[i64].new(),
            tok_nl: Vec[i64].new(),
            tok_int: Vec[i64].new(),
            tok_sym: Vec[i64].new(),
            tok_tag_sym: Vec[i64].new(),
            tok_len: 0,
            tok_cap: 0,
            lits: StrVec.new(),
            blits_data: Bytes.new(),
            blits_off: Vec[i64].new(),
            blits_len: Vec[i64].new(),
            lsym_slab: Bytes.new(),
            lsym_off: Vec[i64].new(),
            lsym_len: Vec[i64].new(),
            lsym_hash: Vec[i64].new(),
            lsym_ht: Vec[i64].new(),
            lsym_ht_mask: 0,
            file_has_nul: 0,
            cur_pos: 0,
            has_interp: 0,
            has_nul: 0,
            has_local_tag_sym: 0,
        },
        pos: 0,
        no_struct: 0,
        no_pipe_type: 0,
        span_base: span_base,
        cur_mod: cur_mod,
        is_std_mod: is_std_mod,
        in_handler: 0,
        has_include: 0,
        has_view: 0,
        has_server: 0,
        has_user_effects: 0,
        has_memfs: 0,
        has_generic: 0,
        has_trait: 0,
        has_derive_json: 0,
        has_comptime_for: 0,
        has_checked_conv: 0,
        has_err_union: 0,
        has_tag_lit: 0,
        pending_budget_steps: 0,
        pending_budget_allocs: 0,
        pending_tag_lit: "",
        dep_bind_stk: Vec[i64].new(),
        become_cnt: 0,
        last_link_lib_sym: 0,
        pending_defer: -1,
        node_base: 0,
        node_cur: 0,
        node_end: 0,
        ch_base: 0,
        ch_cur: 0,
        ch_end: 0,
        overflow: 0,
        kid_stk: Vec[i64].new(),
        extra_syms: StrVec.new(),
        extra_lits: StrVec.new(),
        extra_blits: Bytes.new(),
        extra_blit_off: Vec[i64].new(),
        extra_blit_len: Vec[i64].new(),
        extra_blit_nid: Vec[i64].new(),
        fix_nodes: Vec[i64].new(),
        gp_name: Vec[i64].new(),
        gp_bstart: Vec[i64].new(),
        gp_blen: Vec[i64].new(),
        gp_bounds: Vec[i64].new(),
        gp_nid: Vec[i64].new(),
        gp_st: Vec[i64].new(),
        gp_cnt: Vec[i64].new(),
        targ_nodes: Vec[i64].new(),
        targ_nid: Vec[i64].new(),
        targ_st: Vec[i64].new(),
        targ_cnt: Vec[i64].new(),
        drv_syms: Vec[i64].new(),
        drv_st: Vec[i64].new(),
        drv_en: Vec[i64].new(),
        dep_nid: Vec[i64].new(),
        dep_reason: StrVec.new(),
        dep_st: Vec[i64].new(),
        dep_en: Vec[i64].new(),
        tier_nid: Vec[i64].new(),
        tier_kind: StrVec.new(),
        tier_st: Vec[i64].new(),
        tier_en: Vec[i64].new(),
        tier_bind_stk: Vec[i64].new(),
        eff_params: Vec[i64].new(),
        origin_params: Vec[i64].new(),
        for_take_nodes: Vec[i64].new(),
        budget_fn: Vec[i64].new(),
        budget_steps: Vec[i64].new(),
        budget_allocs: Vec[i64].new(),
        tag_lit_fn: Vec[i64].new(),
        tag_lit_tag: StrVec.new(),
        drv_nid: Vec[i64].new(),
        drv_idx: Vec[i64].new(),
        drv_cnt: Vec[i64].new(),
        impl_tgt_nid: Vec[i64].new(),
        impl_tgt_ty: Vec[i64].new(),
        impl_trt_nid: Vec[i64].new(),
        impl_trt_ty: Vec[i64].new(),
        dyn_tys: Vec[i64].new(),
        ty_prov_nid: Vec[i64].new(),
        ty_prov_sym: Vec[i64].new(),
        tail_fns: Vec[i64].new(),
        diag_st: Vec[i64].new(),
        diag_en: Vec[i64].new(),
        diag_code: StrVec.new(),
        diag_msg: StrVec.new(),
        diag_help: StrVec.new(),
    }
}

fn p_ctx_new(est_toks: i64, span_base: i64, cur_mod: i64, is_std_mod: i64) -> ParseCtx {
    ParseCtx {
        lx: lex_buf_new(est_toks),
        pos: 0,
        no_struct: 0,
        no_pipe_type: 0,
        span_base: span_base,
        cur_mod: cur_mod,
        is_std_mod: is_std_mod,
        in_handler: 0,
        has_include: 0,
        has_view: 0,
        has_server: 0,
        has_user_effects: 0,
        has_memfs: 0,
        has_generic: 0,
        has_trait: 0,
        has_derive_json: 0,
        has_comptime_for: 0,
        has_checked_conv: 0,
        has_err_union: 0,
        has_tag_lit: 0,
        pending_budget_steps: 0,
        pending_budget_allocs: 0,
        pending_tag_lit: "",
        dep_bind_stk: Vec[i64].new(),
        become_cnt: 0,
        last_link_lib_sym: 0,
        pending_defer: -1,
        node_base: 0,
        node_cur: 0,
        node_end: 0,
        ch_base: 0,
        ch_cur: 0,
        ch_end: 0,
        overflow: 0,
        kid_stk: Vec[i64].with_capacity(256),
        extra_syms: StrVec.new(),
        extra_lits: StrVec.new(),
        extra_blits: Bytes.new(),
        extra_blit_off: Vec[i64].new(),
        extra_blit_len: Vec[i64].new(),
        extra_blit_nid: Vec[i64].new(),
        fix_nodes: Vec[i64].new(),
        gp_name: Vec[i64].new(),
        gp_bstart: Vec[i64].new(),
        gp_blen: Vec[i64].new(),
        gp_bounds: Vec[i64].new(),
        gp_nid: Vec[i64].new(),
        gp_st: Vec[i64].new(),
        gp_cnt: Vec[i64].new(),
        targ_nodes: Vec[i64].new(),
        targ_nid: Vec[i64].new(),
        targ_st: Vec[i64].new(),
        targ_cnt: Vec[i64].new(),
        drv_syms: Vec[i64].new(),
        drv_st: Vec[i64].new(),
        drv_en: Vec[i64].new(),
        dep_nid: Vec[i64].new(),
        dep_reason: StrVec.new(),
        dep_st: Vec[i64].new(),
        dep_en: Vec[i64].new(),
        tier_nid: Vec[i64].new(),
        tier_kind: StrVec.new(),
        tier_st: Vec[i64].new(),
        tier_en: Vec[i64].new(),
        tier_bind_stk: Vec[i64].new(),
        eff_params: Vec[i64].new(),
        origin_params: Vec[i64].new(),
        for_take_nodes: Vec[i64].new(),
        budget_fn: Vec[i64].new(),
        budget_steps: Vec[i64].new(),
        budget_allocs: Vec[i64].new(),
        tag_lit_fn: Vec[i64].new(),
        tag_lit_tag: StrVec.new(),
        drv_nid: Vec[i64].new(),
        drv_idx: Vec[i64].new(),
        drv_cnt: Vec[i64].new(),
        impl_tgt_nid: Vec[i64].new(),
        impl_tgt_ty: Vec[i64].new(),
        impl_trt_nid: Vec[i64].new(),
        impl_trt_ty: Vec[i64].new(),
        dyn_tys: Vec[i64].new(),
        ty_prov_nid: Vec[i64].new(),
        ty_prov_sym: Vec[i64].new(),
        tail_fns: Vec[i64].new(),
        diag_st: Vec[i64].new(),
        diag_en: Vec[i64].new(),
        diag_code: StrVec.new(),
        diag_msg: StrVec.new(),
        diag_help: StrVec.new(),
    }
}

fn p_ctx_reset_for_seq_reparse(mut p: ParseCtx) {
    p.pos = 0
    p.no_struct = 0
    p.no_pipe_type = 0
    p.in_handler = 0
    p.has_include = 0
    p.has_view = 0
    p.has_server = 0
    p.has_user_effects = 0
    p.has_memfs = 0
    p.has_generic = 0
    p.has_trait = 0
    p.has_derive_json = 0
    p.has_comptime_for = 0
    p.has_checked_conv = 0
    p.has_err_union = 0
    p.has_tag_lit = 0
    p.pending_budget_steps = 0
    p.pending_budget_allocs = 0
    p.pending_tag_lit = ""
    p.dep_bind_stk.clear()
    p.become_cnt = 0
    p.node_base = 0
    p.node_cur = 0
    p.node_end = 0
    p.ch_base = 0
    p.ch_cur = 0
    p.ch_end = 0
    p.overflow = 0
    p.kid_stk.clear()
    p.extra_syms.clear()
    p.extra_lits.clear()
    p.extra_blits.clear()
    p.extra_blit_off.clear()
    p.extra_blit_len.clear()
    p.extra_blit_nid.clear()
    p.fix_nodes.clear()
    p.gp_name.clear()
    p.gp_bstart.clear()
    p.gp_blen.clear()
    p.gp_bounds.clear()
    p.gp_nid.clear()
    p.gp_st.clear()
    p.gp_cnt.clear()
    p.targ_nodes.clear()
    p.targ_nid.clear()
    p.targ_st.clear()
    p.targ_cnt.clear()
    p.drv_syms.clear()
    p.drv_st.clear()
    p.drv_en.clear()
    p.dep_nid.clear()
    p.dep_reason.clear()
    p.dep_st.clear()
    p.dep_en.clear()
    p.dep_bind_stk.clear()
    p.tier_nid.clear()
    p.tier_kind.clear()
    p.tier_st.clear()
    p.tier_en.clear()
    p.tier_bind_stk.clear()
    p.eff_params.clear()
    p.origin_params.clear()
    p.for_take_nodes.clear()
    p.budget_fn.clear()
    p.budget_steps.clear()
    p.budget_allocs.clear()
    p.tag_lit_fn.clear()
    p.tag_lit_tag.clear()
    p.drv_nid.clear()
    p.drv_idx.clear()
    p.drv_cnt.clear()
    p.impl_tgt_nid.clear()
    p.impl_tgt_ty.clear()
    p.impl_trt_nid.clear()
    p.impl_trt_ty.clear()
    p.dyn_tys.clear()
    p.ty_prov_nid.clear()
    p.ty_prov_sym.clear()
    p.tail_fns.clear()
    p.diag_st.clear()
    p.diag_en.clear()
    p.diag_code.clear()
    p.diag_msg.clear()
    p.diag_help.clear()
}

@inline
fn p_new_sym(mut p: ParseCtx, kind: i64, start: i64, end_pos: i64, i0: i64, i1: i64, i2: i64, i3: i64, sym0: i64, sym1: i64) -> i64 {
    if p.node_end == 0 {
        return ast_new_sym(kind, start, end_pos, i0, i1, i2, i3, sym0, sym1)
    }
    let id = p.node_cur
    if id >= p.node_end {
        p.overflow = 1
        return p.node_base
    }
    p.node_cur = id + 1
    g_n_kind[id] = kind
    g_n_start[id] = start
    g_n_end[id] = end_pos
    g_n_i0[id] = i0
    g_n_i1[id] = i1
    g_n_i2[id] = i2
    g_n_i3[id] = i3
    g_n_cstart[id] = 0
    g_n_clen[id] = 0
    g_n_sym0[id] = sym0
    g_n_sym1[id] = sym1
    g_n_mod[id] = p.cur_mod
    if sym0 >= P_EXTRA_SYM_BIT || sym1 >= P_EXTRA_SYM_BIT ||
       sym0 <= (0 - P_EXTRA_LIT_OFF) || sym1 <= (0 - P_EXTRA_LIT_OFF)
    {
        p.fix_nodes.push(id)
    }
    id
}

fn p_commit_kids(mut p: ParseCtx, id: i64, mark: i64) {
    let end_k = p.kid_stk.len()
    let n = end_k - mark
    if n <= 0 {
        g_n_cstart[id] = 0
        g_n_clen[id] = 0
        return
    }
    if p.node_end == 0 {
        let st = g_ch.len()
        g_n_cstart[id] = st
        g_n_clen[id] = n
        var i: i64 = mark
        while i < end_k {
            g_ch.push(p.kid_stk[i])
            i += 1
        }
        p.kid_stk.set_len(mark)
        return
    }
    if p.ch_cur + n > p.ch_end {
        p.overflow = 1
        g_n_cstart[id] = 0
        g_n_clen[id] = 0
        p.kid_stk.set_len(mark)
        return
    }
    let st = p.ch_cur
    p.ch_cur = st + n
    g_n_cstart[id] = st
    g_n_clen[id] = n
    var i: i64 = 0
    while i < n {
        g_ch[st + i] = p.kid_stk[mark + i]
        i += 1
    }
    p.kid_stk.set_len(mark)
}

fn p_intern_str(mut p: ParseCtx, s: str) -> i64 {
    if str.len(s) == 0 { return 0 }
    if p.node_end == 0 { return sym_intern_str(s) }
    let ex = sym_lookup_str_ro(s)
    if ex >= 0 { return ex }
    let n = p.extra_syms.len()
    var i: i64 = 0
    while i < n {
        if str.eq(p.extra_syms.get(i), s) { return P_EXTRA_SYM_BIT | i }
        i += 1
    }
    p.extra_syms.push(s)
    P_EXTRA_SYM_BIT | n
}

fn p_intern_bytes(mut p: ParseCtx, b: Bytes, off: i64, len: i64) -> i64 {
    if len <= 0 { return 0 }
    if p.node_end == 0 { return sym_intern_bytes(b, off, len) }
    let ex = sym_lookup_bytes_ro(b, off, len)
    if ex >= 0 { return ex }
    p_intern_str(mut p, b.slice_str(off, len))
}

fn p_lit_put(mut p: ParseCtx, s: str) -> i64 {
    if str.len(s) == 0 { return 0 }
    if p.node_end == 0 { return ast_lit_put(s) }
    let idx = p.extra_lits.len()
    p.extra_lits.push(s)
    0 - (P_EXTRA_LIT_OFF + idx)
}

fn p_sym_str(p: ParseCtx, s: i64) -> str {
    if s >= P_EXTRA_SYM_BIT { return p.extra_syms.get(s & (P_EXTRA_SYM_BIT - 1)) }
    sym_str(s)
}

fn p_sym_first(p: ParseCtx, s: i64) -> i64 {
    if s >= P_EXTRA_SYM_BIT {
        let es = p.extra_syms.get(s & (P_EXTRA_SYM_BIT - 1))
        if str.len(es) > 0 { return str.byte_at(es, 0) }
        return 0
    }
    sym_first(s)
}

fn p_sym_flags(p: ParseCtx, s: i64) -> i64 {
    if s >= P_EXTRA_SYM_BIT { return 0 }
    sym_flags(s)
}

fn p_diag_error(mut p: ParseCtx, code: str, msg: str, start: i64, end_pos: i64, help: str) {
    p.diag_st.push(start)
    p.diag_en.push(end_pos)
    p.diag_code.push(code)
    p.diag_msg.push(msg)
    p.diag_help.push(help)
}

fn p_set_gparams(mut p: ParseCtx, nid: i64, start: i64, cnt: i64) {
    if cnt <= 0 { return }
    p.gp_nid.push(nid)
    p.gp_st.push(start)
    p.gp_cnt.push(cnt)
    p.has_generic = 1
}

fn p_set_targs(mut p: ParseCtx, nid: i64, start: i64, cnt: i64) {
    if cnt <= 0 { return }
    p.targ_nid.push(nid)
    p.targ_st.push(start)
    p.targ_cnt.push(cnt)
    p.has_generic = 1
}

fn p_attach_derives(mut p: ParseCtx, nid: i64, start_idx: i64, cnt: i64) {
    if cnt <= 0 || nid < 0 { return }
    p.drv_nid.push(nid)
    p.drv_idx.push(start_idx)
    p.drv_cnt.push(cnt)
}

fn p_bind_deprecated(mut p: ParseCtx, dep_idx: i64, nid: i64) {
    if dep_idx > 0 && nid >= 0 { p.dep_nid[dep_idx - 1] = nid }
}

fn p_bind_tier(mut p: ParseCtx, tier_idx: i64, nid: i64) {
    if tier_idx > 0 && nid >= 0 { p.tier_nid[tier_idx - 1] = nid }
}

fn p_bind_tier_extern(mut p: ParseCtx, tier_idx: i64, ext_id: i64) {
    if tier_idx <= 0 || ext_id < 0 { return }
    let d = tier_idx - 1
    let kind = p.tier_kind.get(d)
    let st = p.tier_st[d]
    let en = p.tier_en[d]
    let n = ast_clen(ext_id)
    var i: i64 = 0
    while i < n {
        let ch = ast_child(ext_id, i)
        if g_n_kind[ch] == NK_FN {
            var has_own = false
            var j: i64 = d + 1
            while j < p.tier_nid.len() {
                if p.tier_nid[j] == ch { has_own = true; break }
                j += 1
            }
            if !has_own {
                if p.tier_nid[d] < 0 {
                    p.tier_nid[d] = ch
                } else {
                    p.tier_nid.push(ch)
                    p.tier_kind.push(kind)
                    p.tier_st.push(st)
                    p.tier_en.push(en)
                }
            }
        }
        i += 1
    }
}

fn p_bind_deprecated_extern(mut p: ParseCtx, dep_idx: i64, ext_id: i64) {
    if dep_idx <= 0 || ext_id < 0 { return }
    let d = dep_idx - 1
    let reason = p.dep_reason.get(d)
    let st = p.dep_st[d]
    let en = p.dep_en[d]
    let n = ast_clen(ext_id)
    var i: i64 = 0
    while i < n {
        let ch = ast_child(ext_id, i)
        if g_n_kind[ch] == NK_FN {
            var has_own = false
            var j: i64 = d + 1
            while j < p.dep_nid.len() {
                if p.dep_nid[j] == ch { has_own = true; break }
                j += 1
            }
            if !has_own {
                if p.dep_nid[d] < 0 {
                    p.dep_nid[d] = ch
                } else {
                    p.dep_nid.push(ch)
                    p.dep_reason.push(reason)
                    p.dep_st.push(st)
                    p.dep_en.push(en)
                }
            }
        }
        i += 1
    }
}

fn p_set_ty_prov(mut p: ParseCtx, ty: i64, prov_sym: i64) {
    if ty < 0 || prov_sym <= 0 { return }
    p.ty_prov_nid.push(ty)
    p.ty_prov_sym.push(prov_sym)
}

fn p_mark_dyn_ty(mut p: ParseCtx, nid: i64) {
    if nid >= 0 { p.dyn_tys.push(nid) }
}

fn p_merge_ctx_into_globals(p: ParseCtx) {
    // 1. Merge chunk-local extra symbols and extra literals, patching only p.fix_nodes
    let n_es = p.extra_syms.len()
    var es_map = Vec[i64].with_capacity(n_es)
    var i: i64 = 0
    while i < n_es {
        es_map.push(sym_intern_str(p.extra_syms.get(i)))
        i += 1
    }
    var el_base: i64 = 0
    let n_el = p.extra_lits.len()
    if n_el > 0 {
        el_base = ast_lit_pool_append(p.extra_lits)
    }
    let n_fix = p.fix_nodes.len()
    i = 0
    while i < n_fix {
        let id = p.fix_nodes[i]
        let s0 = g_n_sym0[id]
        if s0 >= P_EXTRA_SYM_BIT {
            g_n_sym0[id] = es_map[s0 & (P_EXTRA_SYM_BIT - 1)]
        } else if s0 <= (0 - P_EXTRA_LIT_OFF) {
            let lidx = (0 - s0) - P_EXTRA_LIT_OFF
            g_n_sym0[id] = 0 - (el_base + lidx) - 1
        }
        let s1 = g_n_sym1[id]
        if s1 >= P_EXTRA_SYM_BIT {
            g_n_sym1[id] = es_map[s1 & (P_EXTRA_SYM_BIT - 1)]
        } else if s1 <= (0 - P_EXTRA_LIT_OFF) {
            let lidx = (0 - s1) - P_EXTRA_LIT_OFF
            g_n_sym1[id] = 0 - (el_base + lidx) - 1
        }
        i += 1
    }

    // 2. Merge scalar feature flags
    if p.has_include != 0 { g_p_has_include = 1 }
    if p.has_view != 0 { g_p_has_view = 1 }
    if p.has_server != 0 { g_p_has_server = 1 }
    if p.has_user_effects != 0 { g_p_has_user_effects = 1 }
    if p.has_memfs != 0 { g_p_has_memfs = 1 }
    if p.has_generic != 0 { g_ast_has_generic = 1 }
    if p.has_trait != 0 { g_ast_has_trait = 1 }
    if p.has_derive_json != 0 { g_ast_has_derive_json = 1 }
    if p.has_comptime_for != 0 { g_ast_has_comptime_for = 1 }
    if p.has_checked_conv != 0 { g_ast_has_checked_conv = 1 }
    if p.has_err_union != 0 { g_ast_has_err_union = 1 }
    if p.has_tag_lit != 0 { g_ast_has_tag_lit = 1 }
    let n_ep = p.eff_params.len()
    i = 0
    while i < n_ep {
        var ep = p.eff_params[i]
        if ep >= P_EXTRA_SYM_BIT { ep = es_map[ep & (P_EXTRA_SYM_BIT - 1)] }
        g_ast_eff_params.insert(ep)
        i += 1
    }
    let n_op = p.origin_params.len()
    i = 0
    while i < n_op {
        var op = p.origin_params[i]
        if op >= P_EXTRA_SYM_BIT { op = es_map[op & (P_EXTRA_SYM_BIT - 1)] }
        g_ast_origin_params.insert(op)
        i += 1
    }
    let n_ft = p.for_take_nodes.len()
    i = 0
    while i < n_ft {
        g_ast_for_take.insert(p.for_take_nodes[i])
        i += 1
    }
    let n_bg = p.budget_fn.len()
    i = 0
    while i < n_bg {
        let bfn: i64 = p.budget_fn[i]
        if p.budget_steps[i] > 0 { g_fn_budget_steps.insert(bfn, p.budget_steps[i]) }
        if p.budget_allocs[i] > 0 { g_fn_budget_allocs.insert(bfn, p.budget_allocs[i]) }
        i += 1
    }
    let n_tl = p.tag_lit_fn.len()
    i = 0
    while i < n_tl {
        g_tag_literal_fns.insert(p.tag_lit_tag.get(i), p.tag_lit_fn[i])
        g_ast_has_tag_lit = 1
        i += 1
    }
    g_ast_become_cnt += p.become_cnt

    // 3. Merge generic params
    let n_gp = p.gp_name.len()
    if n_gp > 0 {
        let base_gp = g_gp_name.len()
        let base_b = g_gp_bounds.len()
        let n_b = p.gp_bounds.len()
        i = 0
        while i < n_b {
            var bs = p.gp_bounds[i]
            if bs >= P_EXTRA_SYM_BIT { bs = es_map[bs & (P_EXTRA_SYM_BIT - 1)] }
            g_gp_bounds.push(bs)
            i += 1
        }
        i = 0
        while i < n_gp {
            var gn = p.gp_name[i]
            if gn >= P_EXTRA_SYM_BIT { gn = es_map[gn & (P_EXTRA_SYM_BIT - 1)] }
            g_gp_name.push(gn)
            g_gp_bstart.push(base_b + p.gp_bstart[i])
            g_gp_blen.push(p.gp_blen[i])
            i += 1
        }
        let n_gpn = p.gp_nid.len()
        i = 0
        while i < n_gpn {
            ast_set_gparams(p.gp_nid[i], base_gp + p.gp_st[i], p.gp_cnt[i])
            i += 1
        }
    }

    // 4. Merge explicit type arguments
    let n_ta = p.targ_nodes.len()
    if n_ta > 0 {
        let base_ta = g_targ_nodes.len()
        i = 0
        while i < n_ta {
            g_targ_nodes.push(p.targ_nodes[i])
            i += 1
        }
        let n_tan = p.targ_nid.len()
        i = 0
        while i < n_tan {
            ast_set_targs(p.targ_nid[i], base_ta + p.targ_st[i], p.targ_cnt[i])
            i += 1
        }
    }

    // 5. Merge @derive(...) entries
    let n_drv = p.drv_syms.len()
    if n_drv > 0 {
        let base_drv = g_derive_syms.len()
        i = 0
        while i < n_drv {
            var ds = p.drv_syms[i]
            if ds >= P_EXTRA_SYM_BIT { ds = es_map[ds & (P_EXTRA_SYM_BIT - 1)] }
            g_derive_syms.push(ds)
            g_derive_st.push(p.drv_st[i])
            g_derive_en.push(p.drv_en[i])
            i += 1
        }
        let n_drvn = p.drv_nid.len()
        i = 0
        while i < n_drvn {
            ast_attach_derives(p.drv_nid[i], base_drv + p.drv_idx[i], p.drv_cnt[i])
            i += 1
        }
    }

    // 5b. Merge `@deprecated` annotations
    let n_dep = p.dep_nid.len()
    i = 0
    while i < n_dep {
        if p.dep_nid[i] >= 0 {
            ast_mark_deprecated(p.dep_nid[i], p.dep_reason.get(i), p.dep_st[i], p.dep_en[i])
        }
        i += 1
    }

    // 5c. Merge `@stable` / `@experimental` / `@internal` tier annotations
    let n_tier = p.tier_nid.len()
    i = 0
    while i < n_tier {
        if p.tier_nid[i] >= 0 {
            ast_mark_api_tier(p.tier_nid[i], p.tier_kind.get(i), p.tier_st[i], p.tier_en[i])
        }
        i += 1
    }

    if p.extra_blit_nid.len() > 0 {
        let base = ast_blit_append(p.extra_blits, p.extra_blit_off, p.extra_blit_len)
        i = 0
        while i < p.extra_blit_nid.len() {
            let nid = p.extra_blit_nid[i]
            g_n_i0[nid] = base + (g_n_i0[nid] & (P_EXTRA_SYM_BIT - 1))
            i += 1
        }
    }

    // 6. Merge impl target/trait types, dyn types, provenance, tail fns, diagnostics
    i = 0
    while i < p.impl_tgt_nid.len() {
        g_impl_target_ty.insert(p.impl_tgt_nid[i], p.impl_tgt_ty[i])
        i += 1
    }
    i = 0
    while i < p.impl_trt_nid.len() {
        g_impl_trait_ty.insert(p.impl_trt_nid[i], p.impl_trt_ty[i])
        i += 1
    }
    i = 0
    while i < p.dyn_tys.len() {
        ast_mark_dyn_ty(p.dyn_tys[i])
        i += 1
    }
    i = 0
    while i < p.ty_prov_nid.len() {
        var ps = p.ty_prov_sym[i]
        if ps >= P_EXTRA_SYM_BIT { ps = es_map[ps & (P_EXTRA_SYM_BIT - 1)] }
        ast_set_ty_prov(p.ty_prov_nid[i], ps)
        i += 1
    }
    i = 0
    while i < p.tail_fns.len() {
        g_ast_tail_fns.insert(p.tail_fns[i], 1)
        i += 1
    }
    i = 0
    while i < p.diag_st.len() {
        diag_error(p.diag_code.get(i), p.diag_msg.get(i), p.diag_st[i], p.diag_en[i], p.diag_help.get(i))
        i += 1
    }
}

@inline
fn p_kind(p: ParseCtx) -> i64 { p.lx.tok_kind[p.pos] }
@inline
fn p_start(p: ParseCtx) -> i64 { p.lx.tok_start[p.pos] + p.span_base }
@inline
fn p_end(p: ParseCtx) -> i64 { p.lx.tok_end[p.pos] + p.span_base }
@inline
fn p_nl(p: ParseCtx) -> bool { p.lx.tok_nl[p.pos] != 0 }
@inline
fn p_int(p: ParseCtx) -> i64 { p.lx.tok_int[p.pos] }
@inline
fn p_sym(p: ParseCtx) -> i64 { p.lx.tok_sym[p.pos] }
@inline
fn p_tag_sym(p: ParseCtx) -> i64 { p.lx.tok_tag_sym[p.pos] }

fn p_text(p: ParseCtx) -> str {
    let idx = p.pos
    if idx < 0 || idx >= p.lx.tok_kind.len() { return "" }
    let s = p.lx.tok_sym[idx]
    if s > 0 {
        if s >= P_EXTRA_SYM_BIT { return p.extra_syms.get(s & (P_EXTRA_SYM_BIT - 1)) }
        return sym_str(s)
    }
    if s < 0 {
        if s <= (0 - P_EXTRA_LIT_OFF) { return p.extra_lits.get((0 - s) - P_EXTRA_LIT_OFF) }
        return ast_sym_or_lit(s)
    }
    let k = p.lx.tok_kind[idx]
    if k == TK_INT { return str.from_i64(p.lx.tok_int[idx]) }
    ""
}

@inline
fn p_prev_end(p: ParseCtx) -> i64 {
    if p.pos > 0 { return p.lx.tok_end[p.pos - 1] + p.span_base }
    p.span_base
}

@inline
fn p_peek_kind(p: ParseCtx, off: i64) -> i64 {
    let idx = p.pos + off
    let n = p.lx.tok_kind.len()
    if idx >= n { return TK_EOF }
    p.lx.tok_kind[idx]
}

@inline
fn p_peek_sym(p: ParseCtx, off: i64) -> i64 {
    let idx = p.pos + off
    if idx >= p.lx.tok_kind.len() { return 0 }
    p.lx.tok_sym[idx]
}

@inline
fn p_at(p: ParseCtx, k: i64) -> bool { p.lx.tok_kind[p.pos] == k }
@inline
fn p_eof(p: ParseCtx) -> bool { p.lx.tok_kind[p.pos] == TK_EOF }

@inline
fn p_at_sym(p: ParseCtx, sym: i64) -> bool {
    p.lx.tok_kind[p.pos] == TK_IDENT && p.lx.tok_sym[p.pos] == sym
}

@inline
fn p_bump(mut p: ParseCtx) {
    if p.lx.tok_kind[p.pos] != TK_EOF {
        p.pos += 1
    }
}

@inline
fn p_eat(mut p: ParseCtx, k: i64) -> bool {
    if p.lx.tok_kind[p.pos] == k {
        p.pos += 1
        return true
    }
    false
}

fn p_expect(mut p: ParseCtx, k: i64, what: str) -> i64 {
    let sp = p_end(p)
    if p.lx.tok_kind[p.pos] == k {
        p.pos += 1
        return sp
    }
    p_diag_error(mut p, "syntax_error", str.concat("expected ", what), p_start(p), p_end(p), "")
    sp
}

fn p_stmt_break(p: ParseCtx) -> bool {
    let k = p.lx.tok_kind[p.pos]
    if k == TK_SEMI || k == TK_RBRACE || k == TK_EOF { return true }
    if p.lx.tok_nl[p.pos] == 0 { return false }
    if p.pos > 0 && tok_suppresses_newline(p.lx.tok_kind[p.pos - 1]) { return false }
    if k == TK_DOT || k == TK_ELSE || k == TK_CATCH || k == TK_WHERE || k == TK_WITH || k == TK_THROWS {
        return false
    }
    if k == TK_IDENT {
        let s: i64 = p.lx.tok_sym[p.pos]
        if s == SYM_REQUIRES || s == SYM_ENSURES || s == SYM_ON_CLOSE { return false }
    }
    true
}

fn p_ident_sym(mut p: ParseCtx) -> i64 {
    let k = p.lx.tok_kind[p.pos]
    if k == TK_IDENT || k == TK_SELF_LOWER || k == TK_SELF_UPPER || (k >= TK_AS && k <= TK_WITH) {
        let s: i64 = p.lx.tok_sym[p.pos]
        p.pos += 1
        return s
    }
    p_diag_error(mut p, "expected_ident", "expected identifier", p_start(p), p_end(p), "")
    0
}

fn p_ident(mut p: ParseCtx) -> str {
    let s = p_ident_sym(mut p)
    p_sym_str(p, s)
}

fn p_member_ident_sym(mut p: ParseCtx) -> i64 {
    let k = p.lx.tok_kind[p.pos]
    if k == TK_INT {
        let s = p_intern_str(mut p, str.from_i64(p.lx.tok_int[p.pos]))
        p.pos += 1
        return s
    }
    p_ident_sym(mut p)
}

// Skip balanced `[ ... ]` or `( ... )` when we don't need full generic AST
fn p_skip_balanced(mut p: ParseCtx, open_k: i64, close_k: i64) {
    if !p_at(p, open_k) { return }
    p_bump(mut p)
    var depth: i64 = 1
    while !p_eof(p) && depth > 0 {
        let k = p_kind(p)
        if k == open_k { depth += 1 }
        else if k == close_k { depth -= 1 }
        p_bump(mut p)
    }
}

// Parse `[T, U: Trait1 + Trait2]` into `g_gp_*`; returns packed `(start << 16) | count` or `0`.
fn parse_generic_params(mut p: ParseCtx) -> i64 {
    if !p_at(p, TK_LBRACKET) { return 0 }
    p_bump(mut p)
    let st = p.gp_name.len()
    var cnt: i64 = 0
    while !p_at(p, TK_RBRACKET) && !p_eof(p) {
        let loop_pos = p.pos
        if p_eat(mut p, TK_EFFECT) {
            let esym = p_ident_sym(mut p)
            if esym > 0 { p.eff_params.push(esym) }
            if !p_eat(mut p, TK_COMMA) { break }
            if p.pos == loop_pos { p_bump(mut p) }
            continue
        }
        if p_peek_kind(p, 1) == TK_IDENT && p_at(p, TK_IDENT) && str.eq(p_sym_str(p, p.lx.tok_sym[p.pos]), "origin") {
            p.pos += 1
            let osym = p_ident_sym(mut p)
            if osym > 0 { p.origin_params.push(osym) }
            if !p_eat(mut p, TK_COMMA) { break }
            if p.pos == loop_pos { p_bump(mut p) }
            continue
        }
        let const_st = p_start(p)
        let is_const = p_eat(mut p, TK_CONST)
        if is_const {
            p_diag_error(mut p, "post_v05_const_generics",
                "const generic parameters are post-v0.5 and are never silently ignored",
                const_st, p_prev_end(p),
                "pass values as explicit function parameters or specialize with distinct functions")
        }
        let psym = p_ident_sym(mut p)
        let bst = p.gp_bounds.len()
        if p_eat(mut p, TK_COLON) {
            if is_const {
                let _ = parse_type(mut p)
            } else {
                let bt = parse_type(mut p)
                let bsym: i64 = g_n_sym0[bt]
                if bsym > 0 { p.gp_bounds.push(bsym) }
                while p_eat(mut p, TK_PLUS) {
                    let bt2 = parse_type(mut p)
                    let bsym2: i64 = g_n_sym0[bt2]
                    if bsym2 > 0 { p.gp_bounds.push(bsym2) }
                }
            }
        }
        if p_eat(mut p, TK_EQ) {
            let _ = parse_type(mut p)
        }
        p.gp_name.push(psym)
        p.gp_bstart.push(bst)
        p.gp_blen.push(p.gp_bounds.len() - bst)
        cnt += 1
        if !p_eat(mut p, TK_COMMA) { break }
        if p.pos == loop_pos { p_bump(mut p) }
    }
    p_expect(mut p, TK_RBRACKET, "`]`")
    if cnt <= 0 { return 0 }
    (st << 16) | (cnt & 0xFFFF)
}

fn gp_append_bound(mut p: ParseCtx, gp_idx: i64, bsym: i64) {
    if bsym <= 0 { return }
    let old_st: i64 = p.gp_bstart[gp_idx]
    let old_len: i64 = p.gp_blen[gp_idx]
    let new_st = p.gp_bounds.len()
    var k: i64 = 0
    while k < old_len {
        p.gp_bounds.push(p.gp_bounds[old_st + k])
        k += 1
    }
    p.gp_bounds.push(bsym)
    p.gp_bstart[gp_idx] = new_st
    p.gp_blen[gp_idx] = old_len + 1
}

fn parse_where_clause(mut p: ParseCtx, gp_packed: i64) {
    let gp_st = gp_packed >> 16
    let gp_cnt = gp_packed & 0xFFFF
    while !p_at(p, TK_LBRACE) && !p_at(p, TK_EQ) && !p_at(p, TK_SEMI) && !p_eof(p) {
        if p_at_sym(p, SYM_REQUIRES) || p_at_sym(p, SYM_ENSURES) { break }
        if gp_cnt > 0 && p.lx.tok_kind[p.pos] == TK_IDENT && p_peek_kind(p, 1) == TK_COLON {
            let tsym: i64 = p.lx.tok_sym[p.pos]
            var found: i64 = -1
            var gi: i64 = 0
            while gi < gp_cnt {
                if p.gp_name[gp_st + gi] == tsym { found = gp_st + gi; break }
                gi += 1
            }
            p.pos += 2
            let bt = parse_type(mut p)
            if found >= 0 { gp_append_bound(mut p, found, g_n_sym0[bt]) }
            while p_eat(mut p, TK_PLUS) {
                let bt2 = parse_type(mut p)
                if found >= 0 { gp_append_bound(mut p, found, g_n_sym0[bt2]) }
            }
            let _ = p_eat(mut p, TK_COMMA)
            continue
        }
        p_bump(mut p)
    }
}

// Parse explicit type argument list `[T1, T2, ...]` into `p.targ_nodes`; returns packed `(start << 16) | count` or `0`.
fn parse_type_args_brackets(mut p: ParseCtx) -> i64 {
    if !p_at(p, TK_LBRACKET) { return 0 }
    p.pos += 1
    var args = Vec.with_capacity(4)
    while !p_at(p, TK_RBRACKET) && !p_eof(p) {
        let loop_pos = p.pos
        args.push(parse_type(mut p))
        if !p_eat(mut p, TK_COMMA) { break }
        if p.pos == loop_pos { p_bump(mut p) }
    }
    p_expect(mut p, TK_RBRACKET, "`]`")
    let cnt = args.len()
    if cnt <= 0 { return 0 }
    let st = p.targ_nodes.len()
    var i: i64 = 0
    while i < cnt {
        p.targ_nodes.push(args[i])
        i += 1
    }
    (st << 16) | (cnt & 0xFFFF)
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------
fn parse_of_prov_clause(mut p: ParseCtx) -> i64 {
    if !p_at_sym(p, SYM_OF) || p_peek_kind(p, 1) != TK_LPAREN { return 0 }
    p.pos += 2
    var sb = StringBuilder.with_capacity(32)
    var depth: i64 = 1
    while !p_eof(p) && depth > 0 {
        if p_at(p, TK_LPAREN) { depth += 1; sb.push_byte(40); p.pos += 1 }
        else if p_at(p, TK_RPAREN) {
            depth -= 1
            if depth > 0 { sb.push_byte(41) }
            p.pos += 1
        } else if p_at(p, TK_COMMA) { sb.push_byte(44); p.pos += 1 }
        else if p_at(p, TK_DOT) { sb.push_byte(46); p.pos += 1 }
        else { sb.push_str(p_text(p)); p_bump(mut p) }
    }
    p_intern_str(mut p, sb.finish())
}

fn parse_type(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var base = parse_base_type(mut p)
    // Optional `?` (Option)
    while p_eat(mut p, TK_QUESTION) {
        base = p_new_sym(mut p, NK_TY_OPT, st, p_prev_end(p), base, 0, 0, 0, 0, 0)
    }
    // Optional trailing provenance clause `of(static)` / `of(a, b)` on any type
    if p_at_sym(p, SYM_OF) && p_peek_kind(p, 1) == TK_LPAREN {
        let ps = parse_of_prov_clause(mut p)
        if ps > 0 { p_set_ty_prov(mut p, base, ps) }
    }
    // Optional structural union `A | B` (suppressed inside `|param: Ty|` closure param lists)
    if p.no_pipe_type == 0 && p_at(p, TK_PIPE) {
        let mark = p.kid_stk.len()
        p.kid_stk.push(base)
        while p_eat(mut p, TK_PIPE) {
            var rhs = parse_base_type(mut p)
            while p_eat(mut p, TK_QUESTION) {
                rhs = p_new_sym(mut p, NK_TY_OPT, st, p_prev_end(p), rhs, 0, 0, 0, 0, 0)
            }
            p.kid_stk.push(rhs)
        }
        p.has_err_union = 1
        let uid = p_new_sym(mut p, NK_TY_UNION, st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
        p_commit_kids(mut p, uid, mark)
        return uid
    }
    base
}

fn parse_base_type(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    let k0 = p.lx.tok_kind[p.pos]
    // Fast path: plain identifier type (`i64`, `str`, `bool`, `Vec`, `MirMod`, etc.)
    if k0 == TK_IDENT {
        let s0: i64 = p.lx.tok_sym[p.pos]
        if s0 == SYM_REF {
            if p_peek_kind(p, 1) == TK_FN {
                p.pos += 1
                let fn_ty = parse_base_type(mut p)
                if g_n_kind[fn_ty] == NK_TY_FN { g_n_i3[fn_ty] = g_n_i3[fn_ty] | FN_QUAL_REF }
                return fn_ty
            }
            p.pos += 1
            var is_mut: i64 = 0
            if p_eat(mut p, TK_MUT) { is_mut = 1 }
            let inner = parse_base_type(mut p)
            var prov_sym: i64 = 0
            if p_at_sym(p, SYM_OF) {
                p.pos += 1
                if p_at(p, TK_LPAREN) {
                    p.pos += 1
                    var sb = StringBuilder.with_capacity(32)
                    var depth: i64 = 1
                    while !p_eof(p) && depth > 0 {
                        if p_at(p, TK_LPAREN) { depth += 1; sb.push_byte(40); p.pos += 1 }
                        else if p_at(p, TK_RPAREN) {
                            depth -= 1
                            if depth > 0 { sb.push_byte(41) }
                            p.pos += 1
                        } else if p_at(p, TK_COMMA) { sb.push_byte(44); p.pos += 1 }
                        else if p_at(p, TK_DOT) { sb.push_byte(46); p.pos += 1 }
                        else { sb.push_str(p_text(p)); p_bump(mut p) }
                    }
                    prov_sym = p_intern_str(mut p, sb.finish())
                }
            }
            return p_new_sym(mut p, NK_TY_REF, st, p_prev_end(p), is_mut, inner, 0, 0, prov_sym, 0)
        }
        if s0 == SYM_OF && p_peek_kind(p, 1) == TK_LPAREN {
            p.pos += 1
            p_skip_balanced(mut p, TK_LPAREN, TK_RPAREN)
            return p_new_sym(mut p, NK_TY_PATH, st, p_prev_end(p), 0, 0, 0, 0, SYM_OF, SYM_OF)
        }
        if s0 == SYM_OWN {
            p.pos += 1
            let _ = p_eat(mut p, TK_MUT)
            let inner = parse_base_type(mut p)
            if g_n_kind[inner] == NK_TY_FN { g_n_i3[inner] = g_n_i3[inner] | FN_QUAL_OWN }
            return inner
        }
        if p_peek_kind(p, 1) == TK_FN && str.eq(p_sym_str(p, s0), "once") {
            p.pos += 1
            let inner = parse_base_type(mut p)
            if g_n_kind[inner] == NK_TY_FN { g_n_i3[inner] = g_n_i3[inner] | FN_QUAL_ONCE }
            return inner
        }
        p.pos += 1
        var full_sym = s0
        var last_sym = s0
        if p.lx.tok_kind[p.pos] == TK_DOT {
            var full_sb = StringBuilder.with_capacity(32)
            full_sb.push_str(p_sym_str(p, s0))
            while p_eat(mut p, TK_DOT) {
                last_sym = p_ident_sym(mut p)
                full_sb.push_byte(46)
                full_sb.push_str(p_sym_str(p, last_sym))
            }
            full_sym = p_intern_str(mut p, full_sb.finish())
        }
        if p.lx.tok_kind[p.pos] == TK_LBRACKET && p.lx.tok_nl[p.pos] == 0 {
            p.pos += 1
            let mark = p.kid_stk.len()
            while !p_at(p, TK_RBRACKET) && !p_eof(p) {
                let _pk = parse_type(mut p)
                p.kid_stk.push(_pk)
                if !p_eat(mut p, TK_COMMA) { break }
            }
            p_expect(mut p, TK_RBRACKET, "`]`")
            let id = p_new_sym(mut p, NK_TY_PATH, st, p_prev_end(p), 0, 0, 0, 0, full_sym, last_sym)
            p_commit_kids(mut p, id, mark)
            return id
        }
        return p_new_sym(mut p, NK_TY_PATH, st, p_prev_end(p), 0, 0, 0, 0, full_sym, last_sym)
    }
    // `&[mut] T`
    if k0 == TK_AMP {
        p.pos += 1
        var is_mut: i64 = 0
        if p_eat(mut p, TK_MUT) { is_mut = 1 }
        let inner = parse_base_type(mut p)
        var prov_sym: i64 = 0
        if p_at_sym(p, SYM_OF) {
            p.pos += 1
            if p_at(p, TK_LPAREN) {
                p.pos += 1
                var sb = StringBuilder.with_capacity(32)
                var depth: i64 = 1
                while !p_eof(p) && depth > 0 {
                    if p_at(p, TK_LPAREN) { depth += 1; sb.push_byte(40); p.pos += 1 }
                    else if p_at(p, TK_RPAREN) {
                        depth -= 1
                        if depth > 0 { sb.push_byte(41) }
                        p.pos += 1
                    } else if p_at(p, TK_COMMA) { sb.push_byte(44); p.pos += 1 }
                    else if p_at(p, TK_DOT) { sb.push_byte(46); p.pos += 1 }
                    else { sb.push_str(p_text(p)); p_bump(mut p) }
                }
                prov_sym = p_intern_str(mut p, sb.finish())
            }
        }
        return p_new_sym(mut p, NK_TY_REF, st, p_prev_end(p), is_mut, inner, 0, 0, prov_sym, 0)
    }
    // `mut T`
    if k0 == TK_MUT {
        p.pos += 1
        let inner = parse_base_type(mut p)
        return p_new_sym(mut p, NK_TY_REF, st, p_prev_end(p), 1, inner, 0, 0, 0, 0)
    }
    // `dyn Trait`
    if k0 == TK_DYN {
        p.pos += 1
        let inner = parse_base_type(mut p)
        g_n_start[inner] = st
        p_mark_dyn_ty(mut p, inner)
        return inner
    }
    // `never`, `Never`, or `!`
    if k0 == TK_NEVER || k0 == TK_BANG || (k0 == TK_IDENT && p.lx.tok_sym[p.pos] == SYM_NEVER_UPPER) {
        p.pos += 1
        return p_new_sym(mut p, NK_TY_NEVER, st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
    }
    // Refined type `{ x: T | pred }`
    if k0 == TK_LBRACE {
        p.pos += 1
        let bsym = p_ident_sym(mut p)
        p_expect(mut p, TK_COLON, "`:`")
        let saved_np = p.no_pipe_type
        p.no_pipe_type = 1
        let bty = parse_type(mut p)
        p.no_pipe_type = saved_np
        var pred: i64 = -1
        if p_eat(mut p, TK_PIPE) {
            pred = parse_expr(mut p)
        }
        p_expect(mut p, TK_RBRACE, "`}`")
        return p_new_sym(mut p, NK_TY_REFINED, st, p_prev_end(p), bty, pred, 0, 0, bsym, 0)
    }
    // Slice `[T]` or fixed array `[T; N]`
    if k0 == TK_LBRACKET {
        p.pos += 1
        let elem = parse_type(mut p)
        if p_eat(mut p, TK_SEMI) {
            let len_e = parse_expr(mut p)
            p_expect(mut p, TK_RBRACKET, "`]`")
            return p_new_sym(mut p, NK_TY_ARRAY, st, p_prev_end(p), elem, len_e, 0, 0, 0, 0)
        }
        p_expect(mut p, TK_RBRACKET, "`]`")
        return p_new_sym(mut p, NK_TY_SLICE, st, p_prev_end(p), elem, 0, 0, 0, 0, 0)
    }
    // Tuple / unit `(T1, T2)` or `()`
    if k0 == TK_LPAREN {
        p.pos += 1
        if p_eat(mut p, TK_RPAREN) {
            return p_new_sym(mut p, NK_TY_UNIT, st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
        }
        let mark = p.kid_stk.len()
        while !p_at(p, TK_RPAREN) && !p_eof(p) {
            let _pk = parse_type(mut p)
            p.kid_stk.push(_pk)
            if !p_eat(mut p, TK_COMMA) { break }
        }
        p_expect(mut p, TK_RPAREN, "`)`")
        let id = p_new_sym(mut p, NK_TY_TUPLE, st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
        p_commit_kids(mut p, id, mark)
        return id
    }
    // Function type `fn(T1, T2) -> R` or C function pointer `extern ["C"] fn(T1, T2) -> R`
    if k0 == TK_FN || k0 == TK_EXTERN {
        var is_cfn: i64 = 0
        if k0 == TK_EXTERN {
            p.pos += 1
            if p_at(p, TK_STR) { p.pos += 1 }
            is_cfn = 1
        }
        p_expect(mut p, TK_FN, "`fn`")
        p_expect(mut p, TK_LPAREN, "`(`")
        let mark = p.kid_stk.len()
        var is_var: i64 = 0
        while !p_at(p, TK_RPAREN) && !p_eof(p) {
            if is_cfn != 0 && p_eat(mut p, TK_DOTDOTDOT) {
                is_var = 1
                break
            }
            // Allow optional `name: Type` parameter syntax in function pointer types
            if p_at(p, TK_IDENT) && p_peek_kind(p, 1) == TK_COLON {
                p.pos += 2
            }
            let _pk = parse_type(mut p)
            p.kid_stk.push(_pk)
            if !p_eat(mut p, TK_COMMA) { break }
        }
        p_expect(mut p, TK_RPAREN, "`)`")
        var rty: i64 = -1
        if p_eat(mut p, TK_ARROW) {
            rty = parse_base_type(mut p)
            while p_eat(mut p, TK_QUESTION) {
                rty = p_new_sym(mut p, NK_TY_OPT, st, p_prev_end(p), rty, 0, 0, 0, 0, 0)
            }
        }
        if p_eat(mut p, TK_THROWS) { let _ = parse_type_or_union(mut p) }
        var fn_eff_sym: i64 = 0
        if p_eat(mut p, TK_WITH) { fn_eff_sym = parse_effect_row_skip(mut p) }
        let id = p_new_sym(mut p, NK_TY_FN, st, p_prev_end(p), rty, is_cfn, is_var, 0, fn_eff_sym, 0)
        p_commit_kids(mut p, id, mark)
        return id
    }
    // Keyword-as-type-name (`Self`, etc.)
    let first_sym = p_ident_sym(mut p)
    var full_sym = first_sym
    var last_sym = first_sym
    if p.lx.tok_kind[p.pos] == TK_DOT {
        var full_sb = StringBuilder.with_capacity(32)
        full_sb.push_str(p_sym_str(p, first_sym))
        while p_eat(mut p, TK_DOT) {
            last_sym = p_ident_sym(mut p)
            full_sb.push_byte(46)
            full_sb.push_str(p_sym_str(p, last_sym))
        }
        full_sym = p_intern_str(mut p, full_sb.finish())
    }
    if p.lx.tok_kind[p.pos] == TK_LBRACKET && p.lx.tok_nl[p.pos] == 0 {
        p.pos += 1
        let mark = p.kid_stk.len()
        while !p_at(p, TK_RBRACKET) && !p_eof(p) {
            let _pk = parse_type_or_union(mut p)
            p.kid_stk.push(_pk)
            if !p_eat(mut p, TK_COMMA) { break }
        }
        p_expect(mut p, TK_RBRACKET, "`]`")
        let id = p_new_sym(mut p, NK_TY_PATH, st, p_prev_end(p), 0, 0, 0, 0, full_sym, last_sym)
        p_commit_kids(mut p, id, mark)
        return id
    }
    p_new_sym(mut p, NK_TY_PATH, st, p_prev_end(p), 0, 0, 0, 0, full_sym, last_sym)
}

fn parse_type_or_union(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    let first = parse_type(mut p)
    if !p_at(p, TK_PIPE) { return first }
    let mark = p.kid_stk.len()
    p.kid_stk.push(first)
    while p_eat(mut p, TK_PIPE) {
        let _pk = parse_type(mut p)
        p.kid_stk.push(_pk)
    }
    p.has_err_union = 1
    let id = p_new_sym(mut p, NK_TY_UNION, st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
    p_commit_kids(mut p, id, mark)
    id
}

fn parse_effect_row_skip(mut p: ParseCtx) -> i64 {
    if p_eat(mut p, TK_LBRACE) {
        var first_sym: i64 = 0
        while !p_at(p, TK_RBRACE) && !p_eof(p) {
            let et = parse_type(mut p)
            if first_sym == 0 { first_sym = g_n_sym0[et] }
            if !p_eat(mut p, TK_COMMA) && !p_eat(mut p, TK_PLUS) { break }
        }
        p_expect(mut p, TK_RBRACE, "`}`")
        return first_sym
    }
    if p_eat(mut p, TK_LPAREN) {
        var first_sym: i64 = 0
        while !p_at(p, TK_RPAREN) && !p_eof(p) {
            let et = parse_type(mut p)
            if first_sym == 0 { first_sym = g_n_sym0[et] }
            if !p_eat(mut p, TK_COMMA) && !p_eat(mut p, TK_PLUS) { break }
        }
        p_expect(mut p, TK_RPAREN, "`)`")
        return first_sym
    }
    let et0 = parse_type(mut p)
    let first_sym: i64 = g_n_sym0[et0]
    while p_eat(mut p, TK_PLUS) {
        let _ = parse_type(mut p)
    }
    first_sym
}

// ---------------------------------------------------------------------------
// Patterns
// ---------------------------------------------------------------------------
fn parse_pattern(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var first = parse_base_pattern(mut p)
    if p_at(p, TK_PIPE) {
        let mark = p.kid_stk.len()
        p.kid_stk.push(first)
        while p_eat(mut p, TK_PIPE) {
            let _pk = parse_base_pattern(mut p)
            p.kid_stk.push(_pk)
        }
        let id = p_new_sym(mut p, NK_PAT_OR, st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
        p_commit_kids(mut p, id, mark)
        return id
    }
    first
}

fn parse_base_pattern(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    let k0 = p.lx.tok_kind[p.pos]
    // Fast path: plain identifier or `_` (98% of `let x = ...` / `var i = ...`)
    if k0 == TK_IDENT {
        let s0: i64 = p.lx.tok_sym[p.pos]
        if s0 == SYM_UNDERSCORE {
            p.pos += 1
            return p_new_sym(mut p, NK_PAT_WILD, st, p_prev_end(p), 0, 0, 0, 0, SYM_UNDERSCORE, 0)
        }
        if !(s0 == SYM_REF && p_peek_kind(p, 1) == TK_IDENT) {
            p.pos += 1
            let nk = p.lx.tok_kind[p.pos]
            if nk != TK_DOT && !(nk == TK_LBRACKET && p.lx.tok_nl[p.pos] == 0) &&
                !(nk == TK_LPAREN && p.lx.tok_nl[p.pos] == 0) && !(nk == TK_LBRACE && p.lx.tok_nl[p.pos] == 0)
            {
                return p_new_sym(mut p, NK_PAT_IDENT, st, p_prev_end(p), 0, 0, 0, 0, s0, 0)
            }
            // Fall through to qualified/variant pattern starting with `s0`
            return parse_ident_pattern_tail(mut p, st, 0, s0)
        }
    }
    // Negative number literal or range pattern
    if k0 == TK_MINUS && (p_peek_kind(p, 1) == TK_INT || p_peek_kind(p, 1) == TK_FLOAT) {
        p.pos += 1
        let v = 0 - p_int(p)
        p.pos += 1
        let lit = p_new_sym(mut p, NK_LIT_INT, st, p_prev_end(p), v, 0, 0, 0, 0, 0)
        if p_at(p, TK_DOTDOT) || p_at(p, TK_DOTDOTEQ) {
            var incl: i64 = 0
            if p_at(p, TK_DOTDOTEQ) { incl = 1 }
            p.pos += 1
            let hi = parse_pat_lit_expr(mut p)
            return p_new_sym(mut p, NK_PAT_RANGE, st, p_prev_end(p), lit, hi, incl, 0, 0, 0)
        }
        return p_new_sym(mut p, NK_PAT_LIT, st, p_prev_end(p), lit, 0, 0, 0, 0, 0)
    }
    if k0 == TK_INT || k0 == TK_CHAR || k0 == TK_BYTE || k0 == TK_STR || k0 == TK_TRUE || k0 == TK_FALSE {
        let lit = parse_pat_lit_expr(mut p)
        if p_at(p, TK_DOTDOT) || p_at(p, TK_DOTDOTEQ) {
            var incl: i64 = 0
            if p_at(p, TK_DOTDOTEQ) { incl = 1 }
            p.pos += 1
            let hi = parse_pat_lit_expr(mut p)
            return p_new_sym(mut p, NK_PAT_RANGE, st, p_prev_end(p), lit, hi, incl, 0, 0, 0)
        }
        return p_new_sym(mut p, NK_PAT_LIT, st, p_prev_end(p), lit, 0, 0, 0, 0, 0)
    }
    // Tuple pattern `(a, b)`
    if k0 == TK_LPAREN {
        p.pos += 1
        let mark = p.kid_stk.len()
        while !p_at(p, TK_RPAREN) && !p_eof(p) {
            let _pk = parse_pattern(mut p)
            p.kid_stk.push(_pk)
            if !p_eat(mut p, TK_COMMA) { break }
        }
        p_expect(mut p, TK_RPAREN, "`)`")
        let id = p_new_sym(mut p, NK_PAT_TUPLE, st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
        p_commit_kids(mut p, id, mark)
        return id
    }
    // Shorthand enum variant `.Variant(...)`
    if k0 == TK_DOT {
        p.pos += 1
        let vsym = p_ident_sym(mut p)
        let mark = p.kid_stk.len()
        if p_eat(mut p, TK_LPAREN) {
            while !p_at(p, TK_RPAREN) && !p_eof(p) {
                let _pk = parse_pattern(mut p)
                p.kid_stk.push(_pk)
                if !p_eat(mut p, TK_COMMA) { break }
            }
            p_expect(mut p, TK_RPAREN, "`)`")
        } else if p_eat(mut p, TK_LBRACE) {
            while !p_at(p, TK_RBRACE) && !p_eof(p) {
                if p_eat(mut p, TK_DOTDOT) { break }
                let fsym = p_ident_sym(mut p)
                if p_eat(mut p, TK_COLON) { let _pk = parse_pattern(mut p); p.kid_stk.push(_pk) }
                else { let _pk = p_new_sym(mut p, NK_PAT_IDENT, st, p_prev_end(p), 0, 0, 0, 0, fsym, 0); p.kid_stk.push(_pk) }
                if !p_eat(mut p, TK_COMMA) { break }
            }
            p_expect(mut p, TK_RBRACE, "`}`")
        }
        let id = p_new_sym(mut p, NK_PAT_VARIANT, st, p_prev_end(p), 0, 0, 0, 0, vsym, vsym)
        p_commit_kids(mut p, id, mark)
        return id
    }
    // `mut x` or `ref x` or `&x`
    var is_mut: i64 = 0
    if p_eat(mut p, TK_MUT) { is_mut = 1 }
    if p_eat(mut p, TK_AMP) {
        if p_eat(mut p, TK_MUT) { is_mut = 1 }
    }
    if p_at_sym(p, SYM_REF) && p_peek_kind(p, 1) == TK_IDENT {
        p.pos += 1
        if p_eat(mut p, TK_MUT) { is_mut = 1 }
    }
    let first_sym = p_ident_sym(mut p)
    parse_ident_pattern_tail(mut p, st, is_mut, first_sym)
}

fn parse_ident_pattern_tail(mut p: ParseCtx, st: i64, is_mut: i64, first_sym: i64) -> i64 {
    var full_sym = first_sym
    var last_sym = first_sym
    var has_dot = false
    var pat_targs: i64 = 0
    if p.lx.tok_kind[p.pos] == TK_LBRACKET && p.lx.tok_nl[p.pos] == 0 && is_type_arg_brackets(p, first_sym) {
        pat_targs = parse_type_args_brackets(mut p)
    }
    if p.lx.tok_kind[p.pos] == TK_DOT {
        has_dot = true
        var full_sb = StringBuilder.with_capacity(32)
        full_sb.push_str(p_sym_str(p, first_sym))
        while p_eat(mut p, TK_DOT) {
            last_sym = p_ident_sym(mut p)
            full_sb.push_byte(46)
            full_sb.push_str(p_sym_str(p, last_sym))
            if p.lx.tok_kind[p.pos] == TK_LBRACKET && p.lx.tok_nl[p.pos] == 0 && is_type_arg_brackets(p, last_sym) {
                pat_targs = parse_type_args_brackets(mut p)
            }
        }
        full_sym = p_intern_str(mut p, full_sb.finish())
    }
    if p.lx.tok_kind[p.pos] == TK_LPAREN && p.lx.tok_nl[p.pos] == 0 {
        p.pos += 1
        let mark = p.kid_stk.len()
        while !p_at(p, TK_RPAREN) && !p_eof(p) {
            let _pk = parse_pattern(mut p)
            p.kid_stk.push(_pk)
            if !p_eat(mut p, TK_COMMA) { break }
        }
        p_expect(mut p, TK_RPAREN, "`)`")
        let id = p_new_sym(mut p, NK_PAT_VARIANT, st, p_prev_end(p), 0, 0, 0, 0, last_sym, full_sym)
        p_commit_kids(mut p, id, mark)
        if pat_targs != 0 { p_set_targs(mut p, id, pat_targs >> 16, pat_targs & 0xFFFF) }
        return id
    }
    if p.lx.tok_kind[p.pos] == TK_LBRACE && p.lx.tok_nl[p.pos] == 0 {
        p.pos += 1
        let mark = p.kid_stk.len()
        while !p_at(p, TK_RBRACE) && !p_eof(p) {
            if p_eat(mut p, TK_DOTDOT) { let _ = p_eat(mut p, TK_COMMA); break }
            let fsym = p_ident_sym(mut p)
            if p_eat(mut p, TK_COLON) { let _pk = parse_pattern(mut p); p.kid_stk.push(_pk) }
            else { let _pk = p_new_sym(mut p, NK_PAT_IDENT, st, p_prev_end(p), 0, 0, 0, 0, fsym, 0); p.kid_stk.push(_pk) }
            if !p_eat(mut p, TK_COMMA) { break }
        }
        p_expect(mut p, TK_RBRACE, "`}`")
        let id = p_new_sym(mut p, NK_PAT_VARIANT, st, p_prev_end(p), 0, 0, 0, 0, last_sym, full_sym)
        p_commit_kids(mut p, id, mark)
        if pat_targs != 0 { p_set_targs(mut p, id, pat_targs >> 16, pat_targs & 0xFFFF) }
        return id
    }
    if has_dot {
        let id = p_new_sym(mut p, NK_PAT_VARIANT, st, p_prev_end(p), 0, 0, 0, 0, last_sym, full_sym)
        if pat_targs != 0 { p_set_targs(mut p, id, pat_targs >> 16, pat_targs & 0xFFFF) }
        return id
    }
    p_new_sym(mut p, NK_PAT_IDENT, st, p_prev_end(p), is_mut, 0, 0, 0, first_sym, 0)
}

fn parse_pat_lit_expr(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    if p_eat(mut p, TK_MINUS) {
        let v = 0 - p_int(p)
        p.pos += 1
        return p_new_sym(mut p, NK_LIT_INT, st, p_prev_end(p), v, 0, 0, 0, 0, 0)
    }
    let k = p.lx.tok_kind[p.pos]
    if k == TK_INT {
        let v = p.lx.tok_int[p.pos]
        let sf = p.lx.tok_tag_sym[p.pos]
        p.pos += 1
        return p_new_sym(mut p, NK_LIT_INT, st, p_prev_end(p), v, 0, 0, 0, 0, sf)
    }
    if k == TK_CHAR {
        let v = p.lx.tok_int[p.pos]
        p.pos += 1
        return p_new_sym(mut p, NK_LIT_CHAR, st, p_prev_end(p), v, 0, 0, 0, 0, 0)
    }
    if k == TK_BYTE {
        let v = p.lx.tok_int[p.pos]
        p.pos += 1
        return p_new_sym(mut p, NK_LIT_BYTE, st, p_prev_end(p), v, 0, 0, 0, 0, 0)
    }
    if k == TK_STR {
        let lit = p.lx.tok_sym[p.pos]
        p.pos += 1
        return p_new_sym(mut p, NK_LIT_STR, st, p_prev_end(p), 0, 0, 0, 0, lit, 0)
    }
    if k == TK_TRUE {
        p.pos += 1
        return p_new_sym(mut p, NK_LIT_BOOL, st, p_prev_end(p), 1, 0, 0, 0, SYM_TRUE, 0)
    }
    if k == TK_FALSE {
        p.pos += 1
        return p_new_sym(mut p, NK_LIT_BOOL, st, p_prev_end(p), 0, 0, 0, 0, SYM_FALSE, 0)
    }
    p_bump(mut p)
    p_new_sym(mut p, NK_LIT_INT, st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
}

// ---------------------------------------------------------------------------
// Blocks & Statements
// ---------------------------------------------------------------------------
fn parse_block(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    p_expect(mut p, TK_LBRACE, "`{`")
    let mark = p.kid_stk.len()
    var tail: i64 = -1

    while !p_at(p, TK_RBRACE) && !p_eof(p) {
        let loop_pos = p.pos
        if p_eat(mut p, TK_SEMI) { continue }
        let k = p.lx.tok_kind[p.pos]
        if k == TK_LET || k == TK_VAR || k == TK_DEFER || k == TK_ERRDEFER || k == TK_CHECK || k == TK_USE {
            let _pk = parse_stmt(mut p)
            p.kid_stk.push(_pk)
            if p.pending_defer >= 0 {
                p.kid_stk.push(p.pending_defer)
                p.pending_defer = -1
            }
            let _ = p_eat(mut p, TK_SEMI)
        } else if k == TK_IDENT && p.lx.tok_sym[p.pos] == SYM_ASSERT {
            let _pk = parse_stmt(mut p)
            p.kid_stk.push(_pk)
            let _ = p_eat(mut p, TK_SEMI)
        } else if k == TK_FN || k == TK_STRUCT || k == TK_ENUM || k == TK_CONST || k == TK_TYPE {
            // Nested item inside block
            let _ = parse_item(mut p)
        } else {
            let e = parse_expr(mut p)
            if p_eat(mut p, TK_SEMI) {
                let _pk = p_new_sym(mut p, NK_STMT_EXPR, g_n_start[e], p_prev_end(p), e, 0, 0, 0, 0, 0)
                p.kid_stk.push(_pk)
            } else if p_at(p, TK_RBRACE) {
                tail = e
                break
            } else {
                let _pk = p_new_sym(mut p, NK_STMT_EXPR, g_n_start[e], g_n_end[e], e, 0, 0, 0, 0, 0)
                p.kid_stk.push(_pk)
            }
        }
        if p.pos == loop_pos { p_bump(mut p) }
    }
    let en = p_expect(mut p, TK_RBRACE, "`}`")
    let id = p_new_sym(mut p, NK_BLOCK, st, en, tail, 0, 0, 0, 0, 0)
    p_commit_kids(mut p, id, mark)
    id
}

fn parse_stmt(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    let k = p.lx.tok_kind[p.pos]
    if k == TK_LET || k == TK_VAR || k == TK_USE {
        var is_var = k == TK_VAR
        let is_use = k == TK_USE
        p.pos += 1
        if is_use && p_eat(mut p, TK_MUT) { is_var = true }
        var is_ref: i64 = 0
        if p_eat(mut p, TK_AMP) { is_ref = 1 }
        else if p_at_sym(p, SYM_REF) && p_peek_kind(p, 1) == TK_IDENT {
            p.pos += 1
            is_ref = 1
        }
        let pat = parse_pattern(mut p)
        var bsym: i64 = 0
        if g_n_kind[pat] == NK_PAT_IDENT { bsym = g_n_sym0[pat] }
        var ty: i64 = -1
        if p_eat(mut p, TK_COLON) { ty = parse_type(mut p) }
        var init_e: i64 = -1
        if p_eat(mut p, TK_EQ) { init_e = parse_expr(mut p) }
        var sk = NK_STMT_LET
        if is_var { sk = NK_STMT_VAR }
        // `let pat = expr else { ... }` irrefutable early-exit binding
        if k == TK_LET && p_eat(mut p, TK_ELSE) {
            let else_blk = parse_block(mut p)
            let sid = p_new_sym(mut p, NK_STMT_LET, st, p_prev_end(p), ty, init_e, is_ref, pat, bsym, 0)
            let emark = p.kid_stk.len()
            p.kid_stk.push(else_blk)
            p_commit_kids(mut p, sid, emark)
            return sid
        }
        // Checked `use [mut] f = expr [on_close { [e =>] ... }]` scope:
        // binds `f` and schedules compiler-checked LIFO `defer { f.close() [catch e => ...] }`.
        if is_use && bsym > 0 && bsym != SYM_UNDERSCORE {
            let end_bind = p_prev_end(p)
            var has_on_close = false
            var oc_err_sym: i64 = SYM_UNDERSCORE
            var oc_blk: i64 = -1
            if p_at_sym(p, SYM_ON_CLOSE) {
                has_on_close = true
                p.pos += 1
                let ost = p_start(p)
                p_expect(mut p, TK_LBRACE, "`{`")
                if p_at(p, TK_IDENT) && p_peek_kind(p, 1) == TK_FATARROW {
                    oc_err_sym = p_ident_sym(mut p)
                    p.pos += 1
                }
                let omark = p.kid_stk.len()
                var otail: i64 = -1
                while !p_at(p, TK_RBRACE) && !p_eof(p) {
                    let olp = p.pos
                    if p_eat(mut p, TK_SEMI) { continue }
                    let ok = p.lx.tok_kind[p.pos]
                    if ok == TK_LET || ok == TK_VAR || ok == TK_DEFER || ok == TK_ERRDEFER || ok == TK_CHECK || ok == TK_USE ||
                        (ok == TK_IDENT && p.lx.tok_sym[p.pos] == SYM_ASSERT)
                    {
                        let _opk = parse_stmt(mut p)
                        p.kid_stk.push(_opk)
                        if p.pending_defer >= 0 {
                            p.kid_stk.push(p.pending_defer)
                            p.pending_defer = -1
                        }
                        let _ = p_eat(mut p, TK_SEMI)
                    } else {
                        let oe = parse_expr(mut p)
                        if p_eat(mut p, TK_SEMI) {
                            p.kid_stk.push(p_new_sym(mut p, NK_STMT_EXPR, g_n_start[oe], p_prev_end(p), oe, 0, 0, 0, 0, 0))
                        } else if p_at(p, TK_RBRACE) {
                            otail = oe
                            break
                        } else {
                            p.kid_stk.push(p_new_sym(mut p, NK_STMT_EXPR, g_n_start[oe], g_n_end[oe], oe, 0, 0, 0, 0, 0))
                        }
                    }
                    if p.pos == olp { p_bump(mut p) }
                }
                let oen = p_expect(mut p, TK_RBRACE, "`}`")
                oc_blk = p_new_sym(mut p, NK_BLOCK, ost, oen, otail, 0, 0, 0, 0, 0)
                p_commit_kids(mut p, oc_blk, omark)
            }
            let recv_p = p_new_sym(mut p, NK_PATH, st, end_bind, 0, 0, 0, 0, bsym, bsym)
            var close_expr = p_new_sym(mut p, NK_METHOD_CALL, st, end_bind, recv_p, 0, 0, 0, p_intern_str(mut p, "close"), 0)
            if has_on_close && oc_blk >= 0 {
                close_expr = p_new_sym(mut p, NK_CATCH, st, p_prev_end(p), close_expr, oc_blk, 0, 0, oc_err_sym, 0)
            }
            p.pending_defer = p_new_sym(mut p, NK_STMT_DEFER, st, p_prev_end(p), close_expr, 2, 0, 0, 0, 0)
            return p_new_sym(mut p, sk, st, end_bind, ty, init_e, is_ref, pat, bsym, 1)
        }
        return p_new_sym(mut p, sk, st, p_prev_end(p), ty, init_e, is_ref, pat, bsym, 0)
    }
    if k == TK_DEFER || k == TK_ERRDEFER {
        var is_err: i64 = 0
        if k == TK_ERRDEFER { is_err = 1 }
        p.pos += 1
        let e = parse_expr(mut p)
        return p_new_sym(mut p, NK_STMT_DEFER, st, p_prev_end(p), e, is_err, 0, 0, 0, 0)
    }
    if k == TK_CHECK {
        p.pos += 1
        let saved = p.no_struct
        p.no_struct = 1
        let cond = parse_expr(mut p)
        p.no_struct = saved
        p_expect(mut p, TK_ELSE, "`else`")
        let else_e = parse_expr(mut p)
        return p_new_sym(mut p, NK_STMT_CHECK, st, p_prev_end(p), cond, else_e, 0, 0, 0, 0)
    }
    if k == TK_IDENT && p.lx.tok_sym[p.pos] == SYM_ASSERT {
        p.pos += 1
        var cond: i64 = -1
        var msg: i64 = -1
        let open = p.pos
        var whole = true
        if p_eat(mut p, TK_LPAREN) {
            cond = parse_expr(mut p)
            if p_eat(mut p, TK_COMMA) {
                if !p_at(p, TK_RPAREN) { msg = parse_expr(mut p) }
                p_expect(mut p, TK_RPAREN, "`)`")
                whole = false
            } else {
                p_expect(mut p, TK_RPAREN, "`)`")
                // `assert (a ?? 0) == 5`: the parentheses were only the start of the condition
                let nk: i64 = p.lx.tok_kind[p.pos]
                whole = nk == TK_AMPAMP || nk == TK_PIPEPIPE ||
                    (p.lx.tok_nl[p.pos] == 0 && nk != TK_SEMI && nk != TK_RBRACE && nk != TK_EOF)
                if whole { p.pos = open }
            }
        }
        if whole {
            cond = parse_expr(mut p)
            if p_eat(mut p, TK_COMMA) { msg = parse_expr(mut p) }
        }
        return p_new_sym(mut p, NK_STMT_ASSERT, st, p_prev_end(p), cond, msg, 0, 0, 0, 0)
    }
    let e = parse_expr(mut p)
    p_new_sym(mut p, NK_STMT_EXPR, st, p_prev_end(p), e, 0, 0, 0, 0, 0)
}

// ---------------------------------------------------------------------------
// Expressions (Precedence Climbing)
// ---------------------------------------------------------------------------
fn parse_expr(mut p: ParseCtx) -> i64 {
    parse_assign(mut p)
}

fn parse_assign(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    let lhs = parse_coalesce(mut p)
    let k = p.lx.tok_kind[p.pos]
    var aop: i64 = 0
    if k == TK_EQ { aop = AOP_ASSIGN }
    else if k >= TK_PLUSEQ && k <= TK_SHREQ {
        if k == TK_PLUSEQ { aop = AOP_ADD }
        else if k == TK_MINUSEQ { aop = AOP_SUB }
        else if k == TK_STAREQ { aop = AOP_MUL }
        else if k == TK_SLASHEQ { aop = AOP_DIV }
        else if k == TK_PERCENTEQ { aop = AOP_MOD }
        else if k == TK_AMPEQ { aop = AOP_BITAND }
        else if k == TK_PIPEEQ { aop = AOP_BITOR }
        else if k == TK_CARETEQ { aop = AOP_BITXOR }
        else if k == TK_SHLEQ { aop = AOP_SHL }
        else if k == TK_SHREQ { aop = AOP_SHR }
    }
    if aop != 0 {
        p.pos += 1
        let rhs = parse_assign(mut p)
        return p_new_sym(mut p, NK_ASSIGN, st, p_prev_end(p), aop, lhs, rhs, 0, 0, 0)
    }
    lhs
}

fn parse_coalesce(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var lhs = parse_or(mut p)
    while p_eat(mut p, TK_QUESTQUEST) {
        let rhs = parse_or(mut p)
        lhs = p_new_sym(mut p, NK_BINARY, st, p_prev_end(p), BOP_COALESCE, lhs, rhs, 0, 0, 0)
    }
    lhs
}

fn parse_or(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var lhs = parse_and(mut p)
    while p_eat(mut p, TK_PIPEPIPE) {
        let rhs = parse_and(mut p)
        lhs = p_new_sym(mut p, NK_BINARY, st, p_prev_end(p), BOP_OR, lhs, rhs, 0, 0, 0)
    }
    lhs
}

fn parse_and(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var lhs = parse_is(mut p)
    while p_eat(mut p, TK_AMPAMP) {
        let rhs = parse_is(mut p)
        lhs = p_new_sym(mut p, NK_BINARY, st, p_prev_end(p), BOP_AND, lhs, rhs, 0, 0, 0)
    }
    lhs
}

fn parse_is(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var lhs = parse_eq(mut p)
    if p_eat(mut p, TK_IS) {
        let pat = parse_pattern(mut p)
        lhs = p_new_sym(mut p, NK_IS, st, p_prev_end(p), lhs, pat, 0, 0, 0, 0)
    }
    lhs
}

fn parse_eq(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var lhs = parse_rel(mut p)
    while p.lx.tok_kind[p.pos] == TK_EQEQ || p.lx.tok_kind[p.pos] == TK_BANGEQ {
        let op = if p.lx.tok_kind[p.pos] == TK_BANGEQ { BOP_NE } else { BOP_EQ }
        p.pos += 1
        let rhs = parse_rel(mut p)
        lhs = p_new_sym(mut p, NK_BINARY, st, p_prev_end(p), op, lhs, rhs, 0, 0, 0)
    }
    lhs
}

fn parse_rel(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var lhs = parse_range(mut p)
    while true {
        let k = p.lx.tok_kind[p.pos]
        var op: i64 = 0
        if k == TK_LT { op = BOP_LT }
        else if k == TK_LTEQ { op = BOP_LE }
        else if k == TK_GT { op = BOP_GT }
        else if k == TK_GTEQ { op = BOP_GE }
        else { break }
        p.pos += 1
        let rhs = parse_range(mut p)
        lhs = p_new_sym(mut p, NK_BINARY, st, p_prev_end(p), op, lhs, rhs, 0, 0, 0)
    }
    lhs
}

fn parse_range(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    let k0 = p.lx.tok_kind[p.pos]
    if k0 == TK_DOTDOT || k0 == TK_DOTDOTEQ {
        let incl = if k0 == TK_DOTDOTEQ { 1 } else { 0 }
        p.pos += 1
        var rhs: i64 = -1
        if can_start_expr(p) { rhs = parse_bitor(mut p) }
        return p_new_sym(mut p, NK_RANGE, st, p_prev_end(p), -1, rhs, incl, 0, 0, 0)
    }
    var lhs = parse_bitor(mut p)
    let k1 = p.lx.tok_kind[p.pos]
    if k1 == TK_DOTDOT || k1 == TK_DOTDOTEQ {
        let incl = if k1 == TK_DOTDOTEQ { 1 } else { 0 }
        p.pos += 1
        var rhs: i64 = -1
        if can_start_expr(p) { rhs = parse_bitor(mut p) }
        return p_new_sym(mut p, NK_RANGE, st, p_prev_end(p), lhs, rhs, incl, 0, 0, 0)
    }
    lhs
}

fn parse_bitor(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var lhs = parse_bitxor(mut p)
    while p_eat(mut p, TK_PIPE) {
        let rhs = parse_bitxor(mut p)
        lhs = p_new_sym(mut p, NK_BINARY, st, p_prev_end(p), BOP_BITOR, lhs, rhs, 0, 0, 0)
    }
    lhs
}

fn parse_bitxor(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var lhs = parse_bitand(mut p)
    while p_eat(mut p, TK_CARET) {
        let rhs = parse_bitand(mut p)
        lhs = p_new_sym(mut p, NK_BINARY, st, p_prev_end(p), BOP_BITXOR, lhs, rhs, 0, 0, 0)
    }
    lhs
}

fn parse_bitand(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var lhs = parse_shift(mut p)
    while p_eat(mut p, TK_AMP) {
        let rhs = parse_shift(mut p)
        lhs = p_new_sym(mut p, NK_BINARY, st, p_prev_end(p), BOP_BITAND, lhs, rhs, 0, 0, 0)
    }
    lhs
}

fn parse_shift(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var lhs = parse_add(mut p)
    while p.lx.tok_kind[p.pos] == TK_SHL || p.lx.tok_kind[p.pos] == TK_SHR {
        let op = if p.lx.tok_kind[p.pos] == TK_SHR { BOP_SHR } else { BOP_SHL }
        p.pos += 1
        let rhs = parse_add(mut p)
        lhs = p_new_sym(mut p, NK_BINARY, st, p_prev_end(p), op, lhs, rhs, 0, 0, 0)
    }
    lhs
}

fn parse_add(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var lhs = parse_mul(mut p)
    while (p.lx.tok_kind[p.pos] == TK_PLUS || p.lx.tok_kind[p.pos] == TK_MINUS) && p.lx.tok_nl[p.pos] == 0 {
        let op = if p.lx.tok_kind[p.pos] == TK_MINUS { BOP_SUB } else { BOP_ADD }
        p.pos += 1
        let rhs = parse_mul(mut p)
        lhs = p_new_sym(mut p, NK_BINARY, st, p_prev_end(p), op, lhs, rhs, 0, 0, 0)
    }
    lhs
}

fn parse_mul(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var lhs = parse_cast(mut p)
    while p.lx.tok_nl[p.pos] == 0 {
        let k = p.lx.tok_kind[p.pos]
        var op: i64 = 0
        if k == TK_STAR { op = BOP_MUL }
        else if k == TK_SLASH { op = BOP_DIV }
        else if k == TK_PERCENT { op = BOP_MOD }
        else { break }
        p.pos += 1
        let rhs = parse_cast(mut p)
        lhs = p_new_sym(mut p, NK_BINARY, st, p_prev_end(p), op, lhs, rhs, 0, 0, 0)
    }
    lhs
}

fn parse_cast(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var lhs = parse_unary(mut p)
    while p_eat(mut p, TK_AS) {
        let ty = parse_type(mut p)
        lhs = p_new_sym(mut p, NK_CAST, st, p_prev_end(p), lhs, ty, 0, 0, 0, 0)
    }
    lhs
}

fn parse_unary(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    let k = p.lx.tok_kind[p.pos]
    if k == TK_MINUS {
        p.pos += 1
        let e = parse_unary(mut p)
        return p_new_sym(mut p, NK_UNARY, st, p_prev_end(p), UOP_NEG, e, 0, 0, 0, 0)
    }
    if k == TK_BANG {
        p.pos += 1
        let e = parse_unary(mut p)
        return p_new_sym(mut p, NK_UNARY, st, p_prev_end(p), UOP_NOT, e, 0, 0, 0, 0)
    }
    if k == TK_TILDE {
        p.pos += 1
        let e = parse_unary(mut p)
        return p_new_sym(mut p, NK_UNARY, st, p_prev_end(p), UOP_BITNOT, e, 0, 0, 0, 0)
    }
    if k == TK_TAKE {
        p.pos += 1
        let e = parse_unary(mut p)
        return p_new_sym(mut p, NK_UNARY, st, p_prev_end(p), UOP_TAKE, e, 0, 0, 0, 0)
    }
    if k == TK_MUT {
        p.pos += 1
        let e = parse_unary(mut p)
        return p_new_sym(mut p, NK_UNARY, st, p_prev_end(p), UOP_MUT, e, 0, 0, 0, 0)
    }
    if k == TK_AMP {
        p.pos += 1
        if p_eat(mut p, TK_MUT) {
            let e = parse_unary(mut p)
            return p_new_sym(mut p, NK_UNARY, st, p_prev_end(p), UOP_MUT, e, 0, 0, 0, 0)
        }
        return parse_unary(mut p)
    }
    parse_postfix(mut p)
}

fn parse_call_args_into(mut p: ParseCtx) {
    p_expect(mut p, TK_LPAREN, "`(`")
    let saved = p.no_struct
    p.no_struct = 0
    while !p_at(p, TK_RPAREN) && !p_eof(p) {
        let ast_st = p_start(p)
        var mode = PM_READ
        var label_sym: i64 = 0
        if p.lx.tok_kind[p.pos] == TK_IDENT && p_peek_kind(p, 1) == TK_COLON {
            label_sym = p.lx.tok_sym[p.pos]
            p.pos += 2
        }
        if p_eat(mut p, TK_MUT) { mode = PM_MUT }
        else if p_eat(mut p, TK_TAKE) { mode = PM_TAKE }
        let val = parse_expr(mut p)
        let _pk = p_new_sym(mut p, NK_ARG, ast_st, p_prev_end(p), val, mode, 0, 0, label_sym, 0)
        p.kid_stk.push(_pk)
        if !p_eat(mut p, TK_COMMA) { break }
    }
    p.no_struct = saved
    p_expect(mut p, TK_RPAREN, "`)`")
}

fn parse_postfix(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var expr = parse_primary(mut p)
    loop {
        let k = p.lx.tok_kind[p.pos]
        if k == TK_LPAREN && p.lx.tok_nl[p.pos] == 0 {
            let mark = p.kid_stk.len()
            parse_call_args_into(mut p)
            if p.no_struct == 0 && p.lx.tok_kind[p.pos] == TK_LBRACE && p.lx.tok_nl[p.pos] == 0 {
                let cl = parse_trailing_closure_block(mut p)
                let _pk = p_new_sym(mut p, NK_ARG, g_n_start[cl], g_n_end[cl], cl, 0, 0, 0, 0, 0)
                p.kid_stk.push(_pk)
            }
            let id = p_new_sym(mut p, NK_CALL, st, p_prev_end(p), expr, 0, 0, 0, 0, 0)
            p_commit_kids(mut p, id, mark)
            expr = id
            continue
        }
        if k == TK_DOT {
            // Do not steal a newline-prefixed `.Variant` match arm onto previous expression!
            if p.lx.tok_nl[p.pos] != 0 {
                let ns = p_peek_sym(p, 1)
                let c0 = p_sym_first(p, ns)
                if c0 >= 65 && c0 <= 90 { break }
            }
            p.pos += 1
            // Dynamic field access `val.(field)` or `val.(field.name)`
            if p.lx.tok_kind[p.pos] == TK_LPAREN {
                p.pos += 1
                let saved = p.no_struct
                p.no_struct = 0
                let fe = parse_expr(mut p)
                p.no_struct = saved
                p_expect(mut p, TK_RPAREN, "`)`")
                expr = p_new_sym(mut p, NK_FIELD_ACCESS, st, p_prev_end(p), expr, fe, 0, 0, SYM_DYN_FIELD, 0)
                continue
            }
            let tuple_field = p.lx.tok_kind[p.pos] == TK_INT
            let mem_sym = p_member_ident_sym(mut p)
            // Optional generic args on method/struct/enum `x.foo[T](...)` / `mod.Box[T] { ... }` / `mod.Maybe[T].Some(...)`
            var m_targs: i64 = 0
            if p.lx.tok_kind[p.pos] == TK_LBRACKET && p.lx.tok_nl[p.pos] == 0 && is_type_arg_brackets(p, mem_sym) {
                m_targs = parse_type_args_brackets(mut p)
            }
            let ak = p.lx.tok_kind[p.pos]
            if ak == TK_LPAREN && p.lx.tok_nl[p.pos] == 0 && !tuple_field {
                let mark = p.kid_stk.len()
                parse_call_args_into(mut p)
                if p.no_struct == 0 && p.lx.tok_kind[p.pos] == TK_LBRACE && p.lx.tok_nl[p.pos] == 0 {
                    let cl = parse_trailing_closure_block(mut p)
                    let _pk = p_new_sym(mut p, NK_ARG, g_n_start[cl], g_n_end[cl], cl, 0, 0, 0, 0, 0)
                    p.kid_stk.push(_pk)
                }
                let id = p_new_sym(mut p, NK_METHOD_CALL, st, p_prev_end(p), expr, 0, 0, 0, mem_sym, 0)
                p_commit_kids(mut p, id, mark)
                if m_targs != 0 { p_set_targs(mut p, id, m_targs >> 16, m_targs & 0xFFFF) }
                if mem_sym == SYM_TRY_FROM || mem_sym == SYM_CHECKED_ADD || mem_sym == SYM_CHECKED_SUB || mem_sym == SYM_CHECKED_MUL {
                    p.has_checked_conv = 1
                }
                expr = id
            } else if p.no_struct == 0 && ak == TK_LBRACE && p.lx.tok_nl[p.pos] == 0 && is_trailing_closure_ahead(p) {
                let cl = parse_trailing_closure_block(mut p)
                let mark = p.kid_stk.len()
                let _pk = p_new_sym(mut p, NK_ARG, g_n_start[cl], g_n_end[cl], cl, 0, 0, 0, 0, 0)
                p.kid_stk.push(_pk)
                let id = p_new_sym(mut p, NK_METHOD_CALL, st, p_prev_end(p), expr, 0, 0, 0, mem_sym, 0)
                p_commit_kids(mut p, id, mark)
                if m_targs != 0 { p_set_targs(mut p, id, m_targs >> 16, m_targs & 0xFFFF) }
                if mem_sym == SYM_TRY_FROM || mem_sym == SYM_CHECKED_ADD || mem_sym == SYM_CHECKED_SUB || mem_sym == SYM_CHECKED_MUL {
                    p.has_checked_conv = 1
                }
                expr = id
            } else if p.no_struct == 0 && ak == TK_LBRACE && p.lx.tok_nl[p.pos] == 0 && is_struct_lit_ahead(p) && g_n_kind[expr] == NK_PATH {
                let mod_alias_sym: i64 = g_n_sym0[expr]
                p.pos += 1
                let mark = p.kid_stk.len()
                while !p_at(p, TK_RBRACE) && !p_eof(p) {
                    if p_eat(mut p, TK_DOTDOT) {
                        let _rest = parse_expr(mut p)
                        let _ = p_eat(mut p, TK_COMMA)
                        break
                    }
                    let fst = p_start(p)
                    let fsym = p_ident_sym(mut p)
                    var fval: i64 = -1
                    if p_eat(mut p, TK_COLON) { fval = parse_expr(mut p) }
                    else { fval = p_new_sym(mut p, NK_PATH, fst, p_prev_end(p), 0, 0, 0, 0, fsym, fsym) }
                    let _pk = p_new_sym(mut p, NK_ARG, fst, p_prev_end(p), fval, 0, 0, 0, fsym, 0)
                    p.kid_stk.push(_pk)
                    if !p_eat(mut p, TK_COMMA) { break }
                }
                p_expect(mut p, TK_RBRACE, "`}`")
                let id = p_new_sym(mut p, NK_STRUCT_LIT, st, p_prev_end(p), 0, 0, 0, 0, mem_sym, mod_alias_sym)
                p_commit_kids(mut p, id, mark)
                if m_targs != 0 { p_set_targs(mut p, id, m_targs >> 16, m_targs & 0xFFFF) }
                expr = id
            } else {
                let fa = p_new_sym(mut p, NK_FIELD_ACCESS, st, p_prev_end(p), expr, 0, 0, 0, mem_sym, 0)
                if m_targs != 0 { p_set_targs(mut p, fa, m_targs >> 16, m_targs & 0xFFFF) }
                expr = fa
            }
            continue
        }
        if k == TK_LBRACKET && p.lx.tok_nl[p.pos] == 0 {
            if g_n_kind[expr] == NK_PATH && is_type_arg_brackets(p, g_n_sym0[expr]) {
                if g_n_sym0[expr] == SYM_VEC {
                    p.pos += 1
                    let targ = parse_type(mut p)
                    while p_eat(mut p, TK_COMMA) { let _ = parse_type(mut p) }
                    p_expect(mut p, TK_RBRACKET, "`]`")
                    expr = p_new_sym(mut p, NK_INDEX, st, p_prev_end(p), expr, targ, 0, 0, 0, 0)
                    continue
                }
                let targs = parse_type_args_brackets(mut p)
                if p.no_struct == 0 && p.lx.tok_kind[p.pos] == TK_LBRACE && p.lx.tok_nl[p.pos] == 0 && is_struct_lit_ahead(p) {
                    let name_sym: i64 = g_n_sym0[expr]
                    p.pos += 1
                    let mark = p.kid_stk.len()
                    while !p_at(p, TK_RBRACE) && !p_eof(p) {
                        if p_eat(mut p, TK_DOTDOT) {
                            let _rest = parse_expr(mut p)
                            let _ = p_eat(mut p, TK_COMMA)
                            break
                        }
                        let fst = p_start(p)
                        let fsym = p_ident_sym(mut p)
                        var fval: i64 = -1
                        if p_eat(mut p, TK_COLON) { fval = parse_expr(mut p) }
                        else { fval = p_new_sym(mut p, NK_PATH, fst, p_prev_end(p), 0, 0, 0, 0, fsym, fsym) }
                        let _pk = p_new_sym(mut p, NK_ARG, fst, p_prev_end(p), fval, 0, 0, 0, fsym, 0)
                        p.kid_stk.push(_pk)
                        if !p_eat(mut p, TK_COMMA) { break }
                    }
                    p_expect(mut p, TK_RBRACE, "`}`")
                    let id = p_new_sym(mut p, NK_STRUCT_LIT, st, p_prev_end(p), 0, 0, 0, 0, name_sym, 0)
                    p_commit_kids(mut p, id, mark)
                    if targs != 0 { p_set_targs(mut p, id, targs >> 16, targs & 0xFFFF) }
                    expr = id
                    continue
                }
                if targs != 0 { p_set_targs(mut p, expr, targs >> 16, targs & 0xFFFF) }
                continue
            }
            p.pos += 1
            let saved = p.no_struct
            p.no_struct = 0
            let idx = parse_expr(mut p)
            p.no_struct = saved
            p_expect(mut p, TK_RBRACKET, "`]`")
            expr = p_new_sym(mut p, NK_INDEX, st, p_prev_end(p), expr, idx, 0, 0, 0, 0)
            continue
        }
        if k == TK_QUESTION {
            p.pos += 1
            expr = p_new_sym(mut p, NK_TRY, st, p_prev_end(p), expr, 0, 0, 0, 0, 0)
            continue
        }
        if k == TK_CATCH {
            p.pos += 1
            if g_n_kind[expr] == NK_TRY && g_n_i1[expr] == 1 { g_n_i1[expr] = 0 }
            var bsym: i64 = 0
            if p.lx.tok_kind[p.pos] == TK_LBRACE && is_catch_match_arms(p) {
                let mst = p_start(p)
                p.pos += 1
                let err_sym = p_intern_str(mut p, "__catch_err")
                let mark = p.kid_stk.len()
                while !p_at(p, TK_RBRACE) && !p_eof(p) {
                    let loop_pos = p.pos
                    let ast = p_start(p)
                    let pat = parse_pattern(mut p)
                    var guard: i64 = -1
                    if p_eat(mut p, TK_IF) { guard = parse_expr(mut p) }
                    p_expect(mut p, TK_FATARROW, "`=>`")
                    let body = parse_expr(mut p)
                    let arm = p_new_sym(mut p, NK_MATCH_ARM, ast, p_prev_end(p), pat, guard, body, 0, 0, 0)
                    p.kid_stk.push(arm)
                    let _ = p_eat(mut p, TK_COMMA)
                    if p.pos == loop_pos { p_bump(mut p) }
                }
                let men = p_expect(mut p, TK_RBRACE, "`}`")
                let scrut = p_new_sym(mut p, NK_PATH, mst, men, 0, 0, 0, 0, err_sym, err_sym)
                let match_e = p_new_sym(mut p, NK_MATCH, mst, men, scrut, 0, 0, 0, 0, 0)
                p_commit_kids(mut p, match_e, mark)
                expr = p_new_sym(mut p, NK_CATCH, st, men, expr, match_e, 0, 0, err_sym, 0)
                continue
            }
            if p.lx.tok_kind[p.pos] == TK_IDENT && (p_peek_kind(p, 1) == TK_FATARROW || p_peek_kind(p, 1) == TK_LBRACE) {
                bsym = p.lx.tok_sym[p.pos]
                p.pos += 1
                let _ = p_eat(mut p, TK_FATARROW)
            }
            let h = parse_expr(mut p)
            expr = p_new_sym(mut p, NK_CATCH, st, p_prev_end(p), expr, h, 0, 0, bsym, 0)
            continue
        }
        break
    }
    expr
}

fn is_catch_match_arms(p: ParseCtx) -> bool {
    if !p_at(p, TK_LBRACE) { return false }
    var depth: i64 = 0
    var i: i64 = 1
    var limit: i64 = 0
    while limit < 24 {
        let k = p_peek_kind(p, i)
        if k == TK_EOF || (depth == 0 && (k == TK_RBRACE || k == TK_SEMI)) { return false }
        if k == TK_LPAREN || k == TK_LBRACKET || k == TK_LBRACE { depth += 1 }
        else if k == TK_RPAREN || k == TK_RBRACKET || k == TK_RBRACE { depth -= 1 }
        else if depth == 0 && k == TK_FATARROW { return true }
        i += 1
        limit += 1
    }
    false
}

fn p_is_type_tok_sym(p: ParseCtx, sym: i64) -> bool {
    if sym <= 0 { return false }
    let c0 = p_sym_first(p, sym)
    if c0 >= 65 && c0 <= 90 { return true }
    (p_sym_flags(p, sym) & SYMF_TYPE_TOK) != 0
}

fn p_is_type_start_at(p: ParseCtx, off: i64) -> bool {
    let k = p_peek_kind(p, off)
    if k == TK_IDENT {
        return p_is_type_tok_sym(p, p_peek_sym(p, off)) || p_peek_kind(p, off + 1) == TK_DOT
    }
    if k == TK_LPAREN {
        let k2 = p_peek_kind(p, off + 1)
        if k2 == TK_RPAREN { return true }
        return p_is_type_start_at(p, off + 1)
    }
    k == TK_DYN || k == TK_FN || k == TK_AMP || k == TK_SELF_UPPER
}

// Distinguish `Vec[u32].new()` / `Box[i64] { ... }` / `foo[i64](x)` from `nodes[i].field`!
fn is_type_arg_brackets(p: ParseCtx, base_sym: i64) -> bool {
    let k1 = p_peek_kind(p, 1)
    if k1 == TK_INT || k1 == TK_FLOAT || k1 == TK_STR || k1 == TK_CHAR || k1 == TK_MINUS {
        return false
    }
    let bc0 = p_sym_first(p, base_sym)
    let base_is_upper = bc0 >= 65 && bc0 <= 90
    if !base_is_upper {
        if !p_is_type_start_at(p, 1) { return false }
    }
    var depth: i64 = 0
    var i: i64 = 0
    while true {
        let k = p_peek_kind(p, i)
        if k == TK_EOF { return false }
        if k == TK_LBRACKET { depth += 1 }
        else if k == TK_RBRACKET {
            depth -= 1
            if depth == 0 {
                let after = p_peek_kind(p, i + 1)
                if after == TK_DOT {
                    return base_is_upper
                }
                if after == TK_LBRACE {
                    if p.no_struct != 0 || !base_is_upper { return false }
                    return p_is_type_start_at(p, 1)
                }
                if after == TK_LPAREN {
                    return p_is_type_start_at(p, 1)
                }
                return false
            }
        } else if (k == TK_SEMI && depth == 1) || k == TK_EQ || k == TK_PLUS || k == TK_MINUS || k == TK_STAR || k == TK_SLASH {
            return false
        }
        i += 1
    }
    false
}

fn record_include_str(mid: i64, fpath: str, content: str) with fs.Read {
    let abs = fs.abs_path(fpath)
    var use_p: str = fpath
    if str.len(abs) > 0 { use_p = abs }
    let h = crypto.sha256_str(content)
    // Include paths may themselves contain newlines. Keep each digest paired
    // with exactly one path in the program cache key.
    let entry = str.concat(gmeta_escape(use_p), str.concat("|", h))
    let prev = g_mod_incs_str.get(mid)
    if str.len(prev) == 0 { g_mod_incs_str.set(mid, entry) }
    else { g_mod_incs_str.set(mid, str.concat(prev, str.concat("\n", entry))) }
}

fn resolve_include_path(rel: str, cur_dir: str, dep_root: str) -> (str, i64) with fs.Read {
    if str.len(dep_root) == 0 {
        if fs.exists(rel) { return (str.concat("", rel), 0) }
        if str.len(cur_dir) > 0 {
            let cand = fs.path_join(cur_dir, rel)
            if fs.exists(cand) { return (cand, 0) }
        }
        return ("", 1)
    }
    // Inside a dependency: never probe CWD, never allow absolute paths, and require
    // the resolved real path (symlinks followed) to lie strictly inside `dep_root`.
    if str.len(rel) == 0 { return ("", 1) }
    if pkg_is_abs_path(rel) { return ("", 2) }
    if str.len(cur_dir) > 0 {
        let cand = fs.path_join(cur_dir, rel)
        if !link_real_inside(cand, dep_root) { return ("", 2) }
        if fs.is_file(cand) { return (cand, 0) }
        if fs.is_symlink(cand) { return ("", 2) }
        if pkg_path_escapes_lexically(rel) { return ("", 1) }
    }
    let cand_root = fs.path_join(dep_root, rel)
    if !link_real_inside(cand_root, dep_root) { return ("", 2) }
    if fs.is_file(cand_root) { return (cand_root, 0) }
    if fs.is_symlink(cand_root) { return ("", 2) }
    ("", 1)
}

fn emit_include_err(is_bytes: bool, status: i64, rel: str, st: i64, en: i64) {
    if is_bytes {
        if status == 2 {
            diag_error("include_bytes_confined", str.concat("include_bytes path escapes dependency directory: ", rel), st, en, "keep included files inside the dependency directory")
        } else {
            diag_error("include_bytes_missing", str.concat("cannot read include_bytes file: ", rel), st, en, "")
        }
    } else if status == 2 {
        diag_error("include_str_confined", str.concat("include_str path escapes dependency directory: ", rel), st, en, "keep included files inside the dependency directory")
    } else {
        diag_error("include_str_missing", str.concat("cannot read include_str file: ", rel), st, en, "")
    }
}

fn resolve_include_str(rel: str, cur_dir: str, st: i64, en: i64) -> str with fs.Read {
    let dep_root = link_dep_root(g_cur_parse_mod)
    let hit = resolve_include_path(rel, cur_dir, dep_root)
    if hit.1 == 0 {
        let c = fs.read_text(hit.0)
        record_include_str(g_cur_parse_mod, hit.0, c)
        return c
    }
    emit_include_err(false, hit.1, rel, st, en)
    ""
}

fn record_include_bytes(mid: i64, fpath: str, content: Bytes) with fs.Read {
    let abs = fs.abs_path(fpath)
    var use_p: str = fpath
    if str.len(abs) > 0 { use_p = abs }
    let h = crypto.sha256_bytes(content)
    let entry = str.concat(gmeta_escape(use_p), str.concat("|", h))
    let prev = g_mod_incs_str.get(mid)
    if str.len(prev) == 0 { g_mod_incs_str.set(mid, entry) }
    else { g_mod_incs_str.set(mid, str.concat(prev, str.concat("\n", entry))) }
}

fn resolve_include_bytes(rel: str, cur_dir: str, st: i64, en: i64) -> Bytes with fs.Read {
    let dep_root = link_dep_root(g_cur_parse_mod)
    let hit = resolve_include_path(rel, cur_dir, dep_root)
    if hit.1 == 0 {
        let c = fs.read_bytes(hit.0)
        record_include_bytes(g_cur_parse_mod, hit.0, c)
        return c
    }
    emit_include_err(true, hit.1, rel, st, en)
    Bytes.new()
}

struct IncResult {
    status: i64,
    use_p: str,
    hash: str,
    content: str,
    raw: Bytes,
}

fn expand_include_strs_range(start_id: i64, end_id: i64, cur_dir: str) with fs.Read {
    if g_p_has_include == 0 { return }
    let mid = g_cur_parse_mod
    var inc_ids = Vec[i64].with_capacity(16)
    var inc_rels = StrVec.with_capacity(16)
    var inc_is_bytes = Vec[i64].with_capacity(16)
    var id: i64 = start_id
    while id < end_id {
        if g_n_mod[id] != mid { id += 1; continue }
        if g_n_kind[id] == NK_CALL && ast_clen(id) == 1 {
            let callee: i64 = g_n_i0[id]
            if callee >= 0 && g_n_kind[callee] == NK_PATH &&
                (g_n_sym0[callee] == SYM_INCLUDE_STR || g_n_sym0[callee] == SYM_INCLUDE_BYTES)
            {
                let arg = ast_child(id, 0)
                let a0: i64 = g_n_i0[arg]
                if a0 >= 0 && g_n_kind[a0] == NK_LIT_STR {
                    inc_ids.push(id)
                    inc_rels.push(ast_str0(a0))
                    inc_is_bytes.push(if g_n_sym0[callee] == SYM_INCLUDE_BYTES { 1 } else { 0 })
                }
            }
        }
        id += 1
    }
    let n_inc = inc_ids.len()
    if n_inc == 0 { return }
    if n_inc < 4 {
        var i: i64 = 0
        while i < n_inc {
            let nid = inc_ids[i]
            if inc_is_bytes[i] != 0 {
                let raw = resolve_include_bytes(inc_rels.get(i), cur_dir, g_n_start[nid], g_n_end[nid])
                let bid = ast_blit_put(raw)
                g_n_kind[nid] = NK_LIT_BYTES
                g_n_i0[nid] = bid
            } else {
                let content = resolve_include_str(inc_rels.get(i), cur_dir, g_n_start[nid], g_n_end[nid])
                g_n_kind[nid] = NK_LIT_STR
                ast_set_lit0(nid, content)
            }
            i += 1
        }
        return
    }
    // Parallel file read + sha256 for large include_str / include_bytes batches
    let dep_root = link_dep_root(mid)
    let _ = crypto.sha256_str("")
    var res = Vec[IncResult].with_capacity(n_inc)
    var i: i64 = 0
    while i < n_inc {
        res.push(IncResult { status: 1, use_p: "", hash: "", content: "", raw: Bytes.new() })
        i += 1
    }
    let nw = par_worker_count(n_inc, 2)
    let next_i = AtomicI64.new(0)
    par_run(nw, |_wid: i64| {
        while true {
            let k = next_i.fetch_add(1)
            if k >= n_inc { break }
            let rel = inc_rels.get(k)
            let hit = resolve_include_path(rel, cur_dir, dep_root)
            res[k].status = hit.1
            if hit.1 == 0 {
                let fpath = hit.0
                let abs = fs.abs_path(fpath)
                let use_p = if str.len(abs) > 0 { abs } else { fpath }
                if inc_is_bytes[k] != 0 {
                    let b = fs.read_bytes(fpath)
                    let h = crypto.sha256_bytes(b)
                    res[k].use_p = use_p
                    res[k].hash = h
                    res[k].raw = b
                } else {
                    let c = fs.read_text(fpath)
                    let h = crypto.sha256_str(c)
                    res[k].use_p = use_p
                    res[k].hash = h
                    res[k].content = c
                }
            }
        }
    })
    next_i.free()

    let prev = g_mod_incs_str.get(mid)
    var sb = StringBuilder.with_capacity(str.len(prev) + n_inc * 96)
    if str.len(prev) > 0 { sb.push_str(prev) }
    i = 0
    while i < n_inc {
        let nid = inc_ids[i]
        if res[i].status == 0 {
            if sb.len() > 0 { sb.push_byte(10) }
            sb.push_str(gmeta_escape(res[i].use_p))
            sb.push_byte(124)
            sb.push_str(res[i].hash)
            if inc_is_bytes[i] != 0 {
                let bid = ast_blit_put(res[i].raw)
                g_n_kind[nid] = NK_LIT_BYTES
                g_n_i0[nid] = bid
            } else {
                g_n_kind[nid] = NK_LIT_STR
                ast_set_lit0(nid, res[i].content)
            }
        } else if inc_is_bytes[i] != 0 {
            emit_include_err(true, res[i].status, inc_rels.get(i), g_n_start[nid], g_n_end[nid])
            g_n_kind[nid] = NK_LIT_BYTES
            g_n_i0[nid] = ast_blit_put(Bytes.new())
        } else {
            emit_include_err(false, res[i].status, inc_rels.get(i), g_n_start[nid], g_n_end[nid])
            g_n_kind[nid] = NK_LIT_STR
            ast_set_lit0(nid, "")
        }
        i += 1
    }
    if sb.len() > 0 { g_mod_incs_str.set(mid, sb.finish()) }
}

// Parse interpolated string raw body `"hello $name, 1+2=${1 + 2}!"` (O(N) over Bytes!)
fn parse_interp_str_node(mut p: ParseCtx, raw: str, st: i64, en: i64) -> i64 {
    let rb = Bytes.from_str(raw)
    let n = rb.len()
    let mark = p.kid_stk.len()
    var lit = StringBuilder.with_capacity(64)
    var i: i64 = 0

    while i < n {
        let c = rb[i]
        if c == 92 && i + 1 < n { // escape
            let nc = rb[i + 1]
            if nc == 110 { lit.push_byte(10) }
            else if nc == 114 { lit.push_byte(13) }
            else if nc == 116 { lit.push_byte(9) }
            else if nc == 92 { lit.push_byte(92) }
            else if nc == 34 { lit.push_byte(34) }
            else if nc == 36 { lit.push_byte(36) }
            else if nc == 48 {
                p_diag_error(mut p, 
                    "embedded_nul",
                    "string literal cannot contain NUL byte (`\\0`); `str` is NUL-terminated",
                    st, en,
                    "use a byte-string literal (`b\"...\\0...\"`) or `Bytes` for binary data containing NUL bytes"
                )
            }
            else { lit.push_byte(nc) }
            i += 2
            continue
        }
        if c == 36 && i + 1 < n { // $
            let nc = rb[i + 1]
            if nc == 36 {
                lit.push_byte(36)
                i += 2
                continue
            }
            if nc == 123 { // ${expr}
                if lit.len() > 0 {
                    let s = lit.finish()
                    lit.clear()
                    let _pk = p_new_sym(mut p, NK_LIT_STR, st, en, 0, 0, 0, 0, p_lit_put(mut p, s), 0)
                    p.kid_stk.push(_pk)
                }
                i += 2
                let expr_st = i
                var depth: i64 = 1
                while i < n && depth > 0 {
                    let cc = rb[i]
                    if cc == 123 { depth += 1 }
                    else if cc == 125 { depth -= 1 }
                    if depth > 0 { i += 1 }
                }
                let expr_src = rb.slice_str(expr_st, i - expr_st)
                if i < n && rb[i] == 125 { i += 1 }
                let sub = parse_embedded_expr(mut p, expr_src, st)
                p.kid_stk.push(sub)
                continue
            }
            if (nc >= 65 && nc <= 90) || (nc >= 97 && nc <= 122) || nc == 95 { // $ident
                if lit.len() > 0 {
                    let s = lit.finish()
                    lit.clear()
                    let _pk = p_new_sym(mut p, NK_LIT_STR, st, en, 0, 0, 0, 0, p_lit_put(mut p, s), 0)
                    p.kid_stk.push(_pk)
                }
                i += 1
                let id_st = i
                while i < n {
                    let cc = rb[i]
                    if (cc >= 65 && cc <= 90) || (cc >= 97 && cc <= 122) || (cc >= 48 && cc <= 57) || cc == 95 {
                        i += 1
                    } else {
                        break
                    }
                }
                let id_sym = p_intern_bytes(mut p, rb, id_st, i - id_st)
                let _pk = p_new_sym(mut p, NK_PATH, st, en, 0, 0, 0, 0, id_sym, id_sym)
                p.kid_stk.push(_pk)
                continue
            }
        }
        lit.push_byte(c)
        i += 1
    }
    if lit.len() > 0 {
        let _pk = p_new_sym(mut p, NK_LIT_STR, st, en, 0, 0, 0, 0, p_lit_put(mut p, lit.finish()), 0)
        p.kid_stk.push(_pk)
    }
    let id = p_new_sym(mut p, NK_INTERP_STR, st, en, 0, 0, 0, 0, 0, 0)
    p_commit_kids(mut p, id, mark)
    id
}

fn p_blit_put(mut p: ParseCtx, lx: LexBuf, id: i64) -> i64 {
    let data = lx.blits_data.slice_copy(lx.blits_off[id], lx.blits_len[id])
    if p.node_end == 0 { return ast_blit_put(data) }
    p.extra_blit_off.push(p.extra_blits.len())
    p.extra_blit_len.push(data.len())
    p.extra_blits.push_bytes(data)
    P_EXTRA_SYM_BIT | (p.extra_blit_off.len() - 1)
}

// Parses a small expression string (used by `${expr}` interpolation) by saving & restoring token pools.
// Parses a small expression string (used by `${expr}` interpolation) by appending
// its lexed tokens to the end of `p.lx.tok_*` and truncating back afterwards (O(expr_len)).
fn parse_embedded_expr(mut p: ParseCtx, expr_src: str, span_off: i64) -> i64 {
    let saved_pos = p.pos
    let saved_no_struct = p.no_struct
    let saved_base = p.span_base
    let saved_n = p.lx.tok_kind.len()

    let eb = Bytes.from_str(expr_src)
    var sub_lx = lex_buf_new(eb.len() / 2 + 8)
    lex_source_range_into(eb, 0, eb.len(), mut sub_lx)

    let n_ls = sub_lx.lsym_off.len()
    var smap = Vec[i64].with_capacity(n_ls)
    var i: i64 = 0
    while i < n_ls {
        smap.push(p_intern_bytes(mut p, sub_lx.lsym_slab, sub_lx.lsym_off[i], sub_lx.lsym_len[i]))
        i += 1
    }
    let n_lits = sub_lx.lits.len()
    var lmap = Vec[i64].with_capacity(n_lits)
    i = 0
    while i < n_lits {
        lmap.push(p_lit_put(mut p, sub_lx.lits.get(i)))
        i += 1
    }
    let nt = sub_lx.tok_kind.len()
    i = 0
    while i < nt {
        p.lx.tok_kind.push(sub_lx.tok_kind[i])
        p.lx.tok_start.push(sub_lx.tok_start[i])
        p.lx.tok_end.push(sub_lx.tok_end[i])
        p.lx.tok_nl.push(sub_lx.tok_nl[i])
        p.lx.tok_int.push(if sub_lx.tok_kind[i] == TK_BSTR { p_blit_put(mut p, sub_lx, sub_lx.tok_int[i]) } else { sub_lx.tok_int[i] })
        var s = sub_lx.tok_sym[i]
        if s >= LEX_LOCAL_SYM_BIT {
            s = smap[s & (LEX_LOCAL_SYM_BIT - 1)]
        } else if s < 0 {
            s = lmap[0 - s - 1]
        }
        p.lx.tok_sym.push(s)
        var ts = sub_lx.tok_tag_sym[i]
        if ts >= LEX_LOCAL_SYM_BIT {
            ts = smap[ts & (LEX_LOCAL_SYM_BIT - 1)]
        }
        p.lx.tok_tag_sym.push(ts)
        i += 1
    }

    p.pos = saved_n
    p.no_struct = 0
    p.span_base = span_off
    let res = parse_expr(mut p)

    p.lx.tok_kind.set_len(saved_n)
    p.lx.tok_start.set_len(saved_n)
    p.lx.tok_end.set_len(saved_n)
    p.lx.tok_nl.set_len(saved_n)
    p.lx.tok_int.set_len(saved_n)
    p.lx.tok_sym.set_len(saved_n)
    p.lx.tok_tag_sym.set_len(saved_n)
    p.pos = saved_pos
    p.no_struct = saved_no_struct
    p.span_base = saved_base
    res
}

fn parse_primary(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    let k = p.lx.tok_kind[p.pos]

    // Most common case first: identifier / path / struct literal / html|ui view
    if k == TK_IDENT {
        let name_sym: i64 = p.lx.tok_sym[p.pos]
        if name_sym == SYM_INCLUDE_STR || name_sym == SYM_INCLUDE_BYTES { p.has_include = 1 }
        if p.in_handler > 0 && name_sym == SYM_ABORT && p_peek_kind(p, 1) != TK_LPAREN &&
            p_peek_kind(p, 1) != TK_DOT && p.pos + 1 < p.lx.tok_nl.len() && p.lx.tok_nl[p.pos + 1] == 0
        {
            let nk1 = p_peek_kind(p, 1)
            if nk1 != TK_RBRACE && nk1 != TK_SEMI && nk1 != TK_COMMA &&
                nk1 != TK_RPAREN && nk1 != TK_EQ && nk1 != TK_COLON
            {
                p.pos += 1
                let val = parse_expr(mut p)
                let callee = p_new_sym(mut p, NK_PATH, st, p_prev_end(p), 0, 0, 0, 0, SYM_ABORT, SYM_ABORT)
                let mark = p.kid_stk.len()
                let _pk = p_new_sym(mut p, NK_ARG, g_n_start[val], g_n_end[val], val, PM_READ, 0, 0, 0, 0)
                p.kid_stk.push(_pk)
                let cid = p_new_sym(mut p, NK_CALL, st, p_prev_end(p), callee, 0, 0, 0, 0, 0)
                p_commit_kids(mut p, cid, mark)
                return cid
            }
        }
        // Moving closure `move |a, b| body` or `move || body` (contextual `move`)
        let nk_mv = p_peek_kind(p, 1)
        if (nk_mv == TK_PIPE || nk_mv == TK_PIPEPIPE) && str.eq(p_sym_str(p, name_sym), "move") {
            p.pos += 1
            let cl = parse_closure_expr(mut p)
            g_n_i2[cl] = 1
            g_n_start[cl] = st
            return cl
        }
        // Unified View DSL: `html { ... }` or `ui { ... }`
        if p_peek_kind(p, 1) == TK_LBRACE && (name_sym == SYM_HTML || name_sym == SYM_UI) {
            let vkind = if name_sym == SYM_UI { VIEW_UI } else { VIEW_HTML }
            p.has_view = 1
            p.pos += 2
            let mark = p.kid_stk.len()
            parse_view_nodes_into(mut p)
            let en = p_expect(mut p, TK_RBRACE, "`}`")
            let id = p_new_sym(mut p, NK_VIEW, st, en, vkind, 0, 0, 0, 0, 0)
            p_commit_kids(mut p, id, mark)
            return id
        }
        p.pos += 1
        // Struct literal `Name { field: expr, ... }`
        if p.no_struct == 0 && p.lx.tok_kind[p.pos] == TK_LBRACE && p.lx.tok_nl[p.pos] == 0 && is_struct_lit_ahead(p) {
            p.pos += 1
            let mark = p.kid_stk.len()
            while !p_at(p, TK_RBRACE) && !p_eof(p) {
                if p_eat(mut p, TK_DOTDOT) {
                    let _rest = parse_expr(mut p)
                    let _ = p_eat(mut p, TK_COMMA)
                    break
                }
                let fst = p_start(p)
                let fsym = p_ident_sym(mut p)
                var fval: i64 = -1
                if p_eat(mut p, TK_COLON) {
                    fval = parse_expr(mut p)
                } else {
                    fval = p_new_sym(mut p, NK_PATH, fst, p_prev_end(p), 0, 0, 0, 0, fsym, fsym)
                }
                let _pk = p_new_sym(mut p, NK_ARG, fst, p_prev_end(p), fval, 0, 0, 0, fsym, 0)
                p.kid_stk.push(_pk)
                if !p_eat(mut p, TK_COMMA) { break }
            }
            p_expect(mut p, TK_RBRACE, "`}`")
            let id = p_new_sym(mut p, NK_STRUCT_LIT, st, p_prev_end(p), 0, 0, 0, 0, name_sym, 0)
            p_commit_kids(mut p, id, mark)
            return id
        }
        return p_new_sym(mut p, NK_PATH, st, p_prev_end(p), 0, 0, 0, 0, name_sym, name_sym)
    }

    if k == TK_INT {
        let v = p.lx.tok_int[p.pos]
        let sf = p.lx.tok_tag_sym[p.pos]
        p.pos += 1
        return p_new_sym(mut p, NK_LIT_INT, st, p_prev_end(p), v, 0, 0, 0, 0, sf)
    }
    if k == TK_STR {
        let lit = p.lx.tok_sym[p.pos]
        p.pos += 1
        return p_new_sym(mut p, NK_LIT_STR, st, p_prev_end(p), 0, 0, 0, 0, lit, 0)
    }
    if k == TK_TRUE {
        p.pos += 1
        return p_new_sym(mut p, NK_LIT_BOOL, st, p_prev_end(p), 1, 0, 0, 0, SYM_TRUE, 0)
    }
    if k == TK_FALSE {
        p.pos += 1
        return p_new_sym(mut p, NK_LIT_BOOL, st, p_prev_end(p), 0, 0, 0, 0, SYM_FALSE, 0)
    }
    if k == TK_SELF_LOWER || k == TK_SELF_UPPER {
        let name_sym: i64 = p.lx.tok_sym[p.pos]
        p.pos += 1
        if p.no_struct == 0 && p.lx.tok_kind[p.pos] == TK_LBRACE && p.lx.tok_nl[p.pos] == 0 && is_struct_lit_ahead(p) {
            p.pos += 1
            let mark = p.kid_stk.len()
            while !p_at(p, TK_RBRACE) && !p_eof(p) {
                if p_eat(mut p, TK_DOTDOT) {
                    let _rest = parse_expr(mut p)
                    let _ = p_eat(mut p, TK_COMMA)
                    break
                }
                let fst = p_start(p)
                let fsym = p_ident_sym(mut p)
                var fval: i64 = -1
                if p_eat(mut p, TK_COLON) { fval = parse_expr(mut p) }
                else { fval = p_new_sym(mut p, NK_PATH, fst, p_prev_end(p), 0, 0, 0, 0, fsym, fsym) }
                let _pk = p_new_sym(mut p, NK_ARG, fst, p_prev_end(p), fval, 0, 0, 0, fsym, 0)
                p.kid_stk.push(_pk)
                if !p_eat(mut p, TK_COMMA) { break }
            }
            p_expect(mut p, TK_RBRACE, "`}`")
            let id = p_new_sym(mut p, NK_STRUCT_LIT, st, p_prev_end(p), 0, 0, 0, 0, name_sym, 0)
            p_commit_kids(mut p, id, mark)
            return id
        }
        return p_new_sym(mut p, NK_PATH, st, p_prev_end(p), 0, 0, 0, 0, name_sym, name_sym)
    }
    if k == TK_FLOAT {
        let bits = p.lx.tok_int[p.pos]
        let lit = p.lx.tok_sym[p.pos]
        let sf = p.lx.tok_tag_sym[p.pos]
        p.pos += 1
        return p_new_sym(mut p, NK_LIT_FLOAT, st, p_prev_end(p), bits, 0, 0, 0, lit, sf)
    }
    if k == TK_CHAR {
        let v = p.lx.tok_int[p.pos]
        p.pos += 1
        return p_new_sym(mut p, NK_LIT_CHAR, st, p_prev_end(p), v, 0, 0, 0, 0, 0)
    }
    if k == TK_BYTE {
        let v = p.lx.tok_int[p.pos]
        p.pos += 1
        return p_new_sym(mut p, NK_LIT_BYTE, st, p_prev_end(p), v, 0, 0, 0, 0, 0)
    }
    if k == TK_INTERP {
        let raw = p_text(p)
        let en = p_end(p)
        p.pos += 1
        return parse_interp_str_node(mut p, raw, st, en)
    }
    if k == TK_BSTR {
        let bid = p.lx.tok_int[p.pos]
        p.pos += 1
        let id = p_new_sym(mut p, NK_LIT_BSTR, st, p_prev_end(p), bid, 0, 0, 0, 0, 0)
        if bid >= P_EXTRA_SYM_BIT { p.extra_blit_nid.push(id) }
        return id
    }
    if k == TK_CSTR {
        let lit = p.lx.tok_sym[p.pos]
        p.pos += 1
        return p_new_sym(mut p, NK_LIT_CSTR, st, p_prev_end(p), 0, 0, 0, 0, lit, 0)
    }
    if k == TK_TAGSTR {
        let lit = p.lx.tok_sym[p.pos]
        let tag_sym = p.lx.tok_tag_sym[p.pos]
        let has_i = p.lx.tok_int[p.pos]
        p.pos += 1
        p.has_tag_lit = 1
        return p_new_sym(mut p, NK_LIT_TAGSTR, st, p_prev_end(p), has_i, 0, 0, 0, lit, tag_sym)
    }

    // Control flow expressions
    if k == TK_IF { return parse_if_expr(mut p) }
    if k == TK_MATCH { return parse_match_expr(mut p) }
    if k == TK_WHILE { return parse_while_expr(mut p) }
    if k == TK_LOOP {
        p.pos += 1
        let body = parse_block(mut p)
        return p_new_sym(mut p, NK_LOOP, st, p_prev_end(p), body, 0, 0, 0, 0, 0)
    }
    if k == TK_FOR { return parse_for_expr(mut p) }
    if k == TK_LBRACE {
        // Empty map literal `{:}`
        if p_peek_kind(p, 1) == TK_COLON && p_peek_kind(p, 2) == TK_RBRACE {
            p.pos += 3
            return p_new_sym(mut p, NK_ARRAY_LIT, st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
        }
        // Map literal `{"k": v, ...}`
        if p_peek_kind(p, 1) == TK_STR && p_peek_kind(p, 2) == TK_COLON {
            p.pos += 1
            let mark = p.kid_stk.len()
            while !p_at(p, TK_RBRACE) && !p_eof(p) {
                let _pk = parse_expr(mut p)
                p.kid_stk.push(_pk)
                p_expect(mut p, TK_COLON, "`:`")
                let _pk = parse_expr(mut p)
                p.kid_stk.push(_pk)
                if !p_eat(mut p, TK_COMMA) { break }
            }
            p_expect(mut p, TK_RBRACE, "`}`")
            let id = p_new_sym(mut p, NK_ARRAY_LIT, st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
            p_commit_kids(mut p, id, mark)
            return id
        }
        return parse_trailing_closure_block(mut p)
    }
    if k == TK_RETURN {
        p.pos += 1
        var val: i64 = -1
        if !p_stmt_break(p) && can_start_expr(p) { val = parse_expr(mut p) }
        return p_new_sym(mut p, NK_RETURN, st, p_prev_end(p), val, 0, 0, 0, 0, 0)
    }
    if k == TK_BREAK {
        p.pos += 1
        var val: i64 = -1
        if !p_stmt_break(p) && can_start_expr(p) { val = parse_expr(mut p) }
        return p_new_sym(mut p, NK_BREAK, st, p_prev_end(p), val, 0, 0, 0, 0, 0)
    }
    if k == TK_CONTINUE {
        p.pos += 1
        return p_new_sym(mut p, NK_CONTINUE, st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
    }
    if k == TK_THROW {
        p.pos += 1
        let val = parse_expr(mut p)
        return p_new_sym(mut p, NK_THROW, st, p_prev_end(p), val, 0, 0, 0, 0, 0)
    }
    if k == TK_BECOME {
        p.pos += 1
        p.become_cnt += 1
        let call = parse_expr(mut p)
        return p_new_sym(mut p, NK_BECOME, st, p_prev_end(p), call, 0, 0, 0, 0, 0)
    }
    if k == TK_TRY {
        p.pos += 1
        let inner = parse_expr(mut p)
        p.has_err_union = 1
        return p_new_sym(mut p, NK_TRY, st, p_prev_end(p), inner, 1, 0, 0, 0, 0)
    }
    if k == TK_COMPTIME {
        p.pos += 1
        if p.lx.tok_kind[p.pos] == TK_FOR { p.has_comptime_for = 1 }
        let inner = parse_expr(mut p)
        return p_new_sym(mut p, NK_COMPTIME, st, p_prev_end(p), inner, 0, 0, 0, 0, 0)
    }
    if k == TK_WITH { return parse_with_expr(mut p) }
    if k == TK_HANDLE { return parse_handle_expr(mut p) }
    if k == TK_AT {
        // Fail closed on `@deprecated` used outside a declaration position
        if p_peek_kind(p, 1) == TK_IDENT && p_peek_sym(p, 1) == SYM_DEPRECATED {
            let a_st = p_start(p)
            p.pos += 2
            if p_at(p, TK_LPAREN) { p_skip_balanced(mut p, TK_LPAREN, TK_RPAREN) }
            p_diag_error(mut p, "deprecated_attr",
                "`@deprecated` is only supported on `fn`, `struct`, `enum`, `trait`, `const`, and `pub` declarations",
                a_st, p_prev_end(p),
                "place `@deprecated` or `@deprecated(\"reason\")` directly before a declaration")
            return p_new_sym(mut p, NK_LIT_INT, a_st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
        }
        // Fail closed on `@stable` / `@experimental` / `@internal` used outside a declaration position
        if p_peek_kind(p, 1) == TK_IDENT {
            let asym = p_peek_sym(p, 1)
            if asym == SYM_STABLE || asym == SYM_EXPERIMENTAL || asym == SYM_INTERNAL {
                let a_st = p_start(p)
                let aname = p_sym_str(p, asym)
                p.pos += 2
                if p_at(p, TK_LPAREN) { p_skip_balanced(mut p, TK_LPAREN, TK_RPAREN) }
                p_diag_error(mut p, "api_tier_attr",
                    str.concat("`@", str.concat(aname, "` is only supported on `fn`, `struct`, `enum`, `trait`, `const`, and `pub` declarations")),
                    a_st, p_prev_end(p),
                    "place `@stable`, `@experimental`, or `@internal` directly before a declaration")
                return p_new_sym(mut p, NK_LIT_INT, a_st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
            }
        }
        // Scoped expression attributes: `@overflow(wrap) { ... }` / `@overflow(trap) { ... }`
        if p_peek_kind(p, 1) == TK_IDENT && str.eq(p_sym_str(p, p_peek_sym(p, 1)), "overflow") {
            p.pos += 2
            var omode: i64 = 1
            if p_eat(mut p, TK_LPAREN) {
                let ms = p_ident_sym(mut p)
                if str.eq(p_sym_str(p, ms), "trap") || str.eq(p_sym_str(p, ms), "checked") {
                    omode = 2
                } else {
                    omode = 1
                }
                p_expect(mut p, TK_RPAREN, "`)`")
            }
            let blk = parse_block(mut p)
            g_n_i1[blk] = omode
            g_n_start[blk] = st
            return blk
        }
    }

    // Closure `|a, b| body` or `|| body`
    if k == TK_PIPE || k == TK_PIPEPIPE {
        return parse_closure_expr(mut p)
    }

    // Parenthesized expr or tuple
    if k == TK_LPAREN {
        p.pos += 1
        let saved = p.no_struct
        p.no_struct = 0
        if p_eat(mut p, TK_RPAREN) {
            p.no_struct = saved
            return p_new_sym(mut p, NK_TUPLE, st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
        }
        let first = parse_expr(mut p)
        if p_eat(mut p, TK_COMMA) {
            let mark = p.kid_stk.len()
            p.kid_stk.push(first)
            while !p_at(p, TK_RPAREN) && !p_eof(p) {
                let _pk = parse_expr(mut p)
                p.kid_stk.push(_pk)
                if !p_eat(mut p, TK_COMMA) { break }
            }
            p.no_struct = saved
            p_expect(mut p, TK_RPAREN, "`)`")
            let id = p_new_sym(mut p, NK_TUPLE, st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
            p_commit_kids(mut p, id, mark)
            return id
        }
        p.no_struct = saved
        p_expect(mut p, TK_RPAREN, "`)`")
        return first
    }

    // Array literal `[a, b, c]` or list comprehension `[expr for x in iter]`
    if k == TK_LBRACKET {
        p.pos += 1
        let saved = p.no_struct
        p.no_struct = 0
        let mark = p.kid_stk.len()
        while !p_at(p, TK_RBRACKET) && !p_eof(p) {
            let _pk = parse_expr(mut p)
            p.kid_stk.push(_pk)
            if p_eat(mut p, TK_FOR) {
                let _p = parse_pattern(mut p)
                let _ = p_eat(mut p, TK_IN)
                let _it = parse_expr(mut p)
                if p_eat(mut p, TK_IF) { let _c = parse_expr(mut p) }
                break
            }
            if !p_eat(mut p, TK_COMMA) { break }
        }
        p.no_struct = saved
        p_expect(mut p, TK_RBRACKET, "`]`")
        let id = p_new_sym(mut p, NK_ARRAY_LIT, st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
        p_commit_kids(mut p, id, mark)
        return id
    }

    // Shorthand enum literal `.Variant`, `.Variant(args)`, or `.Variant { f: v }`
    if k == TK_DOT {
        p.pos += 1
        let vsym = p_ident_sym(mut p)
        if p.no_struct == 0 && p.lx.tok_kind[p.pos] == TK_LBRACE && p.lx.tok_nl[p.pos] == 0 && is_struct_lit_ahead(p) {
            p.pos += 1
            let mark = p.kid_stk.len()
            while !p_at(p, TK_RBRACE) && !p_eof(p) {
                let fst = p_start(p)
                let fsym = p_ident_sym(mut p)
                var fval: i64 = -1
                if p_eat(mut p, TK_COLON) { fval = parse_expr(mut p) }
                else { fval = p_new_sym(mut p, NK_PATH, fst, p_prev_end(p), 0, 0, 0, 0, fsym, fsym) }
                let _pk = p_new_sym(mut p, NK_ARG, fst, p_prev_end(p), fval, 0, 0, 0, fsym, 0)
                p.kid_stk.push(_pk)
                if !p_eat(mut p, TK_COMMA) { break }
            }
            p_expect(mut p, TK_RBRACE, "`}`")
            let id = p_new_sym(mut p, NK_STRUCT_LIT, st, p_prev_end(p), 0, 0, 0, 0, vsym, 0)
            p_commit_kids(mut p, id, mark)
            return id
        }
        return p_new_sym(mut p, NK_PATH, st, p_prev_end(p), 0, 0, 0, 0, vsym, vsym)
    }

    // Module alias `test.assert_eq(...)` when `use std.test` is in scope
    if k == TK_TEST && p_peek_kind(p, 1) == TK_DOT {
        p.pos += 1
        return p_new_sym(mut p, NK_PATH, st, p_prev_end(p), 0, 0, 0, 0, SYM_TEST, SYM_TEST)
    }

    p_diag_error(mut p, "expected_expr", "expected expression", st, p_end(p), "")
    p_bump(mut p)
    p_new_sym(mut p, NK_LIT_INT, st, p_prev_end(p), 0, 0, 0, 0, 0, 0)
}

fn is_struct_lit_ahead(p: ParseCtx) -> bool {
    let k1 = p_peek_kind(p, 1)
    if k1 == TK_RBRACE { return true }
    if k1 == TK_IDENT {
        let k2 = p_peek_kind(p, 2)
        return k2 == TK_COLON || k2 == TK_COMMA || k2 == TK_RBRACE
    }
    false
}

fn parse_if_expr(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    p_expect(mut p, TK_IF, "`if`")
    let saved = p.no_struct
    p.no_struct = 1
    let cond = parse_expr(mut p)
    p.no_struct = saved
    let then_b = parse_block(mut p)
    var else_e: i64 = -1
    if p_eat(mut p, TK_ELSE) {
        if p_at(p, TK_IF) { else_e = parse_if_expr(mut p) }
        else { else_e = parse_block(mut p) }
    }
    p_new_sym(mut p, NK_IF, st, p_prev_end(p), cond, then_b, else_e, 0, 0, 0)
}

fn parse_match_expr(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    p_expect(mut p, TK_MATCH, "`match`")
    let saved = p.no_struct
    p.no_struct = 1
    let scrut = parse_expr(mut p)
    p.no_struct = saved
    p_expect(mut p, TK_LBRACE, "`{`")
    let mark = p.kid_stk.len()
    while !p_at(p, TK_RBRACE) && !p_eof(p) {
        let loop_pos = p.pos
        let ast_st = p_start(p)
        let pat = parse_pattern(mut p)
        var guard: i64 = -1
        if p_eat(mut p, TK_IF) { guard = parse_expr(mut p) }
        p_expect(mut p, TK_FATARROW, "`=>`")
        let body = parse_expr(mut p)
        let _ = p_eat(mut p, TK_COMMA)
        let _pk = p_new_sym(mut p, NK_MATCH_ARM, ast_st, p_prev_end(p), pat, guard, body, 0, 0, 0)
        p.kid_stk.push(_pk)
        if p.pos == loop_pos { p_bump(mut p) }
    }
    let en = p_expect(mut p, TK_RBRACE, "`}`")
    let id = p_new_sym(mut p, NK_MATCH, st, en, scrut, 0, 0, 0, 0, 0)
    p_commit_kids(mut p, id, mark)
    id
}

fn parse_while_expr(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    p_expect(mut p, TK_WHILE, "`while`")
    let saved = p.no_struct
    p.no_struct = 1
    let cond = parse_expr(mut p)
    p.no_struct = saved
    let body = parse_block(mut p)
    p_new_sym(mut p, NK_WHILE, st, p_prev_end(p), cond, body, 0, 0, 0, 0)
}

fn parse_for_expr(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    p_expect(mut p, TK_FOR, "`for`")
    let is_take = p_eat(mut p, TK_TAKE)
    var pat = parse_pattern(mut p)
    var vsym: i64 = SYM_UNDERSCORE
    if g_n_kind[pat] == NK_PAT_IDENT { vsym = g_n_sym0[pat] }
    var pat2: i64 = -1
    var vsym2: i64 = 0
    if p_eat(mut p, TK_COMMA) {
        pat2 = parse_pattern(mut p)
        if g_n_kind[pat2] == NK_PAT_IDENT { vsym2 = g_n_sym0[pat2] }
    }
    p_expect(mut p, TK_IN, "`in`")
    let saved = p.no_struct
    p.no_struct = 1
    let iter = parse_expr(mut p)
    p.no_struct = saved
    var body = parse_block(mut p)
    if pat2 < 0 && g_n_kind[pat] == NK_PAT_TUPLE {
        // `for (a, b) in v { .. }` is `for it in v { let (a, b) = it; .. }`
        let it = p_intern_str(mut p, "__item")
        let en: i64 = g_n_end[pat]
        let init = p_new_sym(mut p, NK_PATH, g_n_start[pat], en, 0, 0, 0, 0, it, it)
        let bind = p_new_sym(mut p, NK_STMT_LET, g_n_start[pat], en, -1, init, 0, pat, 0, 0)
        let mark = p.kid_stk.len()
        p.kid_stk.push(bind)
        let inner = p_new_sym(mut p, NK_BLOCK, g_n_start[body], g_n_end[body], body, 0, 0, 0, 0, 0)
        p_commit_kids(mut p, inner, mark)
        pat = p_new_sym(mut p, NK_PAT_IDENT, g_n_start[pat], en, 0, 0, 0, 0, it, 0)
        vsym = it
        body = inner
    } else if g_n_kind[pat] != NK_PAT_IDENT && g_n_kind[pat] != NK_PAT_WILD {
        p_diag_error(mut p, "expected_pattern", "`for` takes a name or a tuple of names", g_n_start[pat], g_n_end[pat], "match on the item inside the loop")
    }
    let fid = p_new_sym(mut p, NK_FOR, st, p_prev_end(p), iter, body, pat, pat2, vsym, vsym2)
    if is_take { p.for_take_nodes.push(fid) }
    fid
}

fn is_builtin_with_handler(h: i64) -> bool {
    if h < 0 || g_n_kind[h] != NK_METHOD_CALL { return false }
    let r: i64 = g_n_i0[h]
    if r < 0 || g_n_kind[r] != NK_PATH { return false }
    let rsym: i64 = g_n_sym0[r]
    if rsym == SYM_ARENA || rsym == SYM_SIM { return true }
    if rsym == SYM_TASK && (g_n_sym0[h] == SYM_DETERMINISTIC || g_n_sym0[h] == SYM_MULTI_THREAD) { return true }
    let mn = sym_str(g_n_sym0[h])
    let rn = sym_str(rsym)
    if (str.eq(rn, "env") && str.eq(mn, "allow_keys")) ||
       (str.eq(rn, "proc") && str.eq(mn, "allow_bins")) ||
       (str.eq(rn, "net") && str.eq(mn, "allow_hosts"))
    {
        return true
    }
    false
}

fn is_memfs_with_handler(h: i64) -> bool {
    if h < 0 { return false }
    let k: i64 = g_n_kind[h]
    if k == NK_PATH { return g_n_sym0[h] == SYM_MEMFS }
    if k == NK_FIELD_ACCESS { return g_n_sym0[h] == SYM_MEMFS }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[h]
        let m: i64 = g_n_sym0[h]
        if r >= 0 && g_n_kind[r] == NK_PATH {
            let rsym: i64 = g_n_sym0[r]
            if rsym == SYM_MEMFS { return true }
            if rsym == SYM_FS && (m == SYM_MEMORY || m == SYM_MEMFS || m == SYM_SCOPED_DIR) { return true }
        }
        if r >= 0 && g_n_kind[r] == NK_FIELD_ACCESS && g_n_sym0[r] == SYM_MEMFS {
            return true
        }
    }
    false
}

fn parse_with_expr(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    p_expect(mut p, TK_WITH, "`with`")
    let saved = p.no_struct
    p.no_struct = 1
    let mark = p.kid_stk.len()
    while !p_at(p, TK_LBRACE) && !p_eof(p) {
        let h = parse_expr(mut p)
        if !is_builtin_with_handler(h) { p.has_user_effects = 1 }
        if is_memfs_with_handler(h) { p.has_memfs = 1 }
        p.kid_stk.push(h)
        if !p_eat(mut p, TK_COMMA) { break }
    }
    p.no_struct = saved
    let body = parse_block(mut p)
    let id = p_new_sym(mut p, NK_WITH, st, p_prev_end(p), body, 0, 0, 0, 0, 0)
    p_commit_kids(mut p, id, mark)
    id
}

fn is_trailing_closure_ahead(p: ParseCtx) -> bool {
    if !p_at(p, TK_LBRACE) { return false }
    var i: i64 = 1
    var limit: i64 = 0
    while limit < 12 {
        let k = p_peek_kind(p, i)
        // A closure's parameters hold no `{`: in `{ match x { 1 => ... } }` the arrow is an arm's
        if k == TK_EOF || k == TK_LBRACE || k == TK_RBRACE || k == TK_SEMI { return false }
        if k == TK_FATARROW { return true }
        i += 1
        limit += 1
    }
    false
}

fn parse_trailing_closure_block(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    if !is_trailing_closure_ahead(p) {
        return parse_block(mut p)
    }
    p_expect(mut p, TK_LBRACE, "`{`")
    let pmark = p.kid_stk.len()
    while !p_at(p, TK_FATARROW) && !p_eof(p) {
        let pst = p_start(p)
        var mode = PM_READ
        if p_eat(mut p, TK_MUT) { mode = PM_MUT }
        else if p_eat(mut p, TK_TAKE) { mode = PM_TAKE }
        let pat = parse_pattern(mut p)
        var psym: i64 = SYM_UNDERSCORE
        if g_n_kind[pat] == NK_PAT_IDENT { psym = g_n_sym0[pat] }
        var pty: i64 = -1
        if p_eat(mut p, TK_COLON) { pty = parse_type(mut p) }
        let _pk = p_new_sym(mut p, NK_PARAM, pst, p_prev_end(p), mode, pty, 0, 0, psym, 0)
        p.kid_stk.push(_pk)
        if !p_eat(mut p, TK_COMMA) { break }
    }
    p_expect(mut p, TK_FATARROW, "`=>`")
    let smark = p.kid_stk.len()
    var tail: i64 = -1
    while !p_at(p, TK_RBRACE) && !p_eof(p) {
        let loop_pos = p.pos
        if p_eat(mut p, TK_SEMI) { continue }
        let k = p.lx.tok_kind[p.pos]
        if k == TK_LET || k == TK_VAR || k == TK_DEFER || k == TK_ERRDEFER || k == TK_CHECK || k == TK_USE ||
            (k == TK_IDENT && p.lx.tok_sym[p.pos] == SYM_ASSERT)
        {
            let _pk = parse_stmt(mut p)
            p.kid_stk.push(_pk)
            if p.pending_defer >= 0 {
                p.kid_stk.push(p.pending_defer)
                p.pending_defer = -1
            }
            let _ = p_eat(mut p, TK_SEMI)
        } else {
            let e = parse_expr(mut p)
            if p_eat(mut p, TK_SEMI) {
                let _pk = p_new_sym(mut p, NK_STMT_EXPR, g_n_start[e], p_prev_end(p), e, 0, 0, 0, 0, 0)
                p.kid_stk.push(_pk)
            } else if p_at(p, TK_RBRACE) {
                tail = e
                break
            } else {
                let _pk = p_new_sym(mut p, NK_STMT_EXPR, g_n_start[e], g_n_end[e], e, 0, 0, 0, 0, 0)
                p.kid_stk.push(_pk)
            }
        }
        if p.pos == loop_pos { p_bump(mut p) }
    }
    let en = p_expect(mut p, TK_RBRACE, "`}`")
    let blk = p_new_sym(mut p, NK_BLOCK, st, en, tail, 0, 0, 0, 0, 0)
    p_commit_kids(mut p, blk, smark)
    let id = p_new_sym(mut p, NK_CLOSURE, st, en, blk, 0, 0, 0, 0, 0)
    p_commit_kids(mut p, id, pmark)
    id
}

fn parse_handler_body_into(mut p: ParseCtx, owner_sym: i64) {
    p_expect(mut p, TK_LBRACE, "`{`")
    p.in_handler += 1
    while !p_at(p, TK_RBRACE) && !p_eof(p) {
        let loop_pos = p.pos
        if p_eat(mut p, TK_SEMI) || p_eat(mut p, TK_COMMA) { continue }
        if p_eat(mut p, TK_DOTDOT) { continue }
        let k = p.lx.tok_kind[p.pos]
        if k == TK_LET || k == TK_VAR {
            let _pk = parse_stmt(mut p)
            p.kid_stk.push(_pk)
            let _ = p_eat(mut p, TK_SEMI)
            continue
        }
        if k == TK_RETURN {
            // Optional value-transform arm: `return x => expr`
            let rst = p_start(p)
            p.pos += 1
            let psym = p_ident_sym(mut p)
            var pty: i64 = -1
            if p_eat(mut p, TK_COLON) { pty = parse_type(mut p) }
            p_expect(mut p, TK_FATARROW, "`=>`")
            let rbody = parse_expr(mut p)
            let ren = p_prev_end(p)
            let rmark = p.kid_stk.len()
            let rpar = p_new_sym(mut p, NK_PARAM, rst, ren, PM_READ, pty, 0, 0, psym, 0)
            p.kid_stk.push(rpar)
            let rfn = p_new_sym(mut p, NK_FN, rst, ren, FN_EXPR_BODY, -1, rbody, -1, SYM_RETURN_ARM, owner_sym)
            p_commit_kids(mut p, rfn, rmark)
            p.kid_stk.push(rfn)
            let _ = p_eat(mut p, TK_COMMA)
            let _ = p_eat(mut p, TK_SEMI)
            continue
        }
        let mattrs = parse_item_attrs(mut p)
        var mflags: i64 = mattrs & 0xFFFF
        let mdep: i64 = (mattrs >> 32) & 0xFFFF
        let mtier: i64 = (mattrs >> 48) & 0x7FFF
        if p_eat(mut p, TK_PUB) { mflags = mflags | FN_PUB }
        while p_at_sym(p, SYM_ABORT) || p_at_sym(p, SYM_SYNC) || p_at_sym(p, SYM_CTL) ||
              p_at_sym(p, SYM_ONCE) || p_at_sym(p, SYM_MULTI) || p_at_sym(p, SYM_TAIL)
        {
            if p_at_sym(p, SYM_ABORT) { mflags = mflags | FN_ABORT }
            if p_at_sym(p, SYM_CTL) { mflags = mflags | FN_CTL }
            p.pos += 1
        }
        if p_at(p, TK_FN) {
            let _pk = parse_fn_item(mut p, mflags, owner_sym)
            p_bind_deprecated(mut p, mdep, _pk)
            p_bind_tier(mut p, mtier, _pk)
            p.kid_stk.push(_pk)
            let _ = p_eat(mut p, TK_SEMI)
        } else {
            p_bump(mut p)
        }
        if p.pos == loop_pos { p_bump(mut p) }
    }
    p.in_handler -= 1
    p_expect(mut p, TK_RBRACE, "`}`")
}

fn parse_handle_expr(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    p_expect(mut p, TK_HANDLE, "`handle`")
    let saved = p.no_struct
    p.no_struct = 1
    let body = parse_expr(mut p)
    p.no_struct = saved
    let mark = p.kid_stk.len()
    while p_eat(mut p, TK_WITH) {
        let hst = p_start(p)
        if p_at(p, TK_LBRACE) {
            let hmark = p.kid_stk.len()
            parse_handler_body_into(mut p, 0)
            let hnode = p_new_sym(mut p, NK_HANDLER, hst, p_prev_end(p), 0, 0, 0, 0, 0, 0)
            p_commit_kids(mut p, hnode, hmark)
            p.kid_stk.push(hnode)
        } else {
            let et = parse_type(mut p)
            let eff_sym: i64 = g_n_sym0[et]
            if p_at(p, TK_LBRACE) {
                let hmark = p.kid_stk.len()
                parse_handler_body_into(mut p, eff_sym)
                let hnode = p_new_sym(mut p, NK_HANDLER, hst, p_prev_end(p), 0, 0, 0, 0, 0, eff_sym)
                p_commit_kids(mut p, hnode, hmark)
                p.kid_stk.push(hnode)
            } else {
                var hexpr = p_new_sym(mut p, NK_PATH, hst, p_prev_end(p), 0, 0, 0, 0, eff_sym, g_n_sym1[et])
                if p_at(p, TK_LPAREN) {
                    let amark = p.kid_stk.len()
                    parse_call_args_into(mut p)
                    let cid = p_new_sym(mut p, NK_CALL, hst, p_prev_end(p), hexpr, 0, 0, 0, 0, 0)
                    p_commit_kids(mut p, cid, amark)
                    hexpr = cid
                }
                let hnode = p_new_sym(mut p, NK_HANDLER, hst, p_prev_end(p), 0, hexpr, 1, 0, 0, eff_sym)
                p.kid_stk.push(hnode)
            }
        }
    }
    let id = p_new_sym(mut p, NK_HANDLE, st, p_prev_end(p), body, 0, 0, 0, 0, 0)
    p_commit_kids(mut p, id, mark)
    p.has_user_effects = 1
    id
}

fn parse_closure_expr(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    let mark = p.kid_stk.len()
    if p_eat(mut p, TK_PIPEPIPE) {
        // zero params
    } else {
        p_expect(mut p, TK_PIPE, "`|`")
        let saved_pipe = p.no_pipe_type
        p.no_pipe_type = 1
        while !p_at(p, TK_PIPE) && !p_eof(p) {
            let pst = p_start(p)
            var mode = PM_READ
            if p_eat(mut p, TK_MUT) { mode = PM_MUT }
            else if p_eat(mut p, TK_TAKE) { mode = PM_TAKE }
            let psym = p_ident_sym(mut p)
            var pty: i64 = -1
            if p_eat(mut p, TK_COLON) { pty = parse_type(mut p) }
            let _pk = p_new_sym(mut p, NK_PARAM, pst, p_prev_end(p), mode, pty, 0, 0, psym, 0)
            p.kid_stk.push(_pk)
            if !p_eat(mut p, TK_COMMA) { break }
        }
        p.no_pipe_type = saved_pipe
        p_expect(mut p, TK_PIPE, "`|`")
    }
    var ret_ty: i64 = -1
    if p_eat(mut p, TK_ARROW) { ret_ty = parse_type(mut p) }
    let body = parse_expr(mut p)
    let id = p_new_sym(mut p, NK_CLOSURE, st, p_prev_end(p), body, ret_ty, 0, 0, 0, 0)
    p_commit_kids(mut p, id, mark)
    id
}

fn can_start_expr(p: ParseCtx) -> bool {
    let k = p.lx.tok_kind[p.pos]
    k == TK_INT || k == TK_FLOAT || k == TK_CHAR || k == TK_BYTE ||
        k == TK_STR || k == TK_INTERP || k == TK_BSTR || k == TK_CSTR ||
        k == TK_TAGSTR || k == TK_IDENT || k == TK_TRUE || k == TK_FALSE ||
        k == TK_SELF_LOWER || k == TK_SELF_UPPER || k == TK_DOT ||
        k == TK_LPAREN || k == TK_LBRACKET || k == TK_LBRACE ||
        k == TK_MINUS || k == TK_BANG || k == TK_TILDE || k == TK_TAKE ||
        k == TK_MUT || k == TK_IF || k == TK_MATCH || k == TK_FOR ||
        k == TK_WHILE || k == TK_LOOP || k == TK_TRY || k == TK_HANDLE ||
        k == TK_WITH || k == TK_COMPTIME || k == TK_RETURN ||
        k == TK_BECOME || k == TK_BREAK || k == TK_CONTINUE || k == TK_THROW ||
        k == TK_PIPE || k == TK_PIPEPIPE
}

// ---------------------------------------------------------------------------
// Unified View DSL Parser (`html { ... }` & `ui { ... }`)
// ---------------------------------------------------------------------------
fn parse_view_component_expr(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    let nsym = p_ident_sym(mut p)
    var expr = p_new_sym(mut p, NK_PATH, st, p_prev_end(p), 0, 0, 0, 0, nsym, nsym)
    loop {
        if p.lx.tok_kind[p.pos] == TK_DOT && p.lx.tok_nl[p.pos] == 0 {
            p.pos += 1
            let msym = p_ident_sym(mut p)
            if p.lx.tok_kind[p.pos] == TK_LPAREN && p.lx.tok_nl[p.pos] == 0 {
                let mark = p.kid_stk.len()
                parse_call_args_into(mut p)
                let id = p_new_sym(mut p, NK_METHOD_CALL, st, p_prev_end(p), expr, 0, 0, 0, msym, 0)
                p_commit_kids(mut p, id, mark)
                expr = id
            } else if p.no_struct == 0 && p.lx.tok_kind[p.pos] == TK_LBRACE && p.lx.tok_nl[p.pos] == 0 && is_struct_lit_ahead(p) && g_n_kind[expr] == NK_PATH {
                let mod_alias_sym: i64 = g_n_sym0[expr]
                p.pos += 1
                let mark = p.kid_stk.len()
                while !p_at(p, TK_RBRACE) && !p_eof(p) {
                    if p_eat(mut p, TK_DOTDOT) {
                        let _rest = parse_expr(mut p)
                        let _ = p_eat(mut p, TK_COMMA)
                        break
                    }
                    let fst = p_start(p)
                    let fsym = p_ident_sym(mut p)
                    var fval: i64 = -1
                    if p_eat(mut p, TK_COLON) { fval = parse_expr(mut p) }
                    else { fval = p_new_sym(mut p, NK_PATH, fst, p_prev_end(p), 0, 0, 0, 0, fsym, fsym) }
                    let _pk = p_new_sym(mut p, NK_ARG, fst, p_prev_end(p), fval, 0, 0, 0, fsym, 0)
                    p.kid_stk.push(_pk)
                    if !p_eat(mut p, TK_COMMA) { break }
                }
                p_expect(mut p, TK_RBRACE, "`}`")
                let id = p_new_sym(mut p, NK_STRUCT_LIT, st, p_prev_end(p), 0, 0, 0, 0, msym, mod_alias_sym)
                p_commit_kids(mut p, id, mark)
                expr = id
            } else {
                expr = p_new_sym(mut p, NK_FIELD_ACCESS, st, p_prev_end(p), expr, 0, 0, 0, msym, 0)
            }
        } else if p.lx.tok_kind[p.pos] == TK_LPAREN && p.lx.tok_nl[p.pos] == 0 {
            let mark = p.kid_stk.len()
            parse_call_args_into(mut p)
            let id = p_new_sym(mut p, NK_CALL, st, p_prev_end(p), expr, 0, 0, 0, 0, 0)
            p_commit_kids(mut p, id, mark)
            expr = id
        } else {
            break
        }
    }
    expr
}

fn parse_view_word_sym(mut p: ParseCtx) -> i64 {
    let k = p.lx.tok_kind[p.pos]
    var first_sym: i64 = 0
    var last_end: i64 = -1
    if tok_is_html_word(k) {
        first_sym = p.lx.tok_sym[p.pos]
        last_end = p.lx.tok_end[p.pos]
        p.pos += 1
    } else if k == TK_INT {
        first_sym = p_intern_str(mut p, str.from_i64(p.lx.tok_int[p.pos]))
        last_end = p.lx.tok_end[p.pos]
        p.pos += 1
    } else {
        p_diag_error(mut p, "expected_view_ident", "expected element, class, id, or attribute name", p_start(p), p_end(p), "")
        return 0
    }
    if !(p.lx.tok_kind[p.pos] == TK_MINUS && p.lx.tok_start[p.pos] == last_end) {
        return first_sym
    }
    var sb = StringBuilder.with_capacity(24)
    sb.push_str(p_sym_str(p, first_sym))
    while p.lx.tok_kind[p.pos] == TK_MINUS && p.lx.tok_start[p.pos] == last_end {
        sb.push_byte(45)
        last_end = p.lx.tok_end[p.pos]
        p.pos += 1
        if p.lx.tok_start[p.pos] == last_end {
            let nk = p.lx.tok_kind[p.pos]
            if tok_is_html_word(nk) {
                sb.push_str(p_sym_str(p, p.lx.tok_sym[p.pos]))
                last_end = p.lx.tok_end[p.pos]
                p.pos += 1
            } else if nk == TK_INT {
                sb.push_i64(p.lx.tok_int[p.pos])
                last_end = p.lx.tok_end[p.pos]
                p.pos += 1
            } else {
                break
            }
        } else {
            break
        }
    }
    p_intern_str(mut p, sb.finish())
}

fn parse_view_nodes_into(mut p: ParseCtx) {
    while !p_at(p, TK_RBRACE) && !p_eof(p) {
        let loop_pos = p.pos
        if p_eat(mut p, TK_SEMI) { continue }
        let k = p.lx.tok_kind[p.pos]
        if k == TK_IF {
            let _pk = parse_view_if(mut p)
            p.kid_stk.push(_pk)
        } else if k == TK_FOR {
            let _pk = parse_view_for(mut p)
            p.kid_stk.push(_pk)
        } else if k == TK_LET || k == TK_VAR {
            let s = parse_stmt(mut p)
            let _pk = p_new_sym(mut p, NK_VNODE_STMT, g_n_start[s], g_n_end[s], s, 0, 0, 0, 0, 0)
            p.kid_stk.push(_pk)
        } else if k == TK_AT {
            let st = p_start(p)
            p.pos += 1
            let ns = p.lx.tok_sym[p.pos]
            if p.lx.tok_kind[p.pos] == TK_IDENT && (ns == SYM_RAW || ns == SYM_CODE) && p_peek_kind(p, 1) == TK_LPAREN {
                let is_code = ns == SYM_CODE
                p.pos += 2
                let saved = p.no_struct
                p.no_struct = 0
                let e = parse_expr(mut p)
                p.no_struct = saved
                let _ = p_eat(mut p, TK_COMMA)
                p_expect(mut p, TK_RPAREN, "`)`")
                if is_code {
                    let _pk = p_new_sym(mut p, NK_VNODE_CODE, st, p_prev_end(p), e, 0, 0, 0, 0, 0)
                    p.kid_stk.push(_pk)
                } else {
                    let _pk = p_new_sym(mut p, NK_VNODE_RAW, st, p_prev_end(p), e, 0, 0, 0, 0, 0)
                    p.kid_stk.push(_pk)
                }
            } else {
                let comp = parse_view_component_expr(mut p)
                let _pk = p_new_sym(mut p, NK_VNODE_COMP, st, p_prev_end(p), comp, 0, 0, 0, 0, 0)
                p.kid_stk.push(_pk)
            }
        } else if k == TK_LBRACE {
            let st = p_start(p)
            p.pos += 1
            let saved = p.no_struct
            p.no_struct = 0
            let e = parse_expr(mut p)
            p.no_struct = saved
            p_expect(mut p, TK_RBRACE, "`}`")
            let _pk = p_new_sym(mut p, NK_VNODE_TEXT, st, p_prev_end(p), e, 0, 0, 0, 0, 0)
            p.kid_stk.push(_pk)
        } else if k == TK_STR || k == TK_INTERP || k == TK_CSTR {
            let e = parse_primary(mut p)
            let _pk = p_new_sym(mut p, NK_VNODE_TEXT, g_n_start[e], g_n_end[e], e, 0, 0, 0, 0, 0)
            p.kid_stk.push(_pk)
        } else if k == TK_HASH || k == TK_DOT || k == TK_IDENT {
            let _pk = parse_view_element(mut p)
            p.kid_stk.push(_pk)
        } else {
            p_diag_error(mut p, "unexpected_view_token", "unexpected token inside view block", p_start(p), p_end(p), "")
            p_bump(mut p)
        }
        if p.pos == loop_pos { p_bump(mut p) }
    }
}

fn parse_view_if(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    p_expect(mut p, TK_IF, "`if`")
    let saved = p.no_struct
    p.no_struct = 1
    let cond = parse_expr(mut p)
    p.no_struct = saved
    p_expect(mut p, TK_LBRACE, "`{`")
    let mark = p.kid_stk.len()
    parse_view_nodes_into(mut p)
    let then_n = p.kid_stk.len() - mark
    p_expect(mut p, TK_RBRACE, "`}`")

    if p_eat(mut p, TK_ELSE) {
        if p_at(p, TK_IF) {
            let _pk = parse_view_if(mut p)
            p.kid_stk.push(_pk)
        } else {
            p_expect(mut p, TK_LBRACE, "`{`")
            parse_view_nodes_into(mut p)
            p_expect(mut p, TK_RBRACE, "`}`")
        }
    }
    let id = p_new_sym(mut p, NK_VNODE_IF, st, p_prev_end(p), cond, then_n, 0, 0, 0, 0)
    p_commit_kids(mut p, id, mark)
    id
}

fn parse_view_for(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    p_expect(mut p, TK_FOR, "`for`")
    let pat = parse_pattern(mut p)
    var vsym: i64 = SYM_UNDERSCORE
    if g_n_kind[pat] == NK_PAT_IDENT { vsym = g_n_sym0[pat] }
    if p_eat(mut p, TK_COMMA) { let _ = parse_pattern(mut p) }
    p_expect(mut p, TK_IN, "`in`")
    let saved = p.no_struct
    p.no_struct = 1
    let iter = parse_expr(mut p)
    p.no_struct = saved
    p_expect(mut p, TK_LBRACE, "`{`")
    let mark = p.kid_stk.len()
    parse_view_nodes_into(mut p)
    p_expect(mut p, TK_RBRACE, "`}`")
    let id = p_new_sym(mut p, NK_VNODE_FOR, st, p_prev_end(p), iter, pat, 0, 0, vsym, 0)
    p_commit_kids(mut p, id, mark)
    id
}

fn parse_view_element(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    var tag_sym: i64 = SYM_DIV
    var last_end: i64 = p.lx.tok_start[p.pos]
    if !p_at(p, TK_HASH) && !p_at(p, TK_DOT) {
        tag_sym = parse_view_word_sym(mut p)
        last_end = p.lx.tok_end[p.pos - 1]
    }

    var elem_id_sym: i64 = 0
    var cls_node: i64 = -1
    if p.lx.tok_start[p.pos] == last_end && (p_at(p, TK_HASH) || p_at(p, TK_DOT)) {
        var cls_sb = StringBuilder.with_capacity(48)
        while p.lx.tok_start[p.pos] == last_end && (p_at(p, TK_HASH) || p_at(p, TK_DOT)) {
            let is_hash = p_at(p, TK_HASH)
            p.pos += 1
            let wsym = parse_view_word_sym(mut p)
            last_end = p.lx.tok_end[p.pos - 1]
            if is_hash {
                elem_id_sym = wsym
            } else if wsym != 0 {
                if cls_sb.len() > 0 { cls_sb.push_byte(32) }
                cls_sb.push_str(p_sym_str(p, wsym))
            }
        }
        if cls_sb.len() > 0 {
            cls_node = p_new_sym(mut p, NK_LIT_STR, st, p_prev_end(p), 0, 0, 0, 0, p_lit_put(mut p, cls_sb.finish()), 0)
        }
    }

    let mark = p.kid_stk.len()
    var nattr: i64 = 0
    if p.lx.tok_kind[p.pos] == TK_LPAREN && p.lx.tok_nl[p.pos] == 0 {
        p.pos += 1
        let saved = p.no_struct
        p.no_struct = 0
        while !p_at(p, TK_RPAREN) && !p_eof(p) {
            let ast_st = p_start(p)
            let asym = parse_view_word_sym(mut p)
            if asym == 0 { p_bump(mut p); continue }
            var aval: i64 = -1
            if p_eat(mut p, TK_COLON) || p_eat(mut p, TK_EQ) {
                aval = parse_expr(mut p)
            }
            let _pk = p_new_sym(mut p, NK_VATTR, ast_st, p_prev_end(p), aval, 0, 0, 0, asym, 0)
            p.kid_stk.push(_pk)
            nattr += 1
            if !p_eat(mut p, TK_COMMA) { break }
        }
        p.no_struct = saved
        p_expect(mut p, TK_RPAREN, "`)`")
    }

    if p.lx.tok_kind[p.pos] == TK_LBRACE && p.lx.tok_nl[p.pos] == 0 {
        p.pos += 1
        parse_view_nodes_into(mut p)
        p_expect(mut p, TK_RBRACE, "`}`")
    }

    let id = p_new_sym(mut p, NK_VNODE_ELEM, st, p_prev_end(p), nattr, cls_node, 0, 0, tag_sym, elem_id_sym)
    p_commit_kids(mut p, id, mark)
    id
}

// ---------------------------------------------------------------------------
// Top-Level Items
// ---------------------------------------------------------------------------
// Packed bitmask returned by `parse_item_attrs()`:
//   bits 0..9 : FN_* flags (FN_EXPORT, FN_INLINE, FN_NOINLINE, FN_COLD, FN_HOT)
//   bits 16.. : STRUCT_* flags shifted left by 16 (STRUCT_PACKED, STRUCT_VALUE)
const DEP_REASON_MAX: i64 = 256

// Fail-closed placement check for `@deprecated`: the attribute must directly
// precede a supported declaration (after optional visibility/qualifiers).
fn p_deprecated_target_allowed(p: ParseCtx, idx: i64) -> bool {
    let n = p.lx.tok_kind.len()
    var j = idx
    var steps = 0
    while steps < 4 {
        if j >= n { return false }
        let k = p.lx.tok_kind[j]
        if k == TK_PUB {
            j += 1
            if j < n && p.lx.tok_kind[j] == TK_LPAREN {
                j += 1
                while j < n && p.lx.tok_kind[j] != TK_RPAREN && p.lx.tok_kind[j] != TK_EOF { j += 1 }
                if j < n && p.lx.tok_kind[j] == TK_RPAREN { j += 1 }
            }
            steps += 1
            continue
        }
        if k == TK_COMPTIME || k == TK_MUST || k == TK_COPY {
            j += 1
            steps += 1
            continue
        }
        break
    }
    if j >= n { return false }
    let k = p.lx.tok_kind[j]
    k == TK_FN || k == TK_STRUCT || k == TK_ENUM || k == TK_TRAIT || k == TK_CONST || k == TK_EXTERN
}

fn parse_item_attrs(mut p: ParseCtx) -> i64 {
    var mask: i64 = 0
    var pending_dep_idx: i64 = 0
    var pending_tier_idx: i64 = 0
    p.last_link_lib_sym = 0
    p.pending_budget_steps = 0
    p.pending_budget_allocs = 0
    p.pending_tag_lit = ""
    while p_at(p, TK_AT) || p_at(p, TK_ATBANG) {
        let is_inner: bool = p_at(p, TK_ATBANG)
        let at_st: i64 = p.lx.tok_start[p.pos] + p.span_base
        p.pos += 1
        let asym = p_ident_sym(mut p)
        if asym == SYM_DEPRECATED {
            if is_inner {
                p_diag_error(mut p, "deprecated_attr", "`@!deprecated` is not an inner attribute", at_st, p_prev_end(p), "use `@deprecated` before a declaration")
                if p_at(p, TK_LPAREN) { p_skip_balanced(mut p, TK_LPAREN, TK_RPAREN) }
                if p_at(p, TK_LBRACKET) { p_skip_balanced(mut p, TK_LBRACKET, TK_RBRACKET) }
            } else if pending_dep_idx != 0 {
                p_diag_error(mut p, "deprecated_attr", "duplicate `@deprecated` attribute", at_st, p_prev_end(p), "keep a single `@deprecated` attribute per declaration")
                if p_at(p, TK_LPAREN) { p_skip_balanced(mut p, TK_LPAREN, TK_RPAREN) }
                if p_at(p, TK_LBRACKET) { p_skip_balanced(mut p, TK_LBRACKET, TK_RBRACKET) }
            } else {
                var reason = ""
                var bad = false
                if p_at(p, TK_LPAREN) {
                    p.pos += 1
                    if p_at(p, TK_STR) {
                        reason = p_text(p)
                        if str.len(reason) > DEP_REASON_MAX {
                            p_diag_error(mut p, "deprecated_attr", "`@deprecated` reason exceeds 256 bytes", at_st, p_prev_end(p), "shorten the reason to at most 256 bytes")
                            bad = true
                        }
                        p.pos += 1
                        if !p_at(p, TK_RPAREN) {
                            p_diag_error(mut p, "deprecated_attr", "`@deprecated` takes at most one string literal reason", at_st, p_prev_end(p), "use `@deprecated(\"reason\")`")
                            bad = true
                        }
                    } else {
                        p_diag_error(mut p, "deprecated_attr", "`@deprecated` reason must be a plain string literal", at_st, p_prev_end(p), "use `@deprecated(\"reason\")`")
                        bad = true
                    }
                    if !p_eat(mut p, TK_RPAREN) {
                        if !bad {
                            p_diag_error(mut p, "deprecated_attr", "`@deprecated` expects a closing `)`", at_st, p_prev_end(p), "use `@deprecated` or `@deprecated(\"reason\")`")
                            bad = true
                        }
                        while !p_at(p, TK_RPAREN) && !p_eof(p) { p_bump(mut p) }
                        let _ = p_eat(mut p, TK_RPAREN)
                    }
                }
                if p_at(p, TK_LBRACKET) {
                    p_diag_error(mut p, "deprecated_attr", "`@deprecated` does not take bracket arguments", at_st, p_prev_end(p), "use `@deprecated` or `@deprecated(\"reason\")`")
                    p_skip_balanced(mut p, TK_LBRACKET, TK_RBRACKET)
                    bad = true
                }
                if !bad {
                    p.dep_nid.push(-1)
                    p.dep_reason.push(reason)
                    p.dep_st.push(at_st)
                    p.dep_en.push(p_prev_end(p))
                    pending_dep_idx = p.dep_nid.len()
                }
            }
            continue
        } else if asym == SYM_STABLE || asym == SYM_EXPERIMENTAL || asym == SYM_INTERNAL {
            var kind = "stable"
            if asym == SYM_EXPERIMENTAL { kind = "experimental" }
            else if asym == SYM_INTERNAL { kind = "internal" }
            if is_inner {
                p_diag_error(mut p, "api_tier_attr", "`@!" + kind + "` is not an inner attribute", at_st, p_prev_end(p), "use `@" + kind + "` before a declaration")
                if p_at(p, TK_LPAREN) { p_skip_balanced(mut p, TK_LPAREN, TK_RPAREN) }
                if p_at(p, TK_LBRACKET) { p_skip_balanced(mut p, TK_LBRACKET, TK_RBRACKET) }
            } else if pending_tier_idx != 0 {
                p_diag_error(mut p, "api_tier_attr", "conflicting or duplicate API tier attribute", at_st, p_prev_end(p), "keep a single `@stable`, `@experimental`, or `@internal` attribute per declaration")
                if p_at(p, TK_LPAREN) { p_skip_balanced(mut p, TK_LPAREN, TK_RPAREN) }
                if p_at(p, TK_LBRACKET) { p_skip_balanced(mut p, TK_LBRACKET, TK_RBRACKET) }
            } else {
                var bad = false
                if p_at(p, TK_LPAREN) || p_at(p, TK_LBRACKET) {
                    p_diag_error(mut p, "api_tier_attr", "`@" + kind + "` does not take arguments", at_st, p_prev_end(p), "use `@" + kind + "` without arguments")
                    if p_at(p, TK_LPAREN) { p_skip_balanced(mut p, TK_LPAREN, TK_RPAREN) }
                    if p_at(p, TK_LBRACKET) { p_skip_balanced(mut p, TK_LBRACKET, TK_RBRACKET) }
                    bad = true
                }
                if !bad {
                    p.tier_nid.push(-1)
                    p.tier_kind.push(kind)
                    p.tier_st.push(at_st)
                    p.tier_en.push(p_prev_end(p))
                    pending_tier_idx = p.tier_nid.len()
                }
            }
            continue
        } else if asym == SYM_EXPORT || asym == SYM_WASM {
            mask = mask | FN_EXPORT
        } else if asym == SYM_INLINE {
            if p_at(p, TK_LPAREN) {
                p.pos += 1
                let arg = p_ident_sym(mut p)
                if arg == SYM_NEVER { mask = mask | FN_NOINLINE }
                else { mask = mask | FN_INLINE }
                while !p_at(p, TK_RPAREN) && !p_eof(p) { p_bump(mut p) }
                let _ = p_eat(mut p, TK_RPAREN)
            } else {
                mask = mask | FN_INLINE
            }
            continue
        } else if asym == SYM_NOINLINE {
            mask = mask | FN_NOINLINE
        } else if asym == SYM_COLD {
            mask = mask | FN_COLD
        } else if asym == SYM_HOT {
            mask = mask | FN_HOT
        } else if asym == SYM_SERVER {
            mask = mask | FN_SERVER
            p.has_server = 1
        } else if asym == SYM_PACKED {
            mask = mask | (STRUCT_PACKED << 16)
        } else if asym == SYM_VALUE {
            mask = mask | (STRUCT_VALUE << 16)
        } else if asym == SYM_LINK && p_at(p, TK_LPAREN) {
            p.pos += 1
            if p_at(p, TK_STR) {
                let lib_txt = p_text(p)
                if p.last_link_lib_sym > 0 {
                    let prev_txt = p_sym_str(p, p.last_link_lib_sym)
                    p.last_link_lib_sym = p_intern_str(mut p, str.concat(prev_txt, str.concat("\n", lib_txt)))
                } else {
                    p.last_link_lib_sym = p_intern_str(mut p, lib_txt)
                }
                p.pos += 1
            }
            while !p_at(p, TK_RPAREN) && !p_eof(p) { p_bump(mut p) }
            let _ = p_eat(mut p, TK_RPAREN)
            continue
        } else if asym == SYM_REPR && p_at(p, TK_LPAREN) {
            p.pos += 1
            while !p_at(p, TK_RPAREN) && !p_eof(p) {
                let ra = p_ident_sym(mut p)
                if ra == SYM_PACKED { mask = mask | (STRUCT_PACKED << 16) }
                else if ra == SYM_C_UPPER || ra == SYM_C_LOWER || ra == SYM_VALUE { mask = mask | (STRUCT_VALUE << 16) }
                if !p_eat(mut p, TK_COMMA) { break }
            }
            while !p_at(p, TK_RPAREN) && !p_eof(p) { p_bump(mut p) }
            let _ = p_eat(mut p, TK_RPAREN)
            continue
        } else if asym == SYM_DERIVE && p_at(p, TK_LPAREN) {
            p.pos += 1
            while !p_at(p, TK_RPAREN) && !p_eof(p) {
                let dst = p_start(p)
                var dsym = p_ident_sym(mut p)
                if p_eat(mut p, TK_DOT) {
                    let sub = p_ident_sym(mut p)
                    if dsym > 0 && sub > 0 {
                        dsym = p_intern_str(mut p, str.concat(p_sym_str(p, dsym), str.concat(".", p_sym_str(p, sub))))
                    }
                }
                let den = p_prev_end(p)
                if dsym > 0 {
                    p.drv_syms.push(dsym)
                    p.drv_st.push(dst)
                    p.drv_en.push(den)
                    if dsym == SYM_JSON_CAP { p.has_derive_json = 1 }
                }
                if !p_eat(mut p, TK_COMMA) { break }
            }
            while !p_at(p, TK_RPAREN) && !p_eof(p) { p_bump(mut p) }
            let _ = p_eat(mut p, TK_RPAREN)
            continue
        } else if str.eq(p_sym_str(p, asym), "budget") && p_at(p, TK_LPAREN) {
            p.pos += 1
            while !p_at(p, TK_RPAREN) && !p_eof(p) {
                let ksym = p_ident_sym(mut p)
                let kstr = p_sym_str(p, ksym)
                if p_eat(mut p, TK_COLON) || p_eat(mut p, TK_EQ) {
                    if p_at(p, TK_INT) {
                        let bv = p_int(p)
                        p.pos += 1
                        if str.eq(kstr, "max_steps") { p.pending_budget_steps = bv }
                        else if str.eq(kstr, "max_allocs") { p.pending_budget_allocs = bv }
                    } else {
                        p_bump(mut p)
                    }
                }
                if !p_eat(mut p, TK_COMMA) { break }
            }
            while !p_at(p, TK_RPAREN) && !p_eof(p) { p_bump(mut p) }
            let _ = p_eat(mut p, TK_RPAREN)
            continue
        } else if str.eq(p_sym_str(p, asym), "tag_literal") && p_at(p, TK_LPAREN) {
            p.pos += 1
            if p_at(p, TK_STR) {
                p.pending_tag_lit = p_text(p)
                p.pos += 1
            } else if p_at(p, TK_IDENT) {
                p.pending_tag_lit = p_sym_str(p, p_ident_sym(mut p))
            }
            while !p_at(p, TK_RPAREN) && !p_eof(p) { p_bump(mut p) }
            let _ = p_eat(mut p, TK_RPAREN)
            continue
        }
        if p_at(p, TK_LPAREN) { p_skip_balanced(mut p, TK_LPAREN, TK_RPAREN) }
        if p_at(p, TK_LBRACKET) { p_skip_balanced(mut p, TK_LBRACKET, TK_RBRACKET) }
    }
    if pending_dep_idx != 0 && !p_deprecated_target_allowed(p, p.pos) {
        let d = pending_dep_idx - 1
        p_diag_error(mut p, "deprecated_attr",
            "`@deprecated` is only supported on `fn`, `struct`, `enum`, `trait`, `const`, and `pub` declarations",
            p.dep_st[d], p.dep_en[d],
            "place `@deprecated` or `@deprecated(\"reason\")` directly before a declaration")
        pending_dep_idx = 0
    }
    if pending_tier_idx != 0 && !p_deprecated_target_allowed(p, p.pos) {
        let d = pending_tier_idx - 1
        p_diag_error(mut p, "api_tier_attr",
            "API tier attributes are only supported on `fn`, `struct`, `enum`, `trait`, `const`, and `pub` declarations",
            p.tier_st[d], p.tier_en[d],
            "place `@stable`, `@experimental`, or `@internal` directly before a declaration")
        pending_tier_idx = 0
    }
    mask | (pending_dep_idx << 32) | (pending_tier_idx << 48)
}

fn parse_import_paths(mut p: ParseCtx, prefix: str) {
    let st = p_start(p)
    var sb = StringBuilder.with_capacity(48)
    sb.push_str(prefix)
    let seg = p_ident(mut p)
    if sb.len() > 0 { sb.push_byte(46) }
    sb.push_str(seg)
    while p_eat(mut p, TK_DOT) {
        if p_eat(mut p, TK_STAR) {
            let _pk = p_new_sym(mut p, NK_USE, st, p_prev_end(p), USE_GLOB, 0, 0, 0, p_intern_str(mut p, sb.finish()), SYM_STAR)
            p.kid_stk.push(_pk)
            return
        }
        if p_eat(mut p, TK_LBRACE) {
            let mod_pfx_sym = p_intern_str(mut p, sb.finish())
            while !p_at(p, TK_RBRACE) && !p_eof(p) {
                let ist = p_start(p)
                if p_eat(mut p, TK_STAR) {
                    let _pk = p_new_sym(mut p, NK_USE, ist, p_prev_end(p), USE_GLOB, 0, 0, 0, mod_pfx_sym, SYM_STAR)
                    p.kid_stk.push(_pk)
                } else if p_eat(mut p, TK_SELF_LOWER) {
                    var al_sym: i64 = 0
                    if p_eat(mut p, TK_AS) { al_sym = p_ident_sym(mut p) }
                    let _pk = p_new_sym(mut p, NK_USE, ist, p_prev_end(p), USE_MODULE, 0, 0, 0, mod_pfx_sym, al_sym)
                    p.kid_stk.push(_pk)
                } else {
                    let ssym = p_ident_sym(mut p)
                    var spec_sym = ssym
                    if p_eat(mut p, TK_AS) {
                        let al = p_ident(mut p)
                        spec_sym = p_intern_str(mut p, str.concat(p_sym_str(p, ssym), str.concat("=", al)))
                    }
                    let _pk = p_new_sym(mut p, NK_USE, ist, p_prev_end(p), USE_SYMBOL, 0, 0, 0, mod_pfx_sym, spec_sym)
                    p.kid_stk.push(_pk)
                }
                if !p_eat(mut p, TK_COMMA) { break }
            }
            p_expect(mut p, TK_RBRACE, "`}`")
            return
        }
        sb.push_byte(46)
        sb.push_str(p_ident(mut p))
    }
    var al_sym: i64 = 0
    if p_eat(mut p, TK_AS) { al_sym = p_ident_sym(mut p) }
    let _pk = p_new_sym(mut p, NK_USE, st, p_prev_end(p), USE_AUTO, 0, 0, 0, p_intern_str(mut p, sb.finish()), al_sym)
    p.kid_stk.push(_pk)
}

fn parse_fn_item(mut p: ParseCtx, flags_in: i64, owner_sym: i64) -> i64 {
    let st = p_start(p)
    var flags = flags_in
    p_expect(mut p, TK_FN, "`fn`")
    // `take` is a reserved unary ownership operator (`'take' UnaryExpr`).
    // p_ident_sym accepts keywords in declaration position, so top-level
    // `fn take(...)` used to be accepted silently while `take(x)` at any call
    // site parsed as UOP_TAKE(x), discarding the function without a diagnostic.
    // Reject free/extern `fn take` while keeping dot-qualified member methods
    // (impl/trait/effect/handler `fn take(self)`) valid.
    if owner_sym == 0 && p_at(p, TK_TAKE) {
        p_diag_error(mut p, "reserved_keyword_fn_name",
            "`take` is a reserved ownership operator and cannot name a free function",
            p_start(p), p_end(p),
            "rename the function; `take expr` always parses as an ownership-transfer unary expression (member methods like `x.take()` remain valid)")
    }
    let name_sym = p_ident_sym(mut p)
    let gp = parse_generic_params(mut p)

    // Parameter list
    p_expect(mut p, TK_LPAREN, "`(`")
    let mark = p.kid_stk.len()
    while !p_at(p, TK_RPAREN) && !p_eof(p) {
        if (flags & FN_EXTERN) != 0 && p_eat(mut p, TK_DOTDOTDOT) {
            flags = flags | FN_VARIADIC
            break
        }
        let pst = p_start(p)
        var mode = PM_READ
        if p_eat(mut p, TK_MUT) { mode = PM_MUT }
        else if p_eat(mut p, TK_TAKE) { mode = PM_TAKE }
        if p_eat(mut p, TK_AMP) {
            if p_eat(mut p, TK_MUT) { mode = PM_MUT }
        }
        var is_self: i64 = 0
        var psym: i64 = 0
        var split_sym: i64 = 0
        if p_at(p, TK_SELF_LOWER) {
            psym = SYM_SELF
            is_self = 1
            p.pos += 1
            if p_at(p, TK_DOT) && p_peek_kind(p, 1) == TK_LBRACE {
                p.pos += 2
                mode = PM_MUT
                var sb = StringBuilder.with_capacity(32)
                sb.push_byte(124) // '|'
                while !p_at(p, TK_RBRACE) && !p_eof(p) {
                    let fsym = p_ident_sym(mut p)
                    if fsym > 0 {
                        sb.push_str(p_sym_str(p, fsym))
                        sb.push_byte(124) // '|'
                    }
                    if !p_eat(mut p, TK_COMMA) { break }
                }
                p_expect(mut p, TK_RBRACE, "`}`")
                split_sym = p_intern_str(mut p, sb.finish())
            }
        } else {
            psym = p_ident_sym(mut p)
        }
        var pty: i64 = -1
        if p_eat(mut p, TK_COLON) { pty = parse_type(mut p) }
        if p_eat(mut p, TK_EQ) { let _ = parse_expr(mut p) }
        let _pk = p_new_sym(mut p, NK_PARAM, pst, p_prev_end(p), mode, pty, is_self, 0, psym, split_sym)
        p.kid_stk.push(_pk)
        if !p_eat(mut p, TK_COMMA) { break }
    }
    p_expect(mut p, TK_RPAREN, "`)`")

    // Return type `-> T`
    var ret_ty: i64 = -1
    if p_eat(mut p, TK_ARROW) { ret_ty = parse_type(mut p) }

    // Throws / Effect clauses in either order
    var throws_ty: i64 = -1
    loop {
        if p_eat(mut p, TK_THROWS) {
            throws_ty = parse_type_or_union(mut p)
        } else if p_eat(mut p, TK_WITH) {
            if p_eat(mut p, TK_LBRACE) {
                while !p_at(p, TK_RBRACE) && !p_eof(p) {
                    let est = p_start(p)
                    let et = parse_type(mut p)
                    let _pk = p_new_sym(mut p, NK_CLAUSE_EFF, est, p_prev_end(p), et, 0, 0, 0, g_n_sym0[et], 0)
                    p.kid_stk.push(_pk)
                    if !p_eat(mut p, TK_COMMA) && !p_eat(mut p, TK_PLUS) { break }
                }
                p_expect(mut p, TK_RBRACE, "`}`")
            } else if p_eat(mut p, TK_LPAREN) {
                while !p_at(p, TK_RPAREN) && !p_eof(p) {
                    let est = p_start(p)
                    let et = parse_type(mut p)
                    let _pk = p_new_sym(mut p, NK_CLAUSE_EFF, est, p_prev_end(p), et, 0, 0, 0, g_n_sym0[et], 0)
                    p.kid_stk.push(_pk)
                    if !p_eat(mut p, TK_COMMA) && !p_eat(mut p, TK_PLUS) { break }
                }
                p_expect(mut p, TK_RPAREN, "`)`")
            } else {
                let est = p_start(p)
                let et = parse_type(mut p)
                let _pk = p_new_sym(mut p, NK_CLAUSE_EFF, est, p_prev_end(p), et, 0, 0, 0, g_n_sym0[et], 0)
                p.kid_stk.push(_pk)
                while p_eat(mut p, TK_PLUS) {
                    let est2 = p_start(p)
                    let et2 = parse_type(mut p)
                    let _pk = p_new_sym(mut p, NK_CLAUSE_EFF, est2, p_prev_end(p), et2, 0, 0, 0, g_n_sym0[et2], 0)
                    p.kid_stk.push(_pk)
                }
            }
        } else {
            break
        }
    }

    // Optional `where`, `requires`, `ensures`
    loop {
        if p_eat(mut p, TK_WHERE) {
            parse_where_clause(mut p, gp)
        } else if p_at_sym(p, SYM_REQUIRES) {
            let rst = p_start(p)
            p.pos += 1
            let saved = p.no_struct
            p.no_struct = 1
            let re = parse_coalesce(mut p)
            p.no_struct = saved
            flags = flags | FN_HAS_REQ
            let _pk = p_new_sym(mut p, NK_CLAUSE_REQ, rst, p_prev_end(p), re, 0, 0, 0, 0, 0)
            p.kid_stk.push(_pk)
        } else if p_at_sym(p, SYM_ENSURES) {
            let est = p_start(p)
            p.pos += 1
            let saved = p.no_struct
            p.no_struct = 1
            let ee = parse_coalesce(mut p)
            p.no_struct = saved
            flags = flags | FN_HAS_ENS
            let _pk = p_new_sym(mut p, NK_CLAUSE_ENS, est, p_prev_end(p), ee, 0, 0, 0, 0, 0)
            p.kid_stk.push(_pk)
        } else {
            break
        }
    }

    // Body: `{ ... }` OR `= expr` OR signature-only
    let b0 = p.become_cnt
    var body: i64 = -1
    if p_at(p, TK_LBRACE) {
        body = parse_block(mut p)
    } else if p_eat(mut p, TK_EQ) {
        flags = flags | FN_EXPR_BODY
        body = parse_expr(mut p)
    }
    let id = p_new_sym(mut p, NK_FN, st, p_prev_end(p), flags, ret_ty, body, throws_ty, name_sym, owner_sym)
    p_commit_kids(mut p, id, mark)
    if gp != 0 { p_set_gparams(mut p, id, gp >> 16, gp & 0xFFFF) }
    if p.become_cnt != b0 { p.tail_fns.push(id) }
    id
}

fn parse_struct_item(mut p: ParseCtx, is_pub: i64) -> i64 {
    let st = p_start(p)
    p_expect(mut p, TK_STRUCT, "`struct`")
    let name_sym = p_ident_sym(mut p)
    let gp = parse_generic_params(mut p)
    let mark = p.kid_stk.len()
    if p_eat(mut p, TK_LBRACE) {
        while !p_at(p, TK_RBRACE) && !p_eof(p) {
            let _ = parse_item_attrs(mut p)
            var fpub: i64 = FIELD_PRIV
            if p_eat(mut p, TK_PUB) {
                fpub = FIELD_PUB
                if p_at(p, TK_LPAREN) {
                    if p_peek_kind(p, 1) == TK_IDENT && str.eq(p_sym_str(p, p.lx.tok_sym[p.pos + 1]), "read") {
                        fpub = FIELD_PUB_READ
                    }
                    p_skip_balanced(mut p, TK_LPAREN, TK_RPAREN)
                }
            }
            let fst = p_start(p)
            let fsym = p_ident_sym(mut p)
            p_expect(mut p, TK_COLON, "`:`")
            let fty = parse_type(mut p)
            if p_eat(mut p, TK_EQ) { let _ = parse_expr(mut p) }
            let _pk = p_new_sym(mut p, NK_FIELD, fst, p_prev_end(p), fty, fpub, 0, 0, fsym, 0)
            p.kid_stk.push(_pk)
            let _ = p_eat(mut p, TK_COMMA)
        }
        p_expect(mut p, TK_RBRACE, "`}`")
    } else if p_eat(mut p, TK_LPAREN) {
        var idx: i64 = 0
        while !p_at(p, TK_RPAREN) && !p_eof(p) {
            var fpub: i64 = FIELD_PRIV
            if p_eat(mut p, TK_PUB) {
                fpub = FIELD_PUB
                if p_at(p, TK_LPAREN) {
                    if p_peek_kind(p, 1) == TK_IDENT && str.eq(p_sym_str(p, p.lx.tok_sym[p.pos + 1]), "read") {
                        fpub = FIELD_PUB_READ
                    }
                    p_skip_balanced(mut p, TK_LPAREN, TK_RPAREN)
                }
            }
            let fst = p_start(p)
            let fty = parse_type(mut p)
            let _pk = p_new_sym(mut p, NK_FIELD, fst, p_prev_end(p), fty, fpub, 0, 0, p_intern_str(mut p, str.from_i64(idx)), 0)
            p.kid_stk.push(_pk)
            idx += 1
            if !p_eat(mut p, TK_COMMA) { break }
        }
        p_expect(mut p, TK_RPAREN, "`)`")
    }
    let id = p_new_sym(mut p, NK_STRUCT, st, p_prev_end(p), is_pub, 0, 0, 0, name_sym, 0)
    p_commit_kids(mut p, id, mark)
    if gp != 0 && !(name_sym == SYM_VEC && ast_clen(id) == 0) {
        p_set_gparams(mut p, id, gp >> 16, gp & 0xFFFF)
    }
    id
}

fn parse_enum_item(mut p: ParseCtx, is_pub: i64) -> i64 {
    let st = p_start(p)
    p_expect(mut p, TK_ENUM, "`enum`")
    let name_sym = p_ident_sym(mut p)
    let gp = parse_generic_params(mut p)
    let mark = p.kid_stk.len()
    if p_eat(mut p, TK_LBRACE) {
        while !p_at(p, TK_RBRACE) && !p_eof(p) {
            let loop_pos = p.pos
            let _ = parse_item_attrs(mut p)
            if p_at(p, TK_RBRACE) || p_eof(p) { break }
            let vst = p_start(p)
            let vsym = p_ident_sym(mut p)
            let fmark = p.kid_stk.len()
            if p_eat(mut p, TK_LPAREN) {
                var idx: i64 = 0
                while !p_at(p, TK_RPAREN) && !p_eof(p) {
                    let fst = p_start(p)
                    let fty = parse_type(mut p)
                    let _pk = p_new_sym(mut p, NK_FIELD, fst, p_prev_end(p), fty, 0, 0, 0, p_intern_str(mut p, str.from_i64(idx)), 0)
                    p.kid_stk.push(_pk)
                    idx += 1
                    if !p_eat(mut p, TK_COMMA) { break }
                }
                p_expect(mut p, TK_RPAREN, "`)`")
            } else if p_eat(mut p, TK_LBRACE) {
                while !p_at(p, TK_RBRACE) && !p_eof(p) {
                    let fst = p_start(p)
                    let fsym = p_ident_sym(mut p)
                    p_expect(mut p, TK_COLON, "`:`")
                    let fty = parse_type(mut p)
                    let _pk = p_new_sym(mut p, NK_FIELD, fst, p_prev_end(p), fty, 0, 0, 0, fsym, 0)
                    p.kid_stk.push(_pk)
                    let _ = p_eat(mut p, TK_COMMA)
                }
                p_expect(mut p, TK_RBRACE, "`}`")
            }
            if p_eat(mut p, TK_EQ) { let _ = parse_expr(mut p) }
            let arity = p.kid_stk.len() - fmark
            let vid = p_new_sym(mut p, NK_VARIANT, vst, p_prev_end(p), arity, 0, 0, 0, vsym, 0)
            p_commit_kids(mut p, vid, fmark)
            p.kid_stk.push(vid)
            let _ = p_eat(mut p, TK_COMMA)
            if p.pos == loop_pos { p_bump(mut p) }
        }
        p_expect(mut p, TK_RBRACE, "`}`")
    }
    let id = p_new_sym(mut p, NK_ENUM, st, p_prev_end(p), is_pub, 0, 0, 0, name_sym, 0)
    p_commit_kids(mut p, id, mark)
    if gp != 0 { p_set_gparams(mut p, id, gp >> 16, gp & 0xFFFF) }
    id
}

fn parse_item(mut p: ParseCtx) -> i64 {
    let dep_mark = p.dep_bind_stk.len()
    let tier_mark = p.tier_bind_stk.len()
    let id = parse_item_inner(mut p)
    if p.dep_bind_stk.len() > dep_mark {
        let dep_idx = p.dep_bind_stk.pop()
        if id >= 0 && g_n_kind[id] == NK_EXTERN {
            p_bind_deprecated_extern(mut p, dep_idx, id)
        } else {
            p_bind_deprecated(mut p, dep_idx, id)
        }
    }
    if p.tier_bind_stk.len() > tier_mark {
        let tier_idx = p.tier_bind_stk.pop()
        if id >= 0 && g_n_kind[id] == NK_EXTERN {
            p_bind_tier_extern(mut p, tier_idx, id)
        } else {
            p_bind_tier(mut p, tier_idx, id)
        }
    }
    id
}

fn parse_item_inner(mut p: ParseCtx) -> i64 {
    let st = p_start(p)
    let drv_st_idx = p.drv_syms.len()
    let amask = parse_item_attrs(mut p)
    let dep_idx = (amask >> 32) & 0xFFFF
    let tier_idx = (amask >> 48) & 0x7FFF
    if dep_idx > 0 { p.dep_bind_stk.push(dep_idx) }
    if tier_idx > 0 { p.tier_bind_stk.push(tier_idx) }
    let drv_cnt = p.drv_syms.len() - drv_st_idx
    var flags: i64 = amask & 0xFFFF
    var sflags: i64 = (amask >> 16) & 0xFFFF
    var is_pub: i64 = 0
    if p_eat(mut p, TK_PUB) {
        is_pub = 1
        flags = flags | FN_PUB
        if p_at(p, TK_LPAREN) { p_skip_balanced(mut p, TK_LPAREN, TK_RPAREN) }
    }
    if p_eat(mut p, TK_COMPTIME) { flags = flags | FN_COMPTIME }
    if p_eat(mut p, TK_MUST) { flags = flags | FN_MUST; sflags = sflags | STRUCT_MUST }
    if p_eat(mut p, TK_COPY) { sflags = sflags | STRUCT_COPY }

    let k = p.lx.tok_kind[p.pos]
    if k == TK_STRUCT {
        let sid = parse_struct_item(mut p, is_pub | sflags)
        if drv_cnt > 0 { p_attach_derives(mut p, sid, drv_st_idx, drv_cnt) }
        return sid
    }
    if k == TK_ENUM {
        let eid = parse_enum_item(mut p, is_pub | sflags)
        if drv_cnt > 0 { p_attach_derives(mut p, eid, drv_st_idx, drv_cnt) }
        return eid
    }
    if drv_cnt > 0 {
        p_diag_error(mut p, 
            "invalid_derive",
            "`@derive` is only supported on `struct` and `enum` declarations",
            p.drv_st[drv_st_idx], p.drv_en[drv_st_idx + drv_cnt - 1],
            "attach `@derive(...)` to a `struct` or `enum`"
        )
    }
    if k == TK_FN {
        let bs = p.pending_budget_steps
        let ba = p.pending_budget_allocs
        let tl = p.pending_tag_lit
        let fn_id = parse_fn_item(mut p, flags, 0)
        if bs > 0 || ba > 0 {
            p.budget_fn.push(fn_id)
            p.budget_steps.push(bs)
            p.budget_allocs.push(ba)
        }
        if str.len(tl) > 0 {
            p.tag_lit_fn.push(fn_id)
            p.tag_lit_tag.push(tl)
            p.has_tag_lit = 1
        }
        return fn_id
    }
    if k == TK_UNION {
        p.pos += 1
        let nsym = p_ident_sym(mut p)
        if p_at(p, TK_LBRACKET) { p_skip_balanced(mut p, TK_LBRACKET, TK_RBRACKET) }
        if p_at(p, TK_LBRACE) { p_skip_balanced(mut p, TK_LBRACE, TK_RBRACE) }
        return p_new_sym(mut p, NK_STRUCT, st, p_prev_end(p), is_pub, 0, 0, 0, nsym, 0)
    }
    if k == TK_TYPE {
        p.pos += 1
        let nsym = p_ident_sym(mut p)
        let gp = parse_generic_params(mut p)
        p_expect(mut p, TK_EQ, "`=`")
        let ty = parse_type(mut p)
        let id = p_new_sym(mut p, NK_TYPE_ALIAS, st, p_prev_end(p), ty, is_pub, 0, 0, nsym, 0)
        if gp != 0 { p_set_gparams(mut p, id, gp >> 16, gp & 0xFFFF) }
        return id
    }
    if k == TK_CONST {
        p.pos += 1
        let nsym = p_ident_sym(mut p)
        var ty: i64 = -1
        if p_eat(mut p, TK_COLON) { ty = parse_type(mut p) }
        p_expect(mut p, TK_EQ, "`=`")
        let init_e = parse_expr(mut p)
        return p_new_sym(mut p, NK_CONST, st, p_prev_end(p), ty, init_e, is_pub, 0, nsym, 0)
    }
    // `static [mut] name: Ty = init`
    if k == TK_IDENT && p.lx.tok_sym[p.pos] == SYM_STATIC {
        p.pos += 1
        var is_mut: i64 = 0
        if p_eat(mut p, TK_MUT) { is_mut = 1 }
        let nsym = p_ident_sym(mut p)
        var ty: i64 = -1
        if p_eat(mut p, TK_COLON) { ty = parse_type(mut p) }
        p_expect(mut p, TK_EQ, "`=`")
        let init_e = parse_expr(mut p)
        return p_new_sym(mut p, NK_STATIC, st, p_prev_end(p), ty, init_e, is_mut, is_pub, nsym, 0)
    }
    if k == TK_TEST {
        p.pos += 1
        var tname_lit: i64 = SYM_TEST
        if p_at(p, TK_STR) { tname_lit = p.lx.tok_sym[p.pos]; p.pos += 1 }
        let body = parse_block(mut p)
        return p_new_sym(mut p, NK_TEST, st, p_prev_end(p), body, 0, 0, 0, tname_lit, 0)
    }
    if k == TK_EFFECT {
        p.pos += 1
        let nsym = p_ident_sym(mut p)
        if p_at(p, TK_LBRACKET) { p_skip_balanced(mut p, TK_LBRACKET, TK_RBRACKET) }
        let mark = p.kid_stk.len()
        if p_eat(mut p, TK_LBRACE) {
            while !p_at(p, TK_RBRACE) && !p_eof(p) {
                let loop_pos = p.pos
                if p_eat(mut p, TK_SEMI) || p_eat(mut p, TK_COMMA) { continue }
                var op_flags: i64 = 0
                while p_at_sym(p, SYM_ONCE) || p_at_sym(p, SYM_MULTI) || p_at_sym(p, SYM_TAIL) ||
                      p_at_sym(p, SYM_ABORT) || p_at_sym(p, SYM_SYNC) || p_at_sym(p, SYM_CTL)
                {
                    if p_at_sym(p, SYM_ABORT) { op_flags = op_flags | FN_ABORT }
                    if p_at_sym(p, SYM_CTL) { op_flags = op_flags | FN_CTL }
                    p.pos += 1
                }
                if p_at(p, TK_FN) {
                    let _pk = parse_fn_item(mut p, op_flags, nsym)
                    p.kid_stk.push(_pk)
                    let _ = p_eat(mut p, TK_SEMI)
                } else {
                    p_bump(mut p)
                }
                if p.pos == loop_pos { p_bump(mut p) }
            }
            p_expect(mut p, TK_RBRACE, "`}`")
        }
        let id = p_new_sym(mut p, NK_EFFECT, st, p_prev_end(p), is_pub, 0, 0, 0, nsym, 0)
        p_commit_kids(mut p, id, mark)
        if ast_clen(id) > 0 && p.is_std_mod == 0 {
            p.has_user_effects = 1
        }
        return id
    }
    if k == TK_HANDLER {
        p.pos += 1
        var name: str = p_ident(mut p)
        while p_eat(mut p, TK_DOT) {
            name = str.concat(name, str.concat(".", p_ident(mut p)))
        }
        let hsym = p_intern_str(mut p, name)
        if p_at(p, TK_LBRACKET) { p_skip_balanced(mut p, TK_LBRACKET, TK_RBRACKET) }
        let mark = p.kid_stk.len()
        if p_eat(mut p, TK_LPAREN) {
            while !p_at(p, TK_RPAREN) && !p_eof(p) {
                let pst = p_start(p)
                var mode = PM_READ
                if p_eat(mut p, TK_MUT) { mode = PM_MUT }
                else if p_eat(mut p, TK_TAKE) { mode = PM_TAKE }
                let psym = p_ident_sym(mut p)
                var pty: i64 = -1
                if p_eat(mut p, TK_COLON) { pty = parse_type(mut p) }
                if p_eat(mut p, TK_EQ) { let _ = parse_expr(mut p) }
                let _pk = p_new_sym(mut p, NK_PARAM, pst, p_prev_end(p), mode, pty, 0, 0, psym, 0)
                p.kid_stk.push(_pk)
                if !p_eat(mut p, TK_COMMA) { break }
            }
            p_expect(mut p, TK_RPAREN, "`)`")
        }
        var eff_sym: i64 = 0
        if p_eat(mut p, TK_FOR) {
            let et = parse_type(mut p)
            eff_sym = g_n_sym0[et]
        }
        if p_eat(mut p, TK_WITH) { let _ = parse_effect_row_skip(mut p) }
        if p_at(p, TK_LBRACE) {
            parse_handler_body_into(mut p, eff_sym)
        }
        let id = p_new_sym(mut p, NK_HANDLER, st, p_prev_end(p), is_pub, 0, 0, 0, hsym, eff_sym)
        p_commit_kids(mut p, id, mark)
        p.has_user_effects = 1
        return id
    }
    if k == TK_TRAIT {
        p.pos += 1
        p.has_trait = 1
        let nsym = p_ident_sym(mut p)
        let gp = parse_generic_params(mut p)
        if p_eat(mut p, TK_COLON) { let _ = parse_type(mut p) }
        let mark = p.kid_stk.len()
        if p_eat(mut p, TK_LBRACE) {
            while !p_at(p, TK_RBRACE) && !p_eof(p) {
                let loop_pos = p.pos
                let mattrs = parse_item_attrs(mut p)
                var mf: i64 = mattrs & 0xFFFF
                let mdep: i64 = (mattrs >> 32) & 0xFFFF
                let mtier: i64 = (mattrs >> 48) & 0x7FFF
                if p_eat(mut p, TK_PUB) { mf = mf | FN_PUB }
                if p_eat(mut p, TK_MUST) { mf = mf | FN_MUST }
                if p_at(p, TK_TYPE) {
                    let dst = p_start(p)
                    p.pos += 1
                    let _ = p_ident_sym(mut p)
                    if p_eat(mut p, TK_COLON) {
                        let _ = parse_type(mut p)
                        while p_eat(mut p, TK_PLUS) { let _ = parse_type(mut p) }
                    }
                    if p_eat(mut p, TK_EQ) { let _ = parse_type(mut p) }
                    let _ = p_eat(mut p, TK_SEMI)
                    p_diag_error(mut p, "post_v05_associated_types",
                        "associated types in traits are post-v0.5 and are never silently ignored",
                        dst, p_prev_end(p),
                        "use generic trait parameters `Trait[Item]` or concrete return types")
                }
                else if p_at(p, TK_CONST) {
                    let dst = p_start(p)
                    p.pos += 1
                    let _ = p_ident_sym(mut p)
                    if p_eat(mut p, TK_COLON) { let _ = parse_type(mut p) }
                    if p_eat(mut p, TK_EQ) { let _ = parse_expr(mut p) }
                    let _ = p_eat(mut p, TK_SEMI)
                    p_diag_error(mut p, "post_v05_associated_types",
                        "associated constants in traits are post-v0.5 and are never silently ignored",
                        dst, p_prev_end(p),
                        "use a module-level `const` or a trait method returning the constant")
                }
                else if p_at(p, TK_FN) {
                    let _pk = parse_fn_item(mut p, mf, nsym)
                    p_bind_deprecated(mut p, mdep, _pk)
                    p_bind_tier(mut p, mtier, _pk)
                    p.kid_stk.push(_pk)
                }
                else { p_bump(mut p) }
                if p.pos == loop_pos { p_bump(mut p) }
            }
            p_expect(mut p, TK_RBRACE, "`}`")
        }
        let id = p_new_sym(mut p, NK_TRAIT, st, p_prev_end(p), is_pub, 0, 0, 0, nsym, 0)
        p_commit_kids(mut p, id, mark)
        if gp != 0 { p_set_gparams(mut p, id, gp >> 16, gp & 0xFFFF) }
        return id
    }
    if k == TK_IMPL {
        p.pos += 1
        let gp = parse_generic_params(mut p)
        let t1 = parse_type(mut p)
        var target_ty = t1
        var trait_ty: i64 = -1
        var target_sym: i64 = g_n_sym1[t1]
        var tr_sym: i64 = 0
        if p_eat(mut p, TK_FOR) {
            trait_ty = t1
            tr_sym = target_sym
            let t2 = parse_type(mut p)
            target_ty = t2
            target_sym = g_n_sym1[t2]
            p.has_trait = 1
        }
        if p_eat(mut p, TK_WHERE) {
            parse_where_clause(mut p, gp)
        }
        let mark = p.kid_stk.len()
        if p_eat(mut p, TK_LBRACE) {
            while !p_at(p, TK_RBRACE) && !p_eof(p) {
                let loop_pos = p.pos
                let mattrs = parse_item_attrs(mut p)
                var mf: i64 = mattrs & 0xFFFF
                let mdep: i64 = (mattrs >> 32) & 0xFFFF
                let mtier: i64 = (mattrs >> 48) & 0x7FFF
                if p_eat(mut p, TK_PUB) { mf = mf | FN_PUB }
                if p_eat(mut p, TK_MUST) { mf = mf | FN_MUST }
                if p_at(p, TK_TYPE) {
                    let dst = p_start(p)
                    p.pos += 1
                    let _ = p_ident_sym(mut p)
                    if p_eat(mut p, TK_EQ) { let _ = parse_type(mut p) }
                    let _ = p_eat(mut p, TK_SEMI)
                    p_diag_error(mut p, "post_v05_associated_types",
                        "associated types in impls are post-v0.5 and are never silently ignored",
                        dst, p_prev_end(p),
                        "use generic trait parameters `Trait[Item]` or concrete return types")
                }
                else if p_at(p, TK_CONST) {
                    let dst = p_start(p)
                    p.pos += 1
                    let _ = p_ident_sym(mut p)
                    if p_eat(mut p, TK_COLON) { let _ = parse_type(mut p) }
                    if p_eat(mut p, TK_EQ) { let _ = parse_expr(mut p) }
                    let _ = p_eat(mut p, TK_SEMI)
                    p_diag_error(mut p, "post_v05_associated_types",
                        "associated constants in impls are post-v0.5 and are never silently ignored",
                        dst, p_prev_end(p),
                        "use a module-level `const` or an impl method returning the constant")
                }
                else if p_at(p, TK_FN) {
                    let _pk = parse_fn_item(mut p, mf, target_sym)
                    p_bind_deprecated(mut p, mdep, _pk)
                    p_bind_tier(mut p, mtier, _pk)
                    p.kid_stk.push(_pk)
                }
                else { p_bump(mut p) }
                if p.pos == loop_pos { p_bump(mut p) }
            }
            p_expect(mut p, TK_RBRACE, "`}`")
        }
        let id = p_new_sym(mut p, NK_IMPL, st, p_prev_end(p), 0, 0, 0, 0, target_sym, tr_sym)
        p_commit_kids(mut p, id, mark)
        if gp != 0 { p_set_gparams(mut p, id, gp >> 16, gp & 0xFFFF) }
        if gp != 0 || ast_clen(target_ty) > 0 || trait_ty >= 0 {
            p.impl_tgt_nid.push(id); p.impl_tgt_ty.push(target_ty)
        }
        if trait_ty >= 0 { p.impl_trt_nid.push(id); p.impl_trt_ty.push(trait_ty) }
        if ast_clen(target_ty) > 0 { p.has_generic = 1 }
        return id
    }
    if k == TK_EXTERN {
        var link_sym = p.last_link_lib_sym
        p.last_link_lib_sym = 0
        p.pending_budget_steps = 0
        p.pending_budget_allocs = 0
        p.pending_tag_lit = ""
        p.pos += 1
        var ext_tier: i64 = EXTERN_TIER_DEFAULT
        // Two-tier FFI isolation header: `extern (sandbox: wasm)` or `extern (trusted: native)`
        if p_eat(mut p, TK_LPAREN) {
            let ksym = p_ident_sym(mut p)
            let kstr = p_sym_str(p, ksym)
            let _ = p_eat(mut p, TK_COLON)
            var vstr = ""
            if p_at(p, TK_IDENT) { vstr = p_sym_str(p, p_ident_sym(mut p)) }
            while !p_at(p, TK_RPAREN) && !p_eof(p) { p_bump(mut p) }
            let _ = p_eat(mut p, TK_RPAREN)
            if str.eq(kstr, "sandbox") || str.eq(vstr, "wasm") { ext_tier = EXTERN_TIER_SANDBOX_WASM }
            else if str.eq(kstr, "trusted") || str.eq(vstr, "native") { ext_tier = EXTERN_TIER_TRUSTED_NATIVE }
        }
        // Optional library target `[Lib]` or `"lib"`
        if p_eat(mut p, TK_LBRACKET) {
            if p_at(p, TK_STR) { link_sym = p_intern_str(mut p, p_text(p)); p.pos += 1 }
            else if p_at(p, TK_IDENT) { link_sym = p_ident_sym(mut p) }
            while !p_at(p, TK_RBRACKET) && !p_eof(p) { p_bump(mut p) }
            let _ = p_eat(mut p, TK_RBRACKET)
        }
        var abi_sym: i64 = SYM_C_UPPER
        if p_at(p, TK_STR) {
            let s_txt = p_text(p)
            let s_val = p_intern_str(mut p, s_txt)
            if ext_tier != EXTERN_TIER_DEFAULT && link_sym == 0 && !str.eq(s_txt, "C") { link_sym = s_val }
            else { abi_sym = s_val }
            p.pos += 1
        }
        // `extern struct Foo { ... }` or `extern "C" struct Foo { ... }`
        if p_at(p, TK_STRUCT) {
            let sid = parse_struct_item(mut p, is_pub | sflags | STRUCT_VALUE)
            if drv_cnt > 0 { p_attach_derives(mut p, sid, drv_st_idx, drv_cnt) }
            return sid
        }
        let mark = p.kid_stk.len()
        if p_eat(mut p, TK_LBRACE) {
            while !p_at(p, TK_RBRACE) && !p_eof(p) {
                let loop_pos = p.pos
                let mattrs = parse_item_attrs(mut p)
                let mdep: i64 = (mattrs >> 32) & 0xFFFF
                let mtier: i64 = (mattrs >> 48) & 0x7FFF
                let mf: i64 = mattrs & 0xFFFF
                let mpub: i64 = if p_eat(mut p, TK_PUB) { FN_PUB } else { is_pub }
                if p_at(p, TK_FN) {
                    let _pk = parse_fn_item(mut p, FN_EXTERN | mpub | mf, 0)
                    p_bind_deprecated(mut p, mdep, _pk)
                    p_bind_tier(mut p, mtier, _pk)
                    p.kid_stk.push(_pk)
                }
                else { p_bump(mut p) }
                if p.pos == loop_pos { p_bump(mut p) }
            }
            p_expect(mut p, TK_RBRACE, "`}`")
        } else if p_at(p, TK_FN) {
            let fn_id = parse_fn_item(mut p, FN_EXTERN | flags, 0)
            if g_n_i2[fn_id] >= 0 {
                // Defined Grace function with C calling convention (`extern "C" fn foo(...) { ... }`)
                g_n_i0[fn_id] = (g_n_i0[fn_id] & (-1 ^ FN_EXTERN)) | FN_C_ABI
                return fn_id
            }
            p.kid_stk.push(fn_id)
        }
        let id = p_new_sym(mut p, NK_EXTERN, st, p_prev_end(p), ext_tier, 0, 0, 0, abi_sym, link_sym)
        p_commit_kids(mut p, id, mark)
        return id
    }
    if k == TK_IDENT && p.lx.tok_sym[p.pos] == SYM_BENCH {
        p.pos += 1
        if p_at(p, TK_STR) { p.pos += 1 }
        if p_at(p, TK_LBRACE) { p_skip_balanced(mut p, TK_LBRACE, TK_RBRACE) }
        return -1
    }

    p_diag_error(mut p, "unexpected_token", str.concat("unexpected top-level token `", str.concat(p_text(p), "`")), p_start(p), p_end(p), "")
    p_bump(mut p)
    -1
}

// Parse a chunk's already-lexed & remapped token stream in `p.lx` into `p`'s AST slice.
// Top-level item IDs are left in `p.kid_stk`. Thread-safe when `p.node_end > 0`.
fn parse_chunk_into(mut p: ParseCtx) {
    p.pos = 0
    p.no_struct = 0
    p.no_pipe_type = 0
    p.in_handler = 0
    while !p_eof(p) {
        let loop_pos = p.pos
        if p_eat(mut p, TK_SEMI) { continue }
        if p_at(p, TK_USE) {
            p.pos += 1
            parse_import_paths(mut p, "")
            let _ = p_eat(mut p, TK_SEMI)
            continue
        }
        let it = parse_item(mut p)
        if it >= 0 { p.kid_stk.push(it) }
        if p.pos == loop_pos { p_bump(mut p) }
    }
    if p.node_end > 0 {
        // Clear unused slots (or entire slice on overflow) so g_n_kind has clean 0 gaps
        var zi = if p.overflow != 0 { p.node_base } else { p.node_cur }
        let ze = p.node_end
        if g_ast_lazy_strs != 0 {
            while zi < ze {
                g_n_kind[zi] = 0
                zi += 1
            }
        } else {
            while zi < ze {
                g_n_kind[zi] = 0
                g_n_sym0[zi] = 0
                g_n_sym1[zi] = 0
                g_n_clen[zi] = 0
                zi += 1
            }
        }
    }
}

fn emit_nul_diags_for_lx(lx: LexBuf, span_base: i64) {
    if lx.file_has_nul == 0 { return }
    let tc = lx.tok_kind.len()
    var ti: i64 = 0
    while ti < tc {
        let tk: i64 = lx.tok_kind[ti]
        if (tk == TK_STR || tk == TK_CSTR) && lx.tok_int[ti] != 0 {
            diag_error(
                "embedded_nul",
                "string literal cannot contain NUL byte (`\\0`); `str` is NUL-terminated",
                span_base + lx.tok_start[ti], span_base + lx.tok_end[ti],
                "use a byte-string literal (`b\"...\\0...\"`) or `Bytes` for binary data containing NUL bytes"
            )
        }
        ti += 1
    }
}

// Parse a single source file into the current AST pool (does NOT reset `g_n_*`!).
pub fn parse_file_into_ast(src: str, file_dir: str, span_base: i64) -> i64 {
    lex_ensure_tables()
    let sb = Bytes.from_str(src)
    let is_std = if g_cur_parse_mod >= 0 && g_cur_parse_mod < g_mod_is_std.len() { g_mod_is_std[g_cur_parse_mod] } else { 0 }
    var p = p_ctx_new(sb.len() / 4 + 32, span_base, g_cur_parse_mod, is_std)
    lex_source_range_into(sb, 0, sb.len(), mut p.lx)
    emit_nul_diags_for_lx(p.lx, span_base)
    var smap = Vec[i64].with_capacity(p.lx.lsym_off.len())
    let lit_base = lex_merge_syms_and_lits(p.lx, mut smap)
    let blit_base = lex_merge_blits(p.lx)
    lex_remap_buf(mut p.lx, smap, lit_base)
    lex_remap_blits(mut p.lx, blit_base)
    let tc = p.lx.tok_kind.len()
    ast_reserve(g_n_kind.len() + tc)
    g_p_has_include = 0
    parse_chunk_into(mut p)
    p_merge_ctx_into_globals(p)
    let m = ast_new_sym(NK_MODULE, span_base, span_base + str.len(src), 0, 0, 0, 0, 0, 0)
    ast_set_children(m, p.kid_stk)
    m
}

// ---------------------------------------------------------------------------
// Recursive Module Linker (Embedded `std.*` + Local Multi-File Project Imports)
// ---------------------------------------------------------------------------
fn item_def_sym(id: i64) -> i64 {
    let k: i64 = g_n_kind[id]
    if k == NK_FN || k == NK_STRUCT || k == NK_ENUM || k == NK_TYPE_ALIAS ||
        k == NK_CONST || k == NK_STATIC || k == NK_EFFECT || k == NK_TRAIT || k == NK_HANDLER
    {
        return g_n_sym0[id]
    }
    0
}

fn push_hex_u64(mut sb: StringBuilder, v: i64) {
    var sh: i64 = 60
    while sh >= 0 {
        let nib = (v >> sh) & 15
        if nib < 10 { sb.push_byte(48 + nib) }
        else { sb.push_byte(87 + nib) }
        sh -= 4
    }
}

// Deterministic 64-hex-char fingerprint for embedded std modules (already bound
// to the compiler image digest by `compiler_identity()` in `native_cache.grace`).
fn fast_std_hash64(canon: str, src: str) -> str {
    let b = Bytes.from_str(src)
    let n = b.len()
    let half = n / 2
    let h0 = b.slice_hash(0, n)
    let h1 = b.slice_hash(0, half) ^ (n * 0x9E3779B97F4A7C15)
    let h2 = b.slice_hash(half, n - half) ^ sym_intern_str(canon)
    let h3 = (h0 ^ (h1 * 0xBF58476D1CE4E5B9)) ^ (h2 * 0x94D049BB133111EB)
    var sb = StringBuilder.with_capacity(64)
    push_hex_u64(mut sb, h0)
    push_hex_u64(mut sb, h1)
    push_hex_u64(mut sb, h2)
    push_hex_u64(mut sb, h3)
    sb.finish()
}


fn fast_std_hash64_sym(canon_sym: i64, src: str) -> str {
    let b = Bytes.from_str(src)
    let n = b.len()
    let half = n / 2
    let h0 = b.slice_hash(0, n)
    let h1 = b.slice_hash(0, half) ^ (n * 0x9E3779B97F4A7C15)
    let h2 = b.slice_hash(half, n - half) ^ canon_sym
    let h3 = (h0 ^ (h1 * 0xBF58476D1CE4E5B9)) ^ (h2 * 0x94D049BB133111EB)
    var sb = StringBuilder.with_capacity(64)
    push_hex_u64(mut sb, h0)
    push_hex_u64(mut sb, h1)
    push_hex_u64(mut sb, h2)
    push_hex_u64(mut sb, h3)
    sb.finish()
}

// True when the real path of `path`, symlinks followed, is strictly inside directory `dir`.
fn link_real_inside(path: str, dir: str) -> bool with fs.Read {
    pkg_real_inside(path, dir)
}

fn link_fallback_ok(cand: str, dep_root: str) -> bool with fs.Read {
    if !fs.is_file(cand) { return false }
    str.len(dep_root) == 0 || link_real_inside(cand, dep_root)
}

fn resolve_local_module_ex(use_path: str, entry_dir: str, parent_mid: i64) -> PkgModRes with fs.Read {
    let p_chain = if parent_mid >= 0 && parent_mid < g_mod_dep_chain.len() { g_mod_dep_chain.get(parent_mid) } else { "" }
    // Imports from a module inside a dependency stay inside that dependency's directory,
    // which is what `grace.lock` pins and digests.
    let dep_root = link_dep_root(parent_mid)
    // 1. Check `package.grace` dependencies (`use dep` / `use dep.submod`) and project `src/`
    let pkg_res = pkg_resolve_module_with_context_bounded(use_path, entry_dir, g_link_root_pkg, p_chain, dep_root)
    let pkg_in_bound = str.len(dep_root) == 0 ||
        (str.len(pkg_res.pkg_root) > 0 && pkg_real_eq_or_inside(pkg_res.pkg_root, dep_root))
    if pkg_in_bound {
        if str.len(pkg_res.err) > 0 { return pkg_res }
        // A `deps:` hit must resolve strictly inside that dependency's own `dep_dir`.
        // Any project-module hit inside a dependency must stay inside `dep_root`.
        if str.len(pkg_res.path) > 0 {
            if str.len(pkg_res.dep_alias) > 0 {
                if str.len(pkg_res.dep_dir) > 0 && link_real_inside(pkg_res.path, pkg_res.dep_dir) {
                    return pkg_res
                }
            } else if str.len(dep_root) == 0 || link_real_inside(pkg_res.path, dep_root) {
                return pkg_res
            }
        }
    }
    let out_pkg_root = if pkg_in_bound { pkg_res.pkg_root } else { "" }

    // 2. Fallback to direct relative filesystem paths: the working directory (never from a
    // dependency), the importing file's directory, and its parent.
    let rel_slashes = str.replace_all(use_path, ".", "/")
    let cand1 = str.concat(rel_slashes, ".grace")
    let cand1_mod = fs.path_join(rel_slashes, "mod.grace")
    if str.len(dep_root) == 0 {
        if fs.is_file(cand1) { return PkgModRes { path: cand1, dep_alias: "", pkg_root: out_pkg_root, dep_dir: "", err: "" } }
        if fs.is_file(cand1_mod) { return PkgModRes { path: cand1_mod, dep_alias: "", pkg_root: out_pkg_root, dep_dir: "", err: "" } }
    }
    if str.len(entry_dir) > 0 {
        let cand2 = fs.path_join(entry_dir, cand1)
        if link_fallback_ok(cand2, dep_root) { return PkgModRes { path: cand2, dep_alias: "", pkg_root: out_pkg_root, dep_dir: "", err: "" } }
        let cand2_mod = fs.path_join(entry_dir, cand1_mod)
        if link_fallback_ok(cand2_mod, dep_root) { return PkgModRes { path: cand2_mod, dep_alias: "", pkg_root: out_pkg_root, dep_dir: "", err: "" } }
        let parent = fs.path_parent(entry_dir)
        if str.len(parent) > 0 {
            let cand3 = fs.path_join(parent, cand1)
            if link_fallback_ok(cand3, dep_root) { return PkgModRes { path: cand3, dep_alias: "", pkg_root: out_pkg_root, dep_dir: "", err: "" } }
            let cand3_mod = fs.path_join(parent, cand1_mod)
            if link_fallback_ok(cand3_mod, dep_root) { return PkgModRes { path: cand3_mod, dep_alias: "", pkg_root: out_pkg_root, dep_dir: "", err: "" } }
        }
    }
    PkgModRes { path: "", dep_alias: "", pkg_root: out_pkg_root, dep_dir: "", err: "" }
}

fn parser_emit_manifest_err_once(err_msg: str) {
    var i: i64 = 0
    while i < g_diag_msg.len() {
        if str.eq(g_diag_code.get(i), "manifest_parse") && str.eq(g_diag_msg.get(i), err_msg) {
            return
        }
        i += 1
    }
    diag_error("manifest_parse", err_msg, 0, 0, "fix package.grace syntax or schema")
}

fn link_norm_slashes(p: str) -> str {
    pkg_norm_slashes(p)
}

fn link_canon_realpath(fpath: str) -> str with fs.Read {
    if str.len(fpath) == 0 || str.eq(fpath, "<repl>") { return "" }
    let rp = fs.realpath(fpath)
    if str.len(rp) > 0 { return pkg_norm_slashes(rp) }
    ""
}

fn link_local_canon_key(mod_path: str, dep_alias: str, dep_chain: str) -> str {
    var base = mod_path
    if str.len(dep_chain) > 0 {
        if str.len(dep_alias) > 0 {
            if str.eq(mod_path, dep_alias) {
                base = dep_chain
            } else if str.starts_with(mod_path, str.concat(dep_alias, ".")) {
                let tail = str.slice(mod_path, str.len(dep_alias), str.len(mod_path))
                base = str.concat(dep_chain, tail)
            } else {
                base = str.concat(dep_chain, str.concat("/", mod_path))
            }
        } else {
            base = str.concat(dep_chain, str.concat("/", mod_path))
        }
    }
    mod_alloc_unique_key(base)
}

fn link_is_inside_root_pkg(fpath: str, root_pkg: str) -> bool with fs.Read {
    let nf = link_norm_slashes(fs.abs_path(fpath))
    if str.contains(nf, "/.grace_deps/") { return false }
    if str.len(root_pkg) == 0 { return true }
    let nr = link_norm_slashes(root_pkg)
    if str.eq(nf, nr) { return true }
    str.starts_with(nf, str.concat(nr, "/"))
}

fn link_classify_origin(parent_mid: i64, res: PkgModRes, mod_path: str) -> (i64, str) with fs.Read {
    let p_orig = if parent_mid >= 0 && parent_mid < g_mod_origin.len() { g_mod_origin[parent_mid] } else { MOD_ORIGIN_ROOT }
    let p_chain = if parent_mid >= 0 && parent_mid < g_mod_dep_chain.len() { g_mod_dep_chain.get(parent_mid) } else { "" }
    if p_orig == MOD_ORIGIN_ROOT {
        if str.len(res.dep_alias) > 0 {
            return (MOD_ORIGIN_DIRECT_DEP, str.concat(res.dep_alias, ""))
        }
        if link_is_inside_root_pkg(res.path, g_link_root_pkg) {
            return (MOD_ORIGIN_ROOT, "")
        }
        return (MOD_ORIGIN_TRANS_DEP, str.concat(mod_path, ""))
    }
    if str.len(res.dep_alias) > 0 {
        let next_chain = if str.len(p_chain) > 0 {
            str.concat(p_chain, str.concat("/", res.dep_alias))
        } else {
            str.concat(res.dep_alias, "")
        }
        return (MOD_ORIGIN_TRANS_DEP, next_chain)
    }
    (p_orig, p_chain)
}

fn path_last_segment(path: str) -> str {
    let n = str.len(path)
    var i: i64 = n - 1
    while i >= 0 {
        if str.byte_at(path, i) == 46 {
            return str.slice(path, i + 1, n)
        }
        i -= 1
    }
    str.concat(path, "")
}

fn path_strip_last_segment(path: str) -> str {
    let n = str.len(path)
    var i: i64 = n - 1
    while i >= 0 {
        if str.byte_at(path, i) == 46 {
            return str.slice(path, 0, i)
        }
        i -= 1
    }
    ""
}

static mut g_link_span_cursor: i64 = 0
static mut g_link_allow_gmeta: i64 = 0
pub static mut g_link_platform: i64 = 0
static mut g_link_has_cycle: i64 = 0
static mut g_link_root_pkg: str = ""
static mut g_link_visiting: Vec = 0
static mut g_link_v_inited: i64 = 0
static mut g_link_dep_roots: StrVec = 0 // mod_id -> directory of the dependency it belongs to ("" for the project)
static mut g_link_dr_inited: i64 = 0

fn link_reset_visiting() {
    if g_link_v_inited == 1 {
        g_link_visiting.clear()
        return
    }
    g_link_visiting = Vec.with_capacity(64)
    g_link_v_inited = 1
}

fn link_reset_dep_roots() {
    if g_link_dr_inited == 1 {
        g_link_dep_roots.clear()
        return
    }
    g_link_dep_roots = StrVec.with_capacity(64)
    g_link_dr_inited = 1
}

fn link_set_dep_root(mid: i64, dir: str) {
    if g_link_dr_inited == 0 { link_reset_dep_roots() }
    while g_link_dep_roots.len() <= mid { g_link_dep_roots.push("") }
    g_link_dep_roots.set(mid, dir)
}

fn link_dep_root(mid: i64) -> str {
    if g_link_dr_inited == 0 || mid < 0 || mid >= g_link_dep_roots.len() { return "" }
    g_link_dep_roots.get(mid)
}

fn link_set_visiting(mid: i64, val: i64) {
    while g_link_visiting.len() <= mid { g_link_visiting.push(0) }
    g_link_visiting[mid] = val
}

fn link_append_dep(mid: i64, dep_key: str) {
    let dlen = str.len(dep_key)
    if dlen == 0 { return }
    let prev = g_mod_deps_str.get(mid)
    let plen = str.len(prev)
    if plen == 0 {
        g_mod_deps_str.set(mid, dep_key)
        return
    }
    // Deduplicate comma-separated direct deps without allocating a StrVec
    var pos: i64 = 0
    while pos <= plen - dlen {
        let hit = str.find_from(prev, dep_key, pos)
        if hit < 0 { break }
        let ok_l = hit == 0 || str.byte_at(prev, hit - 1) == 44
        let end_p = hit + dlen
        let ok_r = end_p == plen || str.byte_at(prev, end_p) == 44
        if ok_l && ok_r { return }
        pos = hit + 1
    }
    g_mod_deps_str.set(mid, str.concat(prev, str.concat(",", dep_key)))
}

// Loads module `mod_path` if it exists (embedded `std.<name>` or local `.grace` file).
// Returns its `mod_id` (>= 0), or `-1` if `mod_path` is not a module.
fn ensure_module_loaded(request: str, entry_dir: str) -> i64 with fs.Read {
    ensure_module_loaded_from(request, entry_dir, -1)
}

fn ensure_module_loaded_from(request: str, entry_dir: str, parent_mid: i64) -> i64 with fs.Read {
    let mod_path = platform_module(g_link_platform, request)
    if str.len(mod_path) == 0 { return -1 }
    var is_std = false
    var canon: str = mod_path
    var fpath: str = ""
    var real_key: str = ""
    var src: str = ""
    var orig: i64 = MOD_ORIGIN_ROOT
    var dep_chain: str = ""
    var dep_root: str = ""
    if str.starts_with(mod_path, "std.") {
        // Fast O(1) cache hit only for embedded `std.*` modules; local imports must
        // always resolve through `resolve_local_module_ex` so dependency confinement
        // cannot be bypassed via another module's `g_mod_by_key` entry.
        if g_mod_by_key.contains(mod_path) {
            let ex = g_mod_by_key.get_or(mod_path, -1)
            if ex >= 0 && ex < g_link_visiting.len() && g_link_visiting[ex] == 1 { g_link_has_cycle = 1 }
            return ex
        }
        let rest = str.slice(mod_path, 4, str.len(mod_path))
        if str.find(rest, ".") >= 0 { return -1 } // `std.fs.foo` is a symbol, not a module!
        if !embedded_has_std(rest) { return -1 }
        is_std = true
        canon = str.concat("std.", rest)
        fpath = str.concat("std/", str.concat(rest, ".grace"))
        src = embedded_std_source(rest)
    } else {
        let lres = resolve_local_module_ex(mod_path, entry_dir, parent_mid)
        if str.len(lres.err) > 0 {
            parser_emit_manifest_err_once(lres.err)
            return -1
        }
        fpath = lres.path
        if str.len(fpath) == 0 { return -1 }
        real_key = link_canon_realpath(fpath)
        if str.len(real_key) == 0 { return -1 }
        if g_mod_by_realpath.contains(real_key) {
            let ex = g_mod_by_realpath.get_or(real_key, -1)
            if ex >= 0 && ex < g_link_visiting.len() && g_link_visiting[ex] == 1 { g_link_has_cycle = 1 }
            return ex
        }
        let oc = link_classify_origin(parent_mid, lres, mod_path)
        orig = oc.0
        dep_chain = oc.1
        dep_root = if str.len(lres.dep_alias) > 0 { lres.dep_dir } else { link_dep_root(parent_mid) }
        canon = link_local_canon_key(mod_path, lres.dep_alias, dep_chain)
        src = fs.read_text(fpath)
    }

    let mid = mod_register_module(canon)
    let src_hash = if is_std && g_link_allow_gmeta == 0 {
        fast_std_hash64(canon, src)
    } else {
        crypto.sha256_str(src)
    }
    mod_set_fpath(mid, fpath)
    if !is_std {
        g_mod_by_realpath.insert(real_key, mid)
        mod_set_origin(mid, orig, dep_chain)
        link_set_dep_root(mid, dep_root)
    }
    g_mod_src_hash.set(mid, src_hash)
    link_set_visiting(mid, 1)

    // Legacy interface clients only. CLI checks and builds always parse bodies.
    if g_link_allow_gmeta != 0 && mid > 0 {
        let mpath = gmeta_meta_path_ro(canon, src_hash)
        if fs.is_file(mpath) {
            let gtxt = fs.read_text(mpath)
            var dep_keys = StrVec.with_capacity(8)
            if gmeta_validate_header(gtxt, canon, src_hash, dep_keys) {
                var all_deps_ok = true
                var di: i64 = 0
                let gmeta_dir = if !is_std && str.len(fpath) > 0 { fs.path_parent(fpath) } else { entry_dir }
                while di < dep_keys.len() {
                    let dmid = ensure_module_loaded_from(dep_keys.get(di), gmeta_dir, mid)
                    if dmid < 0 { all_deps_ok = false; break }
                    di += 1
                }
                if all_deps_ok && g_link_has_cycle == 0 && gmeta_dep_abis_match(gtxt) {
                    let stub_mod = gmeta_hydrate_module(mid, gtxt)
                    g_mod_root[mid] = stub_mod
                    link_set_visiting(mid, 2)
                    return mid
                }
            }
        }
    }

    // Cache miss (or full parse requested): lex, parse, expand include_str, and load deps
    let base = g_link_span_cursor
    g_link_span_cursor += str.len(src) + 16
    ast_register_source(base, base + str.len(src), fpath, src)
    let saved_mod = g_cur_parse_mod
    g_cur_parse_mod = mid
    let sub_st = g_n_kind.len()
    var fdir: str = ""
    if !is_std { fdir = fs.path_parent(fpath) }
    let sub = parse_file_into_ast(src, fdir, base)
    if !is_std { expand_include_strs_range(sub_st, g_n_kind.len(), fdir) }
    g_cur_parse_mod = saved_mod
    g_mod_root[mid] = sub
    var dep_dir: str = entry_dir
    if !is_std && str.len(fdir) > 0 { dep_dir = fdir }
    load_module_deps(mid, dep_dir)
    link_set_visiting(mid, 2)
    mid
}

fn load_module_deps(mid: i64, entry_dir: str) with fs.Read {
    let mod_node: i64 = g_mod_root[mid]
    if mod_node < 0 { return }
    let n = ast_clen(mod_node)
    var i: i64 = 0
    while i < n {
        let it = ast_child(mod_node, i)
        if g_n_kind[it] == NK_USE {
            let uk: i64 = g_n_i0[it]
            let upath = ast_str0(it)
            if uk == USE_AUTO {
                if g_n_sym1[it] == 0 && mod_intrinsic_bit(g_n_sym0[it]) != 0 {
                    g_n_i0[it] = USE_INTRINSIC
                    g_n_i1[it] = -1
                    mod_enable_intrinsic(mid, g_n_sym0[it])
                    i += 1
                    continue
                }
                let tmod = ensure_module_loaded_from(upath, entry_dir, mid)
                if tmod >= 0 {
                    // Resolved as a module import (`use std.fs` or `use app.routes as r`)
                    g_n_i0[it] = USE_MODULE
                    g_n_i1[it] = tmod
                    link_append_dep(mid, g_mod_key.get(tmod))
                } else {
                    // Try stripping final segment as a symbol import (`use std.fs.read_text`)
                    let parent_mod = path_strip_last_segment(upath)
                    let sym = path_last_segment(upath)
                    let pmod = ensure_module_loaded_from(parent_mod, entry_dir, mid)
                    if pmod >= 0 {
                        let al = ast_str1(it)
                        g_n_i0[it] = USE_SYMBOL
                        g_n_i1[it] = pmod
                        ast_set_sym0(it, sym_intern_str(parent_mod))
                        if str.len(al) > 0 {
                            ast_set_sym1(it, sym_intern_str(str.concat(sym, str.concat("=", al))))
                        } else {
                            ast_set_sym1(it, sym_intern_str(sym))
                        }
                        link_append_dep(mid, g_mod_key.get(pmod))
                    } else {
                        g_n_i1[it] = -1
                        diag_error(
                            "module_not_found",
                            str.concat("cannot find module `", str.concat(upath, "`")),
                            g_n_start[it], g_n_end[it],
                            "check the module path or file name"
                        )
                    }
                }
            } else {
                let tmod = ensure_module_loaded_from(upath, entry_dir, mid)
                g_n_i1[it] = tmod
                if tmod >= 0 {
                    link_append_dep(mid, g_mod_key.get(tmod))
                } else {
                    diag_error(
                        "module_not_found",
                        str.concat("cannot find module `", str.concat(upath, "`")),
                        g_n_start[it], g_n_end[it],
                        "check the module path or file name"
                    )
                }
            }
        }
        i += 1
    }
}

fn register_module_defs(mid: i64) {
    let mod_node: i64 = g_mod_root[mid]
    if mod_node < 0 { return }
    let n = ast_clen(mod_node)
    var i: i64 = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let dsym = item_def_sym(it)
        if dsym > 0 {
            mod_register_def_sym(mid, dsym, it, mod_item_is_pub(it))
        }
        if g_n_kind[it] == NK_EXTERN {
            var fi = 0
            while fi < ast_clen(it) {
                let f = ast_child(it, fi)
                mod_register_def_sym(mid, g_n_sym0[f], f, mod_item_is_pub(f))
                fi += 1
            }
        }
        if g_n_kind[it] == NK_ENUM {
            let nv = ast_clen(it)
            var vi: i64 = 0
            while vi < nv {
                let v = ast_child(it, vi)
                mod_register_var_sym(mid, g_n_sym0[v], it)
                vi += 1
            }
        }
        i += 1
    }
}

// `wasm`, `mem`, `dom` and `canvas` name the host interface of a standalone
// module, unless the program gives the name another meaning.
fn bind_island_host(mid: i64) {
    let host = g_mod_by_key.get_or("std.rt_island", -1)
    if host < 0 || g_mod_is_std[mid] != 0 { return }
    for ns in ["wasm", "mem", "dom", "canvas"] {
        let sym = sym_intern_str(ns)
        if mod_resolve_alias_sym(mid, sym) < 0 && mod_resolve_local_sym(mid, sym) < 0 {
            mod_add_alias_sym(mid, sym, host)
        }
    }
}

fn bind_module_imports(mid: i64) {
    let mod_node: i64 = g_mod_root[mid]
    if mod_node < 0 { return }
    let n = ast_clen(mod_node)
    var i: i64 = 0
    while i < n {
        let it = ast_child(mod_node, i)
        if g_n_kind[it] == NK_USE {
            let uk: i64 = g_n_i0[it]
            let tmod: i64 = g_n_i1[it]
            if tmod < 0 { i += 1; continue }
            if uk == USE_MODULE {
                var al_sym: i64 = g_n_sym1[it]
                if al_sym <= 0 { al_sym = sym_intern_str(path_last_segment(ast_str0(it))) }
                mod_add_alias_sym(mid, al_sym, tmod)
            } else if uk == USE_SYMBOL {
                let spec_sym: i64 = g_n_sym1[it]
                let spec = sym_str(spec_sym)
                let eq = str.find(spec, "=")
                var orig_sym = spec_sym
                var local_sym = spec_sym
                if eq >= 0 {
                    orig_sym = sym_intern_str(str.slice(spec, 0, eq))
                    local_sym = sym_intern_str(str.slice(spec, eq + 1, str.len(spec)))
                }
                let target_node = mod_resolve_member_sym(tmod, orig_sym)
                if target_node < 0 {
                    var icands = StrVec.with_capacity(32)
                    ast_mod_item_names(tmod, tmod != mid, mut icands)
                    diag_error(
                        "unknown_module_item",
                        str.concat("module `", str.concat(g_mod_key.get(tmod), str.concat("` has no item `", str.concat(sym_str(orig_sym), "`")))),
                        g_n_start[it], g_n_end[it],
                        name_suggest_help(sym_str(orig_sym), icands, "")
                    )
                } else if tmod != mid && g_res_pub == 0 {
                    diag_error(
                        "private_item",
                        str.concat("item `", str.concat(sym_str(orig_sym), str.concat("` in module `", str.concat(g_mod_key.get(tmod), "` is private")))),
                        g_n_start[it], g_n_end[it],
                        "mark the item `pub` to import it"
                    )
                } else {
                    mod_add_sym_import_sym(mid, local_sym, tmod, orig_sym)
                    if g_n_kind[target_node] == NK_ENUM {
                        let nv = ast_clen(target_node)
                        var vi: i64 = 0
                        while vi < nv {
                            let v = ast_child(target_node, vi)
                            mod_register_var_sym(mid, g_n_sym0[v], target_node)
                            vi += 1
                        }
                    }
                }
            } else if uk == USE_GLOB {
                let troot: i64 = g_mod_root[tmod]
                if troot >= 0 {
                    let tn = ast_clen(troot)
                    var j: i64 = 0
                    while j < tn {
                        let tit = ast_child(troot, j)
                        let dsym = item_def_sym(tit)
                        if dsym > 0 && (tmod == mid || mod_item_is_pub(tit) != 0) {
                            mod_add_sym_import_sym(mid, dsym, tmod, dsym)
                            if g_n_kind[tit] == NK_ENUM {
                                let nv = ast_clen(tit)
                                var vi: i64 = 0
                                while vi < nv {
                                    let v = ast_child(tit, vi)
                                    mod_register_var_sym(mid, g_n_sym0[v], tit)
                                    vi += 1
                                }
                            }
                        }
                        j += 1
                    }
                }
            }
        }
        i += 1
    }
}

/// Internal program parser/linker supporting optional zero-parse `.gmeta` hydration.
pub fn parse_program_opts(entry_path: str, entry_src: str, allow_gmeta: bool, mode_key: str) -> i64 with fs.Read {
    parse_program_for_target(entry_path, entry_src, allow_gmeta, mode_key, native_host())
}

fn p_cli_wants_eager_ast() -> bool {
    let n = sys.argc()
    var i: i64 = 1
    while i < n {
        let a = sys.arg(i)
        if str.eq(a, "--supercompile") || str.eq(a, "--pe") { return true }
        i += 1
    }
    false
}

// ---------------------------------------------------------------------------
// Parallel Multi-File & Top-Level Chunk Lexing + Parsing Orchestrator
// ---------------------------------------------------------------------------

struct ModDisc {
    is_std: i64,
    fdir: str,
    src: str,
    dep_dir: str,
    parsed: i64,
}

struct DiscoveredMods {
    mods: Vec[ModDisc],
}

fn dm_new() -> DiscoveredMods {
    DiscoveredMods {
        mods: Vec[ModDisc].with_capacity(64),
    }
}

fn prescan_skip_ws_comments(b: Bytes, len: i64, start: i64) -> i64 {
    var p = start
    while p < len {
        let c = b[p]
        if c == 32 || c == 9 || c == 13 { p += 1; continue }
        if c == 47 && p + 1 < len {
            let nc = b[p + 1]
            if nc == 47 {
                p += 2
                while p < len && b[p] != 10 { p += 1 }
                continue
            }
            if nc == 42 {
                p += 2
                var cd: i64 = 1
                while p < len && cd > 0 {
                    if b[p] == 47 && p + 1 < len && b[p + 1] == 42 { cd += 1; p += 2 }
                    else if b[p] == 42 && p + 1 < len && b[p + 1] == 47 { cd -= 1; p += 2 }
                    else { p += 1 }
                }
                continue
            }
        }
        break
    }
    p
}

// Fast header `use` path pre-scanner: scans leading comments/blank lines and `use`
// imports, stopping at the first non-`use` top-level declaration (~0.5 KB/file instead
// of scanning entire 900 KB files!). Any late `use` later in a file is still loaded
// seamlessly by `load_module_deps` after Wave 1.
fn prescan_module_uses(src: str, mut out_paths: StrVec) {
    let slen = str.len(src)
    let hdr_len = if slen > 4096 { 4096 } else { slen }
    let b = Bytes.from_str(if hdr_len < slen { str.slice(src, 0, hdr_len) } else { src })
    let len = b.len()
    let lut = g_lex_lut
    var pos: i64 = 0
    while pos < len {
        let c = b[pos]
        if c == 32 || c == 9 || c == 10 || c == 13 || c == 59 { pos += 1; continue }
        if c == 47 && pos + 1 < len {
            let nc = b[pos + 1]
            if nc == 47 {
                pos += 2
                while pos < len && b[pos] != 10 { pos += 1 }
                continue
            }
            if nc == 42 {
                pos += 2
                var cd: i64 = 1
                while pos < len && cd > 0 {
                    if b[pos] == 47 && pos + 1 < len && b[pos + 1] == 42 { cd += 1; pos += 2 }
                    else if b[pos] == 42 && pos + 1 < len && b[pos + 1] == 47 { cd -= 1; pos += 2 }
                    else { pos += 1 }
                }
                continue
            }
        }
        if c == 117 && pos + 4 <= len && b[pos + 1] == 115 && b[pos + 2] == 101 &&
           (b[pos + 3] == 32 || b[pos + 3] == 9)
        {
            var p = prescan_skip_ws_comments(b, len, pos + 3)
            if p < len && (lut[b[p]] & CC_IDENT_START) != 0 {
                var sb = StringBuilder.with_capacity(48)
                let seg0_st = p
                while p < len && (lut[b[p]] & CC_IDENT_CONT) != 0 { p += 1 }
                sb.push_str(b.slice_str(seg0_st, p - seg0_st))
                var valid = true
                while true {
                    let q = prescan_skip_ws_comments(b, len, p)
                    if q < len && b[q] == 61 { valid = false; p = q + 1; break }
                    if q < len && b[q] == 46 {
                        let r = prescan_skip_ws_comments(b, len, q + 1)
                        if r < len && b[r] == 42 {
                            p = r + 1
                            break
                        }
                        if r < len && b[r] == 123 {
                            p = r + 1
                            var bd: i64 = 1
                            while p < len && bd > 0 {
                                if b[p] == 123 { bd += 1 }
                                else if b[p] == 125 { bd -= 1 }
                                p += 1
                            }
                            break
                        }
                        if r < len && (lut[b[r]] & CC_IDENT_START) != 0 {
                            let sst = r
                            var sen = r
                            while sen < len && (lut[b[sen]] & CC_IDENT_CONT) != 0 { sen += 1 }
                            sb.push_byte(46)
                            sb.push_str(b.slice_str(sst, sen - sst))
                            p = sen
                            continue
                        }
                    }
                    p = q
                    break
                }
                if valid && sb.len() > 0 {
                    out_paths.push(sb.finish())
                }
                while p < len && b[p] != 10 && b[p] != 59 { p += 1 }
                pos = p
                continue
            }
        }
        break
    }
}

fn discover_module_dfs(request: str, entry_dir: str, mut dm: DiscoveredMods) -> i64 with fs.Read {
    discover_module_dfs_from(request, entry_dir, -1, mut dm)
}

fn discover_module_dfs_from(request: str, entry_dir: str, parent_mid: i64, mut dm: DiscoveredMods) -> i64 with fs.Read {
    let mod_path = platform_module(g_link_platform, request)
    if str.len(mod_path) == 0 { return -1 }
    var is_std: i64 = 0
    var canon: str = mod_path
    var fpath: str = ""
    var real_key: str = ""
    var src: str = ""
    var orig: i64 = MOD_ORIGIN_ROOT
    var dep_chain: str = ""
    var dep_root: str = ""
    if str.starts_with(mod_path, "std.") {
        if g_mod_by_key.contains(mod_path) {
            return g_mod_by_key.get_or(mod_path, -1)
        }
        let rest = str.slice(mod_path, 4, str.len(mod_path))
        if str.find(rest, ".") >= 0 { return -1 }
        if !embedded_has_std(rest) { return -1 }
        is_std = 1
        canon = str.concat("std.", rest)
        fpath = str.concat("std/", str.concat(rest, ".grace"))
        src = embedded_std_source(rest)
    } else {
        let lres = resolve_local_module_ex(mod_path, entry_dir, parent_mid)
        if str.len(lres.err) > 0 {
            parser_emit_manifest_err_once(lres.err)
            return -1
        }
        fpath = lres.path
        if str.len(fpath) == 0 { return -1 }
        real_key = link_canon_realpath(fpath)
        if str.len(real_key) == 0 { return -1 }
        if g_mod_by_realpath.contains(real_key) {
            return g_mod_by_realpath.get_or(real_key, -1)
        }
        let oc = link_classify_origin(parent_mid, lres, mod_path)
        orig = oc.0
        dep_chain = oc.1
        dep_root = if str.len(lres.dep_alias) > 0 { lres.dep_dir } else { link_dep_root(parent_mid) }
        canon = link_local_canon_key(mod_path, lres.dep_alias, dep_chain)
        src = fs.read_text(fpath)
    }

    let mid = mod_register_module(canon)
    mod_set_fpath(mid, fpath)
    if is_std == 0 {
        g_mod_by_realpath.insert(real_key, mid)
        mod_set_origin(mid, orig, dep_chain)
        link_set_dep_root(mid, dep_root)
    }
    var fdir: str = ""
    if is_std == 0 { fdir = fs.path_parent(fpath) }
    var dep_dir: str = entry_dir
    if is_std == 0 && str.len(fdir) > 0 { dep_dir = fdir }
    dm.mods.push(ModDisc {
        is_std: is_std,
        fdir: fdir,
        src: src,
        dep_dir: dep_dir,
        parsed: 0,
    })

    var uses = StrVec.with_capacity(16)
    prescan_module_uses(src, mut uses)
    var ui: i64 = 0
    while ui < uses.len() {
        let up = uses.get(ui)
        let tmod = discover_module_dfs_from(up, dep_dir, mid, mut dm)
        if tmod < 0 {
            let parent_mod = path_strip_last_segment(up)
            if str.len(parent_mod) > 0 {
                let _ = discover_module_dfs_from(parent_mod, dep_dir, mid, mut dm)
            }
        }
        ui += 1
    }
    mid
}

struct HashOut {
    mids: Vec[i64],
    vals: StrVec,
}

struct SymMapBuf {
    map: Vec[i64],
}

struct ModItemList {
    items: Vec[i64],
}

struct SrcBytesBox {
    b: Bytes,
}

fn par_parse_discovered_modules(mut dm: DiscoveredMods, prof: bool) with fs.Read {
    let t0 = if prof { time.now_ns() } else { 0 }
    let n_mods = dm.mods.len()
    var todo_mids = Vec[i64].with_capacity(n_mods)
    var mod_span_base = Vec[i64].with_capacity(n_mods)
    var mi: i64 = 0
    while mi < n_mods {
        mod_span_base.push(0)
        if dm.mods[mi].parsed == 0 {
            todo_mids.push(mi)
        }
        mi += 1
    }
    let n_todo = todo_mids.len()
    if n_todo == 0 { return }

    // 1. Register source spans in strictly ascending order; allocate one contiguous slab
    //    for Wave 1 so workers copy sources in parallel (eliminates sequential StrVec copy!).
    var split_res = Vec[ModItemList].with_capacity(n_todo)
    var mod_lens = Vec[i64].with_capacity(n_todo)
    var mod_slab_off = Vec[i64].with_capacity(n_todo)
    var total_bytes: i64 = 0
    var ti: i64 = 0
    while ti < n_todo {
        let mid = todo_mids[ti]
        let slen = str.len(dm.mods[mid].src)
        mod_slab_off.push(total_bytes)
        total_bytes += slen
        mod_lens.push(slen)
        split_res.push(ModItemList { items: Vec[i64].new() })
        ti += 1
    }
    let use_slab = total_bytes > 0 && ast_init_src_slab(total_bytes)
    var src_bytes_list = Vec[SrcBytesBox].with_capacity(if use_slab { 0 } else { n_todo })
    ti = 0
    while ti < n_todo {
        let mid = todo_mids[ti]
        let slen = mod_lens[ti]
        let base = if mid == 0 { 0 } else { g_link_span_cursor }
        if mid > 0 { g_link_span_cursor += slen + 16 }
        mod_span_base[mid] = base
        if use_slab {
            ast_register_source_slab(base, base + slen, g_mod_fpath.get(mid), mod_slab_off[ti], slen)
        } else {
            ast_register_source(base, base + slen, g_mod_fpath.get(mid), dm.mods[mid].src)
            src_bytes_list.push(SrcBytesBox { b: Bytes.new() })
        }
        ti += 1
    }

    // Sort Wave 0 prep jobs descending by file size so 750KB mir_opt/560KB mir_lower start at t=0!
    var prep_order = Vec[i64].with_capacity(n_todo)
    ti = 0
    while ti < n_todo { prep_order.push(ti); ti += 1 }
    var pi: i64 = 1
    while pi < n_todo {
        let key = prep_order[pi]
        let ksz = mod_lens[key]
        var pj = pi - 1
        while pj >= 0 && mod_lens[prep_order[pj]] < ksz {
            prep_order[pj + 1] = prep_order[pj]
            pj -= 1
        }
        prep_order[pj + 1] = key
        pi += 1
    }

    let skip_hash = g_link_allow_gmeta == 0 && sys.has_env("GRACE_NO_CACHE")
    // Warm sha256 global lookup tables on main thread before parallel hashing
    if !skip_hash { let _ = crypto.sha256_str("") }

    var nw0 = if total_bytes < 16384 && n_todo <= 2 { 1 } else {
        let wb = par_worker_count(total_bytes, 32768)
        let wt = par_worker_count(if skip_hash { n_todo } else { n_todo * 2 }, 1)
        if wb < wt { wb } else { wt }
    }
    if nw0 > 8 { nw0 = 8 }

    // Per-worker hash output buffers (avoids shared StrVec writes!)
    var w_hash = Vec[HashOut].with_capacity(nw0)
    var wi: i64 = 0
    while wi < nw0 {
        w_hash.push(HashOut { mids: Vec[i64].with_capacity(8), vals: StrVec.with_capacity(8) })
        wi += 1
    }

    // Wave 0: Decouple copy+split from SHA-256 hashing into 2*n_todo interleaved LPT tasks
    // so large files (750KB mir_opt, 560KB mir_lower) split and hash on separate cores simultaneously!
    let n_prep_tasks = if skip_hash { n_todo } else { n_todo * 2 }
    let next_prep = AtomicI64.new(0)
    par_run(nw0, |wid: i64| {
        while true {
            let task = next_prep.fetch_add(1)
            if task >= n_prep_tasks { break }
            let slot = prep_order[if skip_hash { task } else { task >> 1 }]
            let mid = todo_mids[slot]
            let s = dm.mods[mid].src
            if skip_hash || (task & 1) == 0 {
                let sb = Bytes.from_str(s)
                if sb.len() >= 64 * 1024 {
                    let sp = lex_find_top_level_splits(sb, 32 * 1024)
                    split_res[slot].items = take sp
                }
                if use_slab {
                    if sb.len() > 0 {
                        g_src_slab.copy_from(mod_slab_off[slot], sb, 0, sb.len())
                    }
                } else {
                    src_bytes_list[slot].b = take sb
                }
            } else {
                let h = if dm.mods[mid].is_std != 0 && g_link_allow_gmeta == 0 {
                    fast_std_hash64_sym(g_mod_key_sym[mid], s)
                } else {
                    crypto.sha256_str(s)
                }
                w_hash[wid].mids.push(mid)
                w_hash[wid].vals.push(h)
            }
        }
    })
    next_prep.free()

    // Commit hashes and assemble chunk list in exact deterministic order
    wi = 0
    while wi < nw0 {
        var k: i64 = 0
        while k < w_hash[wi].mids.len() {
            g_mod_src_hash.set(w_hash[wi].mids[k], w_hash[wi].vals.get(k))
            k += 1
        }
        wi += 1
    }

    var chunk_mid = Vec[i64].with_capacity(n_todo * 2)
    var chunk_r_st = Vec[i64].with_capacity(n_todo * 2)
    var chunk_r_en = Vec[i64].with_capacity(n_todo * 2)
    var chunk_span = Vec[i64].with_capacity(n_todo * 2)
    var chunk_src_idx = Vec[i64].with_capacity(n_todo * 2)
    ti = 0
    while ti < n_todo {
        let mid = todo_mids[ti]
        let base = mod_span_base[mid]
        let slen = mod_lens[ti]
        let nsp = split_res[ti].items.len()
        if nsp >= 2 {
            var si: i64 = 0
            while si + 1 < nsp {
                chunk_mid.push(mid)
                chunk_r_st.push(split_res[ti].items[si])
                chunk_r_en.push(split_res[ti].items[si + 1])
                chunk_span.push(base)
                chunk_src_idx.push(ti)
                si += 1
            }
        } else {
            chunk_mid.push(mid)
            chunk_r_st.push(0)
            chunk_r_en.push(slen)
            chunk_span.push(base)
            chunk_src_idx.push(ti)
        }
        ti += 1
    }

    let n_chunks = chunk_mid.len()
    var ctxs = Vec[ParseCtx].with_capacity(n_chunks)
    var ci: i64 = 0
    while ci < n_chunks {
        let mid = chunk_mid[ci]
        let sbase = if use_slab { chunk_span[ci] - mod_slab_off[chunk_src_idx[ci]] } else { chunk_span[ci] }
        ctxs.push(p_ctx_new_empty(sbase, mid, g_mod_is_std[mid]))
        ci += 1
    }

    // Order chunks descending by byte length (LPT) so biggest chunks start at t=0
    var order = Vec[i64].with_capacity(n_chunks)
    ci = 0
    while ci < n_chunks { order.push(ci); ci += 1 }
    var oi: i64 = 1
    while oi < n_chunks {
        let key = order[oi]
        let ksz = chunk_r_en[key] - chunk_r_st[key]
        var oj = oi - 1
        while oj >= 0 {
            let prev = order[oj]
            if chunk_r_en[prev] - chunk_r_st[prev] >= ksz { break }
            order[oj + 1] = prev
            oj -= 1
        }
        order[oj + 1] = key
        oi += 1
    }

    var nw = if total_bytes < 16384 && n_chunks <= 2 { 1 } else {
        let wb = par_worker_count(total_bytes, 32768)
        let wc = par_worker_count(n_chunks, 1)
        if wb < wc { wb } else { wc }
    }
    if nw > 8 { nw = 8 }

    let t1 = if prof { time.now_ns() } else { 0 }

    // 2. Parallel Wave A: Allocate LexBuf + lex all chunks in parallel!
    let next_lex = AtomicI64.new(0)
    par_run(nw, |_wid: i64| {
        while true {
            let slot = next_lex.fetch_add(1)
            if slot >= n_chunks { break }
            let idx = order[slot]
            let sidx = chunk_src_idx[idx]
            let clen = chunk_r_en[idx] - chunk_r_st[idx]
            var lx = lex_buf_new(clen / 4 + 32)
            if use_slab {
                let soff = mod_slab_off[sidx]
                lex_source_range_into(g_src_slab, soff + chunk_r_st[idx], soff + chunk_r_en[idx], mut lx)
            } else {
                lex_source_range_into(src_bytes_list[sidx].b, chunk_r_st[idx], chunk_r_en[idx], mut lx)
            }
            ctxs[idx].lx = take lx
        }
    })
    next_lex.free()

    let t2 = if prof { time.now_ns() } else { 0 }

    // 3. Sequential Merge A: merge unique local symbols & lits in exact order,
    //    and assign disjoint AST/children slices in pre-sized global pools.
    if total_bytes > 200000 {
        sym_ht_reserve(16384)
    }
    var sym_maps = Vec[SymMapBuf].with_capacity(n_chunks)
    var lit_bases = Vec[i64].with_capacity(n_chunks)
    var blit_bases = Vec[i64].with_capacity(n_chunks)
    var node_cursor = g_n_kind.len()
    var ch_cursor = g_ch.len()
    ci = 0
    while ci < n_chunks {
        emit_nul_diags_for_lx(ctxs[ci].lx, chunk_span[ci])
        var sm = Vec[i64].with_capacity(ctxs[ci].lx.lsym_off.len())
        let lb = lex_merge_syms_and_lits(ctxs[ci].lx, mut sm)
        let bb = lex_merge_blits(ctxs[ci].lx)
        sym_maps.push(SymMapBuf { map: take sm })
        lit_bases.push(lb)
        blit_bases.push(bb)
        if nw > 1 {
            let ntok = ctxs[ci].lx.tok_kind.len()
            let ncap = ntok + 256
            let ccap = ntok / 3 + 256
            ctxs[ci].node_base = node_cursor
            ctxs[ci].node_cur = node_cursor
            ctxs[ci].node_end = node_cursor + ncap
            ctxs[ci].ch_base = ch_cursor
            ctxs[ci].ch_cur = ch_cursor
            ctxs[ci].ch_end = ch_cursor + ccap
            node_cursor += ncap
            ch_cursor += ccap
        }
        ci += 1
    }

    let t2b = if prof { time.now_ns() } else { 0 }
    var was_strs_ready: i64 = 0
    if nw > 1 {
        was_strs_ready = ast_parallel_grow(node_cursor, ch_cursor)
    } else {
        var total_toks: i64 = 0
        ci = 0
        while ci < n_chunks { total_toks += ctxs[ci].lx.tok_kind.len(); ci += 1 }
        ast_reserve(g_n_kind.len() + total_toks)
    }

    let t3 = if prof { time.now_ns() } else { 0 }

    // 4. Parallel Wave B: Remap tokens + parse every chunk directly into its disjoint AST slice!
    var p_wdt = Vec[i64].zeroed(nw)
    if nw > 1 {
        let next_parse = AtomicI64.new(0)
        par_run(nw, |wid: i64| {
            let tw0 = if prof { time.now_ns() } else { 0 }
            while true {
                let slot = next_parse.fetch_add(1)
                if slot >= n_chunks { break }
                let idx = order[slot]
                lex_remap_buf(mut ctxs[idx].lx, sym_maps[idx].map, lit_bases[idx])
                lex_remap_blits(mut ctxs[idx].lx, blit_bases[idx])
                parse_chunk_into(mut ctxs[idx])
            }
            if prof { p_wdt[wid] = (time.now_ns() - tw0) / 100000 }
        })
        next_parse.free()
    } else {
        ci = 0
        while ci < n_chunks {
            lex_remap_buf(mut ctxs[ci].lx, sym_maps[ci].map, lit_bases[ci])
            lex_remap_blits(mut ctxs[ci].lx, blit_bases[ci])
            g_cur_parse_mod = ctxs[ci].cur_mod
            parse_chunk_into(mut ctxs[ci])
            ci += 1
        }
    }

    let t4 = if prof { time.now_ns() } else { 0 }

    // 5. Sequential Merge B: handle rare overflows, merge side tables & items per module
    var mod_items = Vec[ModItemList].with_capacity(n_todo)
    var mod_has_inc = Vec[i64].with_capacity(n_todo)
    var mod_lo = Vec[i64].with_capacity(n_todo)
    var mod_hi = Vec[i64].with_capacity(n_todo)
    var mid_to_tidx = Vec[i64].with_capacity(n_mods)
    mi = 0
    while mi < n_mods { mid_to_tidx.push(-1); mi += 1 }
    ti = 0
    while ti < n_todo {
        mid_to_tidx[todo_mids[ti]] = ti
        mod_items.push(ModItemList { items: Vec[i64].with_capacity(64) })
        mod_has_inc.push(0)
        mod_lo.push(9223372036854775807)
        mod_hi.push(0)
        ti += 1
    }

    var ovf_cnt: i64 = 0
    ci = 0
    while ci < n_chunks {
        let mid = chunk_mid[ci]
        let tidx = mid_to_tidx[mid]
        if ctxs[ci].overflow != 0 {
            ovf_cnt += 1
            // Safe sequential re-parse of only this overflowed chunk into tail of g_n_*
            g_cur_parse_mod = mid
            let seq_st = g_n_kind.len()
            p_ctx_reset_for_seq_reparse(mut ctxs[ci])
            parse_chunk_into(mut ctxs[ci])
            let seq_en = g_n_kind.len()
            if seq_st < mod_lo[tidx] { mod_lo[tidx] = seq_st }
            if seq_en > mod_hi[tidx] { mod_hi[tidx] = seq_en }
        } else if nw > 1 {
            if ctxs[ci].node_base < mod_lo[tidx] { mod_lo[tidx] = ctxs[ci].node_base }
            if ctxs[ci].node_cur > mod_hi[tidx] { mod_hi[tidx] = ctxs[ci].node_cur }
        }
        if ctxs[ci].has_include != 0 { mod_has_inc[tidx] = 1 }
        p_merge_ctx_into_globals(ctxs[ci])
        let nk = ctxs[ci].kid_stk.len()
        var ki: i64 = 0
        while ki < nk {
            mod_items[tidx].items.push(ctxs[ci].kid_stk[ki])
            ki += 1
        }
        ci += 1
    }

    if nw > 1 && was_strs_ready != 0 {
        ast_ensure_strs()
    }

    ti = 0
    while ti < n_todo {
        let mid = todo_mids[ti]
        let base = mod_span_base[mid]
        let slen = mod_lens[ti]
        g_cur_parse_mod = mid
        let mroot = ast_new_sym(NK_MODULE, base, base + slen, 0, 0, 0, 0, 0, 0)
        ast_set_children(mroot, mod_items[ti].items)
        g_mod_root[mid] = mroot
        dm.mods[mid].parsed = 1
        if dm.mods[mid].is_std == 0 && mod_has_inc[ti] != 0 {
            g_p_has_include = 1
            let lo = if nw > 1 { mod_lo[ti] } else { 0 }
            let hi = if nw > 1 { mod_hi[ti] } else { g_n_kind.len() }
            if lo < hi {
                expand_include_strs_range(lo, hi, dm.mods[mid].fdir)
            }
        }
        ti += 1
    }

    if prof {
        let t5 = time.now_ns()
        var sb = StringBuilder.with_capacity(256)
        sb.push_str("  [PARSE-WAVE] mods=")
        sb.push_i64(n_todo)
        sb.push_str(" chunks=")
        sb.push_i64(n_chunks)
        sb.push_str(" nw=")
        sb.push_i64(nw)
        sb.push_str(" split=")
        sb.push_i64((t1 - t0) / 100000)
        sb.push_str(" lex+h=")
        sb.push_i64((t2 - t1) / 100000)
        sb.push_str(" sym=")
        sb.push_i64((t3 - t2) / 100000)
        sb.push_str("(m=")
        sb.push_i64((t2b - t2) / 100000)
        sb.push_str(",g=")
        sb.push_i64((t3 - t2b) / 100000)
        sb.push_str(") parse=")
        sb.push_i64((t4 - t3) / 100000)
        if nw > 1 {
            var pmn = p_wdt[0]; var pmx = p_wdt[0]; var psm: i64 = 0
            var pw: i64 = 0
            while pw < nw {
                let v = p_wdt[pw]
                if v < pmn { pmn = v }
                if v > pmx { pmx = v }
                psm += v
                pw += 1
            }
            sb.push_str("["); sb.push_i64(pmn); sb.push_str("/"); sb.push_i64(psm / nw); sb.push_str("/"); sb.push_i64(pmx); sb.push_str("]")
        }
        sb.push_str(" merge=")
        sb.push_i64((t5 - t4) / 100000)
        sb.push_str(" ovf=")
        sb.push_i64(ovf_cnt)
        sb.push_str(" (0.1ms)")
        io.eprintln(sb.finish())
    }
}

pub fn parse_program_for_target(entry_path: str, entry_src: str, allow_gmeta: bool, mode_key: str, target: i64) -> i64 with fs.Read {
    let prof = sys.has_env("GRACE_PROFILE")
    let tp_all0 = if prof { time.now_ns() } else { 0 }
    g_p_has_view = 0
    g_p_has_server = 0
    g_p_has_user_effects = 0
    g_p_has_memfs = 0
    ast_init()
    lex_ensure_tables()
    if !allow_gmeta && (str.eq(mode_key, "mir") || str.starts_with(mode_key, "check-")) && !p_cli_wants_eager_ast() {
        ast_begin_lazy()
    }
    g_link_platform = target
    link_reset_visiting()
    link_reset_dep_roots()
    g_link_allow_gmeta = if allow_gmeta && mode_key == "check" && !sys.has_env("GRACE_NO_CACHE") { 1 } else { 0 }
    g_link_has_cycle = 0
    let entry_dir = fs.path_parent(entry_path)
    g_link_root_pkg = pkg_find_root(entry_path)
    g_link_span_cursor = str.len(entry_src) + 16

    var root: i64 = -1
    if g_link_allow_gmeta != 0 {
        // Legacy `.gmeta` stub-hydration path (used by native_cache_tests)
        let root_mid = mod_register_module("main")
        mod_set_fpath(root_mid, entry_path)
        if fs.is_file(entry_path) {
            let root_real = link_canon_realpath(entry_path)
            if str.len(root_real) > 0 { g_mod_by_realpath.insert(root_real, root_mid) }
        }
        g_mod_src_hash.set(root_mid, crypto.sha256_str(entry_src))
        link_set_visiting(root_mid, 1)
        ast_register_source(0, str.len(entry_src), entry_path, entry_src)
        g_cur_parse_mod = root_mid
        let root_st = g_n_kind.len()
        root = parse_file_into_ast(entry_src, entry_dir, 0)
        expand_include_strs_range(root_st, g_n_kind.len(), entry_dir)
        g_mod_root[root_mid] = root
        load_module_deps(root_mid, entry_dir)
        link_set_visiting(root_mid, 2)
    } else {
        // Fast parallel discovery + lex + hash + parse path
        var dm = dm_new()
        let root_mid = mod_register_module("main")
        mod_set_fpath(root_mid, entry_path)
        if fs.is_file(entry_path) {
            let root_real = link_canon_realpath(entry_path)
            if str.len(root_real) > 0 { g_mod_by_realpath.insert(root_real, root_mid) }
        }
        dm.mods.push(ModDisc {
            is_std: 0,
            fdir: entry_dir,
            src: entry_src,
            dep_dir: entry_dir,
            parsed: 0,
        })

        var root_uses = StrVec.with_capacity(16)
        prescan_module_uses(entry_src, mut root_uses)
        var ui: i64 = 0
        while ui < root_uses.len() {
            let up = root_uses.get(ui)
            let tmod = discover_module_dfs_from(up, entry_dir, root_mid, mut dm)
            if tmod < 0 {
                let parent_mod = path_strip_last_segment(up)
                if str.len(parent_mod) > 0 {
                    let _ = discover_module_dfs_from(parent_mod, entry_dir, root_mid, mut dm)
                }
            }
            ui += 1
        }

        // Pre-queue known implicit runtime modules so Wave 1 parses everything in one parallel batch
        if g_mod_by_key.contains("std.memfs") {
            g_p_has_user_effects = 1
            g_p_has_memfs = 1
            let _ = discover_module_dfs("std.effects_rt", entry_dir, mut dm)
        }
        if target == NATIVE_WASM { let _ = discover_module_dfs("std.rt_island", entry_dir, mut dm) }
        if str.eq(mode_key, "mir") {
            let _ = discover_module_dfs("std.rt_core", entry_dir, mut dm)
            if g_mod_by_key.contains("std.ui") && !target_ui_unsupported(target) {
                let _ = discover_module_dfs("std.rt_ui_core", entry_dir, mut dm)
                let _ = discover_module_dfs("std.rt_ui_reactive", entry_dir, mut dm)
                let _ = discover_module_dfs("std.rt_ui_router", entry_dir, mut dm)
                let _ = discover_module_dfs("std.rt_ui_ssr", entry_dir, mut dm)
                let _ = discover_module_dfs("std.rt_ui_rpc", entry_dir, mut dm)
                let _ = discover_module_dfs("std.rt_ui_platform", entry_dir, mut dm)
            }
            if !target_wasm(target) && (g_mod_by_key.contains("std.net") || g_mod_by_key.contains("std.http")) {
                let _ = discover_module_dfs("std.rt_net_http", entry_dir, mut dm)
            }
            if g_mod_by_key.contains("std.crypto") {
                let _ = discover_module_dfs("std.rt_entropy", entry_dir, mut dm)
                let _ = discover_module_dfs("std.crypto_pure", entry_dir, mut dm)
            }
            if g_mod_by_key.contains("std.json") { let _ = discover_module_dfs("std.json_pure", entry_dir, mut dm) }
            if g_mod_by_key.contains("std.regex") { let _ = discover_module_dfs("std.regex_pure", entry_dir, mut dm) }
            if g_mod_by_key.contains("std.web") { let _ = discover_module_dfs("std.web_pure", entry_dir, mut dm) }
            if g_mod_by_key.contains("std.sys") || g_mod_by_key.contains("std.fs") || g_mod_by_key.contains("std.term") ||
               g_mod_by_key.contains("std.time") || g_mod_by_key.contains("std.sqlite") {
                let _ = discover_module_dfs("std.rt_fs_sys_time", entry_dir, mut dm)
            }
            if g_mod_by_key.contains("std.collections") || g_mod_by_key.contains("std.hash") ||
               g_mod_by_key.contains("std.web_pure") || g_mod_by_key.contains("std.prelude") ||
               g_mod_by_key.contains("std.rt_net_http") || g_mod_by_key.contains("std.rt_ui_core") {
                let _ = discover_module_dfs("std.rt_swisstable", entry_dir, mut dm)
            }
        }

        let t_disc = if prof { time.now_ns() } else { 0 }
        if prof {
            var sb = StringBuilder.with_capacity(96)
            sb.push_str("  [PARSE-DISC] mods=")
            sb.push_i64(dm.mods.len())
            sb.push_str(" dt=")
            sb.push_i64((t_disc - tp_all0) / 100000)
            sb.push_str(" (0.1ms)")
            io.eprintln(sb.finish())
        }

        // Wave 1: parallel lex + hash + parse all discovered modules
        par_parse_discovered_modules(mut dm, prof)
        root = g_mod_root[root_mid]

        // Resolve NK_USE edges & deps for all parsed modules (falls back cleanly if any use was missed)
        let n_w1 = dm.mods.len()
        var m0: i64 = 0
        while m0 < n_w1 {
            load_module_deps(m0, dm.mods[m0].dep_dir)
            m0 += 1
        }
    }

    // Syntax-triggered implicit modules (no-op O(1) cache hits when already loaded in Wave 1)
    if g_ast_has_derive_json != 0 {
        let _ = ensure_module_loaded("std.json", entry_dir)
    }
    if g_mod_by_key.contains("std.memfs") {
        g_p_has_user_effects = 1
        g_p_has_memfs = 1
    }
    if g_p_has_user_effects != 0 {
        let _ = ensure_module_loaded("std.effects_rt", entry_dir)
    }
    if g_p_has_memfs != 0 {
        let _ = ensure_module_loaded("std.memfs", entry_dir)
    }

    if str.eq(mode_key, "mir") {
        let _ = ensure_module_loaded("std.rt_core", entry_dir)
        if g_mod_by_key.contains("std.ui") && !target_ui_unsupported(target) {
            let _ = ensure_module_loaded("std.rt_ui_core", entry_dir)
            let _ = ensure_module_loaded("std.rt_ui_reactive", entry_dir)
            let _ = ensure_module_loaded("std.rt_ui_router", entry_dir)
            let _ = ensure_module_loaded("std.rt_ui_ssr", entry_dir)
            let _ = ensure_module_loaded("std.rt_ui_rpc", entry_dir)
            let _ = ensure_module_loaded("std.rt_ui_platform", entry_dir)
        } else if g_p_has_server != 0 {
            let _ = ensure_module_loaded("std.rt_ui_rpc", entry_dir)
        }
        if !target_wasm(target) && (g_mod_by_key.contains("std.net") || g_mod_by_key.contains("std.http")) {
            let _ = ensure_module_loaded("std.rt_net_http", entry_dir)
        }
        if g_mod_by_key.contains("std.crypto") {
            let _ = ensure_module_loaded("std.rt_entropy", entry_dir)
            let _ = ensure_module_loaded("std.crypto_pure", entry_dir)
        }
        if g_mod_by_key.contains("std.json") { let _ = ensure_module_loaded("std.json_pure", entry_dir) }
        if g_mod_by_key.contains("std.regex") { let _ = ensure_module_loaded("std.regex_pure", entry_dir) }
        if g_p_has_view != 0 || g_mod_by_key.contains("std.web") {
            let _ = ensure_module_loaded("std.web_pure", entry_dir)
        }
        if g_mod_by_key.contains("std.sys") || g_mod_by_key.contains("std.fs") || g_mod_by_key.contains("std.term") ||
           g_mod_by_key.contains("std.time") || g_mod_by_key.contains("std.sqlite") {
            let _ = ensure_module_loaded("std.rt_fs_sys_time", entry_dir)
        }
        if g_mod_by_key.contains("std.collections") || g_mod_by_key.contains("std.hash") ||
           g_mod_by_key.contains("std.web_pure") || g_mod_by_key.contains("std.prelude") ||
           g_mod_by_key.contains("std.rt_net_http") || g_mod_by_key.contains("std.rt_ui_core") {
            let _ = ensure_module_loaded("std.rt_swisstable", entry_dir)
        }
    }

    // Pass 2: Register every module's own top-level definitions & pub flags
    var m: i64 = 0
    while m < g_mod_count {
        register_module_defs(m)
        m += 1
    }

    // Pass 3: Bind every module's `use` aliases, selective imports, and glob imports
    m = 0
    while m < g_mod_count {
        if g_mod_from_gmeta[m] == 0 {
            bind_module_imports(m)
            if target == NATIVE_WASM { bind_island_host(m) }
        }
        m += 1
    }

    // Collect all items across all modules (imported modules first, then entry module)
    var all_items = Vec.with_capacity(256)
    m = 1
    while m < g_mod_count {
        let mroot: i64 = g_mod_root[m]
        if mroot >= 0 {
            let mn = ast_clen(mroot)
            var j: i64 = 0
            while j < mn {
                let it = ast_child(mroot, j)
                if g_n_kind[it] != NK_USE { all_items.push(it) }
                j += 1
            }
        }
        m += 1
    }
    let rn = ast_clen(root)
    var ri: i64 = 0
    while ri < rn {
        let it = ast_child(root, ri)
        if g_n_kind[it] != NK_USE { all_items.push(it) }
        ri += 1
    }

    g_cur_parse_mod = 0
    let unified = ast_new(NK_MODULE, 0, str.len(entry_src), 0, 0, 0, 0, entry_path, "")
    ast_set_children(unified, all_items)
    if prof {
        var sb = StringBuilder.with_capacity(128)
        sb.push_str("  [PARSE] total=")
        sb.push_i64((time.now_ns() - tp_all0) / 100000)
        sb.push_str(" (0.1ms) mods=")
        sb.push_i64(g_mod_count)
        sb.push_str(" nodes=")
        sb.push_i64(g_n_kind.len())
        sb.push_str(" ch=")
        sb.push_i64(g_ch.len())
        io.eprintln(sb.finish())
    }
    unified
}

/// Parses a single `.grace` file into its AST without loading imported modules.
/// Used by `grace doc` for fast standalone documentation extraction.
pub fn parse_single_file(file_path: str, src: str) -> i64 {
    g_p_has_user_effects = 0
    g_p_has_memfs = 0
    ast_init()
    let root_mid = mod_register_module("main")
    g_mod_fpath.set(root_mid, file_path)
    ast_register_source(0, str.len(src), file_path, src)
    g_cur_parse_mod = root_mid
    let root = parse_file_into_ast(src, "", 0)
    g_mod_root[root_mid] = root
    g_cur_parse_mod = 0
    root
}

/// Parses `entry_src` (full AST for `fmt`, `lint`, `audit`).
pub fn parse_program(entry_path: str, entry_src: str) -> i64 with fs.Read {
    parse_program_opts(entry_path, entry_src, false, "mono")
}

/// Legacy interface reader. Only the bare "check" mode opts into stub hydration.
pub fn parse_program_cached(entry_path: str, entry_src: str, mode_key: str) -> i64 with fs.Read {
    parse_program_opts(entry_path, entry_src, true, mode_key)
}

